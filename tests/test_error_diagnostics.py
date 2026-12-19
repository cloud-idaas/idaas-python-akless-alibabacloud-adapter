"""Classified HTTP failures reach public credential APIs without credential data."""

import json
import logging
import ssl
import traceback
from unittest.mock import Mock

import pytest
import urllib3

from cloud_idaas.adapter.alibabacloud.pam import (
    IDaaSPamAklessCredentialFactory,
    IDaaSPamAlibabaCloudCredentialsProvider,
)
from cloud_idaas.core.cache import StaleValueBehavior
from cloud_idaas.core.config import IDaaSClientConfig
from cloud_idaas.core.exceptions import (
    CacheException,
    ClientException,
    CredentialException,
    HttpException,
    IDaaSException,
    ServerException,
)
from cloud_idaas.core.factory.idaas_credential_provider_factory import IDaaSCredentialProviderFactory

SECRET = "synthetic-diagnostic-secret-never-expose"
REQUEST_ID = "01234567-89ab-cdef-0123-456789abcdef"


def assert_safe_diagnostics(error, caplog):
    item = error
    while item is not None:
        assert item.cause is item.__cause__
        assert item.__context__ is None
        if item is not error:
            assert item.__traceback__ is None
        assert SECRET not in str(item)
        assert SECRET not in repr(vars(item))
        item = item.cause
    assert SECRET not in "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert SECRET not in caplog.text


def assert_safe_chain(error, code, caplog, *, expired=False):
    assert error.error_code == ("ExpiredCredential" if expired else code)
    assert error.error_message and str(error) != "None"
    if expired or isinstance(error, CacheException):
        diagnostic = error.cause
    else:
        assert error.cause is None
        diagnostic = error
    assert isinstance(diagnostic, ServerException if code in ("ReadTimeOut", "ServiceUnavailable") else ClientException)
    assert diagnostic.error_code == code
    assert diagnostic.cause is None
    assert_safe_diagnostics(error, caplog)
    return diagnostic


def _configuration(**options):
    return IDaaSClientConfig.from_dict(
        {
            "idaasInstanceId": "test-instance",
            "clientId": "test-client",
            "issuer": "https://token.example.invalid",
            "tokenEndpoint": "https://token.example.invalid/token",
            "developerApiEndpoint": "https://pam.example.invalid",
            "scope": "urn:cloud:idaas:pam|.all",
            "authnConfiguration": {"authnMethod": "CLIENT_SECRET_POST", "clientSecretEnvVarName": "DIAGNOSTIC_SECRET"},
            **options,
        }
    )


@pytest.mark.parametrize("stage", ["token", "pam", "token_during_pam"])
@pytest.mark.parametrize(
    ("failure_kind", "code"),
    [
        ("connect", "ConnectTimeOut"),
        ("read", "ReadTimeOut"),
        ("tls", "TlsError"),
        ("certificate", "TlsError"),
        ("proxy_tls", "TlsError"),
        ("proxy", "ProxyError"),
        ("max_retry_tls", "TlsError"),
        ("max_retry_proxy", "ProxyError"),
        ("401", "invalid_client"),
        ("401_secret_code", "401"),
    ],
)
def test_public_failure_diagnostics(stage, failure_kind, code, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    factory = IDaaSCredentialProviderFactory
    factory.reset()
    config = _configuration()
    monkeypatch.setenv("DIAGNOSTIC_SECRET", SECRET)
    failing = stage == "token"
    requests = []

    def request(pool, **kwargs):
        requests.append(kwargs["url"])
        token_request = "token.example.invalid" in kwargs["url"]
        should_fail = failing and ((stage != "pam") == token_request)
        if should_fail:
            if failure_kind == "connect":
                raise urllib3.exceptions.ConnectTimeoutError(SECRET)
            if failure_kind == "read":
                raise urllib3.exceptions.ReadTimeoutError(None, kwargs["url"], SECRET)
            if failure_kind in ("tls", "certificate", "proxy_tls", "proxy", "max_retry_tls", "max_retry_proxy"):
                fault = urllib3.exceptions.SSLError(SECRET)
                if failure_kind == "certificate":
                    fault = ssl.SSLCertVerificationError(SECRET)
                elif failure_kind == "proxy_tls":
                    fault = urllib3.exceptions.ProxyError(SECRET, fault)
                elif failure_kind in ("proxy", "max_retry_proxy"):
                    fault = urllib3.exceptions.ProxyError(SECRET, OSError("Tunnel connection failed: 407 " + SECRET))
                if failure_kind.startswith("max_retry_"):
                    fault = urllib3.exceptions.MaxRetryError(None, kwargs["url"], fault)
                raise fault
            body = {
                "error": code,
                "error_description": SECRET,
                "RequestId": REQUEST_ID,
                "access_token": SECRET,
                "accessKeyId": SECRET,
                "accessKeySecret": SECRET,
                "securityToken": SECRET,
            }
            if failure_kind == "401_secret_code":
                body["error"] = SECRET
                body["RequestId"] = SECRET
            return urllib3.HTTPResponse(status=401, body=json.dumps(body).encode())
        assert token_request
        return urllib3.HTTPResponse(
            status=200, body=json.dumps({"access_token": SECRET, "token_type": "Bearer", "expires_in": 3600}).encode()
        )

    monkeypatch.setattr(urllib3.PoolManager, "request", request)
    try:
        if stage == "token":
            with pytest.raises(CacheException) as caught:
                factory.init_with_config(config, sleeper=lambda _: None)
        else:
            factory.init_with_config(config)
            provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
                "acs:ram::1234567890123456:role/test"
            )
            if stage == "token_during_pam":
                provider.oidc_token_provider.get_cached_result_supplier()._cached_value = None
            failing = True
            with pytest.raises(IDaaSException) as caught:
                provider.get_credentials()
        diagnostic = assert_safe_chain(caught.value, code, caplog)
        if code in ("TlsError", "ProxyError"):
            expected_message = (
                "TLS connection or certificate validation failed"
                if code == "TlsError"
                else "Proxy connection or tunnel negotiation failed"
            )
            assert diagnostic.error_message == expected_message
            assert caught.value.status_code is None
            assert caught.value.request_id is None
        if failure_kind == "401":
            assert caught.value.status_code == 401
            assert caught.value.request_id == REQUEST_ID
            assert diagnostic.request_id == REQUEST_ID
        if failure_kind == "401_secret_code":
            assert caught.value.status_code == 401
            assert caught.value.request_id is None
        expected = 4 if failure_kind in ("connect", "read") else 1
        assert len(requests) == (expected if stage == "token" else 2)
    finally:
        factory.reset()


@pytest.mark.parametrize("stage", ["token", "pam"])
@pytest.mark.parametrize("expired", [False, True], ids=["refresh", "hard-expiry"])
@pytest.mark.parametrize("kind", ["connect", "http", "503"])
def test_warm_refresh_preserves_safe_failure_diagnostics(
    stage, expired, kind, monkeypatch, caplog, sample_sts_response
):
    factory = IDaaSCredentialProviderFactory
    factory.reset()
    monkeypatch.setenv("DIAGNOSTIC_SECRET", SECRET)
    failing = False
    requests = []

    def request(pool, **kwargs):
        target = "token" if "token.example.invalid" in kwargs["url"] else "pam"
        requests.append(target)
        if failing and target == stage:
            if kind == "connect":
                raise urllib3.exceptions.ConnectTimeoutError(SECRET)
            detail = f"Refresh failed, access_token={SECRET}"
            if kind == "http":
                error = HttpException(detail)
                error.__cause__ = RuntimeError(SECRET)
                raise error
            data = {"error": "ServiceUnavailable", "error_description": detail, "RequestId": REQUEST_ID}
            return urllib3.HTTPResponse(status=503, body=json.dumps(data).encode())
        data = (
            {"access_token": SECRET, "token_type": "Bearer", "expires_in": 3600}
            if target == "token"
            else sample_sts_response
        )
        return urllib3.HTTPResponse(status=200, body=json.dumps(data).encode())

    def advance_to_refresh(cache):
        result = cache._cached_value
        now = result.expires_at if expired else result.stale_time
        assert now is not None
        if not expired:
            assert now < result.expires_at
        monkeypatch.setattr(cache, "_clock", lambda: now)

    monkeypatch.setattr(urllib3.PoolManager, "request", request)
    try:
        factory.init_with_config(_configuration(failureMode="STRICT"))
        with IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
            "acs:ram::1234567890123456:role/test",
            async_credential_update_enabled=False,
            stale_value_behavior=StaleValueBehavior.STRICT,
        ) as provider:
            assert provider.get_credentials().security_token == "test-security-token"
            advance_to_refresh(provider.get_cached_result_supplier())
            if stage == "token":
                advance_to_refresh(provider.oidc_token_provider.get_cached_result_supplier())
            failing = True
            with pytest.raises(IDaaSException) as caught:
                provider.get_credentials()
    finally:
        factory.reset()

    error = caught.value
    if expired:
        assert isinstance(error, CredentialException)
    if kind == "http":
        assert error.error_code == ("ExpiredCredential" if expired else "PamTransportError")
        assert isinstance(error.cause, HttpException)
        assert error.cause.cause is None
        assert_safe_diagnostics(error, caplog)
    else:
        code = "ConnectTimeOut" if kind == "connect" else "ServiceUnavailable"
        diagnostic = assert_safe_chain(error, code, caplog, expired=expired)
        if kind == "503":
            assert error.request_id == diagnostic.request_id == REQUEST_ID
            assert error.status_code == diagnostic.status_code == 503
    assert requests == ["token", "pam", stage]


def test_expired_pam_refresh_redacts_previous_and_current_tokens(monkeypatch, caplog, sample_sts_response):
    next_token = "synthetic-next-token-never-expose"
    source = Mock()
    source.get_oidc_token.side_effect = [SECRET, next_token]

    def request(pool, **kwargs):
        if kwargs["headers"]["Authorization"] == f"Bearer {SECRET}":
            return urllib3.HTTPResponse(status=200, body=json.dumps(sample_sts_response).encode())
        assert kwargs["headers"]["Authorization"] == f"Bearer {next_token}"
        raise HttpException(f"Refresh failed with previous {SECRET} and current {next_token}")

    monkeypatch.setattr(urllib3.PoolManager, "request", request)
    with IDaaSPamAlibabaCloudCredentialsProvider(
        developer_api_endpoint="https://pam.example.invalid",
        idaas_instance_id="instance",
        role_arn="acs:ram::1234567890123456:role/test",
        oidc_token_provider=source,
        async_credential_update_enabled=False,
    ) as provider:
        assert provider.get_credentials().security_token == "test-security-token"
        cache = provider.get_cached_result_supplier()
        deadline = cache._cached_value.expires_at
        monkeypatch.setattr(cache, "_clock", lambda: deadline)
        with pytest.raises(CredentialException) as caught:
            provider.get_credentials()

    error = caught.value
    assert error.error_code == "ExpiredCredential"
    assert isinstance(error.cause, HttpException)
    assert "<redacted>" in error.cause.message
    assert next_token not in str(error.cause)
    assert next_token not in "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert next_token not in caplog.text
    assert_safe_diagnostics(error, caplog)


@pytest.mark.parametrize("code", ["api_key=" + SECRET, "TlsError", "ProxyError"])
def test_custom_sdk_failure_cannot_inject_diagnostics(code, caplog):
    error = ClientException(code, "api_key=" + SECRET, "access_token=" + SECRET)
    error.__cause__ = RuntimeError(SECRET)
    provider = IDaaSPamAlibabaCloudCredentialsProvider(
        developer_api_endpoint="https://pam.example.invalid",
        idaas_instance_id="instance",
        role_arn="acs:ram::1234567890123456:role/test",
        oidc_token_provider=Mock(),
    )
    provider.get_cached_result_supplier()._value_supplier = Mock(side_effect=error)
    with pytest.raises(IDaaSException) as caught:
        provider.get_credentials()
    if code.startswith("api_key="):
        assert SECRET not in str(caught.value.error_code)
        assert caught.value.cause is caught.value.__cause__
        assert caught.value.__context__ is None
    else:
        assert_safe_chain(caught.value, code, caplog)
        assert caught.value.request_id is None
    assert SECRET not in repr(vars(caught.value))
    assert SECRET not in caplog.text
