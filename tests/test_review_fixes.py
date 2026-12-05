"""Security and expiry regressions through the existing cloud cache and APIs."""

import json
import traceback
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from alibabacloud_credentials.models import CredentialModel

from cloud_idaas.adapter.alibabacloud.pam import credentials_provider as provider_module
from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import IDaaSPamOSSV2CredentialsProvider
from cloud_idaas.core import CredentialException, IDaaSException
from cloud_idaas.core.cache import RefreshResult
from cloud_idaas.core.http.http_response import HttpResponse
from tests.test_credentials_provider import _build_provider

SECRET = "synthetic-secret-never-log"


def client_for(value, status=200):
    return Mock(send=Mock(return_value=HttpResponse(status_code=status, body=json.dumps(value))))


def assert_safe(error, caplog):
    assert error.__context__ is None
    assert error.__cause__ is error.cause
    if error.cause is not None:
        assert error.cause.__context__ is None
        assert SECRET not in str(error.cause)
    assert SECRET not in str(error)
    assert SECRET not in repr(vars(error))
    assert SECRET not in "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert SECRET not in caplog.text


@pytest.mark.parametrize(
    "endpoint,scheme,host",
    [
        ("pam.example.com", "https", "pam.example.com"),
        ("pam.example.com:8443/", "https", "pam.example.com:8443"),
        ("https://pam.example.com:8443/", "https", "pam.example.com:8443"),
    ],
)
def test_endpoint_and_duration_are_sent(endpoint, scheme, host, sample_sts_response):
    provider = _build_provider(developer_api_endpoint=endpoint, duration_seconds=1200)
    client = client_for(sample_sts_response)
    provider._get_new_session_credentials(client)
    url = urlsplit(client.send.call_args.args[0].url)
    assert (url.scheme, url.netloc) == (scheme, host)
    assert "//" not in url.path
    assert parse_qs(url.query)["durationSeconds"] == ["1200"]
    assert parse_qs(url.query)["cloudAccountRoleExternalId"] == [provider.role_arn]
    client.close.assert_not_called()


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://pam.example.com:8080/",
        "ftp://pam.example.com",
        "https://user:password@pam.example.com",
        "pam.example.com/path",
        "pam.example.com?query=secret",
        "pam.example.com#fragment",
        "bad host",
        "pam.example.com:bad",
        7,
    ],
)
def test_invalid_endpoint_fails_before_io(endpoint):
    with pytest.raises(ValueError):
        _build_provider(developer_api_endpoint=endpoint)


@pytest.mark.parametrize("duration", [True, 900.5, "3600", -1])
def test_duration_requires_integer(duration):
    with pytest.raises(ValueError, match="Session duration"):
        _build_provider(duration_seconds=duration)


@pytest.mark.parametrize("token", [None, "", " \t", 7, False, {"secret": SECRET}])
def test_oidc_requires_nonblank_string(token, caplog):
    provider = _build_provider(oidc_token_provider=Mock(get_oidc_token=Mock(return_value=token)))
    client = Mock()
    with pytest.raises(CredentialException) as caught:
        provider._get_new_session_credentials(client)
    client.send.assert_not_called()
    assert_safe(caught.value, caplog)


@pytest.mark.parametrize("stage", ["oidc", "transport", "json", "status", "shape", "constructor"])
def test_safe_failures_through_actual_cache(stage, monkeypatch, caplog, sample_sts_response):
    provider = _build_provider()
    client = client_for(sample_sts_response)
    if stage == "oidc":
        provider.oidc_token_provider.get_oidc_token.side_effect = RuntimeError(SECRET)
    elif stage == "transport":
        client.send.side_effect = RuntimeError(SECRET)
    elif stage == "json":
        client.send.return_value.body = SECRET
    elif stage == "status":
        client.send.return_value = HttpResponse(status_code=403, body=SECRET)
    elif stage == "shape":
        client.send.return_value.body = json.dumps({"secret": SECRET})
    constructor = Mock(return_value=client)
    if stage == "constructor":
        constructor.side_effect = RuntimeError(SECRET)
    monkeypatch.setattr(provider_module, "PamHttpClient", constructor)
    with pytest.raises(IDaaSException) as caught:
        provider.get_credentials()
    assert_safe(caught.value, caplog)


@pytest.mark.parametrize("field", ["accessKeyId", "accessKeySecret", "securityToken"])
@pytest.mark.parametrize("invalid", [None, "", " \t", 7, False, [SECRET]])
def test_sts_requires_nonblank_strings(field, invalid, sample_sts_response, caplog):
    sample_sts_response["cloudAccountRoleAccessCredential"]["alibabaCloudStsToken"][field] = invalid
    with pytest.raises(CredentialException) as caught:
        _build_provider()._get_new_session_credentials(client_for(sample_sts_response))
    assert_safe(caught.value, caplog)


@pytest.mark.parametrize("value", [None, "", "2000-01-01T00:00:00Z", "2099-01-01T00:00:00", SECRET, 7])
def test_expiration_rejected_before_caching(value, sample_sts_response, caplog):
    sample_sts_response["cloudAccountRoleAccessCredential"]["alibabaCloudStsToken"]["expiration"] = value
    provider = _build_provider()
    with pytest.raises(CredentialException) as caught:
        provider._get_new_session_credentials(client_for(sample_sts_response))
    assert provider.expiration is None
    assert_safe(caught.value, caplog)


def test_earliest_deadline_and_cache_reuse(sample_sts_response, monkeypatch):
    earliest = int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp())
    sample_sts_response["cloudAccountRoleAccessCredential"]["accessCredentialExpiresAt"] = earliest
    provider = _build_provider()
    client = client_for(sample_sts_response)
    monkeypatch.setattr(provider_module, "PamHttpClient", Mock(return_value=client))
    first = provider.get_credentials()
    assert isinstance(first, CredentialModel)
    assert first.pam_expires_at.timestamp() == earliest
    assert provider.expiration == first.pam_expires_at
    assert provider.get_credentials() is first
    client.send.assert_called_once()
    client.close.assert_not_called()
    provider.close()
    provider.close()
    client.close.assert_called_once_with()


@pytest.mark.parametrize("expired", [True, False])
def test_public_return_checks_bound_snapshot_not_shared_expiration(expired, sample_sts_response):
    provider = _build_provider()
    credential = provider._get_new_session_credentials(client_for(sample_sts_response)).value
    now = datetime.now(timezone.utc)
    credential.pam_expires_at = now + timedelta(minutes=-1 if expired else 10)
    provider._expiration = now + timedelta(minutes=10 if expired else -1)
    # Simulate a delayed cache return or a concurrent refresh changing the
    # provider's informational expiration. Only this snapshot's deadline counts.
    provider.get_cached_result_supplier()._cached_value = RefreshResult(
        value=credential, stale_time=now + timedelta(hours=1)
    )
    if expired:
        with pytest.raises(CredentialException):
            provider.get_credentials()
    else:
        assert provider.get_credentials() is credential
        oss = IDaaSPamOSSV2CredentialsProvider(provider).get_credentials()
        assert oss.expiration == credential.pam_expires_at


def test_legacy_custom_credential_without_deadline_remains_supported():
    provider = _build_provider()
    provider._cached_result_supplier = Mock(get=Mock(return_value=CredentialModel()))
    assert isinstance(provider.get_credentials(), CredentialModel)


def test_core_refresh_preserves_snapshot(monkeypatch, sample_sts_response):
    provider = _build_provider()
    client = client_for(sample_sts_response)
    monkeypatch.setattr(provider_module, "PamHttpClient", Mock(return_value=client))
    result = provider._refresh_credential()
    assert result.value.pam_expires_at == provider.expiration


def test_real_environment_oidc_file_fallback(tmp_path, monkeypatch, sample_sts_response):
    path = tmp_path / "oidc-token"
    path.write_text("synthetic-file-token", encoding="utf-8")
    monkeypatch.setenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE", str(path))
    monkeypatch.setenv("ALIBABA_CLOUD_ROLE_ARN", "acs:ram::synthetic:role/file")
    provider = provider_module.IDaaSPamAlibabaCloudCredentialsProvider(
        developer_api_endpoint="pam.example.com",
        idaas_instance_id="synthetic-instance",
    )
    client = client_for(sample_sts_response)
    provider._get_new_session_credentials(client)
    assert client.send.call_args.args[0].headers["Authorization"] == ["Bearer synthetic-file-token"]
