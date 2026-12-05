"""Tests for IDaaSPamAklessCredentialFactory."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import urllib3

from cloud_idaas.adapter.alibabacloud.pam.credential_factory import (
    IDaaSPamAklessCredentialFactory,
)
from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import (
    IDaaSPamAlibabaCloudCredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.oss_v1_credentials_provider import (
    IDaaSPamOSSV1CredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import (
    IDaaSPamOSSV2CredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.sls_credentials_provider import (
    IDaaSPamSLSCredentialsProvider,
)
from cloud_idaas.core import (
    AuthenticationIdentityEnum,
    ConfigException,
    ErrorCode,
    HttpConfiguration,
    IDaaSClientConfig,
    IDaaSCredentialProviderFactory,
    IdentityAuthenticationConfiguration,
    TokenAuthnMethod,
)
from cloud_idaas.core.exceptions import CredentialException
from cloud_idaas.core.http.default_http_client import HttpClientFactory

FACTORY_MODULE = "cloud_idaas.adapter.alibabacloud.pam.credential_factory"


def _patch_factory_dependencies():
    """Patch IDaaSCredentialProviderFactory static methods used by the factory."""
    oidc_token_provider = MagicMock()
    oidc_token_provider.get_oidc_token.return_value = "offline-token"
    return [
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_credential_provider",
            return_value=oidc_token_provider,
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_developer_api_endpoint",
            return_value="https://pam.example.com",
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_instance_id",
            return_value="test-instance-id",
        ),
        patch(f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_http_config", return_value=None),
    ]


@pytest.fixture
def pam_factory_arguments(monkeypatch):
    IDaaSCredentialProviderFactory.reset()
    HttpClientFactory.reset()
    monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "false")
    monkeypatch.setenv("PAM_TIMEOUT_TEST_SECRET", "offline-placeholder")
    oidc_token_provider = MagicMock()
    oidc_token_provider.get_oidc_token.return_value = "offline-token"
    yield {
        "role_arn": "acs:ram::123456:role/test-role",
        "developer_api_endpoint": "https://pam-explicit.example.invalid",
        "idaas_instance_id": "explicit-instance",
        "oidc_token_provider": oidc_token_provider,
        "async_credential_update_enabled": False,
    }
    IDaaSCredentialProviderFactory.reset()
    HttpClientFactory.reset()


def _initialize_core_for_pam(oidc_token_provider, http_config):
    config = IDaaSClientConfig()
    config.scope = "api|read"
    config.idaas_instance_id = "configured-instance"
    config.client_id = "test-client"
    config.issuer = "https://example.invalid"
    config.token_endpoint = "https://example.invalid/token"
    config.developer_api_endpoint = "https://pam-core.example.invalid"
    config.http_configuration = http_config
    auth = IdentityAuthenticationConfiguration()
    auth.identity_type = AuthenticationIdentityEnum.CLIENT
    auth.authn_method = TokenAuthnMethod.CLIENT_SECRET_BASIC
    auth.client_secret_env_var_name = "PAM_TIMEOUT_TEST_SECRET"
    config.authn_configuration = auth
    with patch.object(IDaaSCredentialProviderFactory, "_create_credential_provider", return_value=oidc_token_provider):
        IDaaSCredentialProviderFactory.init_with_config(config)


def test_factory_can_select_foreground_prefetch():
    patches = _patch_factory_dependencies()
    for patcher in patches:
        patcher.start()
    try:
        provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
            "role",
            duration_seconds=3600,
            async_credential_update_enabled=False,
        )
        assert not provider.is_async_credential_update_enabled()
    finally:
        for patcher in patches:
            patcher.stop()


@pytest.mark.parametrize(
    "create_wrapper",
    [
        IDaaSPamAklessCredentialFactory.get_oss_v1_credential_provider,
        IDaaSPamAklessCredentialFactory.get_oss_v2_credential_provider,
        IDaaSPamAklessCredentialFactory.get_sls_credential_provider,
    ],
)
def test_factory_wrappers_close_the_underlying_provider(create_wrapper):
    oidc_token_provider = MagicMock()
    wrapper = create_wrapper(
        role_arn="acs:ram::123456:role/test-role",
        developer_api_endpoint="https://pam.example.invalid",
        idaas_instance_id="test-instance",
        oidc_token_provider=oidc_token_provider,
    )
    wrapper.close()
    wrapper.close()

    with pytest.raises(CredentialException) as raised:
        wrapper.get_credentials()
    assert raised.value.error_code == "CredentialProviderClosed"
    oidc_token_provider.get_oidc_token.assert_not_called()


class TestCredentialFactory:
    """Tests for factory method return types."""

    @pytest.mark.parametrize(
        ("core_state", "omitted_arguments", "expected_timeouts"),
        [
            pytest.param("configured", (), (2.0, 3.0), id="all-explicit"),
            pytest.param("configured", ("developer_api_endpoint",), (2.0, 3.0), id="endpoint-from-core"),
            pytest.param("configured", ("idaas_instance_id",), (2.0, 3.0), id="instance-from-core"),
            pytest.param("configured", ("oidc_token_provider",), (2.0, 3.0), id="token-provider-from-core"),
            pytest.param(
                "configured",
                ("developer_api_endpoint", "idaas_instance_id", "oidc_token_provider"),
                (2.0, 3.0),
                id="all-from-core",
            ),
            pytest.param("defaults", (), (5.0, 10.0), id="core-uses-default-timeouts"),
            pytest.param("uninitialized", (), (5.0, 10.0), id="standalone"),
        ],
    )
    def test_factory_applies_timeouts_to_pam_request(
        self, core_state, omitted_arguments, expected_timeouts, pam_factory_arguments, monkeypatch
    ):
        if core_state != "uninitialized":
            http_config = HttpConfiguration()
            if core_state == "configured":
                http_config.connect_timeout = 2000
                http_config.read_timeout = 3000
            _initialize_core_for_pam(pam_factory_arguments["oidc_token_provider"], http_config)
        for argument in omitted_arguments:
            del pam_factory_arguments[argument]
        expiration = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        observed_timeouts = []

        def send(pool, **kwargs):
            assert kwargs["method"] == "GET"
            timeout = pool.connection_pool_kw["timeout"]
            observed_timeouts.append((timeout.connect_timeout, timeout.read_timeout))
            token = {
                "accessKeyId": "offline-access-key",
                "accessKeySecret": "offline-secret",
                "securityToken": "offline-sts",
                "expiration": expiration,
            }
            body = {"cloudAccountRoleAccessCredential": {"alibabaCloudStsToken": token}}
            return urllib3.HTTPResponse(status=200, body=json.dumps(body).encode())

        monkeypatch.setattr(urllib3.PoolManager, "request", send)
        provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(**pam_factory_arguments)
        try:
            assert provider.get_credentials().security_token == "offline-sts"
        finally:
            provider.close()
        assert observed_timeouts == [expected_timeouts]

    @pytest.mark.parametrize("missing_argument", ["developer_api_endpoint", "idaas_instance_id", "oidc_token_provider"])
    def test_factory_requires_core_when_pam_arguments_are_missing(self, pam_factory_arguments, missing_argument):
        del pam_factory_arguments[missing_argument]
        with patch.object(urllib3.PoolManager, "request") as send:
            with pytest.raises(ConfigException) as raised:
                IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(**pam_factory_arguments)
            send.assert_not_called()
        assert raised.value.error_code == ErrorCode.IDAAS_CREDENTIAL_PROVIDER_FACTORY_NOT_INIT

    def test_factory_propagates_other_http_configuration_errors(self, pam_factory_arguments):
        error = ConfigException("AmbiguousPluginContext", "Use the plugin configuration snapshot")
        with patch.object(IDaaSCredentialProviderFactory, "get_http_config", side_effect=error):
            with pytest.raises(ConfigException) as raised:
                IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(**pam_factory_arguments)
        assert raised.value is error

    def test_get_alibaba_cloud_credentials_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamAlibabaCloudCredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_oss_v1_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_oss_v1_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamOSSV1CredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_oss_v2_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_oss_v2_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamOSSV2CredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_sls_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_sls_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamSLSCredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()


def test_general_adapter_imports_without_optional_service_sdks():
    import subprocess
    import sys

    script = """
from importlib.abc import MetaPathFinder
import sys

class WithoutServiceSDKs(MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname.split(".")[0] in {"oss2", "alibabacloud_oss_v2", "aliyun"}:
            raise ModuleNotFoundError(fullname)

sys.meta_path.insert(0, WithoutServiceSDKs())
from cloud_idaas.adapter.alibabacloud import IDaaSPamAlibabaCloudCredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=10)
