"""Tests for IDaaSPamAlibabaCloudCredentialsProvider."""

import json
import os
from unittest.mock import MagicMock, patch

import pytest
from alibabacloud_credentials.utils.auth_constant import OIDC_ROLE_ARN

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import (
    IDaaSPamAlibabaCloudCredentialsProvider,
)
from cloud_idaas.core import CredentialException
from cloud_idaas.core.http.http_response import HttpResponse
from tests.conftest import (
    SAMPLE_ACCESS_KEY_ID,
    SAMPLE_ACCESS_KEY_SECRET,
    SAMPLE_EXPIRATION_DATETIME,
    SAMPLE_EXPIRATION_STR,
    SAMPLE_OIDC_TOKEN,
    SAMPLE_SECURITY_TOKEN,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_provider(
    *,
    oidc_token_provider=None,
    developer_api_endpoint="https://pam.example.com",
    idaas_instance_id="test-instance-id",
    role_arn="acs:ram::123456:role/test-role",
    duration_seconds=None,
    connect_timeout=None,
    read_timeout=None,
):
    """Create a provider with sensible defaults for testing."""
    if oidc_token_provider is None:
        oidc_token_provider = MagicMock()
        oidc_token_provider.get_oidc_token.return_value = SAMPLE_OIDC_TOKEN
    return IDaaSPamAlibabaCloudCredentialsProvider(
        developer_api_endpoint=developer_api_endpoint,
        idaas_instance_id=idaas_instance_id,
        role_arn=role_arn,
        oidc_token_provider=oidc_token_provider,
        duration_seconds=duration_seconds,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
    )


def _make_http_response(body: str) -> HttpResponse:
    """Create an HttpResponse with the given body."""
    return HttpResponse(status_code=200, body=body)


# ===========================================================================
# __init__ parameter validation tests
# ===========================================================================


class TestCredentialsProviderInit:
    """Tests for __init__ parameter validation and defaults."""

    def test_duration_seconds_below_minimum_raises_value_error(self):
        with pytest.raises(ValueError, match="Session duration"):
            _build_provider(duration_seconds=899)

    def test_duration_seconds_at_minimum_is_accepted(self):
        provider = _build_provider(duration_seconds=900)
        assert provider.duration_seconds == 900

    def test_default_duration_seconds_is_3600(self):
        provider = _build_provider()
        assert provider.duration_seconds == 3600

    def test_custom_duration_seconds(self):
        provider = _build_provider(duration_seconds=7200)
        assert provider.duration_seconds == 7200

    def test_empty_role_arn_without_env_raises_value_error(self):
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ValueError, match="RoleArn"):
                _build_provider(role_arn="")

    def test_role_arn_falls_back_to_environment_variable(self):
        with patch.dict(os.environ, {"ALIBABA_CLOUD_ROLE_ARN": "acs:ram::env-role"}):
            provider = _build_provider(role_arn=None)
            assert provider.role_arn == "acs:ram::env-role"

    def test_explicit_role_arn_takes_precedence(self):
        with patch.dict(os.environ, {"ALIBABA_CLOUD_ROLE_ARN": "acs:ram::env-role"}):
            provider = _build_provider(role_arn="acs:ram::explicit-role")
            assert provider.role_arn == "acs:ram::explicit-role"

    def test_empty_instance_id_raises_value_error(self):
        with pytest.raises(ValueError, match="Instance Id"):
            _build_provider(idaas_instance_id="")

    def test_default_connect_timeout(self):
        provider = _build_provider()
        assert provider.connect_timeout == 5000

    def test_default_read_timeout(self):
        provider = _build_provider()
        assert provider.read_timeout == 10000

    def test_custom_timeouts(self):
        provider = _build_provider(connect_timeout=3000, read_timeout=6000)
        assert provider.connect_timeout == 3000
        assert provider.read_timeout == 6000

    @patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.FileOidcTokenProvider")
    def test_oidc_token_provider_falls_back_to_file_provider(self, mock_file_provider_cls):
        with patch.dict(os.environ, {"ALIBABA_CLOUD_OIDC_TOKEN_FILE": "/tmp/token"}):
            IDaaSPamAlibabaCloudCredentialsProvider(
                developer_api_endpoint="https://pam.example.com",
                idaas_instance_id="test-instance-id",
                role_arn="acs:ram::123456:role/test-role",
            )
            mock_file_provider_cls.assert_called_once_with("/tmp/token")

    def test_developer_api_path_contains_instance_id(self):
        provider = _build_provider(idaas_instance_id="my-instance")
        assert "my-instance" in provider.developer_api_path


# ===========================================================================
# _get_new_session_credentials success path tests
# ===========================================================================


class TestCredentialsProviderSuccessPath:
    """Tests for successful STS credential retrieval."""

    def test_successful_credential_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        result = provider._get_new_session_credentials(mock_client)

        credential = result.value()
        assert credential.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credential.access_key_secret == SAMPLE_ACCESS_KEY_SECRET
        assert credential.security_token == SAMPLE_SECURITY_TOKEN

    def test_stale_time_matches_expiration_timestamp(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        result = provider._get_new_session_credentials(mock_client)

        expected_timestamp = int(SAMPLE_EXPIRATION_DATETIME.timestamp())
        assert result.stale_time() == expected_timestamp

    def test_oidc_token_is_sent_in_authorization_header(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        provider._get_new_session_credentials(mock_client)

        sent_request = mock_client.send.call_args[0][0]
        auth_header = sent_request.headers.get("Authorization", [""])[0]
        assert SAMPLE_OIDC_TOKEN in auth_header
        assert auth_header.startswith("Bearer ")

    def test_request_url_contains_instance_id_and_role_arn(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(
            oidc_token_provider=mock_oidc_token_provider,
            idaas_instance_id="inst-123",
            role_arn="acs:ram::456:role/my-role",
        )
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        provider._get_new_session_credentials(mock_client)

        sent_request = mock_client.send.call_args[0][0]
        assert "inst-123" in sent_request.url


# ===========================================================================
# _get_new_session_credentials error path tests
# ===========================================================================


class TestCredentialsProviderErrorPaths:
    """Tests for error handling in credential retrieval."""

    def test_non_json_response_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response("not-valid-json")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_top_level_key_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps({"someOtherKey": {}}))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_sts_token_key_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {"cloudAccountRoleAccessCredential": {"otherField": "value"}}
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_access_key_id_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "alibabaCloudStsToken": {
                    "accessKeySecret": "secret",
                    "securityToken": "token",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_access_key_secret_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "alibabaCloudStsToken": {
                    "accessKeyId": "key-id",
                    "securityToken": "token",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_security_token_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "alibabaCloudStsToken": {
                    "accessKeyId": "key-id",
                    "accessKeySecret": "secret",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_empty_response_body_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response("")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_null_response_map_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response("null")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)


# ===========================================================================
# Provider properties tests
# ===========================================================================


class TestCredentialsProviderProperties:
    """Tests for provider property accessors."""

    def test_provider_name_returns_oidc_role_arn(self):
        provider = _build_provider()
        assert provider.provider_name == OIDC_ROLE_ARN

    def test_oidc_token_updated_after_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        assert provider.oidc_token is None
        provider._get_new_session_credentials(mock_client)
        assert provider.oidc_token == SAMPLE_OIDC_TOKEN

    def test_expiration_updated_after_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        assert provider.expiration is None
        provider._get_new_session_credentials(mock_client)
        assert provider.expiration == SAMPLE_EXPIRATION_DATETIME

    def test_close_does_not_raise(self):
        provider = _build_provider()
        provider.close()
