"""Tests for IDaaSPamAlibabaCloudCredentialsProvider."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Event
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
import urllib3
from alibabacloud_credentials.models import CredentialModel
from alibabacloud_credentials.provider.refreshable import INT64_MAX
from alibabacloud_credentials.provider.refreshable import RefreshResult as LegacyRefreshResult
from alibabacloud_credentials.utils.auth_constant import OIDC_ROLE_ARN

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import (
    IDaaSPamAlibabaCloudCredentialsProvider,
    PamHttpClient,
)
from cloud_idaas.core import ClientException, ConcurrentOperationException, CredentialException, ServerException
from cloud_idaas.core.cache import CachedResultSupplier, RefreshResult
from cloud_idaas.core.cache.stale_value_behavior import StaleValueBehavior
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


@pytest.mark.parametrize("duration", [None, 900, 3600, 43200])
def test_duration_query(duration, sample_sts_response):
    provider = _build_provider(duration_seconds=duration)
    assert provider.is_async_credential_update_enabled()
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    provider._get_new_session_credentials(client)
    query = parse_qs(urlsplit(client.send.call_args.args[0].url).query)
    assert query["cloudAccountRoleExternalId"] == [provider.role_arn]
    assert query.get("durationSeconds") == (None if duration is None else [str(duration)])


@pytest.mark.parametrize("duration", [899, 43201, True, 900.5, "900"])
def test_invalid_duration(duration):
    with pytest.raises(ValueError, match="Session duration"):
        _build_provider(duration_seconds=duration)


def test_already_expired_pam_response_is_rejected(sample_sts_response):
    provider = _build_provider()
    credential = sample_sts_response["cloudAccountRoleAccessCredential"]
    credential["alibabaCloudStsToken"]["expiration"] = "2000-01-01T00:00:00Z"
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    with pytest.raises(CredentialException, match="expired"):
        with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client):
            provider.get_credentials()
    assert provider.expiration is None


def test_get_credentials_wraps_unexpected_refresh_errors():
    provider = _build_provider()
    client = MagicMock()
    client.send.side_effect = TypeError("test transport failure")
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client):
        with pytest.raises(CredentialException, match="HTTP request failed"):
            provider.get_credentials()


def test_refresh_replaces_http_client_when_timeouts_change(sample_sts_response):
    requests = []

    def send(manager, **kwargs):
        timeout = manager.connection_pool_kw["timeout"]
        requests.append((manager, timeout.connect_timeout, timeout.read_timeout))
        return urllib3.HTTPResponse(status=200, body=json.dumps(sample_sts_response).encode())

    with (
        patch.object(urllib3.PoolManager, "request", autospec=True, side_effect=send),
        patch.object(PamHttpClient, "close", autospec=True, side_effect=PamHttpClient.close) as close,
        _build_provider(connect_timeout=2500, read_timeout=3500) as provider,
    ):
        assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
        previous_client = provider._http_client
        supplier = provider.get_cached_result_supplier()
        provider.connect_timeout, provider.read_timeout = 7000, 8000
        supplier._cached_value = None
        assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
        replacement = provider._http_client
        close.assert_called_once_with(previous_client)

        supplier._cached_value = None
        assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
        assert provider._http_client is replacement
        assert [(connect, read) for _, connect, read in requests] == [(2.5, 3.5), (7.0, 8.0), (7.0, 8.0)]
        assert requests[0][0] is not requests[1][0]
        assert requests[1][0] is requests[2][0]

    assert close.call_count == 2
    assert close.call_args.args == (replacement,)


def test_close_during_background_refresh_does_not_reopen_pam_pools(sample_sts_response, monkeypatch):
    token_refresh_started, release_token = Event(), Event()
    token_provider = MagicMock()

    def get_token():
        if token_provider.get_oidc_token.call_count > 1:
            token_refresh_started.set()
            assert release_token.wait(5)
        return SAMPLE_OIDC_TOKEN

    token_provider.get_oidc_token.side_effect = get_token
    request = MagicMock(return_value=urllib3.HTTPResponse(status=200, body=json.dumps(sample_sts_response).encode()))
    create_client = MagicMock(wraps=PamHttpClient)
    monkeypatch.setattr(urllib3.PoolManager, "request", request)
    monkeypatch.setattr("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", create_client)
    with _build_provider(oidc_token_provider=token_provider) as provider, ThreadPoolExecutor(max_workers=1) as executor:
        supplier = provider.get_cached_result_supplier()
        monkeypatch.setattr(supplier._prefetch_strategy, "_executor", executor)
        assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
        prefetch_time = supplier._cached_value.prefetch_time
        monkeypatch.setattr(supplier, "_clock", lambda: prefetch_time)
        try:
            assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
            assert token_refresh_started.wait(5)
            provider.close()
        finally:
            release_token.set()
        executor.submit(lambda: None).result(timeout=5)

        with pytest.raises(CredentialException) as raised:
            provider.get_credentials()
        assert raised.value.error_code == "CredentialProviderClosed"
        request.assert_called_once()
        create_client.assert_called_once()


def test_get_credentials_wraps_concurrent_refresh_timeout():
    provider = _build_provider()
    received_at = datetime.now(timezone.utc)
    clock = MagicMock(return_value=received_at)
    result = RefreshResult.from_expiration("cached", received_at, received_at + timedelta(seconds=75))
    supplier = CachedResultSupplier(
        lambda: result,
        clock=clock,
        stale_value_behavior=StaleValueBehavior.STRICT,
    )
    assert supplier.get() == "cached"
    clock.return_value = result.stale_time
    supplier._refresh_lock = MagicMock()
    supplier._refresh_lock.acquire.return_value = False

    with patch.object(provider, "get_cached_result_supplier", return_value=supplier):
        with pytest.raises(ConcurrentOperationException, match="Credential refresh timed out") as error:
            provider.get_credentials()

    assert error.value.error_code == "RefreshTimeout"
    assert error.value.__cause__ is error.value.__context__ is None


@pytest.mark.parametrize("seconds", [None, 75, -1])
def test_get_credentials_uses_legacy_subclass_refresh_hook(seconds):
    credential = CredentialModel(access_key_id="subclass-id")
    options = {} if seconds is None else {"stale_time": int(datetime.now(timezone.utc).timestamp()) + seconds}

    class LegacyProvider(IDaaSPamAlibabaCloudCredentialsProvider):
        def _refresh_credentials(self):
            return LegacyRefreshResult(value=credential, **options)

    provider = LegacyProvider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        role_arn="acs:ram::123456:role/test-role",
        oidc_token_provider=MagicMock(),
    )

    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient") as transport:
        if seconds == -1:
            with pytest.raises(CredentialException, match="expired"):
                provider.get_credentials()
        else:
            assert provider.get_credentials() is credential
    transport.assert_not_called()

    if seconds == 75:
        refreshed = provider._refresh_credential()
        assert refreshed.expires_at == datetime.fromtimestamp(options["stale_time"], timezone.utc)
        assert refreshed.prefetch_time < refreshed.stale_time < refreshed.expires_at


def test_legacy_refresh_hook_can_call_super(sample_sts_response):
    class LegacyProvider(IDaaSPamAlibabaCloudCredentialsProvider):
        def _refresh_credentials(self):
            result = super()._refresh_credentials()
            assert isinstance(result, LegacyRefreshResult)
            assert result.stale_time() == int(SAMPLE_EXPIRATION_DATETIME.timestamp())
            return result

    oidc = MagicMock()
    oidc.get_oidc_token.return_value = SAMPLE_OIDC_TOKEN
    provider = LegacyProvider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        role_arn="acs:ram::123456:role/test-role",
        oidc_token_provider=oidc,
    )
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client):
        assert provider.get_credentials().access_key_id == SAMPLE_ACCESS_KEY_ID


@pytest.mark.parametrize("prefetch_offset", [-10, 10])
def test_legacy_refresh_hook_preserves_only_a_future_prefetch_time(prefetch_offset):
    received_at = datetime.now(timezone.utc)
    prefetch_at = int((received_at + timedelta(seconds=prefetch_offset)).timestamp())
    expires_at = int((received_at + timedelta(seconds=75)).timestamp())

    class LegacyProvider(IDaaSPamAlibabaCloudCredentialsProvider):
        def _refresh_credentials(self):
            return LegacyRefreshResult(
                value=CredentialModel(access_key_id="subclass-id"),
                stale_time=expires_at,
                prefetch_time=prefetch_at,
            )

    provider = LegacyProvider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        role_arn="acs:ram::123456:role/test-role",
        oidc_token_provider=MagicMock(),
    )
    result = provider._refresh_credential()
    if prefetch_offset > 0:
        assert result.prefetch_time == datetime.fromtimestamp(prefetch_at, timezone.utc)
    else:
        assert result.prefetch_time > received_at
    assert result.expires_at == datetime.fromtimestamp(expires_at, timezone.utc)
    assert result.prefetch_time < result.stale_time < result.expires_at


@pytest.mark.parametrize("calls_super", [False, True])
def test_legacy_get_new_session_credentials_override(calls_super):
    value = CredentialModel(access_key_id="legacy-id")
    stale_at = int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp())
    legacy = LegacyRefreshResult(value=value, stale_time=stale_at)

    class LegacyProvider(IDaaSPamAlibabaCloudCredentialsProvider):
        def _get_new_session_credentials(self, client):
            return legacy

    class LegacyProviderCallingSuper(LegacyProvider):
        def _refresh_credentials(self):
            result = super()._refresh_credentials()
            assert result is legacy
            return result

    provider_type = LegacyProviderCallingSuper if calls_super else LegacyProvider
    provider = provider_type(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        role_arn="acs:ram::123456:role/test-role",
        oidc_token_provider=MagicMock(),
    )
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient") as transport:
        assert provider.get_credentials() is value
        transport.return_value.send.assert_not_called()


@pytest.mark.parametrize("with_schedule", [False, True])
def test_legacy_super_hook_accepts_core_results_without_expiration(with_schedule):
    value = CredentialModel(access_key_id="subclass-id")
    now = datetime.now(timezone.utc)
    stale_time = now + timedelta(minutes=5) if with_schedule else None
    prefetch_time = now + timedelta(minutes=1) if with_schedule else None

    class Provider(IDaaSPamAlibabaCloudCredentialsProvider):
        def _get_new_session_credentials(self, client):
            return RefreshResult(value, stale_time=stale_time, prefetch_time=prefetch_time)

        def _refresh_credentials(self):
            legacy = super()._refresh_credentials()
            assert legacy.value() is value
            assert legacy.stale_time() == (int(stale_time.timestamp()) if with_schedule else INT64_MAX)
            assert legacy.prefetch_time() == (int(prefetch_time.timestamp()) if with_schedule else INT64_MAX)
            return legacy

    provider = Provider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        role_arn="acs:ram::123456:role/test-role",
        oidc_token_provider=MagicMock(),
    )
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient") as transport:
        assert provider.get_credentials() is value
        transport.return_value.send.assert_not_called()


@pytest.mark.parametrize("decimal_wire_value", [False, True])
def test_envelope_expiry_drives_all_refresh_points(sample_sts_response, decimal_wire_value):
    provider = _build_provider()
    now = datetime.now(timezone.utc)
    earlier = int((now + timedelta(minutes=15)).timestamp())
    sample_sts_response["cloudAccountRoleAccessCredential"]["accessCredentialExpiresAt"] = (
        float(earlier) if decimal_wire_value else earlier
    )
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    result = provider._get_new_session_credentials(client)
    expected = datetime.fromtimestamp(earlier, timezone.utc)
    assert result.expires_at == expected
    assert provider.expiration is None  # A fetch alone has not committed a credential.
    # Both points derive from the envelope even though the vendor timestamp is years away.
    assert abs(result.prefetch_time - (expected - (expected - now) / 3)) < timedelta(seconds=1)
    assert abs(result.stale_time - (expected - (expected - now) / 5)) < timedelta(seconds=1)


class TestCredentialsProviderInit:
    """Tests for __init__ parameter validation and defaults."""

    @pytest.mark.parametrize("endpoint", ["", "   ", None])
    def test_missing_endpoint_rejected(self, endpoint):
        with pytest.raises(ValueError, match="developer_api_endpoint"):
            _build_provider(developer_api_endpoint=endpoint)

    def test_missing_oidc_source_rejected_without_file_fallback(self):
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(CredentialException, match="OIDC token path"):
                IDaaSPamAlibabaCloudCredentialsProvider(
                    developer_api_endpoint="https://pam.example.com",
                    idaas_instance_id="test-instance-id",
                    role_arn="acs:ram::123456:role/test-role",
                )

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

        credential = result.value
        assert credential.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credential.access_key_secret == SAMPLE_ACCESS_KEY_SECRET
        assert credential.security_token == SAMPLE_SECURITY_TOKEN

    def test_refresh_points_precede_expiration(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        result = provider._get_new_session_credentials(mock_client)

        assert result.prefetch_time < result.stale_time < result.expires_at == SAMPLE_EXPIRATION_DATETIME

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
        cache = provider.get_cached_result_supplier()
        cache._value_supplier = lambda: provider._get_new_session_credentials(mock_client)
        provider.get_credentials()
        assert provider.oidc_token == SAMPLE_OIDC_TOKEN

    def test_expiration_updated_after_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(json.dumps(sample_sts_response))

        assert provider.expiration is None
        cache = provider.get_cached_result_supplier()
        cache._value_supplier = lambda: provider._get_new_session_credentials(mock_client)
        provider.get_credentials()
        assert provider.expiration == SAMPLE_EXPIRATION_DATETIME

    def test_close_does_not_raise(self):
        provider = _build_provider()
        provider.close()


def test_plain_text_gateway_error_preserves_metadata_without_body(monkeypatch):
    from cloud_idaas.adapter.alibabacloud.pam._pam_response import PamHttpClient

    provider = _build_provider()
    client = PamHttpClient()
    raw_response = MagicMock(
        status=502,
        headers={"X-Acs-RequestId": "req-text-failure", "Content-Type": "text/plain; charset=utf-8"},
        data=b"synthetic opaque response",
    )
    monkeypatch.setattr(client._http, "request", MagicMock(return_value=raw_response))
    monkeypatch.setattr("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", lambda **_: client)

    with pytest.raises(ServerException) as caught:
        provider.get_credentials()

    error = caught.value
    assert (error.status_code, error.error_code, error.request_id) == (
        502,
        "502",
        "req-text-failure",
    )
    assert "synthetic opaque response" not in str(error)
    assert error.cause is error.__cause__
    assert error.__context__ is None


@pytest.mark.parametrize("status,exception_type", [(403, ClientException), (503, ServerException)])
def test_public_error_preserves_service_diagnostics(status, exception_type, monkeypatch):
    from cloud_idaas.adapter.alibabacloud.pam._pam_response import PamHttpClient
    _retry_hint = pytest.importorskip("cloud_idaas.core.http._retry_hint")

    monkeypatch.setattr(_retry_hint.time, "monotonic", lambda: 100.0)

    provider = _build_provider()
    client = PamHttpClient()
    raw_response = MagicMock(
        status=status,
        headers={"X-Acs-RequestId": "req-role-failure", "Retry-After": "120"},
        data=json.dumps(
            {
                "errorCode": "RoleUnavailable",
                "errorDescription": "Cloud role temporarily unavailable, tmpSecretKey=offline-example",
            }
        ).encode(),
    )
    monkeypatch.setattr(client._http, "request", MagicMock(return_value=raw_response))
    monkeypatch.setattr("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", lambda **_: client)
    with pytest.raises(exception_type) as caught:
        provider.get_credentials()
    error = caught.value
    if status == 503:
        assert error._retry_hint.not_before == 220
        assert error._cooling_down.until == 160
    else:
        assert not hasattr(error, "_retry_hint")
    assert (error.status_code, error.error_code, error.request_id) == (
        status,
        "RoleUnavailable",
        "req-role-failure",
    )
    assert "Cloud role temporarily unavailable" in error.error_message
    assert "offline-example" not in error.error_message
    assert error.cause is error.__cause__
    assert error.__context__ is None


@pytest.mark.parametrize(
    "field, value, code, message",
    [
        ("expiration", "invalid", "InvalidExpiration", "Invalid STS expiration"),
        ("expiration", "2000-01-01T00:00:00Z", "ExpiredCredential", "PAM returned an expired credential"),
        ("expiredTime", 946684800, "ExpiredCredential", "PAM returned an expired credential"),
        ("accessCredentialExpiresAt", 946684800, "ExpiredCredential", "PAM returned an expired credential"),
        ("accessCredentialExpiresAt", "invalid", "InvalidExpiration", "Invalid STS expiration"),
    ],
)
def test_upstream_expiration_keeps_body_request_id_and_omits_response(field, value, code, message, sample_sts_response):
    provider = _build_provider()
    client = MagicMock()
    sample_sts_response["requestId"] = "req-invalid-credential"
    credential = sample_sts_response["cloudAccountRoleAccessCredential"]
    vendor_sts = next(value for value in credential.values() if isinstance(value, dict))
    if field == "accessCredentialExpiresAt":
        credential[field] = value
    else:
        vendor_sts[field] = value
    vendor_sts["extra"] = "offline-private-response"
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client):
        with provider, pytest.raises(CredentialException, match=message) as caught:
            provider.get_credentials()
    error = caught.value
    assert (error.status_code, error.error_code, error.request_id) == (
        200,
        code,
        "req-invalid-credential",
    )
    assert "offline-private-response" not in str(error)


def test_upstream_expiration_accepts_legacy_core_validation_failure(sample_sts_response):
    sample_sts_response["requestId"] = "req-legacy-core"
    credential = sample_sts_response["cloudAccountRoleAccessCredential"]
    credential["alibabaCloudStsToken"]["expiration"] = "2000-01-01T00:00:00Z"
    client = MagicMock()
    client.send.return_value = _make_http_response(json.dumps(sample_sts_response))
    legacy_error = CredentialException(error_message="Cloud credential has an invalid or expired deadline")
    with (
        patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client),
        patch(
            "cloud_idaas.adapter.alibabacloud.pam.credentials_provider.CloudCredentialUtil.validate_credential",
            side_effect=legacy_error,
        ),
        _build_provider() as provider,
        pytest.raises(CredentialException, match="Invalid STS expiration") as caught,
    ):
        provider.get_credentials()
    assert (caught.value.error_code, caught.value.status_code, caught.value.request_id) == (
        "InvalidExpiration",
        200,
        "req-legacy-core",
    )


def test_expired_local_cache_keeps_the_expired_upstream_sts_failure(sample_sts_response, monkeypatch):
    valid = _make_http_response(json.dumps(sample_sts_response))
    credential = sample_sts_response["cloudAccountRoleAccessCredential"]
    credential["alibabaCloudStsToken"]["expiration"] = "2000-01-01T00:00:00Z"
    sample_sts_response["requestId"] = "req-expired-upstream"
    expired = _make_http_response(json.dumps(sample_sts_response))
    client = MagicMock()
    client.send.side_effect = [valid, expired]
    with patch("cloud_idaas.adapter.alibabacloud.pam.credentials_provider.PamHttpClient", return_value=client):
        with _build_provider() as provider:
            assert provider.get_credentials().security_token == SAMPLE_SECURITY_TOKEN
            cache = provider.get_cached_result_supplier()
            deadline = cache._cached_value.expires_at
            monkeypatch.setattr(cache, "_clock", lambda: deadline)
            with pytest.raises(CredentialException, match="Cached credential has expired") as caught:
                provider.get_credentials()
    error = caught.value
    assert (error.error_code, error.status_code, error.request_id) == ("ExpiredCredential", 200, "req-expired-upstream")
    assert isinstance(error.cause, CredentialException)
    assert error.cause.error_code == "ExpiredCredential"
    assert error.cause.error_message == "PAM returned an expired credential"


def test_factory_accepts_explicit_config_and_strict_refresh(monkeypatch):
    from cloud_idaas.adapter.alibabacloud.pam.credential_factory import IDaaSPamAklessCredentialFactory
    from cloud_idaas.core import IDaaSCredentialProviderFactory
    from cloud_idaas.core.cache import StaleValueBehavior

    factory_reads = MagicMock(side_effect=AssertionError("unexpected use of global configuration"))
    for getter in ("get_developer_api_endpoint", "get_idaas_instance_id", "get_idaas_credential_provider"):
        monkeypatch.setattr(IDaaSCredentialProviderFactory, getter, factory_reads)
    source = MagicMock()
    create = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider
    with pytest.raises(ValueError, match="HTTPS"):
        create(
            "role",
            developer_api_endpoint="http://pam.example.com",
            idaas_instance_id="test-instance",
            oidc_token_provider=source,
        )
    provider = create(
        "role",
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance",
        oidc_token_provider=source,
        stale_value_behavior=StaleValueBehavior.STRICT,
    )
    supplier = provider.get_cached_result_supplier()
    assert supplier._stale_value_behavior is StaleValueBehavior.STRICT
    assert supplier._share_refresh
    factory_reads.assert_not_called()
    source.get_oidc_token.assert_not_called()
