"""IDaaS PAM Alibaba Cloud credentials provider.

Obtains Alibaba Cloud STS temporary credentials from the PAM Developer API
using an OIDC Token, with automatic caching and expiration-based refresh.
"""

import os
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Optional, Union

from alibabacloud_credentials.models import CredentialModel

from cloud_idaas.adapter.alibabacloud.domain.constants import (
    ALIBABA_CLOUD_STS_TOKEN,
    CLOUD_ACCOUNT_ROLE_DURATION_SECONDS,
    CLOUD_ACCOUNT_ROLE_EXTERNAL_ID,
    OBTAIN_ACCESS_CREDENTIAL_PATH,
    PAM_ACCESS_KEY_ID,
    PAM_ACCESS_KEY_SECRET,
    PAM_EXPIRATION,
    PAM_SECURITY_TOKEN,
)
from cloud_idaas.adapter.alibabacloud.pam._pam_response import (
    PamHttpClient,
    get_cached_credential,
    https_endpoint,
    invalid_response,
    read_sts,
)
from cloud_idaas.core import (
    CredentialException,
    HttpConstants,
)
from cloud_idaas.core.cache import RefreshResult, StaleValueBehavior
from cloud_idaas.core.http.http_client import HttpClient
from cloud_idaas.core.http.http_method import HttpMethod
from cloud_idaas.core.http.http_request import HttpRequest
from cloud_idaas.core.implementation.abstract_refreshed_credential_provider import AbstractRefreshedCredentialProvider
from cloud_idaas.core.implementation.authentication.oidc.file_oidc_token_provider import FileOidcTokenProvider
from cloud_idaas.core.provider.oidc_token_provider import OidcTokenProvider
from cloud_idaas.core.util.request_util import RequestUtil

if TYPE_CHECKING:
    from alibabacloud_credentials.provider.refreshable import RefreshResult as LegacyRefreshResult
else:
    LegacyRefreshResult = Any

OIDC_ROLE_ARN = "oidc_role_arn"
_ENVIRONMENT_ROLE_ARN_KEY = "ALIBABA_CLOUD_ROLE_ARN"
_ENVIRONMENT_OIDC_TOKEN_FILE_KEY = "ALIBABA_CLOUD_OIDC_TOKEN_FILE"


class _PamCredentialModel(CredentialModel):
    """An Alibaba Cloud credential with the hard deadline of its STS snapshot."""

    def __init__(self, expires_at: datetime, **fields):
        super().__init__(**fields)
        self.pam_expires_at = expires_at


class IDaaSPamAlibabaCloudCredentialsProvider(AbstractRefreshedCredentialProvider[CredentialModel]):
    """IDaaS PAM Alibaba Cloud credentials provider.

    Requests STS temporary credentials from the PAM Developer API using an
    OIDC Token, with automatic caching and expiration-based refresh.

    Args:
        developer_api_endpoint: PAM Developer API endpoint.
        idaas_instance_id: IDaaS instance ID.
        role_arn: ARN of the role to assume. Falls back to the
            ``ALIBABA_CLOUD_ROLE_ARN`` environment variable when not provided.
        oidc_token_provider: OIDC Token provider. Falls back to
            ``FileOidcTokenProvider`` when not provided.
        duration_seconds: Optional requested lifetime (900 to 43200 seconds). Omit to use the server default.
        connect_timeout: Connection timeout in milliseconds. Defaults to 5000.
        read_timeout: Read timeout in milliseconds. Defaults to 10000.
        async_credential_update_enabled: Run prefetch in the background (defaults to True).

    Attributes:
        duration_seconds: Requested duration, with a legacy readback of 3600 when omitted.
        role_arn: ARN of the role to assume.
        oidc_token_provider: OIDC Token provider instance.
        connect_timeout: Connection timeout in milliseconds.
        read_timeout: Read timeout in milliseconds.
        idaas_instance_id: IDaaS instance ID.
        developer_api_endpoint: PAM Developer API endpoint.
        developer_api_path: PAM Developer API path.

    Raises:
        ValueError: If parameter validation fails.
    """

    def __init__(
        self,
        *,
        developer_api_endpoint: str,
        idaas_instance_id: str,
        role_arn: Optional[str] = None,
        oidc_token_provider: Optional[OidcTokenProvider] = None,
        duration_seconds: Optional[int] = None,
        connect_timeout: Optional[int] = None,
        read_timeout: Optional[int] = None,
        async_credential_update_enabled: bool = True,
        stale_value_behavior: StaleValueBehavior = StaleValueBehavior.LENIENT,
    ) -> None:
        self._duration_seconds: Optional[int] = None
        if duration_seconds is not None:
            self.duration_seconds = duration_seconds

        self.role_arn: str = role_arn if role_arn else os.environ.get(_ENVIRONMENT_ROLE_ARN_KEY, "")
        if not self.role_arn:
            raise ValueError("RoleArn or environment variable ALIBABA_CLOUD_ROLE_ARN cannot be empty.")

        if oidc_token_provider is not None:
            self.oidc_token_provider: OidcTokenProvider = oidc_token_provider
        else:
            oidc_token_file = os.environ.get(_ENVIRONMENT_OIDC_TOKEN_FILE_KEY)
            self.oidc_token_provider = FileOidcTokenProvider(oidc_token_file)

        self.connect_timeout: int = connect_timeout if connect_timeout is not None else 5000
        self.read_timeout: int = read_timeout if read_timeout is not None else 10000

        if not isinstance(idaas_instance_id, str) or not idaas_instance_id.strip():
            raise ValueError("idaas Instance Id cannot be empty.")
        self.idaas_instance_id: str = idaas_instance_id

        https_endpoint(developer_api_endpoint)
        self.developer_api_endpoint: str = developer_api_endpoint
        self.developer_api_path: str = OBTAIN_ACCESS_CREDENTIAL_PATH % self.idaas_instance_id

        self._oidc_token: Optional[str] = None
        self._expiration: Optional[datetime] = None

        super().__init__(
            async_credential_update_enabled=async_credential_update_enabled,
            stale_value_behavior=stale_value_behavior,
            share_refresh=True,
        )

    @property
    def duration_seconds(self) -> int:
        """Return the requested duration, or 3600 for compatibility when no duration was requested.

        Passing the readback value into a setter or factory explicitly requests 3600 seconds
        when no value was configured. Read ``expiration`` for the last credential deadline.
        """
        return self._duration_seconds if self._duration_seconds is not None else 3600

    @duration_seconds.setter
    def duration_seconds(self, seconds: int) -> None:
        if not isinstance(seconds, int) or not 900 <= seconds <= 43200:
            raise ValueError("Session duration must be an integer between 900 and 43200 seconds.")
        self._duration_seconds = seconds

    @property
    def oidc_token(self) -> Optional[str]:
        """The most recently used OIDC Token."""
        return self._oidc_token

    @property
    def expiration(self) -> Optional[datetime]:
        """Expiration from the last PAM response accepted by this provider (UTC).

        Background refresh can update this before an earlier cached credential
        is replaced. SDK adapters use the expiration on the returned snapshot
        when it is available.
        """
        return self._expiration

    @property
    def provider_name(self) -> str:
        """Credentials provider name."""
        return OIDC_ROLE_ARN

    def get_credentials(self) -> CredentialModel:
        """Get credentials.

        Returns the cached credentials if they have not expired; otherwise
        triggers an automatic refresh.

        Returns:
            Alibaba Cloud credential model.

        Raises:
            CredentialException: If credential retrieval fails.
        """
        return get_cached_credential(self.get_cached_result_supplier())

    def _refresh_credential(self) -> RefreshResult[CredentialModel]:
        if type(self)._refresh_credentials is IDaaSPamAlibabaCloudCredentialsProvider._refresh_credentials:
            refreshed = self._refresh_from_pam()
        else:
            refreshed = self._refresh_credentials()

        if isinstance(refreshed, RefreshResult):
            return refreshed

        # Import the vendor provider only when adapting an existing refresh hook.
        from alibabacloud_credentials.provider.refreshable import INT64_MAX

        credential = refreshed.value()
        stale_at = refreshed.stale_time()
        prefetch_at = refreshed.prefetch_time()
        now = datetime.now(timezone.utc)
        prefetch_time = None
        if prefetch_at != INT64_MAX:
            legacy_prefetch = datetime.fromtimestamp(prefetch_at, tz=timezone.utc)
            if legacy_prefetch > now:
                prefetch_time = legacy_prefetch
        expires_at = credential.pam_expires_at if isinstance(credential, _PamCredentialModel) else None
        if stale_at != INT64_MAX:
            legacy_deadline = datetime.fromtimestamp(stale_at, tz=timezone.utc)
            expires_at = legacy_deadline if expires_at is None else min(expires_at, legacy_deadline)
        if expires_at is None:
            return RefreshResult(credential, prefetch_time=prefetch_time)

        if expires_at <= now:
            raise CredentialException(error_message="Refresh hook returned an expired credential")
        result = RefreshResult.from_expiration(credential, now, expires_at)
        if prefetch_time is not None and prefetch_time < result.stale_time:
            return RefreshResult(credential, result.stale_time, prefetch_time, expires_at=expires_at)
        return result

    def _refresh_credentials(self) -> "LegacyRefreshResult":
        """Preserve the refresh hook and result type used by existing subclasses."""
        from alibabacloud_credentials.provider.refreshable import INT64_MAX
        from alibabacloud_credentials.provider.refreshable import RefreshResult as LegacyRefreshResult

        result = self._refresh_from_pam()
        if isinstance(result, LegacyRefreshResult):
            return result
        stale_time = result.expires_at or result.stale_time
        prefetch_time = result.prefetch_time if result.expires_at is None else None
        return LegacyRefreshResult(
            value=result.value,
            stale_time=INT64_MAX if stale_time is None else int(stale_time.timestamp()),
            prefetch_time=INT64_MAX if prefetch_time is None else int(prefetch_time.timestamp()),
        )

    def _refresh_from_pam(self) -> "Union[RefreshResult[CredentialModel], LegacyRefreshResult]":
        """Refresh credentials.

        Sends an HTTP request to the PAM Developer API to obtain new STS
        temporary credentials.

        Returns:
            Refresh result containing the credentials and expiration time.

        Raises:
            CredentialException: If the request or response parsing fails.
        """
        client = PamHttpClient(
            connect_timeout=self.connect_timeout,
            read_timeout=self.read_timeout,
        )
        return self._get_new_session_credentials(client)

    def _get_new_session_credentials(self, client: HttpClient) -> RefreshResult[CredentialModel]:
        """Obtain new STS temporary credentials from the PAM Developer API.

        Args:
            client: HTTP client instance.

        Returns:
            Refresh result containing the credentials and expiration time.

        Raises:
            CredentialException: If the request or response parsing fails.
        """
        endpoint = https_endpoint(self.developer_api_endpoint)
        token = self.oidc_token_provider.get_oidc_token()
        if not isinstance(token, str) or not token.strip() or not token.isprintable():
            raise CredentialException("InvalidTokenResponse", "Credential provider did not return a valid Bearer token")
        self._oidc_token = token

        queries = {CLOUD_ACCOUNT_ROLE_EXTERNAL_ID: self.role_arn}
        if self._duration_seconds is not None:
            queries[CLOUD_ACCOUNT_ROLE_DURATION_SECONDS] = str(self._duration_seconds)

        url = RequestUtil.compose_url(endpoint, self.developer_api_path, queries, "https")

        headers = {
            HttpConstants.AUTHORIZATION_HEADER: [f"{HttpConstants.BEARER}{HttpConstants.SPACE}{token}"],
        }

        http_request = HttpRequest.builder().http_method(HttpMethod.GET).url(url).headers(headers).build()

        response = client.send(http_request)
        data, access_credential, sts_token = read_sts(
            response, token, ALIBABA_CLOUD_STS_TOKEN,
            (PAM_ACCESS_KEY_ID, PAM_ACCESS_KEY_SECRET, PAM_SECURITY_TOKEN, PAM_EXPIRATION),
        )
        try:
            expiration_datetime = RequestUtil.get_pam_sts_expiration(sts_token[PAM_EXPIRATION], access_credential)
        except (CredentialException, TypeError, ValueError, OverflowError):
            expiration_datetime = None
        if expiration_datetime is None:
            raise invalid_response(response, "Invalid STS expiration", token, data, code="InvalidExpiration")

        credential = _PamCredentialModel(
            expiration_datetime,
            access_key_id=sts_token[PAM_ACCESS_KEY_ID],
            access_key_secret=sts_token[PAM_ACCESS_KEY_SECRET],
            security_token=sts_token[PAM_SECURITY_TOKEN],
            type=OIDC_ROLE_ARN,
            provider_name=self.provider_name,
        )

        now = datetime.now(timezone.utc)
        if expiration_datetime <= now:
            raise invalid_response(
                response, "PAM returned an expired credential", token, data, code="ExpiredCredential",
            )
        result = RefreshResult.from_expiration(credential, now, expiration_datetime)
        self._expiration = expiration_datetime
        return result
