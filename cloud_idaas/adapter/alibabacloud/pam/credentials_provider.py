"""IDaaS PAM Alibaba Cloud credentials provider.

Obtains Alibaba Cloud STS temporary credentials from the PAM Developer API
using an OIDC Token, with automatic caching and expiration-based refresh.
"""

import json
import os
from datetime import datetime
from typing import Optional
from urllib.parse import urlparse

from alibabacloud_credentials.models import CredentialModel
from alibabacloud_credentials.provider.refreshable import RefreshCachedSupplier, RefreshResult
from alibabacloud_credentials.utils.auth_constant import OIDC_ROLE_ARN

from cloud_idaas.adapter.alibabacloud.domain.constants import (
    ALIBABA_CLOUD_STS_TOKEN,
    CLOUD_ACCOUNT_ROLE_ACCESS_CREDENTIAL,
    CLOUD_ACCOUNT_ROLE_EXTERNAL_ID,
    OBTAIN_ACCESS_CREDENTIAL_PATH,
    PAM_ACCESS_KEY_ID,
    PAM_ACCESS_KEY_SECRET,
    PAM_EXPIRATION,
    PAM_SECURITY_TOKEN,
)
from cloud_idaas.core import CredentialException, HttpConstants
from cloud_idaas.core.http.default_http_client import DefaultHttpClient
from cloud_idaas.core.http.http_client import HttpClient
from cloud_idaas.core.http.http_method import HttpMethod
from cloud_idaas.core.http.http_request import HttpRequest
from cloud_idaas.core.implementation.authentication.oidc.file_oidc_token_provider import FileOidcTokenProvider
from cloud_idaas.core.provider.oidc_token_provider import OidcTokenProvider
from cloud_idaas.core.util.request_util import RequestUtil

_ENVIRONMENT_ROLE_ARN_KEY = "ALIBABA_CLOUD_ROLE_ARN"
_ENVIRONMENT_OIDC_TOKEN_FILE_KEY = "ALIBABA_CLOUD_OIDC_TOKEN_FILE"


class IDaaSPamAlibabaCloudCredentialsProvider:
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
        duration_seconds: Session duration in seconds. Defaults to 3600,
            minimum 900.
        connect_timeout: Connection timeout in milliseconds. Defaults to 5000.
        read_timeout: Read timeout in milliseconds. Defaults to 10000.

    Attributes:
        duration_seconds: Session duration in seconds.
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
    ) -> None:
        self.duration_seconds: int = duration_seconds if duration_seconds is not None else 3600
        if self.duration_seconds < 900:
            raise ValueError("Session duration should be in the range of 900s - max session duration.")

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

        if not idaas_instance_id:
            raise ValueError("idaas Instance Id cannot be empty.")
        self.idaas_instance_id: str = idaas_instance_id

        self.developer_api_endpoint: str = developer_api_endpoint
        self.developer_api_path: str = OBTAIN_ACCESS_CREDENTIAL_PATH % self.idaas_instance_id

        self._oidc_token: Optional[str] = None
        self._expiration: Optional[datetime] = None

        self._supplier: RefreshCachedSupplier[CredentialModel] = RefreshCachedSupplier(
            refresh_callable=self._refresh_credentials,
            refresh_callable_async=self._refresh_credentials_async,
        )

    @property
    def oidc_token(self) -> Optional[str]:
        """The most recently used OIDC Token."""
        return self._oidc_token

    @property
    def expiration(self) -> Optional[datetime]:
        """Expiration time of the current credentials (UTC)."""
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
        return self._supplier._sync_call()

    def _refresh_credentials(self) -> RefreshResult[CredentialModel]:
        """Refresh credentials.

        Sends an HTTP request to the PAM Developer API to obtain new STS
        temporary credentials.

        Returns:
            Refresh result containing the credentials and expiration time.

        Raises:
            CredentialException: If the request or response parsing fails.
        """
        client = DefaultHttpClient(
            connect_timeout=self.connect_timeout,
            read_timeout=self.read_timeout,
        )
        return self._get_new_session_credentials(client)

    async def _refresh_credentials_async(self) -> RefreshResult[CredentialModel]:
        """Refresh credentials asynchronously (currently delegates to sync)."""
        return self._refresh_credentials()

    def _get_new_session_credentials(self, client: HttpClient) -> RefreshResult[CredentialModel]:
        """Obtain new STS temporary credentials from the PAM Developer API.

        Args:
            client: HTTP client instance.

        Returns:
            Refresh result containing the credentials and expiration time.

        Raises:
            CredentialException: If the request or response parsing fails.
        """
        token = self.oidc_token_provider.get_oidc_token()
        self._oidc_token = token

        queries = {CLOUD_ACCOUNT_ROLE_EXTERNAL_ID: self.role_arn}

        parsed = urlparse(self.developer_api_endpoint)
        protocol = parsed.scheme or "https"
        endpoint = parsed.netloc or self.developer_api_endpoint
        url = RequestUtil.compose_url(endpoint, self.developer_api_path, queries, protocol)

        headers = {
            HttpConstants.AUTHORIZATION_HEADER: [f"{HttpConstants.BEARER}{HttpConstants.SPACE}{token}"],
        }

        http_request = HttpRequest.builder().http_method(HttpMethod.GET).url(url).headers(headers).build()

        http_response = client.send(http_request)
        response_body = http_response.body

        try:
            response_map = json.loads(response_body)
        except (json.JSONDecodeError, TypeError) as exc:
            raise CredentialException(
                error_message=f"Error retrieving credentials from PAM result: {response_body}."
            ) from exc

        if not response_map or CLOUD_ACCOUNT_ROLE_ACCESS_CREDENTIAL not in response_map:
            raise CredentialException(error_message=f"Error retrieving credentials from PAM result: {response_body}.")

        access_credential = response_map[CLOUD_ACCOUNT_ROLE_ACCESS_CREDENTIAL]
        if not access_credential or ALIBABA_CLOUD_STS_TOKEN not in access_credential:
            raise CredentialException(error_message=f"Error retrieving credentials from PAM result: {response_body}.")

        sts_token = access_credential[ALIBABA_CLOUD_STS_TOKEN]
        if (
            PAM_ACCESS_KEY_ID not in sts_token
            or PAM_ACCESS_KEY_SECRET not in sts_token
            or PAM_SECURITY_TOKEN not in sts_token
        ):
            raise CredentialException(error_message=f"Error retrieving credentials from PAM result: {response_body}.")

        expiration_str = sts_token.get(PAM_EXPIRATION, "")
        expiration_datetime = RequestUtil.get_utc_date(expiration_str)
        expiration_timestamp = int(expiration_datetime.timestamp())
        self._expiration = expiration_datetime

        credential = CredentialModel(
            access_key_id=sts_token[PAM_ACCESS_KEY_ID],
            access_key_secret=sts_token[PAM_ACCESS_KEY_SECRET],
            security_token=sts_token[PAM_SECURITY_TOKEN],
            type=OIDC_ROLE_ARN,
            provider_name=self.provider_name,
        )

        return RefreshResult(
            value=credential,
            stale_time=expiration_timestamp,
        )

    def close(self) -> None:
        """Close the credentials provider and release resources.

        The current implementation has no resources to release. This method
        is reserved for future extensibility.
        """
