"""IDaaS PAM OSS V1 credentials adapter.

Proxies IDaaS PAM credentials as an ``oss2`` SDK ``CredentialsProvider``
implementation.
"""

from oss2.credentials import Credentials as OssCredentials
from oss2.credentials import CredentialsProvider as OssCredentialsProvider

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider


class IDaaSPamOSSV1CredentialsProvider(OssCredentialsProvider):
    """IDaaS PAM OSS V1 credentials provider.

    Adapts the ``oss2`` SDK ``CredentialsProvider`` interface, proxying the
    underlying ``IDaaSPamAlibabaCloudCredentialsProvider`` credentials as
    ``oss2.credentials.Credentials`` objects.

    Args:
        credentials_provider: IDaaS PAM Alibaba Cloud credentials provider
            instance.
    """

    def __init__(self, credentials_provider: IDaaSPamAlibabaCloudCredentialsProvider) -> None:
        self._credentials_provider = credentials_provider

    def close(self) -> None:
        """Close the underlying IDaaS PAM credentials provider."""
        self._credentials_provider.close()

    def get_credentials(self) -> OssCredentials:
        """Get OSS V1 credentials.

        Returns:
            An ``oss2.credentials.Credentials`` object.
        """
        credential = self._credentials_provider.get_credentials()
        return OssCredentials(
            access_key_id=credential.access_key_id,
            access_key_secret=credential.access_key_secret,
            security_token=credential.security_token,
        )
