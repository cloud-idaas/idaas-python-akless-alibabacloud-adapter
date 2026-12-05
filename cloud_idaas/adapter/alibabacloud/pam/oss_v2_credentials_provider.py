"""IDaaS PAM OSS V2 credentials adapter.

Proxies IDaaS PAM credentials as an ``alibabacloud-oss-v2`` SDK
``CredentialsProvider`` implementation.
"""

from alibabacloud_oss_v2.types import Credentials as OssV2Credentials
from alibabacloud_oss_v2.types import CredentialsProvider as OssV2CredentialsProvider

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider


class IDaaSPamOSSV2CredentialsProvider(OssV2CredentialsProvider):
    """IDaaS PAM OSS V2 credentials provider.

    Adapts the ``alibabacloud-oss-v2`` SDK ``CredentialsProvider`` abstract
    base class, proxying the underlying
    ``IDaaSPamAlibabaCloudCredentialsProvider`` credentials as
    ``alibabacloud_oss_v2.types.Credentials`` objects.

    Args:
        credentials_provider: IDaaS PAM Alibaba Cloud credentials provider
            instance.
    """

    def __init__(self, credentials_provider: IDaaSPamAlibabaCloudCredentialsProvider) -> None:
        self._credentials_provider = credentials_provider

    def close(self) -> None:
        """Close the underlying IDaaS PAM credentials provider."""
        self._credentials_provider.close()

    def get_credentials(self) -> OssV2Credentials:
        """Get OSS V2 credentials.

        The expiration is populated when the returned credential carries its
        own PAM deadline. Legacy credential models without a snapshot deadline
        continue to get credentials through the underlying provider on each request.

        Returns:
            An ``alibabacloud_oss_v2.types.Credentials`` object.
        """
        credential = self._credentials_provider.get_credentials()
        return OssV2Credentials(
            access_key_id=credential.access_key_id,
            access_key_secret=credential.access_key_secret,
            security_token=credential.security_token,
            expiration=getattr(credential, "pam_expires_at", None),
        )
