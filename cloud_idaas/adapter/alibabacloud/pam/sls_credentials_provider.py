"""IDaaS PAM SLS credentials adapter.

Proxies IDaaS PAM credentials as an ``aliyun-log-python-sdk``
``CredentialsProvider`` implementation.
"""

from aliyun.log.credentials import Credentials as SlsCredentials
from aliyun.log.credentials import CredentialsProvider as SlsCredentialsProvider

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider


class IDaaSPamSLSCredentialsProvider(SlsCredentialsProvider):
    """IDaaS PAM SLS credentials provider.

    Adapts the ``aliyun-log-python-sdk`` ``CredentialsProvider`` interface,
    proxying the underlying ``IDaaSPamAlibabaCloudCredentialsProvider``
    credentials as ``aliyun.log.credentials.Credentials`` objects.

    Args:
        credentials_provider: IDaaS PAM Alibaba Cloud credentials provider
            instance.
    """

    def __init__(self, credentials_provider: IDaaSPamAlibabaCloudCredentialsProvider) -> None:
        self._credentials_provider = credentials_provider

    def close(self) -> None:
        """Close the underlying IDaaS PAM credentials provider."""
        self._credentials_provider.close()

    def get_credentials(self) -> SlsCredentials:
        """Get SLS credentials.

        Returns:
            An ``aliyun.log.credentials.Credentials`` object.
        """
        credential = self._credentials_provider.get_credentials()
        return SlsCredentials(
            access_key_id=credential.access_key_id,
            access_key_secret=credential.access_key_secret,
            security_token=credential.security_token,
        )
