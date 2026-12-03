"""IDaaS PAM AKless credential factory.

Provides convenient static factory methods to create credentials providers
for various Alibaba Cloud services with a single call.
"""

from typing import Optional

from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.oss_v1_credentials_provider import IDaaSPamOSSV1CredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import IDaaSPamOSSV2CredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.sls_credentials_provider import IDaaSPamSLSCredentialsProvider
from cloud_idaas.core.factory.idaas_credential_provider_factory import IDaaSCredentialProviderFactory


class IDaaSPamAklessCredentialFactory:
    """IDaaS PAM AKless credential factory.

    Provides convenient static factory methods that automatically obtain the
    OIDC Token Provider, Developer API Endpoint, and IDaaS Instance ID from
    ``IDaaSCredentialProviderFactory``, enabling one-line creation of
    credentials providers for various Alibaba Cloud services.
    """

    @staticmethod
    def _create_base_provider(
        role_arn: Optional[str] = None, *, duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
    ) -> IDaaSPamAlibabaCloudCredentialsProvider:
        """Create the underlying IDaaS PAM credentials provider.

        Args:
            role_arn: ARN of the role to assume.

        Returns:
            An ``IDaaSPamAlibabaCloudCredentialsProvider`` instance.
        """
        return IDaaSPamAlibabaCloudCredentialsProvider(
            oidc_token_provider=IDaaSCredentialProviderFactory.get_idaas_credential_provider(),
            developer_api_endpoint=IDaaSCredentialProviderFactory.get_developer_api_endpoint(),
            idaas_instance_id=IDaaSCredentialProviderFactory.get_idaas_instance_id(),
            role_arn=role_arn,
            duration_seconds=duration_seconds,
            async_credential_update_enabled=async_credential_update_enabled,
        )

    @staticmethod
    def get_alibaba_cloud_credentials_provider(
        role_arn: Optional[str] = None,
        *,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
    ) -> IDaaSPamAlibabaCloudCredentialsProvider:
        """Create an Alibaba Cloud general credentials provider.

        Args:
            role_arn: ARN of the role to assume. Falls back to the
                environment variable when not provided.

        Returns:
            An ``IDaaSPamAlibabaCloudCredentialsProvider`` instance.
        """
        return IDaaSPamAklessCredentialFactory._create_base_provider(
            role_arn, duration_seconds=duration_seconds, async_credential_update_enabled=async_credential_update_enabled,
        )

    @staticmethod
    def get_oss_v1_credential_provider(
        role_arn: Optional[str] = None,
        *,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
    ) -> IDaaSPamOSSV1CredentialsProvider:
        """Create an OSS V1 credentials provider.

        Args:
            role_arn: ARN of the role to assume. Falls back to the
                environment variable when not provided.

        Returns:
            An ``IDaaSPamOSSV1CredentialsProvider`` instance.
        """
        base_provider = IDaaSPamAklessCredentialFactory._create_base_provider(
            role_arn, duration_seconds=duration_seconds, async_credential_update_enabled=async_credential_update_enabled,
        )
        return IDaaSPamOSSV1CredentialsProvider(base_provider)

    @staticmethod
    def get_oss_v2_credential_provider(
        role_arn: Optional[str] = None,
        *,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
    ) -> IDaaSPamOSSV2CredentialsProvider:
        """Create an OSS V2 credentials provider.

        Args:
            role_arn: ARN of the role to assume. Falls back to the
                environment variable when not provided.

        Returns:
            An ``IDaaSPamOSSV2CredentialsProvider`` instance.
        """
        base_provider = IDaaSPamAklessCredentialFactory._create_base_provider(
            role_arn, duration_seconds=duration_seconds, async_credential_update_enabled=async_credential_update_enabled,
        )
        return IDaaSPamOSSV2CredentialsProvider(base_provider)

    @staticmethod
    def get_sls_credential_provider(
        role_arn: Optional[str] = None,
        *,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
    ) -> IDaaSPamSLSCredentialsProvider:
        """Create an SLS credentials provider.

        Args:
            role_arn: ARN of the role to assume. Falls back to the
                environment variable when not provided.

        Returns:
            An ``IDaaSPamSLSCredentialsProvider`` instance.
        """
        base_provider = IDaaSPamAklessCredentialFactory._create_base_provider(
            role_arn, duration_seconds=duration_seconds, async_credential_update_enabled=async_credential_update_enabled,
        )
        return IDaaSPamSLSCredentialsProvider(base_provider)
