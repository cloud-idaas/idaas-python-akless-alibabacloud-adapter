"""IDaaS PAM Alibaba Cloud credentials adapter."""

from cloud_idaas.adapter.alibabacloud.pam.credential_factory import IDaaSPamAklessCredentialFactory
from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.oss_v1_credentials_provider import IDaaSPamOSSV1CredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import IDaaSPamOSSV2CredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam.sls_credentials_provider import IDaaSPamSLSCredentialsProvider

__all__ = [
    "IDaaSPamAklessCredentialFactory",
    "IDaaSPamAlibabaCloudCredentialsProvider",
    "IDaaSPamOSSV1CredentialsProvider",
    "IDaaSPamOSSV2CredentialsProvider",
    "IDaaSPamSLSCredentialsProvider",
]
