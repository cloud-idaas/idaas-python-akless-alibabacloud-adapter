"""IDaaS PAM Alibaba Cloud credentials adapter."""

from importlib import import_module

from cloud_idaas.adapter.alibabacloud.pam.credential_factory import IDaaSPamAklessCredentialFactory
from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import IDaaSPamAlibabaCloudCredentialsProvider

__all__ = [
    "IDaaSPamAklessCredentialFactory",
    "IDaaSPamAlibabaCloudCredentialsProvider",
    "IDaaSPamOSSV1CredentialsProvider",
    "IDaaSPamOSSV2CredentialsProvider",
    "IDaaSPamSLSCredentialsProvider",
]

_OPTIONAL_PROVIDERS = {
    "IDaaSPamOSSV1CredentialsProvider": "oss_v1_credentials_provider",
    "IDaaSPamOSSV2CredentialsProvider": "oss_v2_credentials_provider",
    "IDaaSPamSLSCredentialsProvider": "sls_credentials_provider",
}


def __getattr__(name):
    module = _OPTIONAL_PROVIDERS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    provider = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = provider
    return provider
