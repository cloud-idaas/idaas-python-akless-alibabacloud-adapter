"""IDaaS Alibaba Cloud adapter."""

from cloud_idaas.adapter.alibabacloud.pam import (
    IDaaSPamAklessCredentialFactory,
    IDaaSPamAlibabaCloudCredentialsProvider,
    IDaaSPamOSSV1CredentialsProvider,
    IDaaSPamOSSV2CredentialsProvider,
    IDaaSPamSLSCredentialsProvider,
)

__all__ = [
    "IDaaSPamAklessCredentialFactory",
    "IDaaSPamAlibabaCloudCredentialsProvider",
    "IDaaSPamOSSV1CredentialsProvider",
    "IDaaSPamOSSV2CredentialsProvider",
    "IDaaSPamSLSCredentialsProvider",
]

# Version management - keep at the end, skip import sorting
from importlib import metadata  # isort: skip

try:
    __version__ = metadata.version(__package__)
except metadata.PackageNotFoundError:
    # Case where package metadata is not available.
    __version__ = ""
del metadata  # avoids polluting the results of dir(__package__)

__author__ = "AlibabaCloud IDaaS Team"
