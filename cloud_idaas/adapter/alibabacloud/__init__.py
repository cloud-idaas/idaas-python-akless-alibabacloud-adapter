"""IDaaS Alibaba Cloud adapter."""

from cloud_idaas.adapter.alibabacloud.pam import (
    IDaaSPamAklessCredentialFactory,
    IDaaSPamAlibabaCloudCredentialsProvider,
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
    __version__ = metadata.version("cloud-idaas-akless-alibabacloud-adapter")
except metadata.PackageNotFoundError:
    # Case where package metadata is not available.
    __version__ = ""
del metadata  # avoids polluting the results of dir(__package__)

__author__ = "AlibabaCloud IDaaS Team"


def __getattr__(name):
    if name in __all__:
        from . import pam

        return getattr(pam, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
