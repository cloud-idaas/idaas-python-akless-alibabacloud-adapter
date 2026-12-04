"""Tests for IDaaSPamAklessCredentialFactory."""

from unittest.mock import MagicMock, patch

from cloud_idaas.adapter.alibabacloud.pam.credential_factory import (
    IDaaSPamAklessCredentialFactory,
)
from cloud_idaas.adapter.alibabacloud.pam.credentials_provider import (
    IDaaSPamAlibabaCloudCredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.oss_v1_credentials_provider import (
    IDaaSPamOSSV1CredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import (
    IDaaSPamOSSV2CredentialsProvider,
)
from cloud_idaas.adapter.alibabacloud.pam.sls_credentials_provider import (
    IDaaSPamSLSCredentialsProvider,
)

FACTORY_MODULE = "cloud_idaas.adapter.alibabacloud.pam.credential_factory"


def _patch_factory_dependencies():
    """Patch IDaaSCredentialProviderFactory static methods used by the factory."""
    return [
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_credential_provider",
            return_value=MagicMock(),
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_developer_api_endpoint",
            return_value="https://pam.example.com",
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_instance_id",
            return_value="test-instance-id",
        ),
    ]


def test_factory_can_select_foreground_prefetch():
    patches = _patch_factory_dependencies()
    for patcher in patches:
        patcher.start()
    try:
        provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
            "role", duration_seconds=3600, async_credential_update_enabled=False,
        )
        assert not provider.is_async_credential_update_enabled()
    finally:
        for patcher in patches:
            patcher.stop()


class TestCredentialFactory:
    """Tests for factory method return types."""

    def test_get_alibaba_cloud_credentials_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamAlibabaCloudCredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_oss_v1_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_oss_v1_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamOSSV1CredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_oss_v2_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_oss_v2_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamOSSV2CredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()

    def test_get_sls_credential_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_sls_credential_provider(
                role_arn="acs:ram::123456:role/test-role"
            )
            assert isinstance(provider, IDaaSPamSLSCredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()


def test_general_adapter_imports_without_optional_service_sdks():
    import subprocess
    import sys

    script = """
from importlib.abc import MetaPathFinder
import sys

class WithoutServiceSDKs(MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname.split(".")[0] in {"oss2", "alibabacloud_oss_v2", "aliyun"}:
            raise ModuleNotFoundError(fullname)

sys.meta_path.insert(0, WithoutServiceSDKs())
from cloud_idaas.adapter.alibabacloud import IDaaSPamAlibabaCloudCredentialsProvider
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=10)
