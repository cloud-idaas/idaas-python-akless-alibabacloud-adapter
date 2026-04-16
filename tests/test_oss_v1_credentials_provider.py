"""Tests for IDaaSPamOSSV1CredentialsProvider."""

from unittest.mock import MagicMock

from cloud_idaas.adapter.alibabacloud.pam.oss_v1_credentials_provider import (
    IDaaSPamOSSV1CredentialsProvider,
)
from tests.conftest import (
    SAMPLE_ACCESS_KEY_ID,
    SAMPLE_ACCESS_KEY_SECRET,
    SAMPLE_SECURITY_TOKEN,
)


class TestOSSV1CredentialsProvider:
    """Tests for OSS V1 adapter field mapping."""

    def test_fields_are_correctly_mapped(self, mock_credential_model):
        mock_base_provider = MagicMock()
        mock_base_provider.get_credentials.return_value = mock_credential_model

        adapter = IDaaSPamOSSV1CredentialsProvider(mock_base_provider)
        credentials = adapter.get_credentials()

        assert credentials.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credentials.access_key_secret == SAMPLE_ACCESS_KEY_SECRET
        assert credentials.security_token == SAMPLE_SECURITY_TOKEN

    def test_delegates_to_base_provider(self, mock_credential_model):
        mock_base_provider = MagicMock()
        mock_base_provider.get_credentials.return_value = mock_credential_model

        adapter = IDaaSPamOSSV1CredentialsProvider(mock_base_provider)
        adapter.get_credentials()

        mock_base_provider.get_credentials.assert_called_once()
