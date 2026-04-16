"""Tests for IDaaSPamOSSV2CredentialsProvider."""

from unittest.mock import MagicMock, PropertyMock

from cloud_idaas.adapter.alibabacloud.pam.oss_v2_credentials_provider import (
    IDaaSPamOSSV2CredentialsProvider,
)
from tests.conftest import (
    SAMPLE_ACCESS_KEY_ID,
    SAMPLE_ACCESS_KEY_SECRET,
    SAMPLE_EXPIRATION_DATETIME,
    SAMPLE_SECURITY_TOKEN,
)


class TestOSSV2CredentialsProvider:
    """Tests for OSS V2 adapter field mapping."""

    def test_fields_are_correctly_mapped_including_expiration(self, mock_credential_model):
        mock_base_provider = MagicMock()
        mock_base_provider.get_credentials.return_value = mock_credential_model
        type(mock_base_provider).expiration = PropertyMock(return_value=SAMPLE_EXPIRATION_DATETIME)

        adapter = IDaaSPamOSSV2CredentialsProvider(mock_base_provider)
        credentials = adapter.get_credentials()

        assert credentials.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credentials.access_key_secret == SAMPLE_ACCESS_KEY_SECRET
        assert credentials.security_token == SAMPLE_SECURITY_TOKEN
        assert credentials.expiration == SAMPLE_EXPIRATION_DATETIME

    def test_delegates_to_base_provider(self, mock_credential_model):
        mock_base_provider = MagicMock()
        mock_base_provider.get_credentials.return_value = mock_credential_model

        adapter = IDaaSPamOSSV2CredentialsProvider(mock_base_provider)
        adapter.get_credentials()

        mock_base_provider.get_credentials.assert_called_once()
