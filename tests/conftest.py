"""Shared test fixtures for the IDaaS AKless Alibaba Cloud adapter tests."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from alibabacloud_credentials.models import CredentialModel
from alibabacloud_credentials.utils.auth_constant import OIDC_ROLE_ARN

SAMPLE_ACCESS_KEY_ID = "test-access-key-id"
SAMPLE_ACCESS_KEY_SECRET = "test-access-key-secret"
SAMPLE_SECURITY_TOKEN = "test-security-token"
SAMPLE_EXPIRATION_STR = "2099-12-31T23:59:59Z"
SAMPLE_EXPIRATION_DATETIME = datetime(2099, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
SAMPLE_OIDC_TOKEN = "test-oidc-token-value"


@pytest.fixture
def mock_credential_model():
    """A pre-built CredentialModel with sample STS credential values."""
    return CredentialModel(
        access_key_id=SAMPLE_ACCESS_KEY_ID,
        access_key_secret=SAMPLE_ACCESS_KEY_SECRET,
        security_token=SAMPLE_SECURITY_TOKEN,
        type=OIDC_ROLE_ARN,
        provider_name=OIDC_ROLE_ARN,
    )


@pytest.fixture
def mock_oidc_token_provider():
    """A mock OidcTokenProvider that returns a fixed OIDC token."""
    provider = MagicMock()
    provider.get_oidc_token.return_value = SAMPLE_OIDC_TOKEN
    return provider


@pytest.fixture
def sample_sts_response():
    """A sample successful PAM API response dictionary."""
    return {
        "cloudAccountRoleAccessCredential": {
            "alibabaCloudStsToken": {
                "accessKeyId": SAMPLE_ACCESS_KEY_ID,
                "accessKeySecret": SAMPLE_ACCESS_KEY_SECRET,
                "securityToken": SAMPLE_SECURITY_TOKEN,
                "expiration": SAMPLE_EXPIRATION_STR,
            }
        }
    }


@pytest.fixture
def sample_sts_response_body(sample_sts_response):
    """The sample PAM API response serialized as a JSON string."""
    return json.dumps(sample_sts_response)
