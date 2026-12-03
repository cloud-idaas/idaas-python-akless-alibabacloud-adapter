"""IDaaS AKless Adapter constants.

Defines credential field keys and PAM Developer API request constants.
"""

# --- Credential Constants ---
# JSON response credential field paths

CLOUD_ACCOUNT_ROLE_ACCESS_CREDENTIAL = "cloudAccountRoleAccessCredential"
"""Top-level key for the cloud account role access credential in the response JSON."""

ALIBABA_CLOUD_STS_TOKEN = "alibabaCloudStsToken"
"""Key for the STS Token object within the credential structure."""

PAM_ACCESS_KEY_ID = "accessKeyId"
"""Key for the Access Key ID in the STS Token."""

PAM_ACCESS_KEY_SECRET = "accessKeySecret"
"""Key for the Access Key Secret in the STS Token."""

PAM_SECURITY_TOKEN = "securityToken"
"""Key for the Security Token in the STS Token."""

PAM_EXPIRATION = "expiration"
"""Key for the expiration time in the STS Token."""

# --- Request Constants ---
# PAM Developer API request constants

OBTAIN_ACCESS_CREDENTIAL_PATH = "/v2/%s/cloudAccountRoles/_/actions/obtainAccessCredential"
"""API path template for obtaining access credentials. ``%s`` is the IDaaS instance ID."""

CLOUD_ACCOUNT_ROLE_EXTERNAL_ID = "cloudAccountRoleExternalId"
"""Query parameter key for the role external ID."""

CLOUD_ACCOUNT_ROLE_DURATION_SECONDS = "durationSeconds"
"""Query parameter key for the requested STS lifetime in seconds."""
