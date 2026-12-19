# cloud-idaas-akless-alibabacloud-adapter

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://pypi.org/project/cloud-idaas-akless-alibabacloud-adapter/)
[![Version](https://img.shields.io/badge/version-0.0.6b0-blue)](https://pypi.org/project/cloud-idaas-akless-alibabacloud-adapter/)

[简体中文](README_zh.md) | English

Python SDK for IDaaS (Identity as a Service) AKless Adapter — Enables AK-free authentication for Alibaba Cloud services using IDaaS PAM (Privileged Access Management) to obtain STS temporary credentials.

## STS session duration

To run prefetch on the calling thread, pass `async_credential_update_enabled=False` to the provider or factory.

The provider constructor and credential factory methods accept the optional keyword `duration_seconds` (900 to 43200). Omitting it leaves the requested duration up to PAM. The provider uses the expiration returned by PAM to start background prefetch at two thirds of the remaining lifetime and synchronous refresh at four fifths.

When upgrading, check existing duration settings against the supported range and your RAM role’s maximum session duration. The `duration_seconds` attribute still reads as `3600` when unset. Omit the factory or constructor argument to preserve the PAM default when creating another provider.

## Features

- **AK-free Authentication**: Eliminates the need for long-term AccessKey, uses an IDaaS Access Token to obtain STS temporary credentials via IDaaS PAM, reducing the risk of credential leakage
- **Multi-SDK Adaptation**: Provides credential provider adapters for multiple Alibaba Cloud SDKs, including OSS V1, OSS V2, and SLS
- **Automatic Credential Refresh**: Built-in credential caching and automatic refresh based on expiration time, ensuring seamless credential rotation
- **Simple Integration**: Factory class provides one-line creation of credential providers, minimizing integration effort

## Requirements

- Python >= 3.9
- Dependencies:
  - cloud-idaas-core >= 0.0.10b0
  - alibabacloud-credentials >= 1.0.0
- Optional cloud SDKs
  - oss2 >= 2.18.0 (`oss-v1`)
  - alibabacloud-oss-v2 >= 1.0.0 (`oss-v2`)
  - aliyun-log-python-sdk >= 0.9.3 (`sls`)

## Installation

```bash
pip install cloud-idaas-akless-alibabacloud-adapter
# OSS V1 / OSS V2 / SLS
pip install "cloud-idaas-akless-alibabacloud-adapter[oss-v1,oss-v2,sls]"
```

PAM failures expose `error_code`, `request_id` and `status_code` when available. Credential values are redacted from the diagnostic message. Use `stale_value_behavior` to select the refresh policy. `LENIENT` is the default; it can reuse a cached credential only before its expiration.

## Prerequisites

This adapter depends on [cloud-idaas-core](https://pypi.org/project/cloud-idaas-core/). Initialize Core if you use its factory defaults as shown below. To construct the provider directly, supply the PAM endpoint, instance ID and token source.

1. Install and configure `cloud-idaas-core`, refer to [cloud-idaas-core README](https://github.com/cloud-idaas/idaas-python-core-sdk/blob/main/README.md) for details.

2. In the configuration file, set the `scope` to the IDaaS built-in scope for PAM:

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. Complete the IDaaS Core SDK initialization:

   ```python
   from cloud_idaas.core import IDaaSCredentialProviderFactory

   IDaaSCredentialProviderFactory.init()
   ```

### HTTPS proxy

With `IDaaSPamAklessCredentialFactory`, configure the proxy once in Core. Both the IDaaS Token request and the PAM request for STS credentials use the proxy settings selected when Core initializes.

- **Configuration file first.** In Core's `httpConfiguration`, set `"useHttpsProxy": true` and `"httpsProxy": "http://proxy.example.com:3128"`.
- **Environment variables as a fallback.** If the file sets `useHttpsProxy` to `false` or omits it, you can enable the proxy by setting `IDAAS_USE_HTTPS_PROXY=true` and `HTTPS_PROXY=http://proxy.example.com:3128` before SDK initialization. Core prefers each uppercase name and logs a warning when it falls back to the lowercase name.
- **Direct connections by default.** Both requests connect directly when neither the file nor the environment enables the proxy, or when the selected configuration has no proxy address.

Omit the legacy `useEnvProxy` switch to let the environment control whether the proxy is enabled.

Use `http://proxy.example.com:3128` for an HTTP CONNECT proxy such as Squid. The service requests still use HTTPS. When `ossfs2` invokes a Python credential helper through `credential_process`, pass any proxy environment variables to that child process. Configure proxy settings for OSS, SLS and other service requests in the clients that send them.

### TLS and User-Agent

The Adapter always verifies the PAM server's TLS certificate when requesting STS credentials, including when Core's `unsafeIgnoreSslCert` is `true` for a controlled `CLIENT` test.

The default PAM request `User-Agent` includes `idaas-python-akless-alibabacloud-adapter/<installed-version>`. An explicit `httpConfiguration.userAgent` supplies the entire header.

Each credentials provider reuses its PAM HTTP client across STS refreshes. Call `close()` on the credentials provider when you are done with it. The OSS V1, OSS V2, and SLS wrappers forward `close()` to their PAM provider. The shared Core client remains available for Token requests.

## Quick Start

The simplest way to use this SDK is through the `IDaaSPamAklessCredentialFactory` factory class:

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# 1. Initialize IDaaS Core SDK
IDaaSCredentialProviderFactory.init()

# 2. Create an Alibaba Cloud credentials provider
credentials_provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
    role_arn="acs:ram::123456789:role/your-role-name",
    duration_seconds=1800,
)

# 3. Get credentials
credentials = credentials_provider.get_credentials()
```

> **Note**: The `role_arn` parameter can also be configured via the environment variable `ALIBABA_CLOUD_ROLE_ARN`.

## Usage Examples

### OSS V1 (oss2)

This example uses V4 signing. Use `oss2>=2.18.4` and set `region` to the bucket's region. See the [OSS V4 guide](https://www.alibabacloud.com/help/en/oss/developer-reference/guidelines-for-upgrading-v1-signatures-to-v4-signatures).

```python
import oss2
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# Initialize
IDaaSCredentialProviderFactory.init()

# Create OSS V1 credentials provider
oss_v1_provider = IDaaSPamAklessCredentialFactory.get_oss_v1_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name"
)

# Use with OSS V1 SDK
auth = oss2.ProviderAuthV4(oss_v1_provider)
bucket = oss2.Bucket(auth, "https://oss-cn-hangzhou.aliyuncs.com", "your-bucket-name", region="cn-hangzhou")
```

### OSS V2 (alibabacloud-oss-v2)

```python
import alibabacloud_oss_v2 as oss
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# Initialize
IDaaSCredentialProviderFactory.init()

# Create OSS V2 credentials provider
oss_v2_provider = IDaaSPamAklessCredentialFactory.get_oss_v2_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name"
)

# Use with OSS V2 SDK
cfg = oss.config.load_default()
cfg.credentials_provider = oss_v2_provider
cfg.region = "cn-hangzhou"
client = oss.Client(cfg)
```

### SLS (aliyun-log-python-sdk)

```python
from aliyun.log import LogClient
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# Initialize
IDaaSCredentialProviderFactory.init()

# Create SLS credentials provider
sls_provider = IDaaSPamAklessCredentialFactory.get_sls_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name",
    duration_seconds=1800,
)

# Use with SLS SDK
client = LogClient("cn-hangzhou.log.aliyuncs.com", credentials_provider=sls_provider)
```

## Credential refresh and identity changes

### Upgrading to 0.0.6b0

Use `cloud-idaas-core>=0.0.10b0`. A validated PAM `error_code` such as `Throttling.User` can replace the fallback `400`. For HTTP checks use `status_code` or inspect the cause (`ClientException` for 4xx, `ServerException` for 5xx). A POP 200 with `code=401` and no role credential maps to a 401 client error. Log the available `request_id`, including values from `X-IDaaS-Request-Id`.

Import `classify_error` from `cloud_idaas.core` and pass the caught exception to inspect `kind`, `is_throttling` and `is_retryable`. A 400 `Throttling.User` is throttling. A 400 `InvalidParameter.RoleArn` requires correcting the role ARN.

- **First fetch or expired STS credential.** Concurrent callers share a refresh. Only throttling triggers up to three retries. The 2-second budget limits scheduled backoffs. A late wake-up counts against future waits. The scheduled retry still runs if the 3500 ms budget (including network time) and caller deadline allow it. An in-flight request keeps its original timeout and can still succeed later. Avoid adding HTTP retries.
- **Renewal.** There are no blocking retries while the credential is valid. Ordinary failures, including HTTP 401/403, preserve it. After failed prefetch, both modes can use it until the stale threshold. From that threshold, only `LENIENT` (default) can fall back on failure or during cooldown. Set the provider's `stale_value_behavior` to `StaleValueBehavior.STRICT` to receive the error.
- **Cooldown.** A failed first fetch has no local cooldown. Failed renewals use 1, 2, 4, 8 and then 10 seconds plus up to 20% jitter. Expiry resets the local delay once, preserving eligible `Retry-After` limits of up to 60 seconds. The first unrestricted call refreshes immediately. If it fails, cooldown restarts at 1 second. No requests run during cooldown and neither mode returns expired credentials.

### Changing identity

With Core 0.0.10b0, changing `role_arn` or replacing `oidc_token_provider` on `IDaaSPamAlibabaCloudCredentialsProvider` clears the prior identity's STS cache and cooldown. Subsequent access fetches credentials for the new identity. Callers retain previously returned STS snapshots, subject to their original expiration and cloud permissions.

If you use the OSS V1, OSS V2, or SLS credential factory method, create a new provider with the new identity and configure the service client to use it.

## API Reference

### IDaaSPamAklessCredentialFactory

Factory class providing static methods to create credential providers.

| Method | Return Type | Description |
|--------|-------------|-------------|
| `get_alibaba_cloud_credentials_provider(role_arn=None)` | `IDaaSPamAlibabaCloudCredentialsProvider` | Creates a general Alibaba Cloud credentials provider |
| `get_oss_v1_credential_provider(role_arn=None)` | `IDaaSPamOSSV1CredentialsProvider` | Creates an OSS V1 SDK credentials provider |
| `get_oss_v2_credential_provider(role_arn=None)` | `IDaaSPamOSSV2CredentialsProvider` | Creates an OSS V2 SDK credentials provider |
| `get_sls_credential_provider(role_arn=None)` | `IDaaSPamSLSCredentialsProvider` | Creates an SLS SDK credentials provider |

### IDaaSPamAlibabaCloudCredentialsProvider

Core credentials provider that obtains STS temporary credentials from PAM API using an IDaaS Access Token.

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| developer_api_endpoint | str | Yes | - | PAM Developer API endpoint |
| idaas_instance_id | str | Yes | - | IDaaS instance ID |
| role_arn | str | No | Env `ALIBABA_CLOUD_ROLE_ARN` | RAM role ARN to assume |
| duration_seconds | int | No | Omitted | Pass 900–43200 seconds to request a lifetime. The compatibility attribute reads 3600 when omitted. |
| connect_timeout | int | No | 5000 | Connection timeout in milliseconds |
| read_timeout | int | No | 10000 | Read timeout in milliseconds |

### Environment Variables

| Variable | Description |
|----------|-------------|
| `ALIBABA_CLOUD_ROLE_ARN` | RAM role ARN. Used when `role_arn` is not explicitly provided |
| `ALIBABA_CLOUD_OIDC_TOKEN_FILE` | Path to a file containing only the IDaaS Access Token authorized for the PAM scope. Used when the provider is constructed without an explicit token source. |

## Support and Feedback

- **Email**: cloudidaas@list.alibaba-inc.com
- **Issues**: Please submit an Issue for questions or suggestions

## Maintainers

See [Releasing](RELEASING.md) for the GitHub and PyPI release steps.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
