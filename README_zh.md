# cloud-idaas-akless-alibabacloud-adapter

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://pypi.org/project/cloud-idaas-akless-alibabacloud-adapter/)
[![Version](https://img.shields.io/badge/version-0.0.6b0-blue)](https://pypi.org/project/cloud-idaas-akless-alibabacloud-adapter/)

简体中文 | [English](README.md)

IDaaS（身份即服务）AKless 适配器的 Python SDK —— 通过 IDaaS PAM（特权访问管理）获取 STS 临时凭证，实现无 AccessKey 访问阿里云服务。

## STS 有效期

若要在调用线程执行预取，可向 Provider 或工厂传入 `async_credential_update_enabled=False`。

Provider 构造函数和凭证工厂方法支持可选关键字参数 `duration_seconds`，范围为 900 到 43200 秒。省略该参数时，请求沿用 PAM 的默认有效期。SDK 按响应中的实际剩余寿命计算刷新点，达到 2/3 后取凭证触发后台预取，达到 4/5 后取凭证同步刷新。

升级前请核对已有有效期配置是否在 SDK 支持范围内，并满足 RAM 角色的最大会话时长。为兼容旧代码，未配置时读取 `duration_seconds` 仍返回 `3600`。创建另一个 Provider 时，省略 Factory 或构造函数的参数即可继续使用 PAM 默认值。

## 功能特性

- **免 AK 认证**：无需长期 AccessKey，使用 IDaaS Access Token 通过 IDaaS PAM 获取 STS 临时凭证，降低凭证泄露风险
- **多 SDK 适配**：为多个阿里云官方 SDK 提供凭证提供器适配，包括 OSS V1、OSS V2 和 SLS
- **自动凭证刷新**：内置凭证缓存和基于过期时间的自动刷新机制，确保凭证无缝轮转
- **简单集成**：工厂类提供一行代码创建凭证提供器，最大程度降低集成成本

## 环境要求

- Python >= 3.9
- 依赖：
  - cloud-idaas-core >= 0.0.10b0
  - alibabacloud-credentials >= 1.0.0
- 可选的云服务 SDK
  - oss2 >= 2.18.0 (`oss-v1`)
  - alibabacloud-oss-v2 >= 1.0.0 (`oss-v2`)
  - aliyun-log-python-sdk >= 0.9.3 (`sls`)

## 安装

```bash
pip install cloud-idaas-akless-alibabacloud-adapter
# OSS V1 / OSS V2 / SLS
pip install "cloud-idaas-akless-alibabacloud-adapter[oss-v1,oss-v2,sls]"
```

PAM 异常保留可用的 `error_code`、`request_id` 和 `status_code`，并对消息中的凭据脱敏。可通过 `stale_value_behavior` 设置刷新策略，默认 `LENIENT`，仅在凭据仍有效时允许复用缓存。

## 前置准备

本适配器依赖 [cloud-idaas-core](https://pypi.org/project/cloud-idaas-core/)。按下文使用 Core 工厂的默认配置时，需要先初始化 Core。直接构造 Provider 时可显式传入 PAM 端点、实例 ID 和凭据源。

1. 安装并配置 `cloud-idaas-core`，详情参见 [cloud-idaas-core README](https://github.com/cloud-idaas/idaas-python-core-sdk/blob/main/README_zh.md)。

2. 在配置文件中，将 `scope` 设置为 IDaaS PAM 内置 scope：

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. 完成 IDaaS Core SDK 初始化：

   ```python
   from cloud_idaas.core import IDaaSCredentialProviderFactory

   IDaaSCredentialProviderFactory.init()
   ```

### HTTPS 代理

使用 `IDaaSPamAklessCredentialFactory` 时，在 Core 配置一次即可。IDaaS 获取 Token 和 PAM 换取 STS 临时凭证这两步共用 Core 初始化时选定的代理配置。

- **配置文件优先。** 在 Core 的 `httpConfiguration` 中设置 `"useHttpsProxy": true` 和 `"httpsProxy": "http://proxy.example.com:3128"`。
- **环境变量兜底。** 当文件中的 `useHttpsProxy` 为 `false` 或省略时，可在 SDK 初始化前设置 `IDAAS_USE_HTTPS_PROXY=true` 和 `HTTPS_PROXY=http://proxy.example.com:3128`。每个变量优先使用大写名称，缺少时使用对应的小写名称并记录告警。
- **默认直连。** 文件和环境变量均未启用代理时，两步都走直连。选中的配置缺少代理地址时也走直连。

要由环境变量控制代理开关，请省略旧版 `useEnvProxy`。

`http://proxy.example.com:3128` 可用于 Squid 等 HTTP CONNECT 代理，两步的服务端请求仍使用 HTTPS。通过 `ossfs2` 的 `credential_process` 调用 Python 凭据程序时，使用环境变量方式需将变量传入凭据子进程。OSS、SLS 等业务请求的代理由发出请求的客户端配置。

### TLS 与 User-Agent

适配器向 PAM 换取 STS 凭证时始终校验 PAM 服务端的 TLS 证书。即使在受控的 `CLIENT` 测试中将 Core 的 `unsafeIgnoreSslCert` 设为 `true`，PAM 请求也会校验证书。

PAM 请求的默认 `User-Agent` 包含 `idaas-python-akless-alibabacloud-adapter/<已安装版本>`。显式配置 `httpConfiguration.userAgent` 时，使用配置值作为完整请求头。

同一凭证 Provider 的多次 STS 刷新会复用 PAM HTTP 客户端。使用完毕后，请调用凭证 Provider 的 `close()`。OSS V1、OSS V2 和 SLS 包装类会将 `close()` 传给底层 PAM Provider，Core 共享客户端仍可继续获取 Token。

## 快速开始

最简单的使用方式是通过 `IDaaSPamAklessCredentialFactory` 工厂类：

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# 1. 初始化 IDaaS Core SDK
IDaaSCredentialProviderFactory.init()

# 2. 创建阿里云凭证提供器
credentials_provider = IDaaSPamAklessCredentialFactory.get_alibaba_cloud_credentials_provider(
    role_arn="acs:ram::123456789:role/your-role-name",
    duration_seconds=1800,
)

# 3. 获取凭证
credentials = credentials_provider.get_credentials()
```

> **提示**：`role_arn` 参数也可以通过环境变量 `ALIBABA_CLOUD_ROLE_ARN` 进行配置。

## 使用示例

### OSS V1 (oss2)

此示例使用 V4 签名。按 [OSS 官方说明](https://www.alibabacloud.com/help/zh/oss/developer-reference/guidelines-for-upgrading-v1-signatures-to-v4-signatures)，请使用 `oss2>=2.18.4`，并将 `region` 设置为存储桶所在地域。

```python
import oss2
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# 初始化
IDaaSCredentialProviderFactory.init()

# 创建 OSS V1 凭证提供器
oss_v1_provider = IDaaSPamAklessCredentialFactory.get_oss_v1_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name"
)

# 配合 OSS V1 SDK 使用
auth = oss2.ProviderAuthV4(oss_v1_provider)
bucket = oss2.Bucket(auth, "https://oss-cn-hangzhou.aliyuncs.com", "your-bucket-name", region="cn-hangzhou")
```

### OSS V2 (alibabacloud-oss-v2)

```python
import alibabacloud_oss_v2 as oss
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.alibabacloud.pam import IDaaSPamAklessCredentialFactory

# 初始化
IDaaSCredentialProviderFactory.init()

# 创建 OSS V2 凭证提供器
oss_v2_provider = IDaaSPamAklessCredentialFactory.get_oss_v2_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name"
)

# 配合 OSS V2 SDK 使用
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

# 初始化
IDaaSCredentialProviderFactory.init()

# 创建 SLS 凭证提供器
sls_provider = IDaaSPamAklessCredentialFactory.get_sls_credential_provider(
    role_arn="acs:ram::123456789:role/your-role-name",
    duration_seconds=1800,
)

# 配合 SLS SDK 使用
client = LogClient("cn-hangzhou.log.aliyuncs.com", credentials_provider=sls_provider)
```

## 凭据刷新与身份切换

### 升级到 0.0.6b0

请搭配 `cloud-idaas-core>=0.0.10b0`。PAM 的 `error_code` 可能从兜底值 `400` 变为 `Throttling.User` 等合法服务端错误码。判断 HTTP 状态请使用 `status_code` 或查看异常链中的类型（4xx 为 `ClientException`，5xx 为 `ServerException`）。POP 返回 HTTP 200、`code=401` 且无角色凭据时，按 401 客户端错误处理。可记录 `request_id` 关联排查，包括来自 `X-IDaaS-Request-Id` 的值。

从 `cloud_idaas.core` 导入 `classify_error`，传入捕获的异常即可查看 `kind`、`is_throttling` 和 `is_retryable`。400 `Throttling.User` 表示限流，400 `InvalidParameter.RoleArn` 则需要检查角色 ARN。

- **首次获取或 STS 硬过期**。并发调用共享一次刷新，仅限流时最多重试 3 次。2 秒预算限制可安排的退避。延迟唤醒会消耗后续等待额度，已安排的重试仍可在 3500 毫秒软预算（含网络耗时）和调用期限内发起。已发出的请求沿用原超时，超出软预算后返回的有效结果仍可使用。请勿在 HTTP 层叠加重试。
- **续期**。有效期内不做阻塞重试，普通失败（包括 401/403）保留有效凭据。预取失败后至 `stale` 前两种模式均可返回有效值。进入 `stale` 后，刷新失败或冷却期间只有默认的 `LENIENT` 可回退。需要此时报错可将 Provider 的 `stale_value_behavior` 设为 `StaleValueBehavior.STRICT`。
- **冷却**。首次获取失败没有本地冷却。续期失败的冷却基准依次为 1、2、4、8、10 秒，之后保持 10 秒，另加最多 20% 抖动。硬过期时仅重置一次本地冷却，保留有效的 `Retry-After` 限制（最长 60 秒）。无限制时首个调用立即刷新，失败后从 1 秒起重新冷却。冷却中不发请求，两种模式均不交付过期凭据。

### 身份切换

搭配 Core 0.0.10b0 时，在 `IDaaSPamAlibabaCloudCredentialsProvider` 上修改 `role_arn` 或替换 `oidc_token_provider` 会清除旧身份的 STS 缓存和冷却状态，后续访问按新身份获取凭据。已返回的 STS 快照由调用方持有，仍受原有效期和云服务权限约束。

如果通过工厂获取 OSS V1、OSS V2 或 SLS 的 Provider，请用新身份重新创建 Provider，并让服务客户端使用它。

## API 参考

### IDaaSPamAklessCredentialFactory

工厂类，提供静态方法创建凭证提供器。

| 方法 | 返回类型 | 描述 |
|------|----------|------|
| `get_alibaba_cloud_credentials_provider(role_arn=None)` | `IDaaSPamAlibabaCloudCredentialsProvider` | 创建通用阿里云凭证提供器 |
| `get_oss_v1_credential_provider(role_arn=None)` | `IDaaSPamOSSV1CredentialsProvider` | 创建 OSS V1 SDK 凭证提供器 |
| `get_oss_v2_credential_provider(role_arn=None)` | `IDaaSPamOSSV2CredentialsProvider` | 创建 OSS V2 SDK 凭证提供器 |
| `get_sls_credential_provider(role_arn=None)` | `IDaaSPamSLSCredentialsProvider` | 创建 SLS SDK 凭证提供器 |

### IDaaSPamAlibabaCloudCredentialsProvider

核心凭证提供器，使用 IDaaS Access Token 从 PAM API 获取 STS 临时凭证。

| 参数 | 类型 | 必填 | 默认值 | 描述 |
|------|------|------|--------|------|
| developer_api_endpoint | str | 是 | - | PAM Developer API 端点 |
| idaas_instance_id | str | 是 | - | IDaaS 实例 ID |
| role_arn | str | 否 | 环境变量 `ALIBABA_CLOUD_ROLE_ARN` | 要扮演的 RAM 角色 ARN |
| duration_seconds | int | 否 | 省略 | 显式传入 900–43200 秒可指定有效期。省略时兼容属性读作 3600，请求由 PAM 决定有效期。 |
| connect_timeout | int | 否 | 5000 | 连接超时时间（毫秒） |
| read_timeout | int | 否 | 10000 | 读取超时时间（毫秒） |

### 环境变量

| 变量名 | 描述 |
|--------|------|
| `ALIBABA_CLOUD_ROLE_ARN` | RAM 角色 ARN，未显式提供 `role_arn` 时使用 |
| `ALIBABA_CLOUD_OIDC_TOKEN_FILE` | PAM scope 已授权的 IDaaS Access Token 文件路径。文件只存令牌，直接构造且未传入凭据源时读取。 |

## 支持与反馈

- **邮箱**：cloudidaas@list.alibaba-inc.com
- **问题反馈**：如有问题或建议，请提交 Issue

## 维护者

GitHub 和 PyPI 的发布步骤见[发布说明](RELEASING.md)。

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 许可证授权。
