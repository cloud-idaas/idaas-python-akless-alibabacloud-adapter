# Changelog

## 0.0.6b0

- Use `cloud-idaas-core>=0.0.10b0` to classify PAM failures and preserve validated codes and request IDs, including `X-IDaaS-Request-Id`. A POP 200 with `code=401` and no credential payload maps to a 401 client error.
- **Migration** — Use `status_code` or `classify_error(exc)` for routing errors. A service code such as `Throttling.User` can replace the fallback `400`. A 400 `Throttling.User` is throttling. A 400 `InvalidParameter.RoleArn` requires correcting the role ARN.
- Share up to three throttling retries on first STS fetch or after expiry. The 2-second sleep allowance and 3500 ms retry start budget leave in-flight timeouts unchanged.
- Preserve valid STS credentials on ordinary renewal errors, including 401/403. After the stale threshold, use `STRICT` to surface a failed refresh. Cooldown starts at a 1-second base after failed renewal or post-expiry refresh. Never return expired credentials.
- Publish token and expiration diagnostics only after a validated cache update.

## 0.0.5b0

- Standardize User-Agent with the initiating SDK first, independent package versions, runtime and OS details, and a 512-byte header budget.
- Require cloud-idaas-core 0.0.10b0 for primary SDK identification.
- Sanitize diagnostic labels and fall back safely for invalid overrides; keep shared Core token requests isolated from downstream components.

- Changing the role or replacing the token source on the base provider discards the prior STS cache and cooldown with Core 0.0.9b0.
- With Core 0.0.9b0, preserve refresh cooldown and safe read-timeout diagnostics, and stop cached STS delivery when PAM denies the role.
- Require Core 0.0.9b0 or later.

## 0.0.4b0

- Preserve classified TLS/proxy diagnostics through public credential APIs; verify Token/PAM failures, real certificate rejection and CONNECT denial without credential leaks or automatic retries.

- Use the shared credential validation and opt-in proxy support available in Core 0.0.8b0 and later.
- Apply the Core HTTP timeouts and share the resolved HTTPS proxy settings between the Token and PAM STS requests.
- Preserve classified Token and PAM failures at the public credential entry point using safe messages and detached cause chains.

- Normalize PAM endpoint hosts, ports and root slashes while preserving explicit HTTP/HTTPS.
- Send the configured session duration as `durationSeconds` and reject blank OIDC/STS values.
- Convert OIDC, transport, response and JSON failures to safe errors, retaining classified SDK diagnostics while discarding raw exception data.
- Preserve the existing Alibaba credentials cache and public credential models; bind each credential snapshot to its earliest trusted deadline and check it before public return. OSS V2 uses that same deadline.
- Add regression and distribution quality gates before tag publishing, with development materials excluded from artifacts.
