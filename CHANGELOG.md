# Changelog

## Unreleased (0.0.5b0)

- Changing the role or replacing the token source on the base provider discards the prior STS cache and cooldown with Core 0.0.9b0.
- With Core 0.0.9b0, preserve refresh cooldown and safe read-timeout diagnostics, and stop cached STS delivery when PAM denies the role.
- Keep the minimum Core dependency at 0.0.8b0. Upgrade both packages to enable the complete refresh behavior.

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
