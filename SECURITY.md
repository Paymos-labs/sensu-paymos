# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `sensu-paymos`, please report it privately to **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- Affected version (`sensu-paymos-check --version`) or commit hash
- Steps to reproduce the issue (with all API keys, API secrets, and webhook signing secrets redacted)
- Potential security impact

We acknowledge security reports promptly and coordinate responsible disclosure.

## Credential and Transport Security

- **No CLI secret arguments:** `sensu-paymos-check` never accepts API keys, API secrets, or webhook signing secrets via command-line flags. Credentials are read exclusively from environment variables (`PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, `PAYMOS_WEBHOOK_SECRET`, `PAYMOS_WEBHOOK_SECRET_SECONDARY`) or secret files (`--api-key-file`, `--api-secret-file`, `--webhook-secret-file`, `--webhook-secret-secondary-file`).
- **Redacted output:** All check outputs and error messages are scrubbed so `Authorization` headers, API keys, API secrets, and webhook digests are never emitted to stdout, stderr, or Sensu event logs.
- **Host-pinned HTTPS with no redirects:** Outbound HTTP requests are strictly pinned to `https://api.paymos.io` over TLS 1.2+, enforce bounded timeouts and a 2 MiB response limit, and refuse all HTTP 3xx redirects fail-closed so signed `Authorization` headers are never forwarded across redirects.
- **Constant-time webhook verification:** `X-Webhook-Signature` verification uses constant-time `hmac.Equal` across all configured secrets and `v1=` digests without short-circuiting, enforces replay window bounds, and returns a uniform error on failure.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |
