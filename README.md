# sensu-paymos

Official [Sensu Go](https://sensu.io/) check plugin and [Bonsai](https://bonsai.sensu.io/) dynamic runtime asset for monitoring the [Paymos](https://paymos.io/) Merchant API (`https://api.paymos.io`).

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset, supporting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only). Incoming transfers carry a 1.0% standard processing fee (reduced down to 0.3% on request for high-volume merchants), with no Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies).

## Features

- **Zero external dependencies:** Built exclusively with the Go 1.23 standard library and packaged as static binaries (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`) with SHA-512 checksums.
- **API reachability & clock skew check (`--mode time`):** Probes `GET /v1/time` on `https://api.paymos.io`, verifies API availability, evaluates local-vs-server clock drift against `--warning-skew` (default `30s`) and `--critical-skew` (default `120s`), and emits Nagios/Sensu perfdata (`clock_skew_seconds`).
- **Merchant balance threshold check (`--mode balances`):** Authenticates to `GET /v1/balances` with canonical Paymos HMAC-SHA256 headers (`Authorization: HMAC-SHA256 {api_key}:{base64_sig}` + `X-Request-Timestamp`) using a Payout key (`rk_live_*` or `rk_test_*`) and evaluates minimum available balance thresholds with exact arbitrary-precision decimal arithmetic (no floating-point rounding drift).
- **Offline webhook verification (`--mode verify-webhook`):** Verifies Paymos `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) headers against exact raw stdin payload bytes using constant-time `hmac.Equal`, multi-`v1` secret rotation support, and replay window validation.
- **Production hardening:** Single canonical host `https://api.paymos.io` (used for both Production and Sandbox; environment is selected by key prefix), TLS 1.2+, fail-closed HTTP 3xx redirect refusal, bounded 2 MiB reads, RFC 9457 `application/problem+json` parsing, and automatic secret redaction across check output.

## Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Integration Guide](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [API Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## Installation

### Via `sensuctl` (Bonsai)

Register the asset directly from Bonsai:

```bash
sensuctl asset add Paymos-labs/sensu-paymos
```

### Sensu Go `Asset` Resource (YAML)

```yaml
---
type: Asset
api_version: core/v2
metadata:
  name: sensu-paymos
  namespace: default
spec:
  builds:
    - url: https://github.com/Paymos-labs/sensu-paymos/releases/download/v1.0.0/sensu-paymos_v1.0.0_linux_amd64.tar.gz
      sha512: <sha512-from-sensu-paymos_v1.0.0_sha512_checksums.txt>
      filters:
        - entity.system.os == 'linux'
        - entity.system.arch == 'amd64'
    - url: https://github.com/Paymos-labs/sensu-paymos/releases/download/v1.0.0/sensu-paymos_v1.0.0_linux_arm64.tar.gz
      sha512: <sha512-from-sensu-paymos_v1.0.0_sha512_checksums.txt>
      filters:
        - entity.system.os == 'linux'
        - entity.system.arch == 'arm64'
```

## Sensu Go `CheckConfig` Examples

### 1. API Health & Clock Skew (`--mode time`)

Monitors `GET /v1/time` on `https://api.paymos.io` without requiring API credentials and emits Nagios perfdata for metric extraction:

```yaml
---
type: CheckConfig
api_version: core/v2
metadata:
  name: paymos-api-time
  namespace: default
spec:
  command: sensu-paymos-check --mode time --warning-skew 30s --critical-skew 120s
  runtime_assets:
    - sensu-paymos
  subscriptions:
    - payments
  interval: 60
  timeout: 20
  publish: true
  output_metric_format: nagios_perfdata
```

Example output:

```text
PaymosTime OK: API reachable, clock skew 1s (server_time=1700000000, latency=42ms) | clock_skew_seconds=1;30;120;0 signed_clock_skew_seconds=1 api_latency_ms=42
```

### 2. Merchant Balance Threshold Check (`--mode balances`)

Monitors available merchant balance for a supported asset (`USDT`, `USDC`, `USD1`, `DAI`, or `XAUT`) via `GET /v1/balances`. Requires a Paymos Payout key (`rk_live_*` for Production or `rk_test_*` for Sandbox on the same `https://api.paymos.io` host):

```yaml
---
type: CheckConfig
api_version: core/v2
metadata:
  name: paymos-usdt-balance
  namespace: default
spec:
  command: sensu-paymos-check --mode balances --asset USDT --warning-min 500.00 --critical-min 100.00
  runtime_assets:
    - sensu-paymos
  subscriptions:
    - payments
  interval: 300
  timeout: 20
  publish: true
  output_metric_format: nagios_perfdata
  secrets:
    - name: PAYMOS_API_KEY
      secret: paymos_payout_api_key
    - name: PAYMOS_API_SECRET
      secret: paymos_payout_api_secret
```

You can also mount secrets as files and pass `--api-key-file` and `--api-secret-file`. Raw credentials are never accepted on the command line.

Example output:

```text
PaymosBalances OK: USDT available balance 1250.50 (latency=58ms) | available_balance=1250.50;500.00:;100.00:;0 api_latency_ms=58
```

### 3. Offline Webhook Verification (`--mode verify-webhook`)

Verifies a raw Paymos webhook body piped via stdin against `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`):

```bash
export PAYMOS_WEBHOOK_SECRET="whsec_..."
cat webhook_payload.json | sensu-paymos-check \
  --mode verify-webhook \
  --signature "t=1700000000,v1=..." \
  --tolerance 300s
```

To support zero-downtime webhook secret rotation, provide `PAYMOS_WEBHOOK_SECRET_SECONDARY` or `--webhook-secret-secondary-file`.

## CLI Reference

| Flag | Default | Description |
| --- | --- | --- |
| `--mode` | `time` | Check mode: `time`, `balances`, or `verify-webhook` |
| `--api-url` | `https://api.paymos.io` | Paymos API base URL (pinned to `https://api.paymos.io`) |
| `--timeout` | `15s` | Bounded HTTP timeout (`1s..30s`) |
| `--warning-skew` | `30s` | Clock skew `WARNING` threshold (`--mode time`) |
| `--critical-skew` | `120s` | Clock skew `CRITICAL` threshold (`--mode time`) |
| `--asset` | `""` | Asset code (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`) for `--mode balances` |
| `--warning-min` | `""` | Minimum available balance `WARNING` threshold (exact decimal string) |
| `--critical-min` | `""` | Minimum available balance `CRITICAL` threshold (exact decimal string) |
| `--api-key-file` | `""` | File containing `PAYMOS_API_KEY` (`rk_live_*` or `rk_test_*`) |
| `--api-secret-file` | `""` | File containing `PAYMOS_API_SECRET` |
| `--signature` | `""` | `X-Webhook-Signature` header value (or env `PAYMOS_WEBHOOK_SIGNATURE`) |
| `--webhook-secret-file` | `""` | File containing `PAYMOS_WEBHOOK_SECRET` |
| `--webhook-secret-secondary-file` | `""` | Optional rotating secondary secret file (or env `PAYMOS_WEBHOOK_SECRET_SECONDARY`) |
| `--tolerance` | `300s` | Replay tolerance window (`1s..3600s`) for `--mode verify-webhook` |
| `--now` | `0` | Optional Unix timestamp override for deterministic offline verification |
| `--version` | `false` | Print plugin version and exit |

## Exit Codes

| Exit Code | Status | Meaning |
| --- | --- | --- |
| `0` | `OK` | Check succeeded within configured thresholds |
| `1` | `WARNING` | Clock skew exceeded `--warning-skew` or available balance fell below `--warning-min` |
| `2` | `CRITICAL` | API unreachable/5xx outage, clock skew exceeded `--critical-skew`, balance fell below `--critical-min`, or webhook signature verification failed |
| `3` | `UNKNOWN` | Invalid flags/configuration, missing credentials, wrong key role, or HTTP 4xx authentication/permission error |

## Development & Testing

```bash
go vet ./...
go test -race -count=1 -v ./...
```

The test suite includes all 20/20 canonical Paymos SDK conformance vectors (self-contained in `internal/paymos/testdata/contract.json`), exact arbitrary-precision decimal tests, TLS redirect refusal tests, bounded response tests, RFC 9457 error parsing tests, and secret redaction checks.

## Security & Support

- Security disclosures: `security@paymos.io` (see [SECURITY.md](SECURITY.md))
- Support: `support@paymos.io`
- Maintainer: Alex Volkov (`alex@paymos.io`), Paymos Labs

## License

MIT — see [LICENSE](LICENSE).
