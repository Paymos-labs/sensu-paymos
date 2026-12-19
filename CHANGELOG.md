# Changelog

All notable changes to `sensu-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added
- Sensu Go check plugin binary `sensu-paymos-check` (zero external Go dependencies, Go 1.23).
- `--mode time`: probes `GET /v1/time` on `https://api.paymos.io`, evaluates local-vs-server clock skew against `--warning-skew` (default `30s`) and `--critical-skew` (default `120s`), and emits Nagios/Sensu perfdata (`clock_skew_seconds`).
- `--mode balances`: queries `GET /v1/balances` using HMAC-SHA256 authenticated Payout keys (`rk_live_*` / `rk_test_*`) and checks minimum available balance for supported assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`) using exact arbitrary-precision decimal comparison (no floating-point rounding drift).
- `--mode verify-webhook`: offline `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) verifier reading raw payload bytes from stdin with constant-time `hmac.Equal`, multi-`v1` secret rotation support, and replay window validation.
- RFC 9457 `application/problem+json` error parsing, bounded response reads (2 MiB), strict HTTPS host pinning, redirect refusal, and automatic secret redaction across stdout/stderr.
- Full 20/20 Paymos SDK conformance vector suite (self-contained in `internal/paymos/testdata/contract.json`).
- Sensu Bonsai asset descriptor (`.bonsai.yml`), GoReleaser configuration (`.goreleaser.yml`), and GitHub Actions CI + SHA-512 release workflows.
