package check

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Paymos-labs/sensu-paymos/internal/paymos"
)

func emptyEnv(string) (string, bool) { return "", false }

func mapEnv(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestTimeModeOKWarningCriticalAndOutage(t *testing.T) {
	var serverUnix int64 = 1700000000
	var statusCode atomic.Int32
	statusCode.Store(http.StatusOK)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/time" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("GET /v1/time must not send Authorization header")
		}
		if sc := int(statusCode.Load()); sc != http.StatusOK {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(sc)
			_, _ = w.Write([]byte(`{"type":"https://paymos.io/docs/errors/codes#service_unavailable","title":"Service Unavailable","status":503,"detail":"Maintenance","code":"service_unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_time":1700000000}`))
	}))
	defer srv.Close()

	baseOpts := func(localUnix int64) Options {
		return Options{
			Version:   "1.0.0",
			LookupEnv: emptyEnv,
			Clock:     func() time.Time { return time.Unix(localUnix, 0) },
			ClientOptions: []paymos.ClientOption{
				paymos.WithTestLoopback(srv.URL, srv.Client().Transport),
				paymos.WithRetry(0, 0),
			},
		}
	}

	// 1. OK (skew = 5s <= 30s).
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix+5))
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "PaymosTime OK:") || !strings.Contains(out.String(), "clock_skew_seconds=5;30;120;0") {
		t.Fatalf("unexpected OK output: %s", out.String())
	}

	// 1b. Exact warning boundary (30s == 30s) -> OK (strict '>' semantics).
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix+30))
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0) at exact warning boundary 30s, got %d: %s", code, out.String())
	}

	// 1c. Just past warning boundary (31s > 30s) -> WARNING.
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix+31))
	if code != ExitWarning {
		t.Fatalf("expected ExitWarning (1) at 31s, got %d: %s", code, out.String())
	}

	// 1d. Exact critical boundary (120s == 120s) -> WARNING (strict '>' semantics).
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix-120))
	if code != ExitWarning {
		t.Fatalf("expected ExitWarning (1) at exact critical boundary 120s, got %d: %s", code, out.String())
	}

	// 1e. Just past critical boundary (121s > 120s) -> CRITICAL.
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix+121))
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) at 121s, got %d: %s", code, out.String())
	}

	// 1f. Zero-second thresholds (--warning-skew 0s --critical-skew 0s): 0s -> OK, 1s -> CRITICAL.
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time", "--warning-skew", "0s", "--critical-skew", "0s"}, nil, &out, &errBuf, baseOpts(serverUnix))
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0) for 0s skew with 0s thresholds, got %d: %s", code, out.String())
	}
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time", "--warning-skew", "0s", "--critical-skew", "0s"}, nil, &out, &errBuf, baseOpts(serverUnix+1))
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) for 1s skew with 0s thresholds, got %d: %s", code, out.String())
	}

	// 2. WARNING (skew = 45s > 30s, <= 120s).
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix-45))
	if code != ExitWarning {
		t.Fatalf("expected ExitWarning (1), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "PaymosTime WARNING:") || !strings.Contains(out.String(), "clock_skew_seconds=45;30;120;0") {
		t.Fatalf("unexpected WARNING output: %s", out.String())
	}

	// 3. CRITICAL (skew = 150s > 120s).
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix+150))
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "PaymosTime CRITICAL:") || !strings.Contains(out.String(), "clock_skew_seconds=150;30;120;0") {
		t.Fatalf("unexpected CRITICAL output: %s", out.String())
	}

	// 4. API 503 outage -> CRITICAL with RFC 9457 detail.
	statusCode.Store(http.StatusServiceUnavailable)
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "time"}, nil, &out, &errBuf, baseOpts(serverUnix))
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) on 503, got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "service_unavailable") {
		t.Fatalf("expected RFC 9457 code in output: %s", out.String())
	}
}

func TestBalancesModeExactDecimalAndSecretFiles(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/balances" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "HMAC-SHA256 rk_test_payout:") {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"https://paymos.io/docs/errors/codes#unauthorized","title":"Unauthorized","status":401,"detail":"Bad key","code":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"currency":"USDT","available":"100.00"},
			{"currency":"XAUT","available":"0.000005"}
		]`))
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "api.key")
	secretFile := filepath.Join(tmpDir, "api.secret")
	if err := os.WriteFile(keyFile, []byte("rk_test_payout\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("sk_test_secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		Version:   "1.0.0",
		LookupEnv: emptyEnv,
		Clock:     func() time.Time { return time.Unix(1700000000, 0) },
		ClientOptions: []paymos.ClientOption{
			paymos.WithTestLoopback(srv.URL, srv.Client().Transport),
			paymos.WithRetry(0, 0),
		},
	}

	// 1. USDT exact boundary: available 100.00 >= warn 100.00 -> OK.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"--mode", "balances",
		"--asset", "USDT",
		"--warning-min", "100.00",
		"--critical-min", "50.00",
		"--api-key-file", keyFile,
		"--api-secret-file", secretFile,
	}, nil, &out, &errBuf, opts)
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "available_balance=100.00;100.00:;50.00:;0") {
		t.Fatalf("unexpected balances perfdata: %s", out.String())
	}
	if strings.Contains(out.String(), "rk_test_payout") || strings.Contains(out.String(), "sk_test_secret") {
		t.Fatalf("secret leaked into stdout: %s", out.String())
	}

	// 2. XAUT 6-decimal precision: 0.000005 < warn 0.000006 -> WARNING (no float drift!).
	out.Reset()
	code = Run(context.Background(), []string{
		"--mode", "balances",
		"--asset", "xaut",
		"--warning-min", "0.000006",
		"--critical-min", "0.000005",
		"--api-key-file", keyFile,
		"--api-secret-file", secretFile,
	}, nil, &out, &errBuf, opts)
	if code != ExitWarning {
		t.Fatalf("expected ExitWarning (1), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "available_balance=0.000005;0.000006:;0.000005:;0") {
		t.Fatalf("unexpected XAUT WARNING output: %s", out.String())
	}

	// 3. Missing asset (USDC absent from array -> treated as 0 < critical-min 10) -> CRITICAL.
	out.Reset()
	code = Run(context.Background(), []string{
		"--mode", "balances",
		"--asset", "USDC",
		"--critical-min", "10.00",
		"--api-key-file", keyFile,
		"--api-secret-file", secretFile,
	}, nil, &out, &errBuf, opts)
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "asset_present=false") {
		t.Fatalf("expected asset_present=false note: %s", out.String())
	}

	// 4. Payment key (pk_test_*) rejected before HTTP call -> UNKNOWN (3).
	out.Reset()
	optsWithPK := opts
	optsWithPK.LookupEnv = mapEnv(map[string]string{
		"PAYMOS_API_KEY":    "pk_test_wrongrole",
		"PAYMOS_API_SECRET": "sk_test_secret",
	})
	code = Run(context.Background(), []string{"--mode", "balances", "--asset", "USDT"}, nil, &out, &errBuf, optsWithPK)
	if code != ExitUnknown {
		t.Fatalf("expected ExitUnknown (3) for pk_* key on balances, got %d: %s", code, out.String())
	}
	if strings.Contains(out.String(), "pk_test_wrongrole") || strings.Contains(out.String(), "sk_test_secret") {
		t.Fatalf("secret leaked on role error: %s", out.String())
	}
}

func TestVerifyWebhookMode(t *testing.T) {
	rawBody := `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`
	header := "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

	opts := Options{
		Version: "1.0.0",
		LookupEnv: mapEnv(map[string]string{
			"PAYMOS_WEBHOOK_SECRET": "whsec_test_secret",
		}),
		Clock: func() time.Time { return time.Unix(1700000000, 0) },
	}

	// 1. Valid canonical contract vector -> OK (0).
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", header,
		"--tolerance", "300s",
	}, strings.NewReader(rawBody), &out, &errBuf, opts)
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0), got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "PaymosWebhook OK:") || !strings.Contains(out.String(), "event_id=evt_123") {
		t.Fatalf("unexpected webhook OK output: %s", out.String())
	}
	if strings.Contains(out.String(), "whsec_test_secret") {
		t.Fatalf("webhook secret leaked: %s", out.String())
	}

	// 2. Expired timestamp via --now override -> CRITICAL (2).
	out.Reset()
	code = Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", header,
		"--now", "1700000500",
	}, strings.NewReader(rawBody), &out, &errBuf, opts)
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) for expired webhook, got %d: %s", code, out.String())
	}

	// 3. Missing signature -> UNKNOWN (3).
	out.Reset()
	code = Run(context.Background(), []string{"--mode", "verify-webhook"}, strings.NewReader(rawBody), &out, &errBuf, opts)
	if code != ExitUnknown {
		t.Fatalf("expected ExitUnknown (3) for missing signature, got %d: %s", code, out.String())
	}

	// 4. Oversized stdin (> 2 MiB) -> UNKNOWN (3).
	out.Reset()
	oversizedBody := strings.Repeat("x", paymos.MaxWebhookPayloadBytes+64)
	code = Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", header,
	}, strings.NewReader(oversizedBody), &out, &errBuf, opts)
	if code != ExitUnknown {
		t.Fatalf("expected ExitUnknown (3) for oversized stdin, got %d: %s", code, out.String())
	}

	// 5. Duplicate t= header -> CRITICAL (2).
	out.Reset()
	dupHeader := "t=1700000000,t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
	code = Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", dupHeader,
	}, strings.NewReader(rawBody), &out, &errBuf, opts)
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) for duplicate t= header, got %d: %s", code, out.String())
	}

	// 6. More than 10 v1= signatures in header -> CRITICAL (2).
	out.Reset()
	tooManyV1 := "t=1700000000" + strings.Repeat(",v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", 11)
	code = Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", tooManyV1,
	}, strings.NewReader(rawBody), &out, &errBuf, opts)
	if code != ExitCritical {
		t.Fatalf("expected ExitCritical (2) for >10 v1= signatures, got %d: %s", code, out.String())
	}

	// 7. Pipe character '|' in webhook metadata is scrubbed so Nagios perfdata is never forged.
	pipeBody := []byte(`{"event_id":"evt|fake=1","event_type":"invoice|paid","version":1}`)
	pipeSig, err := paymos.SignWebhook("whsec_test_secret", 1700000000, pipeBody)
	if err != nil {
		t.Fatalf("SignWebhook failed: %v", err)
	}
	out.Reset()
	code = Run(context.Background(), []string{
		"--mode", "verify-webhook",
		"--signature", pipeSig,
	}, bytes.NewReader(pipeBody), &out, &errBuf, opts)
	if code != ExitOK {
		t.Fatalf("expected ExitOK (0) for pipe metadata payload, got %d: %s", code, out.String())
	}
	if strings.Contains(out.String(), "|") {
		t.Fatalf("pipe character leaked into non-perfdata output: %q", out.String())
	}
}

func TestBalancesHTTPStatusClassificationAndPipeScrubbing(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		detail     string
		wantExit   int
		wantNoPipe bool
	}{
		{"401_unauthorized", http.StatusUnauthorized, "Bad key | injected=1", ExitUnknown, true},
		{"403_forbidden", http.StatusForbidden, "Forbidden scope | metric=2", ExitUnknown, true},
		{"429_rate_limit", http.StatusTooManyRequests, "Rate limited | metric=3", ExitCritical, true},
		{"503_unavailable", http.StatusServiceUnavailable, "Upstream down | metric=4", ExitCritical, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"type":"https://paymos.io/docs/errors/codes#err","title":"Error","status":` +
					strconv.Itoa(tc.status) + `,"detail":"` + tc.detail + `","code":"api_error"}`))
			}))
			defer srv.Close()

			opts := Options{
				Version: "1.0.0",
				LookupEnv: mapEnv(map[string]string{
					"PAYMOS_API_KEY":    "rk_test_payout",
					"PAYMOS_API_SECRET": "sk_test_secret",
				}),
				Clock: func() time.Time { return time.Unix(1700000000, 0) },
				ClientOptions: []paymos.ClientOption{
					paymos.WithTestLoopback(srv.URL, srv.Client().Transport),
					paymos.WithRetry(0, 0),
				},
			}

			var out, errBuf bytes.Buffer
			code := Run(context.Background(), []string{"--mode", "balances", "--asset", "USDT"}, nil, &out, &errBuf, opts)
			if code != tc.wantExit {
				t.Fatalf("HTTP %d: got exit %d, want %d (out=%q)", tc.status, code, tc.wantExit, out.String())
			}
			if tc.wantNoPipe && strings.Contains(out.String(), "|") {
				t.Fatalf("HTTP %d: pipe leaked into error output: %q", tc.status, out.String())
			}
		})
	}
}

func TestProductionURLRejectsHTTPAndNonCanonicalHosts(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"--mode", "time",
		"--api-url", "http://api.paymos.io",
	}, nil, &out, &errBuf, Options{LookupEnv: emptyEnv})
	if code != ExitUnknown {
		t.Fatalf("expected ExitUnknown (3) for http:// URL, got %d: %s", code, out.String())
	}

	out.Reset()
	code = Run(context.Background(), []string{
		"--mode", "time",
		"--api-url", "https://example.com",
	}, nil, &out, &errBuf, Options{LookupEnv: emptyEnv})
	if code != ExitUnknown {
		t.Fatalf("expected ExitUnknown (3) for non-canonical host, got %d: %s", code, out.String())
	}
}

func TestVersionAndHelpFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(context.Background(), []string{"--version"}, nil, &out, &errBuf, Options{Version: "1.0.0"}); code != ExitOK || strings.TrimSpace(out.String()) != "sensu-paymos-check 1.0.0" {
		t.Fatalf("unexpected --version result: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"--help"}, nil, &out, &errBuf, Options{Version: "1.0.0"}); code != ExitOK || !strings.Contains(out.String(), "Usage: sensu-paymos-check") {
		t.Fatalf("unexpected --help result: code=%d out=%q", code, out.String())
	}
}
