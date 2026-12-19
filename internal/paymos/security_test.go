package paymos

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProductionBaseURLStrictHTTPSHostPinning(t *testing.T) {
	valid := []string{
		"https://api.paymos.io",
		"https://api.paymos.io/",
		"https://API.PAYMOS.IO:443",
	}
	for _, raw := range valid {
		got, err := ValidateProductionBaseURL(raw)
		if err != nil {
			t.Fatalf("expected %q valid, got error: %v", raw, err)
		}
		if got != CanonicalAPIBaseURL {
			t.Fatalf("normalized URL for %q = %q, want %q", raw, got, CanonicalAPIBaseURL)
		}
	}

	rejected := []string{
		"",
		"http://api.paymos.io",
		"https://example.com",
		"https://api.paymos.io:8443",
		"https://api.paymos.io/v1",
		"https://user:pass@api.paymos.io",
		"https://api.paymos.io?foo=bar",
		"https://api.paymos.io?",
		"https://api.paymos.io#frag",
		"https://api.paymos.io#",
		"http://127.0.0.1:8080",
		"https://127.0.0.1:8443",
		"https://api.paymos.io\r\nX-Injected: 1",
	}
	for _, raw := range rejected {
		if _, err := ValidateProductionBaseURL(raw); err == nil {
			t.Fatalf("expected ValidateProductionBaseURL(%q) to fail", raw)
		}
	}
}

func TestClientRefusesRedirectsWithoutLeakingAuthorization(t *testing.T) {
	var redirectTargetHit atomic.Bool
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer apiSrv.Close()

	client, err := NewClient(
		"rk_test_key",
		"sk_test_secret",
		WithTestLoopback(apiSrv.URL, apiSrv.Client().Transport),
		WithRetry(0, 0),
	)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	_, err = client.GetBalances(context.Background())
	if err == nil {
		t.Fatal("expected RedirectRefusedError, got nil")
	}
	var redirErr *RedirectRefusedError
	if !errors.As(err, &redirErr) || redirErr.StatusCode != http.StatusFound {
		t.Fatalf("expected RedirectRefusedError(302), got %T: %v", err, err)
	}
	if redirectTargetHit.Load() {
		t.Fatal("redirect target was contacted; Authorization header could leak")
	}
}

func TestClientBoundedResponseLimit(t *testing.T) {
	oversized := strings.Repeat("a", MaxAPIResponseBytes+1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(oversized))
	}))
	defer srv.Close()

	client, err := NewUnauthenticatedClient(
		WithTestLoopback(srv.URL, srv.Client().Transport),
		WithRetry(0, 0),
	)
	if err != nil {
		t.Fatalf("NewUnauthenticatedClient failed: %v", err)
	}

	_, err = client.GetTime(context.Background())
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected ResponseTooLargeError, got %T: %v", err, err)
	}
}

func TestClientTLSBalancesAuthAndRFC9457ErrorHandling(t *testing.T) {
	fixedClock := func() time.Time { return time.Unix(1700000000, 0) }
	var (
		mu           sync.Mutex
		capturedAuth string
		capturedTS   string
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/balances":
			mu.Lock()
			capturedAuth = r.Header.Get("Authorization")
			capturedTS = r.Header.Get(RequestTimestampHeader)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"currency":"USDT","available":"1250.50"},{"currency":"XAUT","available":"0.250000"}]`))
		case "/v1/time":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"type":"https://paymos.io/docs/errors/codes#service_unavailable","title":"Service Unavailable","status":503,"detail":"Upstream maintenance using sk_test_secret","code":"service_unavailable"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(
		"rk_test_key",
		"sk_test_secret",
		WithTestLoopback(srv.URL, srv.Client().Transport),
		WithClock(fixedClock),
		WithRetry(0, 0),
	)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	bals, err := client.GetBalances(context.Background())
	if err != nil {
		t.Fatalf("GetBalances failed: %v", err)
	}
	if len(bals) != 2 || bals[0].Currency != "USDT" || bals[0].Available != "1250.50" {
		t.Fatalf("unexpected balances: %+v", bals)
	}
	mu.Lock()
	gotAuth, gotTS := capturedAuth, capturedTS
	mu.Unlock()
	if !strings.HasPrefix(gotAuth, "HMAC-SHA256 rk_test_key:") || gotTS != "1700000000" {
		t.Fatalf("unexpected signed headers: auth=%q ts=%q", gotAuth, gotTS)
	}

	// Verify GET /v1/balances rejects Payment keys (pk_*).
	payClient, err := NewClient("pk_test_key", "sk_test_secret", WithTestLoopback(srv.URL, srv.Client().Transport))
	if err != nil {
		t.Fatalf("NewClient(pk) failed: %v", err)
	}
	if _, err := payClient.GetBalances(context.Background()); err == nil || !strings.Contains(err.Error(), "Payout key") {
		t.Fatalf("expected Payout key role error, got: %v", err)
	}

	// Verify RFC 9457 ProblemDetails error is parsed and secrets are redacted.
	_, err = client.GetTime(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected APIError, got %T: %v", err, err)
	}
	if apiErr.Code() != "service_unavailable" {
		t.Fatalf("expected code service_unavailable, got %q", apiErr.Code())
	}
	if strings.Contains(apiErr.Error(), "sk_test_secret") {
		t.Fatalf("secret leaked in APIError string: %q", apiErr.Error())
	}
	if !strings.Contains(apiErr.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted placeholder in APIError string: %q", apiErr.Error())
	}
}

func TestNewAPIErrorSuppressesHTMLAndStackTraces(t *testing.T) {
	htmlBody := []byte("<!DOCTYPE html><html><body>502 Bad Gateway stack trace</body></html>")
	apiErr := NewAPIError(http.StatusBadGateway, htmlBody, nil)
	if apiErr.RawSnippet != "" {
		t.Fatalf("expected HTML/stack trace snippet suppressed, got %q", apiErr.RawSnippet)
	}
	if apiErr.Error() != "Paymos API HTTP 502 (server)" {
		t.Fatalf("unexpected formatted error: %q", apiErr.Error())
	}
}

func TestSecretRedaction(t *testing.T) {
	raw := `Authorization: HMAC-SHA256 rk_test_abc123:dGVzdHNpZw== {"api_secret":"sk_test_sec99","webhook_secret":"whsec_rot1"} header=t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b`
	clean := RedactSecrets(raw)
	for _, leaked := range []string{"rk_test_abc123", "dGVzdHNpZw==", "sk_test_sec99", "whsec_rot1", "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"} {
		if strings.Contains(clean, leaked) {
			t.Fatalf("RedactSecrets leaked %q in %q", leaked, clean)
		}
	}

	prose := "Invalid HMAC-SHA256 signature."
	if got := RedactSecrets(prose); got != prose {
		t.Fatalf("RedactSecrets over-redacted plain prose: got %q, want %q", got, prose)
	}
}

func TestCanonicalQueryPercentLiteralAndDoRawLeadingQuestionMark(t *testing.T) {
	q, err := CanonicalQuery(map[string][]string{
		"note": {"100% ok"},
	})
	if err != nil {
		t.Fatalf("CanonicalQuery failed: %v", err)
	}
	if q != "?note=100%25%20ok" {
		t.Fatalf("unexpected canonical query: %q", q)
	}

	signed, err := SignRequest("pk_test_key", "sk_test_secret", "GET", "/v1/invoices", q, nil, 1700000000)
	if err != nil {
		t.Fatalf("SignRequest failed for query with literal percent: %v", err)
	}
	if !strings.HasPrefix(signed.Authorization, "HMAC-SHA256 pk_test_key:") {
		t.Fatalf("unexpected authorization: %q", signed.Authorization)
	}

	// Verify malformed percent-encoding and percent-encoded control bytes are still rejected.
	if _, err := SignRequest("pk_test_key", "sk_test_secret", "GET", "/v1/invoices", "?note=100%ZZ", nil, 1700000000); err == nil {
		t.Fatal("expected malformed percent-encoding in query to fail")
	}
	if _, err := SignRequest("pk_test_key", "sk_test_secret", "GET", "/v1/invoices", "?note=bad%0Aline", nil, 1700000000); err == nil {
		t.Fatal("expected percent-encoded control byte in query to fail")
	}

	// Verify doRaw normalizes a non-empty query lacking a leading '?'.
	var (
		queryMu     sync.Mutex
		gotRawQuery string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryMu.Lock()
		gotRawQuery = r.URL.RawQuery
		queryMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_time":1700000000}`))
	}))
	defer srv.Close()

	client, err := NewClient(
		"pk_test_key",
		"sk_test_secret",
		WithTestLoopback(srv.URL, srv.Client().Transport),
		WithRetry(0, 0),
	)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if _, err := client.doRaw(context.Background(), http.MethodGet, "/v1/time", "limit=1", nil, true); err != nil {
		t.Fatalf("doRaw failed: %v", err)
	}
	queryMu.Lock()
	observedQuery := gotRawQuery
	queryMu.Unlock()
	if observedQuery != "limit=1" {
		t.Fatalf("expected normalized query limit=1, got %q", observedQuery)
	}
}

func TestWebhookVerificationSecurityCases(t *testing.T) {
	body := []byte(`{"event_id":"evt_rot","event_type":"invoice.paid","version":1}`)
	dualHeader, err := SignWebhookDual("whsec_old_secret", "whsec_new_secret", 1700000000, body)
	if err != nil {
		t.Fatalf("SignWebhookDual failed: %v", err)
	}

	// Matches secondary rotating secret.
	res, err := VerifyWebhook(dualHeader, body, []string{"whsec_other", "whsec_new_secret"}, 1700000100, 300)
	if err != nil || !res.Valid || res.EventID != "evt_rot" {
		t.Fatalf("expected dual rotation verify pass, got res=%+v err=%v", res, err)
	}

	// Rejects replay outside tolerance window.
	if _, err := VerifyWebhook(dualHeader, body, []string{"whsec_new_secret"}, 1700000301, 300); !errors.Is(err, ErrWebhookVerificationFailed) {
		t.Fatalf("expected ErrWebhookVerificationFailed for expired timestamp, got %v", err)
	}

	// Rejects future timestamp outside tolerance window.
	if _, err := VerifyWebhook(dualHeader, body, []string{"whsec_new_secret"}, 1699999699, 300); !errors.Is(err, ErrWebhookVerificationFailed) {
		t.Fatalf("expected ErrWebhookVerificationFailed for future timestamp, got %v", err)
	}

	// Rejects tampered body with uniform error.
	if _, err := VerifyWebhook(dualHeader, []byte(`{"event_id":"evt_tampered"}`), []string{"whsec_new_secret"}, 1700000000, 300); !errors.Is(err, ErrWebhookVerificationFailed) {
		t.Fatalf("expected ErrWebhookVerificationFailed for tampered body, got %v", err)
	}

	// Rejects empty secrets with uniform error (no oracle).
	if _, err := VerifyWebhook(dualHeader, body, nil, 1700000000, 300); !errors.Is(err, ErrWebhookVerificationFailed) {
		t.Fatalf("expected uniform ErrWebhookVerificationFailed for empty secrets, got %v", err)
	}

	// Rejects uppercase hex in v1.
	upperHeader := strings.ToUpper(dualHeader)
	if _, err := VerifyWebhook(upperHeader, body, []string{"whsec_new_secret"}, 1700000000, 300); !errors.Is(err, ErrWebhookVerificationFailed) {
		t.Fatalf("expected ErrWebhookVerificationFailed for uppercase hex, got %v", err)
	}
}
