package paymos

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxRetries = 2
	defaultBaseDelay  = 150 * time.Millisecond
	maxBackoffDelay   = 2 * time.Second
)

// RedirectRefusedError indicates the upstream server returned a 3xx redirect, which is
// refused fail-closed so signed HMAC Authorization headers are never forwarded across redirects.
type RedirectRefusedError struct {
	StatusCode int
}

func (e *RedirectRefusedError) Error() string {
	return fmt.Sprintf("HTTP redirect refused (status %d)", e.StatusCode)
}

// ResponseTooLargeError indicates an upstream HTTP response exceeded MaxAPIResponseBytes (2 MiB).
type ResponseTooLargeError struct {
	LimitBytes int64
}

func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("Paymos API response exceeded %d byte safety limit", e.LimitBytes)
}

// ServerTime is the payload returned by GET /v1/time.
type ServerTime struct {
	ServerTime int64 `json:"server_time"`
}

// Balance represents a single merchant asset entry returned by GET /v1/balances.
type Balance struct {
	Currency  string `json:"currency"`
	Available string `json:"available"`
}

// ClientOption customizes a Paymos Merchant API client.
type ClientOption func(*Client) error

// WithTimeout configures the bounded HTTP client timeout (1..30 seconds).
func WithTimeout(timeout time.Duration) ClientOption {
	return func(c *Client) error {
		if timeout < time.Duration(MinTimeoutSeconds)*time.Second || timeout > time.Duration(MaxTimeoutSeconds)*time.Second {
			return fmt.Errorf("timeout must be between %ds and %ds", MinTimeoutSeconds, MaxTimeoutSeconds)
		}
		c.timeout = timeout
		return nil
	}
}

// WithUserAgent sets the outbound User-Agent header (must begin with "paymos-").
func WithUserAgent(ua string) ClientOption {
	return func(c *Client) error {
		ua = strings.TrimSpace(ua)
		if ua == "" || HasControlOrC1(ua) || !strings.HasPrefix(ua, "paymos-") {
			return errors.New("user-agent must start with 'paymos-' and contain no control characters")
		}
		c.userAgent = ua
		return nil
	}
}

// WithClock overrides the clock used for X-Request-Timestamp signing.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *Client) error {
		if clock == nil {
			return errors.New("clock function must not be nil")
		}
		c.clock = clock
		return nil
	}
}

// WithRetry configures bounded retry attempts and base backoff delay.
func WithRetry(maxRetries int, baseDelay time.Duration) ClientOption {
	return func(c *Client) error {
		if maxRetries < 0 || maxRetries > 5 || baseDelay < 0 || baseDelay > maxBackoffDelay {
			return errors.New("invalid retry configuration")
		}
		c.maxRetries = maxRetries
		c.baseDelay = baseDelay
		return nil
	}
}

// WithBaseURL validates and sets the API base URL. In production mode, only the canonical
// single host https://api.paymos.io is accepted (both Production and Sandbox share this host).
func WithBaseURL(raw string) ClientOption {
	return func(c *Client) error {
		validated, err := ValidateProductionBaseURL(raw)
		if err != nil {
			return err
		}
		c.baseURL = validated
		c.allowTestLoopback = false
		return nil
	}
}

// WithTestLoopback configures an explicit loopback test server (HTTPS via httptest.NewTLSServer
// or loopback HTTP) with optional custom transport for unit tests only.
func WithTestLoopback(raw string, transport http.RoundTripper) ClientOption {
	return func(c *Client) error {
		validated, err := validateAPIBaseURL(raw, true)
		if err != nil {
			return err
		}
		c.baseURL = validated
		c.allowTestLoopback = true
		c.customTransport = transport
		return nil
	}
}

// Client is a hardened, host-pinned Paymos Merchant API client.
type Client struct {
	apiKey            string
	apiSecret         string
	keyMeta           KeyMetadata
	authenticated     bool
	baseURL           string
	allowTestLoopback bool
	userAgent         string
	timeout           time.Duration
	maxRetries        int
	baseDelay         time.Duration
	clock             func() time.Time
	customTransport   http.RoundTripper
	httpClient        *http.Client
}

// NewClient creates an authenticated Paymos Merchant API client pinned to https://api.paymos.io.
func NewClient(apiKey, apiSecret string, opts ...ClientOption) (*Client, error) {
	meta, err := ValidateCredentials(apiKey, apiSecret)
	if err != nil {
		return nil, err
	}
	c := newBaseClient()
	c.apiKey = apiKey
	c.apiSecret = apiSecret
	c.keyMeta = meta
	c.authenticated = true
	if err := c.applyOptions(opts); err != nil {
		return nil, err
	}
	return c, nil
}

// NewUnauthenticatedClient creates a Paymos client for public endpoints such as GET /v1/time.
func NewUnauthenticatedClient(opts ...ClientOption) (*Client, error) {
	c := newBaseClient()
	if err := c.applyOptions(opts); err != nil {
		return nil, err
	}
	return c, nil
}

func newBaseClient() *Client {
	return &Client{
		baseURL:    CanonicalAPIBaseURL,
		userAgent:  "paymos-sensu/1.0.0",
		timeout:    time.Duration(DefaultTimeoutSeconds) * time.Second,
		maxRetries: defaultMaxRetries,
		baseDelay:  defaultBaseDelay,
		clock:      time.Now,
	}
}

func (c *Client) applyOptions(opts []ClientOption) error {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return err
		}
	}
	validated, err := validateAPIBaseURL(c.baseURL, c.allowTestLoopback)
	if err != nil {
		return err
	}
	c.baseURL = validated
	c.httpClient = newHardenedHTTPClient(c.timeout, c.customTransport)
	return nil
}

func newHardenedHTTPClient(timeout time.Duration, customTransport http.RoundTripper) *http.Client {
	var transport http.RoundTripper = customTransport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateProductionBaseURL validates that raw points strictly to https://api.paymos.io.
func ValidateProductionBaseURL(raw string) (string, error) {
	return validateAPIBaseURL(raw, false)
}

func validateAPIBaseURL(raw string, allowTestLoopback bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("API base URL is required")
	}
	if HasControlOrC1(trimmed) {
		return "", errors.New("API base URL must not contain control characters")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7F || trimmed[i] == '\\' {
			return "", errors.New("API base URL contains disallowed characters")
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("API base URL is malformed")
	}
	if u.User != nil {
		return "", errors.New("API base URL must not contain embedded credentials")
	}
	if u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return "", errors.New("API base URL must not include query strings or fragments")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("API base URL must not include a path prefix")
	}

	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if host == "" {
		return "", errors.New("API base URL must include a host")
	}

	if u.Scheme == "https" && host == CanonicalAPIHost && (port == "" || port == "443") {
		return CanonicalAPIBaseURL, nil
	}

	if allowTestLoopback && (u.Scheme == "https" || u.Scheme == "http") && isStrictLoopbackHost(host) {
		if port != "" {
			if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
				return "", errors.New("loopback test URL has an invalid port")
			}
			if host == "::1" {
				return u.Scheme + "://[::1]:" + port, nil
			}
			return u.Scheme + "://" + host + ":" + port, nil
		}
		if host == "::1" {
			return u.Scheme + "://[::1]", nil
		}
		return u.Scheme + "://" + host, nil
	}

	return "", fmt.Errorf("API base URL %q is rejected: Paymos uses the single HTTPS host %s for both Production and Sandbox", trimmed, CanonicalAPIBaseURL)
}

func isStrictLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// GetTime calls the public GET /v1/time endpoint without authentication headers.
func (c *Client) GetTime(ctx context.Context) (ServerTime, error) {
	var out ServerTime
	if err := c.doJSON(ctx, http.MethodGet, "/v1/time", "", nil, false, &out); err != nil {
		return ServerTime{}, err
	}
	if out.ServerTime <= 0 {
		return ServerTime{}, errors.New("Paymos GET /v1/time returned an invalid server_time")
	}
	return out, nil
}

// GetBalances calls GET /v1/balances (strictly requires Payout rk_live_* or rk_test_* credentials).
// Paymos returns a strict JSON array of [{currency, available}] objects.
func (c *Client) GetBalances(ctx context.Context) ([]Balance, error) {
	if err := c.requireRole(KeyRolePayout, "GET /v1/balances"); err != nil {
		return nil, err
	}
	raw, err := c.doRaw(ctx, http.MethodGet, "/v1/balances", "", nil, true)
	if err != nil {
		return nil, err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("Paymos GET /v1/balances must return a JSON array of {currency, available} objects")
	}

	var balances []Balance
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&balances); err != nil {
		return nil, fmt.Errorf("Paymos GET /v1/balances returned invalid JSON array: %s", ScrubTerminalText(RedactSecrets(err.Error())))
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return nil, errors.New("Paymos GET /v1/balances returned trailing data after JSON array")
	}
	if balances == nil {
		return nil, errors.New("Paymos GET /v1/balances returned null instead of a JSON array")
	}
	for i, bal := range balances {
		if strings.TrimSpace(bal.Currency) == "" || strings.TrimSpace(bal.Available) == "" {
			return nil, fmt.Errorf("Paymos GET /v1/balances item %d is missing currency or available amount", i)
		}
		if _, err := ParseDecimal(bal.Available); err != nil {
			return nil, fmt.Errorf("Paymos GET /v1/balances item %d has invalid decimal available amount", i)
		}
	}
	return balances, nil
}

func (c *Client) requireRole(expected KeyRole, endpoint string) error {
	if !c.authenticated {
		return fmt.Errorf("%s requires Paymos API credentials (set PAYMOS_API_KEY and PAYMOS_API_SECRET or --api-key-file and --api-secret-file)", endpoint)
	}
	if c.keyMeta.Role != expected {
		if expected == KeyRolePayout {
			return fmt.Errorf("%s requires a Payout key (rk_live_* or rk_test_*), got a Payment key (pk_*)", endpoint)
		}
		return fmt.Errorf("%s requires a Payment key (pk_live_* or pk_test_*), got a Payout key (rk_*)", endpoint)
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path, query string, payload any, auth bool, target any) error {
	raw, err := c.doRaw(ctx, method, path, query, payload, auth)
	if err != nil {
		return err
	}
	if target == nil {
		return nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("Paymos %s %s returned an empty response body", method, path)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(target); err != nil {
		return fmt.Errorf("Paymos %s %s returned invalid JSON: %s", method, path, ScrubTerminalText(RedactSecrets(err.Error())))
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return fmt.Errorf("Paymos %s %s returned trailing JSON data", method, path)
	}
	return nil
}

func (c *Client) doRaw(ctx context.Context, method, path, query string, payload any, auth bool) ([]byte, error) {
	if err := ValidateRequestPath(path); err != nil {
		return nil, err
	}
	if err := validateCanonicalQuery(query); err != nil {
		return nil, err
	}
	if query != "" && query[0] != '?' {
		query = "?" + query
	}

	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("encode Paymos request body: %s", ScrubTerminalText(RedactSecrets(err.Error())))
		}
	}

	safeMethod := isSafeRetryMethod(method)
	fullURL := c.baseURL + path + query

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("build Paymos request: %s", ScrubTerminalText(RedactSecrets(err.Error())))
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			ts := c.clock().Unix()
			signed, signErr := SignRequest(c.apiKey, c.apiSecret, method, path, query, body, ts)
			if signErr != nil {
				return nil, signErr
			}
			req.Header.Set("Authorization", signed.Authorization)
			req.Header.Set(RequestTimestampHeader, signed.RequestTimestamp)
		}

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if attempt < c.maxRetries && safeMethod && ctx.Err() == nil {
				delay := c.backoffDelay(attempt)
				if canWaitWithinDeadline(ctx, delay) {
					if err := waitWithContext(ctx, delay); err != nil {
						return nil, err
					}
					continue
				}
			}
			return nil, fmt.Errorf("Paymos %s %s request failed: %s", method, path, ScrubTerminalText(RedactSecrets(doErr.Error())))
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			_ = resp.Body.Close()
			return nil, &RedirectRefusedError{StatusCode: resp.StatusCode}
		}

		if resp.ContentLength > MaxAPIResponseBytes {
			_ = resp.Body.Close()
			return nil, &ResponseTooLargeError{LimitBytes: MaxAPIResponseBytes}
		}

		respBody, readErr := readBoundedResponse(resp.Body, MaxAPIResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			var tooLarge *ResponseTooLargeError
			if errors.As(readErr, &tooLarge) {
				return nil, tooLarge
			}
			if attempt < c.maxRetries && safeMethod && ctx.Err() == nil {
				delay := c.backoffDelay(attempt)
				if canWaitWithinDeadline(ctx, delay) {
					if err := waitWithContext(ctx, delay); err != nil {
						return nil, err
					}
					continue
				}
			}
			return nil, fmt.Errorf("read Paymos %s %s response: %s", method, path, ScrubTerminalText(RedactSecrets(readErr.Error())))
		}

		shouldRetry := attempt < c.maxRetries && (resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && safeMethod))
		if shouldRetry {
			delay := c.backoffDelay(attempt)
			if parsed, ok := parseRetryAfterHeader(resp.Header.Get("Retry-After")); ok && parsed > delay {
				delay = parsed
			}
			if !canWaitWithinDeadline(ctx, delay) {
				return nil, NewAPIError(resp.StatusCode, respBody, resp.Header)
			}
			if err := waitWithContext(ctx, delay); err != nil {
				return nil, err
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, NewAPIError(resp.StatusCode, respBody, resp.Header)
		}

		return respBody, nil
	}

	return nil, errors.New("Paymos request exhausted retries")
}

func readBoundedResponse(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &ResponseTooLargeError{LimitBytes: limit}
	}
	return data, nil
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected trailing JSON token")
}

func isSafeRetryMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func (c *Client) backoffDelay(attempt int) time.Duration {
	if c.baseDelay <= 0 {
		return 0
	}
	delay := c.baseDelay
	if delay >= maxBackoffDelay {
		return maxBackoffDelay
	}
	for i := 0; i < attempt; i++ {
		if delay >= maxBackoffDelay/2 {
			return maxBackoffDelay
		}
		delay *= 2
	}
	return delay
}

func canWaitWithinDeadline(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return true
	}
	return time.Until(deadline) > delay
}

func waitWithContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
