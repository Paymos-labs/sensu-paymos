package check

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Paymos-labs/sensu-paymos/internal/paymos"
)

// Standard Nagios / Sensu Go check exit codes.
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitUnknown  = 3

	maxSecretFileBytes = 4096
)

// Options configures check execution for production CLI runs and isolated unit tests.
type Options struct {
	Version       string
	LookupEnv     func(string) (string, bool)
	Clock         func() time.Time
	ClientOptions []paymos.ClientOption
}

// Run executes the Sensu Go check plugin and returns a standard exit code (0, 1, 2, or 3).
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, opts Options) int {
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.LookupEnv == nil {
		opts.LookupEnv = os.LookupEnv
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}

	fs := flag.NewFlagSet("sensu-paymos-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		mode                       string
		apiURL                     string
		timeout                    time.Duration
		warningSkew                time.Duration
		criticalSkew               time.Duration
		asset                      string
		warningMin                 string
		criticalMin                string
		apiKeyFile                 string
		apiSecretFile              string
		signatureHeader            string
		webhookSecretFile          string
		webhookSecretSecondaryFile string
		tolerance                  time.Duration
		nowUnix                    int64
		showVersion                bool
		showHelp                   bool
	)

	fs.StringVar(&mode, "mode", "time", "Check mode: time, balances, or verify-webhook")
	fs.StringVar(&apiURL, "api-url", paymos.CanonicalAPIBaseURL, "Paymos API base URL (pinned to https://api.paymos.io)")
	fs.DurationVar(&timeout, "timeout", time.Duration(paymos.DefaultTimeoutSeconds)*time.Second, "HTTP request timeout (1s..30s)")
	fs.DurationVar(&warningSkew, "warning-skew", 30*time.Second, "Clock skew WARNING threshold for --mode time")
	fs.DurationVar(&criticalSkew, "critical-skew", 120*time.Second, "Clock skew CRITICAL threshold for --mode time")
	fs.StringVar(&asset, "asset", "", "Asset code for --mode balances (USDT, USDC, USD1, DAI, XAUT)")
	fs.StringVar(&warningMin, "warning-min", "", "Minimum available balance WARNING threshold (exact decimal)")
	fs.StringVar(&criticalMin, "critical-min", "", "Minimum available balance CRITICAL threshold (exact decimal)")
	fs.StringVar(&apiKeyFile, "api-key-file", "", "Path to file containing Paymos API key (or set PAYMOS_API_KEY)")
	fs.StringVar(&apiSecretFile, "api-secret-file", "", "Path to file containing Paymos API secret (or set PAYMOS_API_SECRET)")
	fs.StringVar(&signatureHeader, "signature", "", "X-Webhook-Signature header for --mode verify-webhook (or set PAYMOS_WEBHOOK_SIGNATURE)")
	fs.StringVar(&webhookSecretFile, "webhook-secret-file", "", "Path to file containing webhook signing secret (or set PAYMOS_WEBHOOK_SECRET)")
	fs.StringVar(&webhookSecretSecondaryFile, "webhook-secret-secondary-file", "", "Path to file containing rotating secondary webhook secret (or set PAYMOS_WEBHOOK_SECRET_SECONDARY)")
	fs.DurationVar(&tolerance, "tolerance", time.Duration(paymos.DefaultWebhookToleranceSeconds)*time.Second, "Webhook timestamp replay window (1s..3600s)")
	fs.Int64Var(&nowUnix, "now", 0, "Optional Unix timestamp override for deterministic --mode verify-webhook checks")
	fs.BoolVar(&showVersion, "version", false, "Print plugin version and exit")
	fs.BoolVar(&showHelp, "help", false, "Show usage information and exit")
	fs.BoolVar(&showHelp, "h", false, "Show usage information and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeUsage(stdout)
			return ExitOK
		}
		return writeStatus(stdout, "PaymosCheck", ExitUnknown, fmt.Sprintf("invalid arguments: %s", sanitizeError(err)))
	}
	if showHelp {
		writeUsage(stdout)
		return ExitOK
	}
	if showVersion {
		_, _ = fmt.Fprintf(stdout, "sensu-paymos-check %s\n", opts.Version)
		return ExitOK
	}
	if fs.NArg() > 0 {
		return writeStatus(stdout, "PaymosCheck", ExitUnknown, "unexpected positional arguments")
	}

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "time":
		return runTimeCheck(ctx, stdout, apiURL, timeout, warningSkew, criticalSkew, opts)
	case "balances":
		return runBalancesCheck(ctx, stdout, apiURL, timeout, asset, warningMin, criticalMin, apiKeyFile, apiSecretFile, opts)
	case "verify-webhook":
		return runVerifyWebhookCheck(stdin, stdout, signatureHeader, webhookSecretFile, webhookSecretSecondaryFile, tolerance, nowUnix, opts)
	default:
		return writeStatus(stdout, "PaymosCheck", ExitUnknown, fmt.Sprintf("unsupported --mode %q (expected time, balances, or verify-webhook)", mode))
	}
}

func runTimeCheck(ctx context.Context, stdout io.Writer, apiURL string, timeout, warningSkew, criticalSkew time.Duration, opts Options) int {
	warnSec, err := parseWholeNonNegativeSeconds(warningSkew, "--warning-skew")
	if err != nil {
		return writeStatus(stdout, "PaymosTime", ExitUnknown, err.Error())
	}
	critSec, err := parseWholeNonNegativeSeconds(criticalSkew, "--critical-skew")
	if err != nil {
		return writeStatus(stdout, "PaymosTime", ExitUnknown, err.Error())
	}
	if critSec < warnSec {
		return writeStatus(stdout, "PaymosTime", ExitUnknown, "--critical-skew must be greater than or equal to --warning-skew")
	}

	clientOpts, err := buildClientOptions(apiURL, timeout, opts)
	if err != nil {
		return writeStatus(stdout, "PaymosTime", ExitUnknown, sanitizeError(err))
	}

	client, err := paymos.NewUnauthenticatedClient(clientOpts...)
	if err != nil {
		return writeStatus(stdout, "PaymosTime", ExitUnknown, sanitizeError(err))
	}

	start := opts.Clock()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	st, err := client.GetTime(reqCtx)
	latencyMs := opts.Clock().Sub(start).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	if err != nil {
		return writeStatus(stdout, "PaymosTime", ExitCritical, fmt.Sprintf("GET /v1/time failed: %s", sanitizeError(err)))
	}

	localUnix := opts.Clock().Unix()
	signedSkew := localUnix - st.ServerTime
	absSkew := absDiffInt64(localUnix, st.ServerTime)

	perfdata := fmt.Sprintf("clock_skew_seconds=%d;%d;%d;0 signed_clock_skew_seconds=%d api_latency_ms=%d",
		absSkew, warnSec, critSec, signedSkew, latencyMs)

	switch {
	case absSkew > uint64(critSec):
		return writeStatusWithPerfdata(stdout, "PaymosTime", ExitCritical,
			fmt.Sprintf("clock skew %ds exceeds critical threshold %ds (server_time=%d, local_time=%d, latency=%dms)",
				absSkew, critSec, st.ServerTime, localUnix, latencyMs), perfdata)
	case absSkew > uint64(warnSec):
		return writeStatusWithPerfdata(stdout, "PaymosTime", ExitWarning,
			fmt.Sprintf("clock skew %ds exceeds warning threshold %ds (server_time=%d, local_time=%d, latency=%dms)",
				absSkew, warnSec, st.ServerTime, localUnix, latencyMs), perfdata)
	default:
		return writeStatusWithPerfdata(stdout, "PaymosTime", ExitOK,
			fmt.Sprintf("API reachable, clock skew %ds (server_time=%d, latency=%dms)",
				absSkew, st.ServerTime, latencyMs), perfdata)
	}
}

func runBalancesCheck(ctx context.Context, stdout io.Writer, apiURL string, timeout time.Duration, asset, warningMinRaw, criticalMinRaw, apiKeyFile, apiSecretFile string, opts Options) int {
	normalizedAsset := strings.ToUpper(strings.TrimSpace(asset))
	if normalizedAsset == "" {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, "--asset is required (USDT, USDC, USD1, DAI, or XAUT)")
	}
	if !paymos.IsSupportedAsset(normalizedAsset) {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, fmt.Sprintf("unsupported --asset %q (supported: USDT, USDC, USD1, DAI, XAUT)", normalizedAsset))
	}

	var (
		hasWarn bool
		warnMin paymos.Decimal
		hasCrit bool
		critMin paymos.Decimal
		err     error
	)
	if strings.TrimSpace(warningMinRaw) != "" {
		warnMin, err = paymos.ParseNonNegativeDecimal(warningMinRaw)
		if err != nil {
			return writeStatus(stdout, "PaymosBalances", ExitUnknown, fmt.Sprintf("invalid --warning-min: %s", sanitizeError(err)))
		}
		hasWarn = true
	}
	if strings.TrimSpace(criticalMinRaw) != "" {
		critMin, err = paymos.ParseNonNegativeDecimal(criticalMinRaw)
		if err != nil {
			return writeStatus(stdout, "PaymosBalances", ExitUnknown, fmt.Sprintf("invalid --critical-min: %s", sanitizeError(err)))
		}
		hasCrit = true
	}
	if hasWarn && hasCrit && warnMin.LessThan(critMin) {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, "--warning-min must be greater than or equal to --critical-min")
	}

	apiKey, err := loadSecretValue(apiKeyFile, "PAYMOS_API_KEY", opts.LookupEnv)
	if err != nil {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, sanitizeError(err))
	}
	apiSecret, err := loadSecretValue(apiSecretFile, "PAYMOS_API_SECRET", opts.LookupEnv)
	if err != nil {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, sanitizeError(err))
	}

	meta, err := paymos.ValidateCredentials(apiKey, apiSecret)
	if err != nil {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, sanitizeError(err))
	}
	if meta.Role != paymos.KeyRolePayout {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, "GET /v1/balances requires a Payout key (rk_live_* or rk_test_*), got a Payment key (pk_*)")
	}

	clientOpts, err := buildClientOptions(apiURL, timeout, opts)
	if err != nil {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, sanitizeError(err))
	}

	client, err := paymos.NewClient(apiKey, apiSecret, clientOpts...)
	if err != nil {
		return writeStatus(stdout, "PaymosBalances", ExitUnknown, sanitizeError(err))
	}

	start := opts.Clock()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	balances, err := client.GetBalances(reqCtx)
	latencyMs := opts.Clock().Sub(start).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	if err != nil {
		var apiErr *paymos.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 && apiErr.StatusCode != http.StatusTooManyRequests {
			return writeStatus(stdout, "PaymosBalances", ExitUnknown, fmt.Sprintf("GET /v1/balances failed: %s", sanitizeError(err)))
		}
		return writeStatus(stdout, "PaymosBalances", ExitCritical, fmt.Sprintf("GET /v1/balances failed: %s", sanitizeError(err)))
	}

	available := paymos.ZeroDecimal()
	present := false
	for _, bal := range balances {
		if strings.EqualFold(strings.TrimSpace(bal.Currency), normalizedAsset) {
			parsed, parseErr := paymos.ParseDecimal(bal.Available)
			if parseErr != nil {
				return writeStatus(stdout, "PaymosBalances", ExitUnknown, "invalid balance amount returned by API")
			}
			available = parsed
			present = true
			break
		}
	}

	warnPerf := ""
	if hasWarn {
		warnPerf = warnMin.String() + ":"
	}
	critPerf := ""
	if hasCrit {
		critPerf = critMin.String() + ":"
	}
	perfdata := fmt.Sprintf("available_balance=%s;%s;%s;0 api_latency_ms=%d",
		available.String(), warnPerf, critPerf, latencyMs)

	presenceNote := ""
	if !present {
		presenceNote = ", asset_present=false"
	}

	switch {
	case hasCrit && available.LessThan(critMin):
		return writeStatusWithPerfdata(stdout, "PaymosBalances", ExitCritical,
			fmt.Sprintf("%s available balance %s is below critical threshold %s (latency=%dms%s)",
				normalizedAsset, available.String(), critMin.String(), latencyMs, presenceNote), perfdata)
	case hasWarn && available.LessThan(warnMin):
		return writeStatusWithPerfdata(stdout, "PaymosBalances", ExitWarning,
			fmt.Sprintf("%s available balance %s is below warning threshold %s (latency=%dms%s)",
				normalizedAsset, available.String(), warnMin.String(), latencyMs, presenceNote), perfdata)
	default:
		return writeStatusWithPerfdata(stdout, "PaymosBalances", ExitOK,
			fmt.Sprintf("%s available balance %s (latency=%dms%s)",
				normalizedAsset, available.String(), latencyMs, presenceNote), perfdata)
	}
}

func runVerifyWebhookCheck(stdin io.Reader, stdout io.Writer, sigFlag, secretFile, secondarySecretFile string, tolerance time.Duration, nowOverride int64, opts Options) int {
	tolSec, err := parseWholePositiveSeconds(tolerance, "--tolerance")
	if err != nil {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, err.Error())
	}
	if tolSec < paymos.MinWebhookToleranceSeconds || tolSec > paymos.MaxWebhookToleranceSeconds {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown,
			fmt.Sprintf("--tolerance must be between %ds and %ds", paymos.MinWebhookToleranceSeconds, paymos.MaxWebhookToleranceSeconds))
	}
	if nowOverride < 0 {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, "--now must be a positive Unix epoch second")
	}

	header := sigFlag
	if header == "" {
		if envSig, ok := opts.LookupEnv("PAYMOS_WEBHOOK_SIGNATURE"); ok {
			header = envSig
		}
	}
	if header == "" {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, "missing X-Webhook-Signature header (pass --signature or set PAYMOS_WEBHOOK_SIGNATURE)")
	}

	primarySecret, err := loadSecretValue(secretFile, "PAYMOS_WEBHOOK_SECRET", opts.LookupEnv)
	if err != nil {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, sanitizeError(err))
	}
	if err := paymos.ValidateWebhookSecret(primarySecret); err != nil {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, sanitizeError(err))
	}

	secrets := []string{primarySecret}
	if secondarySecretFile != "" {
		sec, err := readSecretFile(secondarySecretFile, "secondary webhook secret")
		if err != nil {
			return writeStatus(stdout, "PaymosWebhook", ExitUnknown, sanitizeError(err))
		}
		if err := paymos.ValidateWebhookSecret(sec); err != nil {
			return writeStatus(stdout, "PaymosWebhook", ExitUnknown, sanitizeError(err))
		}
		secrets = append(secrets, sec)
	} else if envSec, ok := opts.LookupEnv("PAYMOS_WEBHOOK_SECRET_SECONDARY"); ok && envSec != "" {
		if err := paymos.ValidateWebhookSecret(envSec); err != nil {
			return writeStatus(stdout, "PaymosWebhook", ExitUnknown, sanitizeError(err))
		}
		secrets = append(secrets, envSec)
	}

	if stdin == nil {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, "missing webhook payload on stdin")
	}
	rawBody, err := io.ReadAll(io.LimitReader(stdin, paymos.MaxWebhookPayloadBytes+1))
	if err != nil {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, fmt.Sprintf("failed to read webhook payload: %s", sanitizeError(err)))
	}
	if len(rawBody) > paymos.MaxWebhookPayloadBytes {
		return writeStatus(stdout, "PaymosWebhook", ExitUnknown, "webhook payload exceeds maximum 2 MiB size limit")
	}

	now := opts.Clock().Unix()
	if nowOverride > 0 {
		now = nowOverride
	}

	res, err := paymos.VerifyWebhook(header, rawBody, secrets, now, tolSec)
	if err != nil {
		return writeStatus(stdout, "PaymosWebhook", ExitCritical, paymos.ErrWebhookVerificationFailed.Error())
	}

	meta := fmt.Sprintf("timestamp=%d", res.Timestamp)
	if res.EventID != "" {
		meta = fmt.Sprintf("event_id=%s, %s", res.EventID, meta)
	}
	if res.EventType != "" {
		meta = fmt.Sprintf("event_type=%s, %s", res.EventType, meta)
	}
	return writeStatus(stdout, "PaymosWebhook", ExitOK, fmt.Sprintf("signature verified (%s)", meta))
}

func buildClientOptions(apiURL string, timeout time.Duration, opts Options) ([]paymos.ClientOption, error) {
	clientOpts := make([]paymos.ClientOption, 0, len(opts.ClientOptions)+4)
	clientOpts = append(clientOpts,
		paymos.WithTimeout(timeout),
		paymos.WithClock(opts.Clock),
		paymos.WithUserAgent("paymos-sensu/"+sanitizeVersionToken(opts.Version)),
	)

	// Production path always enforces canonical host validation unless test options override it.
	if len(opts.ClientOptions) == 0 {
		clientOpts = append(clientOpts, paymos.WithBaseURL(apiURL))
	} else {
		if apiURL != "" && apiURL != paymos.CanonicalAPIBaseURL {
			clientOpts = append(clientOpts, paymos.WithBaseURL(apiURL))
		}
		clientOpts = append(clientOpts, opts.ClientOptions...)
	}
	return clientOpts, nil
}

func sanitizeVersionToken(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || paymos.HasControlOrC1(v) {
		return "dev"
	}
	return v
}

func loadSecretValue(filePath, envName string, lookup func(string) (string, bool)) (string, error) {
	if strings.TrimSpace(filePath) != "" {
		return readSecretFile(filePath, envName)
	}
	if val, ok := lookup(envName); ok && val != "" {
		return val, nil
	}
	return "", fmt.Errorf("missing %s (set %s environment variable or pass the corresponding secret file flag)", envName, envName)
}

func readSecretFile(path, label string) (string, error) {
	if paymos.HasControlOrC1(path) {
		return "", fmt.Errorf("%s file path contains invalid characters", label)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot read %s file: %s", label, sanitizeError(err))
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed reading %s file: %s", label, sanitizeError(err))
	}
	if len(data) > maxSecretFileBytes {
		return "", fmt.Errorf("%s file exceeds maximum %d byte limit", label, maxSecretFileBytes)
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", fmt.Errorf("%s file is empty", label)
	}
	return val, nil
}

func parseWholeNonNegativeSeconds(d time.Duration, flagName string) (int64, error) {
	if d < 0 {
		return 0, fmt.Errorf("%s must be non-negative", flagName)
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("%s must be specified in whole seconds", flagName)
	}
	return int64(d / time.Second), nil
}

func parseWholePositiveSeconds(d time.Duration, flagName string) (int64, error) {
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", flagName)
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("%s must be specified in whole seconds", flagName)
	}
	return int64(d / time.Second), nil
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a) - uint64(b)
	}
	if b == math.MaxInt64 && a == math.MinInt64 {
		return math.MaxUint64
	}
	return uint64(b) - uint64(a)
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	return paymos.ScrubTerminalText(paymos.RedactSecrets(err.Error()))
}

func scrubCheckMessage(s string) string {
	clean := paymos.ScrubTerminalText(paymos.RedactSecrets(s))
	return strings.ReplaceAll(clean, "|", "/")
}

func statusLabel(code int) string {
	switch code {
	case ExitOK:
		return "OK"
	case ExitWarning:
		return "WARNING"
	case ExitCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

func writeStatus(w io.Writer, prefix string, code int, detail string) int {
	_, _ = fmt.Fprintf(w, "%s %s: %s\n", prefix, statusLabel(code), scrubCheckMessage(detail))
	return code
}

func writeStatusWithPerfdata(w io.Writer, prefix string, code int, detail, perfdata string) int {
	_, _ = fmt.Fprintf(w, "%s %s: %s | %s\n", prefix, statusLabel(code), scrubCheckMessage(detail), scrubCheckMessage(perfdata))
	return code
}

func writeUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage: sensu-paymos-check [options]

Sensu Go check plugin for the Paymos Merchant API (https://api.paymos.io).

Modes:
  --mode time            Check GET /v1/time reachability and clock skew (default)
  --mode balances        Check GET /v1/balances available balance thresholds (requires Payout key rk_live_*/rk_test_*)
  --mode verify-webhook  Verify X-Webhook-Signature against raw payload bytes on stdin

Common Options:
  --api-url string       Paymos API base URL (default "https://api.paymos.io")
  --timeout duration     HTTP request timeout, 1s..30s (default 15s)
  --version              Print version and exit
  --help, -h             Show this help message

Time Mode Options:
  --warning-skew duration   Clock skew WARNING threshold (default 30s)
  --critical-skew duration  Clock skew CRITICAL threshold (default 120s)

Balances Mode Options:
  --asset string            Supported asset: USDT, USDC, USD1, DAI, or XAUT
  --warning-min string      Minimum available balance WARNING threshold (exact decimal)
  --critical-min string     Minimum available balance CRITICAL threshold (exact decimal)
  --api-key-file string     Path to file with Paymos Payout API key (or env PAYMOS_API_KEY)
  --api-secret-file string  Path to file with Paymos API secret (or env PAYMOS_API_SECRET)

Webhook Verification Options:
  --signature string                      X-Webhook-Signature header (or env PAYMOS_WEBHOOK_SIGNATURE)
  --webhook-secret-file string            Path to file with webhook secret (or env PAYMOS_WEBHOOK_SECRET)
  --webhook-secret-secondary-file string  Optional rotating secret file (or env PAYMOS_WEBHOOK_SECRET_SECONDARY)
  --tolerance duration                    Replay window 1s..3600s (default 300s)
  --now int                               Optional Unix timestamp override for deterministic verification
`)
}
