package paymos

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// CanonicalAPIBaseURL is the single shared Paymos Merchant API host used for
	// both Production (pk_live_* / rk_live_*) and Sandbox (pk_test_* / rk_test_*).
	// See https://paymos.io/docs/overview and https://paymos.io/docs/testing.
	CanonicalAPIBaseURL = "https://api.paymos.io"

	// CanonicalAPIHost is the pinned hostname for the Paymos Merchant API.
	CanonicalAPIHost = "api.paymos.io"

	// RequestTimestampHeader is the canonical Paymos HMAC request timestamp header.
	RequestTimestampHeader = "X-Request-Timestamp"

	// WebhookSignatureHeader is the canonical Paymos webhook signature header.
	WebhookSignatureHeader = "X-Webhook-Signature"

	// MaxAPIResponseBytes caps every Merchant API response body at 2 MiB.
	MaxAPIResponseBytes = 2 * 1024 * 1024

	// MaxWebhookPayloadBytes caps webhook verification payload reads at 2 MiB.
	MaxWebhookPayloadBytes = 2 * 1024 * 1024

	// DefaultWebhookToleranceSeconds is the default replay protection window (5 minutes).
	DefaultWebhookToleranceSeconds = int64(300)

	// MinWebhookToleranceSeconds is the minimum allowed replay tolerance window.
	MinWebhookToleranceSeconds = int64(1)

	// MaxWebhookToleranceSeconds is the maximum allowed replay tolerance window (1 hour).
	MaxWebhookToleranceSeconds = int64(3600)

	// MaxWebhookSignaturesPerHeader caps the number of v1= signatures accepted per header.
	MaxWebhookSignaturesPerHeader = 10

	// MaxWebhookHeaderBytes caps the raw X-Webhook-Signature header length.
	MaxWebhookHeaderBytes = 4096

	// MaxWebhookHeaderSegments caps comma-separated segments in X-Webhook-Signature.
	MaxWebhookHeaderSegments = 32

	// MaxWebhookSecrets caps simultaneous signing secrets (active + rotating).
	MaxWebhookSecrets = 16

	// DefaultTimeoutSeconds is the default HTTP timeout in seconds.
	DefaultTimeoutSeconds = 15

	// MinTimeoutSeconds is the minimum allowed HTTP timeout in seconds.
	MinTimeoutSeconds = 1

	// MaxTimeoutSeconds is the maximum allowed HTTP timeout in seconds.
	MaxTimeoutSeconds = 30

	maxAPIKeyBytes    = 256
	maxAPISecretBytes = 512
	maxDecodePasses   = 3
)

// KeyRole identifies the Paymos Merchant API credential scope.
type KeyRole string

const (
	KeyRolePayment KeyRole = "payment" // pk_live_* / pk_test_*
	KeyRolePayout  KeyRole = "payout"  // rk_live_* / rk_test_*
)

// KeyEnv identifies the Paymos credential environment.
type KeyEnv string

const (
	KeyEnvUnknown KeyEnv = ""
	KeyEnvLive    KeyEnv = "live"
	KeyEnvTest    KeyEnv = "test"
)

// KeyMetadata holds validated scope and environment parsed from a Paymos API key.
type KeyMetadata struct {
	Role KeyRole
	Env  KeyEnv
}

// Stablecoins lists the 4 supported Paymos stablecoins (2 invoice decimal places).
// Gold-backed XAUT is tracked separately in GoldBackedAssets (6 decimal places).
var Stablecoins = []string{"USDT", "USDC", "USD1", "DAI"}

// GoldBackedAssets lists supported gold-backed assets (6 invoice decimal places).
var GoldBackedAssets = []string{"XAUT"}

// SupportedAssets maps each supported Paymos crypto asset to its invoice decimal precision:
// 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
var SupportedAssets = map[string]int{
	"USDT": 2,
	"USDC": 2,
	"USD1": 2,
	"DAI":  2,
	"XAUT": 6,
}

// IsSupportedAsset reports whether code is one of Paymos's 4 stablecoins (USDT, USDC, USD1, DAI)
// or gold-backed XAUT.
func IsSupportedAsset(code string) bool {
	_, ok := SupportedAssets[code]
	return ok
}

// HasControlOrC1 reports whether s contains invalid UTF-8, ASCII control characters (0x00-0x1F, 0x7F),
// C1 control characters (U+0080-U+009F), or Unicode line/paragraph separators (U+2028, U+2029).
func HasControlOrC1(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// ValidateAPIKey validates a Paymos Merchant API key prefix, character set, and length.
// Only pk_live_*, pk_test_*, rk_live_*, and rk_test_* keys are accepted.
func ValidateAPIKey(apiKey string) (KeyMetadata, error) {
	if apiKey == "" {
		return KeyMetadata{}, errors.New("API key is required")
	}
	if len(apiKey) > maxAPIKeyBytes {
		return KeyMetadata{}, errors.New("API key exceeds maximum length")
	}
	if HasControlOrC1(apiKey) {
		return KeyMetadata{}, errors.New("API key must not contain control characters")
	}
	if strings.TrimSpace(apiKey) != apiKey {
		return KeyMetadata{}, errors.New("API key must not contain leading or trailing whitespace")
	}
	for i := 0; i < len(apiKey); i++ {
		b := apiKey[i]
		if b <= 0x20 || b >= 0x7F || b == ':' {
			return KeyMetadata{}, errors.New("API key must contain printable ASCII without whitespace or colons")
		}
	}

	lower := strings.ToLower(apiKey)
	if strings.HasPrefix(lower, "wgt_") {
		return KeyMetadata{}, errors.New("widget tokens (wgt_*) cannot be used for Merchant API HMAC authentication")
	}
	if strings.HasPrefix(lower, "sk_") {
		return KeyMetadata{}, errors.New("API secret (sk_*) was provided where an API key (pk_* or rk_*) is required")
	}
	if strings.HasPrefix(lower, "whsec_") {
		return KeyMetadata{}, errors.New("webhook signing secret (whsec_*) cannot be used as a Merchant API key")
	}

	var (
		meta   KeyMetadata
		suffix string
	)
	switch {
	case strings.HasPrefix(apiKey, "pk_live_"):
		meta = KeyMetadata{Role: KeyRolePayment, Env: KeyEnvLive}
		suffix = apiKey[len("pk_live_"):]
	case strings.HasPrefix(apiKey, "pk_test_"):
		meta = KeyMetadata{Role: KeyRolePayment, Env: KeyEnvTest}
		suffix = apiKey[len("pk_test_"):]
	case strings.HasPrefix(apiKey, "rk_live_"):
		meta = KeyMetadata{Role: KeyRolePayout, Env: KeyEnvLive}
		suffix = apiKey[len("rk_live_"):]
	case strings.HasPrefix(apiKey, "rk_test_"):
		meta = KeyMetadata{Role: KeyRolePayout, Env: KeyEnvTest}
		suffix = apiKey[len("rk_test_"):]
	default:
		return KeyMetadata{}, errors.New("API key must use a canonical Paymos prefix: pk_live_, pk_test_, rk_live_, or rk_test_")
	}

	if len(suffix) == 0 {
		return KeyMetadata{}, errors.New("API key must include key material after its prefix")
	}
	for i := 0; i < len(suffix); i++ {
		b := suffix[i]
		ok := (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '_' || b == '-' || b == '.'
		if !ok {
			return KeyMetadata{}, errors.New("API key suffix contains invalid characters")
		}
	}
	return meta, nil
}

// ValidateAPISecret validates a Paymos Merchant API secret and returns its detected environment.
func ValidateAPISecret(apiSecret string) (KeyEnv, error) {
	if apiSecret == "" {
		return KeyEnvUnknown, errors.New("API secret is required")
	}
	if len(apiSecret) > maxAPISecretBytes {
		return KeyEnvUnknown, errors.New("API secret exceeds maximum length")
	}
	if HasControlOrC1(apiSecret) {
		return KeyEnvUnknown, errors.New("API secret must not contain control characters")
	}
	if strings.TrimSpace(apiSecret) != apiSecret {
		return KeyEnvUnknown, errors.New("API secret must not contain leading or trailing whitespace")
	}

	lower := strings.ToLower(apiSecret)
	switch {
	case strings.HasPrefix(lower, "wgt_"):
		return KeyEnvUnknown, errors.New("widget tokens (wgt_*) cannot be used as an API secret")
	case strings.HasPrefix(lower, "pk_live_"), strings.HasPrefix(lower, "pk_test_"),
		strings.HasPrefix(lower, "rk_live_"), strings.HasPrefix(lower, "rk_test_"):
		return KeyEnvUnknown, errors.New("API key was provided where an API secret is required")
	case strings.HasPrefix(lower, "whsec_"):
		return KeyEnvUnknown, errors.New("webhook signing secret (whsec_*) cannot be used as an API secret")
	case strings.HasPrefix(lower, "sk_live_"):
		if !strings.HasPrefix(apiSecret, "sk_live_") {
			return KeyEnvUnknown, errors.New("API secret prefix must be lowercase sk_live_")
		}
		if len(apiSecret) == len("sk_live_") {
			return KeyEnvUnknown, errors.New("API secret must include secret material after sk_live_")
		}
		return KeyEnvLive, nil
	case strings.HasPrefix(lower, "sk_test_"):
		if !strings.HasPrefix(apiSecret, "sk_test_") {
			return KeyEnvUnknown, errors.New("API secret prefix must be lowercase sk_test_")
		}
		if len(apiSecret) == len("sk_test_") {
			return KeyEnvUnknown, errors.New("API secret must include secret material after sk_test_")
		}
		return KeyEnvTest, nil
	case strings.HasPrefix(lower, "sk_"):
		return KeyEnvUnknown, errors.New("API secret prefix must be sk_live_ or sk_test_")
	default:
		return KeyEnvUnknown, nil
	}
}

// ValidateCredentials validates an API key and secret pair, rejecting invalid prefixes,
// control characters, and live/test environment mismatches.
func ValidateCredentials(apiKey, apiSecret string) (KeyMetadata, error) {
	meta, err := ValidateAPIKey(apiKey)
	if err != nil {
		return KeyMetadata{}, err
	}
	secretEnv, err := ValidateAPISecret(apiSecret)
	if err != nil {
		return KeyMetadata{}, err
	}
	if secretEnv != KeyEnvUnknown && secretEnv != meta.Env {
		return KeyMetadata{}, fmt.Errorf("API key environment (%s) does not match API secret environment (%s)", meta.Env, secretEnv)
	}
	return meta, nil
}

// ParseStrictInt64 parses a canonical base-10 non-negative integer string without spaces or signs.
func ParseStrictInt64(raw string) (int64, bool) {
	if len(raw) == 0 || len(raw) > 19 {
		return 0, false
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}
