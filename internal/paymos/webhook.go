package paymos

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrWebhookVerificationFailed is the uniform fail-closed error returned for every
// webhook verification failure to prevent configuration and failure-mode oracles.
var ErrWebhookVerificationFailed = errors.New("webhook signature verification failed")

var dummyWebhookKey = []byte("sensu-paymos-constant-time-dummy-key-v1")

// WebhookVerifyResult holds sanitized metadata returned after successful verification.
type WebhookVerifyResult struct {
	Valid     bool   `json:"valid"`
	Timestamp int64  `json:"timestamp"`
	EventID   string `json:"event_id,omitempty"`
	EventType string `json:"event_type,omitempty"`
	Version   int    `json:"version,omitempty"`
}

// SignWebhook computes a canonical Paymos X-Webhook-Signature header:
//
//	t={unix},v1={64-lower-hex}
//
// where v1 is lowercase hex HMAC-SHA256 over "{t}.{raw_body}".
func SignWebhook(secret string, timestampUnix int64, rawBody []byte) (string, error) {
	if err := ValidateWebhookSecret(secret); err != nil {
		return "", err
	}
	if timestampUnix <= 0 {
		return "", errors.New("webhook timestamp must be a positive Unix epoch second")
	}
	if len(rawBody) > MaxWebhookPayloadBytes {
		return "", errors.New("webhook payload exceeds maximum 2 MiB size limit")
	}

	tsStr := strconv.FormatInt(timestampUnix, 10)
	digest := computeWebhookHMAC([]byte(secret), tsStr, rawBody)
	return "t=" + tsStr + ",v1=" + hex.EncodeToString(digest), nil
}

// SignWebhookDual computes a dual-v1 rotation X-Webhook-Signature header:
//
//	t={unix},v1={primary_64_lower_hex},v1={secondary_64_lower_hex}
func SignWebhookDual(primarySecret, secondarySecret string, timestampUnix int64, rawBody []byte) (string, error) {
	if err := ValidateWebhookSecret(primarySecret); err != nil {
		return "", errors.New("primary webhook secret: " + err.Error())
	}
	if err := ValidateWebhookSecret(secondarySecret); err != nil {
		return "", errors.New("secondary webhook secret: " + err.Error())
	}
	if timestampUnix <= 0 {
		return "", errors.New("webhook timestamp must be a positive Unix epoch second")
	}
	if len(rawBody) > MaxWebhookPayloadBytes {
		return "", errors.New("webhook payload exceeds maximum 2 MiB size limit")
	}

	tsStr := strconv.FormatInt(timestampUnix, 10)
	primaryHex := hex.EncodeToString(computeWebhookHMAC([]byte(primarySecret), tsStr, rawBody))
	secondaryHex := hex.EncodeToString(computeWebhookHMAC([]byte(secondarySecret), tsStr, rawBody))
	return "t=" + tsStr + ",v1=" + primaryHex + ",v1=" + secondaryHex, nil
}

// VerifyWebhook verifies a Paymos X-Webhook-Signature header against exact raw body bytes,
// one or more signing secrets, the current Unix timestamp, and a replay tolerance window (1..3600s).
//
// Security properties:
//   - Constant-time hmac.Equal comparison across all configured secrets and all v1= digests without short-circuiting.
//   - Overflow-safe int64 -> uint64 timestamp skew check.
//   - Strict limits: <= 2 MiB body, <= 4096 B header, <= 32 segments, <= 10 v1= signatures.
//   - Uniform fail-closed ErrWebhookVerificationFailed on any failure.
func VerifyWebhook(header string, rawBody []byte, secrets []string, nowUnix int64, toleranceSeconds int64) (WebhookVerifyResult, error) {
	if len(rawBody) > MaxWebhookPayloadBytes {
		return WebhookVerifyResult{}, ErrWebhookVerificationFailed
	}

	parsed, headerOK := parseWebhookHeader(header)
	if !headerOK {
		return WebhookVerifyResult{}, ErrWebhookVerificationFailed
	}

	validSecrets := collectValidWebhookSecrets(secrets)
	if len(validSecrets) == 0 {
		dummyExpected := computeWebhookHMAC(dummyWebhookKey, parsed.timestampStr, rawBody)
		var sink bool
		for _, candidate := range parsed.v1Digests {
			if hmac.Equal(dummyExpected, candidate) {
				sink = true
			}
		}
		_ = sink
		return WebhookVerifyResult{}, ErrWebhookVerificationFailed
	}

	skewOK := withinWebhookSkew(nowUnix, parsed.timestamp, toleranceSeconds)

	matched := false
	for _, secret := range validSecrets {
		expected := computeWebhookHMAC(secret, parsed.timestampStr, rawBody)
		for _, candidate := range parsed.v1Digests {
			if hmac.Equal(expected, candidate) {
				matched = true
			}
		}
	}

	if !skewOK || !matched {
		return WebhookVerifyResult{}, ErrWebhookVerificationFailed
	}

	res := WebhookVerifyResult{
		Valid:     true,
		Timestamp: parsed.timestamp,
	}
	extractWebhookEnvelopeMetadata(rawBody, &res)
	return res, nil
}

func computeWebhookHMAC(secret []byte, timestampStr string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestampStr))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

func withinWebhookSkew(nowUnix, tsUnix, toleranceSeconds int64) bool {
	if nowUnix < 0 || tsUnix <= 0 {
		return false
	}
	if toleranceSeconds < MinWebhookToleranceSeconds || toleranceSeconds > MaxWebhookToleranceSeconds {
		return false
	}
	var diff uint64
	if nowUnix >= tsUnix {
		diff = uint64(nowUnix) - uint64(tsUnix)
	} else {
		diff = uint64(tsUnix) - uint64(nowUnix)
	}
	return diff <= uint64(toleranceSeconds)
}

type parsedWebhookHeader struct {
	timestamp    int64
	timestampStr string
	v1Digests    [][]byte
}

func parseWebhookHeader(header string) (parsedWebhookHeader, bool) {
	if len(header) == 0 || len(header) > MaxWebhookHeaderBytes {
		return parsedWebhookHeader{}, false
	}
	for i := 0; i < len(header); i++ {
		b := header[i]
		if b < 0x20 || b >= 0x7F {
			return parsedWebhookHeader{}, false
		}
	}

	parts := strings.Split(header, ",")
	if len(parts) > MaxWebhookHeaderSegments {
		return parsedWebhookHeader{}, false
	}

	var (
		hasTimestamp bool
		timestamp    int64
		timestampStr string
		v1Digests    [][]byte
	)

	for _, rawPart := range parts {
		part := trimASCIISpaces(rawPart)
		if len(part) == 0 {
			return parsedWebhookHeader{}, false
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return parsedWebhookHeader{}, false
		}
		key := part[:eq]
		val := part[eq+1:]
		if strings.IndexByte(key, ' ') != -1 || strings.IndexByte(val, ' ') != -1 {
			return parsedWebhookHeader{}, false
		}

		switch key {
		case "t":
			if hasTimestamp {
				return parsedWebhookHeader{}, false
			}
			ts, ok := parsePositiveCanonicalTimestamp(val)
			if !ok {
				return parsedWebhookHeader{}, false
			}
			hasTimestamp = true
			timestamp = ts
			timestampStr = val
		case "v1":
			if len(v1Digests) >= MaxWebhookSignaturesPerHeader {
				return parsedWebhookHeader{}, false
			}
			if len(val) != 64 || !isLowerHex(val) {
				return parsedWebhookHeader{}, false
			}
			digest, err := hex.DecodeString(val)
			if err != nil || len(digest) != sha256.Size {
				return parsedWebhookHeader{}, false
			}
			v1Digests = append(v1Digests, digest)
		default:
			if !isFutureVersionKey(key) || !isEvenHex(val) {
				return parsedWebhookHeader{}, false
			}
		}
	}

	if !hasTimestamp || len(v1Digests) == 0 {
		return parsedWebhookHeader{}, false
	}

	return parsedWebhookHeader{
		timestamp:    timestamp,
		timestampStr: timestampStr,
		v1Digests:    v1Digests,
	}, true
}

func parsePositiveCanonicalTimestamp(val string) (int64, bool) {
	if len(val) < 1 || len(val) > 19 || val[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0, false
		}
	}
	ts, err := strconv.ParseInt(val, 10, 64)
	if err != nil || ts <= 0 {
		return 0, false
	}
	return ts, true
}

func isLowerHex(val string) bool {
	if len(val) == 0 {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func isEvenHex(val string) bool {
	if len(val) < 2 || len(val)%2 != 0 {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		ok := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !ok {
			return false
		}
	}
	return true
}

func isFutureVersionKey(key string) bool {
	if len(key) < 2 || key[0] != 'v' || key[1] == '0' {
		return false
	}
	for i := 1; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}

func trimASCIISpaces(s string) string {
	start := 0
	for start < len(s) && s[start] == ' ' {
		start++
	}
	end := len(s)
	for end > start && s[end-1] == ' ' {
		end--
	}
	return s[start:end]
}

func collectValidWebhookSecrets(raw []string) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([][]byte, 0, len(raw))
	for _, s := range raw {
		if s == "" {
			continue
		}
		if err := ValidateWebhookSecret(s); err != nil {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, []byte(s))
		if len(out) >= MaxWebhookSecrets {
			break
		}
	}
	return out
}

// ValidateWebhookSecret validates a Paymos webhook signing secret (whsec_* or opaque secret)
// while rejecting API keys, API secrets, widget tokens, whitespace, and control characters.
func ValidateWebhookSecret(s string) error {
	if len(s) == 0 {
		return errors.New("webhook signing secret is required")
	}
	if len(s) > maxAPISecretBytes {
		return errors.New("webhook signing secret exceeds maximum length")
	}
	if !utf8.ValidString(s) || HasControlOrC1(s) {
		return errors.New("webhook signing secret must be valid UTF-8 without control characters")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("webhook signing secret must not contain leading or trailing whitespace")
	}
	lower := strings.ToLower(s)
	if lower == "whsec_" || lower == "whsec_live_" || lower == "whsec_test_" {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	for _, forbidden := range []string{"pk_live_", "pk_test_", "rk_live_", "rk_test_", "sk_live_", "sk_test_", "wgt_"} {
		if strings.HasPrefix(lower, forbidden) {
			return errors.New("webhook signing secret must not be a Paymos API key, API secret, or widget token")
		}
	}
	return nil
}

func extractWebhookEnvelopeMetadata(rawBody []byte, target *WebhookVerifyResult) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return
	}
	var env struct {
		EventID   string `json:"event_id"`
		EventType string `json:"event_type"`
		Version   int    `json:"version"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return
	}
	if env.EventID != "" && !HasControlOrC1(env.EventID) && len(env.EventID) <= 128 {
		target.EventID = ScrubTerminalText(RedactSecrets(env.EventID))
	}
	if env.EventType != "" && !HasControlOrC1(env.EventType) && len(env.EventType) <= 128 {
		target.EventType = ScrubTerminalText(RedactSecrets(env.EventType))
	}
	if env.Version > 0 {
		target.Version = env.Version
	}
}
