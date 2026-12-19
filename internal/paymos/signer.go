package paymos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// SignedHeaders holds canonical Paymos Merchant API HMAC-SHA256 authentication headers.
type SignedHeaders struct {
	Authorization    string
	RequestTimestamp string
	Signature        string
	CanonicalString  string
	BodySHA256       string
}

// CanonicalQuery encodes query parameters per the Paymos HMAC contract:
// RFC 3986 percent-encoding, sorted keys, sorted repeated values, and a leading "?" when non-empty.
func CanonicalQuery(params url.Values) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "" {
			return "", errors.New("query parameter key must not be empty")
		}
		if HasControlOrC1(k) {
			return "", errors.New("query parameter key must not contain control characters")
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	first := true
	for _, k := range keys {
		rawVals := params[k]
		if len(rawVals) == 0 {
			continue
		}
		vals := make([]string, len(rawVals))
		copy(vals, rawVals)
		for _, v := range vals {
			if HasControlOrC1(v) {
				return "", fmt.Errorf("query parameter %q must not contain control characters", k)
			}
		}
		sort.Strings(vals)
		encKey := rfc3986Escape(k)
		for _, v := range vals {
			if first {
				b.WriteByte('?')
				first = false
			} else {
				b.WriteByte('&')
			}
			b.WriteString(encKey)
			b.WriteByte('=')
			b.WriteString(rfc3986Escape(v))
		}
	}
	return b.String(), nil
}

// ValidateRequestPath enforces canonical API path safety across raw and percent-decoded forms.
func ValidateRequestPath(path string) error {
	if path == "" || path[0] != '/' {
		return errors.New("request path must start with '/'")
	}
	if len(path) > 2048 {
		return errors.New("request path exceeds maximum length")
	}
	if strings.ContainsAny(path, "?#\\ \t") {
		return errors.New("request path must not contain query strings, fragments, backslashes, or whitespace")
	}
	if HasControlOrC1(path) {
		return errors.New("request path must not contain control characters")
	}
	for i := 0; i < len(path); i++ {
		if path[i] <= 0x20 || path[i] >= 0x7F {
			return errors.New("request path must contain printable ASCII characters only")
		}
	}
	if strings.Contains(path, "//") {
		return errors.New("request path must not contain empty segments")
	}
	return checkEncodedPathSafety(path)
}

func checkEncodedPathSafety(path string) error {
	if hasDotSegmentOrBackslash(path) {
		return errors.New("path traversal or backslash is not allowed")
	}
	if hasPercentEncodedSlashOrBackslash(path) {
		return errors.New("percent-encoded path separators are not allowed")
	}
	if hasPercentEncodedControlByte(path) {
		return errors.New("percent-encoded control characters are not allowed")
	}

	cur := path
	for pass := 0; pass < maxDecodePasses; pass++ {
		next, err := percentDecodeOnceStrict(cur)
		if err != nil {
			return err
		}
		if HasControlOrC1(next) {
			return errors.New("decoded path contains control characters")
		}
		if hasDotSegmentOrBackslash(next) {
			return errors.New("decoded path contains traversal segment or backslash")
		}
		if hasPercentEncodedSlashOrBackslash(next) {
			return errors.New("multi-encoded path separators are not allowed")
		}
		if hasPercentEncodedControlByte(next) {
			return errors.New("multi-encoded control characters are not allowed")
		}
		if next == cur {
			break
		}
		cur = next
	}
	if next, err := percentDecodeOnceStrict(cur); err != nil || next != cur {
		return errors.New("excessive nested percent-encoding in path")
	}
	return nil
}

func validateQueryPercentEncoding(raw string) error {
	if HasControlOrC1(raw) {
		return errors.New("control characters are not allowed")
	}
	if hasPercentEncodedControlByte(raw) {
		return errors.New("percent-encoded control characters are not allowed")
	}
	decoded, err := percentDecodeOnceStrict(raw)
	if err != nil {
		return err
	}
	if HasControlOrC1(decoded) {
		return errors.New("decoded query contains control characters")
	}
	return nil
}

func hasDotSegmentOrBackslash(p string) bool {
	if strings.ContainsRune(p, '\\') {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func hasPercentEncodedSlashOrBackslash(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		val, ok := decodeHexByte(s[i+1], s[i+2])
		if ok && (val == '/' || val == '\\') {
			return true
		}
	}
	return false
}

func hasPercentEncodedControlByte(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		val, ok := decodeHexByte(s[i+1], s[i+2])
		if ok && (val <= 0x1F || val == 0x7F) {
			return true
		}
	}
	return false
}

func percentDecodeOnceStrict(s string) (string, error) {
	if !strings.ContainsRune(s, '%') {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("malformed percent-encoding")
		}
		val, ok := decodeHexByte(s[i+1], s[i+2])
		if !ok {
			return "", errors.New("malformed percent-encoding")
		}
		b.WriteByte(val)
		i += 2
	}
	return b.String(), nil
}

func decodeHexByte(hi, lo byte) (byte, bool) {
	h, ok1 := fromHexDigit(hi)
	l, ok2 := fromHexDigit(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << 4) | l, true
}

func fromHexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// SignRequest computes canonical Paymos Merchant API HMAC-SHA256 authentication headers:
//
//   - Authorization: HMAC-SHA256 {api_key}:{base64_sig}
//   - X-Request-Timestamp: {unix}
//
// Canonical string format:
//
//	{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_sha256_hex_or_empty}
//
// Empty request bodies sign an empty string "" (never sha256("")).
func SignRequest(apiKey, apiSecret, method, path, canonicalQuery string, body []byte, timestampUnix int64) (SignedHeaders, error) {
	if _, err := ValidateCredentials(apiKey, apiSecret); err != nil {
		return SignedHeaders{}, err
	}
	if timestampUnix <= 0 {
		return SignedHeaders{}, errors.New("request timestamp must be a positive Unix epoch second")
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !isValidHTTPToken(upperMethod) {
		return SignedHeaders{}, errors.New("invalid HTTP method")
	}
	if err := ValidateRequestPath(path); err != nil {
		return SignedHeaders{}, err
	}
	if err := validateCanonicalQuery(canonicalQuery); err != nil {
		return SignedHeaders{}, err
	}
	if canonicalQuery != "" && canonicalQuery[0] != '?' {
		canonicalQuery = "?" + canonicalQuery
	}

	bodyHash := ""
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		bodyHash = hex.EncodeToString(sum[:])
	}

	tsStr := strconv.FormatInt(timestampUnix, 10)
	canonical := tsStr + "\n" + upperMethod + "\n" + path + "\n" + canonicalQuery + "\n" + bodyHash

	mac := hmac.New(sha256.New, []byte(apiSecret))
	_, _ = mac.Write([]byte(canonical))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return SignedHeaders{
		Authorization:    "HMAC-SHA256 " + apiKey + ":" + sig,
		RequestTimestamp: tsStr,
		Signature:        sig,
		CanonicalString:  canonical,
		BodySHA256:       bodyHash,
	}, nil
}

func validateCanonicalQuery(q string) error {
	if q == "" {
		return nil
	}
	if q == "?" {
		return errors.New("canonical query must not be a bare '?'")
	}
	if len(q) > 4096 {
		return errors.New("canonical query exceeds maximum length")
	}
	if strings.ContainsAny(q, "# \t") {
		return errors.New("canonical query must not contain fragments or whitespace")
	}
	if HasControlOrC1(q) {
		return errors.New("canonical query must not contain control characters")
	}
	for i := 0; i < len(q); i++ {
		if q[i] <= 0x20 || q[i] >= 0x7F {
			return errors.New("canonical query must contain printable ASCII characters only")
		}
	}
	if err := validateQueryPercentEncoding(q); err != nil {
		return fmt.Errorf("canonical query is unsafe: %w", err)
	}
	return nil
}

func isValidHTTPToken(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		isSpecial := strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isAlpha && !isDigit && !isSpecial {
			return false
		}
	}
	return true
}

func rfc3986Escape(s string) string {
	var b strings.Builder
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}
