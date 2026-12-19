package paymos

import "strings"

const (
	redactedPlaceholder = "[REDACTED]"
	maxSensitiveKeyLen  = 25
)

var sensitiveJSONKeys = map[string]struct{}{
	"api_secret":               {},
	"webhook_secret":           {},
	"secondary_webhook_secret": {},
	"previous_secret":          {},
	"signing_secret":           {},
	"secret":                   {},
	"api_key":                  {},
	"payment_api_key":          {},
	"payment_api_secret":       {},
	"payout_api_key":           {},
	"payout_api_secret":        {},
	"authorization":            {},
	"x-webhook-signature":      {},
	"x_webhook_signature":      {},
	"access_token":             {},
	"refresh_token":            {},
	"token":                    {},
	"password":                 {},
	"private_key":              {},
}

var prefixedSecrets = []string{
	"whsec_",
	"pk_live_",
	"pk_test_",
	"rk_live_",
	"rk_test_",
	"sk_live_",
	"sk_test_",
	"wgt_",
	"pk_",
	"rk_",
	"sk_",
}

// RedactSecrets scrubs Paymos API keys, API secrets, widget tokens, webhook secrets,
// HMAC-SHA256 Authorization headers, v1= webhook digests, and JSON-quoted secret fields
// in linear O(N) time without regex backtracking.
func RedactSecrets(input string) string {
	if input == "" {
		return ""
	}
	pass1 := redactJSONSecretFields(input)
	return redactTokensAndSignatures(pass1)
}

func redactJSONSecretFields(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	n := len(s)
	i := 0
	for i < n {
		if s[i] == '"' {
			if nextIdx, ok := tryRedactPlainJSONField(&b, s, i); ok {
				i = nextIdx
				continue
			}
		}
		if s[i] == '\\' && i+1 < n && s[i+1] == '"' {
			if nextIdx, ok := tryRedactEscapedJSONField(&b, s, i); ok {
				i = nextIdx
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func tryRedactPlainJSONField(b *strings.Builder, s string, start int) (int, bool) {
	n := len(s)
	limit := start + 1 + maxSensitiveKeyLen
	if limit > n {
		limit = n
	}

	closeQuote := -1
	for k := start + 1; k < limit; k++ {
		c := s[k]
		if c == '"' {
			closeQuote = k
			break
		}
		if !isSensitiveKeyChar(c) {
			return 0, false
		}
	}
	if closeQuote <= start+1 {
		return 0, false
	}
	if _, ok := sensitiveJSONKeys[strings.ToLower(s[start+1:closeQuote])]; !ok {
		return 0, false
	}

	j := skipJSONWhitespace(s, closeQuote+1)
	if j >= n || s[j] != ':' {
		return 0, false
	}
	j = skipJSONWhitespace(s, j+1)
	if j >= n || s[j] != '"' {
		return 0, false
	}

	valEnd, _ := scanJSONStringEnd(s, j)
	b.WriteString(s[start:j])
	b.WriteByte('"')
	b.WriteString(redactedPlaceholder)
	b.WriteByte('"')
	return valEnd, true
}

func tryRedactEscapedJSONField(b *strings.Builder, s string, start int) (int, bool) {
	n := len(s)
	keyStart := start + 2
	limit := keyStart + maxSensitiveKeyLen
	if limit > n {
		limit = n
	}

	closeBackslash := -1
	for k := keyStart; k < limit; k++ {
		c := s[k]
		if c == '\\' {
			if k+1 < n && s[k+1] == '"' {
				closeBackslash = k
			}
			break
		}
		if !isSensitiveKeyChar(c) {
			return 0, false
		}
	}
	if closeBackslash <= keyStart {
		return 0, false
	}
	if _, ok := sensitiveJSONKeys[strings.ToLower(s[keyStart:closeBackslash])]; !ok {
		return 0, false
	}

	j := skipJSONWhitespace(s, closeBackslash+2)
	if j >= n || s[j] != ':' {
		return 0, false
	}
	j = skipJSONWhitespace(s, j+1)
	if j+1 >= n || s[j] != '\\' || s[j+1] != '"' {
		return 0, false
	}

	valEnd, closed := scanEscapedJSONStringEnd(s, j+2)
	b.WriteString(s[start:j])
	b.WriteString(`\"`)
	b.WriteString(redactedPlaceholder)
	if closed {
		b.WriteString(`\"`)
	}
	return valEnd, true
}

func scanJSONStringEnd(s string, start int) (int, bool) {
	n := len(s)
	i := start + 1
	for i < n {
		c := s[i]
		if c == '\\' {
			if i+1 < n {
				i += 2
				continue
			}
			return n, false
		}
		if c == '"' {
			return i + 1, true
		}
		i++
	}
	return n, false
}

func scanEscapedJSONStringEnd(s string, start int) (int, bool) {
	n := len(s)
	i := start
	for i < n {
		c := s[i]
		if c == '"' {
			return i, false
		}
		if c == '\\' {
			if i+1 >= n {
				return n, false
			}
			next := s[i+1]
			if next == '"' {
				return i + 2, true
			}
			if next == '\\' {
				if i+3 < n && s[i+2] == '\\' && s[i+3] == '"' {
					i += 4
					continue
				}
				i += 2
				continue
			}
			i += 2
			continue
		}
		i++
	}
	return n, false
}

func isSensitiveKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		c == '_' || c == '-'
}

func skipJSONWhitespace(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func redactTokensAndSignatures(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	n := len(s)
	i := 0
	for i < n {
		if isWordBoundaryBefore(s, i) && hasPrefixFold(s[i:], "hmac-sha256") &&
			i+11 < n && (s[i+11] == ' ' || s[i+11] == '\t') {
			j := i + 11
			for j < n && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			end := scanHMACValueEnd(s, j)
			if end > j && isHMACCredentialToken(s[j:end]) {
				b.WriteString("HMAC-SHA256 ")
				b.WriteString(redactedPlaceholder)
				i = end
				continue
			}
		}

		if isWordBoundaryBefore(s, i) && hasPrefixFold(s[i:], "v1=") {
			j := i + 3
			if j < n && isSecretTokenChar(s[j]) {
				b.WriteString("v1=")
				b.WriteString(redactedPlaceholder)
				i = scanSecretTokenEnd(s, j)
				continue
			}
		}

		if isWordBoundaryBefore(s, i) {
			if matchedLen := matchPrefixedSecret(s[i:]); matchedLen > 0 {
				j := i + matchedLen
				if j < n && isSecretTokenChar(s[j]) {
					b.WriteString(redactedPlaceholder)
					i = scanSecretTokenEnd(s, j)
					continue
				}
			}
		}

		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func scanSecretTokenEnd(s string, start int) int {
	n := len(s)
	j := start
	for j < n {
		if isSecretTokenChar(s[j]) {
			j++
			continue
		}
		if s[j] == '.' && j+1 < n && isSecretTokenChar(s[j+1]) {
			j++
			continue
		}
		break
	}
	return j
}

func scanHMACValueEnd(s string, start int) int {
	n := len(s)
	j := start
	for j < n {
		if isSecretTokenChar(s[j]) || s[j] == ':' {
			j++
			continue
		}
		if s[j] == '.' && j+1 < n && (isSecretTokenChar(s[j+1]) || s[j+1] == ':') {
			j++
			continue
		}
		break
	}
	return j
}

func isHMACCredentialToken(tok string) bool {
	if strings.IndexByte(tok, ':') >= 0 {
		return true
	}
	return matchPrefixedSecret(tok) > 0
}

func matchPrefixedSecret(tail string) int {
	for _, prefix := range prefixedSecrets {
		if hasPrefixFold(tail, prefix) {
			return len(prefix)
		}
	}
	return 0
}

func hasPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func isWordBoundaryBefore(s string, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := s[idx-1]
	isAlnum := (prev >= 'A' && prev <= 'Z') ||
		(prev >= 'a' && prev <= 'z') ||
		(prev >= '0' && prev <= '9') ||
		prev == '_'
	return !isAlnum
}

func isSecretTokenChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '+' || c == '/' || c == '='
}
