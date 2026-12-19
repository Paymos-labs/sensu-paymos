package paymos

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxRawErrorSnippetBytes = 256

// ProblemFieldError represents an individual RFC 9457 field validation error item.
type ProblemFieldError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ProblemDetails represents an RFC 9457 application/problem+json error payload.
type ProblemDetails struct {
	Type     string              `json:"type"`
	Title    string              `json:"title"`
	Status   int                 `json:"status"`
	Detail   string              `json:"detail"`
	Code     string              `json:"code"`
	Field    string              `json:"field,omitempty"`
	Instance string              `json:"instance,omitempty"`
	Errors   []ProblemFieldError `json:"errors,omitempty"`
}

// APIError is a typed error returned when the Paymos Merchant API responds with a non-2xx status.
type APIError struct {
	StatusCode int
	Kind       string
	Problem    *ProblemDetails
	RetryAfter time.Duration
	RawSnippet string
}

// ErrorKindForStatus maps HTTP status codes to canonical Paymos error kinds from contract.json.
func ErrorKindForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "validation"
	case http.StatusUnauthorized:
		return "authentication"
	case http.StatusForbidden:
		return "permission"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusGone:
		return "gone"
	case http.StatusTooManyRequests:
		return "rate_limit"
	case http.StatusServiceUnavailable:
		return "unavailable"
	default:
		if status >= 500 {
			return "server"
		}
		return "api"
	}
}

// ParseProblemDetails parses an RFC 9457 JSON body and scrubs every string field through
// RedactSecrets and ScrubTerminalText. Returns nil when body is not a ProblemDetails object.
func ParseProblemDetails(status int, body []byte) *ProblemDetails {
	if len(body) == 0 {
		return nil
	}
	var wire struct {
		Type     *string `json:"type"`
		Title    *string `json:"title"`
		Status   *int    `json:"status"`
		Detail   *string `json:"detail"`
		Code     *string `json:"code"`
		Field    *string `json:"field"`
		Instance *string `json:"instance"`
		Errors   []struct {
			Code    string  `json:"code"`
			Field   *string `json:"field"`
			Message string  `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil
	}
	if wire.Title == nil && wire.Detail == nil && wire.Code == nil && wire.Type == nil {
		return nil
	}

	effectiveStatus := status
	if wire.Status != nil && *wire.Status > 0 {
		effectiveStatus = *wire.Status
	}

	p := &ProblemDetails{
		Status: effectiveStatus,
	}
	if wire.Type != nil {
		p.Type = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Type)), 256)
	}
	if wire.Title != nil {
		p.Title = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Title)), 256)
	}
	if wire.Detail != nil {
		p.Detail = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Detail)), 512)
	}
	if wire.Code != nil {
		p.Code = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Code)), 128)
	}
	if wire.Field != nil {
		p.Field = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Field)), 128)
	}
	if wire.Instance != nil {
		p.Instance = TruncateUTF8(ScrubTerminalText(RedactSecrets(*wire.Instance)), 256)
	}
	if len(wire.Errors) > 0 {
		limit := len(wire.Errors)
		if limit > 16 {
			limit = 16
		}
		p.Errors = make([]ProblemFieldError, 0, limit)
		for _, item := range wire.Errors[:limit] {
			fe := ProblemFieldError{
				Code:    TruncateUTF8(ScrubTerminalText(RedactSecrets(item.Code)), 128),
				Message: TruncateUTF8(ScrubTerminalText(RedactSecrets(item.Message)), 256),
			}
			if item.Field != nil {
				fe.Field = TruncateUTF8(ScrubTerminalText(RedactSecrets(*item.Field)), 128)
			}
			p.Errors = append(p.Errors, fe)
		}
	}
	return p
}

// NewAPIError constructs a scrubbed, bounded APIError from an HTTP status, body, and headers.
// Non-ProblemDetails bodies are never emitted verbatim to prevent leaking raw stack traces or HTML.
func NewAPIError(status int, body []byte, headers http.Header) *APIError {
	apiErr := &APIError{
		StatusCode: status,
		Kind:       ErrorKindForStatus(status),
		Problem:    ParseProblemDetails(status, body),
	}
	if headers != nil {
		if d, ok := parseRetryAfterHeader(headers.Get("Retry-After")); ok {
			apiErr.RetryAfter = d
		}
	}
	if apiErr.Problem == nil && len(body) > 0 && !looksLikeHTMLOrStackTrace(body) {
		snippet := ScrubTerminalText(RedactSecrets(string(body)))
		apiErr.RawSnippet = TruncateUTF8(snippet, maxRawErrorSnippetBytes)
	}
	return apiErr
}

func looksLikeHTMLOrStackTrace(body []byte) bool {
	sample := body
	if len(sample) > 512 {
		sample = sample[:512]
	}
	lower := strings.ToLower(string(sample))
	if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<body") {
		return true
	}
	if strings.Contains(lower, "stack trace") || strings.Contains(lower, "goroutine ") || strings.Contains(lower, "\n\tat ") {
		return true
	}
	return false
}

// Code returns the top-level RFC 9457 error code when present.
func (e *APIError) Code() string {
	if e == nil || e.Problem == nil {
		return ""
	}
	return e.Problem.Code
}

// Error formats a concise, redacted, single-line Sensu-safe error description.
func (e *APIError) Error() string {
	if e == nil {
		return "Paymos API error"
	}
	if e.Problem != nil {
		return FormatProblemDetails(e.StatusCode, e.Problem)
	}
	if e.RawSnippet != "" {
		return fmt.Sprintf("Paymos API HTTP %d (%s): %s", e.StatusCode, e.Kind, e.RawSnippet)
	}
	return fmt.Sprintf("Paymos API HTTP %d (%s)", e.StatusCode, e.Kind)
}

// FormatProblemDetails formats an RFC 9457 ProblemDetails struct cleanly for single-line check output.
func FormatProblemDetails(status int, p *ProblemDetails) string {
	if p == nil {
		return fmt.Sprintf("Paymos API HTTP %d", status)
	}
	effectiveStatus := status
	if effectiveStatus == 0 {
		effectiveStatus = p.Status
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Paymos API HTTP %d", effectiveStatus)
	if p.Code != "" {
		fmt.Fprintf(&b, " [%s]", p.Code)
	}
	switch {
	case p.Detail != "":
		fmt.Fprintf(&b, ": %s", p.Detail)
	case p.Title != "":
		fmt.Fprintf(&b, ": %s", p.Title)
	}
	if p.Field != "" {
		fmt.Fprintf(&b, " (field: %s)", p.Field)
	}
	if len(p.Errors) > 0 {
		parts := make([]string, 0, len(p.Errors))
		for _, fe := range p.Errors {
			var seg strings.Builder
			if fe.Field != "" {
				seg.WriteString(fe.Field)
				seg.WriteString(": ")
			}
			if fe.Message != "" {
				seg.WriteString(fe.Message)
			} else if fe.Code != "" {
				seg.WriteString(fe.Code)
			}
			if fe.Code != "" && fe.Message != "" {
				seg.WriteString(" [")
				seg.WriteString(fe.Code)
				seg.WriteByte(']')
			}
			if seg.Len() > 0 {
				parts = append(parts, seg.String())
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " - %s", strings.Join(parts, "; "))
		}
	}
	return b.String()
}

// ScrubTerminalText removes ANSI/CSI/OSC escape sequences, C0/C1 control characters,
// and Unicode line/paragraph separators while normalizing whitespace to safe spaces.
func ScrubTerminalText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		if s[i] == 0x1B {
			if i+1 < n && s[i+1] == '[' {
				j := i + 2
				for j < n && (s[j] >= 0x30 && s[j] <= 0x3F) {
					j++
				}
				for j < n && (s[j] >= 0x20 && s[j] <= 0x2F) {
					j++
				}
				if j < n && s[j] >= 0x40 && s[j] <= 0x7E {
					j++
				}
				i = j
				continue
			}
			if i+1 < n && s[i+1] == ']' {
				j := i + 2
				for j < n {
					if s[j] == 0x07 {
						j++
						break
					}
					if s[j] == 0x1B && j+1 < n && s[j+1] == '\\' {
						j += 2
						break
					}
					j++
				}
				i = j
				continue
			}
			if i+1 < n && s[i+1] >= 0x40 && s[i+1] <= 0x5F {
				i += 2
				continue
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		i += size
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) || r == 0x2028 || r == 0x2029 {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// TruncateUTF8 truncates s to at most maxBytes without splitting any multi-byte UTF-8 rune.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func parseRetryAfterHeader(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	maxDelay := time.Duration(MaxTimeoutSeconds) * time.Second

	if secs, err := strconv.ParseInt(value, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > int64(MaxTimeoutSeconds) {
			return maxDelay, true
		}
		return time.Duration(secs) * time.Second, true
	} else if errors.Is(err, strconv.ErrRange) && isAllASCIIDigits(value) {
		return maxDelay, true
	}

	when, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	delay := time.Until(when)
	if delay < 0 {
		delay = 0
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	return delay, true
}

func isAllASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
