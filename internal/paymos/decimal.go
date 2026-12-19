package paymos

import (
	"errors"
	"math/big"
	"strings"
)

const maxDecimalInputBytes = 128

// Decimal represents an exact arbitrary-precision base-10 decimal value
// backed by math/big.Int to prevent floating-point rounding drift during
// merchant balance threshold comparisons.
type Decimal struct {
	unscaled *big.Int
	scale    int
	text     string
}

// ZeroDecimal returns the exact decimal 0.
func ZeroDecimal() Decimal {
	return Decimal{
		unscaled: big.NewInt(0),
		scale:    0,
		text:     "0",
	}
}

// ParseDecimal strictly parses a canonical base-10 decimal string (e.g. "0", "100", "1250.50", "0.000001", "-5.25").
// Scientific notation, spaces, plus signs, leading zeros ("01"), and malformed strings are rejected.
func ParseDecimal(raw string) (Decimal, error) {
	if raw == "" {
		return Decimal{}, errors.New("decimal value is required")
	}
	if len(raw) > maxDecimalInputBytes {
		return Decimal{}, errors.New("decimal value exceeds maximum length")
	}
	if HasControlOrC1(raw) || strings.TrimSpace(raw) != raw {
		return Decimal{}, errors.New("decimal value must not contain whitespace or control characters")
	}

	s := raw
	negative := false
	if s[0] == '-' {
		negative = true
		s = s[1:]
		if s == "" {
			return Decimal{}, errors.New("decimal value is invalid")
		}
	} else if s[0] == '+' {
		return Decimal{}, errors.New("decimal value must not include a leading '+' sign")
	}

	intPart := s
	fracPart := ""
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		if strings.IndexByte(s[dot+1:], '.') >= 0 {
			return Decimal{}, errors.New("decimal value must contain at most one decimal point")
		}
		intPart = s[:dot]
		fracPart = s[dot+1:]
		if len(intPart) == 0 || len(fracPart) == 0 {
			return Decimal{}, errors.New("decimal value must have digits on both sides of the decimal point")
		}
	}

	if len(intPart) == 0 {
		return Decimal{}, errors.New("decimal integer part is empty")
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return Decimal{}, errors.New("decimal value must not contain leading zeros")
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return Decimal{}, errors.New("decimal value must contain ASCII digits only")
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return Decimal{}, errors.New("decimal fractional part must contain ASCII digits only")
		}
	}

	digits := intPart + fracPart
	unscaled, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		return Decimal{}, errors.New("decimal value could not be parsed")
	}

	text := raw
	if unscaled.Sign() == 0 {
		if negative {
			text = s
		}
	} else if negative {
		unscaled.Neg(unscaled)
	}

	return Decimal{
		unscaled: unscaled,
		scale:    len(fracPart),
		text:     text,
	}, nil
}

// ParseNonNegativeDecimal parses a strict canonical decimal string and rejects negative values
// (including negative zero such as "-0" or "-0.00").
func ParseNonNegativeDecimal(raw string) (Decimal, error) {
	if strings.HasPrefix(raw, "-") {
		return Decimal{}, errors.New("decimal value must be non-negative")
	}
	d, err := ParseDecimal(raw)
	if err != nil {
		return Decimal{}, err
	}
	if d.IsNegative() {
		return Decimal{}, errors.New("decimal value must be non-negative")
	}
	return d, nil
}

// IsNegative reports whether d < 0.
func (d Decimal) IsNegative() bool {
	if d.unscaled == nil {
		return false
	}
	return d.unscaled.Sign() < 0
}

// String returns the canonical decimal string representation.
func (d Decimal) String() string {
	if d.text == "" {
		return "0"
	}
	return d.text
}

// Cmp performs an exact arbitrary-precision comparison between d and other,
// returning -1 if d < other, 0 if d == other, and +1 if d > other.
func (d Decimal) Cmp(other Decimal) int {
	a := d.unscaled
	if a == nil {
		a = big.NewInt(0)
	}
	b := other.unscaled
	if b == nil {
		b = big.NewInt(0)
	}

	if d.scale == other.scale {
		return a.Cmp(b)
	}
	if d.scale < other.scale {
		scaledA := new(big.Int).Mul(a, pow10(other.scale-d.scale))
		return scaledA.Cmp(b)
	}
	scaledB := new(big.Int).Mul(b, pow10(d.scale-other.scale))
	return a.Cmp(scaledB)
}

// LessThan reports whether d < other using exact decimal arithmetic.
func (d Decimal) LessThan(other Decimal) bool {
	return d.Cmp(other) < 0
}

func pow10(n int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
}
