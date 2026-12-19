package paymos

import "testing"

func TestDecimalExactComparisonNoFloatDrift(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0", "0.00", 0},
		{"-0", "0", 0},
		{"-0.00", "0.000000", 0},
		{"100", "100.00", 0},
		{"100.000001", "100.000000", 1},
		{"99.999999", "100", -1},
		{"0.000001", "0.000002", -1},
		// Precision beyond float64's 53-bit significand (~15-17 digits):
		{"9007199254740993.00", "9007199254740992.00", 1},
		{"99999999999999999.01", "99999999999999999.00", 1},
		{"99999999999999999.000001", "99999999999999999.000002", -1},
		{"123456789012345678901234567890.123456", "123456789012345678901234567890.123455", 1},
		{"-1.50", "1.50", -1},
		{"-1.50", "-1.500", 0},
		{"-1.51", "-1.50", -1},
	}

	for _, tc := range cases {
		da, err := ParseDecimal(tc.a)
		if err != nil {
			t.Fatalf("ParseDecimal(%q) unexpected error: %v", tc.a, err)
		}
		db, err := ParseDecimal(tc.b)
		if err != nil {
			t.Fatalf("ParseDecimal(%q) unexpected error: %v", tc.b, err)
		}
		if got := da.Cmp(db); got != tc.want {
			t.Fatalf("Cmp(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := db.Cmp(da); got != -tc.want {
			t.Fatalf("Cmp(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestDecimalInvalidInputsRejected(t *testing.T) {
	invalid := []string{
		"",
		" ",
		" 10.00",
		"10.00 ",
		"+10.00",
		".50",
		"10.",
		"10..00",
		"01",
		"00.50",
		"1e5",
		"1E-2",
		"NaN",
		"Inf",
		"-",
		"abc",
		"10,00",
		"10.00\n",
	}
	for _, raw := range invalid {
		if _, err := ParseDecimal(raw); err == nil {
			t.Fatalf("expected ParseDecimal(%q) to fail", raw)
		}
	}

	for _, neg := range []string{"-0.01", "-0", "-0.00"} {
		if _, err := ParseNonNegativeDecimal(neg); err == nil {
			t.Fatalf("expected ParseNonNegativeDecimal(%q) to fail", neg)
		}
	}
	d, err := ParseNonNegativeDecimal("0.000001")
	if err != nil || d.String() != "0.000001" {
		t.Fatalf("unexpected XAUT threshold parse result: d=%q err=%v", d.String(), err)
	}
}
