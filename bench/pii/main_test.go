package main

import (
	"fmt"
	"strings"
	"testing"
)

// The scorer's own arithmetic. A wrong checksum here would move a value
// between "missed" and "refused on purpose" in the published table.
func TestChecksums(t *testing.T) {
	for _, c := range []struct {
		name string
		ok   bool
		got  bool
	}{
		{"luhn valid", true, luhn("4111111111111111")},
		{"luhn invalid", false, luhn("4111111111111112")},
		{"iban valid", true, mod97("GB29 NWBK 6016 1331 9268 19")},
		{"iban invalid", false, mod97("GB29 NWBK 6016 1331 9268 18")},
		{"aba valid", true, aba("021000021")},
		{"aba invalid", false, aba("021000022")},
	} {
		if c.got != c.ok {
			t.Errorf("%s: got %v", c.name, c.got)
		}
	}
}

// Gretel's spans count code points. A document with an accent before a
// span must still land on the span's bytes.
func TestSpansAreCodePointsNotBytes(t *testing.T) {
	text := "Expéditeur: a@b.co"
	offs := byteOffsets(text)
	start, end := 12, 18 // code points of "a@b.co"
	if got := text[offs[start]:offs[end]]; got != "a@b.co" {
		t.Errorf("span read as %q", got)
	}
}

// The adjusted recall takes out of the denominator only what the rules
// refuse by construction, and takes the same values out of the numerator:
// a found value that failed its checksum must not count as well-formed
// recall.
func TestDecisionsArithmetic(t *testing.T) {
	r := results{Labels: []*labelStats{
		{Label: "iban", Attempted: true, Labelled: 10, Found: 8, Valid: 8, ValidFound: 7},
		{Label: "email", Attempted: true, Labelled: 10, Found: 9, WithAt: 9, WithAtFound: 9},
		{Label: "bban", Attempted: true, Labelled: 5, Found: 0},
		{Label: "name", Attempted: false, Labelled: 100},
	}}
	var b strings.Builder
	writeDecisions(func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }, r)
	for _, want := range []string{
		"Of 25 attempted labels, 3 hold a value",
		"recall is 72.7% (16/22)",
		"Without the 5 BBANs too, which are not attempted by decision, it is 94.1% (16/17)",
		"1 that pass the check are missed",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
