package main

import "testing"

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
