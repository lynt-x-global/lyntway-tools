package detect

import (
	"regexp"
	"testing"
)

// A tenant's phrase, sent by an encoder that writes every non-ASCII
// character as a \u escape. Found by sending "F\u0430lcon Ridge" (a
// Cyrillic a) and "Fal\u200bcon Ridge" through a running gateway with a
// rule blocking "Falcon Ridge": the escaped view held only the escaped
// word, so the two words were never seen together, and a custom class was
// not reported from an escape view at all.
func TestATenantPhraseIsFoundThroughJSONEscapes(t *testing.T) {
	rs := NewRuleset("t", []Rule{{
		ID: "c", Class: "custom.codename", Confidence: ConfidenceHigh, Priority: 10,
		Pattern: regexp.MustCompile(`(?i)\bFalcon(?:[\s\p{Zs}\-_./]|\\[nrt])+Ridge\b`),
	}})
	for name, body := range map[string]string{
		"homoglyph in the first word":  "{\"content\":\"The F\\u0430lcon Ridge budget\"}",
		"zero-width in the first word": "{\"content\":\"The Fal\\u200bcon Ridge budget\"}",
		"homoglyph in the last word":   "{\"content\":\"The Falcon Rid\\u0435 budget\"}",
		"no-break space between":       "{\"content\":\"The Falcon\\u00a0Ridge budget\"}",
		"en dash between":              "{\"content\":\"The Falcon\\u2013Ridge budget\"}",
	} {
		spans, _ := rs.ScanDecoded([]byte(body))
		if name == "homoglyph in the last word" {
			// "Ride" is not "Ridge": a control, so a match here would mean
			// the view invented text rather than decoded it.
			if len(spans) != 0 {
				t.Errorf("%s: matched %q, which does not spell the term", name, spans[0].Value)
			}
			continue
		}
		if len(spans) != 1 || spans[0].Class != "custom.codename" {
			t.Errorf("%s: spans = %+v, want one custom.codename", name, spans)
		}
	}
}

// The widening is for a tenant's terms. A built-in heuristic must still
// not be reported from an escape view: a name or a phone-shaped number in
// a JSON string's escapes stays unreported, exactly as before.
func TestAnEscapeViewStillReportsOnlyCredentialsAndTenantTerms(t *testing.T) {
	for _, c := range []Class{"pii.email", "pii.phone", "pci.card_number", "customer", "custom"} {
		want := c == "custom"
		if got := confinedViewMayReport(c); got != want {
			t.Errorf("confinedViewMayReport(%q) = %v, want %v", c, got, want)
		}
	}
	for _, c := range []Class{"secret.aws_access_key", "custom.codename"} {
		if !confinedViewMayReport(c) {
			t.Errorf("confinedViewMayReport(%q) = false", c)
		}
	}
}
