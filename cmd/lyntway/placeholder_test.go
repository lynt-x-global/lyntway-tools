package main

import (
	"strings"
	"testing"
)

// The CLI and the gateway read a README line the same way since the
// placeholder filter moved into detect. Before that, the first line here
// was a finding in `lyntway scan` and nothing at the API, and the x-filled
// Stripe key was the other way round.
func TestPlaceholdersAreNotKeysInTheCLI(t *testing.T) {
	for _, line := range []string{
		"OPENAI_API_KEY=your-api-key-here",
		"ANTHROPIC_API_KEY=YOUR_API_KEY",
		"STRIPE_SECRET_KEY=" + "sk_" + "live_" + strings.Repeat("x", 24),
		"aws_access_key_id = " + "AKIA" + "IOSFODNN7" + "EXAMPLE",
	} {
		if hits := findKeys(line, 1); len(hits) != 0 {
			t.Errorf("findKeys(%q) reported %s, want nothing", line, hits[0].Class)
		}
	}
}
