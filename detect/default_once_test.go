package detect

import "testing"

// Default is shared, so a caller who edits what Rules hands back must not
// be able to change what every other caller scans with. The device
// endpoint, each engine and each tenant's custom rules all hold the same
// pointer now.
func TestTheSharedDefaultCannotBeChangedThroughItsRules(t *testing.T) {
	a, b := Default(), Default()
	if a != b {
		t.Fatal("Default compiled the ruleset again; it is meant to be built once and shared")
	}
	digest, sample := a.Digest(), []byte("card 4111 1111 1111 1111 to jane@example.com")
	before := len(a.Scan(sample))
	if before == 0 {
		t.Fatal("the sample was written to be found and nothing was")
	}

	rules := a.Rules()
	for i := range rules {
		rules[i].Pattern = nil
		rules[i].Class = "tampered"
	}
	rules = rules[:0]
	_ = rules

	if got := Default().Digest(); got != digest {
		t.Errorf("digest changed from %s to %s after a caller edited its copy of the rules", digest, got)
	}
	if got := len(Default().Scan(sample)); got != before {
		t.Errorf("found %d spans after a caller edited its copy of the rules, %d before", got, before)
	}
}
