package guardrail

import (
	"testing"
	"time"

	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// The package is exercised end to end through both programs that answer
// these contracts (httpapi's LiteLLM and webhook tests, and cmd/lyntway's
// CE tests). What is tested here is what neither of them can reach.

// An exchange outlives its request check, and not its time to live.
func TestExchangesExpire(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	x := &Exchanges{Now: func() time.Time { return now }}
	scope, err := tokenize.NewScope(make([]byte, tokenize.KeySize), tokenize.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	x.Keep("caller\x00call-1", scope)
	if x.Find("caller\x00call-1") != scope {
		t.Fatal("a kept exchange was not found")
	}
	if x.Find("other\x00call-1") != nil {
		t.Error("another caller naming the same call id reached this caller's exchange")
	}
	now = now.Add(ExchangeTTL + time.Second)
	if x.Find("caller\x00call-1") != nil {
		t.Error("an expired exchange was still handed out")
	}
}

// Texts go out as one document and come back at their own length, or not
// at all.
func TestTextsRoundTripAndRefuseAnotherLength(t *testing.T) {
	doc, err := TextsDocument([]string{"a <b>", "c\nd"})
	if err != nil {
		t.Fatal(err)
	}
	back, err := TextsFrom(doc, 2)
	if err != nil || back[0] != "a <b>" || back[1] != "c\nd" {
		t.Fatalf("round trip: %q %v", back, err)
	}
	if _, err := TextsFrom(doc, 3); err == nil {
		t.Error("a document of two texts was accepted as three")
	}
}

// A refusal names each class by its human name with the identifier beside
// it, and never a value.
func TestBlockedReasonNamesClassesNotValues(t *testing.T) {
	got := BlockedReason(receipt.DirectionRequest, []string{"pci.card_number"}, "rcpt_x", "here")
	for _, want := range []string{"pci.card_number", "rcpt_x", "this request"} {
		if !contains(got, want) {
			t.Errorf("%q does not say %q", got, want)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
