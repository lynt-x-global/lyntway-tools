package govern

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

func oneWayScope(t *testing.T) *tokenize.Scope {
	t.Helper()
	key := make([]byte, tokenize.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generating key: %v", err)
	}
	s, err := tokenize.NewScope(key, tokenize.DiscardStore{})
	if err != nil {
		t.Fatalf("creating scope: %v", err)
	}
	return s
}

// The receipt schema defines tokenisation as reversible substitution. When
// the deployment retains nothing, claiming it would promise a customer a
// recovery that cannot happen — so the receipt must say redact, which is
// what actually occurred.
func TestOneWayScopeIsReportedAsRedaction(t *testing.T) {
	e, _ := testEngine(t)

	res, err := e.Govern(req("rcpt_oneway", "mail priya@acme.co.in about it", oneWayScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}

	if res.Decision != receipt.DecisionRedact {
		t.Errorf("decision = %q, want %q — a receipt must not claim reversibility the deployment cannot deliver",
			res.Decision, receipt.DecisionRedact)
	}
	for _, f := range res.Receipt.Governance.Findings {
		if f.Decision == receipt.DecisionTokenize {
			t.Errorf("finding %q still claims tokenisation", f.Class)
		}
	}

	// The substitution itself is unchanged: still format-preserving, so
	// the workflow downstream survives. Only the claim differs.
	if !strings.Contains(string(res.Content), "@tokenized.invalid") {
		t.Errorf("content lost format-preserving substitution: %q", res.Content)
	}
	if bytes.Contains(res.Content, []byte("priya@acme.co.in")) {
		t.Error("the original value survived in the released content")
	}
}

// The reversible case must be untouched by the change above.
func TestReversibleScopeStillReportsTokenisation(t *testing.T) {
	e, _ := testEngine(t)

	res, err := e.Govern(req("rcpt_reversible", "mail priya@acme.co.in about it", testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}
	if res.Decision != receipt.DecisionTokenize {
		t.Errorf("decision = %q, want %q", res.Decision, receipt.DecisionTokenize)
	}
}

// Whatever the receipt says, it must still verify — the downgrade happens
// before signing, not as an edit afterwards.
func TestOneWayReceiptStillVerifies(t *testing.T) {
	e, keys := testEngine(t)

	res, err := e.Govern(req("rcpt_oneway_verify", "mail priya@acme.co.in about it", oneWayScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Errorf("verifying: %v", err)
	}
}

// An account that keeps no mappings is the default for a new signup, and
// every chat interface streams. The model is sent substitutes and writes
// its reply in terms of them, so they come back — and nothing can restore
// them, which is what one-way means.
//
// Found by the launch acceptance walk on 9 December 2026, against the real
// binary and a recording upstream: the provider was sent card
// 9999012749575014 and the caller received 9999078700243348. The returning
// stream had taken the service's own placeholder for a card the model
// invented and substituted it again, and the receipt recorded
// pci.card_number, tokenize, on a reply that carried no card number and for
// an account whose substitutions cannot be reversed.
func TestAOneWayReplyStreamLeavesItsOwnSubstitutesAlone(t *testing.T) {
	engine, _ := streamEngine(t)
	scope := oneWayScope(t)

	sent := "Charge card 4111 1111 1111 1111 and write to priya@acme.co.in."
	substituted, err := scope.Apply([]byte(sent), engine.ruleset.Scan([]byte(sent)))
	if err != nil {
		t.Fatalf("substituting: %v", err)
	}
	reply := "ECHO: " + string(substituted)

	for _, chunk := range []int{1, 7, 256} {
		got, g, err := streamAllWith(t, engine.NewRestoringStreamGovernor(scope), reply, chunk)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		if got != reply {
			t.Errorf("chunk %d: the reply was rewritten on its way back.\n provider sent: %s\n caller got:    %s", chunk, reply, got)
		}
		for _, f := range g.Findings() {
			if f.Decision != receipt.DecisionLogOnly {
				t.Errorf("chunk %d: %s is recorded as %s on a reply that reached the caller as the provider sent it",
					chunk, f.Class, f.Decision)
			}
		}
	}
}

// What the far end really did invent is still substituted on a one-way
// scope — and recorded as what a one-way substitution is.
func TestAOneWayReplyStreamRedactsWhatTheModelInvented(t *testing.T) {
	engine, _ := streamEngine(t)
	scope := oneWayScope(t)

	const invented = "5500 0000 0000 0004"
	reply := "I also found card " + invented + " on file."

	for _, chunk := range []int{1, 7, 256} {
		got, g, err := streamAllWith(t, engine.NewRestoringStreamGovernor(scope), reply, chunk)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		if strings.Contains(got, invented) {
			t.Errorf("chunk %d: a card the model produced reached the caller unsubstituted:\n%s", chunk, got)
		}
		if d := findingDecision(g, "pci.card_number"); d != receipt.DecisionRedact {
			t.Errorf("chunk %d: the card is recorded as %q; a scope that keeps no mapping can only have redacted it", chunk, d)
		}
	}
}
