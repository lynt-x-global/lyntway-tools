package govern

import (
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// A replaced policy decides everything after it, including the paths that
// read the engine's own policy rather than a request's: a whole reply and
// a stream. The Community Edition reloads its policy file while traffic is
// in flight, and a reload that reached requests but not replies would sign
// receipts under a version nobody had chosen any more.
func TestSetPolicyReachesRequestsRepliesAndStreams(t *testing.T) {
	e, _ := testEngine(t)
	scope := testScope(t)

	blockEmail := &Policy{
		ID: "ce.test", Version: "2",
		Rules:   []PolicyRule{{Family: "pii", Decision: receipt.DecisionBlock}},
		Default: receipt.DecisionAllow,
	}
	if err := e.SetPolicy(blockEmail); err != nil {
		t.Fatal(err)
	}
	if got := e.Policy(); got != blockEmail {
		t.Fatalf("Policy() = %v, want the one just set", got)
	}

	res, err := e.Govern(req("r1", "write to priya@acme.com", scope))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != receipt.DecisionBlock {
		t.Errorf("request decided %s under a policy that blocks pii", res.Decision)
	}
	if res.Receipt.Governance.Policy.ID != "ce.test" || res.Receipt.Governance.Policy.Version != "2" {
		t.Errorf("receipt names policy %s %s, not the one in force", res.Receipt.Governance.Policy.ID, res.Receipt.Governance.Policy.Version)
	}

	g := e.NewRestoringStreamGovernor(scope)
	if g.policy != blockEmail {
		t.Error("a stream governor started after SetPolicy decides under the old policy")
	}

	if _, err := e.GovernReply(scope, []byte(`{"choices":[{"message":{"content":"mail priya@acme.com"}}]}`)); err == nil {
		t.Error("a reply carrying an address was released under a policy that blocks pii")
	}
}

// A policy that does not validate leaves the old one in force. A file
// saved half-written must not leave the gateway deciding under nothing.
func TestSetPolicyRefusesAnInvalidPolicyAndKeepsTheOld(t *testing.T) {
	e, _ := testEngine(t)
	before := e.Policy()
	err := e.SetPolicy(&Policy{ID: "broken"})
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("SetPolicy accepted a policy with no version: %v", err)
	}
	if e.Policy() != before {
		t.Error("a refused policy replaced the one in force")
	}
	if e.SetPolicy(nil) == nil {
		t.Error("SetPolicy(nil) was accepted")
	}
}
