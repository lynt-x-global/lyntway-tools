package govern

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// fakeAnalyzer returns fixed spans and a settable health.
type fakeAnalyzer struct {
	name   string
	spans  []detect.Span
	health receipt.Health
	calls  int
	err    error
}

func (f *fakeAnalyzer) Name() string { return f.name }

func (f *fakeAnalyzer) Analyze(context.Context, []byte) ([]detect.Span, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return append([]detect.Span{}, f.spans...), nil
}

func (f *fakeAnalyzer) Health() receipt.Health { return f.health }

func analyzerEngine(t *testing.T, a Analyzer) (*Engine, receipt.StaticKeyResolver) {
	t.Helper()
	signer, err := receipt.GenerateEd25519Signer("test-key-1")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{Signer: signer, Analyzers: []Analyzer{a}})
	if err != nil {
		t.Fatal(err)
	}
	return e, receipt.StaticKeyResolver{signer.KeyID(): signer.Public()}
}

// An analyzer that reported itself down before the call is skipped, and the
// receipt says why rather than leaving the component's detail empty: on
// production in December 2026 "analyzer: unavailable" with no detail could
// not be told apart from a scan that failed on the content.
func TestASkippedAnalyzerSaysWhyOnTheReceipt(t *testing.T) {
	a := &fakeAnalyzer{name: "presidio", health: receipt.HealthUnavailable}
	e, _ := analyzerEngine(t, a)
	res, err := e.Govern(req("rcpt_skip", "hello there", testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}
	if a.calls != 0 {
		t.Errorf("an analyzer that reported itself unavailable was called %d times", a.calls)
	}
	var found bool
	for _, c := range res.Receipt.Governance.Detector.Components {
		if c.Name == "presidio" {
			found = true
			if c.Health != receipt.HealthUnavailable || c.Detail == "" {
				t.Errorf("skipped analyzer = %+v, want unavailable with a reason", c)
			}
		}
	}
	if !found {
		t.Fatal("the skipped analyzer is missing from the receipt")
	}
	if res.Receipt.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("mode = %s, want degraded", res.Receipt.Governance.Mode)
	}
}

// The property that keeps receipts worth anything once a model is involved:
// a reader must be able to tell a reproducible finding from a probabilistic
// one. Presenting them identically would let every receipt silently inherit
// the weaker claim.
func TestModelFindingsNameTheirDetector(t *testing.T) {
	// "Priya Raman" at bytes 6..17 of the content below.
	a := &fakeAnalyzer{
		name:   "presidio",
		health: receipt.HealthHealthy,
		spans: []detect.Span{{
			Class: "pii.person_name", Rule: "presidio/PERSON",
			Start: 6, End: 17, Value: "Priya Raman", Confidence: detect.ConfidenceHigh,
		}},
	}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_ml", "mail  Priya Raman at priya@acme.co.in", testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}

	byClass := map[string]receipt.Finding{}
	for _, f := range res.Receipt.Governance.Findings {
		byClass[f.Class] = f
	}

	person, found := byClass["pii.person_name"]
	if !found {
		t.Fatalf("the model finding is absent: %+v", res.Receipt.Governance.Findings)
	}
	if person.Detector != "presidio" {
		t.Errorf("detector = %q, want presidio — a probabilistic finding must name its source", person.Detector)
	}

	// And the deterministic one must stay unlabelled, which is what marks
	// it as the reproducible tier.
	email, found := byClass["pii.email"]
	if !found {
		t.Fatal("the rule-based finding is absent")
	}
	if email.Detector != "" {
		t.Errorf("detector = %q on a rule finding, want empty", email.Detector)
	}
}

// One analyzer can front several models, and a receipt naming the specific
// one is more useful to whoever has to judge the finding. It is allowed
// only under the analyzer's own prefix — anything else is a claim about
// something the analyzer is not.
func TestAnAnalyzerMayNameTheModelBehindAFinding(t *testing.T) {
	a := &fakeAnalyzer{
		name:   "analyzer",
		health: receipt.HealthHealthy,
		spans: []detect.Span{{
			Class: "pii.person_name", Rule: "presidio/PERSON", Detector: "analyzer/presidio+en_core_web_md",
			Start: 6, End: 17, Value: "Priya Raman", Confidence: detect.ConfidenceHigh,
		}},
	}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_sub", "mail  Priya Raman at priya@acme.co.in", testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}
	for _, f := range res.Receipt.Governance.Findings {
		if f.Class == "pii.person_name" && f.Detector != "analyzer/presidio+en_core_web_md" {
			t.Errorf("detector = %q, want the specific model preserved", f.Detector)
		}
	}
}

// The attribution an analyzer must never be able to make.
//
// An empty detector means the deterministic ruleset — the tier whose
// findings can be re-derived from a pinned ruleset digest months later. An
// analyzer claiming it would launder a probabilistic guess into the one
// claim this product makes that nobody else does. Naming a different
// analyzer is the same lie pointed elsewhere.
func TestAnAnalyzerCannotAttributeItsFindingsElsewhere(t *testing.T) {
	for _, claimed := range []string{"", "someone-else", "analyzer-evil", "presidio"} {
		a := &fakeAnalyzer{
			name:   "analyzer",
			health: receipt.HealthHealthy,
			spans: []detect.Span{{
				Class: "pii.person_name", Rule: "presidio/PERSON", Detector: claimed,
				Start: 6, End: 17, Value: "Priya Raman", Confidence: detect.ConfidenceHigh,
			}},
		}
		e, _ := analyzerEngine(t, a)

		res, err := e.Govern(req("rcpt_forge", "mail  Priya Raman at priya@acme.co.in", testScope(t)))
		if err != nil {
			t.Fatalf("governing: %v", err)
		}
		for _, f := range res.Receipt.Governance.Findings {
			if f.Class != "pii.person_name" {
				continue
			}
			if f.Detector != "analyzer" {
				t.Errorf("an analyzer claiming detector %q was reported as %q, want %q",
					claimed, f.Detector, "analyzer")
			}
		}
	}
}

// An analyzer that is down must make the receipt say so. This is the whole
// reason the mode field exists, and the first thing to use it.
func TestAnUnavailableAnalyzerDegradesTheReceipt(t *testing.T) {
	a := &fakeAnalyzer{name: "presidio", health: receipt.HealthUnavailable}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_down", "mail priya@acme.co.in", testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}

	if res.Receipt.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("mode = %q, want degraded — the model did not run", res.Receipt.Governance.Mode)
	}
	// The rules still ran, which is the other half: a model outage must not
	// stop governance.
	if len(res.Receipt.Governance.Findings) == 0 {
		t.Error("nothing was detected; the deterministic tier should still have run")
	}
	// And an analyzer that reported itself unavailable is not called.
	if a.calls != 0 {
		t.Errorf("an unavailable analyzer was called %d times", a.calls)
	}
}

// A failing call must not fail the request. Their outage is not the
// customer's.
func TestAFailingAnalyzerDoesNotFailTheRequest(t *testing.T) {
	a := &fakeAnalyzer{name: "presidio", health: receipt.HealthHealthy, err: context.DeadlineExceeded}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_slow", "mail priya@acme.co.in", testScope(t)))
	if err != nil {
		t.Fatalf("a failing analyzer failed the request: %v", err)
	}
	if len(res.Receipt.Governance.Findings) == 0 {
		t.Error("the deterministic tier did not run")
	}
}

// Where both tiers claim the same bytes, the rules win. A Luhn-checked card
// number is not improved by a model agreeing, and replacing it would swap a
// reproducible finding for one that is not.
func TestDeterministicFindingsWinOverlaps(t *testing.T) {
	content := "card 4111 1111 1111 1111 here"
	a := &fakeAnalyzer{
		name:   "presidio",
		health: receipt.HealthHealthy,
		spans: []detect.Span{{
			Class: "pii.person_name", Rule: "presidio/PERSON",
			Start: 5, End: 24, Value: content[5:24], Confidence: detect.ConfidenceHigh,
		}},
	}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_overlap", content, testScope(t)))
	if err != nil {
		t.Fatalf("governing: %v", err)
	}

	var sawCard, sawPerson bool
	for _, f := range res.Receipt.Governance.Findings {
		switch f.Class {
		case "pci.card_number":
			sawCard = true
		case "pii.person_name":
			sawPerson = true
		}
	}
	if !sawCard {
		t.Error("a model span displaced a checksum-validated card number")
	}
	if sawPerson {
		t.Error("an overlapping model span was kept alongside the rule finding")
	}
}

// A receipt carrying a model finding must still verify, and must still
// describe itself honestly.
func TestAReceiptWithModelFindingsVerifies(t *testing.T) {
	a := &fakeAnalyzer{
		name:   "presidio",
		health: receipt.HealthHealthy,
		spans: []detect.Span{{
			Class: "pii.person_name", Rule: "presidio/PERSON",
			Start: 0, End: 11, Value: "Priya Raman", Confidence: detect.ConfidenceHigh,
		}},
	}
	e, keys := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_verify_ml", "Priya Raman wrote in", testScope(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Errorf("verifying: %v", err)
	}

	// The component health names the analyzer, so a reader can see which
	// detector was part of the scan.
	var named bool
	for _, c := range res.Receipt.Governance.Detector.Components {
		if strings.Contains(c.Name, "presidio") {
			named = true
		}
	}
	if !named {
		t.Errorf("the analyzer is not named in the receipt's components: %+v",
			res.Receipt.Governance.Detector.Components)
	}
}

// Health is sampled before detection. An analyzer that reported healthy and
// then failed on the call itself would otherwise leave the receipt claiming
// a scan that never ran — the one lie the mode field exists to prevent.
func TestAFailingAnalyzerDegradesTheReceipt(t *testing.T) {
	a := &fakeAnalyzer{name: "presidio", health: receipt.HealthHealthy, err: context.DeadlineExceeded}
	e, _ := analyzerEngine(t, a)

	res, err := e.Govern(req("rcpt_failed", "mail priya@acme.co.in", testScope(t)))
	if err != nil {
		t.Fatal(err)
	}
	if a.calls != 1 {
		t.Fatalf("analyzer called %d times, want 1", a.calls)
	}
	if got := res.Receipt.Governance.Mode; got != receipt.ModeDegraded {
		t.Errorf("mode = %q after the analyzer failed mid-request, want %q", got, receipt.ModeDegraded)
	}
	det := res.Receipt.Governance.Detector
	if det.Health != receipt.HealthDegraded {
		t.Errorf("detector health = %q, want %q", det.Health, receipt.HealthDegraded)
	}
	var found bool
	for _, c := range det.Components {
		if c.Name != "presidio" {
			continue
		}
		found = true
		if c.Health != receipt.HealthUnavailable {
			t.Errorf("presidio component health = %q, want %q", c.Health, receipt.HealthUnavailable)
		}
		if c.Detail == "" {
			t.Error("presidio component carries no reason for its failure")
		}
	}
	if !found {
		t.Error("presidio is not listed as a component")
	}
	// The rules still ran, so the receipt must not swing to bypassed.
	if len(res.Receipt.Governance.Findings) == 0 {
		t.Error("the deterministic tier did not run")
	}
}

// ctxAnalyzer records whether each call was told to classify injection.
type ctxAnalyzer struct{ classify []bool }

func (c *ctxAnalyzer) Name() string { return "ctx" }
func (c *ctxAnalyzer) Analyze(ctx context.Context, _ []byte) ([]detect.Span, error) {
	c.classify = append(c.classify, ClassifiesInjection(ctx))
	return nil, nil
}
func (c *ctxAnalyzer) Health() receipt.Health { return receipt.HealthHealthy }

// Only a model provider's reply goes without the injection classifier. An
// MCP tool's result is a response too, and is where indirect injection
// arrives, so it is classified; so is everything sent outward.
func TestOnlyAModelsReplyGoesWithoutTheInjectionClassifier(t *testing.T) {
	for _, c := range []struct {
		surface   receipt.Surface
		direction receipt.Direction
		classify  bool
	}{
		{receipt.SurfaceModel, receipt.DirectionResponse, false},
		{receipt.SurfaceModel, receipt.DirectionRequest, true},
		{receipt.SurfaceMCP, receipt.DirectionResponse, true},
		{receipt.SurfaceHTTP, receipt.DirectionResponse, true},
	} {
		a := &ctxAnalyzer{}
		e, _ := analyzerEngine(t, a)
		r := req("rcpt_ctx", "the payment went through", testScope(t))
		r.Action.Surface, r.Action.Direction = c.surface, c.direction
		if _, err := e.Govern(r); err != nil {
			t.Fatal(err)
		}
		if len(a.classify) != 1 || a.classify[0] != c.classify {
			t.Errorf("%s %s: classify %v, want %v", c.surface, c.direction, a.classify, c.classify)
		}
	}
}

// The deadline grows with what the model is sent, to a ceiling. One fixed
// 800 ms degraded about two receipts in five at no load on 18 December
// 2026, because a paragraph takes the model longer than a sentence.
func TestTheAnalyzerDeadlineGrowsWithItsInput(t *testing.T) {
	b := DefaultAnalyzerBudget
	for _, c := range []struct {
		n    int
		want time.Duration
	}{
		{0, time.Second},
		{512, 1500 * time.Millisecond},
		{1024, 2 * time.Second},
		{100 << 10, 3 * time.Second},
	} {
		if got := b.For(c.n); got != c.want {
			t.Errorf("For(%d) = %v, want %v", c.n, got, c.want)
		}
	}
	// Unset fields are the default's; a per-KB of zero is a flat deadline.
	if got := (AnalyzerBudget{PerKB: -1}).For(1024); got != 2*time.Second {
		t.Errorf("unset budget: %v", got)
	}
	if got := (AnalyzerBudget{Base: 500 * time.Millisecond, PerKB: 0, Max: time.Second}).For(4096); got != 500*time.Millisecond {
		t.Errorf("flat budget: %v", got)
	}

	// And the engine uses it on what the analyzer is actually sent.
	a := &deadlineAnalyzer{}
	signer, err := receipt.GenerateEd25519Signer("test-key-dl")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{Signer: signer, Analyzers: []Analyzer{a},
		AnalyzerBudget: AnalyzerBudget{Base: time.Second, PerKB: time.Second, Max: 10 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{10, 4096} {
		if _, err := e.Govern(req("rcpt_dl", strings.Repeat("a", n), testScope(t))); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.left) != 2 || a.left[1]-a.left[0] < 3*time.Second {
		t.Errorf("deadlines left %v: 4 KB was not given about four seconds more than 10 bytes", a.left)
	}
}

type deadlineAnalyzer struct{ left []time.Duration }

func (d *deadlineAnalyzer) Name() string { return "deadline" }
func (d *deadlineAnalyzer) Analyze(ctx context.Context, _ []byte) ([]detect.Span, error) {
	dl, _ := ctx.Deadline()
	d.left = append(d.left, time.Until(dl))
	return nil, nil
}
func (d *deadlineAnalyzer) Health() receipt.Health { return receipt.HealthHealthy }
