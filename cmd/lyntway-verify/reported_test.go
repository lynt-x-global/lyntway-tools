package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// attestedReceipt is the receipt /v1/attest issues for a laptop's proxy:
// second-hand, over a telemetry record, and — because the issuer's own
// inspection of that record finds nothing to refuse — allow under full
// governance, whatever the laptop did.
func attestedReceipt(t *testing.T, reported *receipt.ReportedAction) (*receipt.Receipt, *receipt.Result) {
	t.Helper()
	return signedReceipt(t, func(r *receipt.Receipt) {
		r.Content.Subject = receipt.SubjectTelemetry
		r.Evidence = &receipt.Evidence{
			Provenance: receipt.ProvenanceAttested,
			Vantage:    "lyntway-proxy",
			Reported:   reported,
		}
	})
}

func verifierJSON(t *testing.T, r *receipt.Receipt, res *receipt.Result) (output, map[string]json.RawMessage) {
	t.Helper()
	raw := captureStdout(t, func() { report(true, res, r, nil) })
	var out output
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("JSON output is not JSON: %v\n%s", err, raw)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	return out, fields
}

// The December 2026 acceptance walk sent a card number through a laptop's
// `lyntway proxy`, which tokenised it and reported that to /v1/attest. This
// tool printed "decision allow" for the receipt and nothing else about what
// was done, so the reader took a tokenised card number for one that was let
// through. The signed fields were right; the reading was stronger — and
// other — than the truth.
func TestAnAttestedReceiptPrintsWhatTheDeviceReported(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := attestedReceipt(t, &receipt.ReportedAction{
		Decision: receipt.DecisionTokenize,
		Findings: []receipt.Finding{{Class: "pci.card_number", Count: 1, Decision: receipt.DecisionTokenize}},
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	for _, want := range []string{
		// The issuer's own decision says what it is a decision about.
		"  decision       allow  (the issuer's own, about a record of the traffic, not the traffic itself)\n",
		// The device's, under a label that is not the issuer's.
		"  reported       tokenize — Payment card number (pci.card_number) ×1 → tokenize\n",
		"[lyntway-proxy's own report; the issuer did not see this traffic]",
		// And in the warnings, where anything printing only those sees it.
		`! the decision is the issuer's own, about the report it was sent and not about what the report describes: ` +
			`lyntway-proxy reported that it decided "tokenize" (pci.card_number ×1 → tokenize), which the issuer recorded and did not observe`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not say %q:\n%s", want, text)
		}
	}
	// The issuer found nothing, and a reported class printed under the
	// issuer's own label would say it had.
	if strings.Contains(text, "  findings  ") {
		t.Errorf("the device's findings were printed as the issuer's:\n%s", text)
	}

	out, fields := verifierJSON(t, r, res)
	if out.Decision != "allow" {
		t.Errorf("JSON decision = %q; the issuer's own decision must not change meaning", out.Decision)
	}
	if out.Reported == nil || out.Reported.Decision != receipt.DecisionTokenize {
		t.Fatalf("JSON reported = %+v, want the device's tokenize", out.Reported)
	}
	if len(out.Reported.Findings) != 1 || out.Reported.Findings[0].Class != "pci.card_number" ||
		out.Reported.Findings[0].Count != 1 || out.Reported.Findings[0].Decision != receipt.DecisionTokenize {
		t.Errorf("JSON reported findings = %+v", out.Reported.Findings)
	}
	if _, ok := fields["reported"]; !ok {
		t.Errorf("JSON output has no \"reported\" field: %v", fields)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), `reported that it decided "tokenize"`) {
		t.Errorf("JSON warnings do not carry the report: %q", out.Warnings)
	}
}

// A refusal is the case that matters most: the request never left the
// laptop, and "allow" beside it reads as the exact opposite.
func TestAnAttestedReceiptPrintsAReportedBlock(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := attestedReceipt(t, &receipt.ReportedAction{
		Decision: receipt.DecisionBlock,
		Findings: []receipt.Finding{
			{Class: "secrets.api_key", Count: 2, Decision: receipt.DecisionBlock},
			{Class: "pii.email", Count: 3, Decision: receipt.DecisionLogOnly},
		},
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "  reported       block — ") ||
		!strings.Contains(text, "(secrets.api_key) ×2 → block, ") ||
		!strings.Contains(text, "(pii.email) ×3 → log_only\n") {
		t.Errorf("the report does not print the device's block and both findings:\n%s", text)
	}
	if !strings.Contains(text, "  decision       allow  (the issuer's own,") {
		t.Errorf("the issuer's decision is not qualified beside a reported block:\n%s", text)
	}

	out, _ := verifierJSON(t, r, res)
	if out.Decision != "allow" || out.Reported == nil || out.Reported.Decision != receipt.DecisionBlock ||
		len(out.Reported.Findings) != 2 {
		t.Errorf("JSON decision = %q, reported = %+v", out.Decision, out.Reported)
	}
}

// An attested receipt whose reporter said nothing must say so. With no line
// at all the issuer's "allow" stands alone again, and silence reads as the
// strongest possibility — that nothing needed doing — rather than the
// weakest, which is that nobody said.
func TestAnAttestedReceiptWithNoReportSaysSo(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := attestedReceipt(t, nil)

	text := captureStdout(t, func() { report(false, res, r, nil) })
	for _, want := range []string{
		"  decision       allow  (the issuer's own, about a record of the traffic, not the traffic itself)\n",
		"  reported       no decision — lyntway-proxy did not say what it did, and the issuer did not see this traffic\n",
		"! the decision is the issuer's own, about the report it was sent and not about what the report describes: " +
			"lyntway-proxy reported no decision, so nothing here says what was done",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not say %q:\n%s", want, text)
		}
	}

	out, fields := verifierJSON(t, r, res)
	if _, ok := fields["reported"]; ok || out.Reported != nil {
		t.Errorf("JSON carries a reported block nobody reported: %s", fields["reported"])
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), "reported no decision") {
		t.Errorf("JSON warnings do not say the reporter was silent: %q", out.Warnings)
	}
}

// A receipt for traffic the issuer watched has one account of it, its own.
// The qualification on the decision and the reported line belong to
// second-hand receipts only; on a first-hand one they would make the
// strongest evidence here read like the weakest.
func TestAnObservedReceiptGainsNoReportedLine(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Governance.Decision = receipt.DecisionTokenize
		r.Governance.Findings = []receipt.Finding{{Class: "pci.card_number", Count: 1, Decision: receipt.DecisionTokenize}}
		r.Content.OutputDigest = receipt.DigestContent([]byte("customer card is tok_1"))
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "  decision       tokenize\n") {
		t.Errorf("the decision line changed for an observed receipt:\n%s", text)
	}
	for _, not := range []string{"reported  ", "own report", "the issuer's own"} {
		if strings.Contains(text, not) {
			t.Errorf("an observed receipt was printed with %q:\n%s", not, text)
		}
	}

	out, fields := verifierJSON(t, r, res)
	if _, ok := fields["reported"]; ok || out.Reported != nil {
		t.Errorf("an observed receipt gained a reported block: %s", fields["reported"])
	}
	if strings.Contains(strings.Join(out.Warnings, "\n"), "the issuer's own") {
		t.Errorf("an observed receipt's warnings qualify its decision: %q", out.Warnings)
	}
}

// A document attestation is second-hand too, and carries the endpoint's
// default — log_only, no findings — because the caller sent no decision.
// Nobody decides anything about a file by hashing it, so printing that
// default as the tool's decision would invent one.
func TestADocumentAttestationDoesNotInventAReportedDecision(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Content.Subject = receipt.SubjectDocument
		r.Content.Supplied = true
		r.Evidence = &receipt.Evidence{
			Provenance: receipt.ProvenanceAttested,
			Vantage:    "pentest-firm",
			Reported:   &receipt.ReportedAction{Decision: receipt.DecisionLogOnly},
		}
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if strings.Contains(text, "  reported  ") || strings.Contains(text, "reported that it decided") {
		t.Errorf("a registered file was printed as though a tool had decided something about it:\n%s", text)
	}
	if !strings.Contains(text, "(the issuer's own, about the registration it was sent, not the file's contents)") {
		t.Errorf("the issuer's decision on a document is not said to be about the registration:\n%s", text)
	}
	if strings.Contains(text, "decision       allow  (the issuer's own, about a record of the traffic") {
		t.Errorf("a document receipt's decision was described as being about traffic:\n%s", text)
	}
}
