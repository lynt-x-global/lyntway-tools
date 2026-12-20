package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The demo endpoint answers with the governed content, the decision, the
// findings and the receipt together. Piping that straight into this tool is
// the obvious next move for anybody trying the product, and it used to fail
// with a type error about Receipt.content — which reads as "your receipt is
// malformed" rather than "look one level down". Our own analyst brief
// shipped that broken sequence to Gartner.
func TestAReceiptIsFoundInsideTheDocumentThatCarriesIt(t *testing.T) {
	const inner = `{"version":"lyntway-receipt/1","id":"rcpt_1","content":{"algorithm":"sha-256"}}`
	envelope := `{"content":"redacted text","decision":"redact","receipt":` + inner + `}`

	got, unwrapped := unwrapEnvelope([]byte(envelope))
	if !unwrapped {
		t.Fatal("the receipt inside was not found")
	}
	// Verbatim bytes, not a re-encoding. The signature covers what the
	// issuer wrote, and a field this build has never heard of would be
	// dropped by a round trip and the receipt reported as tampered.
	if string(got) != inner {
		t.Errorf("the inner receipt was altered on the way out:\n got %s\nwant %s", got, inner)
	}
}

// A bare receipt must be left exactly as it is, or every existing caller
// changes behaviour to fix a convenience.
func TestABareReceiptIsNotUnwrapped(t *testing.T) {
	const bare = `{"version":"lyntway-receipt/1","id":"rcpt_1","content":{"algorithm":"sha-256"}}`
	got, unwrapped := unwrapEnvelope([]byte(bare))
	if unwrapped {
		t.Error("a bare receipt was treated as an envelope")
	}
	if string(got) != bare {
		t.Error("a bare receipt was modified")
	}
}

// A receipt that itself carries a "receipt" field is a different document,
// and unwrapping it would verify the wrong one — silently reporting on
// something other than what the caller handed over.
func TestAValidReceiptWins(t *testing.T) {
	outer := `{"version":"lyntway-receipt/1","id":"outer","receipt":{"version":"lyntway-receipt/1","id":"inner"}}`
	got, unwrapped := unwrapEnvelope([]byte(outer))
	if unwrapped {
		t.Fatal("a valid receipt was discarded in favour of one nested inside it")
	}
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(got, &r); err != nil {
		t.Fatal(err)
	}
	if r.ID != "outer" {
		t.Errorf("verified %q, want the document that was handed over", r.ID)
	}
}

// Anything that is not a document carrying a receipt is passed through
// untouched, so the error a caller sees is about their own file.
func TestNonEnvelopesArePassedThrough(t *testing.T) {
	for _, in := range []string{
		`not json at all`,
		`{"receipt":"a string, not an object"}`,
		`{"receipt":null}`,
		`{"receipt":[]}`,
		`[]`,
		``,
	} {
		got, unwrapped := unwrapEnvelope([]byte(in))
		if unwrapped {
			t.Errorf("%q was treated as an envelope", in)
		}
		if string(got) != in {
			t.Errorf("%q was modified to %q", in, got)
		}
	}
}

// Whitespace and formatting are the normal shape of a file somebody saved
// out of a browser or piped through a formatter.
func TestAnIndentedDocumentStillYieldsItsReceipt(t *testing.T) {
	envelope := "{\n  \"decision\": \"redact\",\n  \"receipt\": {\n    \"version\": \"lyntway-receipt/1\"\n  }\n}"
	got, unwrapped := unwrapEnvelope([]byte(envelope))
	if !unwrapped {
		t.Fatal("an indented document did not yield its receipt")
	}
	if !strings.Contains(string(got), "lyntway-receipt/1") {
		t.Errorf("got %s", got)
	}
}

// signedReceipt builds a receipt the library accepts, lets the test reshape
// it, then signs and verifies it — so what report() is handed is exactly
// what it sees in the field, not a hand-assembled Result.
func signedReceipt(t *testing.T, shape func(r *receipt.Receipt)) (*receipt.Receipt, *receipt.Result) {
	t.Helper()
	signer, err := receipt.GenerateEd25519Signer("key-test-1")
	if err != nil {
		t.Fatal(err)
	}
	r := &receipt.Receipt{
		Version:  receipt.SchemaVersion,
		ID:       "rcpt_01J000000000000000000000",
		IssuedAt: receipt.FormatTime(time.Date(2026, 8, 13, 10, 0, 0, 0, time.UTC)),
		Issuer:   receipt.Issuer{KeyID: signer.KeyID(), Name: "Lyntway"},
		Chain:    receipt.Chain{ID: "ws_acme", Seq: 0},
		Action: receipt.Action{
			Surface:     receipt.SurfaceModel,
			Direction:   receipt.DirectionRequest,
			Method:      "POST /v1/chat/completions",
			Target:      "claude-opus-5",
			Destination: "api.anthropic.com",
		},
		Actor: receipt.Actor{
			Type:     receipt.ActorAgent,
			ID:       "agent_support_bot",
			Source:   receipt.IdentityEntraAgent,
			Verified: true,
		},
		Content: receipt.Content{
			Algorithm:    receipt.DigestSHA256,
			InputDigest:  receipt.DigestContent([]byte("customer email is priya@acme.com")),
			OutputDigest: receipt.DigestContent([]byte("customer email is priya@acme.com")),
			Bytes:        32,
		},
		Governance: receipt.Governance{
			Mode:     receipt.ModeFull,
			Decision: receipt.DecisionAllow,
			Detector: receipt.Detector{
				Engine:         "lyntway-detect",
				EngineVersion:  "1.4.2",
				RulesetVersion: "pii-2026.08.01",
				Health:         receipt.HealthHealthy,
			},
			Policy: receipt.Policy{ID: "pol_default_pii", Version: "3"},
		},
		Evidence: &receipt.Evidence{Provenance: receipt.ProvenanceObserved, Vantage: "proxy"},
	}
	if shape != nil {
		shape(r)
	}
	if err := receipt.Sign(r, signer); err != nil {
		t.Fatal(err)
	}
	res, err := receipt.Verify(r, receipt.StaticKeyResolver{signer.KeyID(): signer.Public()}, receipt.VerifyOptions{})
	if err != nil {
		t.Fatalf("the test receipt does not verify: %v", err)
	}
	return r, res
}

// captureStdout runs fn with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wr
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		io.Copy(&buf, rd)
		close(done)
	}()
	func() {
		defer func() { os.Stdout = orig; wr.Close() }()
		fn()
	}()
	<-done
	return buf.String()
}

const (
	subjectPhrase   = "a record about the traffic, not the traffic itself"
	connectionOnly  = "(the connection only; the content was not read)"
	metadataWarning = "! the digests cover a record about the traffic, not the traffic itself: the issuer carried the bytes without reading them"
)

// A tunnel receipt is first-hand about the connection and blind to its
// content. Printed the way a payload receipt is printed, it read as
// "VERIFIED, first-hand, observed, allow" with an unqualified digest — for
// bytes the issuer never looked at. That is a receipt claiming more than
// happened, which is the one defect this product cannot carry.
func TestAMetadataReceiptIsReportedAsARecordAboutTheTraffic(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Content.Subject = receipt.SubjectMetadata
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	for _, want := range []string{
		"observed at proxy " + connectionOnly,
		"(covers " + subjectPhrase + ")",
		metadataWarning,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not say %q:\n%s", want, text)
		}
	}

	var out output
	raw := captureStdout(t, func() { report(true, res, r, nil) })
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("JSON output is not JSON: %v\n%s", err, raw)
	}
	if out.Subject != "metadata" {
		t.Errorf("JSON subject = %q, want metadata", out.Subject)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), subjectPhrase) {
		t.Errorf("JSON warnings do not qualify the digest: %q", out.Warnings)
	}
}

// The ordinary receipt — digests over the data itself — must not pick up
// the qualification, or every receipt would read as if it covered nothing.
func TestAPayloadReceiptIsNotQualified(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, nil)

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if strings.Contains(text, subjectPhrase) || strings.Contains(text, connectionOnly) {
		t.Errorf("a payload receipt was qualified as if it were not the data:\n%s", text)
	}
	if !strings.Contains(text, "first-hand, observed at proxy\n") {
		t.Errorf("the evidence line changed for a payload receipt:\n%s", text)
	}

	var out output
	raw := captureStdout(t, func() { report(true, res, r, nil) })
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "payload" {
		t.Errorf("JSON subject = %q, want payload", out.Subject)
	}
}

// The receipt library rejects a subject it does not know, so report() never
// sees one today. The wording is still pinned: a future value must read as
// "not the data", never as a stronger claim than metadata.
func TestAnUnknownSubjectReadsWeak(t *testing.T) {
	got := subjectWarning(receipt.ContentSubject("headers"))
	if !strings.Contains(got, subjectPhrase) || !strings.Contains(got, `"headers"`) {
		t.Errorf("unknown subject warning = %q", got)
	}
	if subjectWarning(receipt.SubjectPayload) != "" {
		t.Error("the payload subject produced a warning")
	}
}

// A stream cut by policy is the one receipt that carries "block" beside an
// output digest: the prefix was released before the refused class appeared.
// The library accepts it; this checks the report says what happened rather
// than leaving the reader to conclude the receipt contradicts itself.
func TestATruncatedStreamIsReportedAsCut(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Governance.Decision = receipt.DecisionBlock
		r.Content.OutputDigest = receipt.DigestContent([]byte("the delivered prefix"))
		r.Content.Truncated = true
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "! "+truncatedWarning) {
		t.Errorf("the report does not say the stream was cut:\n%s", text)
	}

	var out output
	raw := captureStdout(t, func() { report(true, res, r, nil) })
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Truncated {
		t.Error("JSON output does not mark the receipt truncated")
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), truncatedWarning) {
		t.Errorf("JSON warnings do not say the stream was cut: %q", out.Warnings)
	}

	// And a complete receipt must not pick it up.
	r, res = signedReceipt(t, nil)
	text = captureStdout(t, func() { report(false, res, r, nil) })
	if strings.Contains(text, truncatedWarning) || strings.Contains(text, endedEarlyWarning) {
		t.Errorf("a complete receipt was reported as cut:\n%s", text)
	}

	// A stream that ended because it could not be read to its end — the
	// connection dropped, a line was too long — is truncated too, and no
	// policy cut it: nothing was refused, so its decision is not block.
	// The verifier said "cut by policy" all the same, which told whoever
	// read the receipt that a customer's policy had stopped a reply their
	// provider had simply failed to finish.
	r, res = signedReceipt(t, func(r *receipt.Receipt) {
		r.Governance.Decision = receipt.DecisionLogOnly
		r.Governance.Findings = []receipt.Finding{{Class: "pii.email", Count: 1, Decision: receipt.DecisionLogOnly}}
		r.Content.OutputDigest = r.Content.InputDigest
		r.Content.Truncated = true
	})
	text = captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "! "+endedEarlyWarning) || strings.Contains(text, truncatedWarning) {
		t.Errorf("a stream no policy cut is not reported as that:\n%s", text)
	}
	raw = captureStdout(t, func() { report(true, res, r, nil) })
	out = output{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(out.Warnings, "\n")
	if !out.Truncated || !strings.Contains(joined, endedEarlyWarning) || strings.Contains(joined, truncatedWarning) {
		t.Errorf("JSON output: truncated %v, warnings %q", out.Truncated, out.Warnings)
	}
}

// A hold somebody released is the one receipt where the decision line on
// its own misleads: require_approval, and yet content left. The report
// has to name who released it, in text and in JSON, or a reader takes
// the release for policy's doing.
func TestAReleasedHoldNamesWhoApprovedIt(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Governance.Decision = receipt.DecisionRequireApproval
		r.Governance.Findings = []receipt.Finding{{Class: "custom.project", Count: 1, Decision: receipt.DecisionRequireApproval}}
		r.Governance.Approval = &receipt.Approval{
			ID: "apr_1", Outcome: receipt.ApprovalApproved, DecidedBy: "ops@acme.test", DecidedAt: "2026-09-07T10:00:00Z",
		}
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "approval       released by ops@acme.test at 2026-09-07T10:00:00Z (apr_1)") {
		t.Errorf("the report does not say who released the hold:\n%s", text)
	}

	var out output
	raw := captureStdout(t, func() { report(true, res, r, nil) })
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approval == nil || out.Approval.DecidedBy != "ops@acme.test" || out.Approval.Outcome != receipt.ApprovalApproved {
		t.Errorf("JSON approval = %+v", out.Approval)
	}

	// And an ordinary receipt says nothing about approval at all.
	plain, plainRes := signedReceipt(t, nil)
	if text := captureStdout(t, func() { report(false, plainRes, plain, nil) }); strings.Contains(text, "approval") {
		t.Errorf("a receipt nobody had to decide mentions approval:\n%s", text)
	}
}

// A finding carries the name of what made it when that was a model, and the
// receipt's own documentation says presenting the two kinds identically
// overstates one of them. The text report did exactly that: found by the
// launch acceptance walk, where a name the model tier picked out was printed
// in the same words as a card number that passed Luhn.
func TestAModelsFindingIsNotPrintedAsARules(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	r, res := signedReceipt(t, func(r *receipt.Receipt) {
		r.Governance.Findings = []receipt.Finding{
			{Class: "pci.card_number", Count: 1, Decision: receipt.DecisionTokenize},
			{Class: "pii.person_name", Count: 2, Decision: receipt.DecisionTokenize, Detector: "analyzer/gliner-x"},
		}
	})

	text := captureStdout(t, func() { report(false, res, r, nil) })
	if !strings.Contains(text, "(pii.person_name) ×2 → tokenize [a model's finding, not a rule's: analyzer/gliner-x]") {
		t.Errorf("the report does not say a model made the name finding:\n%s", text)
	}
	if strings.Contains(text, "(pci.card_number) ×1 → tokenize [") {
		t.Errorf("a rule's finding was attributed to a model:\n%s", text)
	}
}

// -keys takes a file and the help names a URL to get one from, so people
// paste the URL. os.ReadFile then reported it as a bad filename — on
// Windows, "The filename, directory name, or volume label syntax is
// incorrect", which explains nothing and suggests nothing.
func TestAURLPassedToKeysIsExplained(t *testing.T) {
	_, err := loadKeyFile("https://lyntway.com/.well-known/lyntway-keys.json", keyFlag{})
	if err == nil {
		t.Fatal("a URL was accepted as a key file")
	}
	got := err.Error()
	for _, want := range []string{
		"not a URL",       // what is wrong
		"fetches nothing", // why it is not simply downloaded for them
		"curl",            // and the way through
		"-o keys.json",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the error does not contain %q:\n%s", want, got)
		}
	}
	// A real path still reports a real filesystem error.
	if _, err := loadKeyFile(filepath.Join(t.TempDir(), "absent.json"), keyFlag{}); err == nil {
		t.Error("a missing file was accepted")
	} else if strings.Contains(err.Error(), "not a URL") {
		t.Errorf("a plain path was mistaken for a URL: %v", err)
	}
}

// Handed something that is not a receipt, the tool says it is not verified
// and nothing else. It used to add "nothing is wrong with the receipt" under
// "no signature present", because every field of a non-receipt is one this
// build does not know; the public-repo audit of 20 December 2026 caught it.
func TestANonReceiptIsNotCalledSound(t *testing.T) {
	var code int
	text := captureStdout(t, func() {
		code = verifyOne([]byte(`{"hello":"world"}`), receipt.StaticKeyResolver{}, receipt.VerifyOptions{}, false, nil, "")
	})
	if code == 0 {
		t.Fatalf("a non-receipt verified:\n%s", text)
	}
	if strings.Contains(text, "nothing is wrong") {
		t.Errorf("a non-receipt was called sound:\n%s", text)
	}
}

// The sample a newcomer runs first, shipped in the public repository as
// examples/: it must verify as shipped, and fail once a byte changes. If it
// ever stops verifying, the first thing a stranger tries says the product
// does not work.
func TestTheShippedExampleVerifiesAndATamperedCopyDoesNot(t *testing.T) {
	// The key comes from the interop vectors, which the public repository
	// also carries; the keys.json a newcomer uses is written from them at
	// publish time (scripts/mirror-tools.sh). Not kept as a file here: a
	// key-shaped value in a JSON file fails the secret scan on every branch,
	// public key or not.
	vectors, err := os.ReadFile("../../testdata/interop/receipts.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(vectors, &v); err != nil || v.KeyID == "" {
		t.Fatalf("interop vectors: %v", err)
	}
	pub, err := base64.StdEncoding.DecodeString(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := receipt.StaticKeyResolver{v.KeyID: ed25519.PublicKey(pub)}
	data, err := os.ReadFile("../../testdata/examples/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receipt.VerifyJSON(data, resolver, receipt.VerifyOptions{}); err != nil {
		t.Fatalf("the shipped example does not verify: %v", err)
	}
	tampered := bytes.Replace(data, []byte("api.anthropic.com"), []byte("api.anthropic.org"), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("the tamper did not change anything")
	}
	if _, err := receipt.VerifyJSON(tampered, resolver, receipt.VerifyOptions{}); err == nil {
		t.Error("a tampered copy of the example verified")
	}
}
