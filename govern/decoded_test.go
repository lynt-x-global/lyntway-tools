package govern

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// mintedKey is an OpenAI-shaped key generated from a seed, so this file
// holds no key-shaped literal.
func mintedKey(seed int64) string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrsuvwxyz23456789"
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, 64)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return "sk" + "-proj-" + string(b)
}

// substituteSecrets is a policy that asks for credentials to be replaced
// rather than refused, which is the case where a decoded finding has to
// be put back in its own encoding.
var substituteSecrets = &Policy{
	ID: "test-substitute-secrets", Version: "1",
	Rules:   []PolicyRule{{Family: "secret", Decision: receipt.DecisionTokenize}},
	Default: receipt.DecisionAllow,
}

func decodedFinding(t *testing.T, r *receipt.Receipt, class detect.Class) receipt.Finding {
	t.Helper()
	for _, f := range r.Governance.Findings {
		if f.Class == string(class) {
			return f
		}
	}
	t.Fatalf("no %s finding on the receipt: %+v", class, r.Governance.Findings)
	return receipt.Finding{}
}

// A key sent base64-encoded is substituted in base64: the bytes that leave
// decode to the substitute, the surrounding text is untouched, and the
// receipt says tokenize because that is what happened.
func TestADecodedKeyIsSubstitutedInItsOwnEncoding(t *testing.T) {
	e, keys := testEngine(t)
	key := mintedKey(1)
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	r := req("r1", "OPENAI_API_KEY_B64="+encoded+"\nregion=eu\n", testScope(t))
	r.Policy = substituteSecrets

	res, err := e.Govern(r)
	if err != nil {
		t.Fatalf("govern: %v", err)
	}
	if res.Decision != receipt.DecisionTokenize {
		t.Fatalf("decision %q, want tokenize", res.Decision)
	}
	out := string(res.Content)
	if strings.Contains(out, encoded) || strings.Contains(out, key) {
		t.Fatal("the key left, encoded or not")
	}
	if !strings.HasPrefix(out, "OPENAI_API_KEY_B64=") || !strings.HasSuffix(out, "\nregion=eu\n") {
		t.Fatalf("surrounding content changed: %q", out)
	}
	value := strings.TrimSuffix(strings.TrimPrefix(out, "OPENAI_API_KEY_B64="), "\nregion=eu\n")
	sub, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("what went in its place is not base64 any more: %v", err)
	}
	if !r.Scope.IsSubstitute(string(sub)) {
		t.Errorf("the base64 decodes to %d bytes that are not this scope's substitute", len(sub))
	}
	if f := decodedFinding(t, res.Receipt, detect.ClassOpenAIKey); f.Decision != receipt.DecisionTokenize || f.Detector != "" {
		t.Errorf("finding %+v", f)
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Fatalf("receipt does not verify: %v", err)
	}
	if res.Receipt.Governance.Mode != receipt.ModeFull {
		t.Errorf("mode %q: everything ran", res.Receipt.Governance.Mode)
	}

	// And the substitute, sent again the way it came back, is not a new
	// finding: it is ours.
	again := req("r2", out, r.Scope)
	again.Policy = substituteSecrets
	res2, err := e.Govern(again)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Receipt.Governance.Findings) != 0 {
		t.Errorf("our own encoded substitute was reported: %+v", res2.Receipt.Governance.Findings)
	}
}

// Percent-encoded in a URL: the substitute goes back percent-encoded, and
// the URL still parses to it.
func TestAPercentEncodedKeyIsSubstitutedPercentEncoded(t *testing.T) {
	e, _ := testEngine(t)
	key := mintedKey(2)
	link := "https://hooks.internal.example/relay?token=" + strings.ReplaceAll(key, "-", "%2D") + "&n=1"
	r := req("r1", "call "+link+" please", testScope(t))
	r.Policy = substituteSecrets
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Content)
	if strings.Contains(out, strings.ReplaceAll(key, "-", "%2D")) {
		t.Fatal("the encoded key left")
	}
	u, err := url.Parse(strings.TrimSuffix(strings.TrimPrefix(out, "call "), " please"))
	if err != nil {
		t.Fatalf("the URL no longer parses: %v", err)
	}
	if tok := u.Query().Get("token"); !r.Scope.IsSubstitute(tok) {
		t.Errorf("the token parameter is not the substitute")
	}
	if u.Query().Get("n") != "1" {
		t.Error("another parameter was disturbed")
	}
}

// A key inside a base64 blob of other data cannot be substituted without
// rewriting data the policy never asked about. It must not be released
// either, under a receipt that says it was substituted. So it is refused.
func TestADecodedKeyThatCannotBeRewrittenIsRefused(t *testing.T) {
	e, keys := testEngine(t)
	key := mintedKey(3)
	blob := base64.StdEncoding.EncodeToString([]byte("region: eu-west-1\nopenai_key: " + key + "\nretries: 3\n"))
	r := req("r1", "config: "+blob, testScope(t))
	r.Policy = substituteSecrets

	res, err := e.Govern(r)
	if err != nil {
		t.Fatalf("govern: %v", err)
	}
	if res.Decision != receipt.DecisionBlock {
		t.Fatalf("decision %q, want block", res.Decision)
	}
	if res.Content != nil {
		t.Fatal("content was released")
	}
	if f := decodedFinding(t, res.Receipt, detect.ClassOpenAIKey); f.Decision != receipt.DecisionBlock {
		t.Errorf("finding decision %q, want block", f.Decision)
	}
	if res.Receipt.Content.OutputDigest != "" {
		t.Error("an output digest for content that never left")
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Fatalf("receipt does not verify: %v", err)
	}
}

// Inspection substitutes nothing, so there is nothing it could fail to put
// back: the key is recorded and the content goes as it came.
func TestInspectingADecodedKeyRecordsIt(t *testing.T) {
	e, _ := testEngine(t)
	key := mintedKey(4)
	content := "config: " + base64.StdEncoding.EncodeToString([]byte("a: 1\nk: "+key+"\n"))
	r := req("r1", content, testScope(t))
	r.Policy = substituteSecrets
	r.Inspect = true
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != receipt.DecisionLogOnly || !bytes.Equal(res.Content, []byte(content)) {
		t.Fatalf("decision %q; content changed %v", res.Decision, !bytes.Equal(res.Content, []byte(content)))
	}
}

// Under the default policy an encoded key is refused like a plain one. On
// 15 Dec 2026 it went through.
func TestTheDefaultPolicyRefusesAnEncodedKey(t *testing.T) {
	e, _ := testEngine(t)
	key := mintedKey(5)
	for name, content := range map[string]string{
		"base64":  "K=" + base64.StdEncoding.EncodeToString([]byte(key)),
		"escaped": `{"k": "` + strings.ReplaceAll(key, "-", `-`) + `"}`,
		"split":   "k = '" + key[:20] + "' + '" + key[20:] + "'",
	} {
		res, err := e.Govern(req("r-"+name, content, testScope(t)))
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != receipt.DecisionBlock {
			t.Errorf("%s: decision %q, want block", name, res.Decision)
		}
	}
}

// Decoding that stopped at a limit did not read everything, and the
// receipt says so: degraded, with the decoding component named.
func TestADecodingLimitDegradesTheReceipt(t *testing.T) {
	e, keys := testEngine(t)
	deep := "nothing to see"
	for i := 0; i < 8; i++ {
		deep = base64.StdEncoding.EncodeToString([]byte(deep))
	}
	res, err := e.Govern(req("r1", "x="+deep, testScope(t)))
	if err != nil {
		t.Fatal(err)
	}
	g := res.Receipt.Governance
	if g.Mode != receipt.ModeDegraded {
		t.Errorf("mode %q, want degraded", g.Mode)
	}
	named := false
	for _, c := range g.Detector.Components {
		named = named || c.Name == ComponentDecoding
	}
	if !named {
		t.Errorf("no %q component among %+v", ComponentDecoding, g.Detector.Components)
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Fatalf("receipt does not verify: %v", err)
	}

	// And a large ordinary request is not — escaped JSON, percent-encoded
	// URLs, entities and literals throughout: the component appears only
	// when a limit was really reached.
	res, err = e.Govern(req("r2", string(largePrompt(256<<10)), testScope(t)))
	if err != nil {
		t.Fatal(err)
	}
	// (Its thumbnail is a kilobyte of base64 and is reported as unread
	// content, which it is; that component is opaque.go's, not this one.)
	for _, c := range res.Receipt.Governance.Detector.Components {
		if c.Name == ComponentDecoding {
			t.Errorf("an ordinary request reported a decoding limit")
		}
	}
}

func chunk8(s string) string {
	var parts []string
	for i := 0; i < len(s); i += 8 {
		parts = append(parts, s[i:min(i+8, len(s))])
	}
	return strings.Join(parts, " ")
}

// A key written out in groups and followed by a word: whatever is done to
// the key, the word after it survives.
func TestASpacedKeyIsReplacedWithoutTheWordAfterIt(t *testing.T) {
	e, _ := testEngine(t)
	key := mintedKey(6) // 72 characters, nine groups of eight
	r := req("r1", "key: "+chunk8(key)+" ok", testScope(t))
	r.Policy = substituteSecrets
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content == nil {
		if res.Decision != receipt.DecisionBlock {
			t.Fatalf("nothing released under %q", res.Decision)
		}
		return
	}
	out := string(res.Content)
	if !strings.HasSuffix(out, " ok") || !strings.HasPrefix(out, "key: ") {
		t.Fatalf("the substitution took more than the key: %q", out)
	}
	if strings.Contains(strings.ReplaceAll(out, " ", ""), key) {
		t.Fatal("the key left")
	}
}

// The name of a JSON field is never rewritten, so a decoded value there
// that could not be rewritten either is not a substitution that failed.
func TestADecodedValueInAFieldNameIsNotRefusedForBeingUnrewritable(t *testing.T) {
	e, _ := testEngine(t)
	blob := base64.StdEncoding.EncodeToString([]byte("a: 1\nk: " + mintedKey(7) + "\n"))
	r := req("r1", `{"`+blob+`": 1}`, testScope(t))
	r.Policy = substituteSecrets
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision == receipt.DecisionBlock {
		t.Error("refused over a field name, which nothing would have rewritten")
	}
}

// What travels beside the body is read through encodings too: a key
// base64-encoded in a query string is found, refused under the default
// policy and substituted in base64 where the policy substitutes.
func TestAnAsideIsReadThroughItsEncoding(t *testing.T) {
	e, _ := testEngine(t)
	key := mintedKey(8)
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	aside := func() Aside {
		return Aside{Text: []byte("token=" + encoded), Transform: true, Enforce: true}
	}

	r := req("r1", "nothing in the body", testScope(t))
	r.Asides = []Aside{aside()}
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != receipt.DecisionBlock {
		t.Errorf("default policy: decision %q, want block", res.Decision)
	}

	r = req("r2", "nothing in the body", testScope(t))
	r.Asides = []Aside{aside()}
	r.Policy = substituteSecrets
	res, err = e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	got := string(res.Asides[0])
	if res.Decision != receipt.DecisionTokenize || strings.Contains(got, encoded) {
		t.Fatalf("decision %q, aside %q", res.Decision, got)
	}
	sub, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, "token="))
	if err != nil || !r.Scope.IsSubstitute(string(sub)) {
		t.Errorf("the aside does not carry the substitute in base64: %v", err)
	}
}

// A query-string value is an aside that may be substituted but never
// refuses the request (Enforce off) and names no shortfall of its own
// (httpapi/beside.go). A key inside a base64 blob there cannot be put back
// in its own form, so it is forwarded as found. The receipt must not then
// read full: the substitution the policy asked for did not happen, and
// the body path would have said so by refusing.
func TestAnAsideValueThatCannotBePutBackDegradesTheReceipt(t *testing.T) {
	e, keys := testEngine(t)
	blob := base64.StdEncoding.EncodeToString([]byte("region: eu\nkey: " + mintedKey(9) + "\nretries: 3\n"))
	r := req("r1", "nothing in the body", testScope(t))
	r.Asides = []Aside{{Text: []byte(blob), Transform: true}}
	r.Policy = substituteSecrets
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	g := res.Receipt.Governance
	if res.Decision != receipt.DecisionLogOnly {
		t.Errorf("decision %q, want log_only: the value was forwarded as found", res.Decision)
	}
	if g.Mode != receipt.ModeDegraded {
		t.Errorf("mode %q, want degraded", g.Mode)
	}
	named := false
	for _, c := range g.Detector.Components {
		named = named || c.Name == ComponentDecodedValues
	}
	if !named {
		t.Errorf("no %q component among %+v", ComponentDecodedValues, g.Detector.Components)
	}
	if _, err := receipt.Verify(res.Receipt, keys, receipt.VerifyOptions{}); err != nil {
		t.Fatalf("receipt does not verify: %v", err)
	}

	// A value that can be put back is substituted, and nothing is said.
	r = req("r2", "nothing in the body", testScope(t))
	r.Asides = []Aside{{Text: []byte(base64.StdEncoding.EncodeToString([]byte(mintedKey(10)))), Transform: true}}
	r.Policy = substituteSecrets
	if res, err = e.Govern(r); err != nil {
		t.Fatal(err)
	}
	if res.Receipt.Governance.Mode != receipt.ModeFull || res.Decision != receipt.DecisionTokenize {
		t.Errorf("a value put back: mode %q decision %q", res.Receipt.Governance.Mode, res.Decision)
	}
}
