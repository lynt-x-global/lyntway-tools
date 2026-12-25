package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// One test per defect found in the independent review of 23 Dec 2026.

// Parallel requests on one chain must land in the file in sequence order,
// or the whole file fails lyntway-verify -chain. Three runs in thirty
// failed before one lock was held across issuing and writing.
func TestCEChainFileIsInSequenceOrderUnderConcurrency(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})

	// 64 in flight at once, 300 in all. Unbounded, the test's own client
	// exhausted the loopback listener's backlog and got connection resets
	// on macOS: a fault of the harness, which said nothing about order.
	// Sixty-four at a time still put dozens of receipts on one chain at
	// once, which is what reordered them before the fix.
	const n = 150
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	post := func(path, body string) {
		defer wg.Done()
		sem <- struct{}{}
		defer func() { <-sem }()
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Errorf("POST %s: %v", path, err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	for i := 0; i < n; i++ {
		wg.Add(2)
		go post("/v1/chat/completions", `{"model":"m","messages":[{"role":"user","content":"to `+ceEmail+`"}]}`)
		go post("/v1/guardrail", `{"text":"card `+ceCard+`"}`)
	}
	wg.Wait()
	for _, file := range []string{"ce-openai.jsonl", "ceg-webhook.jsonl"} {
		lines := ceFileLines(t, s, file)
		if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s), receipt.VerifyOptions{}); err != nil {
			t.Errorf("%s (%d receipts) does not verify after parallel requests: %v", file, len(lines), err)
		}
	}
}

// A route named after a guardrail chain must not share its chain or its
// file, and no two guardrail chain names may share a file.
func TestCEGuardrailChainsCannotCollideWithRoutes(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{Upstreams: []string{
		"guardrail=" + up.URL, "guardrail-x=" + up.URL, "litellm-guardrail=" + up.URL,
	}})
	post := func(path, body string) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	for i := 0; i < 3; i++ {
		chat(t, srv.URL+"/guardrail/v1/chat/completions", "hi", nil)
		chat(t, srv.URL+"/guardrail-x/v1/chat/completions", "hi", nil)
		chat(t, srv.URL+"/litellm-guardrail/v1/chat/completions", "hi", nil)
		post("/v1/guardrail", `{"text":"hi"}`)
		post("/v1/guardrail", `{"text":"hi","chain":"x"}`)
		post("/beta/litellm_basic_guardrail_api", `{"texts":["hi"],"input_type":"request"}`)
	}
	files := s.store.files()
	if len(files) != 6 {
		t.Fatalf("six chains wrote %d files: %v", len(files), files)
	}
	for _, f := range files {
		if _, err := receipt.VerifyChainJSON(ceFileLines(t, s, f), ceKeys(t, s), receipt.VerifyOptions{}); err != nil {
			t.Errorf("%s does not verify as one chain: %v", f, err)
		}
	}
	// Names that sanitise or truncate alike still get their own files.
	long := strings.Repeat("a", 30)
	seen := map[string]string{}
	for _, name := range []string{"", "x", "X", long + "1", long + "2", "a.b", "a-b"} {
		chain, file := ceGuardChain("webhook", name)
		if prev, ok := seen[file]; ok {
			t.Errorf("chains %q and %q share file %s", prev, chain, file)
		}
		seen[file] = chain
		if strings.HasPrefix(chain, ceLabel+"/") {
			t.Errorf("guardrail chain %q is in the routes' namespace", chain)
		}
	}
}

// A crash can leave a line cut short. The next start must move it aside so
// the next receipt is not glued onto it, and the file must verify.
func TestCECrashTruncatedLineIsMovedAsideAndTheChainContinues(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)
	srv, s := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv.URL+"/v1/chat/completions", "one", nil)
	srv.Close()
	s.close()

	path := filepath.Join(dir, "receipts", "ce-openai.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"version":"lyntway-receipt/1","id":"rcpt_cut`)
	f.Close()

	srv2, s2 := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv2.URL+"/v1/chat/completions", "two", nil)
	lines := ceFileLines(t, s2, "ce-openai.jsonl")
	if len(lines) != 4 {
		t.Fatalf("%d lines, want the 4 complete receipts", len(lines))
	}
	if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s2), receipt.VerifyOptions{}); err != nil {
		t.Errorf("the file does not verify after a cut write: %v", err)
	}
	aside, _ := filepath.Glob(path + ".partial-*")
	if len(aside) != 1 {
		t.Errorf("the cut line was not kept beside the file: %v", aside)
	}
}

// A stored position left behind the file (a receipt written, then a crash
// before chain.json caught up) is brought forward, never back.
func TestCEChainPositionFollowsTheFileForwardOnly(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)
	srv, s := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv.URL+"/v1/chat/completions", "one", nil)
	srv.Close()
	s.close()

	// The position as it stood after the first receipt: the second was
	// written and the process died before chain.json caught up.
	raw, err := os.ReadFile(filepath.Join(dir, "receipts", "ce-openai.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var first receipt.Receipt
	_ = json.Unmarshal(bytes.SplitN(raw, []byte("\n"), 2)[0], &first)
	head, err := receipt.Digest(&first)
	if err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(dir, "receipts", "chain.json")
	if err := os.WriteFile(chainPath, []byte(`{"chains":{"ce/openai":{"next_seq":1,"head":"`+head+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	srv2, s2 := startCE(t, dir, up.URL, ceOptions{})
	if status, answer, _ := chat(t, srv2.URL+"/v1/chat/completions", "two", nil); status != http.StatusOK {
		t.Fatalf("status %d after a restart: %s", status, answer)
	}
	lines := ceFileLines(t, s2, "ce-openai.jsonl")
	if len(lines) != 4 {
		t.Fatalf("%d receipts, want 4", len(lines))
	}
	if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s2), receipt.VerifyOptions{}); err != nil {
		t.Errorf("a stale chain.json forked the chain: %v", err)
	}
}

// The store holds a new position until its receipt is written.
func TestWriteFirstStoreSavesOnlyOnCommit(t *testing.T) {
	inner := &proxyChainStore{path: filepath.Join(t.TempDir(), "chain.json")}
	s := newWriteFirstStore(inner)
	if err := s.SaveChain("c", 5, "h5"); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := inner.LoadChain("c"); found {
		t.Fatal("the position reached disk before its receipt was written")
	}
	if next, _, _, _ := s.LoadChain("c"); next != 5 {
		t.Errorf("pending position not visible to the engine: %d", next)
	}
	if err := s.commit("c"); err != nil {
		t.Fatal(err)
	}
	if next, _, found, _ := inner.LoadChain("c"); !found || next != 5 {
		t.Errorf("commit did not save the position: %d %v", next, found)
	}
}

// No-token mode: a page on another site, or a rebinding name, gets nothing.
func TestCEWithNoTokenRefusesWhatABrowserCouldBeMadeToSend(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	do := func(method, path, ctype string, hdr map[string]string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(`{"text":"card `+ceCard+`"}`))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for name, code := range map[string]int{
		"text/plain guardrail POST": do("POST", "/v1/guardrail", "text/plain", nil),
		"cross-site fetch":          do("POST", "/v1/guardrail", "application/json", map[string]string{"Sec-Fetch-Site": "cross-site"}),
		"foreign origin":            do("POST", "/beta/litellm_basic_guardrail_api", "application/json", map[string]string{"Origin": "https://evil.example"}),
		"rebinding host":            do("GET", "/api/receipts", "", map[string]string{"Host": "evil.example:8080"}),
	} {
		if code != http.StatusForbidden {
			t.Errorf("%s answered %d, want 403", name, code)
		}
	}
	if _, total := s.store.list(1, ""); total != 0 {
		t.Errorf("%d receipts were written by refused requests", total)
	}
	if code := do("POST", "/v1/guardrail", "application/json", map[string]string{"Origin": srv.URL}); code != http.StatusOK {
		t.Errorf("a same-origin JSON check answered %d", code)
	}
}

// LYNTWAY_ALLOW_REMOTE means yes only when it says yes.
func TestCEAllowRemoteAcceptsOnlyAnExplicitYes(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "YES": true, "": false, "0": false, "false": false, "no": false} {
		t.Setenv("LYNTWAY_ALLOW_REMOTE", v)
		got, err := ceEnvBool("LYNTWAY_ALLOW_REMOTE")
		if err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", v, got, err, want)
		}
	}
	t.Setenv("LYNTWAY_ALLOW_REMOTE", "maybe")
	if _, err := ceEnvBool("LYNTWAY_ALLOW_REMOTE"); err == nil {
		t.Error(`"maybe" was accepted`)
	}
}

// A policy naming a class, family or upstream that does not exist is
// refused; a shadowed rule is reported.
func TestCEPolicyRefusesNamesThatMatchNothing(t *testing.T) {
	routes, _ := ceRouteTable(nil)
	known := ceKnownNames(routes)
	for _, bad := range []string{
		`{"class":"pci.card_numbr","decision":"block"}`,
		`{"family":"pcii","decision":"block"}`,
		`{"class":"pii.email","upstream":"openia","decision":"block"}`,
	} {
		if _, _, err := parseCEPolicy([]byte(`{"id":"p","version":"1","rules":[`+bad+`]}`), &known); err == nil {
			t.Errorf("%s loaded", bad)
		}
	}
	_, warnings, err := parseCEPolicy([]byte(`{"id":"p","version":"1","rules":[{"family":"pii","decision":"tokenize"},{"class":"pii.email","decision":"block"}]}`), &known)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) == 0 {
		t.Error("a rule that can never fire was not reported")
	}
}

// A reply over the limit is withheld and receipted as truncated and
// degraded, never as a full scan of part of it.
func TestOversizeReplyIsWithheldAndReceiptedAsPartial(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	old := maxProxyReply
	maxProxyReply = 64
	defer func() { maxProxyReply = old }()

	status, answer, _ := chat(t, srv.URL+"/v1/chat/completions", strings.Repeat("long ", 40), nil)
	if status != http.StatusBadGateway || !strings.Contains(answer, "lyntway_too_large") {
		t.Fatalf("status %d: %s", status, answer)
	}
	lines := ceFileLines(t, s, "ce-openai.jsonl")
	var r receipt.Receipt
	_ = json.Unmarshal(lines[len(lines)-1], &r)
	if r.Governance.Mode == receipt.ModeFull || !r.Content.Truncated {
		t.Errorf("an oversize reply was receipted as mode %s, truncated %v", r.Governance.Mode, r.Content.Truncated)
	}
}

// Opening a receipt reads its line by offset, after a restart and for a
// receipt written since.
func TestCEOpensAReceiptByItsIndexedOffset(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)
	srv, s := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv.URL+"/v1/chat/completions", "one", nil)
	srv.Close()
	s.close()
	srv2, s2 := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv2.URL+"/v1/chat/completions", "two", nil)
	list, _ := s2.store.list(10, "")
	if len(list) != 4 {
		t.Fatalf("%d receipts listed", len(list))
	}
	for _, e := range list {
		raw, _, err := s2.store.raw(e.ID)
		if err != nil || !bytes.Contains(raw, []byte(e.ID)) {
			t.Errorf("receipt %s could not be read back by offset: %v", e.ID, err)
		}
	}
}

// Guardrail metrics are labelled by contract, never by the caller's chain
// name, which would be a series per name without bound.
func TestCEMetricsDoNotCarryCallerChosenNames(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, _ := startCE(t, t.TempDir(), up.URL, ceOptions{})
	resp, _ := http.Post(srv.URL+"/v1/guardrail", "application/json", strings.NewReader(`{"text":"hi","chain":"caller-named-chain"}`))
	resp.Body.Close()
	resp, _ = http.Get(srv.URL + "/metrics")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if bytes.Contains(body, []byte("caller-named-chain")) {
		t.Errorf("a caller's chain name became a metric label:\n%s", body)
	}
	if !bytes.Contains(body, []byte(`route="guardrail-webhook"`)) {
		t.Errorf("the webhook check was not counted under its contract:\n%s", body)
	}
}

// What is published and what the UI says claim only what a chain check
// shows. "Nothing in the chain was removed" was printed over a check that
// accepts any contiguous run.
func TestNothingPublishedClaimsTheWholeChainIsThere(t *testing.T) {
	files := []string{"../../examples/ce/README.md", "ceui/app.js", "ce_api.go", "ce.go"}
	// The private repository also holds the generator of the public README
	// and the unpublished drafts; the public one holds the README itself.
	// Each tree is checked for what it carries, and neither skips a file it
	// should have: a missing one fails.
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "lyntway-tools") {
		files = append(files, "../../README.md")
	} else {
		files = append(files, "../../scripts/mirror-tools.sh", "../../docs/ce/LAUNCH-WEEK.md", "../../docs/COMMUNITY-EDITION.md")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		low := strings.ToLower(string(raw))
		for _, claim := range []string{"nothing in the chain was removed", "nothing was removed since", "intact through position"} {
			if strings.Contains(low, claim) {
				t.Errorf("%s claims %q; a chain check cannot show a cut at either end", f, claim)
			}
		}
	}
}

// The UI saves an export only from a response that succeeded, fetched with
// the token, and says "not fully checked" rather than "nothing found" for
// a receipt that did not read everything.
func TestCEUIExportsWithTheTokenAndQualifiesEmptyDegradedReceipts(t *testing.T) {
	js, err := ceUIFiles.ReadFile("ceui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	if strings.Contains(src, `"/export/" + encodeURIComponent(entry.file);`) {
		t.Error("the export is a plain link, which sends no token")
	}
	if !strings.Contains(src, "if (!res.ok)") || !strings.Contains(src, `fetch("/export/"`) {
		t.Error("the export is not fetched with the token and checked before saving")
	}
	if !strings.Contains(src, "not fully checked") {
		t.Error("a degraded receipt with no findings reads as a clean one")
	}
}
