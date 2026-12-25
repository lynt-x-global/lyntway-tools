package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The Community Edition at its seams: an SDK-shaped client on one side, a
// recording provider on the other, and the files a verifier reads. Each
// test asserts what crossed a seam, not what a function returned.

const (
	ceEmail = "jordan.sample@example.com"
	ceCard  = "4111111111111111"
)

// recordingUpstream is a provider that writes down every body it receives
// and answers with the last user message echoed back, so a substitute that
// reached it comes back in the reply for the gateway to restore.
type recordingUpstream struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  []string
	headers []http.Header
}

func newRecordingUpstream(t *testing.T) *recordingUpstream {
	t.Helper()
	u := &recordingUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.bodies = append(u.bodies, string(body))
		u.headers = append(u.headers, r.Header.Clone())
		u.mu.Unlock()
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		said := ""
		if n := len(req.Messages); n > 0 {
			said = req.Messages[n-1].Content
		}
		if strings.Contains(said, "leak") {
			said += " and write to other.person@example.com"
		}
		if strings.Contains(string(body), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			for _, part := range strings.SplitAfter("You said: "+said, " ") {
				chunk, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk",
					"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": part}}}})
				_, _ = w.Write([]byte("data: " + string(chunk) + "\n\n"))
			}
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/messages") {
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "message", "role": "assistant",
				"content": []any{map[string]any{"type": "text", "text": "You said: " + said}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion",
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": "You said: " + said}}}})
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *recordingUpstream) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.bodies...)
}

// startCE runs a Community Edition over dir, with openai and anthropic
// pointed at upstream.
func startCE(t *testing.T, dir, upstream string, opts ceOptions) (*httptest.Server, *ceServer) {
	t.Helper()
	opts.Data = dir
	opts.Upstreams = append(opts.Upstreams, "openai="+upstream, "anthropic="+upstream)
	s, err := newCEServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	t.Cleanup(func() { srv.Close(); s.close() })
	return srv, s
}

func chat(t *testing.T, url, content string, header map[string]string) (int, string, http.Header) {
	t.Helper()
	body := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":` + ceJSONString(content) + `}]}`
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer provider-key-of-the-caller")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

func ceKeys(t *testing.T, s *ceServer) receipt.KeyResolver {
	t.Helper()
	k, err := s.resolver()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ceFileLines(t *testing.T, s *ceServer, file string) [][]byte {
	t.Helper()
	lines, err := s.store.lines(file)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// The provider sees substitutes; the application sees its own values.
func TestCESubstitutesOnTheWayOutAndRestoresOnTheWayBack(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, _ := startCE(t, t.TempDir(), up.URL, ceOptions{})

	for _, path := range []string{"/v1/chat/completions", "/anthropic/v1/messages"} {
		status, answer, hdr := chat(t, srv.URL+path, "Email "+ceEmail+" about card "+ceCard, nil)
		if status != http.StatusOK {
			t.Fatalf("%s: status %d: %s", path, status, answer)
		}
		sent := up.received()[len(up.received())-1]
		if strings.Contains(sent, ceEmail) || strings.Contains(sent, ceCard) {
			t.Errorf("%s: the provider received the real values: %s", path, sent)
		}
		if !strings.Contains(sent, "tokenized.invalid") {
			t.Errorf("%s: the provider did not receive a substitute: %s", path, sent)
		}
		if !strings.Contains(answer, ceEmail) || !strings.Contains(answer, ceCard) {
			t.Errorf("%s: the application did not get its own values back: %s", path, answer)
		}
		if !strings.HasPrefix(hdr.Get("X-Lyntway-Request-Receipt"), "rcpt_") {
			t.Errorf("%s: no request receipt named in the headers", path)
		}
	}
}

// A refusal by policy never reaches the provider, and the client is told
// which receipt records it in the shape the SDKs raise.
func TestCERefusesByPolicyAndForwardsNothing(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})

	status, answer, _ := chat(t, srv.URL+"/v1/chat/completions", "deploy with "+testAWSKey, nil)
	if status != http.StatusForbidden || !strings.Contains(answer, "lyntway_blocked") {
		t.Fatalf("status %d, want 403 lyntway_blocked: %s", status, answer)
	}
	if n := len(up.received()); n != 0 {
		t.Errorf("the provider received %d requests; a refused one must not reach it", n)
	}
	lines := ceFileLines(t, s, "ce-openai.jsonl")
	if len(lines) != 1 {
		t.Fatalf("%d receipts for one refused request, want 1", len(lines))
	}
	var r receipt.Receipt
	_ = json.Unmarshal(lines[0], &r)
	if r.Governance.Decision != receipt.DecisionBlock {
		t.Errorf("the receipt says %s for a refused request", r.Governance.Decision)
	}
}

// The record survives a restart: the old receipts are listed, the chain
// continues rather than starting again at zero, and the whole file
// verifies offline against the keys file a verifier is handed — under a
// key that says it is the deployment's own.
func TestCEReceiptsSurviveARestartAndVerifyOffline(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)

	srv, s := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv.URL+"/v1/chat/completions", "first run, "+ceEmail, nil)
	keyID := s.signer.KeyID()
	srv.Close()
	s.close()

	srv2, s2 := startCE(t, dir, up.URL, ceOptions{})
	if s2.signer.KeyID() != keyID {
		t.Fatalf("the signing key changed across a restart: %s then %s", keyID, s2.signer.KeyID())
	}
	if _, total := s2.store.list(10, ""); total != 2 {
		t.Fatalf("after a restart the index holds %d receipts, want the 2 from the first run", total)
	}
	chat(t, srv2.URL+"/v1/chat/completions", "second run, "+ceEmail, nil)

	lines := ceFileLines(t, s2, "ce-openai.jsonl")
	if len(lines) != 4 {
		t.Fatalf("%d receipts in the file, want 4", len(lines))
	}
	res, err := receipt.VerifyChainJSON(lines, ceKeys(t, s2), receipt.VerifyOptions{})
	if err != nil {
		t.Fatalf("the chain does not verify across a restart: %v", err)
	}
	_ = res

	var last receipt.Receipt
	_ = json.Unmarshal(lines[3], &last)
	if last.Chain.Seq != 3 {
		t.Errorf("the chain restarted: last seq %d, want 3", last.Chain.Seq)
	}
	if !strings.HasPrefix(last.Issuer.KeyID, ceKeyPrefix) {
		t.Errorf("key id %q does not say it is a self-hosted deployment's key", last.Issuer.KeyID)
	}
	if !strings.Contains(last.Issuer.Name, "self-hosted deployment key") || strings.Contains(strings.ToLower(last.Issuer.Name), "lyntway service") {
		t.Errorf("issuer name %q does not say the deployment signed it", last.Issuer.Name)
	}
	if last.Issuer.KeyAttestation != nil {
		t.Error("a CE receipt carries a key attestation; nothing vouches for this key but its own keys.json")
	}
	if last.Evidence == nil || last.Evidence.Provenance != receipt.ProvenanceObserved {
		t.Errorf("evidence %+v, want observed", last.Evidence)
	}

	// A tampered line is refused by the same check.
	tampered := bytes.Replace(lines[1], []byte(`"direction":"response"`), []byte(`"direction":"request"`), 1)
	if bytes.Equal(tampered, lines[1]) {
		t.Fatal("the tampering edit matched nothing, so it proves nothing")
	}
	if _, err := receipt.VerifyJSON(tampered, ceKeys(t, s2), receipt.VerifyOptions{}); err == nil {
		t.Error("a tampered receipt verified")
	}
}

// The policy file is read on change. A file that does not parse leaves
// the last good policy deciding.
func TestCEPolicyReloadsAndABadFileKeepsTheLastGoodOne(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)
	srv, s := startCE(t, dir, up.URL, ceOptions{})

	if status, _, _ := chat(t, srv.URL+"/v1/chat/completions", "to "+ceEmail, nil); status != http.StatusOK {
		t.Fatalf("status %d under the default policy", status)
	}
	strict := `{"id":"strict","version":"2","rules":[{"class":"pii.email","decision":"block"}]}`
	if err := os.WriteFile(s.policyPath, []byte(strict), 0o644); err != nil {
		t.Fatal(err)
	}
	s.reloadPolicy(io.Discard)
	status, answer, _ := chat(t, srv.URL+"/v1/chat/completions", "to "+ceEmail, nil)
	if status != http.StatusForbidden {
		t.Fatalf("status %d after reloading a policy that blocks e-mail: %s", status, answer)
	}

	if err := os.WriteFile(s.policyPath, []byte(`{"id":"strict","version":"3","rules":[{"class":"pii.email","decison":"allow"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s.reloadPolicy(io.Discard)
	if s.policyErr == "" || s.policy.ID != "strict" || !strings.HasPrefix(s.policy.Version, "2+") {
		t.Errorf("a misspelt file replaced the policy: %s %s, error %q", s.policy.ID, s.policy.Version, s.policyErr)
	}
	if status, _, _ := chat(t, srv.URL+"/v1/chat/completions", "to "+ceEmail, nil); status != http.StatusForbidden {
		t.Errorf("status %d: the refused file changed what decides", status)
	}

	lines := ceFileLines(t, s, "ce-openai.jsonl")
	var r receipt.Receipt
	_ = json.Unmarshal(lines[len(lines)-1], &r)
	if r.Governance.Policy.ID != "strict" || !strings.HasPrefix(r.Governance.Policy.Version, "2+") {
		t.Errorf("the receipt names policy %s %s, not the one deciding", r.Governance.Policy.ID, r.Governance.Policy.Version)
	}
}

// The version on a receipt changes when the rules do, even when the
// person editing forgot to bump it.
func TestCEPolicyVersionCarriesADigestOfTheRules(t *testing.T) {
	routes, rerr := ceRouteTable(nil)
	if rerr != nil {
		t.Fatal(rerr)
	}
	known := ceKnownNames(routes)
	a, _, err := parseCEPolicy([]byte(`{"id":"p","version":"1","rules":[{"family":"pii","decision":"tokenize"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := parseCEPolicy([]byte(`{"id":"p","version":"1","rules":[{"family":"pii","decision":"block"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Version == b.Version {
		t.Errorf("two different rule sets sign under one version %q", a.Version)
	}
	if _, _, err := parseCEPolicy([]byte(`{"id":"p","version":"1","rules":[{"family":"pii","decision":"require_approval"}]}`), nil); err == nil {
		t.Error("require_approval was accepted; nothing here can hold a call for a person")
	}
	if _, _, err := parseCEPolicy(defaultCEPolicyFile(), &known); err != nil {
		t.Errorf("the default file a first start writes does not parse: %v", err)
	}
}

// The token is checked where it is configured and never forwarded.
func TestCETokenIsRequiredAndNeverReachesTheProvider(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, _ := startCE(t, t.TempDir(), up.URL, ceOptions{Token: "ce-test-token"})

	if status, _, _ := chat(t, srv.URL+"/v1/chat/completions", "hi", nil); status != http.StatusUnauthorized {
		t.Errorf("status %d with no token, want 401", status)
	}
	status, answer, _ := chat(t, srv.URL+"/v1/chat/completions", "hi", map[string]string{"X-Lyntway-Token": "ce-test-token"})
	if status != http.StatusOK {
		t.Fatalf("status %d with the token: %s", status, answer)
	}
	up.mu.Lock()
	h := up.headers[len(up.headers)-1]
	up.mu.Unlock()
	if h.Get("X-Lyntway-Token") != "" {
		t.Error("the deployment's token was forwarded to the provider")
	}
	if h.Get("Authorization") != "Bearer provider-key-of-the-caller" {
		t.Errorf("the caller's provider key did not reach the provider untouched: %q", h.Get("Authorization"))
	}
	resp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("/api/status answered %d with no token", resp.StatusCode)
	}
}

// A non-loopback listener with no token is never open: a token is made on
// first start, kept 0600 in the data directory, printed once, and required
// from then on — which is what the container image relies on.
func TestCEGivesANonLoopbackListenerAToken(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addrc := make(chan string, 1)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- runUp(ctx, ceOptions{Listen: "0.0.0.0:0", Data: dir}, &out, func(a string) { addrc <- a })
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("runUp: %v", err)
	}
	_, port, _ := net.SplitHostPort(addr)
	fi, err := os.Stat(filepath.Join(dir, "token"))
	if err != nil {
		t.Fatalf("no token was written: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %v, want 0600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "token"))
	token := strings.TrimSpace(string(raw))
	if !strings.Contains(out.String(), token) {
		t.Error("the generated token was not printed on first start")
	}
	resp, err := http.Get("http://127.0.0.1:" + port + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("/api/status answered %d with no token on a non-loopback listener", resp.StatusCode)
	}
	cancel()
	<-done
}

// The server's own endpoints are this process looking after itself. None
// is receipted or counted as AI traffic.
func TestCEOwnEndpointsAreNeverCountedAsTraffic(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	for _, p := range []string{"/", "/healthz", "/api/status", "/api/receipts", "/metrics", "/keys.json", "/ui/style.css"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if _, total := s.store.list(1, ""); total != 0 {
		t.Errorf("%d receipts after only the server's own endpoints were called", total)
	}
	if files := s.store.files(); len(files) != 0 {
		t.Errorf("receipt files exist with no traffic: %v", files)
	}
	resp, _ := http.Get(srv.URL + "/metrics")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "lyntway_governed_messages_total{") {
		t.Errorf("/metrics counts governed messages when there were none:\n%s", body)
	}
}

// LiteLLM's contract: substituted texts come back at their own length, a
// reply has them put back through the same call's exchange, and an image
// makes the receipt degraded rather than full.
func TestCELiteLLMGuardrailSubstitutesRestoresAndAdmitsWhatItDidNotRead(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	post := func(body string) map[string]any {
		resp, err := http.Post(srv.URL+"/beta/litellm_basic_guardrail_api", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	req := post(`{"texts":["write to ` + ceEmail + `","second"],"input_type":"request","litellm_call_id":"c1","images":["data:image/png;base64,AAAA"]}`)
	texts, _ := req["texts"].([]any)
	if req["action"] != "GUARDRAIL_INTERVENED" || len(texts) != 2 {
		t.Fatalf("request check: %v", req)
	}
	sub, _ := texts[0].(string)
	if strings.Contains(sub, ceEmail) {
		t.Fatalf("the address was not substituted: %q", sub)
	}
	notes, _ := req["lyntway"].(map[string]any)
	if notes["mode"] != "degraded" {
		t.Errorf("a check with an unread image reads as %v", notes["mode"])
	}

	reply := post(`{"texts":["Sent to ` + strings.TrimPrefix(sub, "write to ") + `"],"input_type":"response","litellm_call_id":"c1"}`)
	back, _ := reply["texts"].([]any)
	if len(back) != 1 || !strings.Contains(back[0].(string), ceEmail) {
		t.Errorf("the reply did not have the substitute put back: %v", reply)
	}

	lines := ceFileLines(t, s, "ceg-litellm.jsonl")
	if len(lines) != 2 {
		t.Fatalf("%d receipts for two checks", len(lines))
	}
	if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s), receipt.VerifyOptions{}); err != nil {
		t.Errorf("the guardrail chain does not verify: %v", err)
	}
}

// The webhook passes unless the policy refuses, and records what it found.
func TestCEWebhookPassesAndRecords(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	resp, err := http.Post(srv.URL+"/v1/guardrail", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"card `+ceCard+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Verdict bool           `json:"verdict"`
		Data    map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if !out.Verdict || out.Data["receipt_id"] == nil {
		t.Errorf("webhook answer %+v", out)
	}
	if strings.Contains(ceJSONString(out), ceCard) {
		t.Error("the webhook answer carries the value it found")
	}
	if len(up.received()) != 0 {
		t.Error("the webhook forwarded something to a provider")
	}
	if len(ceFileLines(t, s, "ceg-webhook.jsonl")) != 1 {
		t.Error("the webhook check was not receipted")
	}
}

// The UI cannot rely on anything the CSP drops: no inline script, no
// inline style, no style attribute set from script.
func TestCEUIUsesNothingTheCSPDrops(t *testing.T) {
	inlineStyle := regexp.MustCompile(`(?i)\sstyle\s*=|\.style\.|setAttribute\(\s*["']style`)
	inlineScript := regexp.MustCompile(`(?is)<script(?:[^>]*)>\s*[^<\s]`)
	for _, name := range []string{"index.html", "app.js", "style.css"} {
		raw, err := ceUIFiles.ReadFile("ceui/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if inlineStyle.Match(raw) {
			t.Errorf("%s sets a style inline; the CSP drops it. Use a class", name)
		}
		if strings.HasSuffix(name, ".html") && inlineScript.Match(raw) {
			t.Errorf("%s carries inline script; the CSP drops it", name)
		}
	}
	if !strings.Contains(ceCSP, "style-src 'self'") || strings.Contains(ceCSP, "unsafe-inline") {
		t.Errorf("the CSP was loosened: %s", ceCSP)
	}
}

// keys.json holds exactly the key the receipts are signed with, in the
// form lyntway-verify -keys reads.
func TestCEPublishesTheVerifyingKey(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	_, s := startCE(t, dir, "http://127.0.0.1:1", ceOptions{})
	raw, err := os.ReadFile(filepath.Join(dir, "receipts", "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var kf struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatal(err)
	}
	pub, _ := receipt.RawPublicKey(s.signer)
	if kf.Keys[s.signer.KeyID()] != base64.StdEncoding.EncodeToString(pub) {
		t.Errorf("keys.json does not publish the signing key: %s", raw)
	}
}

// A rule scoped to one upstream decides that upstream's replies as well as
// its requests, streamed or not. The local proxy passed no upstream to the
// reply governors until 23 Dec 2026, so such a rule refused a request and
// let the same class through in a streamed reply.
func TestCEUpstreamScopedRuleDecidesStreamedReplies(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})
	rule := `{"id":"scoped","version":"1","rules":[{"class":"pii.email","upstream":"openai","decision":"block"}]}`
	if err := os.WriteFile(s.policyPath, []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	s.reloadPolicy(io.Discard)

	body := `{"model":"m","stream":true,"messages":[{"role":"user","content":"please leak"}]}`
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	streamed, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(streamed), "other.person@example.com") {
		t.Errorf("an address the openai-scoped rule blocks reached the client in a streamed reply:\n%s", streamed)
	}
}
