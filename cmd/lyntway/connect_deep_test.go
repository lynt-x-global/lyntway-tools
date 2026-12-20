package main

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Five things the CTO's run of `lyntway connect` against production found
// on 14 December 2026. Every key value here is made at run time.

// alnumKey is n random letters and digits after prefix.
func alnumKey(t *testing.T, prefix string, n int) string {
	t.Helper()
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return prefix + string(b)
}

func posted(rec *recordingServer, what string) bool {
	for _, r := range rec.log() {
		if r == what {
			return true
		}
	}
	return false
}

// (a) Step 1 reads the coding agents' files against a budget, and when the
// budget runs out it says how far it got and where the rest is read.
func TestConnectStopsReadingAgentFilesAtItsBudgetAndSaysSo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	projects := filepath.Join(home, ".claude", "projects", "p")
	if err := os.MkdirAll(projects, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := os.WriteFile(filepath.Join(projects, alnumKey(t, "s", 8)+".jsonl"), []byte(`{"m":"ordinary"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stopped := connectHistory(time.Nanosecond)
	if stopped.Stopped == 0 {
		t.Fatalf("a budget that had already run out stopped nothing: %+v", stopped)
	}
	out := capture(t, "", func() { printHistorySummary(stopped) })
	for _, want := range []string{"scan stopped after", "left unread", "Run `lyntway history` for the rest"} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "none in the") {
		t.Errorf("a stopped scan was reported as finding none:\n%s", out)
	}

	whole := connectHistory(0)
	if whole.Stopped != 0 || whole.Files != 50 {
		t.Errorf("with no budget: %+v", whole)
	}

	// The flag reaches the option, and a nonsense value is refused.
	if err := connectCommand([]string{"--scan-budget", "soon"}); err == nil || !strings.Contains(err.Error(), "--scan-budget") {
		t.Errorf("a bad budget was accepted: %v", err)
	}
}

// (b) A Groq key in .env is moved like an OpenAI one: stored, the .env
// pointed at /gw/groq through GROQ_BASE_URL, and the model list asked.
func TestConnectMovesAGroqKey(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)
	groq := alnumKey(t, "gsk"+"_", 52)
	if err := os.WriteFile(w.envPath, []byte("GROQ_API_KEY="+groq+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := runConnect(t, w, "", connectOptions{Yes: true})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, groq) {
		t.Fatal("the Groq key was printed")
	}
	if strings.Contains(out, "recognised, not moved") {
		t.Errorf("a Groq key was called unmovable:\n%s", out)
	}
	rec.mu.Lock()
	var stored string
	for _, s := range rec.stored {
		if s["upstream"] == "groq" {
			stored = s["key"]
		}
	}
	rec.mu.Unlock()
	if stored != groq {
		t.Fatalf("the Groq key was not stored:\n%s", out)
	}
	env, _ := os.ReadFile(w.envPath)
	if !strings.Contains(string(env), "GROQ_BASE_URL="+srv.URL+"/gw/groq\n") || !strings.Contains(string(env), "GROQ_API_KEY=lyk_mine") {
		t.Errorf("the .env does not point Groq's SDK at the gateway:\n%s", env)
	}
	if !posted(rec, "GET /gw/groq/openai/v1/models") {
		t.Errorf("Groq's model list was not asked through the gateway: %v", rec.log())
	}
}

// (c) Under --yes, a provider the organisation already holds a key for is
// pointed at Lyntway and uses that key: nothing uploaded, nothing on the
// server replaced, the backup kept, the test request made.
func TestConnectYesUsesTheStoredKeyAndNeverReplacesIt(t *testing.T) {
	rec, srv := newRecordingServer(t)
	rec.existing = []map[string]string{{"upstream": "openai", "last4": openAIKey[len(openAIKey)-4:]}}
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "", connectOptions{Yes: true})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rec.mu.Lock()
	for _, s := range rec.stored {
		if s["upstream"] == "openai" {
			t.Errorf("the stored OpenAI key was replaced under --yes")
		}
	}
	rec.mu.Unlock()
	if strings.Contains(out, "Nothing was changed") || strings.Contains(out, "No file was changed") {
		t.Errorf("connect --yes did nothing:\n%s", out)
	}
	if !strings.Contains(out, "will use the openai key already stored (…"+openAIKey[len(openAIKey)-4:]+"), the same key") || !strings.Contains(out, "nothing was uploaded") {
		t.Errorf("the output does not say which stored key is used:\n%s", out)
	}
	env, _ := os.ReadFile(w.envPath)
	if !strings.Contains(string(env), "OPENAI_API_KEY=lyk_mine") || !strings.Contains(string(env), "OPENAI_BASE_URL="+srv.URL+"/gw/openai/v1") {
		t.Errorf("the .env was not pointed at Lyntway:\n%s", env)
	}
	if backups, _ := filepath.Glob(w.envPath + ".lyntway-backup-*"); len(backups) == 0 {
		t.Error("no backup was kept")
	}
	if !posted(rec, "GET /gw/openai/v1/models") {
		t.Errorf("the test request was not made: %v", rec.log())
	}

	// --replace is the one way the stored key is replaced.
	rec2, srv2 := newRecordingServer(t)
	rec2.existing = []map[string]string{{"upstream": "openai", "last4": "HELD"}}
	w2 := newConnectWorld(t, false)
	signedIn(t, srv2.URL)
	if out, err := runConnect(t, w2, "", connectOptions{Yes: true, Replace: true}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rec2.mu.Lock()
	replaced := len(rec2.stored) > 0 && rec2.stored[0]["upstream"] == "openai"
	rec2.mu.Unlock()
	if !replaced {
		t.Error("--replace did not replace the stored key")
	}
}

// (e) An expired code is said once, naming the command the person ran.
func TestAnExpiredCodeUnderConnectNamesConnectOnce(t *testing.T) {
	link := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"code":"KE6Z-CW5P","expires_at":"`+time.Now().Add(time.Minute).UTC().Format(time.RFC3339)+`","poll_after_s":1}`)
			return
		}
		// What a server before this change answers, command and all.
		w.WriteHeader(http.StatusGone)
		_, _ = io.WriteString(w, `{"error":{"code":"expired","message":"This code has expired or was never issued. Run `+"`lyntway login`"+` again for a new one."}}`)
	}))
	t.Cleanup(link.Close)

	w := newConnectWorld(t, false)
	connectSignIn = func([]string) error {
		_, err := linkLogin(link.URL, "test-machine", nil, func(time.Duration) {})
		return err
	}
	out, err := runConnect(t, w, "", connectOptions{Yes: true, URL: link.URL})
	if err == nil {
		t.Fatalf("an expired code signed in:\n%s", out)
	}
	msg := err.Error()
	if strings.Contains(msg, "lyntway login") {
		t.Errorf("connect's error names a command that was not run: %s", msg)
	}
	if n := strings.Count(msg, "Run `lyntway connect` again"); n != 1 {
		t.Errorf("the advice appears %d times: %s", n, msg)
	}
	if !strings.Contains(msg, "This code has expired or was never issued.") || !strings.Contains(msg, "Nothing was moved") {
		t.Errorf("the error lost what happened: %s", msg)
	}
	if linkAgain != "lyntway login" {
		t.Errorf("connect left the advice naming %q for the next command", linkAgain)
	}

	// Under login itself, login is named.
	_, err = linkLogin(link.URL, "test-machine", nil, func(time.Duration) {})
	if err == nil || strings.Count(err.Error(), "Run `lyntway login` again") != 1 {
		t.Errorf("login's own error: %v", err)
	}
}

// A different key stored for the same provider is not quietly swapped in:
// the project would start billing another account's key without anybody
// choosing it. The file is left byte for byte, nothing is sent, and the
// way to replace it is named.
func TestConnectYesLeavesAProjectWithADifferentKeyAsItIs(t *testing.T) {
	rec, srv := newRecordingServer(t)
	rec.existing = []map[string]string{{"upstream": "openai", "last4": "HELD"}}
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "", connectOptions{Yes: true})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if body, _ := os.ReadFile(w.envPath); string(body) != connectProjectBody {
		t.Errorf("the .env changed:\n%s", body)
	}
	rec.mu.Lock()
	n := len(rec.stored)
	rec.mu.Unlock()
	if n != 0 {
		t.Errorf("%d keys were uploaded", n)
	}
	if !strings.Contains(out, "the server holds a different openai key (…HELD") || !strings.Contains(out, "--replace") {
		t.Errorf("the output does not say why or what to do:\n%s", out)
	}
}

// Running connect twice changes nothing the second time, and every line it
// did not own is byte for byte what it was before either run.
func TestConnectTwiceLeavesEveryOtherLineAlone(t *testing.T) {
	_, srv := newRecordingServer(t)
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)

	if out, err := runConnect(t, w, "", connectOptions{Yes: true}); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	first, _ := os.ReadFile(w.envPath)
	if out, err := runConnect(t, w, "", connectOptions{Yes: true}); err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	second, _ := os.ReadFile(w.envPath)
	if string(first) != string(second) {
		t.Errorf("the second run changed the file:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	for _, line := range strings.Split(connectProjectBody, "\n") {
		if strings.HasPrefix(line, "OPENAI_API_KEY=") {
			continue
		}
		if !strings.Contains(string(second), line) {
			t.Errorf("line %q is no longer in the file byte for byte:\n%s", line, second)
		}
	}
}
