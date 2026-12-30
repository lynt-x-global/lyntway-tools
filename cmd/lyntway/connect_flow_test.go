package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The six steps of `lyntway connect`, held against a server that records
// every request it is sent. The order is the product: nothing leaves the
// machine before the person has said yes, and when the machine is already
// signed in, nothing touches the network at all before then.

// Fake values, prefixed like the real thing and unmistakably not.
const (
	connectAnthropicKey = "sk-ant-api03-NOTAREAL0000FAKE0000ANTHROPIC"
	connectServerKey    = "lm_NOTAREAL0000FAKE0000LAWMATICS"
)

// connectProjectBody has lines connect must leave alone around the one it
// moves, including a comment, a blank line, a quoted value and no newline
// at the end — the forms a careless rewrite normalises.
const connectProjectBody = "# app settings\n" +
	"DATABASE_URL=postgres://localhost/app\n" +
	"\n" +
	"OPENAI_API_KEY=" + openAIKey + "\n" +
	"LAWMATICS_API_KEY=" + connectServerKey + "\n" +
	"FEATURE_FLAG=\"on\"   # keep the spacing\n" +
	"  INDENTED=1 \t\r\n" +
	"LOG_LEVEL=debug"

// recordingServer is fakeServer behind a log of every request, plus a
// gateway that answers the model list.
type recordingServer struct {
	*fakeServer
	mu       sync.Mutex
	requests []string
	// gwStatus is what the gateway's model list answers; zero means 200.
	gwStatus int
	gwAuth   string
}

func (r *recordingServer) log() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...)
}

func newRecordingServer(t *testing.T) (*recordingServer, *httptest.Server) {
	t.Helper()
	r := &recordingServer{fakeServer: &fakeServer{logStatus: http.StatusCreated}}
	inner := r.fakeServer.handler().(*http.ServeMux)
	inner.HandleFunc("GET /gw/{provider}/{path...}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.gwAuth = req.Header.Get("Authorization")
		status := r.gwStatus
		r.mu.Unlock()
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("X-Lyntway-Receipt", "rcpt_probe01")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = io.WriteString(w, `{"data":[{"id":"gpt-4o-mini"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"error":{"code":"invalid_api_key","message":"Incorrect API key provided."}}`)
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.requests = append(r.requests, req.Method+" "+req.URL.Path)
		r.mu.Unlock()
		inner.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	return r, srv
}

// connectWorld is one throwaway home and project, with the terminal, the
// history scan and sign-in all stood in for.
type connectWorld struct {
	dir     string
	envPath string
	signIns int
}

func newConnectWorld(t *testing.T, terminal bool) *connectWorld {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LYNTWAY_API_KEY", "")

	w := &connectWorld{dir: t.TempDir()}
	w.envPath = filepath.Join(w.dir, ".env")
	if err := os.WriteFile(w.envPath, []byte(connectProjectBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, ".env.example"), []byte("OPENAI_API_KEY=sk-proj-NOTAREAL0000FAKE0000PLACEHOLD\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	prevTTY, prevHist, prevSignIn := stdinIsTerminal, connectHistory, connectSignIn
	stdinIsTerminal = func() bool { return terminal }
	connectHistory = func(time.Duration) historySummary { return historySummary{Credentials: 2, Files: 40} }
	connectSignIn = func([]string) error {
		w.signIns++
		return errors.New("sign-in was not expected in this test")
	}
	t.Cleanup(func() { stdinIsTerminal, connectHistory, connectSignIn = prevTTY, prevHist, prevSignIn })
	return w
}

func signedIn(t *testing.T, origin string) {
	t.Helper()
	if _, err := saveConfig(config{Origin: origin, Key: "lyk_mine"}); err != nil {
		t.Fatal(err)
	}
}

// runConnect runs the command with stdout and stderr both captured, and
// fails the test if any fake key value appears in either.
func runConnect(t *testing.T, w *connectWorld, answers string, opts connectOptions) (string, error) {
	t.Helper()
	errFile, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	prevErr := os.Stderr
	os.Stderr = errFile
	var runErr error
	out := capture(t, answers, func() { runErr = connectProject(w.dir, opts) })
	os.Stderr = prevErr
	errFile.Close()
	errOut, _ := os.ReadFile(errFile.Name())

	for _, secret := range []string{openAIKey, connectServerKey, connectAnthropicKey, "NOTAREAL0000FAKE0000PLACEHOLD"} {
		if strings.Contains(out, secret) || strings.Contains(string(errOut), secret) {
			t.Fatalf("a key value was printed:\nstdout:\n%s\nstderr:\n%s", out, errOut)
		}
	}
	return out + string(errOut), runErr
}

func TestConnectSendsNothingBeforeTheAnswerAndNothingAtAllOnNo(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, true)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "n\n", connectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.log(); len(got) != 0 {
		t.Fatalf("connect reached the network before or without consent: %v", got)
	}
	want := "Move 1 provider key to Lyntway? It will be stored sealed for your organisation, " +
		"and your .env will use one Lyntway key and the Lyntway address instead. A key for a provider " +
		"this server has no route for stays where it is. [y/N] "
	if !strings.Contains(out, want) {
		t.Fatalf("the consent question is not the one agreed:\n%s", out)
	}
	if !strings.Contains(out, "nothing has been sent anywhere") {
		t.Errorf("step 1 does not say it sent nothing:\n%s", out)
	}
	if !strings.Contains(out, "OpenAI") || !strings.Contains(out, "OPENAI_API_KEY") {
		t.Errorf("the provider found was not named:\n%s", out)
	}
	// The example file is read by the scan and never by migrate, so it
	// must not be offered as movable.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, ".env.example:") && !strings.Contains(line, "an example file; never moved") {
			t.Errorf("the example file was described as something it is not: %q", line)
		}
	}
	if !strings.Contains(out, ".env.example:") {
		t.Errorf("the example file's key is missing from the look:\n%s", out)
	}
	if !strings.Contains(out, "2 credentials already seen") {
		t.Errorf("the history summary is missing:\n%s", out)
	}
	if body, _ := os.ReadFile(w.envPath); string(body) != connectProjectBody {
		t.Fatalf("the .env changed after a no:\n%s", body)
	}
	if w.signIns != 0 {
		t.Error("signed in again on a machine that was already signed in")
	}
}

// The default is no. An empty line — Enter, or a closed stdin — must not
// move anything.
func TestConnectTakesAnEmptyAnswerAsNo(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, true)
	signedIn(t, srv.URL)

	if _, err := runConnect(t, w, "\n", connectOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := rec.log(); len(got) != 0 {
		t.Fatalf("an empty answer reached the network: %v", got)
	}
}

func TestConnectWithoutATerminalNeedsYes(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, false)

	// Not signed in either: the refusal must come before a browser link
	// nobody is there to approve.
	out, err := runConnect(t, w, "y\n", connectOptions{URL: srv.URL})
	if !errors.Is(err, errNoTerminal) {
		t.Fatalf("err = %v, want the no-terminal refusal\n%s", err, out)
	}
	if w.signIns != 0 {
		t.Error("sign-in started with no terminal and no --yes")
	}
	if got := rec.log(); len(got) != 0 {
		t.Fatalf("requests were made: %v", got)
	}
	if body, _ := os.ReadFile(w.envPath); string(body) != connectProjectBody {
		t.Fatal("the .env changed")
	}
	// The look still happened: the refusal is about moving keys, not
	// about saying what is here.
	if !strings.Contains(out, "OPENAI_API_KEY") {
		t.Errorf("the findings were withheld:\n%s", out)
	}
}

// Sign-in comes after the look and before the question, and a key is sent
// only after both.
func TestConnectSignsInAfterLookingAndBeforeAsking(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, true)

	var order []string
	connectSignIn = func(args []string) error {
		order = append(order, "sign-in")
		if len(rec.log()) != 0 {
			t.Errorf("requests before sign-in: %v", rec.log())
		}
		if len(args) != 2 || args[0] != "--url" || args[1] != srv.URL {
			t.Errorf("sign-in args = %v", args)
		}
		_, err := saveConfig(config{Origin: srv.URL, Key: "lyk_mine"})
		return err
	}
	// Enter takes the account question's default; "n" refuses the move.
	out, err := runConnect(t, w, "\nn\n", connectOptions{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 {
		t.Fatalf("signed in %d times", len(order))
	}
	if !strings.Contains(out, "Create a free account or sign in? Your browser opens; come back here when it says done. [Y/n]") {
		t.Errorf("the account question was not asked as written:\n%s", out)
	}
	signIn := strings.Index(out, "not signed in")
	look := strings.Index(out, "1. What is here")
	ask := strings.Index(out, "Move 1 provider key")
	if !(look >= 0 && look < signIn && signIn < ask) {
		t.Fatalf("the steps ran out of order (look %d, sign-in %d, ask %d):\n%s", look, signIn, ask, out)
	}
	if strings.Contains(strings.ToLower(out), "password:") {
		t.Errorf("something asked for a password:\n%s", out)
	}
	if got := rec.log(); len(got) != 0 {
		t.Fatalf("a no still sent: %v", got)
	}
}

func TestConnectMovesTestsAndUndoesByteForByte(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, true)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "y\n", connectOptions{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	// Only the key agreed to was sent. LAWMATICS_API_KEY became movable
	// only once the server listed that upstream, after the question.
	if len(rec.stored) != 1 || rec.stored[0]["upstream"] != "openai" || rec.stored[0]["key"] != openAIKey {
		t.Fatalf("stored %+v, want the OpenAI key alone", rec.stored)
	}

	// Every line but the key's is byte-identical, in place; the only
	// other change is the fenced block appended at the end.
	after, _ := os.ReadFile(w.envPath)
	before := strings.Split(connectProjectBody, "\n")
	got := strings.Split(string(after), "\n")
	if len(got) < len(before) {
		t.Fatalf("lines were lost:\n%s", after)
	}
	for i, line := range before {
		want := line
		if strings.HasPrefix(line, "OPENAI_API_KEY=") {
			want = "OPENAI_API_KEY=lyk_mine"
		}
		if got[i] != want {
			t.Errorf("line %d: got %q, want %q", i+1, got[i], want)
		}
	}
	block := strings.Join(got[len(before):], "\n")
	if !strings.HasPrefix(block, markerStart) || !strings.Contains(block, "OPENAI_BASE_URL="+srv.URL+"/gw/openai/v1") {
		t.Errorf("the appended block is not the gateway block:\n%s", block)
	}

	// The test request went through the gateway, with what the .env now
	// holds, to a call that costs nothing.
	var probed bool
	for _, r := range rec.log() {
		if r == "GET /gw/openai/v1/models" {
			probed = true
		}
		if strings.HasPrefix(r, "POST /gw/") {
			t.Errorf("the test spent tokens: %s", r)
		}
	}
	if !probed {
		t.Fatalf("no test request reached the gateway: %v", rec.log())
	}
	if rec.gwAuth != "Bearer lyk_mine" {
		t.Errorf("the test request carried %q, not the key written to the .env", rec.gwAuth)
	}
	for _, want := range []string{
		"✓ OpenAI answered through Lyntway",
		"rcpt_probe01",
		srv.URL + "/traffic",
		"lyntway connect --undo",
		"hardcodes a provider's address",
		"lyntway proxy",
		"`lyntway init` routes",
		"Only that code goes through Lyntway",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// One command for routing the machine's tools. The output named
	// `lyntway init` in one place and `lyntway setup` in another for the
	// same thing.
	if strings.Contains(out, "`lyntway setup` routes") {
		t.Errorf("connect names two commands for routing tools:\n%s", out)
	}

	backups, _ := filepath.Glob(w.envPath + ".lyntway-backup-*")
	if len(backups) != 1 {
		t.Fatalf("%d backups, want 1", len(backups))
	}

	undone := capture(t, "", func() {
		if err := connectUndo(w.dir); err != nil {
			t.Fatal(err)
		}
	})
	if body, _ := os.ReadFile(w.envPath); string(body) != connectProjectBody {
		t.Fatalf("undo did not restore the .env byte for byte:\n got %q\nwant %q", body, connectProjectBody)
	}
	if !strings.Contains(undone, "still stored") {
		t.Errorf("undo did not say the keys stay stored:\n%s", undone)
	}
	if strings.Contains(undone, openAIKey) {
		t.Fatalf("undo printed a key:\n%s", undone)
	}
}

func TestConnectYesWorksWithoutATerminal(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "", connectOptions{Yes: true})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rec.stored) != 1 {
		t.Fatalf("stored %d keys under --yes", len(rec.stored))
	}
	if !strings.Contains(out, "yes, from --yes") {
		t.Errorf("--yes was not said where the question would have been:\n%s", out)
	}
}

// A failed test says why, exits non-zero, and leaves the change in place
// and reversible rather than half-undone.
func TestConnectSaysWhyTheTestFailed(t *testing.T) {
	rec, srv := newRecordingServer(t)
	rec.gwStatus = http.StatusUnauthorized
	w := newConnectWorld(t, true)
	signedIn(t, srv.URL)

	out, err := runConnect(t, w, "y\n", connectOptions{})
	if err == nil {
		t.Fatalf("a failed test request returned success:\n%s", out)
	}
	if !strings.Contains(err.Error(), "lyntway connect --undo") {
		t.Errorf("the error does not say how to undo: %v", err)
	}
	if !strings.Contains(out, "OpenAI refused the request Lyntway forwarded (401, receipt rcpt_probe01): Incorrect API key provided") {
		t.Errorf("the failure was not explained:\n%s", out)
	}
	if body, _ := os.ReadFile(w.envPath); !strings.Contains(string(body), "OPENAI_API_KEY=lyk_mine") {
		t.Errorf("the .env change was not kept after a failed test:\n%s", body)
	}
}

// A base URL set on purpose to somewhere else is not rewritten, so this
// key's SDK never comes here. Testing the gateway directly would report a
// route the application does not take.
func TestConnectDoesNotTestARouteTheApplicationDoesNotTake(t *testing.T) {
	c := config{Origin: "https://lyntway.example", Key: "lyk_mine"}
	it := candidate{Upstream: "openai", Var: "OPENAI_API_KEY"}
	p := planProbe(c, it, map[string]string{"OPENAI_API_KEY": "lyk_mine", "OPENAI_BASE_URL": "https://proxy.internal/v1"})
	if p.URL != "" || !strings.Contains(p.Skip, "not at Lyntway") {
		t.Fatalf("probe = %+v", p)
	}
	p = planProbe(c, it, map[string]string{"OPENAI_API_KEY": "lyk_mine", "OPENAI_BASE_URL": "https://lyntway.example/gw/openai/v1"})
	if p.URL != "https://lyntway.example/gw/openai/v1/models" || p.Header.Get("Authorization") != "Bearer lyk_mine" {
		t.Fatalf("probe = %+v", p)
	}
	a := planProbe(c, candidate{Upstream: "anthropic", Var: "ANTHROPIC_API_KEY"}, map[string]string{
		"ANTHROPIC_API_KEY": "", "ANTHROPIC_AUTH_TOKEN": "lyk_mine", "ANTHROPIC_BASE_URL": "https://lyntway.example/gw/anthropic",
	})
	if a.URL != "https://lyntway.example/gw/anthropic/v1/models" || a.Header.Get("Authorization") != "Bearer lyk_mine" {
		t.Fatalf("anthropic probe = %+v", a)
	}
	if s := planProbe(c, candidate{Upstream: "composio", Var: "COMPOSIO_API_KEY"}, nil); s.URL != "" || s.Skip == "" {
		t.Fatalf("a provider with no known free call was tested: %+v", s)
	}
}

// --undo puts back the directory it is run in, and not a different
// project migrated through the same record.
func TestConnectUndoTouchesOnlyThisDirectory(t *testing.T) {
	_, srv := newRecordingServer(t)
	w := newConnectWorld(t, false)
	signedIn(t, srv.URL)

	other := t.TempDir()
	otherEnv := filepath.Join(other, ".env")
	if err := os.WriteFile(otherEnv, []byte("OPENAI_API_KEY="+openAIKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capture(t, "", func() {
		if err := runMigrate(other, config{Origin: srv.URL, Key: "lyk_mine"}, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := runConnect(t, w, "", connectOptions{Yes: true}); err != nil {
		t.Fatal(err)
	}
	migratedOther, _ := os.ReadFile(otherEnv)

	capture(t, "", func() {
		if err := connectUndo(w.dir); err != nil {
			t.Fatal(err)
		}
	})
	if body, _ := os.ReadFile(w.envPath); string(body) != connectProjectBody {
		t.Fatal("this directory was not restored")
	}
	if body, _ := os.ReadFile(otherEnv); string(body) != string(migratedOther) {
		t.Fatal("undo in one project restored another")
	}
	// And the record still knows the other project, so `lyntway undo`
	// can put it back later.
	if n, _ := undoRecorded(); n != 1 {
		t.Fatalf("the other project's record was lost: undo restored %d", n)
	}
}

// A file migrated twice has two backups, and undo must restore the older:
// the newer one is the file after the first migration, with that key's
// line already pointing at Lyntway.
func TestUndoRestoresTheFileAsItWasBeforeTheFirstChange(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	original, middle := "A=1\n", "A=lyk\n"
	b1, b2 := path+".lyntway-backup-1", path+".lyntway-backup-2"
	for p, body := range map[string]string{path: "A=lyk\nB=lyk\n", b1: original, b2: middle} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveRecord(undoRecord{Files: []changedFile{{Path: path, Backup: b1}, {Path: path, Backup: b2}}}); err != nil {
		t.Fatal(err)
	}
	var n int
	capture(t, "", func() {
		var err error
		if n, err = undoRecorded(); err != nil {
			t.Fatal(err)
		}
	})
	if body, _ := os.ReadFile(path); string(body) != original {
		t.Fatalf("undo left %q, want the original %q", body, original)
	}
	if n != 1 {
		t.Errorf("restored %d, want 1 file", n)
	}
	if r, _ := loadRecord(); len(r.Files) != 0 {
		t.Errorf("record still holds %d entries", len(r.Files))
	}
}

// A no to the account question opens no browser, sends nothing and moves
// nothing: the scan before it needed no account, and declining one must
// leave the machine exactly as the scan found it.
func TestConnectAccountQuestionNoSignsNothingIn(t *testing.T) {
	rec, srv := newRecordingServer(t)
	w := newConnectWorld(t, true)
	before, err := os.ReadFile(w.envPath)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runConnect(t, w, "n\n", connectOptions{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if w.signIns != 0 {
		t.Fatalf("a no still signed in %d times:\n%s", w.signIns, out)
	}
	if got := rec.log(); len(got) != 0 {
		t.Fatalf("a no still sent: %v", got)
	}
	if strings.Contains(out, "Move 1 provider key") {
		t.Errorf("asked to move keys after declining an account:\n%s", out)
	}
	after, _ := os.ReadFile(w.envPath)
	if string(after) != string(before) {
		t.Error("the .env changed after declining an account")
	}
}
