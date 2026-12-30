package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// routeServer answers the reads readProviderRoutes makes and refuses a key
// for any provider it has no route for, with the code the real server
// uses. listing=false makes the catalog unreadable, which is what an
// older deployment looks like: the CLI then cannot know in advance and
// must rely on the refusal.
type routeServer struct {
	routes  []string
	listing bool

	mu     sync.Mutex
	stored []string
}

func (f *routeServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/connect", func(w http.ResponseWriter, r *http.Request) {
		var g []map[string]string
		for _, n := range f.routes {
			g = append(g, map[string]string{"name": n})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"gateway": g})
	})
	mux.HandleFunc("GET /v1/upstreams", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "[]")
	})
	mux.HandleFunc("GET /v1/catalog", func(w http.ResponseWriter, r *http.Request) {
		if !f.listing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"catalog":[{"name":"stripe"}]}`)
	})
	mux.HandleFunc("GET /v1/keys/providers", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"available":true,"keys":[]}`)
	})
	mux.HandleFunc("POST /v1/log", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("POST /v1/keys/providers", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !contains(f.routes, body["upstream"]) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"code":"unknown_upstream","message":"No provider named \"`+body["upstream"]+
				`\", and it is not one we know. Add it with its address first: POST /v1/upstreams {\"name\":\"x\"}."}}`)
			return
		}
		f.mu.Lock()
		f.stored = append(f.stored, body["upstream"])
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"stored":{}}`)
	})
	return mux
}

func routeProject(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	// Built here rather than written out, so no key-shaped literal is in
	// the repository for a secret scan to find.
	body := "OPENAI_API_KEY=" + "sk-proj-" + strings.Repeat("a1", 20) + "\n" +
		"ANTHROPIC_API_KEY=" + "sk-ant-" + "api03-" + strings.Repeat("b2", 40) + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A walk of a self-hosted copy found `keys migrate` printing the server's
// sentence for API callers — `POST /v1/upstreams {"name":"anthropic",...}`
// — to a person, after having already said it would move the key. The
// server is now asked first: the key is held back with a sentence that
// names the console page, and nothing is sent for it.
func TestAKeyForAProviderTheServerCannotRouteIsHeldBackWithGuidance(t *testing.T) {
	dir := routeProject(t)
	fake := &routeServer{routes: []string{"openai"}, listing: true}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := config{Origin: srv.URL, Key: "lyk_mine"}

	out := capture(t, "", func() {
		if _, err := migrateProject(dir, c, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})

	if len(fake.stored) != 1 || fake.stored[0] != "openai" {
		t.Errorf("stored %v; only openai has a route, and anthropic must not have been sent at all", fake.stored)
	}
	for _, want := range []string{
		"ANTHROPIC_API_KEY        left as it is: this server has no route for Anthropic",
		"/connect?tab=providers",
		"Integrations → Providers",
		"Then run `lyntway keys migrate` again.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `{"name"`) {
		t.Errorf("a JSON request body was printed to a person:\n%s", out)
	}
}

// When the server cannot be asked in advance, the key is offered and the
// server refuses it; the refusal still reaches the person as guidance,
// not as the API's own sentence.
func TestARefusalForAnUnknownProviderIsTranslated(t *testing.T) {
	dir := routeProject(t)
	fake := &routeServer{routes: []string{"openai"}, listing: false}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := config{Origin: srv.URL, Key: "lyk_mine"}

	out := capture(t, "", func() {
		if _, err := migrateProject(dir, c, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "not stored: this server has no route for Anthropic") ||
		!strings.Contains(out, "Integrations → Providers") {
		t.Errorf("the refusal was not turned into guidance:\n%s", out)
	}
	if strings.Contains(out, `{"name"`) || strings.Contains(out, "Add it with its address first") {
		t.Errorf("the API's sentence was printed to a person:\n%s", out)
	}
}

// Only a certain answer holds a key back. A deployment whose routes could
// not all be read must not have its keys refused by this tool on a guess.
func TestRoutesThatCouldNotBeReadHoldNothingBack(t *testing.T) {
	if !(providerRoutes{names: map[string]bool{}, certain: false}).canRoute("anthropic") {
		t.Error("an uncertain read held a key back")
	}
	if (providerRoutes{names: map[string]bool{"openai": true}, certain: true}).canRoute("anthropic") {
		t.Error("a certain read let through a provider it does not list")
	}
}

// The credential table's columns come from what is in them. A fixed width
// let "Password in a connection URL" push its row out of line.
func TestTheCredentialTableStaysAlignedWithALongLabel(t *testing.T) {
	buf := captureStdout(t)
	printConnectFindings(connectFindings{
		Scanned: 1,
		Migratable: []keyHit{
			{File: ".env", Line: 1, Label: "OpenAI key", Last4: "ABCD"},
		},
		Named: []keyHit{
			{File: ".env", Line: 4, Label: "Password in a connection URL", Last4: "ter2"},
			{File: "config/production.env", Line: 12, Label: "Stripe key", Last4: "WXYZ"},
		},
	})
	var cols []int
	for _, line := range strings.Split(buf.String(), "\n") {
		if i := strings.Index(line, "…"); i >= 0 {
			cols = append(cols, len([]rune(line[:i])))
		}
	}
	if len(cols) != 3 {
		t.Fatalf("expected three rows:\n%s", buf.String())
	}
	for _, c := range cols[1:] {
		if c != cols[0] {
			t.Errorf("the last-four column moves between rows (%v):\n%s", cols, buf.String())
		}
	}
}
