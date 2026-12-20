package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Gemini-shaped key built from parts, so a secret scanner reading this
// file finds nothing to match.
var syntheticGeminiKey = "AI" + "za" + "Sy" + strings.Repeat("Qx7bR9mKp2", 2) + "gemZ"

// What the migration writes for Gemini has to be what Google's SDK reads
// and what the gateway accepts from it. Each assertion below was seen to
// fail against the code as it was: GEMINI_BASE_URL, which no Google SDK
// reads, and a bare Lyntway key, which in x-goog-api-key the gateway takes
// for the Gemini key itself. httpapi's
// TestTheGeminiValueTheCLIWritesIsAcceptedWithAStoredKey holds the other
// side of that seam.
func TestMigrateWritesAGeminiSetupGooglesSDKReadsAndTheGatewayAccepts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	fake := &fakeServer{}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := config{Origin: srv.URL, Key: "lyk_mine"}

	original := strings.Join([]string{
		"GEMINI_API_KEY=" + syntheticGeminiKey,
		// Google's own address, as somebody copying a sample leaves it.
		"GOOGLE_GEMINI_BASE_URL=https://generativelanguage.googleapis.com/",
		"OPENAI_API_KEY=sk-proj-openai0000ABCD",
		"",
	}, "\n")
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	out := capture(t, "", func() {
		if err := runMigrate(dir, c, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(out, syntheticGeminiKey) {
		t.Fatalf("the Gemini key was printed:\n%s", out)
	}

	after, _ := os.ReadFile(envPath)
	text := string(after)
	lines := strings.Split(text, "\n")
	has := func(line string) bool {
		for _, l := range lines {
			if l == line {
				return true
			}
		}
		return false
	}
	if strings.Contains(text, syntheticGeminiKey) {
		t.Fatalf("the rewritten file still holds the Gemini key:\n%s", text)
	}
	// A pair with an empty provider half: authenticate me, use the Gemini
	// key you hold. Unpaired, the gateway forwards it to Google as a key.
	if !has("GEMINI_API_KEY=lyk_mine~") {
		t.Errorf("GEMINI_API_KEY is not our key paired with an empty Gemini half:\n%s", text)
	}
	// The provider's address rewritten in place, to the route the SDK
	// appends /v1/models/… to.
	if !has("GOOGLE_GEMINI_BASE_URL=" + srv.URL + "/gw/gemini") {
		t.Errorf("GOOGLE_GEMINI_BASE_URL does not point at the gateway:\n%s", text)
	}
	if n := strings.Count(text, "GOOGLE_GEMINI_BASE_URL="); n != 1 {
		t.Errorf("GOOGLE_GEMINI_BASE_URL defined %d times:\n%s", n, text)
	}
	if strings.Contains(text, "\nGEMINI_BASE_URL=") || strings.HasPrefix(text, "GEMINI_BASE_URL=") {
		t.Errorf("wrote GEMINI_BASE_URL, which no Google SDK reads:\n%s", text)
	}
	// Every other provider exactly as before.
	if !has("OPENAI_API_KEY=lyk_mine") || !has("OPENAI_BASE_URL="+srv.URL+"/gw/openai/v1") {
		t.Errorf("the OpenAI lines changed:\n%s", text)
	}

	// What no variable can do is said where the variables are written.
	for _, want := range []string{
		"GOOGLE_GEMINI_BASE_URL",
		`genai.Client(http_options={"api_version": "v1"})`,
		`new GoogleGenAI({httpOptions: {apiVersion: "v1"}})`,
		"google-generativeai",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the migration's output lacks %q:\n%s", want, out)
		}
	}

	// Running it again finds the paired value already routed.
	again := capture(t, "", func() {
		if err := runMigrate(dir, c, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(again, "Nothing to migrate") {
		t.Errorf("a second run found something to do:\n%s", again)
	}
	if second, _ := os.ReadFile(envPath); string(second) != text {
		t.Error("the second run changed the file")
	}
}

// A key found as GOOGLE_API_KEY is pointed the same way: the base URL
// variable is Google's, not one derived from the key's name.
func TestGoogleAPIKeyGetsGooglesBaseURLVariable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	fake := &fakeServer{}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := config{Origin: srv.URL, Key: "lyk_mine"}

	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("GOOGLE_API_KEY="+syntheticGeminiKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capture(t, "", func() {
		if err := runMigrate(dir, c, migrateOptions{Yes: true}); err != nil {
			t.Fatal(err)
		}
	})
	after, _ := os.ReadFile(envPath)
	text := string(after)
	if !strings.Contains(text, "GOOGLE_API_KEY=lyk_mine~\n") {
		t.Errorf("GOOGLE_API_KEY is not the pair:\n%s", text)
	}
	if !strings.Contains(text, "GOOGLE_GEMINI_BASE_URL="+srv.URL+"/gw/gemini") {
		t.Errorf("no GOOGLE_GEMINI_BASE_URL:\n%s", text)
	}
	if strings.Contains(text, "GOOGLE_BASE_URL=") {
		t.Errorf("wrote GOOGLE_BASE_URL, which nothing reads:\n%s", text)
	}
}

// A file an earlier release migrated holds the bare Lyntway key for
// Gemini. It is not called routed, because it is not: the person is told
// what to change. It is not changed silently either, because this run
// would then report a key it never migrated.
func TestAGeminiLineFromAnEarlierReleaseIsNamedNotCalledRouted(t *testing.T) {
	_, skip, ok := classify("GEMINI_API_KEY", "lyk_mine", nil, "lyk_mine")
	if !ok || skip == "" {
		t.Fatalf("the bare key was not reported: skip=%q ok=%v", skip, ok)
	}
	if strings.Contains(skip, "already routed") || !strings.Contains(skip, "~") || !strings.Contains(skip, geminiBaseURLVar) {
		t.Errorf("the reason does not say what to change: %q", skip)
	}
	// The paired form is what this release writes, and is routed.
	if _, skip, _ := classify("GEMINI_API_KEY", "lyk_mine~", nil, "lyk_mine"); skip != "already routed through Lyntway" {
		t.Errorf("the paired form: %q", skip)
	}
	// Other providers keep the bare form and it stays routed.
	if _, skip, _ := classify("OPENAI_API_KEY", "lyk_mine", nil, "lyk_mine"); skip != "already routed through Lyntway" {
		t.Errorf("OpenAI's bare Lyntway key: %q", skip)
	}
}

func TestRoutingAdviceForGeminiIsWhatGooglesSDKReads(t *testing.T) {
	s := serverScan{Keys: []keyAtRest{{File: "/srv/app/.env", Class: "secret.google_api_key", Upstream: "gemini"}}}
	got := routingAdvice("https://lyntway.example", s, nil)
	for _, want := range []string{
		"GOOGLE_GEMINI_BASE_URL=https://lyntway.example/gw/gemini",
		"GEMINI_API_KEY=<your Lyntway key>~<your Gemini key>",
		"GEMINI_API_KEY=<your Lyntway key>~ once",
		`"api_version": "v1"`,
		"lyntway keys migrate /srv/app",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("advice lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "    GEMINI_BASE_URL=") {
		t.Errorf("advises GEMINI_BASE_URL, which no Google SDK reads:\n%s", got)
	}
}
