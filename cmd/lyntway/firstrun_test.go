package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The first screen is read by somebody who has given us nothing, so the
// tests here are mostly about what it must not say. Two of them matter
// more than the rest: it must never print a credential, and it must never
// describe a file it could not read as a file with nothing in it.

func captureFirstRun(t *testing.T, r firstRunReport) string {
	t.Helper()
	var buf bytes.Buffer
	prevOut := stdout
	stdout = &buf
	defer func() { stdout = prevOut }()
	printFirstRun(r)
	return buf.String()
}

// secretValue is a key shaped like a real one, so a report that leaked it
// would be leaking something a provider would actually accept.
const secretValue = "sk-proj-NOTAREAL0000FAKE0000NOTAREAL4f9a"

func TestFirstRunNeverPrintsACredentialValue(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"),
		[]byte("OPENAI_API_KEY="+secretValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureFirstRun(t, takeFirstRunReport(dir))

	if strings.Contains(out, secretValue) {
		t.Fatalf("the first screen printed the key itself:\n%s", out)
	}
	// The last four are the point of the line, so their absence means the
	// finding was dropped rather than redacted.
	if !strings.Contains(out, "…4f9a") {
		t.Fatalf("the key was not reported at all:\n%s", out)
	}
	if !strings.Contains(out, ".env:1") {
		t.Fatalf("the finding did not name the file and line:\n%s", out)
	}
	// An absolute path makes a screen that has to be read in two seconds
	// unreadable, and says nothing the relative path does not.
	if strings.Contains(out, dir) {
		t.Fatalf("the finding was printed with an absolute path:\n%s", out)
	}
}

func TestFirstRunSaysWhenNoClientFileWasFound(t *testing.T) {
	out := captureFirstRun(t, firstRunReport{Hostname: "h"})

	// "None configured in the 0 files read" is a claim about nothing, and
	// reads as though the agents were checked and reach nothing.
	if strings.Contains(out, "0 client file") {
		t.Fatalf("a count of zero files was reported as a finding:\n%s", out)
	}
	if !strings.Contains(out, "No MCP client config file was found") {
		t.Fatalf("the absence of any config file was not stated:\n%s", out)
	}
}

func TestFirstRunReportsFilesItCouldNotRead(t *testing.T) {
	r := firstRunReport{
		Hostname: "h",
		MCP: mcpDiscovery{
			Read:       1,
			Servers:    []mcpServerInfo{{Client: "cursor", Name: "jira", Host: "jira.example.com"}},
			Unreadable: []string{"/home/someone/.cursor/mcp.json"},
			NotLocal:   2,
		},
	}
	out := captureFirstRun(t, r)

	if !strings.Contains(out, "1 config file could not be read") {
		t.Fatalf("an unreadable config file was not admitted:\n%s", out)
	}
	if !strings.Contains(out, "2 is in cloud storage") {
		t.Fatalf("files left in cloud storage were not admitted:\n%s", out)
	}
	// The path of a file we failed to parse is not a fact about the
	// person's agents, and printing it invites a support conversation
	// about our parser instead of about their exposure.
	if strings.Contains(out, ".cursor/mcp.json") {
		t.Fatalf("the unreadable file's path was printed:\n%s", out)
	}
}

func TestFirstRunCountsCredentialsAndAgreesWithItself(t *testing.T) {
	one := firstRunReport{Hostname: "h", MCP: mcpDiscovery{Read: 1, Servers: []mcpServerInfo{
		{Client: "cursor", Name: "jira", Host: "jira.example.com", HasCredentials: true},
	}}}
	if got := captureFirstRun(t, one); !strings.Contains(got, "1 of these has a credential") ||
		!strings.Contains(got, "beside\n  it.") {
		t.Fatalf("the singular form is wrong:\n%s", got)
	}

	two := firstRunReport{Hostname: "h", MCP: mcpDiscovery{Read: 1, Servers: []mcpServerInfo{
		{Client: "cursor", Name: "jira", Host: "jira.example.com", HasCredentials: true},
		{Client: "cursor", Name: "slack", Host: "slack.example.com", HasCredentials: true},
		{Client: "cursor", Name: "docs", Host: "docs.example.com"},
	}}}
	out := captureFirstRun(t, two)
	if !strings.Contains(out, "2 of these have a credential") ||
		!strings.Contains(out, "beside\n  them.") {
		t.Fatalf("the plural form is wrong:\n%s", out)
	}
	// The server with no credential must not be swept into the count by
	// the reordering that puts credentialled ones last.
	if strings.Contains(out, "3 of these") {
		t.Fatalf("a server with no credential was counted:\n%s", out)
	}
}

// The closing paragraph is the part of this screen that is load-bearing:
// the report is a list of configuration, and somebody who reads it as a
// list of traffic has been misled by us.
func TestFirstRunStatesWhatItDidNotDo(t *testing.T) {
	out := captureFirstRun(t, firstRunReport{Hostname: "h"})
	for _, want := range []string{
		"Nothing about this machine was sent anywhere",
		// The screen looks up AI services' addresses to recognise
		// connections, so a sentence saying nothing touched the network
		// would be false. It says what did.
		"the only network use was looking up\nthe addresses of known AI services",
		"No\ntraffic was watched",
		"no account\nwas needed",
		"Nothing here is being recorded yet",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the screen no longer says %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Nothing left this machine") {
		t.Fatalf("the screen claims nothing left the machine, and its DNS lookups did:\n%s", out)
	}
}

// The first screen ends in one next step, and it is signing in. Six
// commands were offered here and a first-time reader did none of them;
// the console, once signed in, offers each of them in its place.
func TestFirstRunEndsWithOneNextStep(t *testing.T) {
	out := captureFirstRun(t, firstRunReport{Hostname: "h", Keys: []keyHit{{File: ".env", Line: 1, Label: "OpenAI key", Class: "secret.openai_api_key", Last4: "4f9a"}}})
	if !strings.HasSuffix(out, "Next: lyntway login\n") {
		t.Fatalf("the screen does not end with `lyntway login`:\n%s", out)
	}
	if n := strings.Count(out, "Next:"); n != 1 {
		t.Fatalf("the screen offers %d next steps, want 1:\n%s", n, out)
	}
	for _, other := range []string{"lyntway secure", "lyntway setup ", "lyntway keys migrate", "lyntway agent --explain"} {
		if strings.Contains(out, other) {
			t.Errorf("the screen still offers %q beside the one next step", other)
		}
	}
}

// One summary over both places, and never "none" over a look that stopped.
func TestFirstRunSummarisesBothPlacesAsOne(t *testing.T) {
	r := firstRunReport{Hostname: "h",
		Keys: []keyHit{
			{File: ".env", Line: 1, Label: "OpenAI key", Class: "secret.openai_api_key", Last4: "4f9a"},
			{File: ".env", Line: 2, Label: "Anthropic key", Class: "secret.anthropic_api_key", Last4: "9c1d"},
		},
		ScannedFiles: 12,
		History:      &historySummary{Credentials: 3, Files: 40, Places: 2, Classes: map[string]int{"secret.openai_api_key": 3}},
	}
	out := captureFirstRun(t, r)
	if !strings.Contains(out, "Found 5 keys in 3 places: 3 in your coding agents' own files, 2 in this folder.") {
		t.Fatalf("the summary is not one line over both places:\n%s", out)
	}
	if !strings.Contains(out, "The same key in both places would be counted twice.") {
		t.Error("the overlap between the two counts is not admitted")
	}
	if strings.Contains(out, "Provider keys in this directory") {
		t.Error("the folder's own section was printed beside the summary")
	}

	stopped := firstRunReport{Hostname: "h", ScannedFiles: 3,
		History: &historySummary{Files: 10, Stopped: 90, Budget: firstRunHistoryBudget}}
	out = captureFirstRun(t, stopped)
	if strings.Contains(out, "None in the 13 files read") {
		t.Fatalf("a read that stopped was reported as a clean machine:\n%s", out)
	}
	if !strings.Contains(out, "an incomplete look, not a clean machine") || !strings.Contains(out, "90 files left") {
		t.Fatalf("the stopped read was not said:\n%s", out)
	}
}

// The summary that may be sent holds classes and counts and nothing that
// could identify a key or a file.
func TestTheScanSummaryCarriesNoValueFingerprintOrPath(t *testing.T) {
	r := firstRunReport{
		Keys: []keyHit{
			{File: "secret/dir/.env", Line: 1, Label: "OpenAI key", Class: "secret.openai_api_key", Last4: "4f9a"},
			{File: "secret/dir/.env", Line: 2, Label: "Odd", Class: "Not A Class!", Last4: "zzzz"},
		},
		ScannedFiles: 4,
		History:      &historySummary{Credentials: 1, Files: 9, Places: 1, Classes: map[string]int{"secret.github_token": 1}},
	}
	s := summariseFirstRun(r, time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC))
	body, _ := json.Marshal(s.wire())
	for _, leak := range []string{"secret/dir", ".env", "4f9a", "zzzz", "Not A Class"} {
		if strings.Contains(string(body), leak) {
			t.Fatalf("the summary carries %q: %s", leak, body)
		}
	}
	if s.Places != 2 || s.FilesRead != 13 || s.total() != 3 || s.Classes["secret.other"] != 1 {
		t.Fatalf("summary = %+v", s)
	}
	if !s.Complete {
		t.Error("a complete look was marked incomplete")
	}
	line := s.consentLine("https://lyntway.example")
	for _, want := range []string{"no values", "fingerprints", "last four", "file names", "[y/N]"} {
		if !strings.Contains(line, want) {
			t.Errorf("the consent line does not say %q: %s", want, line)
		}
	}
	if strings.Contains(line, "\n") {
		t.Errorf("the consent statement is not one line: %q", line)
	}
}

// `lyntway status` used to refuse to answer without an account. The
// question it answers does not need one, and the refusal was the first
// thing a new install did.
func TestStatusWithoutAnAccountReportsTheMachine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows reads this one

	var buf bytes.Buffer
	prevOut := stdout
	stdout = &buf
	defer func() { stdout = prevOut }()

	if err := status(); err != nil {
		t.Fatalf("status refused to run without an account: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "not signed in") {
		t.Fatalf("status still answers with the sign-in error:\n%s", out)
	}
	if !strings.Contains(out, "what is on this machine") {
		t.Fatalf("status did not report the machine:\n%s", out)
	}
}

// Before sign-in `lyntway status` reads no directory, and it used to print
// the keys section anyway: "None in the 0 files read", in a project with a
// key in its .env. Run from a directory that holds one, so the test fails
// on the sentence and not on an empty folder where it would be true.
func TestStatusWithoutAnAccountDoesNotSayThereAreNoKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := t.TempDir()
	// Assembled so that no scanner, ours included, finds a key in this file.
	key := "sk-" + "proj-" + strings.Repeat("a1B2c3D4", 6)
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("OPENAI_API_KEY="+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)

	out := captureStdout(t)
	if err := status(); err != nil {
		t.Fatalf("status: %v", err)
	}
	if strings.Contains(out.String(), "None in the") {
		t.Fatalf("status read no files and reported that none held a key:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Not looked for by this command") {
		t.Fatalf("status did not say the directory was not read:\n%s", out.String())
	}
}

// Damaged settings are a different state from no settings, with a
// different fix, and the opening picture must not stand in for saying so.
// Showing it there would tell somebody they have no account when what
// they have is a config file we cannot read.
func TestStatusStillReportsUnreadableSettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	if err := os.MkdirAll(filepath.Join(home, ".lyntway"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".lyntway", "config.json"),
		[]byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	prevOut := stdout
	stdout = &buf
	defer func() { stdout = prevOut }()

	err := status()
	if err == nil {
		t.Fatalf("unreadable settings were reported as a clean machine:\n%s", buf.String())
	}
	if !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("the error does not say the settings are unreadable: %v", err)
	}
	if strings.Contains(buf.String(), "what is on this machine") {
		t.Fatalf("the first-run picture stood in for a real error:\n%s", buf.String())
	}
	if firstRunWanted() {
		t.Fatal("a config file that exists was treated as a first run")
	}
}

// The summary goes only on a typed yes. Enter at a terminal, an empty line
// and end of input are all no, and a no sends nothing and says how to send
// it later (founder's decision, 29 December 2026).
func TestEnterDoesNotConsentToSendingTheScan(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("HOME", t.TempDir())
	prevTerm := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	defer func() { stdinIsTerminal = prevTerm }()

	scan := firstScanSummary{Scope: []string{"folder"}, Classes: map[string]int{"secret.openai_api_key": 1}}
	for _, in := range []string{"\n", "", "n\n", "no\n", "Y please\n"} {
		prevIn := stdin
		stdin = strings.NewReader(in)
		out := captureStdout(t)
		offerScanSummary(config{Origin: srv.URL, Key: "lynt_sk_test"}, scan)
		stdin = prevIn
		if hits != 0 {
			t.Fatalf("answer %q sent the summary", in)
		}
		if !strings.Contains(out.String(), "Not sent") || !strings.Contains(out.String(), "lyntway login --send-scan") {
			t.Fatalf("answer %q: the refusal does not say what stayed and how to send it later:\n%s", in, out.String())
		}
	}
	for _, yes := range []string{"y", "yes"} {
		if !scanConsented(yes) {
			t.Errorf("%q was not taken as consent", yes)
		}
	}
}
