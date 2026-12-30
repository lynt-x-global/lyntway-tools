package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The scan reads a credential through the encodings and evasions the
// gateway reads through. Every key here is assembled at run time: the
// secret scan reads every branch, and a key-shaped literal in a test file
// fails every pull request.

// decodedTestKey is an OpenAI-shaped key with a varied body, so neither the
// placeholder filter nor a repeated-character check mistakes it for an
// example.
func decodedTestKey() string {
	// 36 characters and a stride of 7, which share no factor, so the walk
	// visits every character before it repeats one.
	const alphabet = "Qx7bR9mKp2Wv4Nc8Td1Ys6Hf3Jg0LuAe5BnZ"
	var b strings.Builder
	b.WriteString("sk" + "-proj-")
	for i := 0; i < 44; i++ {
		b.WriteByte(alphabet[(i*7+3)%len(alphabet)])
	}
	b.WriteString("WXYZ")
	return b.String()
}

// encodedForms puts the key on a line in each form the decoder reads, with
// the Via the finding must carry.
func encodedForms(key string) []struct{ name, line, via string } {
	var escaped strings.Builder
	for _, r := range key {
		fmt.Fprintf(&escaped, `\u%04x`, r)
	}
	half := len(key) / 2
	return []struct{ name, line, via string }{
		{"base64", "  token: " + base64.StdEncoding.EncodeToString([]byte(key)), "base64"},
		{"hex", "blob = " + hex.EncodeToString([]byte(key)), "hex"},
		{"percent", "https://example.invalid/cb?k=" + strings.ReplaceAll(url.QueryEscape(key), "-", "%2D"), "percent"},
		{"unicode-escape", `{"key": "` + escaped.String() + `"}`, "unicode-escape"},
		{"zero-width", "key=" + key[:12] + "​" + key[12:], "zero-width"},
		{"concatenation", `const k = "` + key[:half] + `" + "` + key[half:] + `"`, "concatenation"},
		// Reported at the line the value starts on, not the one it ends on.
		{"split-lines", `k = "` + key[:half] + `" +` + "\n" + `    "` + key[half:] + `"`, "concatenation"},
	}
}

func TestFindKeysReadsThroughEncodingsAtTheEncodedLine(t *testing.T) {
	key := decodedTestKey()
	for _, f := range encodedForms(key) {
		t.Run(f.name, func(t *testing.T) {
			text := strings.Join([]string{"# config", "name: demo", f.line, "done: true"}, "\n")
			hits := findKeys(text, 1)
			if len(hits) != 1 {
				t.Fatalf("%d findings in %q, want 1: %+v", len(hits), f.line, hits)
			}
			h := hits[0]
			if h.Line != 3 {
				t.Errorf("line %d, want 3: the line the encoded value sits on", h.Line)
			}
			if h.Class != "secret.openai_key" || h.Label != "OpenAI key" {
				t.Errorf("class %q label %q", h.Class, h.Label)
			}
			if !strings.Contains(h.Decoded, f.via) {
				t.Errorf("decoded %q, want it to name %q", h.Decoded, f.via)
			}
			if h.Last4 != "WXYZ" {
				t.Errorf("last4 %q: it must be the key's, not the encoded bytes'", h.Last4)
			}
			if h.Upstream != "openai" {
				t.Errorf("upstream %q: a decoded OpenAI key is still one keys migrate can hold", h.Upstream)
			}
		})
	}
}

// The filters that keep the scan quiet on ordinary files apply to what the
// decoder found as they do to plain text: a placeholder in base64 is still
// a placeholder, and lyntway:allow on the line still means the author
// looked.
func TestDecodedFindingsKeepTheScansFilters(t *testing.T) {
	// One the ruleset reports and only this tool's own filter recognises
	// (the run of x's in the middle), so the check is of the CLI's filter
	// over a decoded value and not of detect's.
	key := decodedTestKey()
	placeholder := key[:20] + "xxxx" + key[20:]
	if hits := findKeys("token: "+base64.StdEncoding.EncodeToString([]byte(placeholder)), 1); len(hits) != 0 {
		t.Errorf("a base64 placeholder was reported: %+v", hits)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(decodedTestKey()))
	if hits := findKeys("token: "+encoded+" # "+allowMarker, 1); len(hits) != 0 {
		t.Errorf("a marked line was reported: %+v", hits)
	}
	// Plain text is unchanged by decoding: no Decoded, so the output for
	// every finding the scan made before is byte-for-byte what it was.
	hits := findKeys("OPENAI_API_KEY="+decodedTestKey(), 1)
	if len(hits) != 1 || hits[0].Decoded != "" {
		t.Errorf("a plain key came back as %+v", hits)
	}
}

func TestDescribeDecodedReadsInOrder(t *testing.T) {
	for via, want := range map[string]string{
		"base64":                   "base64-decoding",
		"base64/percent":           "base64-decoding, then percent-decoding",
		"lookalike+zero-width":     "reading lookalike letters as Latin and removing invisible characters",
		"something-new-from-later": "something-new-from-later",
	} {
		if got := describeDecoded(via); got != want {
			t.Errorf("describeDecoded(%q) = %q, want %q", via, got, want)
		}
	}
}

// Each output says the value was decoded, so a finding on a line that shows
// no key is one the reader can believe — and none of them carries the key,
// encoded or not.
func TestScanOutputsSayAFindingWasDecoded(t *testing.T) {
	key := decodedTestKey()
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret.yaml"),
		[]byte("kind: Secret\ndata:\n  token: "+encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noValue := func(t *testing.T, out string) {
		t.Helper()
		if strings.Contains(out, key) || strings.Contains(out, encoded) || strings.Contains(out, key[:20]) {
			t.Errorf("the key reached the output:\n%s", out)
		}
	}

	var err error
	out := capture(t, "", func() { err = scanCommand([]string{dir}) })
	if _, ok := err.(*scanFindings); !ok {
		t.Fatalf("exit: %v, want a finding (exit 1)", err)
	}
	if !strings.Contains(out, "secret.yaml:3\tOpenAI key (found after base64-decoding)\t…WXYZ") {
		t.Errorf("text output:\n%s", out)
	}
	noValue(t, out)

	out = capture(t, "", func() { err = scanCommand([]string{"--format", "json", dir}) })
	if _, ok := err.(*scanFindings); !ok {
		t.Fatalf("json exit: %v", err)
	}
	var rep scanJSONReport
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
		t.Fatalf("%v\n%s", jerr, out)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("%d findings: %s", len(rep.Findings), out)
	}
	f := rep.Findings[0]
	if f.Decoded != "base64" || f.Label != "OpenAI key" || f.Line != 3 || f.Last4 != "WXYZ" {
		t.Errorf("json finding %+v: the label stays as it was and the encoding has its own field", f)
	}
	if len(rep.PartlyDecoded) != 0 {
		t.Errorf("partly_decoded %v over a file the decoder finished", rep.PartlyDecoded)
	}
	noValue(t, out)

	out = capture(t, "", func() { err = scanCommand([]string{"--format", "github", dir}) })
	if !strings.Contains(out, "OpenAI key (found after base64-decoding) ending …WXYZ") {
		t.Errorf("annotation:\n%s", out)
	}
	noValue(t, out)

	out = capture(t, "", func() { err = scanCommand([]string{"--format", "sarif", dir}) })
	if !strings.Contains(out, "found after base64-decoding") {
		t.Errorf("sarif message does not say how it was read:\n%s", out)
	}
	noValue(t, out)
}

// The added lines of a diff are read the same way, at the line in the new
// file — the pre-commit hook and the GitHub Action both go through here.
func TestParseDiffReadsThroughEncodings(t *testing.T) {
	encoded := hex.EncodeToString([]byte(decodedTestKey()))
	diff := "diff --git a/app.cfg b/app.cfg\n--- a/app.cfg\n+++ b/app.cfg\n@@ -10,0 +11,2 @@\n" +
		"+name = demo\n+blob = " + encoded + "\n"
	hits, added := parseDiff([]byte(diff))
	if added != 2 || len(hits) != 1 {
		t.Fatalf("added %d, hits %+v", added, hits)
	}
	if hits[0].File != "app.cfg" || hits[0].Line != 12 || hits[0].Decoded != "hex" {
		t.Errorf("hit %+v, want app.cfg:12 decoded from hex", hits[0])
	}
}

// A key pasted into a prompt in base64 is refused, and the refusal says why
// a prompt with no visible key was refused.
func TestPromptHookRefusesAnEncodedKeyAndSaysHow(t *testing.T) {
	prompt := "why does this not decode? " + base64.StdEncoding.EncodeToString([]byte(decodedTestKey()))
	refusal, err := checkPrompt(strings.NewReader(hookJSON(prompt)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(refusal, "OpenAI key (…WXYZ)") || !strings.Contains(refusal, "Found after base64-decoding.") {
		t.Errorf("refusal: %q", refusal)
	}
}

// A file where the decoder stopped at a limit was still read as written,
// so it is counted as scanned and is not "skipped" — but the report names
// it, because "no keys" over it is a claim about the plain bytes only.
func TestScanNamesFilesWhereDecodingStopped(t *testing.T) {
	unit := "abcdefghijklmnopqrst"
	for i := 0; i < 8; i++ {
		unit = base64.StdEncoding.EncodeToString([]byte(unit))
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dense.txt"), []byte(strings.Repeat(unit+" ", (1<<20)/len(unit))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	hits, scanned, skips, partial, err := scanPathsDecoding([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 || scanned != 2 || len(skips) != 0 {
		t.Fatalf("hits %d scanned %d skips %v: both files were read and nothing is in them", len(hits), scanned, skips)
	}
	if len(partial) != 1 || filepath.Base(partial[0]) != "dense.txt" {
		t.Fatalf("partly decoded %v, want dense.txt alone", partial)
	}

	var scanErr error
	out := capture(t, "", func() { scanErr = scanCommand([]string{dir}) })
	if scanErr != nil {
		t.Errorf("exit: %v, want 0 — nothing was found", scanErr)
	}
	if !strings.Contains(out, "No provider keys in 2 files.") ||
		!strings.Contains(out, "1 file read as written, but decoding stopped at its limit") ||
		!strings.Contains(out, "dense.txt") {
		t.Errorf("text output:\n%s", out)
	}

	out = capture(t, "", func() { scanErr = scanCommand([]string{"--format", "json", dir}) })
	var rep scanJSONReport
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
		t.Fatalf("%v\n%s", jerr, out)
	}
	if len(rep.PartlyDecoded) != 1 || len(rep.Skipped) != 0 || rep.Scanned != 2 {
		t.Errorf("json report %+v", rep)
	}
}
