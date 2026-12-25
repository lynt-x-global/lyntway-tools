package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// status must tell three states apart for every editor's prompt hook, and
// the one that matters most is the one that looks installed: an entry
// naming a binary that has gone. The editor runs a missing file, treats
// that as a broken hook, and sends the prompt.
func TestStatusTellsAnInstalledHookFromAStaleOneInEveryEditor(t *testing.T) {
	for _, h := range promptHooks {
		t.Run(h.Name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			if runtime.GOOS == "windows" {
				t.Setenv("USERPROFILE", home)
			}
			path := h.file()

			// An editor that is not on this machine gets no line at all.
			for _, line := range promptHookStatusLines() {
				if strings.Contains(line, h.Name) {
					t.Errorf("a line for an editor whose directory does not exist: %q", line)
				}
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}

			line := promptHookStatusLine(h, exists)
			if !strings.HasPrefix(line, "  ·") || !strings.Contains(line, "not installed") {
				t.Errorf("no entry: %q", line)
			}

			if _, _, err := writeHook(path, h); err != nil {
				t.Fatal(err)
			}
			line = promptHookStatusLine(h, func(string) bool { return true })
			switch {
			case h.Unseen != "":
				// Present is not the same as running, and the line must
				// not claim what it cannot see.
				if !strings.HasPrefix(line, "  ~") || !strings.Contains(line, h.Unseen) {
					t.Errorf("installed, binary present, running unknowable: %q", line)
				}
			case !strings.HasPrefix(line, "  ✓"):
				t.Errorf("installed, binary present: %q", line)
			}
			// The binary the entry names is gone: never a tick.
			line = promptHookStatusLine(h, func(string) bool { return false })
			if !strings.HasPrefix(line, "  ✗") || !strings.Contains(line, "unchecked") {
				t.Errorf("installed, binary missing: %q", line)
			}

			// And the line is in what status prints, now the directory is here.
			var found bool
			for _, l := range promptHookStatusLines() {
				found = found || strings.Contains(l, h.Name)
			}
			if !found {
				t.Error("status prints no line for an editor that is here")
			}

			if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			if line = promptHookStatusLine(h, exists); !strings.HasPrefix(line, "  ?") {
				t.Errorf("an unreadable file: %q", line)
			}
		})
	}
}

// The path is read back out of the command line as hookCommand wrote it,
// quoted or not; a misread path would call every hook stale.
func TestTheHookBinaryIsReadBackAsWritten(t *testing.T) {
	for in, want := range map[string]string{
		"/home/a/.lyntway/bin/lyntway hook prompt":                     "/home/a/.lyntway/bin/lyntway",
		"/home/a/.lyntway/bin/lyntway hook prompt --cursor":            "/home/a/.lyntway/bin/lyntway",
		`"/Users/a b/.lyntway/bin/lyntway" hook prompt`:                "/Users/a b/.lyntway/bin/lyntway",
		`"C:\\Users\\a b\\.lyntway\\bin\\lyntway.exe" hook prompt --x`: `C:\Users\a b\.lyntway\bin\lyntway.exe`,
		"theirs.sh": "",
	} {
		if got := hookBinary(in); got != want {
			t.Errorf("hookBinary(%q) = %q, want %q", in, got, want)
		}
	}
}

// A machine with no account sees the first-run report, not the signed-in
// status, and it must say the same thing about the hook: whether it is in
// effect. Signed-in status said so from v0.15.0; the report did not.
func TestTheReportWithNoAccountSaysWhetherTheHookIsInEffect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	var gemini promptHook
	for _, h := range promptHooks {
		if strings.Contains(h.Name, "Gemini") {
			gemini = h
		}
	}
	if gemini.Name == "" {
		t.Fatal("no Gemini entry in promptHooks")
	}
	if err := os.MkdirAll(filepath.Dir(gemini.file()), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writeHook(gemini.file(), gemini); err != nil {
		t.Fatal(err)
	}
	buf := captureStdout(t)
	printFirstRunProtection()
	out := buf.String()
	if !strings.Contains(out, "What already stands in the way") || !strings.Contains(out, gemini.Name) {
		t.Errorf("the report does not say whether the hook is in effect:\n%s", out)
	}
}
