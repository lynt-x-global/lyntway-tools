package main

import (
	"fmt"
	"os"
	"testing"
)

// realHome is the home directory this test binary was started with, kept
// only so a test can prove nothing here still points at it.
var realHome string

// Every test in this package runs with HOME pointing at an empty temporary
// directory, and it is done here, once, rather than left to each test.
//
// From 1 October to 5 December 2026 a test in the agent called the real
// enableSystemProxy with the system commands stubbed out. The stub covered
// networksetup and nothing else: the same function also appends
// HTTP_PROXY and HTTPS_PROXY to the login profiles, and that part ran for
// real. So `go test ./...`, the command the README tells every developer
// to run, wrote `export HTTPS_PROXY=http://127.0.0.1:19090` into the
// ~/.zprofile and ~/.bash_profile of whoever ran it, with nothing
// listening there. Every new shell on that machine then had no network:
// curl, git, npm, az, gh. It is the one failure this product must never
// cause, and its own test suite was causing it.
//
// A test that remembers to isolate itself is not enough, because the next
// one will not. The code under test here installs things into a person's
// machine; no test of it may be able to reach one.
func TestMain(m *testing.M) {
	realHome, _ = os.UserHomeDir()
	home, err := os.MkdirTemp("", "lyntway-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "no temporary home for the tests, so they are not run:", err)
		os.Exit(1)
	}
	for _, name := range []string{"HOME", "USERPROFILE"} {
		os.Setenv(name, home)
	}
	// Codex's hook file follows CODEX_HOME rather than HOME, so a
	// developer who sets it would otherwise have the hook tests write
	// into their real Codex directory.
	os.Unsetenv("CODEX_HOME")
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

func TestNoTestHereCanReachTheRealHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if home == realHome {
		t.Fatalf("tests are running against the real home directory %s; anything they install lands on this machine", home)
	}
}
