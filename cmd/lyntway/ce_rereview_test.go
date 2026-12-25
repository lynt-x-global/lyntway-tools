package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// One test per item from the re-review of 23 Dec 2026.

// A whole receipt whose newline alone was lost is kept, not moved aside:
// chain.json already counts it, and moving it read as a deleted receipt.
func TestCEKeepsACompleteLastReceiptThatLostItsNewline(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	up := newRecordingUpstream(t)
	srv, s := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv.URL+"/v1/chat/completions", "one", nil)
	chat(t, srv.URL+"/v1/chat/completions", "two", nil)
	srv.Close()
	s.close()

	path := filepath.Join(dir, "receipts", "ce-openai.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.TrimRight(raw, "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv2, s2 := startCE(t, dir, up.URL, ceOptions{})
	chat(t, srv2.URL+"/v1/chat/completions", "three", nil)
	lines := ceFileLines(t, s2, "ce-openai.jsonl")
	if len(lines) != 6 {
		t.Fatalf("%d receipts, want 6", len(lines))
	}
	if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s2), receipt.VerifyOptions{}); err != nil {
		t.Errorf("a receipt that only lost its newline was treated as damage: %v", err)
	}
	if aside, _ := filepath.Glob(path + ".partial-*"); len(aside) != 0 {
		t.Errorf("a complete receipt was moved aside: %v", aside)
	}
}

// A second proxy on a file another is appending to is refused before it
// repairs anything, so it cannot cut the first one's line in flight.
func TestASecondProxyOnTheSameFileTouchesNothing(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	opts := proxyOptions{Listen: "127.0.0.1:0", Upstream: "http://127.0.0.1:1", Name: "ollama", Receipts: dir}
	first, err := newLocalProxy(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	inFlight := []byte(`{"version":"lyntway-receipt/1","id":"rcpt_half`)
	if err := os.WriteFile(first.receiptsPath, inFlight, 0o600); err != nil {
		t.Fatal(err)
	}
	if second, err := newLocalProxy(opts); err == nil {
		second.close()
		t.Fatal("a second proxy opened a file another proxy holds")
	}
	if got, _ := os.ReadFile(first.receiptsPath); !bytes.Equal(got, inFlight) {
		t.Errorf("the refused proxy changed the file: %q", got)
	}
}

// The first screen of a container says how to send the token it made, in
// the form the quick start reads out of `docker logs`.
func TestCEBannerTellsAContainerHowToSendItsToken(t *testing.T) {
	proxyHome(t)
	var out bytes.Buffer
	s, err := newCEServer(ceOptions{Data: t.TempDir(), Token: "lwce_example"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.tokenNote = "  token      generated …\n\nexport LYNTWAY_TOKEN=lwce_example\n"
	s.banner(&out, "0.0.0.0:8080")
	text := out.String()
	for _, want := range []string{"\nexport LYNTWAY_TOKEN=lwce_example\n", `X-Lyntway-Token: $LYNTWAY_TOKEN`,
		"default_headers", "defaultHeaders", "ANTHROPIC_CUSTOM_HEADERS", "/export/ce-openai.jsonl", "-keys keys.json"} {
		if !strings.Contains(text, want) {
			t.Errorf("the banner does not say %q:\n%s", want, text)
		}
	}
}

// The published quick start and the examples show how every client sends
// the token, because the container requires one from its first request.
func TestTheQuickStartShowsHowToSendTheToken(t *testing.T) {
	files := []string{"../../examples/ce/README.md"}
	if _, err := os.Stat("../../scripts/mirror-tools.sh"); err == nil {
		files = append(files, "../../scripts/mirror-tools.sh")
	} else {
		files = append(files, "../../README.md") // the public tree
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"X-Lyntway-Token", "default_headers", "defaultHeaders", "ANTHROPIC_CUSTOM_HEADERS", "host.docker.internal"} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s does not show %q", f, want)
			}
		}
	}
}

// --print-token is how the quick start gets the token on every start, not
// only the first: it makes the token if there is none, and a gateway
// started afterwards uses the same one.
func TestPrintTokenMakesTheTokenTheGatewayThenUses(t *testing.T) {
	proxyHome(t)
	dir := t.TempDir()
	t.Setenv("LYNTWAY_DATA", dir)
	var printed bytes.Buffer
	old := stdout
	stdout = &printed
	err := upCmd([]string{"--print-token"})
	stdout = old
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(printed.String())
	token, ok := strings.CutPrefix(line, "export LYNTWAY_TOKEN=")
	if !ok || len(token) < 16 {
		t.Fatalf("--print-token printed %q", line)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		done <- runUp(ctx, ceOptions{Listen: "0.0.0.0:0", Data: dir}, &out, func(a string) { ready <- a })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	cancel()
	<-done
	raw, _ := os.ReadFile(filepath.Join(dir, "token"))
	if strings.TrimSpace(string(raw)) != token {
		t.Error("the gateway made a second token instead of using the printed one")
	}
	if !strings.Contains(out.String(), "--print-token") {
		t.Errorf("a later start does not say how to get the token:\n%s", out.String())
	}
	_ = io.Discard
}
