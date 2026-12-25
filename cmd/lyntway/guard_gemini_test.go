package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// Why guard has no default route for Gemini, pinned at the seam where it
// would break.
//
// Gemini CLI streams every answer through streamGenerateContent?alt=sse,
// whose events are whole GenerateContentResponse objects. The gateway reads
// that shape (httpapi/geministream.go); this machine's proxy asks govern,
// which knows OpenAI, Anthropic, Responses and Ollama and nothing else, so
// it holds the events, never recognises them, and refuses the stream. That
// is the honest answer for a format nobody read — and it is also why a
// GOOGLE_GEMINI_BASE_URL route would turn `guard -- gemini` into a session
// where every reply is refused. When this test starts failing because the
// stream is read, the default route and the gemini wrapper can be added.
func TestTheLocalProxyDoesNotYetReadAGeminiStream(t *testing.T) {
	proxyHome(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// The shape of Google's GenerateContentResponse: text at
		// candidates[].content.parts[].text, one whole object per event.
		for _, chunk := range []string{"Write to ", testEmail, " today."} {
			fmt.Fprintf(w, "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":%q}]},\"index\":0}]}\r\n\r\n", chunk)
		}
		fmt.Fprint(w, "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"\"}]},\"finishReason\":\"STOP\",\"index\":0}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":5}}\r\n\r\n")
	}))
	defer upstream.Close()
	base, p := startProxy(t, upstream.URL, proxyOptions{})

	resp, err := http.Post(base+"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse", "application/json",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if strings.Contains(string(raw), testEmail) {
		t.Fatalf("a Gemini stream reached the client; if the proxy now reads it, add the guard route and the gemini wrapper, and change this test:\n%s", raw)
	}
	r := responseReceipt(t, p)
	if !r.Content.Truncated || r.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("the receipt for an unread Gemini stream reads %+v / %q; it must say the reply was withheld and not read", r.Content, r.Governance.Mode)
	}
}

// And therefore guard refuses gemini outright rather than starting a
// session that is either ungoverned or broken. Nothing is printed before
// the refusal and no session directory is left, because nothing ran.
func TestGuardRefusesGeminiAndSaysWhy(t *testing.T) {
	proxyHome(t)
	for _, name := range []string{"gemini", "gemini.exe"} {
		dir := t.TempDir()
		bin := writeFakeTool(t, dir, name)
		out, _, err := runGuardTest(t, guardOptions{Receipts: t.TempDir(), Report: false, Command: []string{bin}})
		if err == nil {
			t.Fatalf("%s: guard ran a tool whose replies it cannot read", name)
		}
		if !strings.Contains(err.Error(), "streamGenerateContent") || !strings.Contains(err.Error(), "not governed") {
			t.Errorf("%s: the refusal does not say why, or that running it directly is ungoverned: %v", name, err)
		}
		if out != "" {
			t.Errorf("%s: a banner was printed for a session that never started:\n%s", name, out)
		}
	}
	for _, g := range guardGroups {
		for _, v := range g.Vars {
			if strings.Contains(v, "GEMINI") || strings.Contains(v, "GOOGLE") {
				t.Errorf("guard routes %s by default, but the local proxy cannot read Gemini's stream", v)
			}
		}
	}
}

// writeFakeTool puts an executable that does nothing at dir/name, so a
// test can name a real program without that program being installed.
func writeFakeTool(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
