package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// One reply from a local model, read whole and streamed.
//
// The proxy had the disagreement the hosted gateway had: a streamed reply
// substituted an address the model introduced, and the same reply read
// whole returned it. Decided on 9 December 2026 that both substitute. The
// reading is govern's; this checks the proxy asks for it on both paths
// and signs the same account of each.

func TestALocalModelsReplyIsTheSameReadWholeOrStreamed(t *testing.T) {
	proxyHome(t)
	var seen string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = string(body)
		var req struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		text := "Done: " + req.Messages[0].Content + " Copied " + inventedAddress + "."
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion", "choices": []any{map[string]any{
				"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": text}}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < len(text); i += 6 {
			b, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk", "choices": []any{map[string]any{
				"index": 0, "delta": map[string]any{"content": text[i:min(i+6, len(text))]}, "finish_reason": nil}}})
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(upstream.Close)
	base, p := startProxy(t, upstream.URL, proxyOptions{})
	prompt := "Charge card " + testCard + " and email " + testEmail + "."

	type account struct{ content, findings, decision, mode string }
	ask := func(streamed bool) account {
		req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": streamed,
			"messages": []map[string]string{{"role": "user", "content": prompt}}})
		resp, err := http.Post(base+"/v1/chat/completions", "application/json", strings.NewReader(string(req)))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out account
		for _, line := range strings.Split(string(raw), "\n") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if !strings.HasPrefix(payload, "{") || strings.Contains(payload, `"receipt"`) {
				continue
			}
			var e struct {
				Choices []struct {
					Delta, Message struct {
						Content string `json:"content"`
					}
				} `json:"choices"`
			}
			if err := json.Unmarshal([]byte(payload), &e); err != nil {
				t.Fatalf("the reply is not JSON: %v\n%s", err, payload)
			}
			for _, c := range e.Choices {
				out.content += c.Delta.Content + c.Message.Content
			}
		}
		r := responseReceipt(t, p)
		for _, f := range r.Governance.Findings {
			out.findings += fmt.Sprintf("%s x%d %s; ", f.Class, f.Count, f.Decision)
		}
		out.decision, out.mode = string(r.Governance.Decision), string(r.Governance.Mode)
		if err := r.Validate(); err != nil {
			t.Errorf("the schema rejects the receipt: %v", err)
		}
		return out
	}

	whole, streamed := ask(false), ask(true)
	if strings.Contains(seen, testCard) || strings.Contains(seen, testEmail) {
		t.Fatalf("the model server received the caller's values: %s", seen)
	}
	if whole != streamed {
		t.Errorf("the same reply was handled differently:\n   whole %+v\nstreamed %+v", whole, streamed)
	}
	if !strings.HasPrefix(whole.content, "Done: "+prompt+" Copied ") || strings.Contains(whole.content, inventedAddress) ||
		!strings.Contains(whole.content, "tokenized.invalid") {
		t.Errorf("read whole, the reply came back as %q", whole.content)
	}
	if whole.findings != "pci.card_number x1 log_only; pii.email x2 tokenize; " {
		t.Errorf("findings = %q; a card and an address were put back and an address was substituted", whole.findings)
	}
	if whole.decision != string(receipt.DecisionTokenize) || whole.mode != string(receipt.ModeFull) {
		t.Errorf("decision %q, mode %q", whole.decision, whole.mode)
	}
}

// A reply that is not a JSON document — text, or a file — is returned
// byte for byte: nothing in it is substituted, because bytes that happen
// to match a rule must not be replaced inside something this proxy cannot
// read the structure of. It is recorded all the same.
func TestALocalReplyThatIsNotADocumentIsReturnedByteForByte(t *testing.T) {
	proxyHome(t)
	body := "transcript: write to " + inventedAddress + "\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, body)
	}))
	t.Cleanup(upstream.Close)
	base, p := startProxy(t, upstream.URL, proxyOptions{})

	resp, err := http.Post(base+"/v1/audio/transcriptions", "application/json", strings.NewReader(`{"model":"whisper"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(raw) != body {
		t.Fatalf("status %d, reply %q", resp.StatusCode, raw)
	}
	r := responseReceipt(t, p)
	if findingCount(r, "pii.email") != 1 || r.Governance.Decision != receipt.DecisionLogOnly {
		t.Errorf("findings %+v, decision %q", r.Governance.Findings, r.Governance.Decision)
	}
}
