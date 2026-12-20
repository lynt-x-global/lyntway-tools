package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// A stream the proxy cannot read to its end.
//
// The proxy reads a line at a time and bounds the line at
// proxyStreamLineLimit. Past it the read fails — and nothing looked at the
// failure. The loop ended as it does when a stream is over, and the
// receipt signed on this machine said the reply was complete. The client
// was sent the same: a final event reading truncated:false.

// paddedProxyLine is a JSON object that, written after prefix and with its
// line ending, is exactly total bytes. The padding goes in a field the
// relay treats as framing.
func paddedProxyLine(t *testing.T, prefix string, total int, object map[string]any, field string) []byte {
	t.Helper()
	object[field] = ""
	bare, _ := json.Marshal(object)
	pad := total - len(prefix) - len(bare) - 1
	if pad < 0 {
		t.Fatalf("a line of %d bytes cannot hold this event", total)
	}
	object[field] = strings.Repeat("x", pad)
	line, _ := json.Marshal(object)
	if got := len(prefix) + len(line) + 1; got != total {
		t.Fatalf("built a line of %d bytes, want %d", got, total)
	}
	return line
}

// longLineModel streams three pieces of an answer, the second in a line of
// exactly total bytes, in the framing the path asks for.
func longLineModel(t *testing.T, total int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/api/chat" {
			// Ollama's own: one JSON object a line.
			w.Header().Set("Content-Type", "application/x-ndjson")
			line := func(content string, done bool) map[string]any {
				return map[string]any{"model": "llama3.1", "created_at": "2026-12-09T10:00:00Z",
					"message": map[string]any{"role": "assistant", "content": content}, "done": done}
			}
			first, _ := json.Marshal(line("Write to "+inventedAddress+" first.", false))
			fmt.Fprintf(w, "%s\n", first)
			// done_reason is a field Ollama defines and the relay treats
			// as framing; here it only carries the size.
			fmt.Fprintf(w, "%s\n", paddedProxyLine(t, "", total, line(" Then stop.", false), "done_reason"))
			after, _ := json.Marshal(line(" AFTER-THE-LONG-LINE", false))
			last, _ := json.Marshal(line("", true))
			fmt.Fprintf(w, "%s\n%s\n", after, last)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := func(content string) map[string]any {
			return map[string]any{"id": "chatcmpl-CUT", "object": "chat.completion.chunk", "model": "llama3.1",
				"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": content}, "finish_reason": nil}}}
		}
		first, _ := json.Marshal(chunk("Write to " + inventedAddress + " first."))
		fmt.Fprintf(w, "data: %s\n\n", first)
		fmt.Fprintf(w, "data: %s\n\n", paddedProxyLine(t, "data: ", total, chunk(" Then stop."), "system_fingerprint"))
		after, _ := json.Marshal(chunk(" AFTER-THE-LONG-LINE"))
		fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", after)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestALineAtTheProxysLimitIsRelayedAndOneOverEndsTheStreamWithAReceipt(t *testing.T) {
	for _, shape := range localShapes {
		for _, c := range []struct {
			name  string
			total int
			cut   bool
		}{
			{"one byte under the limit", proxyStreamLineLimit - 1, false},
			{"at the limit", proxyStreamLineLimit, false},
			{"one byte over the limit", proxyStreamLineLimit + 1, true},
		} {
			t.Run(shape.name+", "+c.name, func(t *testing.T) {
				proxyHome(t)
				base, p := startProxy(t, longLineModel(t, c.total).URL, proxyOptions{})

				req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": true,
					"messages": []map[string]string{{"role": "user", "content": "hello"}}})
				resp, err := http.Post(base+shape.path, "application/json", strings.NewReader(string(req)))
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				body := string(raw)

				// The answer as a client assembles it, and the error line
				// if there is one.
				var answer, errorLine string
				for _, line := range strings.Split(body, "\n") {
					payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
					if !strings.HasPrefix(payload, "{") {
						continue
					}
					var e struct {
						Choices []struct {
							Delta struct {
								Content string `json:"content"`
							} `json:"delta"`
						} `json:"choices"`
						Message struct {
							Content string `json:"content"`
						} `json:"message"`
						Error any `json:"error"`
					}
					if err := json.Unmarshal([]byte(payload), &e); err != nil {
						t.Fatalf("a line of the reply is not JSON: %v\n%.200s", err, payload)
					}
					for _, ch := range e.Choices {
						answer += ch.Delta.Content
					}
					answer += e.Message.Content
					if e.Error != nil {
						errorLine = payload
					}
				}
				r := responseReceipt(t, p)

				if !c.cut {
					if !strings.HasSuffix(answer, " first. Then stop. AFTER-THE-LONG-LINE") {
						t.Errorf("the stream did not complete: %q", answer)
					}
					if r.Content.Truncated || r.Governance.Mode != receipt.ModeFull || errorLine != "" {
						t.Errorf("a stream that completed is recorded as truncated %v, mode %q, error %q", r.Content.Truncated, r.Governance.Mode, errorLine)
					}
					return
				}

				if !strings.HasPrefix(answer, "Write to ") || !strings.HasSuffix(answer, " first.") || strings.Contains(body, inventedAddress) {
					t.Errorf("what came before the cut arrived as %q", answer)
				}
				if strings.Contains(body, "Then stop") || strings.Contains(body, "AFTER-THE-LONG-LINE") {
					t.Error("the stream went on after it was cut")
				}
				// Told why, in the format's own error shape: an "error"
				// string on a line of its own for Ollama, an error object
				// for the OpenAI shape.
				if !strings.Contains(errorLine, fmt.Sprint(proxyStreamLineLimit)) {
					t.Errorf("the client was not told why the stream ended: %q", errorLine)
				}
				if shape.path == "/api/chat" {
					var e struct {
						Error string `json:"error"`
					}
					if json.Unmarshal([]byte(errorLine), &e) != nil || !strings.HasPrefix(e.Error, "lyntway: ") {
						t.Errorf("Ollama's clients read a string under \"error\"; got %q", errorLine)
					}
				} else {
					if !strings.Contains(errorLine, `"code":"`+govern.StreamCutCode+`"`) || !strings.Contains(body, "event: error\n") {
						t.Errorf("the error is not an error object under an error event: %q", errorLine)
					}
					if !strings.Contains(body, `"truncated":true`) {
						t.Errorf("the closing event does not say truncated")
					}
				}

				if !r.Content.Truncated {
					t.Error("the receipt does not say truncated")
				}
				if r.Governance.Mode != receipt.ModeDegraded {
					t.Errorf("mode = %q for a reply that was not read to its end", r.Governance.Mode)
				}
				var said bool
				for _, comp := range r.Governance.Detector.Components {
					if comp.Name == "stream-read" && strings.Contains(comp.Detail, fmt.Sprint(proxyStreamLineLimit)) {
						said = true
					}
				}
				if !said {
					t.Errorf("the receipt does not say why: %+v", r.Governance.Detector.Components)
				}
				if findingCount(r, "pii.email") == 0 || r.Content.Bytes != int64(len(answer)) {
					t.Errorf("the receipt covers %d bytes with findings %+v; the client received %d bytes holding an address",
						r.Content.Bytes, r.Governance.Findings, len(answer))
				}
				if err := r.Validate(); err != nil {
					t.Errorf("the schema rejects the receipt: %v", err)
				}
			})
		}
	}
}

// proxyError reads an error the proxy originated, from a stream or a
// refused reply, as the one shape every such error has:
// {"error":{"code","message"}}. A stream of JSON lines is the exception
// its clients force — "error" is a string there — and carries the code
// beside it.
func proxyError(t *testing.T, body string) (code, message string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if !strings.HasPrefix(payload, "{") || !strings.Contains(payload, `"error"`) {
			continue
		}
		var object struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if json.Unmarshal([]byte(payload), &object) == nil && object.Error.Code != "" {
			return object.Error.Code, object.Error.Message
		}
		var line struct{ Error, Code string }
		if json.Unmarshal([]byte(payload), &line) == nil && line.Code != "" {
			return line.Code, line.Error
		}
		t.Fatalf("an error with no code, in neither shape: %s", payload)
	}
	t.Fatalf("no error in the reply:\n%.400s", body)
	return "", ""
}

// keyBlockOpening is the first line of a PEM private key block, and
// nothing after it: the marker a stream is held behind, with no key.
//
// Assembled from parts, as detect's fixtures are. Written out whole it is
// what a secret scanner looks for, and twice in one file it reads as the
// opening and closing of a key with whatever lies between them as its
// body — which is how a line of test text failed the scan of this
// repository's history.
func keyBlockOpening() string { return "-----" + "BEGIN " + "PRIVATE" + " KEY-----" }

// A stream the proxy ends because a possible credential never resolved is
// not one a policy refused. The client was told "withheld by policy", and
// the receipt signed here gave no reason for a reply that had stopped.
func TestTheProxyDoesNotCallAnUnresolvedHoldAPolicyRefusal(t *testing.T) {
	for _, shape := range localShapes {
		t.Run(shape.name, func(t *testing.T) {
			proxyHome(t)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				send := func(content string) {
					if r.URL.Path == "/api/chat" {
						b, _ := json.Marshal(map[string]any{"model": "llama3.1", "done": false,
							"message": map[string]any{"role": "assistant", "content": content}})
						fmt.Fprintf(w, "%s\n", b)
						return
					}
					b, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk", "choices": []any{map[string]any{
						"index": 0, "delta": map[string]any{"content": content}, "finish_reason": nil}}})
					fmt.Fprintf(w, "data: %s\n\n", b)
				}
				if r.URL.Path == "/api/chat" {
					w.Header().Set("Content-Type", "application/x-ndjson")
				} else {
					w.Header().Set("Content-Type", "text/event-stream")
				}
				send("Here is the file. ")
				send(keyBlockOpening() + "\n")
				// 640 KB in events of 64 KB. Every event re-reads all that
				// is held, so the cost goes with the square of the events
				// before the bound; at 16 KB this one test was most of the
				// package's time under -race. A handful still hold across
				// writes and cross the bound mid-stream.
				for i := 0; i < 10; i++ {
					send(strings.Repeat("A", 64<<10))
				}
				send(" AFTER-THE-HOLD")
			}))
			t.Cleanup(upstream.Close)
			base, p := startProxy(t, upstream.URL, proxyOptions{})

			req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": true,
				"messages": []map[string]string{{"role": "user", "content": "hello"}}})
			resp, err := http.Post(base+shape.path, "application/json", strings.NewReader(string(req)))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body := string(raw)

			if strings.Contains(body, "withheld by policy") || strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "AFTER-THE-HOLD") {
				t.Errorf("the client was told a policy withheld it, or was sent what was held:\n%.300s", body[max(0, len(body)-400):])
			}
			if code, message := proxyError(t, body); code != govern.StreamUnresolvedCode || !strings.Contains(message, "no policy refused it") {
				t.Errorf("the client was told %q: %q", code, message)
			}
			r := responseReceipt(t, p)
			if r.Governance.Decision == receipt.DecisionBlock || len(r.Governance.Findings) != 0 {
				t.Errorf("decision %q, findings %+v; nothing was found and no policy refused anything", r.Governance.Decision, r.Governance.Findings)
			}
			if !r.Content.Truncated || r.Governance.Mode != receipt.ModeDegraded {
				t.Errorf("truncated %v, mode %q", r.Content.Truncated, r.Governance.Mode)
			}
			var said bool
			for _, comp := range r.Governance.Detector.Components {
				if comp.Name == "stream-read" && strings.Contains(comp.Detail, "no policy refused it") {
					said = true
				}
			}
			if !said {
				t.Errorf("the receipt does not say why: %+v", r.Governance.Detector.Components)
			}
			if err := r.Validate(); err != nil {
				t.Errorf("the schema rejects the receipt: %v", err)
			}
		})
	}
}

// The errors the proxy originates carry a code under "error", as every
// error from this product does: a stream cut by policy, and a reply read
// whole and refused.
func TestTheProxysOwnErrorsCarryACode(t *testing.T) {
	for _, streamed := range []bool{true, false} {
		t.Run(fmt.Sprintf("streamed=%v", streamed), func(t *testing.T) {
			proxyHome(t)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				text := "The key is " + testAWSKey + " and that is all."
				if !streamed {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion", "choices": []any{map[string]any{
						"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": text}}}})
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				b, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk", "choices": []any{map[string]any{
					"index": 0, "delta": map[string]any{"content": text}, "finish_reason": nil}}})
				fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
			}))
			t.Cleanup(upstream.Close)
			base, _ := startProxy(t, upstream.URL, proxyOptions{})
			req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": streamed,
				"messages": []map[string]string{{"role": "user", "content": "hello"}}})
			resp, err := http.Post(base+"/v1/chat/completions", "application/json", strings.NewReader(string(req)))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(raw), testAWSKey) {
				t.Fatal("the credential reached the client")
			}
			code, message := proxyError(t, string(raw))
			if code != govern.StreamBlockedCode || message == "" {
				t.Errorf("code %q, message %q", code, message)
			}
			// The request was sent: the model server answered it. A refused
			// reply must not be described as a call that never went.
			if strings.Contains(strings.ToLower(message), "nothing was sent") {
				t.Errorf("a refused reply is described as a request that was never sent: %q", message)
			}
			if !streamed && !strings.Contains(message, "its reply was not passed on") {
				t.Errorf("the refusal does not say what became of the reply: %q", message)
			}
		})
	}
}
