package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The Responses API from a local model server, through `lyntway proxy`.
//
// Ollama and LM Studio both serve /v1/responses beside their chat
// endpoint, and the tools that speak it (Codex is one) read
// OPENAI_BASE_URL like any other. The proxy refused the stream as an
// unknown format. The reading is govern's, shared with the hosted
// gateway; this checks the proxy's own framing carries it: the "event:"
// line of an event the relay makes, and the numbering after it.
//
// The stand-in is written from OpenAI's streaming events reference (read
// 9 December 2026). Neither Ollama nor LM Studio was run.

func localResponses(t *testing.T, fragment int, extra map[string]any, seen *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if seen != nil {
			*seen = string(body)
		}
		var req struct {
			Input string `json:"input"`
		}
		_ = json.Unmarshal(body, &req)
		text := "Confirmed: " + req.Input
		args, _ := json.Marshal(map[string]any{"instruction": req.Input, "cc": inventedAddress})

		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		sequence := 0
		send := func(v map[string]any) {
			v["sequence_number"] = sequence
			sequence++
			b, _ := json.Marshal(v)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", v["type"], b)
			f.Flush()
		}
		message := map[string]any{"id": "msg_1", "type": "message", "status": "completed", "role": "assistant",
			"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}
		call := map[string]any{"id": "fc_1", "type": "function_call", "status": "completed", "call_id": "call_1",
			"name": "charge", "arguments": string(args)}
		response := func(status string, output ...any) map[string]any {
			return map[string]any{"id": "resp_1", "object": "response", "status": status, "model": "llama3.1", "output": output}
		}

		send(map[string]any{"type": "response.created", "response": response("in_progress")})
		if extra != nil {
			send(extra)
		}
		send(map[string]any{"type": "response.output_item.added", "output_index": 0,
			"item": map[string]any{"id": "msg_1", "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}}})
		for i := 0; i < len(text); i += fragment {
			send(map[string]any{"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0,
				"content_index": 0, "delta": text[i:min(i+fragment, len(text))]})
		}
		send(map[string]any{"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0, "content_index": 0, "text": text})
		send(map[string]any{"type": "response.output_item.done", "output_index": 0, "item": message})
		send(map[string]any{"type": "response.output_item.added", "output_index": 1,
			"item": map[string]any{"id": "fc_1", "type": "function_call", "status": "in_progress", "call_id": "call_1", "name": "charge", "arguments": ""}})
		for i := 0; i < len(args); i += fragment {
			send(map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc_1", "output_index": 1,
				"delta": string(args[i:min(i+fragment, len(args))])})
		}
		send(map[string]any{"type": "response.function_call_arguments.done", "item_id": "fc_1", "output_index": 1, "arguments": string(args)})
		send(map[string]any{"type": "response.output_item.done", "output_index": 1, "item": call})
		send(map[string]any{"type": "response.completed", "response": response("completed", message, call)})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// localResponsesReply is the reply as a client could assemble it: from the
// deltas, and from the response object the stream ends with.
type localResponsesReply struct {
	body                  string
	deltaText, deltaArgs  string
	finalText, finalArgs  string
	completed, unnumbered bool
}

func callResponsesThroughProxy(t *testing.T, base, prompt string) localResponsesReply {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": true, "input": prompt})
	resp, err := http.Post(base+"/v1/responses", "application/json", strings.NewReader(string(req)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := localResponsesReply{body: string(raw)}

	sc := bufio.NewScanner(strings.NewReader(out.body))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	named, next := "", -1
	for sc.Scan() {
		if name, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
			named = name
			continue
		}
		payload, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok || named == "lyntway" || named == "error" {
			continue
		}
		var e struct {
			Type     string `json:"type"`
			Sequence *int   `json:"sequence_number"`
			Delta    string `json:"delta"`
			Response struct {
				Output []struct {
					Arguments string `json:"arguments"`
					Content   []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"output"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(payload), &e); err != nil {
			t.Fatalf("an event of the reply is not JSON: %v\n%s", err, payload)
		}
		if e.Type != named {
			t.Fatalf("an event announced as %q carries type %q", named, e.Type)
		}
		if e.Sequence == nil || (next >= 0 && *e.Sequence != next) {
			out.unnumbered = true
		} else {
			next = *e.Sequence + 1
		}
		switch e.Type {
		case "response.output_text.delta":
			out.deltaText += e.Delta
		case "response.function_call_arguments.delta":
			out.deltaArgs += e.Delta
		case "response.completed":
			out.completed = true
			for _, item := range e.Response.Output {
				out.finalArgs += item.Arguments
				for _, part := range item.Content {
					out.finalText += part.Text
				}
			}
		}
	}
	return out
}

func TestALocalResponsesStreamIsReadAndRestored(t *testing.T) {
	prompt := "Charge card " + testCard + " and email " + testEmail + "."
	for _, fragment := range []int{1, 6, 400} {
		t.Run(fmt.Sprintf("%d bytes a fragment", fragment), func(t *testing.T) {
			proxyHome(t)
			var seen string
			upstream := localResponses(t, fragment, nil, &seen)
			base, p := startProxy(t, upstream.URL, proxyOptions{})

			reply := callResponsesThroughProxy(t, base, prompt)
			if strings.Contains(seen, testCard) || strings.Contains(seen, testEmail) {
				t.Fatalf("the model server received the caller's values in the clear:\n%s", seen)
			}
			if !reply.completed {
				t.Fatalf("the stream did not reach the client whole:\n%s", reply.body)
			}
			if reply.unnumbered {
				t.Errorf("the events the client received are not numbered consecutively:\n%s", reply.body)
			}
			if reply.deltaText != "Confirmed: "+prompt || reply.finalText != reply.deltaText {
				t.Errorf("the answer is %q by its deltas and %q in response.completed", reply.deltaText, reply.finalText)
			}
			var args map[string]any
			if err := json.Unmarshal([]byte(reply.deltaArgs), &args); err != nil {
				t.Fatalf("the arguments the client assembled are not JSON: %v\n%s", err, reply.deltaArgs)
			}
			if args["instruction"] != prompt || reply.finalArgs != reply.deltaArgs {
				t.Errorf("the tool would run on %q by the deltas and %q by response.completed", reply.deltaArgs, reply.finalArgs)
			}
			if strings.Contains(reply.body, inventedAddress) {
				t.Errorf("an address the model introduced reached the client:\n%s", reply.body)
			}

			r := responseReceipt(t, p)
			if r.Governance.Mode != receipt.ModeFull {
				t.Errorf("mode = %q; everything in this reply was read", r.Governance.Mode)
			}
			if findingCount(r, "pii.email") == 0 || findingCount(r, "pci.card_number") == 0 {
				t.Errorf("the receipt's findings are %+v", r.Governance.Findings)
			}
		})
	}
}

// An event the relay has no reading for is forwarded, and the receipt
// signed on this machine says degraded and names it.
func TestALocalResponsesStreamWithAnUnknownEventIsDegradedAndNamed(t *testing.T) {
	proxyHome(t)
	upstream := localResponses(t, 8, map[string]any{"type": "response.audio.transcript.delta", "delta": "spoken words"}, nil)
	base, p := startProxy(t, upstream.URL, proxyOptions{})

	reply := callResponsesThroughProxy(t, base, "Look up the weather.")
	if !strings.Contains(reply.body, "spoken words") {
		t.Errorf("the event was dropped rather than forwarded:\n%s", reply.body)
	}
	r := responseReceipt(t, p)
	if r.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("mode = %q over an event nobody read; it must say degraded", r.Governance.Mode)
	}
	var named bool
	for _, comp := range r.Governance.Detector.Components {
		if comp.Name == "stream-content" && strings.Contains(comp.Detail, "audio_transcript_delta") {
			named = true
		}
	}
	if !named {
		t.Errorf("the receipt does not name what was not read: %+v", r.Governance.Detector.Components)
	}
}
