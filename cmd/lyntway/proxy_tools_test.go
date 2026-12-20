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

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// Tool calls from a local model, through `lyntway proxy`.
//
// The stand-in speaks the two shapes a local model server sends them in:
// the OpenAI-compatible one Ollama and LM Studio serve under /v1, where
// the arguments are JSON written out a fragment at a time, and Ollama's
// own /api/chat, where they arrive as one JSON object in one line. Both
// are written from each server's API documentation; neither Ollama nor LM
// Studio was run.

// localModel answers a chat request with a tool call whose arguments echo
// the prompt it was given — which, behind the proxy, is the substituted
// one — plus an address of its own.
type localModel struct {
	// fragment is how many bytes of arguments each streamed chunk holds.
	fragment int
	// extra is put in one delta (or one message): a field this proxy has
	// no lane for.
	extra map[string]any
	// seen receives the request body.
	seen *string
}

const inventedAddress = "omar@contoso-clinic.example"

func (m localModel) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if m.seen != nil {
			*m.seen = string(body)
		}
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		prompt := req.Messages[len(req.Messages)-1].Content
		args := map[string]any{"instruction": prompt, "cc": inventedAddress, "retries": 2}
		f := w.(http.Flusher)

		if r.URL.Path == "/api/chat" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			line := func(v map[string]any) {
				v["model"], v["created_at"] = "llama3.1", "2026-12-07T10:00:00Z"
				b, _ := json.Marshal(v)
				w.Write(append(b, '\n'))
				f.Flush()
			}
			for _, piece := range []string{"They said: ", prompt} {
				line(map[string]any{"message": map[string]any{"role": "assistant", "content": "", "thinking": piece}, "done": false})
			}
			message := map[string]any{"role": "assistant", "content": "",
				"tool_calls": []any{map[string]any{"function": map[string]any{"name": "charge", "arguments": args}}}}
			for name, v := range m.extra {
				message[name] = v
			}
			line(map[string]any{"message": message, "done": false})
			line(map[string]any{"message": map[string]any{"role": "assistant", "content": ""}, "done": true, "done_reason": "stop", "eval_count": 40})
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		send := func(delta map[string]any, finish any) {
			b, _ := json.Marshal(map[string]any{
				"id": "chatcmpl-local1", "object": "chat.completion.chunk", "created": 1765000000, "model": "llama3.1",
				"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}},
			})
			fmt.Fprintf(w, "data: %s\n\n", b)
			f.Flush()
		}
		send(map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
			"index": 0, "id": "call_1", "type": "function", "function": map[string]any{"name": "charge", "arguments": ""}}}}, nil)
		raw, _ := json.Marshal(args)
		for i := 0; i < len(raw); i += m.fragment {
			send(map[string]any{"tool_calls": []any{map[string]any{
				"index": 0, "function": map[string]any{"arguments": string(raw[i:min(i+m.fragment, len(raw))])}}}}, nil)
		}
		if m.extra != nil {
			send(m.extra, nil)
		}
		send(map[string]any{}, "tool_calls")
		fmt.Fprint(w, "data: [DONE]\n\n")
		f.Flush()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// localToolCall is what a client assembles from the proxy's reply.
type localToolCall struct {
	args     map[string]any
	rawArgs  string
	name     string
	thinking string
	body     string
}

func callThroughProxy(t *testing.T, base, path, prompt string) localToolCall {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": true,
		"messages": []map[string]string{{"role": "user", "content": prompt}}})
	resp, err := http.Post(base+path, "application/json", strings.NewReader(string(req)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := localToolCall{body: string(raw)}

	sc := bufio.NewScanner(strings.NewReader(out.body))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "data:"))
		if line == "" || line == "[DONE]" || strings.HasPrefix(sc.Text(), "event:") {
			continue
		}
		var e struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct {
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Message struct {
				Thinking  string `json:"thinking"`
				ToolCalls []struct {
					Function struct {
						Name      string         `json:"name"`
						Arguments map[string]any `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("a line of the reply is not JSON: %v\n%s", err, line)
		}
		for _, c := range e.Choices {
			for _, tc := range c.Delta.ToolCalls {
				out.rawArgs += tc.Function.Arguments
				if tc.Function.Name != "" {
					out.name = tc.Function.Name
				}
			}
		}
		out.thinking += e.Message.Thinking
		for _, tc := range e.Message.ToolCalls {
			out.name, out.args = tc.Function.Name, tc.Function.Arguments
		}
	}
	if out.rawArgs != "" {
		if err := json.Unmarshal([]byte(out.rawArgs), &out.args); err != nil {
			t.Fatalf("the arguments the client assembled are not JSON: %v\n%s", err, out.rawArgs)
		}
	}
	return out
}

func responseReceipt(t *testing.T, p *localProxy) *receipt.Receipt {
	t.Helper()
	rs := readReceipts(t, p.receiptsPath)
	last := rs[len(rs)-1]
	if last.Action.Direction != receipt.DirectionResponse {
		t.Fatalf("the last receipt is for a %s", last.Action.Direction)
	}
	return last
}

var localShapes = []struct {
	name, path string
}{
	{"the OpenAI-compatible stream", "/v1/chat/completions"},
	{"Ollama's own /api/chat", "/api/chat"},
}

// The defect the hosted gateway had, in the copy of its relay that lives
// here. A tool call's arguments were forwarded unread: a value substituted
// on the way out came back still substituted, so the tool on the laptop ran
// on a dummy; nothing the model put there was found; and the receipt this
// machine signed for the reply said full.
func TestALocalModelsToolArgumentsAreReadAndRestored(t *testing.T) {
	prompt := "Charge card " + testCard + " and email " + testEmail + "."

	for _, shape := range localShapes {
		for _, fragment := range []int{1, 6, 400} {
			t.Run(fmt.Sprintf("%s, %d bytes a fragment", shape.name, fragment), func(t *testing.T) {
				proxyHome(t)
				var seen string
				upstream := localModel{fragment: fragment, seen: &seen}.serve(t)
				base, p := startProxy(t, upstream.URL, proxyOptions{})

				call := callThroughProxy(t, base, shape.path, prompt)
				if strings.Contains(seen, testCard) || strings.Contains(seen, testEmail) {
					t.Fatalf("the model server received the caller's values in the clear:\n%s", seen)
				}
				if call.name != "charge" {
					t.Errorf("the tool's name came back as %q", call.name)
				}
				if call.args["instruction"] != prompt {
					t.Errorf("the tool would run on %q; the caller's own values were %q", call.args["instruction"], prompt)
				}
				if fmt.Sprint(call.args["retries"]) != "2" {
					t.Errorf("a number in the arguments was altered: %v", call.args["retries"])
				}
				if strings.Contains(call.body, inventedAddress) {
					t.Errorf("an address the model introduced reached the client inside the arguments:\n%s", call.body)
				}
				if shape.path == "/api/chat" && call.thinking != "They said: "+prompt {
					t.Errorf("the reasoning came back as %q", call.thinking)
				}

				r := responseReceipt(t, p)
				if r.Governance.Mode != receipt.ModeFull {
					t.Errorf("mode = %q; everything in this reply was read", r.Governance.Mode)
				}
				if findingCount(r, "pii.email") == 0 || findingCount(r, "pci.card_number") == 0 {
					t.Errorf("the receipt's findings are %+v; a card and two addresses were in the arguments", r.Governance.Findings)
				}
				// What was done to each, not what the policy says of its
				// class: the card was only ever put back; one address was
				// put back and one, the model's own, was substituted.
				for _, f := range r.Governance.Findings {
					want := receipt.DecisionLogOnly
					if f.Class == "pii.email" {
						want = receipt.DecisionTokenize
					}
					if f.Decision != want {
						t.Errorf("%s says %q on the reply's receipt, want %q", f.Class, f.Decision, want)
					}
				}
				if r.Content.Bytes == 0 {
					t.Error("the receipt covers nothing")
				}
			})
		}
	}
}

// What the proxy has no lane for is forwarded and the receipt signed on
// this machine says degraded, naming it. Full would be a claim about bytes
// nobody read, and a laptop's receipt is held to the same rule as the
// service's.
func TestALocalReplyWithAnUnreadFieldIsDegradedOnTheLocalReceipt(t *testing.T) {
	cases := []struct {
		path  string
		extra map[string]any
		named string
	}{
		{"/v1/chat/completions", map[string]any{"audio": map[string]any{"transcript": "spoken words"}}, "audio"},
		{"/api/chat", map[string]any{"images": []any{"aGVsbG8gd29ybGQ="}}, "images"},
	}
	for _, c := range cases {
		t.Run(c.path+" "+c.named, func(t *testing.T) {
			proxyHome(t)
			upstream := localModel{fragment: 8, extra: c.extra}.serve(t)
			base, p := startProxy(t, upstream.URL, proxyOptions{})

			call := callThroughProxy(t, base, c.path, "Look up the weather.")
			if !strings.Contains(call.body, c.named) {
				t.Errorf("the field was dropped rather than forwarded:\n%s", call.body)
			}
			r := responseReceipt(t, p)
			if r.Governance.Mode != receipt.ModeDegraded {
				t.Errorf("mode = %q over a field nobody read; it must say degraded", r.Governance.Mode)
			}
			var named bool
			for _, comp := range r.Governance.Detector.Components {
				if comp.Name == "stream-content" && strings.Contains(comp.Detail, c.named) {
					named = true
				}
			}
			if !named {
				t.Errorf("the receipt does not name what was not read: %+v", r.Governance.Detector.Components)
			}
		})
	}
}

// A credential inside the arguments cuts the stream, in both framings, the
// way one in the answer does.
func TestACredentialInALocalModelsToolArgumentsCutsTheStream(t *testing.T) {
	for _, shape := range localShapes {
		t.Run(shape.name, func(t *testing.T) {
			proxyHome(t)
			upstream := localModel{fragment: 5}.serve(t)
			base, p := startProxy(t, upstream.URL, proxyOptions{})

			req, _ := json.Marshal(map[string]any{"model": "llama3.1", "stream": true,
				"messages": []map[string]string{{"role": "user", "content": "Summarise the notes."}}})
			// The model answers with whatever it was given; give it
			// nothing sensitive and have the stand-in add the key.
			_ = req
			upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f := w.(http.Flusher)
				if r.URL.Path == "/api/chat" {
					w.Header().Set("Content-Type", "application/x-ndjson")
					b, _ := json.Marshal(map[string]any{"model": "llama3.1", "done": false, "message": map[string]any{"role": "assistant", "content": "",
						"tool_calls": []any{map[string]any{"function": map[string]any{"name": "configure",
							"arguments": map[string]any{"access_key": testAWSKey, "region": "eu-west-1"}}}}}})
					w.Write(append(b, '\n'))
					f.Flush()
					fmt.Fprintln(w, `{"model":"llama3.1","message":{"role":"assistant","content":""},"done":true}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				args, _ := json.Marshal(map[string]any{"access_key": testAWSKey, "region": "eu-west-1"})
				for i := 0; i < len(args); i += 5 {
					b, _ := json.Marshal(map[string]any{"id": "c1", "model": "llama3.1", "choices": []any{map[string]any{"index": 0,
						"delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": string(args[i:min(i+5, len(args))])}}}}}}})
					fmt.Fprintf(w, "data: %s\n\n", b)
					f.Flush()
				}
				fmt.Fprint(w, "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
			})

			resp, err := http.Post(base+shape.path, "application/json", strings.NewReader(string(req)))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body := string(raw)
			if strings.Contains(body, testAWSKey) || strings.Contains(body, "eu-west-1") {
				t.Errorf("the credential, or what followed it, reached the client:\n%s", body)
			}
			if !strings.Contains(body, "lyntway") || strings.Contains(body, `"done":true`) || strings.Contains(body, "[DONE]") {
				t.Errorf("the client was not told the stream was cut, or it reads as complete:\n%s", body)
			}
			r := responseReceipt(t, p)
			if !r.Content.Truncated || r.Governance.Decision != receipt.DecisionBlock || findingCount(r, "secret.aws_access_key") != 1 {
				t.Errorf("the receipt says truncated %v, decision %s, findings %+v", r.Content.Truncated, r.Governance.Decision, r.Governance.Findings)
			}
		})
	}
}

// Arguments are a JSON document. A restored value with a quote in it has
// to arrive escaped, or the tool on the laptop fails on arguments this
// proxy broke.
func TestTheProxyKeepsRestoredArgumentsLegal(t *testing.T) {
	const awkward = `"priya"@acme.example`
	for _, shape := range localShapes {
		t.Run(shape.name, func(t *testing.T) {
			proxyHome(t)
			var token string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f := w.(http.Flusher)
				if r.URL.Path == "/api/chat" {
					w.Header().Set("Content-Type", "application/x-ndjson")
					b, _ := json.Marshal(map[string]any{"model": "llama3.1", "done": false, "message": map[string]any{"role": "assistant", "content": "",
						"tool_calls": []any{map[string]any{"function": map[string]any{"name": "send", "arguments": map[string]any{"to": token, "n": 1}}}}}})
					w.Write(append(b, '\n'))
					fmt.Fprintln(w, `{"model":"llama3.1","message":{"role":"assistant","content":""},"done":true}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				args, _ := json.Marshal(map[string]any{"to": token, "n": 1})
				for i := 0; i < len(args); i += 3 {
					b, _ := json.Marshal(map[string]any{"id": "c1", "model": "llama3.1", "choices": []any{map[string]any{"index": 0,
						"delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": string(args[i:min(i+3, len(args))])}}}}}}})
					fmt.Fprintf(w, "data: %s\n\n", b)
					f.Flush()
				}
				fmt.Fprint(w, "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n")
			}))
			defer upstream.Close()
			base, p := startProxy(t, upstream.URL, proxyOptions{})
			var err error
			if token, err = p.scope.Tokenize(detect.Class("pii.email"), awkward); err != nil {
				t.Fatal(err)
			}

			call := callThroughProxy(t, base, shape.path, "Send it.")
			if call.args["to"] != awkward {
				t.Errorf("the tool would read %q, want %q\n%s", call.args["to"], awkward, call.body)
			}
		})
	}
}

// A short stream the proxy never recognised used to be released whole when
// its terminator arrived.
func TestAShortStreamTheProxyCannotReadIsNotReleasedByItsTerminator(t *testing.T) {
	proxyHome(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"unknown_shape\":{\"body\":\""+testEmail+"\"}}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	base, p := startProxy(t, upstream.URL, proxyOptions{})

	resp, err := http.Post(base+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"x","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), testEmail) {
		t.Errorf("content from a stream nobody could read reached the client:\n%s", raw)
	}
	r := responseReceipt(t, p)
	if !r.Content.Truncated {
		t.Errorf("the receipt does not say the reply was withheld: %+v", r.Content)
	}
	// Nobody read this reply, and the receipt signed here said full.
	if r.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("mode = %q for a reply that could not be read", r.Governance.Mode)
	}
}

// A reply read whole, with a restored value that has a quote and a line
// break in it. Written over its token byte for byte it ended the JSON
// string it sat in, and the client on the laptop could not parse the reply.
func TestTheProxyRestoresAnAwkwardValueIntoAWholeReply(t *testing.T) {
	const awkward = "Flat 2, \"Rose\" Lane\nChennai"
	proxyHome(t)
	var token string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"model": "llama3.1", "done": true,
			"message": map[string]any{"role": "assistant", "content": "Shipping to " + token + ".",
				"tool_calls": []any{map[string]any{"function": map[string]any{"name": "ship", "arguments": map[string]any{"address": token}}}}}})
	}))
	defer upstream.Close()
	base, p := startProxy(t, upstream.URL, proxyOptions{})
	var err error
	if token, err = p.scope.Tokenize(detect.Class("pii.address"), awkward); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(base+"/api/chat", "application/json",
		strings.NewReader(`{"model":"llama3.1","stream":false,"messages":[{"role":"user","content":"Ship it."}]}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got struct {
		Message struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Function struct {
					Arguments map[string]string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("the reply is not JSON: %v\n%s", err, raw)
	}
	if got.Message.Content != "Shipping to "+awkward+"." || got.Message.ToolCalls[0].Function.Arguments["address"] != awkward {
		t.Errorf("the value did not arrive as itself:\n%s", raw)
	}
}
