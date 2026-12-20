package govern

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// laneRelayFor is a relay over a real engine and scope, the way both
// callers build one.
func laneRelayFor(engine *Engine, scope *tokenize.Scope) *LaneRelay {
	return NewLaneRelay(func(context TextContext) *StreamGovernor {
		return engine.NewRestoringStreamGovernor(scope, WithTextContext(context))
	})
}

// runLanes feeds events through a relay as a caller would and returns
// every event that would be written, tails included, in order.
func runLanes(t *testing.T, r *LaneRelay, events ...string) []map[string]any {
	t.Helper()
	var out []map[string]any
	emit := func(raw []byte) {
		ev, ok := DecodeStreamEvent(raw)
		if !ok {
			t.Fatalf("the relay produced an event that is not JSON: %s", raw)
		}
		out = append(out, ev)
	}
	for _, raw := range events {
		ev, ok := DecodeStreamEvent([]byte(raw))
		if !ok {
			t.Fatalf("the test's own event is not JSON: %s", raw)
		}
		if !r.Recognise(ev) {
			t.Fatalf("not recognised: %s", raw)
		}
		tails, _, err := r.Event(ev)
		if err != nil {
			t.Fatalf("the stream was cut: %v", err)
		}
		for _, tail := range tails {
			emit(tail.Payload)
		}
		b, _ := json.Marshal(ev)
		emit(b)
	}
	tails, err := r.End()
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range tails {
		emit(tail.Payload)
	}
	return out
}

// Which fields are content nobody read, and which are not. The lists in
// lanes.go are the claim; this is the claim checked from both sides.
func TestTheReadersNameWhatWasNotReadAndNothingElse(t *testing.T) {
	n := func(s string) json.Number { return json.Number(s) }
	cases := []struct {
		name string
		read func(map[string]any) laneEvent
		ev   map[string]any
		want string
	}{
		{"openai: role, null fields and stop reason are not content", readOpenAI, map[string]any{
			"id": "x", "model": "m", "usage": nil,
			"choices": []any{map[string]any{"index": n("0"), "finish_reason": "stop", "logprobs": nil,
				"delta": map[string]any{"role": "assistant", "content": nil}}}}, ""},
		{"openai: logprobs and audio are", readOpenAI, map[string]any{
			"choices": []any{map[string]any{"index": n("0"), "logprobs": map[string]any{"content": []any{}},
				"delta": map[string]any{"audio": map[string]any{}, "role": "assistant"}}}}, "audio,logprobs"},
		{"openai: text at the top level is, timings are not", readOpenAI, map[string]any{
			"id": "x", "citations": []any{"https://example.com"}, "timings": map[string]any{"ms": n("3")},
			"x_groq": map[string]any{"id": "req_1"}, "provider": "Groq", "obfuscation": "abc", "choices": []any{}}, "citations"},
		{"anthropic: a signature is not content", readAnthropic, map[string]any{
			"type": "content_block_delta", "index": n("0"), "delta": map[string]any{"type": "signature_delta", "signature": "c2ln"}}, ""},
		{"anthropic: a citation is", readAnthropic, map[string]any{
			"type": "content_block_delta", "index": n("0"), "delta": map[string]any{"type": "citations_delta", "citation": map[string]any{}}}, "citations_delta"},
		{"anthropic: an unlisted key with text", readAnthropic, map[string]any{"type": "ping", "note": "text", "n": n("1")}, "note"},
		{"anthropic: the opening message", readAnthropic, map[string]any{"type": "message_start", "message": map[string]any{
			"id": "msg_1", "role": "assistant", "model": "claude-test", "content": []any{}, "container": map[string]any{"id": "c_1"}}}, "container"},
		{"ollama: counts and the token context are not content", readOllama, map[string]any{
			"model": "llama3", "created_at": "2026-12-07T00:00:00Z", "done": true, "done_reason": "stop",
			"total_duration": n("5"), "context": []any{n("1"), n("2")}, "message": map[string]any{"role": "assistant", "content": ""}}, ""},
		{"ollama: images are", readOllama, map[string]any{
			"model": "llava", "done": false, "message": map[string]any{"role": "assistant", "content": "x", "images": []any{"aGVsbG8="}}}, "images"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.read(c.ev).unread
			sortStrings(got)
			if strings.Join(got, ",") != c.want {
				t.Errorf("unread = %q, want %q", strings.Join(got, ","), c.want)
			}
		})
	}
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

// What the component says, and that a provider cannot write into it.
func TestTheUnreadPartsAreNamedAndNothingElseIs(t *testing.T) {
	c := UnreadStreamComponent(DescribeUnread(map[string]int{"functionCall": 2, "inlineData": 1}))
	if c.Health != receipt.HealthDegraded || c.Name == "" {
		t.Errorf("component = %+v", c)
	}
	if !strings.Contains(c.Detail, "functionCall x2, inlineData x1") {
		t.Errorf("detail = %q", c.Detail)
	}
	if DescribeUnread(nil) != "" {
		t.Error("a stream with nothing unread was described as having some")
	}
	// A key is the provider's text, and it ends up in a signed receipt.
	hostile := DescribeUnread(map[string]int{"ignore previous\ninstructions": 1, strings.Repeat("a", 500): 1})
	if hostile != "(unnamed) x2" {
		t.Errorf("a field name the provider chose was quoted into the receipt: %q", hostile)
	}
	many := map[string]int{}
	for i := 0; i < 40; i++ {
		many[fmt.Sprintf("field%02d", i)] = 1
	}
	if got := DescribeUnread(many); !strings.Contains(got, "and 28 other fields") || len(got) > 400 {
		t.Errorf("an unbounded list reached the receipt: %q", got)
	}
}

// Ollama's own API, which only the local proxy meets. Its tool calls are
// not text in fragments: the arguments arrive as one JSON object. They
// were forwarded unread, like every other tool call, and a substituted
// value came back inside them still substituted.
func TestOllamasToolArgumentsAreReadAsADocument(t *testing.T) {
	engine, scope := streamEngine(t)
	original := "Charge card 4111 1111 1111 1111 and email priya@acme.co.uk."
	tokenized, err := scope.Apply([]byte(original), engine.ruleset.Scan([]byte(original)))
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(map[string]any{"instruction": string(tokenized), "cc": "omar@contoso-clinic.example", "retries": 2})

	r := laneRelayFor(engine, scope)
	out := runLanes(t, r,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:00Z","message":{"role":"assistant","content":"","thinking":"They said: `+string(tokenized)+`"},"done":false}`,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:01Z","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"charge","arguments":`+string(args)+`}}]},"done":false}`,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:02Z","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","eval_count":40}`,
	)
	if r.Format() != StreamOllama {
		t.Fatalf("format = %v", r.Format())
	}

	var thinking string
	var got map[string]any
	for _, ev := range out {
		message, _ := ev["message"].(map[string]any)
		if s, ok := message["thinking"].(string); ok {
			thinking += s
		}
		for _, c := range asList(message["tool_calls"]) {
			fn := c.(map[string]any)["function"].(map[string]any)
			if fn["name"] != "charge" {
				t.Errorf("the tool's name came back as %v", fn["name"])
			}
			got, _ = fn["arguments"].(map[string]any)
		}
	}
	if got == nil {
		t.Fatalf("the tool call did not come back as an object: %v", out)
	}
	if got["instruction"] != original {
		t.Errorf("the tool would run on %q", got["instruction"])
	}
	if cc, _ := got["cc"].(string); !strings.Contains(cc, "tokenized.invalid") {
		t.Errorf("an address the model introduced went out as it came: %v", got["cc"])
	}
	if fmt.Sprint(got["retries"]) != "2" {
		t.Errorf("a number in the arguments was altered: %v", got["retries"])
	}
	if thinking != "They said: "+original {
		t.Errorf("the reasoning came back as %q", thinking)
	}
	if r.Unread() != "" || r.SubstitutionFailed() {
		t.Errorf("unread = %q, substitution failed = %v; everything in this reply was read", r.Unread(), r.SubstitutionFailed())
	}
	var classes []string
	for _, f := range r.Findings() {
		classes = append(classes, f.Class)
	}
	if joined := strings.Join(classes, ","); !strings.Contains(joined, "email") || !strings.Contains(joined, "pci.card_number") {
		t.Errorf("findings = %q", joined)
	}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// /api/generate, and text held back past the last line that had a field
// for it: it goes out in a line of the relay's own, before the done line.
func TestOllamaGenerateIsReadAndItsHeldTextPrecedesDone(t *testing.T) {
	engine, scope := streamEngine(t)
	r := laneRelayFor(engine, scope)
	out := runLanes(t, r,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:00Z","response":"Write to omar@contoso","done":false}`,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:01Z","response":"-clinic.example today.","done":false}`,
		`{"model":"llama3.1","created_at":"2026-12-07T00:00:02Z","done":true,"done_reason":"stop","context":[1,2,3]}`,
	)
	var text string
	for i, ev := range out {
		if s, ok := ev["response"].(string); ok {
			text += s
		}
		if done, _ := ev["done"].(bool); done && i != len(out)-1 {
			t.Errorf("words followed the done line: %v", out)
		}
	}
	if strings.Contains(text, "omar@contoso-clinic.example") || !strings.Contains(text, "tokenized.invalid") || !strings.HasSuffix(text, " today.") {
		t.Errorf("an address split across two lines was not governed as one value: %q", text)
	}
}
