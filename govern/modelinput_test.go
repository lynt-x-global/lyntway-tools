package govern

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// What the model tier is sent for a reply, per provider shape, read whole
// and streamed. Live tests on 11 December 2026 found reply receipts
// degraded, "the analyzer did not answer in time", over replies a sentence
// long: the analyzer was being sent the whole provider envelope, a Gemini
// part's thoughtSignature included. These hold it to the text.

// recordingAnalyzer is a model tier that remembers what it was sent and
// finds every occurrence of one name in it, as a named-entity model does.
type recordingAnalyzer struct {
	inputs []string
	find   string
}

func (*recordingAnalyzer) Name() string           { return "recorder" }
func (*recordingAnalyzer) Health() receipt.Health { return receipt.HealthHealthy }
func (r *recordingAnalyzer) Analyze(_ context.Context, content []byte) ([]detect.Span, error) {
	r.inputs = append(r.inputs, string(content))
	var spans []detect.Span
	for from := 0; r.find != ""; {
		at := bytes.Index(content[from:], []byte(r.find))
		if at < 0 {
			break
		}
		start := from + at
		spans = append(spans, detect.Span{Class: detect.ClassPersonName, Start: start, End: start + len(r.find),
			Value: r.find, Confidence: detect.ConfidenceHigh})
		from = start + len(r.find)
	}
	return spans, nil
}

func (r *recordingAnalyzer) only(t *testing.T) string {
	t.Helper()
	if len(r.inputs) != 1 {
		t.Fatalf("the analyzer was called %d times, want once", len(r.inputs))
	}
	return r.inputs[0]
}

// A thoughtSignature as Gemini writes one: a few hundred characters of
// base64 on every part. Synthetic; the length is what matters.
var thoughtSignature = strings.Repeat("CiQBVLYpZ3k9Tq1rXo7e2s+4mW0aHn6Jc8uFd5bGzR/E", 7)[:300]

// encryptedContent is the Responses API's reasoning blob, Fernet-shaped.
var encryptedContent = "gAAAAAB" + strings.Repeat("o4xK2mZqT1vYc8RwLp3nHf6bJd0sUe9aGi5", 9)[:293]

// anthropicSignature is a thinking block's signature.
var anthropicSignature = "EqQBCgIYAhIM" + strings.Repeat("1gbcDa9GJwZA2b3hGgxBdjrkzLoky3dl1pkiMOYds", 8)[:288]

const (
	answer    = "Your refund to Priya Raman has been processed."
	reasoning = "The user wants a short refund confirmation."
	argValue  = "Hello Priya Raman, your refund is processed."
	argEmail  = "jane.doe@example.com"
)

// opaque is what no shape may send the model tier.
var opaque = []string{
	thoughtSignature, encryptedContent, anthropicSignature,
	"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq", "call_Xq3fJ0bW1sR7tY9uKpL2mN4c",
	"msg_01XFDUDYJgAACzvnptvVoYEL", "toolu_01A09q90qw90lq917835lq9x",
	"resp_68c1f0a2b3c4d5e6f70812345678901234567890abcdef12", "rs_68c1f0a2b3c4d5e6f708123456789012345678",
	"aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456",
}

// structure is what a document's braces and keys look like in any of the
// encodings it arrives in.
var structure = []string{`"to"`, `\"to\"`, `"body"`, `{"`, `\"`, `"role"`, `"text"`, `"content"`}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var toolArguments = mustJSON(map[string]any{"to": argEmail, "body": argValue})

// bufferedReplies are replies shaped as each provider sends one read whole,
// with a tool call in each so the document inside a string is exercised.
var bufferedReplies = map[string]string{
	"openai chat": mustJSON(map[string]any{
		"id": "chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq", "object": "chat.completion", "created": 1765400000,
		"model": "gpt-5.4-nano-2026-08-01", "system_fingerprint": "fp_44709d6fcb",
		"choices": []any{map[string]any{"index": 0, "finish_reason": "tool_calls", "logprobs": nil,
			"message": map[string]any{"role": "assistant", "content": answer, "refusal": nil, "annotations": []any{},
				"tool_calls": []any{map[string]any{"id": "call_Xq3fJ0bW1sR7tY9uKpL2mN4c", "type": "function",
					"function": map[string]any{"name": "send_email", "arguments": toolArguments}}}}}},
		"usage": map[string]any{"prompt_tokens": 31, "completion_tokens": 18, "total_tokens": 49},
		"prompt_filter_results": []any{map[string]any{"prompt_index": 0,
			"content_filter_results": map[string]any{"hate": map[string]any{"filtered": false, "severity": "safe"}}}},
	}),
	"responses": mustJSON(map[string]any{
		"id": "resp_68c1f0a2b3c4d5e6f70812345678901234567890abcdef12", "object": "response",
		"created_at": 1765400000, "status": "completed", "model": "gpt-5.4-nano",
		"output": []any{
			map[string]any{"id": "rs_68c1f0a2b3c4d5e6f708123456789012345678", "type": "reasoning",
				"encrypted_content": encryptedContent,
				"summary":           []any{map[string]any{"type": "summary_text", "text": reasoning}}},
			map[string]any{"id": "msg_01XFDUDYJgAACzvnptvVoYEL", "type": "message", "status": "completed", "role": "assistant",
				"content": []any{map[string]any{"type": "output_text", "text": answer, "annotations": []any{}}}},
			map[string]any{"id": "fc_68c1f0a2b3c4d5e6f7081234567890123456", "type": "function_call",
				"call_id": "call_Xq3fJ0bW1sR7tY9uKpL2mN4c", "name": "send_email", "arguments": toolArguments},
		},
		"usage": map[string]any{"input_tokens": 31, "output_tokens": 18},
	}),
	"anthropic": mustJSON(map[string]any{
		"id": "msg_01XFDUDYJgAACzvnptvVoYEL", "type": "message", "role": "assistant", "model": "claude-test",
		"content": []any{
			map[string]any{"type": "thinking", "thinking": reasoning, "signature": anthropicSignature},
			map[string]any{"type": "text", "text": answer},
			map[string]any{"type": "tool_use", "id": "toolu_01A09q90qw90lq917835lq9x", "name": "send_email",
				"input": map[string]any{"to": argEmail, "body": argValue}},
		},
		"stop_reason": "tool_use", "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 31, "output_tokens": 18},
	}),
	"gemini": mustJSON(map[string]any{
		"candidates": []any{map[string]any{
			"content": map[string]any{"role": "model", "parts": []any{
				map[string]any{"text": reasoning, "thought": true, "thoughtSignature": thoughtSignature},
				map[string]any{"text": answer, "thoughtSignature": thoughtSignature},
				map[string]any{"functionCall": map[string]any{"name": "send_email",
					"args": map[string]any{"to": argEmail, "body": argValue}}, "thoughtSignature": thoughtSignature},
			}},
			"finishReason": "STOP", "index": 0,
		}},
		"usageMetadata": map[string]any{"promptTokenCount": 31, "candidatesTokenCount": 18, "totalTokenCount": 89,
			"thoughtsTokenCount": 40, "promptTokensDetails": []any{map[string]any{"modality": "TEXT", "tokenCount": 31}}},
		"modelVersion": "gemini-3.5-flash-lite", "responseId": "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456",
	}),
}

// inspectReply is the response receipt's request, as the gateway makes it
// for a reply read whole.
func inspectReply(content []byte, model *ModelInput) Request {
	r := req("rcpt_reply", string(content), nil)
	r.Action.Direction = receipt.DirectionResponse
	r.Inspect = true
	r.Model = model
	return r
}

func assertModelInput(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("the model tier was not sent %q; it was sent:\n%s", w, got)
		}
	}
	for _, o := range opaque {
		if strings.Contains(got, o) {
			t.Errorf("the model tier was sent an opaque value %.40q…", o)
		}
	}
	for _, s := range structure {
		if strings.Contains(got, s) {
			t.Errorf("the model tier was sent JSON structure %s; it was sent:\n%s", s, got)
		}
	}
}

func TestTheModelTierReadsABufferedReplysTextAndNotItsEnvelope(t *testing.T) {
	for shape, body := range bufferedReplies {
		t.Run(shape, func(t *testing.T) {
			a := &recordingAnalyzer{find: "Priya Raman"}
			e, _ := analyzerEngine(t, a)
			res, err := e.Govern(inspectReply([]byte(body), ModelInputForJSON([]byte(body))))
			if err != nil {
				t.Fatal(err)
			}
			got := a.only(t)
			want := []string{answer, argValue, argEmail}
			if shape != "openai chat" {
				want = append(want, reasoning)
			}
			assertModelInput(t, got, want...)
			t.Logf("%-12s reply %5d bytes; model tier sent %4d bytes (was %d)", shape, len(body), len(got), len(body))

			// What the model found is on the receipt, at the bytes it is at.
			if res.Receipt.Governance.Mode != receipt.ModeFull {
				t.Errorf("mode = %s, want full: the model tier answered", res.Receipt.Governance.Mode)
			}
			if decisions(res.Findings)[string(detect.ClassPersonName)] == "" {
				t.Errorf("the model's finding is not on the receipt: %+v", res.Findings)
			}
		})
	}
}

// Before the change, for the record the report quotes: the whole envelope.
func TestWithoutAModelInputTheWholeContentIsSent(t *testing.T) {
	body := bufferedReplies["gemini"]
	a := &recordingAnalyzer{}
	e, _ := analyzerEngine(t, a)
	if _, err := e.Govern(inspectReply([]byte(body), nil)); err != nil {
		t.Fatal(err)
	}
	if a.only(t) != body {
		t.Error("with no ModelInput the model tier must read all of Content, as it always has")
	}
}

// The rules read what the model tier is not sent. A card and a cloud key
// carried inside fields the model never sees — an opaque token and a
// signature-shaped blob — are still found, deterministically.
func TestTheRulesStillReadWhatTheModelTierIsNotSent(t *testing.T) {
	const card = "4111-1111-1111-1111"
	const key = "AKIA" + "J3QX7F2MNB4KD9PL"
	signatureWithCard := card + "-" + strings.Repeat("Zq9x", 10)
	blobWithKey := strings.Repeat("CiQBVLYpZ3k9Tq1rXo7e", 8) + "+" + key + "+" + strings.Repeat("Tq1rXo7e2s", 8)
	body := mustJSON(map[string]any{
		"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{
			map[string]any{"text": "Done.", "thoughtSignature": signatureWithCard},
			map[string]any{"text": "Also done.", "thoughtSignature": blobWithKey},
		}}}},
	})
	if !isOpaqueToken([]byte(signatureWithCard)) || !isEncodedData([]byte(blobWithKey)) {
		t.Fatal("the fixture no longer exercises a field the model tier is not sent")
	}

	a := &recordingAnalyzer{}
	e, _ := analyzerEngine(t, a)
	res, err := e.Govern(inspectReply([]byte(body), ModelInputForJSON([]byte(body))))
	if err != nil {
		t.Fatal(err)
	}
	got := a.only(t)
	if strings.Contains(got, card) || strings.Contains(got, key) {
		t.Fatalf("the model tier was sent the opaque fields: %s", got)
	}
	found := decisions(res.Findings)
	if found[string(detect.ClassCreditCard)] == "" {
		t.Errorf("a card inside a thoughtSignature was not found by the rules: %+v", res.Findings)
	}
	if found[string(detect.ClassAWSAccessKey)] == "" {
		t.Errorf("an AWS key inside an encoded field was not found by the rules: %+v", res.Findings)
	}
	for _, f := range res.Receipt.Governance.Findings {
		if (f.Class == string(detect.ClassCreditCard) || f.Class == string(detect.ClassAWSAccessKey)) && f.Detector != "" {
			t.Errorf("%s was credited to %q; the rules found it", f.Class, f.Detector)
		}
	}
}

// A span the model reports is a span of Content, not of what it was sent:
// a request substituted on the model's word substitutes the right bytes
// and leaves a document that still parses.
func TestAModelFindingLandsOnTheBytesItWasFoundAt(t *testing.T) {
	body := mustJSON(map[string]any{"model": "gpt-5.4-nano", "messages": []any{
		map[string]any{"role": "system", "content": "You write refund notices."},
		map[string]any{"role": "user", "content": "Tell Priya Raman \"her\" refund\nis done."},
	}})
	a := &recordingAnalyzer{find: "Priya Raman"}
	e, _ := analyzerEngine(t, a)
	r := req("rcpt_req", body, testScope(t))
	r.Model = ModelInputForJSON([]byte(body))
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Content), "Priya Raman") {
		t.Fatalf("the name was not substituted: %s", res.Content)
	}
	var doc struct {
		Model    string `json:"model"`
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal(res.Content, &doc); err != nil {
		t.Fatalf("the governed request no longer parses: %v\n%s", err, res.Content)
	}
	if doc.Model != "gpt-5.4-nano" || doc.Messages[0].Content != "You write refund notices." ||
		!strings.HasPrefix(doc.Messages[1].Content, "Tell ") || !strings.HasSuffix(doc.Messages[1].Content, " \"her\" refund\nis done.") {
		t.Errorf("bytes other than the name changed: %s", res.Content)
	}
}

// The model tier is sent the user's sentence and not the envelope around
// it: the injection classifier scored "Draft one sentence … is processed."
// 0.004 on its own and 0.993 inside {"model":…,"messages":[…]}.
func TestTheModelTierReadsARequestsTextAndNotItsEnvelope(t *testing.T) {
	const prompt = "Draft one sentence to jane.doe@example.com saying their refund to card 4111 1111 1111 1111 is processed."
	bodies := map[string]string{
		"openai chat": mustJSON(map[string]any{"model": "gpt-5.4-nano", "messages": []any{
			map[string]any{"role": "user", "content": prompt}}}),
		"gemini": mustJSON(map[string]any{"contents": []any{
			map[string]any{"role": "user", "parts": []any{map[string]any{"text": prompt}}}}}),
	}
	for shape, body := range bodies {
		a := &recordingAnalyzer{}
		e, _ := analyzerEngine(t, a)
		r := req("rcpt_"+strings.ReplaceAll(shape, " ", "_"), body, testScope(t))
		r.Model = ModelInputForJSON([]byte(body))
		if _, err := e.Govern(r); err != nil {
			t.Fatal(err)
		}
		got := a.only(t)
		if !strings.Contains(got, prompt) {
			t.Errorf("%s: the prompt was not sent: %q", shape, got)
		}
		for _, s := range []string{`"messages"`, `"contents"`, `"role"`, `{"`, `"parts"`} {
			if strings.Contains(got, s) {
				t.Errorf("%s: the envelope reached the model tier: %q", shape, got)
			}
		}
	}
}

// Streamed, through the lanes a caller builds, then governed for the
// receipt as the gateway and the proxy do.
func TestTheModelTierReadsAStreamsTextAndNotItsToolCallStructure(t *testing.T) {
	escapedArgs := func(from, to int) string {
		b, _ := json.Marshal(toolArguments[from:to])
		return string(b[1 : len(b)-1])
	}
	half := len(toolArguments) / 2
	streams := map[string][]string{
		"openai chat": {
			`{"id":"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq","object":"chat.completion.chunk","model":"gpt-5.4-nano","choices":[{"index":0,"delta":{"role":"assistant","content":"Your refund to Priya "}}]}`,
			`{"id":"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq","object":"chat.completion.chunk","model":"gpt-5.4-nano","choices":[{"index":0,"delta":{"content":"Raman has been processed."}}]}`,
			`{"id":"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq","object":"chat.completion.chunk","model":"gpt-5.4-nano","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_Xq3fJ0bW1sR7tY9uKpL2mN4c","type":"function","function":{"name":"send_email","arguments":"` + escapedArgs(0, half) + `"}}]}}]}`,
			`{"id":"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq","object":"chat.completion.chunk","model":"gpt-5.4-nano","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"` + escapedArgs(half, len(toolArguments)) + `"}}]}}]}`,
			`{"id":"chatcmpl-B9MHDbslfuzidS2pJnYLKgPnpbcPq","object":"chat.completion.chunk","model":"gpt-5.4-nano","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		},
		"anthropic": {
			`{"type":"message_start","message":{"id":"msg_01XFDUDYJgAACzvnptvVoYEL","type":"message","role":"assistant","model":"claude-test","content":[]}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"` + reasoning + `"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"` + anthropicSignature + `"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"` + answer + `"}}`,
			`{"type":"content_block_stop","index":1}`,
			`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_01A09q90qw90lq917835lq9x","name":"send_email","input":{}}}`,
			`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"` + escapedArgs(0, half) + `"}}`,
			`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"` + escapedArgs(half, len(toolArguments)) + `"}}`,
			`{"type":"content_block_stop","index":2}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":18}}`,
			`{"type":"message_stop"}`,
		},
		"responses": {
			`{"type":"response.created","sequence_number":0,"response":{"id":"resp_68c1f0a2b3c4d5e6f70812345678901234567890abcdef12","object":"response","status":"in_progress","model":"gpt-5.4-nano","output":[]}}`,
			`{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_01XFDUDYJgAACzvnptvVoYEL","type":"message","status":"in_progress","role":"assistant","content":[]}}`,
			`{"type":"response.output_text.delta","sequence_number":2,"item_id":"msg_01XFDUDYJgAACzvnptvVoYEL","output_index":0,"content_index":0,"delta":"` + answer + `"}`,
			`{"type":"response.output_text.done","sequence_number":3,"item_id":"msg_01XFDUDYJgAACzvnptvVoYEL","output_index":0,"content_index":0,"text":"` + answer + `"}`,
			`{"type":"response.output_item.added","sequence_number":4,"output_index":1,"item":{"id":"fc_68c1f0a2b3c4d5e6f7081234567890123456","type":"function_call","call_id":"call_Xq3fJ0bW1sR7tY9uKpL2mN4c","name":"send_email","arguments":""}}`,
			`{"type":"response.function_call_arguments.delta","sequence_number":5,"item_id":"fc_68c1f0a2b3c4d5e6f7081234567890123456","output_index":1,"delta":"` + escapedArgs(0, len(toolArguments)) + `"}`,
			`{"type":"response.function_call_arguments.done","sequence_number":6,"item_id":"fc_68c1f0a2b3c4d5e6f7081234567890123456","output_index":1,"arguments":"` + escapedArgs(0, len(toolArguments)) + `"}`,
		},
	}
	for shape, events := range streams {
		t.Run(shape, func(t *testing.T) {
			a := &recordingAnalyzer{find: "Priya Raman"}
			e, _ := analyzerEngine(t, a)
			relay := laneRelayFor(e, replyScope(t))
			runLanes(t, relay, events...)
			content := relay.Released()
			if _, err := e.Govern(inspectReply(content, relay.ModelInput())); err != nil {
				t.Fatal(err)
			}
			got := a.only(t)
			// Not the address: a stream substitutes what the model
			// introduced, so the arguments carry its substitute.
			want := []string{answer, argValue}
			if shape == "anthropic" {
				want = append(want, reasoning)
			}
			assertModelInput(t, got, want...)
			t.Logf("%-12s streamed: lanes released %d bytes; model tier sent %d bytes", shape, len(content), len(got))
		})
	}
}

// Gemini's stream relay lives in httpapi and keeps its own governors: a
// text lane per part kind, and a function call governed as a document by
// GovernDocument. The input is built from the governors the same way.
func TestTheModelTierReadsAGeminiStreamsTextAndNotItsFunctionCallStructure(t *testing.T) {
	a := &recordingAnalyzer{}
	e, _ := analyzerEngine(t, a)
	scope := replyScope(t)
	text := e.NewRestoringStreamGovernor(scope, WithTextContext(TextPlain))
	if _, err := text.Write([]byte(answer)); err != nil {
		t.Fatal(err)
	}
	if _, err := text.Close(); err != nil {
		t.Fatal(err)
	}
	call := e.NewRestoringStreamGovernor(scope, WithTextContext(TextJSON))
	if _, _, err := GovernDocument(call, map[string]any{"to": argEmail, "body": argValue}); err != nil {
		t.Fatal(err)
	}
	governors := []*StreamGovernor{text, call}
	var content []byte
	for _, g := range governors {
		content = append(content, g.Released()...)
	}
	if _, err := e.Govern(inspectReply(content, ModelInputForStream(governors))); err != nil {
		t.Fatal(err)
	}
	assertModelInput(t, a.only(t), answer, argValue)
}

// A model tier that did not answer still makes the receipt degraded when
// it was given only the text: narrowing what it reads changes nothing
// about what a failure says.
func TestANarrowedModelInputThatTimesOutIsStillDegraded(t *testing.T) {
	a := &fakeAnalyzer{name: "slow", health: receipt.HealthHealthy, err: context.DeadlineExceeded}
	e, _ := analyzerEngine(t, a)
	body := bufferedReplies["gemini"]
	res, err := e.Govern(inspectReply([]byte(body), ModelInputForJSON([]byte(body))))
	if err != nil {
		t.Fatal(err)
	}
	if res.Receipt.Governance.Mode != receipt.ModeDegraded {
		t.Errorf("mode = %s, want degraded", res.Receipt.Governance.Mode)
	}
}

func TestModelInputEdges(t *testing.T) {
	if ModelInputForJSON([]byte("not json, just a sentence")) != nil {
		t.Error("text that is not JSON must leave the model tier reading all of it")
	}
	in := ModelInputForJSON([]byte(`{"a":"café 😀 \"q\" \n end","b":123,"c":"ok"}`))
	text, pieces := in.text([]byte(`{"a":"café 😀 \"q\" \n end","b":123,"c":"ok"}`))
	if string(text) != `café 😀 \"q\" \n end`+modelSeparator+`ok` || len(pieces) != 2 {
		t.Errorf("text = %q", text)
	}
	// A document inside a string, with escapes inside its values.
	doc := mustJSON(map[string]any{"arguments": mustJSON(map[string]any{"note": "say \"hi\"\nPriya", "n": 2})})
	in = ModelInputForJSON([]byte(doc))
	text, _ = in.text([]byte(doc))
	if string(text) != `say \\\"hi\\\"\\nPriya` {
		t.Errorf("a nested value was sent as %q", text)
	}
	// Across a separator is two strings, not one name.
	_, pieces = (&ModelInput{Ranges: []TextRange{{0, 5}, {10, 15}}}).text([]byte("Priya.....Raman"))
	if _, _, ok := toContent(3, 10, pieces); ok {
		t.Error("a span across the separator was kept")
	}
	if s, e, ok := toContent(7, 12, pieces); !ok || s != 10 || e != 15 {
		t.Errorf("a span in the second piece mapped to %d..%d", s, e)
	}
	// Out of order, overlapping and out of range are dropped.
	text, _ = (&ModelInput{Ranges: []TextRange{{4, 6}, {2, 5}, {6, 99}, {7, 8}}}).text([]byte("abcdefgh"))
	if string(text) != "ef"+modelSeparator+"h" {
		t.Errorf("text = %q", text)
	}
	for _, s := range []string{"Priya Raman", "MED-4421-98", "https://example.com/a1b2c3d4e5f6g7h8i9j0k1", "Donaudampfschifffahrtsgesellschaft"} {
		if isOpaqueToken([]byte(s)) {
			t.Errorf("%q was taken for an identifier", s)
		}
	}
}
