package guardrail

import (
	"encoding/json"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// A reply must be signed as a reply. A receipt that called the model's
// answer a request would describe a different event from the one that
// happened.
func TestAPortkeyReplyIsAReply(t *testing.T) {
	for in, want := range map[string]receipt.Direction{
		`{"eventType":"afterRequestHook"}`:  receipt.DirectionResponse,
		`{"eventType":"beforeRequestHook"}`: receipt.DirectionRequest,
		`{"text":"flat"}`:                   receipt.DirectionRequest,
	} {
		var r WebhookRequest
		if err := json.Unmarshal([]byte(in), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.Direction(); got != want {
			t.Errorf("%s: direction %q, want %q", in, got, want)
		}
	}
}

// The text field is the fallback, used only when the body yields nothing.
func TestPortkeyTextIsTheFallback(t *testing.T) {
	var r WebhookRequest
	_ = json.Unmarshal([]byte(`{"request":{"json":{"unknown":1},"text":"only this"},"eventType":"beforeRequestHook"}`), &r)
	if got := r.Content(); got != "only this" {
		t.Errorf("content = %q", got)
	}
}

// A reply finds its request's exchange by the request's texts, as sent to
// us or as we sent them on. That only works if a body we changed, read
// again, yields exactly the texts we put in it, in the same order —
// content parts and tool-call arguments included.
func TestAPortkeyBodyReadsBackAsTheTextsWrittenIntoIt(t *testing.T) {
	in := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url"},{"type":"text","text":"b"}]},` +
		`{"role":"assistant","content":null,"tool_calls":[{"function":{"name":"f","arguments":"{\"x\":\"c\"}"}}]},` +
		`{"role":"user","content":"d"}]}`
	b, ok := ParsePortkeyBody(json.RawMessage(in))
	if !ok {
		t.Fatal("no texts read")
	}
	if got := len(b.Texts); got != 4 {
		t.Fatalf("read %d texts: %q", got, b.Texts)
	}
	original := PortkeyReplyKey(WebhookRequest{Request: &WebhookPart{JSON: json.RawMessage(in)}})
	if original != PortkeyTextsKey(b.Texts) {
		t.Error("the original request does not find its own key")
	}
	governed := []string{"A1", "B1", `{"x":"C1"}`, "D1"}
	changed, err := b.With(governed)
	if err != nil {
		t.Fatal(err)
	}
	if got := PortkeyReplyKey(WebhookRequest{Request: &WebhookPart{JSON: changed}}); got != PortkeyTextsKey(governed) {
		t.Errorf("the changed request does not find the governed texts' key: %s", changed)
	}
	if _, err := b.With(governed[:3]); err == nil {
		t.Error("a list of another length was written into the body")
	}
}
