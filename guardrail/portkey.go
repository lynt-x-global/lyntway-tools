package guardrail

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// Portkey's webhook, answered with changed content.
//
// Portkey's webhook check may answer with transformedData, which replaces
// the request body before it goes to the model (beforeRequestHook) or the
// reply before it goes back to the application (afterRequestHook). That
// makes it the same kind of door as LiteLLM's guardrail: values can be
// substituted on the way out and put back on the way in, so the check is
// governed exactly as a LiteLLM one is — LiteLLMCheck.Run, with this
// contract's method and destination — and only the reading and writing of
// Portkey's body lives here.
//
// # What is replaced
//
// Portkey replaces the WHOLE body with what comes back ("include all
// fields"), so the body is decoded generically, each piece of text in it
// is changed in place, and everything else — model, temperature, fields
// nobody here has heard of — goes back as it came. Numbers are kept as
// written (UseNumber), because a float64 round trip changes a large id.
//
// # What it cannot do
//
// A streamed reply is not put back: Portkey runs the after hook on what it
// holds, and a chunk already sent to the application is gone. A reply
// whose request this process never saw — another replica, or after the
// exchange expired — gets back the substitutes that have a shape (an
// address at tokenized.invalid, a card in the reserved range) and not the
// shapeless ones, exactly as with LiteLLM.

// PortkeyBody is one side of a call, decoded so its texts can be changed in
// place.
type PortkeyBody struct {
	root  any
	set   []func(string)
	Texts []string
	Model string
}

// ParsePortkeyBody reads the texts out of an OpenAI-shaped body: each
// message's content (a string or text parts), each tool call's arguments,
// a reply's choices, and a completion's prompt or an embedding's input.
// ok is false when the body is not JSON or holds no text, and the caller
// answers from the flat fields as before.
func ParsePortkeyBody(raw json.RawMessage) (*PortkeyBody, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if dec.Decode(&root) != nil {
		return nil, false
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, false
	}
	b := &PortkeyBody{root: root}
	if m, ok := obj["model"].(string); ok {
		b.Model = m
	}
	if msgs, ok := obj["messages"].([]any); ok {
		for _, m := range msgs {
			if mm, ok := m.(map[string]any); ok {
				b.message(mm)
			}
		}
	}
	if choices, ok := obj["choices"].([]any); ok {
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if mm, ok := cm["message"].(map[string]any); ok {
				b.message(mm)
			}
			b.field(cm, "text")
		}
	}
	b.stringOrList(obj, "prompt")
	b.stringOrList(obj, "input")
	if len(b.Texts) == 0 {
		return nil, false
	}
	return b, true
}

func (b *PortkeyBody) add(text string, set func(string)) {
	if strings.TrimSpace(text) == "" {
		return
	}
	b.Texts = append(b.Texts, text)
	b.set = append(b.set, set)
}

func (b *PortkeyBody) field(m map[string]any, key string) {
	if s, ok := m[key].(string); ok {
		b.add(s, func(v string) { m[key] = v })
	}
}

func (b *PortkeyBody) stringOrList(m map[string]any, key string) {
	switch v := m[key].(type) {
	case string:
		b.add(v, func(s string) { m[key] = s })
	case []any:
		for i := range v {
			if s, ok := v[i].(string); ok {
				i := i
				b.add(s, func(n string) { v[i] = n })
			}
		}
	}
}

func (b *PortkeyBody) message(m map[string]any) {
	switch c := m["content"].(type) {
	case string:
		b.add(c, func(s string) { m["content"] = s })
	case []any:
		for _, p := range c {
			if pm, ok := p.(map[string]any); ok {
				b.field(pm, "text")
			}
		}
	}
	// Tool-call arguments are text Portkey will take back changed, unlike
	// LiteLLM's contract, so they are governed with the rest rather than
	// set aside. Arguments are a JSON document inside a string; a
	// substitute is a value of the same form, so the document stays valid.
	if calls, ok := m["tool_calls"].([]any); ok {
		for _, tc := range calls {
			tm, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			if fn, ok := tm["function"].(map[string]any); ok {
				b.field(fn, "arguments")
			}
		}
	}
}

// With is the body with each text replaced, in the order Texts gave them.
func (b *PortkeyBody) With(texts []string) (json.RawMessage, error) {
	if len(texts) != len(b.set) {
		return nil, errLengthChanged
	}
	for i, t := range texts {
		b.set[i](t)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b.root); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

var errLengthChanged = errors.New("the governed texts are not the body's texts")

// PortkeyTextsKey names a request's texts, for finding the exchange its
// substitutes were issued in when the reply arrives.
//
// Portkey's payload carries no call id, so the request's own texts are the
// key. The exchange is kept under the texts as sent to us AND as we sent
// them on, because whether Portkey's after hook carries the original
// request or the transformed one is not something its documentation says;
// either way the reply finds it. Hashed, so no value is held as a key.
func PortkeyTextsKey(texts []string) string {
	h := sha256.New()
	for _, t := range texts {
		h.Write([]byte(t))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PortkeyDestination says where the content was going, in Portkey's words.
func PortkeyDestination(model string) string {
	if m := strings.TrimSpace(model); m != "" && len(m) <= 128 && modelName(m) {
		return "model " + m + " through Portkey"
	}
	return "a model through Portkey"
}

// PortkeyOutcome is the answer and what the caller needs to keep.
type PortkeyOutcome struct {
	Response WebhookResponse
	Run      LiteLLMOutcome
	// Keys are where to keep the exchange, when the request was
	// substituted; empty otherwise.
	Keys []string
}

// RunPortkey governs one Portkey check whose body held text. c is set up
// as for a LiteLLM check; the method and destination are this contract's.
func (c LiteLLMCheck) RunPortkey(req WebhookRequest, body *PortkeyBody) (PortkeyOutcome, error) {
	direction := req.Direction()
	c.Method = "POST " + WebhookPath
	c.Destination = PortkeyDestination(body.Model)
	original := append([]string(nil), body.Texts...)
	run, err := c.Run(LiteLLMRequest{Texts: original, Model: body.Model}, direction)
	if err != nil {
		return PortkeyOutcome{}, err
	}
	out := PortkeyOutcome{Run: run}
	notes := run.Response.Lyntway
	data := map[string]any{
		"reason":     notes.Reason,
		"found":      notes.Found,
		"decision":   notes.Decision,
		"receipt_id": notes.ReceiptID,
		"verify":     notes.Verify,
	}
	switch run.Response.Action {
	case ActionBlocked:
		out.Response = WebhookResponse{Verdict: false, Data: data}
	case ActionIntervened:
		changed, err := body.With(run.Response.Texts)
		if err != nil {
			// Refused, for the reason LiteLLMCheck refuses a substitution it
			// cannot read back: releasing the original would leave a value in
			// the clear under a receipt that says it was replaced.
			data["reason"] = "Lyntway could not apply your policy's substitution to this body, so it was refused. Receipt " + notes.ReceiptID + "."
			out.Response = WebhookResponse{Verdict: false, Data: data}
			return out, nil
		}
		side := "request"
		if direction == receipt.DirectionResponse {
			side = "response"
		}
		out.Response = WebhookResponse{
			Verdict:         true,
			Data:            data,
			TransformedData: map[string]any{side: map[string]any{"json": changed}},
		}
		if run.Substituted {
			out.Keys = []string{PortkeyTextsKey(original), PortkeyTextsKey(run.Response.Texts)}
		}
	default:
		out.Response = WebhookResponse{Verdict: true, Data: data}
	}
	return out, nil
}

// PortkeyReplyKey is the key a reply's exchange was kept under: the texts
// of the request that travels beside it.
func PortkeyReplyKey(req WebhookRequest) string {
	if req.Request == nil {
		return ""
	}
	b, ok := ParsePortkeyBody(req.Request.JSON)
	if !ok {
		return ""
	}
	return PortkeyTextsKey(b.Texts)
}
