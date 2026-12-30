package guardrail

import (
	"encoding/json"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The way in for a gateway somebody else operates.
//
// Portkey, and gateways shaped like it, let a customer add a webhook as a
// check: the gateway POSTs the content and expects a verdict back. That is
// the whole integration — the customer pastes a URL into a console they
// already use, and nothing of ours has to live in anybody's repository or
// be approved by a competitor.
//
// # Why it always passes
//
// A gateway that already runs its own checks does not need ours competing
// with them. So the verdict is true unless the policy says to refuse, and
// what comes back alongside it is the finding, which appears in their
// console without displacing anything.
//
// # What this cannot do
//
// A flat payload gets a verdict and nothing else; a Portkey check whose
// body holds text is substituted through transformedData (portkey.go).
//
// An error is not a refusal here. Portkey passes a call whose check
// errors unless the check sets failOnError and the guardrail sets deny
// (the default proved live on 25 Dec 2026), so every error this contract
// answers is a call that may have gone on unchecked, and must say what to
// fix.

// WebhookPath is where the hosted service and the Community Edition both
// answer the webhook.
const WebhookPath = "/v1/guardrail"

// WebhookVantage names this contract on the receipt.
const WebhookVantage = "guardrail-webhook"

// WebhookChainName is the chain a webhook check lands on when the caller
// names none.
const WebhookChainName = "guardrail"

// WebhookCouldNotJudge is the reason given when a check could not run.
const WebhookCouldNotJudge = "this check could not run, so it did not judge"

// WebhookRequest is what a gateway sends.
//
// Deliberately loose about field names. Every gateway shapes this
// differently and a customer should not have to reshape their payload to
// reach us; the text is found wherever it is.
type WebhookRequest struct {
	Text  string `json:"text,omitempty"`
	Input string `json:"input,omitempty"`

	// Portkey and several others wrap the provider's own body.
	// Content is raw because a message's content may be a string or a list
	// of parts, and a string-typed field refused the whole check over it.
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages,omitempty"`

	// Chain names the conversation, when the caller knows it.
	Chain string `json:"chain,omitempty"`

	// Portkey's webhook check, which is the shape a real Portkey sends.
	// Until 25 Dec 2026 only the flat fields above were read, so every
	// check Portkey posted arrived here empty and was passed as "nothing
	// to check" with no receipt — while the console offered this webhook
	// as the Portkey integration. The tests only ever posted the flat
	// shape, which is the shape nobody sends.
	//
	// eventType says which side of the call this is: beforeRequestHook
	// carries the request, afterRequestHook the reply.
	EventType string       `json:"eventType,omitempty"`
	Request   *WebhookPart `json:"request,omitempty"`
	Response  *WebhookPart `json:"response,omitempty"`
}

// WebhookPart is one side of a call as Portkey posts it: the provider's
// body as JSON, and a text field.
//
// The text field is not enough on its own. For a request Portkey puts only
// the last message there, so a key pasted three turns earlier — still sent
// to the model with every turn after it — would never be read. The JSON is
// read first, and the text only when the JSON yields nothing.
type WebhookPart struct {
	Text string          `json:"text,omitempty"`
	JSON json.RawMessage `json:"json,omitempty"`
}

// PortkeyAfterRequest is the eventType Portkey sends with a reply.
const PortkeyAfterRequest = "afterRequestHook"

// Direction is which side of the call the check carries. Only Portkey's
// afterRequestHook is a reply; everything else, including every flat
// payload, is a request, as it always was.
func (g WebhookRequest) Direction() receipt.Direction {
	if g.EventType == PortkeyAfterRequest {
		return receipt.DirectionResponse
	}
	return receipt.DirectionRequest
}

// Content returns whatever the caller actually sent to be checked.
func (g WebhookRequest) Content() string {
	if strings.TrimSpace(g.Text) != "" {
		return g.Text
	}
	if strings.TrimSpace(g.Input) != "" {
		return g.Input
	}
	var b strings.Builder
	for _, m := range g.Messages {
		for _, t := range contentTexts(m.Content) {
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(t)
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	part := g.Request
	if g.Direction() == receipt.DirectionResponse {
		part = g.Response
	}
	if part == nil {
		return ""
	}
	if texts := providerTexts(part.JSON); len(texts) > 0 {
		return strings.Join(texts, "\n")
	}
	return part.Text
}

// providerTexts is every piece of text in an OpenAI-shaped request or
// reply body: each message's content, whether a string or a list of parts,
// the arguments of every tool call, and a reply's choices. Tool arguments
// are included because that is where an agent puts the values it found.
//
// Unknown shapes yield nothing rather than an error, and the caller falls
// back to the text field — reading less than was sent is reported as
// "nothing to check" only when there was genuinely nothing found anywhere.
func providerTexts(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	type toolCall struct {
		Function struct {
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	type message struct {
		Content   json.RawMessage `json:"content"`
		ToolCalls []toolCall      `json:"tool_calls"`
	}
	var body struct {
		Messages []message       `json:"messages"`
		Prompt   json.RawMessage `json:"prompt"`
		Input    json.RawMessage `json:"input"`
		Choices  []struct {
			Message message `json:"message"`
			Text    string  `json:"text"`
		} `json:"choices"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return nil
	}
	var out []string
	add := func(s string) {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	fromMessage := func(m message) {
		for _, t := range contentTexts(m.Content) {
			add(t)
		}
		for _, c := range m.ToolCalls {
			add(c.Function.Arguments)
		}
	}
	for _, m := range body.Messages {
		fromMessage(m)
	}
	for _, t := range contentTexts(body.Prompt) {
		add(t)
	}
	for _, t := range contentTexts(body.Input) {
		add(t)
	}
	for _, c := range body.Choices {
		fromMessage(c.Message)
		add(c.Text)
	}
	return out
}

// contentTexts reads a content value that is a string, a list of strings,
// or a list of parts carrying text ({"type":"text","text":...}).
func contentTexts(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out []string
	for _, it := range items {
		var str string
		if json.Unmarshal(it, &str) == nil {
			out = append(out, str)
			continue
		}
		var part struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(it, &part) == nil && part.Text != "" {
			out = append(out, part.Text)
		}
	}
	return out
}

// WebhookResponse is what the gateway expects back.
//
// verdict and data are Portkey's contract. The extra fields inside data are
// ours and are ignored by anything that does not know about them, which is
// the polite way to add information to somebody else's schema.
type WebhookResponse struct {
	Verdict bool           `json:"verdict"`
	Data    map[string]any `json:"data"`
	// TransformedData is Portkey's: the whole request or reply body to use
	// in place of the one it sent. Set only when something was changed.
	TransformedData map[string]any `json:"transformedData,omitempty"`
}

// WebhookPass is the answer for a check with nothing in it, or one that
// could not run. Passed rather than failed: a fault of ours must not
// become a refusal of somebody's traffic.
func WebhookPass(reason string) WebhookResponse {
	return WebhookResponse{Verdict: true, Data: map[string]any{"reason": reason}}
}

// WebhookCheck governs one webhook check. base carries the caller's chain,
// actor, rules and evidence; content and the receipt id are the check's.
// verify is where a person is told the receipt can be checked.
func WebhookCheck(engine *govern.Engine, base govern.Request, direction receipt.Direction, content, receiptID, verify string) (WebhookResponse, *govern.Result, error) {
	gr := base
	gr.ReceiptID = receiptID
	gr.Content = []byte(content)
	gr.Action = receipt.Action{
		Surface:     receipt.SurfaceModel,
		Direction:   direction,
		Method:      "POST " + WebhookPath,
		Destination: "the gateway that called this check",
	}
	// Inspected, never altered. The contract returns a verdict, not
	// content, so there is nothing we could substitute into.
	gr.Inspect = true

	res, err := engine.Govern(gr)
	if err != nil {
		return WebhookResponse{}, nil, err
	}
	classes := ClassCounts(res.Receipt.Governance.Findings)

	// True unless the policy refused. Everything else is recorded and
	// waved through, because a check that fails somebody's traffic over a
	// finding they chose to permit is a check they will switch off.
	verdict := res.Decision != receipt.DecisionBlock
	return WebhookResponse{
		Verdict: verdict,
		Data: map[string]any{
			"reason":     Reason(verdict, classes),
			"found":      classes,
			"decision":   string(res.Decision),
			"receipt_id": res.Receipt.ID,
			"verify":     verify,
		},
	}, res, nil
}

// Reason is the sentence that appears in somebody else's console.
func Reason(verdict bool, classes map[string]int) string {
	if len(classes) == 0 {
		return "Nothing found. Recorded and signed."
	}
	if !verdict {
		return "Refused by your policy: " + SummariseClasses(classes) + ". Recorded and signed."
	}
	return "Found " + SummariseClasses(classes) + ". Recorded and signed; nothing was changed here."
}
