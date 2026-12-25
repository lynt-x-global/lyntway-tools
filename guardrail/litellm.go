// Package guardrail answers the checks other gateways post: LiteLLM's
// Generic Guardrail API and the verdict webhook Portkey and gateways like
// it call.
//
// # Why this is a package and not a handler
//
// Two programs answer these contracts: the hosted service, which is
// multi-tenant and authenticates each caller, and the Community Edition,
// which is one deployment with its own key. Until 23 Dec 2026 the contract
// lived in the hosted service's private HTTP package, so the Community
// Edition could only have had a second copy, and the first time two copies
// of a contract existed here (/v1/guardrail written without the tenant's
// policy) they disagreed for months. What differs between the two programs
// is who is asking and which key signs. That stays in each program. How a
// check is read, governed and answered lives here, once.
package guardrail

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// LiteLLM's Generic Guardrail API.
//
// A team already running the LiteLLM proxy adds Lyntway as a guardrail in
// its config.yaml (guardrail: generic_guardrail_api, api_base: our origin)
// and LiteLLM posts each call's text before the call (pre_call), and
// optionally each reply after it (post_call). Unlike Portkey's webhook,
// this contract can return changed text, so the policy is applied in full:
// refused, substituted, or passed, with one signed receipt per check.
//
// The contract, read from LiteLLM's source rather than its docs (1.83.9 and
// 1.115.0, proxy/guardrails/guardrail_hooks/generic_guardrail_api) and then
// run against a real proxy: LiteLLM appends
// /beta/litellm_basic_guardrail_api to api_base, sends api_key in the
// x-api-key header and nowhere else, and reads back action,
// blocked_reason and texts. It treats any answer but 502, 503 and 504 as
// a real one: a 401, a 429 or a 413 fails the customer's call even when
// they configured fail_open.
//
// # One receipt per check, over every text
//
// texts arrive as a list, and a substitution must come back as a list of
// the same length in the same order — LiteLLM writes each one back into
// the message it came from, and on /v1/responses a mismatch is a 500. So
// the list is governed as one JSON document, {"texts":[...]}, and the
// governed document is parsed back. One receipt commits to the whole
// check; governing each text alone would issue one receipt per message,
// a twenty-message conversation recorded as twenty actions every time it
// is sent.
//
// # What is not read
//
// Images are not inspected: nothing here reads an image. When a check
// carries any, the receipt is degraded and says how many, so it never
// reads as a full scan of what went to the model.
//
// Tool-call arguments and tool definitions are read by the rules and can
// refuse the call, but are never changed. 1.83.9 does not take tool_calls
// back at all; 1.115 does, and a rewritten call that an older proxy drops
// silently would be a substitution the receipt claims and the provider
// never saw. A substitution the policy asks for in one is reported as a
// degraded component rather than claimed.

// LiteLLMPath is the exact path LiteLLM calls. It appends it to api_base,
// so a customer's api_base is the bare origin.
const LiteLLMPath = "/beta/litellm_basic_guardrail_api"

// LiteLLMVantage names this contract on the receipt.
const LiteLLMVantage = "litellm-guardrail"

// LiteLLMChainName is the chain every LiteLLM check lands on, unless the
// caller names one. See LiteLLMChain.
const LiteLLMChainName = "litellm-guardrail"

// The answers LiteLLM understands, and the components this contract adds
// to a receipt.
const (
	ActionNone        = "NONE"
	ActionBlocked     = "BLOCKED"
	ActionIntervened  = "GUARDRAIL_INTERVENED"
	CouldNotJudge     = "This check could not run, so it did not judge. Nothing was recorded."
	NothingToCheck    = "There was nothing to check."
	ComponentImages   = "litellm-images"
	ComponentToolArgs = "litellm-tool-calls"
	ComponentTools    = "litellm-tools"

	textsKey = "texts"
)

// LiteLLMRequest is what LiteLLM posts.
//
// Read leniently. The contract is marked beta and gains fields (model
// arrived after the docs were written); refusing an unknown field would
// fail every call on the day LiteLLM adds one, since a 400 is not a fault
// LiteLLM's fail_open forgives.
type LiteLLMRequest struct {
	Texts     []string          `json:"texts"`
	Images    []json.RawMessage `json:"images"`
	Tools     json.RawMessage   `json:"tools"`
	ToolCalls []LiteLLMToolCall `json:"tool_calls"`
	// StructuredMessages is the same conversation texts was taken from,
	// with its roles. Not read: every text in it is already in texts, and
	// reading both would count each finding twice.
	StructuredMessages json.RawMessage    `json:"structured_messages"`
	RequestData        LiteLLMRequestData `json:"request_data"`
	InputType          string             `json:"input_type"`
	CallID             string             `json:"litellm_call_id"`
	TraceID            string             `json:"litellm_trace_id"`
	Model              string             `json:"model"`
	Additional         struct {
		// Chain names the receipt chain, for a caller running more than
		// one LiteLLM deployment against one Lyntway.
		Chain string `json:"chain"`
	} `json:"additional_provider_specific_params"`
}

// LiteLLMToolCall is an OpenAI tool call, as LiteLLM forwards it.
type LiteLLMToolCall struct {
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

// LiteLLMRequestData is what LiteLLM says about whose call this is.
//
// The proxy's own description of its own user: it authenticated them, we
// did not. Used only as delegation with no identity source, never as the
// actor, and the e-mail and user id are not used at all — they are
// personal data, and a receipt is not where somebody's address should be
// copied to.
type LiteLLMRequestData struct {
	KeyAlias  string `json:"user_api_key_alias"`
	TeamAlias string `json:"user_api_key_team_alias"`
}

// LiteLLMResponse is what LiteLLM reads back.
//
// action, blocked_reason and texts are LiteLLM's. lyntway is ours and is
// ignored by LiteLLM (it reads the fields it knows by name), and it lands
// in LiteLLM's guardrail log, which is where an operator would look for
// the receipt. Classes and counts only, never a value.
type LiteLLMResponse struct {
	Action        string        `json:"action"`
	BlockedReason string        `json:"blocked_reason,omitempty"`
	Texts         []string      `json:"texts,omitempty"`
	Lyntway       *LiteLLMNotes `json:"lyntway,omitempty"`
}

// LiteLLMNotes is the part of the answer only a person reads.
type LiteLLMNotes struct {
	Reason    string         `json:"reason"`
	ReceiptID string         `json:"receipt_id,omitempty"`
	Decision  string         `json:"decision,omitempty"`
	Mode      string         `json:"mode,omitempty"`
	Found     map[string]int `json:"found,omitempty"`
	Verify    string         `json:"verify,omitempty"`
}

// PassWithoutJudging is every answer for a check that could not run, or
// had nothing in it.
func PassWithoutJudging(reason string) LiteLLMResponse {
	return LiteLLMResponse{Action: ActionNone, Lyntway: &LiteLLMNotes{Reason: reason}}
}

// Direction is which way the checked text was travelling. Not guessed: a
// request substituted as though it were a reply, or a reply as though it
// were a request, is a wrong answer that looks like a right one.
func (req LiteLLMRequest) Direction() (receipt.Direction, bool) {
	switch req.InputType {
	case "request":
		return receipt.DirectionRequest, true
	case "response":
		return receipt.DirectionResponse, true
	}
	return "", false
}

// Empty reports a check with nothing in it to read.
func (req LiteLLMRequest) Empty() bool {
	return len(req.Texts) == 0 && len(req.ToolArguments()) == 0 && len(req.Images) == 0
}

// ToolArguments is the text of each tool call's arguments.
func (req LiteLLMRequest) ToolArguments() [][]byte {
	var out [][]byte
	for _, tc := range req.ToolCalls {
		raw := bytes.TrimSpace(tc.Function.Arguments)
		if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
			continue
		}
		// OpenAI sends arguments as a JSON string holding a document; read
		// what the string says, not its escaped spelling.
		var s string
		if json.Unmarshal(raw, &s) == nil {
			raw = []byte(s)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			out = append(out, raw)
		}
	}
	return out
}

// LiteLLMChain is the chain a caller's LiteLLM checks land on. reserved
// names the chains the calling program keeps for itself; nil reserves
// none.
//
// One chain per deployment, not one per call. A chain is the unit a
// verifier walks to show nothing was removed, and a chain of two receipts
// proves nothing about the calls around it; a chain per call would also
// mean a token scope held in memory per call, for ever. LiteLLM's call id
// goes into each receipt's id instead, so a retried check is the same
// receipt and a request and its reply are told apart by direction.
func LiteLLMChain(named string, reserved func(string) bool) (string, bool) {
	named = strings.TrimSpace(named)
	if named == "" {
		return LiteLLMChainName, true
	}
	if len(named) > 96 || !ValidID(named) || (reserved != nil && reserved(named)) {
		return "", false
	}
	return LiteLLMChainName + "/" + named, true
}

// ValidID keeps a caller-supplied label from carrying anything that would
// misrepresent it in a receipt.
func ValidID(id string) bool {
	if len(id) > 128 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == '@', c == ':':
		default:
			return false
		}
	}
	return true
}

// TextsDocument is the texts as the one document that is governed.
//
// Encoded without HTML escaping, so a text holding "<" or "&" is digested
// as the bytes a verifier holding the same texts would produce from any
// ordinary JSON encoder that does not escape them.
func TextsDocument(texts []string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string][]string{textsKey: texts}); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// TextsFrom reads the texts back out of a governed document, and refuses
// anything that is not the same number of texts.
func TextsFrom(doc []byte, want int) ([]string, error) {
	var parsed map[string][]string
	if err := json.Unmarshal(doc, &parsed); err != nil {
		return nil, err
	}
	texts, ok := parsed[textsKey]
	if !ok || len(parsed) != 1 {
		return nil, errors.New("the governed document lost its shape")
	}
	if len(texts) != want {
		return nil, fmt.Errorf("the governed document holds %d texts, not %d", len(texts), want)
	}
	return texts, nil
}

// RestoreTexts puts the substitutes this scope issued back in each text.
func RestoreTexts(scope *tokenize.Scope, texts []string) ([]string, error) {
	doc, err := TextsDocument(texts)
	if err != nil {
		return nil, err
	}
	// Restored as a document, so a value holding a quote or a line break
	// is written back escaped for the string it lands in, and the list
	// cannot change length. See govern/restore.go.
	restored, err := govern.RestoreReply(scope, doc)
	if err != nil {
		return nil, err
	}
	return TextsFrom(restored, len(texts))
}

// Asides is what travels with the texts and cannot be changed.
//
// Enforced: a class the policy refuses in a tool call refuses the call.
// Never transformed: not every LiteLLM version takes changed tool calls
// back, and a tool definition is the developer's schema, not data on its
// way out. Where the policy asked for a substitution in one, the shortfall
// is a degraded component on the receipt rather than a substitution
// claimed.
func Asides(toolArgs [][]byte, tools json.RawMessage) []govern.Aside {
	var asides []govern.Aside
	for _, args := range toolArgs {
		asides = append(asides, govern.Aside{
			Text: args, Enforce: true,
			Shortfall: receipt.Component{
				Name:   ComponentToolArgs,
				Health: receipt.HealthDegraded,
				Detail: "the policy substitutes a value found in a tool call's arguments, and LiteLLM's guardrail contract cannot take changed tool calls back, so it was left as it was",
			},
		})
	}
	if t := bytes.TrimSpace(tools); len(t) > 0 && !bytes.Equal(t, []byte("null")) && !bytes.Equal(t, []byte("[]")) {
		asides = append(asides, govern.Aside{
			Text: t, Enforce: true,
			Shortfall: receipt.Component{
				Name:   ComponentTools,
				Health: receipt.HealthDegraded,
				Detail: "the policy substitutes a value found in a tool definition, and definitions are not changed by this check, so it was left as it was",
			},
		})
	}
	return asides
}

// Destination says where the content was going, in LiteLLM's words.
func Destination(model string) string {
	if m := strings.TrimSpace(model); m != "" && len(m) <= 128 && modelName(m) {
		return "model " + m + " through a LiteLLM proxy"
	}
	return "a model through a LiteLLM proxy"
}

// modelName admits the characters model names are written in —
// "openai/gpt-4o", "bedrock/anthropic.claude-3:0" — and nothing that could
// make a receipt's destination read as something else.
func modelName(m string) bool {
	for _, c := range m {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == '/', c == ':', c == '@':
		default:
			return false
		}
	}
	return true
}

// Delegation is whose call LiteLLM says this was.
//
// The LiteLLM proxy is the actor. The team and key it names are its own
// description of its own user: recorded as delegation with no identity
// source, which is the receipt's way of saying "asserted, not verified",
// and admitted only in the characters an actor id may hold.
func Delegation(rd LiteLLMRequestData) []receipt.DelegationHop {
	var hops []receipt.DelegationHop
	if t := strings.TrimSpace(rd.TeamAlias); t != "" && ValidID("litellm-team:"+t) {
		hops = append(hops, receipt.DelegationHop{Type: receipt.ActorService, ID: "litellm-team:" + t, Source: receipt.IdentityNone})
	}
	if k := strings.TrimSpace(rd.KeyAlias); k != "" && ValidID("litellm-key:"+k) {
		hops = append(hops, receipt.DelegationHop{Type: receipt.ActorService, ID: "litellm-key:" + k, Source: receipt.IdentityNone})
	}
	return hops
}

// RefusedClasses are the classes the policy refused, sorted.
func RefusedClasses(findings []receipt.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if f.Decision == receipt.DecisionBlock && !seen[f.Class] {
			seen[f.Class] = true
			out = append(out, f.Class)
		}
	}
	sort.Strings(out)
	return out
}

// BlockedReason is the sentence the application's user is shown.
//
// LiteLLM puts it in the error the client receives, so it is written for
// a person: each class by its name with the identifier beside it, so what
// they read can be matched against the receipt, and the receipt's id so
// somebody can find it. Never a value.
func BlockedReason(direction receipt.Direction, classes []string, receiptID, verify string) string {
	named := make([]string, len(classes))
	for i, c := range classes {
		named[i] = detect.Label(detect.Class(c)) + " (" + c + ")"
	}
	what := "this request"
	if direction == receipt.DirectionResponse {
		what = "this reply"
	}
	return "Lyntway refused " + what + " under your organisation's policy: it contains " +
		strings.Join(named, ", ") + ". Receipt " + receiptID + ", verifiable at " + verify + "."
}

// ChangedReason is the note beside a changed list of texts.
func ChangedReason(direction receipt.Direction, found map[string]int) string {
	if direction == receipt.DirectionResponse {
		return "Values substituted on the way out were put back. Recorded and signed."
	}
	return "Substituted under your policy: " + SummariseClasses(found) + ". Recorded and signed."
}

// SummariseClasses renders findings in a stable order, so two answers
// about the same thing read the same way.
func SummariseClasses(classes map[string]int) string {
	if len(classes) == 0 {
		return "no findings"
	}
	parts := make([]string, 0, len(classes))
	for class, n := range classes {
		parts = append(parts, fmt.Sprintf("%s ×%d", class, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// ClassCounts totals a receipt's findings by class.
func ClassCounts(findings []receipt.Finding) map[string]int {
	classes := map[string]int{}
	for _, f := range findings {
		classes[f.Class] += f.Count
	}
	return classes
}

func equalTexts(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// LiteLLMCheck is one check, with everything the calling program decides
// already filled in.
type LiteLLMCheck struct {
	Engine *govern.Engine

	// Request carries what the caller knows about who is asking and
	// under which rules: ChainID, KeyID, Actor, Ruleset, Policy,
	// Evidence, and Inspect when the caller only watches. Content,
	// Action, Scope, Asides and the receipt id are set here.
	Request govern.Request

	// Scope substitutes on a request and restores on a reply. For a
	// reply it must be the scope the request was governed with, or
	// shapeless substitutes cannot be put back.
	Scope *tokenize.Scope

	// Verify is where a person is told the receipt can be checked: a URL
	// on the hosted service, a command on a self-hosted one.
	Verify string

	// ReceiptID names the receipt for this action and governed document.
	// Derived, so a retried check is the same receipt.
	ReceiptID func(action receipt.Action, doc []byte) string

	// Method and Destination describe the contract on the receipt. Empty
	// means LiteLLM's; Portkey's webhook sets its own, so a receipt does not
	// say a check arrived through a door it did not.
	Method      string
	Destination string
}

// LiteLLMOutcome is the answer and what the caller may need to act on.
type LiteLLMOutcome struct {
	Response LiteLLMResponse

	// Result is the governed check. Never nil when Run returns no error.
	Result *govern.Result

	// Substituted is set when a request's texts came back changed: the
	// caller keeps the scope for the reply that will follow.
	Substituted bool

	// ParseBack is set when a substitution did not survive being read
	// back into a list. The answer is already a refusal; the caller logs
	// this, because it is our fault and not the policy's.
	ParseBack error
}

// Run governs one check. An error means the check could not run: the
// caller answers PassWithoutJudging(CouldNotJudge) and records nothing,
// because a fault of ours must not become a refusal of somebody's traffic
// or leave a record claiming a check that did not happen.
func (c LiteLLMCheck) Run(req LiteLLMRequest, direction receipt.Direction) (LiteLLMOutcome, error) {
	texts := req.Texts
	if texts == nil {
		texts = []string{}
	}
	if direction == receipt.DirectionResponse {
		// Put back what was substituted on the way out, before anything
		// else reads the reply: the application asked about its own
		// customer and should be answered about its own customer, not a
		// dummy.
		//
		// Only a buffered reply is reliably restored. A streamed one is
		// checked on a prefix after earlier chunks went out, so a
		// substitute already sent stays a substitute in what the
		// application received — seen against LiteLLM 1.115 with a fake
		// upstream. Nothing here claims otherwise: restoring is not
		// recorded as anything on the receipt, which covers the text as
		// governed after it.
		restored, err := RestoreTexts(c.Scope, texts)
		if err != nil {
			return LiteLLMOutcome{}, fmt.Errorf("restoring substitutes in a reply: %w", err)
		}
		texts = restored
	}

	doc, err := TextsDocument(texts)
	if err != nil {
		return LiteLLMOutcome{}, err
	}

	gr := c.Request
	gr.Content = doc
	gr.Scope = c.Scope
	method, dest := c.Method, c.Destination
	if method == "" {
		method = "POST " + LiteLLMPath
	}
	if dest == "" {
		dest = Destination(req.Model)
	}
	gr.Action = receipt.Action{
		Surface:     receipt.SurfaceModel,
		Direction:   direction,
		Method:      method,
		Destination: dest,
	}
	gr.Actor.Delegation = Delegation(req.RequestData)
	// The model tier reads the texts, not the {"texts":[...]} around them;
	// the rules read every byte. See govern/modelinput.go.
	gr.Model = govern.ModelInputForJSON(doc)
	// A LiteLLM call cannot be parked while somebody decides. A class the
	// policy holds for approval is refused instead, and the receipt says
	// refused rather than describing a wait that never happened.
	gr.CannotHold = true
	if direction == receipt.DirectionResponse {
		// Inspected and never substituted. A reply is on its way back to
		// the party whose data it is: the substitutes in it were put back
		// above, and substituting again would hand the application dummies
		// for its own values.
		gr.Inspect = true
		// And never claimed as a block. By the time LiteLLM posts a reply
		// here the provider has produced it and LiteLLM holds it; streamed,
		// LiteLLM checks a prefix every few chunks, after earlier ones were
		// sent. A refusal is returned to LiteLLM, which stops what it still
		// can — but nothing here watched that happen, and a receipt saying
		// "block" over a reply the application had partly read would claim
		// a withholding that did not occur.
		gr.Irrevocable = true
	}
	gr.Asides = Asides(req.ToolArguments(), req.Tools)
	if n := len(req.Images); n > 0 {
		gr.Components = append(gr.Components, receipt.Component{
			Name:   ComponentImages,
			Health: receipt.HealthDegraded,
			Detail: fmt.Sprintf("%d %s arrived with this check and %s not read; nothing here inspects images",
				n, plural(n, "image", "images"), plural(n, "was", "were")),
		})
	}
	if c.ReceiptID != nil {
		gr.ReceiptID = c.ReceiptID(gr.Action, doc)
	}

	res, err := c.Engine.Govern(gr)
	if err != nil {
		return LiteLLMOutcome{}, err
	}
	out := LiteLLMOutcome{Result: res}

	notes := &LiteLLMNotes{
		ReceiptID: res.Receipt.ID,
		Decision:  string(res.Decision),
		Mode:      string(res.Receipt.Governance.Mode),
		Found:     ClassCounts(res.Receipt.Governance.Findings),
		Verify:    c.Verify,
	}

	if refused := RefusedClasses(res.Receipt.Governance.Findings); len(refused) > 0 {
		reason := BlockedReason(direction, refused, res.Receipt.ID, c.Verify)
		notes.Reason = reason
		out.Response = LiteLLMResponse{Action: ActionBlocked, BlockedReason: reason, Lyntway: notes}
		return out, nil
	}

	governed := texts
	if res.Content != nil && !bytes.Equal(res.Content, doc) {
		back, perr := TextsFrom(res.Content, len(texts))
		if perr != nil {
			// The engine substituted and the list did not survive it. The
			// receipt says what the policy asked for; releasing the
			// original texts would leave a value in the clear under a
			// receipt that says it was replaced, and returning a list of
			// another length breaks LiteLLM. Refused is the one answer that
			// is neither.
			reason := "Lyntway could not apply your policy's substitution to this request, so it was refused. Receipt " +
				res.Receipt.ID + "."
			notes.Reason = reason
			out.ParseBack = perr
			out.Response = LiteLLMResponse{Action: ActionBlocked, BlockedReason: reason, Lyntway: notes}
			return out, nil
		}
		governed = back
	}

	if !equalTexts(governed, req.Texts) {
		out.Substituted = direction == receipt.DirectionRequest
		notes.Reason = ChangedReason(direction, notes.Found)
		out.Response = LiteLLMResponse{Action: ActionIntervened, Texts: governed, Lyntway: notes}
		return out, nil
	}
	notes.Reason = Reason(true, notes.Found)
	out.Response = LiteLLMResponse{Action: ActionNone, Lyntway: notes}
	return out, nil
}

// plural returns the word only; the caller prints the number.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
