package govern

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The texts inside a model's streamed reply, and which of its fields were
// read.
//
// # Why this is here and not beside the code that relays streams
//
// Because there are two of those. The hosted gateway relays streams in
// httpapi, and `lyntway proxy` relays them on a laptop in cmd/lyntway,
// which is published and may not import httpapi. Each had its own copy of
// "which field holds the text", each read exactly one field, and each
// forwarded a tool call's arguments unread under a receipt that said full.
// The gateway's copy was fixed first and the proxy's was found unfixed,
// which is the failure this repository keeps having. So the knowledge of
// what a stream is made of lives here once, with no HTTP in it: a caller
// decodes an event, hands it over, and writes back what it is given in
// whatever framing the event arrived in.
//
// # What a lane is
//
// A stream holds several texts at once: the answer, the reasoning, and the
// arguments of each tool call, for each choice. Each is a lane with a
// governor of its own, because one shared lookback would splice the end of
// one onto the start of another — finding values that were never there,
// and handing text held from one back inside another. An event keeps its
// envelope and only the fields that were read are replaced.
//
// What is not read is listed, in one place, below. A field on that list or
// on no list makes the receipt degraded and is named in it.

// StreamFormat is which provider's event shape a stream is written in.
type StreamFormat int

const (
	StreamUnknown StreamFormat = iota
	// StreamOpenAI is chat.completion.chunk, as OpenAI, Azure OpenAI and
	// every compatible server send it.
	StreamOpenAI
	// StreamAnthropic is the Messages API's typed events.
	StreamAnthropic
	// StreamOllama is Ollama's own /api/chat and /api/generate: one JSON
	// object a line, ending with done:true.
	StreamOllama
	// StreamResponses is OpenAI's Responses API: events typed
	// "response.…", read in responses.go.
	StreamResponses
)

// The lanes: every field of a stream that is read, restored and inspected.
// The value is the field's own name where it has one, because a lane that
// ends has its held text sent in an event of the same kind and has to know
// what to call it.
const (
	// OpenAI and everything that speaks its shape, Azure included.
	laneContent      = "content"           // delta.content: the answer
	laneRefusal      = "refusal"           // delta.refusal: the model's words when it declines
	laneReasoning    = "reasoning"         // delta.reasoning: reasoning, as OpenRouter and Groq name it
	laneReasoningAlt = "reasoning_content" // delta.reasoning_content: the same, as DeepSeek and vLLM name it
	laneToolArgs     = "tool_calls"        // delta.tool_calls[i].function.arguments: JSON, in fragments
	laneFunctionArgs = "function_call"     // delta.function_call.arguments: the older single-call form
	laneLegacyText   = "text"              // choices[].text: the completions endpoint

	// Anthropic. Named for the delta type that carries each.
	laneAnthropicText     = "text_delta"       // delta.text
	laneAnthropicArgs     = "input_json_delta" // delta.partial_json: a tool's input, in fragments
	laneAnthropicThinking = "thinking_delta"   // delta.thinking

	// Ollama's own API.
	laneOllamaContent  = "message.content"  // /api/chat: the answer
	laneOllamaThinking = "message.thinking" // /api/chat: reasoning
	laneOllamaResponse = "response"         // /api/generate: the answer
	laneOllamaGenThink = "thinking"         // /api/generate: reasoning
)

// The fields that are forwarded without being read and do NOT degrade the
// receipt, each with the reason it is not content. This is the whole list.
// A field under choices, in an Anthropic event or in an Ollama message
// that is neither a lane nor named here is treated as content nobody read;
// so is a key at the top level of any of them that is not named here and
// holds text.
var (
	// The top level of an OpenAI-shaped chunk.
	openAITopFraming = map[string]bool{
		// The chat.completion.chunk object, as OpenAI's API reference
		// defines it: identifiers, a timestamp, the model's name, the
		// tier that served it.
		"id": true, "object": true, "created": true, "model": true,
		"system_fingerprint": true, "service_tier": true,
		"usage":   true, // token counts
		"choices": true, // read field by field
		// Azure OpenAI's verdicts on the prompt: categories and
		// severities. prompt_annotations is the same block under the name
		// Microsoft's own streaming sample uses.
		"prompt_filter_results": true, "prompt_annotations": true,
		// OpenAI's stream obfuscation: random characters added to each
		// event so its length says nothing about the token inside it.
		"obfuscation": true,
		// Groq's block: the request id on the first chunk, usage and
		// timings on the last, and its own error object when a stream
		// fails.
		"x_groq": true,
		// OpenRouter names the upstream that served the request.
		"provider": true,
	}
	// Beside a choice.
	openAIChoiceFraming = map[string]bool{
		"index":         true, // which choice this is
		"finish_reason": true, // an enum: stop, length, tool_calls, content_filter
		// Azure's verdicts on text, not text: categories, severities and
		// character offsets. content_filter_raw is the same verdict before
		// Azure summarises it.
		"content_filter_results": true,
		"content_filter_offsets": true,
		"content_filter_raw":     true,
		// Why generation stopped, as other servers spell it: an enum, or
		// the caller's own stop sequence echoed back.
		"stop_reason":          true,
		"native_finish_reason": true,
		"matched_stop":         true,
		"usage":                true, // token counts
		"seed":                 true, // the sampling seed
	}
	// Inside a delta.
	openAIDeltaFraming = map[string]bool{
		"role": true, // "assistant"
	}
	// Inside one tool call. The name and id are forwarded as they are: the
	// name is one the caller declared in its own request, and the id is
	// the provider's handle for matching a result to a call.
	openAIToolCallFraming = map[string]bool{"index": true, "id": true, "type": true}
	openAIFunctionFraming = map[string]bool{"name": true}

	// The top level of an Anthropic event.
	anthropicTopFraming = map[string]bool{
		"type": true, "index": true, // which event, which block
		"delta": true, "content_block": true, "message": true, // read field by field
		"usage": true, // token counts, on message_delta
		"error": true, // Anthropic's own diagnostic, on an error event
	}
	// The message object that opens an Anthropic stream.
	anthropicMessageFraming = map[string]bool{
		"id": true, "type": true, "role": true, "model": true,
		"stop_reason": true, "stop_sequence": true, "usage": true,
		"content": true, // checked separately: it opens empty
	}
	// Anthropic's events that carry no model output.
	anthropicFramingEvents = map[string]bool{
		"message_delta":      true, // stop_reason, stop_sequence, usage
		"message_stop":       true,
		"content_block_stop": true,
		"ping":               true,
		"error":              true,
	}
	// signature_delta is the signature over a thinking block: opaque bytes
	// the model reads back on the next turn, with nothing in them to find.
	anthropicFramingDeltas = map[string]bool{"signature_delta": true}

	// Every event type Anthropic's stream is made of. A stream is taken
	// for Anthropic's on the strength of one of these, so the list is
	// exact: OpenAI's Responses API also keys its events by "type", and
	// is read by responses.go rather than as one of these.
	anthropicEvents = map[string]bool{
		"message_start": true, "content_block_start": true, "content_block_delta": true,
		"content_block_stop": true, "message_delta": true, "message_stop": true,
		"ping": true, "error": true,
	}

	// The top level of an Ollama line, from its API documentation: the
	// model's name, a timestamp, the done flag and why, and an error
	// string when the server fails. The durations and counts beside them
	// are numbers and need no entry. context is the conversation as token
	// ids — numbers too, and not something any rule here could read.
	ollamaTopFraming = map[string]bool{
		"model": true, "created_at": true, "done": true, "done_reason": true, "error": true,
		"message": true, "response": true, "thinking": true, // read field by field
	}
	ollamaMessageFraming = map[string]bool{
		"role":    true,
		"content": true, "thinking": true, "tool_calls": true, // read
		// The name of the tool a tool message answers: the caller's own.
		"tool_name": true,
	}
	ollamaToolCallFraming = map[string]bool{"id": true, "index": true, "type": true, "function": true}
)

// What is NOT on those lists is deliberate, and worth saying where the
// lists are:
//
//   - A key at the top level of a chunk, an event or a line that is not
//     listed and holds text. The model's output is under choices by the
//     format's own definition, but servers that speak the format put
//     other text beside it: Perplexity returns the pages it retrieved as
//     citations and search_results. Only text counts: a key holding
//     numbers, booleans, null or nothing cannot carry content, so the
//     timing and token blocks every server adds need no entry.
//   - logprobs is content. It is the reply again, token by token.
//   - audio, annotations, reasoning_details and any delta field not named
//     above are content.
//   - Anthropic's citations_delta quotes its source, redacted_thinking is
//     reasoning nobody can read, and a server tool's result block arrives
//     whole. All content.
//   - Ollama's images are content.

// holdsText reports whether a value has a non-empty string anywhere in it.
func holdsText(v any) bool {
	switch x := v.(type) {
	case string:
		return x != ""
	case []any:
		for _, item := range x {
			if holdsText(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range x {
			if holdsText(item) {
				return true
			}
		}
	}
	return false
}

// unlisted names the keys of an object that are not framing and hold text.
func unlisted(obj map[string]any, framing map[string]bool) []string {
	var out []string
	for name, value := range obj {
		if !framing[name] && holdsText(value) {
			out = append(out, name)
		}
	}
	return out
}

// laneKey names one text inside a stream.
type laneKey struct {
	// group is the choice index (OpenAI) or the content block index
	// (Anthropic): the unit that ends together.
	group int
	kind  string
	// sub is the tool call's index within its choice.
	sub int
}

// jsonLane reports whether a lane's text is a JSON document, so a value
// restored into it has to stay legal inside a string.
func jsonLane(kind string) bool {
	return kind == laneToolArgs || kind == laneFunctionArgs || kind == laneAnthropicArgs || responsesLanes[kind].json
}

// laneSlot is one governed field of one event: the text that arrived in
// it, and how to put governed text back in its place.
type laneSlot struct {
	key  laneKey
	text string
	set  func(string)
}

// laneDocument is a whole JSON value that arrived in one event — the
// arguments of an Ollama tool call, which are an object rather than text.
type laneDocument struct {
	name  string
	value any
	set   func(any)
}

// laneEvent is what one event holds, as the format's reader found it.
type laneEvent struct {
	slots     []laneSlot
	documents []laneDocument
	// closes are the groups that end with this event; everything held for
	// them is released here.
	closes   []int
	closeAll bool
	// unread names content-bearing fields that were not read.
	unread []string
}

// DecodeStreamEvent decodes one event's JSON. Numbers are kept as the
// digits the provider wrote, so a timestamp or a token count goes back
// exactly as it came rather than as whatever a float64 makes of it.
func DecodeStreamEvent(raw []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var ev map[string]any
	if err := dec.Decode(&ev); err != nil || ev == nil {
		return nil, false
	}
	return ev, true
}

// RecogniseStream says which format an event belongs to.
//
// By its envelope, not by whether it carries text. It used to be decided
// by the first event with text in it, which left every structural event
// before that unclassified — and a stream that opened with a tool call
// never produced one at all.
func RecogniseStream(ev map[string]any) StreamFormat {
	if _, ok := ev["choices"].([]any); ok {
		return StreamOpenAI
	}
	kind, _ := ev["type"].(string)
	if anthropicEvents[kind] {
		return StreamAnthropic
	}
	// After Anthropic's exact list, because both formats have an event
	// called "error" and only a prefix tells the rest of this one apart.
	if strings.HasPrefix(kind, responsesEventPrefix) {
		return StreamResponses
	}
	if done, ok := ev["done"].(bool); ok {
		_, chat := ev["message"].(map[string]any)
		_, generate := ev["response"].(string)
		if chat || generate || done {
			return StreamOllama
		}
	}
	return StreamUnknown
}

func intField(v any) int {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	}
	return 0
}

// stringSlot makes a slot for a string field of an object, or reports that
// the field is not a string.
func stringSlot(obj map[string]any, field string, key laneKey) (laneSlot, bool) {
	text, ok := obj[field].(string)
	if !ok {
		return laneSlot{}, false
	}
	return laneSlot{key: key, text: text, set: func(s string) { obj[field] = s }}, true
}

// readOpenAI finds the governed fields of one chat-completions chunk.
func readOpenAI(ev map[string]any) laneEvent {
	var out laneEvent
	out.unread = unlisted(ev, openAITopFraming)
	choices, _ := ev["choices"].([]any)
	for _, item := range choices {
		choice, ok := item.(map[string]any)
		if !ok {
			out.unread = append(out.unread, "choices")
			continue
		}
		group := intField(choice["index"])
		for name, value := range choice {
			switch {
			case value == nil, name == "delta", openAIChoiceFraming[name]:
			case name == laneLegacyText:
				if slot, ok := stringSlot(choice, name, laneKey{group, laneLegacyText, 0}); ok {
					out.slots = append(out.slots, slot)
				} else {
					out.unread = append(out.unread, name)
				}
			default:
				out.unread = append(out.unread, name)
			}
		}

		delta, _ := choice["delta"].(map[string]any)
		for name, value := range delta {
			switch {
			case value == nil, openAIDeltaFraming[name]:
			case name == laneContent, name == laneRefusal, name == laneReasoning, name == laneReasoningAlt:
				if slot, ok := stringSlot(delta, name, laneKey{group, name, 0}); ok {
					out.slots = append(out.slots, slot)
				} else {
					// Content given as a list of parts rather than a string.
					out.unread = append(out.unread, name)
				}
			case name == laneToolArgs:
				calls, ok := value.([]any)
				if !ok {
					out.unread = append(out.unread, name)
					continue
				}
				for position, c := range calls {
					call, ok := c.(map[string]any)
					if !ok {
						out.unread = append(out.unread, name)
						continue
					}
					sub := position
					if _, has := call["index"]; has {
						sub = intField(call["index"])
					}
					for field, v := range call {
						if v == nil || field == "function" || openAIToolCallFraming[field] {
							continue
						}
						out.unread = append(out.unread, "tool_calls_"+field)
					}
					out.readFunction(call["function"], laneKey{group, laneToolArgs, sub}, "tool_calls_function_")
				}
			case name == laneFunctionArgs:
				out.readFunction(value, laneKey{group, laneFunctionArgs, 0}, "function_call_")
			default:
				out.unread = append(out.unread, name)
			}
		}

		if reason, _ := choice["finish_reason"].(string); reason != "" {
			out.closes = append(out.closes, group)
		}
	}
	return out
}

// readFunction reads the function object of a tool call: its arguments are
// a lane, its name is forwarded, and anything else was not read.
func (e *laneEvent) readFunction(v any, key laneKey, prefix string) {
	if v == nil {
		return
	}
	fn, ok := v.(map[string]any)
	if !ok {
		e.unread = append(e.unread, strings.TrimSuffix(prefix, "_"))
		return
	}
	for field, value := range fn {
		switch {
		case value == nil, openAIFunctionFraming[field]:
		case field == "arguments":
			if slot, ok := stringSlot(fn, field, key); ok {
				e.slots = append(e.slots, slot)
			} else {
				e.unread = append(e.unread, prefix+field)
			}
		default:
			e.unread = append(e.unread, prefix+field)
		}
	}
}

// readAnthropic finds the governed fields of one Messages event.
func readAnthropic(ev map[string]any) laneEvent {
	var out laneEvent
	out.unread = unlisted(ev, anthropicTopFraming)
	kind, _ := ev["type"].(string)
	group := intField(ev["index"])
	switch {
	case kind == "content_block_delta":
		delta, _ := ev["delta"].(map[string]any)
		deltaType, _ := delta["type"].(string)
		field := anthropicDeltaField[deltaType]
		if deltaType == "" {
			// A delta that names no type and carries text. Not what
			// Anthropic sends, and read all the same: the relay has
			// always taken it for text, and refusing it now would be a
			// regression for whatever depends on that.
			if _, ok := delta["text"].(string); ok {
				deltaType, field = laneAnthropicText, "text"
			}
		}
		switch {
		case field != "":
			if slot, ok := stringSlot(delta, field, laneKey{group, deltaType, 0}); ok {
				out.slots = append(out.slots, slot)
			} else {
				out.unread = append(out.unread, deltaType)
			}
		case anthropicFramingDeltas[deltaType]:
		default:
			out.unread = append(out.unread, orName(deltaType, "content_block_delta"))
		}

	case kind == "content_block_start":
		block, _ := ev["content_block"].(map[string]any)
		blockType, _ := block["type"].(string)
		switch blockType {
		case "text":
			// Opens empty. If a provider ever puts words here they belong
			// to the same text as the deltas that follow.
			if slot, ok := stringSlot(block, "text", laneKey{group, laneAnthropicText, 0}); ok && slot.text != "" {
				out.slots = append(out.slots, slot)
			}
		case "thinking":
			if slot, ok := stringSlot(block, "thinking", laneKey{group, laneAnthropicThinking, 0}); ok && slot.text != "" {
				out.slots = append(out.slots, slot)
			}
		case "tool_use", "server_tool_use":
			// The name and id pass. The input opens as an empty object
			// and arrives through input_json_delta; one that is already
			// filled in here did not come through a lane.
			if input, ok := block["input"].(map[string]any); block["input"] != nil && (!ok || len(input) > 0) {
				out.unread = append(out.unread, blockType+"_input")
			}
		default:
			out.unread = append(out.unread, orName(blockType, "content_block_start"))
		}

	case kind == "message_start":
		// The message opens with no content. One that carries some has
		// content nobody read.
		message, _ := ev["message"].(map[string]any)
		if content, ok := message["content"].([]any); ok && len(content) > 0 {
			out.unread = append(out.unread, "message_content")
		}
		out.unread = append(out.unread, unlisted(message, anthropicMessageFraming)...)

	case anthropicFramingEvents[kind]:
	default:
		out.unread = append(out.unread, orName(kind, "event"))
	}

	switch kind {
	case "content_block_stop":
		out.closes = append(out.closes, group)
	case "message_stop":
		out.closeAll = true
	}
	return out
}

var anthropicDeltaField = map[string]string{
	laneAnthropicText: "text", laneAnthropicArgs: "partial_json", laneAnthropicThinking: "thinking",
}

// readOllama finds the governed fields of one line of Ollama's own API.
//
// Its tool calls are not text. The arguments arrive as a JSON object,
// whole, in one line, so there is nothing to reassemble: the object is
// governed as a document and put back.
func readOllama(ev map[string]any) laneEvent {
	var out laneEvent
	out.unread = unlisted(ev, ollamaTopFraming)

	if slot, ok := stringSlot(ev, "response", laneKey{0, laneOllamaResponse, 0}); ok {
		out.slots = append(out.slots, slot)
	}
	if slot, ok := stringSlot(ev, "thinking", laneKey{0, laneOllamaGenThink, 0}); ok {
		out.slots = append(out.slots, slot)
	}

	if message, ok := ev["message"].(map[string]any); ok {
		out.unread = append(out.unread, unlisted(message, ollamaMessageFraming)...)
		if slot, ok := stringSlot(message, "thinking", laneKey{0, laneOllamaThinking, 0}); ok {
			out.slots = append(out.slots, slot)
		}
		if slot, ok := stringSlot(message, "content", laneKey{0, laneOllamaContent, 0}); ok {
			out.slots = append(out.slots, slot)
		}
		calls, _ := message["tool_calls"].([]any)
		for _, c := range calls {
			call, ok := c.(map[string]any)
			if !ok {
				out.unread = append(out.unread, "tool_calls")
				continue
			}
			for _, name := range unlisted(call, ollamaToolCallFraming) {
				out.unread = append(out.unread, "tool_calls_"+name)
			}
			fn, ok := call["function"].(map[string]any)
			if !ok {
				continue
			}
			for field, value := range fn {
				switch {
				case value == nil, field == "name", field == "index":
				case field == "arguments":
					out.documents = append(out.documents, laneDocument{
						name: "tool_calls_function_arguments", value: value,
						set: func(v any) { fn["arguments"] = v },
					})
				default:
					if holdsText(value) {
						out.unread = append(out.unread, "tool_calls_function_"+field)
					}
				}
			}
		}
	}

	if done, _ := ev["done"].(bool); done {
		out.closeAll = true
	}
	return out
}

func orName(name, fallback string) string {
	if name == "" {
		return fallback
	}
	return name
}

// StreamTail is an event of the relay's own making: text that was held
// past the last event of its lane, in the provider's shape for that lane.
type StreamTail struct {
	// Event is the server-sent event name to write before the payload,
	// where the format uses one. Anthropic's clients dispatch on it.
	Event   string
	Payload []byte
}

// LaneRelay governs the texts of one streamed reply.
//
// Not safe for concurrent use, for the reason a StreamGovernor is not: a
// stream is ordered.
type LaneRelay struct {
	newGovernor func(context TextContext) *StreamGovernor
	format      StreamFormat
	open        map[laneKey]*StreamGovernor
	// all is every governor the stream used, in the order each was first
	// needed. What they released, together, is what the caller received.
	all    []*StreamGovernor
	unread map[string]int
	// stamp is the identity a provider puts on every chunk, carried onto
	// the events this relay makes so they group with the provider's own.
	stamp map[string]any
	// documentFailed means a document could not be put back governed and
	// went on as it arrived.
	documentFailed bool

	// responses is what only a Responses stream needs kept between events.
	responses responsesState
}

// NewLaneRelay starts governing a stream. newGovernor makes the governor
// for one lane and is told what kind of text the lane holds.
func NewLaneRelay(newGovernor func(context TextContext) *StreamGovernor) *LaneRelay {
	return &LaneRelay{
		newGovernor: newGovernor,
		open:        map[laneKey]*StreamGovernor{},
		unread:      map[string]int{},
		stamp:       map[string]any{},
		responses:   newResponsesState(),
	}
}

// Recognise settles the stream's format from an event, once, and reports
// whether it is known.
func (r *LaneRelay) Recognise(ev map[string]any) bool {
	if r.format == StreamUnknown {
		r.format = RecogniseStream(ev)
	}
	return r.format != StreamUnknown
}

// Format is the format the stream was recognised as.
func (r *LaneRelay) Format() StreamFormat { return r.format }

// NoteUnread records something that was forwarded without being read and
// has no field to its name: an event that was not JSON, say.
func (r *LaneRelay) NoteUnread(name string) { r.unread[name]++ }

func (r *LaneRelay) lane(key laneKey) *StreamGovernor {
	if g, ok := r.open[key]; ok {
		return g
	}
	context := TextPlain
	if jsonLane(key.kind) {
		context = TextJSON
	}
	g := r.newGovernor(context)
	r.open[key] = g
	r.all = append(r.all, g)
	return g
}

// Event governs one decoded event of a recognised stream, in place.
//
// tails are events to write before this one: text held for a lane that
// ends here and has no field in this event to go back into. changed says
// the event was edited and must be encoded again; an event that was not
// can be forwarded byte for byte. An error means the stream turned
// dangerous and nothing further may be sent, this event included.
func (r *LaneRelay) Event(ev map[string]any) (tails []StreamTail, changed bool, err error) {
	var read laneEvent
	switch r.format {
	case StreamOpenAI:
		r.readStamp(ev, "id", "model", "created", "system_fingerprint")
		read = readOpenAI(ev)
	case StreamAnthropic:
		read = readAnthropic(ev)
	case StreamOllama:
		r.readStamp(ev, "model", "created_at")
		read = readOllama(ev)
	case StreamResponses:
		// Not a laneEvent: its events repeat whole what its deltas sent in
		// pieces, and the two have to agree. See responses.go.
		return r.responsesEvent(ev)
	default:
		return nil, false, nil
	}
	for _, name := range read.unread {
		r.unread[name]++
	}

	slots := map[laneKey]*laneSlot{}
	current := map[laneKey]string{}
	for i := range read.slots {
		slot := &read.slots[i]
		released, err := r.lane(slot.key).Write([]byte(slot.text))
		if err != nil {
			return nil, false, err
		}
		// The last field of a lane in this event is the one a held tail
		// is added to, should the lane end here.
		slots[slot.key] = slot
		current[slot.key] = string(released)
		slot.set(string(released))
	}
	for _, doc := range read.documents {
		governed, ok, err := r.document(doc.value)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			r.unread[doc.name]++
			r.documentFailed = true
			continue
		}
		doc.set(governed)
	}

	if read.closeAll || len(read.closes) > 0 {
		ending := map[int]bool{}
		for _, group := range read.closes {
			ending[group] = true
		}
		tails, err = r.closeLanes(func(key laneKey) bool { return read.closeAll || ending[key.group] }, slots, current)
		if err != nil {
			return nil, false, err
		}
	}
	return tails, len(read.slots) > 0 || len(read.documents) > 0, nil
}

// End releases what is still held when the stream is over: at its
// terminator, or because the provider simply stopped.
func (r *LaneRelay) End() ([]StreamTail, error) {
	return r.closeLanes(func(laneKey) bool { return true }, nil, nil)
}

func (r *LaneRelay) readStamp(ev map[string]any, names ...string) {
	if len(r.stamp) > 0 {
		return
	}
	// The first event that carries an identity wins: it is constant across
	// a response, and Azure opens with a chunk in which it is blank.
	if first, _ := ev[names[0]].(string); first == "" {
		if second, _ := ev[names[1]].(string); second == "" {
			return
		}
	}
	for _, name := range names {
		if v, ok := ev[name]; ok && v != nil && v != "" {
			r.stamp[name] = v
		}
	}
}

// document governs a whole JSON value that arrived in one event.
//
// It is written out as JSON, governed as one complete text, and read back,
// so everything in it is scanned — keys and numbers as well as strings —
// and a value restored into it lands escaped. If what comes back does not
// parse, the original goes on unchanged and the caller is told: the value
// was inspected, but what reached the client is not what was governed.
func (r *LaneRelay) document(v any) (any, bool, error) {
	g := r.newGovernor(TextJSON)
	r.all = append(r.all, g)
	return GovernDocument(g, v)
}

// GovernDocument is document for a relay that keeps its own governors:
// Gemini's, in httpapi, whose function calls arrive as whole objects the
// way Ollama's do. g must be new and made for TextJSON; what it released
// is the document the caller received and belongs in the receipt beside
// the text lanes'.
func GovernDocument(g *StreamGovernor, v any) (any, bool, error) {
	// Arguments given as a string are a document already written out.
	if s, ok := v.(string); ok {
		released, err := g.Write([]byte(s))
		if err != nil {
			return nil, false, err
		}
		tail, err := g.Close()
		if err != nil {
			return nil, false, err
		}
		return string(released) + string(tail), true, nil
	}
	var text bytes.Buffer
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, false, nil
	}
	released, err := g.Write(bytes.TrimSpace(text.Bytes()))
	if err != nil {
		return nil, false, err
	}
	tail, err := g.Close()
	if err != nil {
		return nil, false, err
	}
	dec := json.NewDecoder(bytes.NewReader(append(released, tail...)))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, false, nil
	}
	return out, true, nil
}

// closeLanes releases what is held for the lanes that end here. Text goes
// back into the field it belongs to when this event has one, and otherwise
// out in an event of its own, ahead of this one — the words came before
// the stop.
func (r *LaneRelay) closeLanes(match func(laneKey) bool, slots map[laneKey]*laneSlot, current map[laneKey]string) ([]StreamTail, error) {
	var keys []laneKey
	for key := range r.open {
		if match(key) {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.group != b.group {
			return a.group < b.group
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.sub < b.sub
	})
	var tails []StreamTail
	for _, key := range keys {
		tail, err := r.open[key].Close()
		delete(r.open, key)
		if err != nil {
			return nil, err
		}
		if len(tail) == 0 {
			continue
		}
		if slot := slots[key]; slot != nil {
			current[key] += string(tail)
			slot.set(current[key])
			continue
		}
		tails = append(tails, r.tail(key, string(tail)))
	}
	return tails, nil
}

// tail builds the event that carries a lane's held text.
func (r *LaneRelay) tail(key laneKey, text string) StreamTail {
	marshal := func(v any) []byte {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return bytes.TrimSpace(b.Bytes())
	}
	switch r.format {
	case StreamResponses:
		e := r.responsesTail(key, text)
		kind, _ := e["type"].(string)
		return StreamTail{Event: kind, Payload: marshal(e)}

	case StreamAnthropic:
		return StreamTail{Event: "content_block_delta", Payload: marshal(map[string]any{
			"type":  "content_block_delta",
			"index": key.group,
			"delta": map[string]any{"type": key.kind, anthropicDeltaField[key.kind]: text},
		})}

	case StreamOllama:
		e := map[string]any{"done": false}
		for name, v := range r.stamp {
			e[name] = v
		}
		switch key.kind {
		case laneOllamaContent:
			e["message"] = map[string]any{"role": "assistant", "content": text}
		case laneOllamaThinking:
			e["message"] = map[string]any{"role": "assistant", "content": "", "thinking": text}
		default:
			e[key.kind] = text
		}
		return StreamTail{Payload: marshal(e)}
	}

	choice := map[string]any{"index": key.group}
	switch key.kind {
	case laneLegacyText:
		choice["text"] = text
	case laneToolArgs:
		choice["delta"] = map[string]any{"tool_calls": []any{map[string]any{
			"index": key.sub, "function": map[string]any{"arguments": text},
		}}}
	case laneFunctionArgs:
		choice["delta"] = map[string]any{"function_call": map[string]any{"arguments": text}}
	default:
		choice["delta"] = map[string]any{key.kind: text}
	}
	e := map[string]any{"object": "chat.completion.chunk", "choices": []any{choice}}
	if key.kind == laneLegacyText {
		e["object"] = "text_completion"
	}
	for name, v := range r.stamp {
		e[name] = v
	}
	return StreamTail{Payload: marshal(e)}
}

// Released is everything the lanes emitted, in the order each lane was
// first needed: what the caller received, and so what the receipt covers.
func (r *LaneRelay) Released() []byte {
	var out []byte
	for _, g := range r.all {
		out = append(out, g.Released()...)
	}
	return out
}

// Findings is every lane's findings. Repeats of a class are left for the
// engine to merge, keeping the strongest decision.
func (r *LaneRelay) Findings() []receipt.Finding {
	var out []receipt.Finding
	for _, g := range r.all {
		out = append(out, g.Findings()...)
	}
	return out
}

// Truncated reports whether any lane was cut short.
func (r *LaneRelay) Truncated() bool {
	for _, g := range r.all {
		if g.Truncated() {
			return true
		}
	}
	return false
}

// SubstitutionFailed reports that a value the policy asked to substitute
// reached the caller as it arrived, in a lane or in a document.
func (r *LaneRelay) SubstitutionFailed() bool {
	for _, g := range r.all {
		if g.SubstitutionFailed() {
			return true
		}
	}
	return r.documentFailed
}

// Unread names what was forwarded without being read, or is empty.
func (r *LaneRelay) Unread() string { return DescribeUnread(r.unread) }

// DescribeUnread names what was forwarded without being read, in a fixed
// order so two receipts for the same reply say the same thing.
func DescribeUnread(unread map[string]int) string {
	if len(unread) == 0 {
		return ""
	}
	// The names are the provider's JSON keys and end up inside a signed
	// receipt, so they are held to what a field name looks like and the
	// list to a length somebody can read. A key that is not a plain name
	// is counted without being quoted.
	counts := map[string]int{}
	for name, n := range unread {
		if !plainFieldName(name) {
			name = "(unnamed)"
		}
		counts[name] += n
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	const most = 12
	more := 0
	if len(names) > most {
		more, names = len(names)-most, names[:most]
	}
	parts := make([]string, 0, len(names)+1)
	for _, name := range names {
		parts = append(parts, fmt.Sprintf("%s x%d", name, counts[name]))
	}
	if more > 0 {
		parts = append(parts, fmt.Sprintf("and %d other fields", more))
	}
	return strings.Join(parts, ", ")
}

func plainFieldName(name string) bool {
	if name == "" || len(name) > 40 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return true
}

// A stream that could not be read to its end.
//
// Every relay reads a stream a line at a time and bounds the line, because
// an unterminated one would otherwise be read into memory without limit.
// Past the bound the read fails; so does a connection that drops. The
// hosted relay returned an error at that point and issued no receipt at
// all, for a reply some of which the caller already held. `lyntway proxy`
// did not look at the error: the stream simply stopped, and it signed a
// receipt that said the reply was complete. Both are the outcome this path
// exists to prevent — a stream inspected in part with nothing true said
// about the rest.
//
// What is true is said three ways now. The receipt is truncated, which
// already means "the digests cover a prefix of what the provider sent". It
// carries a degraded component giving the reason, because the findings on
// it are not the findings of the whole reply: what followed the cut was
// never read. And the caller is sent an error in the stream's own shape
// where it has one, so a client raises it instead of rendering half a
// reply as a whole one.

// StreamCutCode is the error code a caller is sent when a stream is ended
// because it could not be read.
const StreamCutCode = "lyntway_stream_cut"

// StreamUnresolvedCode is the error code a caller is sent when a stream
// is ended because a possible credential in it never resolved. See
// ErrStreamUnresolved.
const StreamUnresolvedCode = "lyntway_stream_unresolved"

// StreamBlockedCode is the error code a caller is sent when a stream is
// ended because it carried something the policy refuses to release.
const StreamBlockedCode = "lyntway_blocked"

// StreamUnresolved says, for a receipt and for the caller, why a stream
// was ended with ErrStreamUnresolved.
func StreamUnresolved() string {
	// Two things are held back for cause: what may be the start of a
	// credential, and a value that has not ended and cannot be released in
	// part. This said only the first, and the second reaches it too.
	return fmt.Sprintf("something held back in it, the start of what may have been a credential or a value that had not "+
		"ended, neither completed nor proved harmless within %d bytes, which is the most this relay holds back; "+
		"no policy refused it", MaxStreamBuffer)
}

// StreamReadFailure says, for a receipt and for the caller, why reading a
// stream stopped. limit is the longest line the relay reads.
func StreamReadFailure(err error, limit int) string {
	if errors.Is(err, bufio.ErrTooLong) {
		return fmt.Sprintf("one line of it was longer than %d bytes, which is the most this relay reads as one event", limit)
	}
	// Not the error's own text: it can name addresses, and it is going
	// into a signed receipt and to the caller.
	return "the connection it was arriving on failed before it was complete"
}

// StreamCutComponent is how a receipt says a reply was ended early because
// it could not be read.
//
// Degraded, though nothing was forwarded unread. Everything the caller
// received was inspected; the part that was never read never arrived
// either. But a receipt that said full would be read as an account of the
// provider's reply, and it is an account of the part before the cut.
func StreamCutComponent(reason string) receipt.Component {
	return receipt.Component{
		Name:   "stream-read",
		Health: receipt.HealthDegraded,
		Detail: "this reply was ended early because it could not be read to its end: " + reason +
			". What reached the caller before that was inspected; nothing after it was read or forwarded",
	}
}

// CutEvent is the event that tells a caller its stream was ended by this
// relay, in the shape the stream's own format uses for an error, so that
// the caller's client raises it. A format with no such shape, or one not
// yet recognised, gets the relay's own.
func (r *LaneRelay) CutEvent(reason string) StreamTail {
	return r.ErrorEvent(StreamCutCode, EndedEarly(reason))
}

// EndedEarly is the sentence a caller is sent when this relay ends a
// stream for a reason that is not a policy's.
func EndedEarly(reason string) string {
	return "Lyntway ended this response early: " + reason + "."
}

// ErrorEvent is an error of this relay's own making, sent inside a stream.
//
// # One shape
//
// Every error this service originates says {"error":{"code","message"}}.
// The HTTP ones always did. The ones sent inside a stream did not: a cut
// by policy and an unreadable format went out as {"type","message"}, and
// the read failures added later took each provider's own shape, so a
// caller handling errors from this service had four things to look for
// depending on which of them it had met.
//
// Now each carries that object, with the same two fields in it. Where the
// stream's own format has an error shape, the event is ALSO that — the
// provider's fields sit beside ours, or inside the same object — because
// a provider's client raises on its own shape and renders anything else
// as a reply that merely stopped. So an application can read
// error.code from every one of them, and an SDK that knows nothing about
// this service still fails loudly.
//
// # The one exception
//
// Ollama's JSON lines. Its clients read "error" as a string and raise it;
// an object there is not something they know what to do with. The line
// carries the code beside it.
func (r *LaneRelay) ErrorEvent(code, message string) StreamTail {
	marshal := func(v any) []byte {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return bytes.TrimSpace(b.Bytes())
	}
	switch r.format {
	case StreamOpenAI:
		// OpenAI's SDKs raise on a chunk that carries an error object,
		// and its own has a type and a param beside the code.
		return StreamTail{Event: "error", Payload: marshal(map[string]any{"error": map[string]any{
			"code": code, "message": message, "type": code, "param": nil,
		}})}
	case StreamAnthropic:
		// Anthropic's error event names its kind under error.type.
		return StreamTail{Event: "error", Payload: marshal(map[string]any{
			"type": "error", "error": map[string]any{"code": code, "message": message, "type": code},
		})}
	case StreamResponses:
		// The Responses API's error event is flat and numbered.
		e := map[string]any{"type": "error", "code": code, "message": message, "param": nil,
			"error": map[string]any{"code": code, "message": message}}
		if st := &r.responses; st.sequenced {
			e["sequence_number"] = st.seqNext + st.seqShift
			st.seqShift++
		}
		return StreamTail{Event: "error", Payload: marshal(e)}
	case StreamOllama:
		return StreamTail{Payload: marshal(map[string]any{"error": "lyntway: " + message, "code": code})}
	}
	return StreamTail{Event: "error", Payload: StreamErrorPayload(code, message)}
}

// StreamErrorPayload is the one shape with nothing beside it, for a
// stream whose format is not known or has no error shape of its own.
func StreamErrorPayload(code, message string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{"error": map[string]any{"code": code, "message": message}})
	return bytes.TrimSpace(b.Bytes())
}

// UnreadStreamComponent is how a receipt says part of a stream went past
// unread.
//
// Degraded rather than unavailable: the text was read, and that is most of
// what a reply is. But a receipt that said full over a part nobody read
// would be claiming an inspection that did not happen.
func UnreadStreamComponent(unread string) receipt.Component {
	return receipt.Component{
		Name:   "stream-content",
		Health: receipt.HealthDegraded,
		Detail: "the text of this reply was inspected and restored; these parts of it were forwarded without " +
			"being read: " + unread,
	}
}
