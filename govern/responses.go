package govern

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// OpenAI's Responses API, streamed.
//
// # What happened to it before
//
// POST /v1/responses with stream:true answers in events typed
// "response.…". None of them has a "choices" key and none is one of
// Anthropic's, so the stream was never recognised, every event was held,
// and at the end the whole reply was refused as an unknown format. Honest,
// and it meant nothing built on the Responses API could stream through
// this service or through `lyntway proxy`.
//
// # Why it is not one more laneEvent reader
//
// Every other format sends each piece of text once. This one sends it up
// to five times: a fragment at a time in *.delta events, then whole in the
// matching *.done, whole again in response.content_part.done, again inside
// the item of response.output_item.done, and once more inside the response
// object of response.completed. A client may assemble its answer from any
// of them — OpenAI's own SDKs read the last.
//
// So the copies have to agree. A delta lane restores a token to the
// caller's value; a whole copy forwarded as it arrived would hand the same
// caller the token in the same reply, and the receipt would be signed over
// only one of the two. And they must not be governed independently either:
// a value the model wrote once would be counted five times, and a value
// just restored — which a second governor cannot tell from one appearing
// for the first time — would be substituted again in the copy.
//
// The rule here: a lane is governed once. Its whole-form copies are
// replaced with exactly what the lane released, provided the copy is, byte
// for byte, what the lane was fed. A copy that matches no lane — a server
// that sends no deltas, or text that differs — is governed on its own and
// remembered, so the next copy of it is the same again.
//
// # Everything that is not a text lane
//
// The response object and the output items carry a good deal besides the
// model's words: the caller's own instructions and tool definitions echoed
// back (in whatever substituted form they were sent, so they hold tokens),
// annotations, the queries and results of hosted tools. Each such field is
// governed whole, as a JSON document, the way an Ollama tool call's
// arguments are — restored, scanned and put back — and once per distinct
// value, because response.created, response.in_progress and
// response.completed repeat the same echo.
//
// # What is not read
//
// Named, and it makes the receipt degraded:
//
//   - any event type not listed in this file. That includes audio, a
//     partial image, and the shell tool's command and output events;
//   - an output item or content part of a type not listed here. It is
//     still scanned as text, but an image or a file inside it was not
//     looked at, and a type added next year is unread until somebody
//     decides otherwise;
//   - logprobs, when asked for: the reply again, token by token;
//   - a reasoning item's encrypted_content. Nothing here can read it, and
//     Anthropic's redacted_thinking — the same thing — is classed as
//     content nobody read. It is forwarded untouched, because the model
//     has to be able to read it back.
//
// # What this was written from
//
// The streaming events reference at
// https://developers.openai.com/api/reference/resources/responses/streaming-events/
// (where platform.openai.com/docs/api-reference/responses-streaming now
// redirects), read on 9 December 2026: its event list and the example
// payload of each. No real OpenAI endpoint has been called. The list of
// output item types below is from the item shapes those examples show and
// is deliberately short for that reason.

// responsesEventPrefix is what every event of the format but "error" is
// named with.
const responsesEventPrefix = "response."

// responsesLane is one kind of text the format streams: fragments in
// "<kind>.delta" events under "delta", then the whole in "<kind>.done".
type responsesLane struct {
	// whole is the field of the .done event that repeats the text.
	whole string
	// sub is the event field that numbers texts within one output item,
	// where an item can hold several.
	sub string
	// json means the text is a JSON document: a call's arguments.
	json bool
}

// The lanes, keyed by event name without its .delta or .done. The key is
// also the lane's kind, so the event that carries a lane's held text can
// be named from it.
var responsesLanes = map[string]responsesLane{
	"response.output_text":                {whole: "text", sub: "content_index"},
	"response.refusal":                    {whole: "refusal", sub: "content_index"},
	"response.reasoning_text":             {whole: "text", sub: "content_index"},
	"response.reasoning_summary_text":     {whole: "text", sub: "summary_index"},
	"response.function_call_arguments":    {whole: "arguments", json: true},
	"response.mcp_call_arguments":         {whole: "arguments", json: true},
	"response.custom_tool_call_input":     {whole: "input"},
	"response.code_interpreter_call_code": {whole: "code"},
}

var (
	// Beside the payload of any event: which event, where in the response
	// it belongs, and the random padding OpenAI adds so an event's length
	// says nothing about the token inside it.
	responsesEventFraming = map[string]bool{
		"type": true, "sequence_number": true, "item_id": true, "output_index": true,
		"content_index": true, "summary_index": true, "annotation_index": true,
		"obfuscation": true,
	}
	// Events that carry the response object.
	responsesLifecycle = map[string]bool{
		"response.created": true, "response.queued": true, "response.in_progress": true,
		"response.completed": true, "response.failed": true, "response.incomplete": true,
	}
	// The three that end a response: nothing more can arrive in any lane.
	responsesTerminal = map[string]bool{
		"response.completed": true, "response.failed": true, "response.incomplete": true,
	}
	// Progress notices for hosted tools: an item id and an index, nothing
	// else. What the tool was asked and what it answered arrive in the
	// item. A field beside those that holds text is still named unread.
	responsesStatusEvents = map[string]bool{
		"response.file_search_call.in_progress": true, "response.file_search_call.searching": true,
		"response.file_search_call.completed":  true,
		"response.web_search_call.in_progress": true, "response.web_search_call.searching": true,
		"response.web_search_call.completed": true,
		"response.mcp_call.in_progress":      true, "response.mcp_call.completed": true, "response.mcp_call.failed": true,
		"response.mcp_list_tools.in_progress": true, "response.mcp_list_tools.completed": true,
		"response.mcp_list_tools.failed":              true,
		"response.code_interpreter_call.in_progress":  true,
		"response.code_interpreter_call.interpreting": true,
		"response.code_interpreter_call.completed":    true,
		"response.image_generation_call.in_progress":  true,
		"response.image_generation_call.generating":   true,
		"response.image_generation_call.completed":    true,
		// "Carries no summary content", in the reference's words.
		"response.compaction.compacting": true,
	}

	// A content part's own text, by part type: which lane it repeats and
	// the field it sits in.
	responsesPartText = map[string]struct{ lane, field string }{
		"output_text":    {"response.output_text", "text"},
		"refusal":        {"response.refusal", "refusal"},
		"reasoning_text": {"response.reasoning_text", "text"},
		"summary_text":   {"response.reasoning_summary_text", "text"},
	}
	// An output item's own text, for the items that hold one.
	responsesItemText = map[string]struct{ lane, field string }{
		"function_call":         {"response.function_call_arguments", "arguments"},
		"mcp_call":              {"response.mcp_call_arguments", "arguments"},
		"custom_tool_call":      {"response.custom_tool_call_input", "input"},
		"code_interpreter_call": {"response.code_interpreter_call_code", "code"},
	}
	// Output items that are text and structure throughout, and are read
	// whole as documents.
	responsesItemDocuments = map[string]bool{
		"web_search_call": true, "file_search_call": true, "mcp_list_tools": true,
	}
)

// responsesText is a finished text: what arrived, and what the caller was
// sent for it.
type responsesText struct{ raw, governed string }

type responsesState struct {
	// raw is what each open lane has been fed, kept so a whole-form copy
	// can be recognised as the same text.
	raw      map[laneKey]*strings.Builder
	finished map[laneKey]responsesText
	// itemIDs is each output item's id, which an event made here has to
	// carry: clients file a delta under it.
	itemIDs map[int]string
	// governed is every document already governed, by the hash of what
	// arrived.
	governed map[[sha256.Size]byte]any
	// pending is the events made while handling the current one.
	pending []StreamTail

	// The format numbers its events and clients may check the order. An
	// event made here takes the next number, and every event after it is
	// moved up by one, so the numbers stay what they were: consecutive.
	sequenced bool
	seqNext   int64
	seqShift  int64
}

func newResponsesState() responsesState {
	return responsesState{
		raw:      map[laneKey]*strings.Builder{},
		finished: map[laneKey]responsesText{},
		itemIDs:  map[int]string{},
		governed: map[[sha256.Size]byte]any{},
	}
}

// responsesName is an event type as a name a receipt can carry.
func responsesName(kind string) string {
	return orName(strings.ReplaceAll(strings.TrimPrefix(kind, responsesEventPrefix), ".", "_"), "event")
}

// responsesEvent governs one event of a Responses stream, in place.
func (r *LaneRelay) responsesEvent(ev map[string]any) ([]StreamTail, bool, error) {
	st := &r.responses
	st.pending = nil
	kind, _ := ev["type"].(string)
	group := intField(ev["output_index"])

	var original int64
	sequenced := false
	if n, ok := ev["sequence_number"].(json.Number); ok {
		if v, err := n.Int64(); err == nil {
			original, sequenced = v, true
			st.sequenced, st.seqNext = true, v
		}
	}
	if id, _ := ev["item_id"].(string); id != "" {
		if _, placed := ev["output_index"]; placed {
			st.itemIDs[group] = id
		}
	}

	// read is the fields of this event that were governed.
	read := map[string]bool{}
	changed := false
	var err error

	deltaOf, isDelta := strings.CutSuffix(kind, ".delta")
	doneOf, isDone := strings.CutSuffix(kind, ".done")
	deltaLane, deltaKnown := responsesLanes[deltaOf]
	doneLane, doneKnown := responsesLanes[doneOf]
	laneFor := func(name string, lane responsesLane) laneKey {
		key := laneKey{group: group, kind: name}
		if lane.sub != "" {
			key.sub = intField(ev[lane.sub])
		}
		return key
	}

	switch {
	case isDelta && deltaKnown:
		text, ok := ev["delta"].(string)
		if !ok {
			// Not a fragment of text. Whatever it is falls to the check
			// below and is named.
			break
		}
		key := laneFor(deltaOf, deltaLane)
		released, werr := r.lane(key).Write([]byte(text))
		if werr != nil {
			return nil, false, werr
		}
		st.fed(key, text)
		ev["delta"], changed = string(released), true
		read["delta"] = true

	case isDone && doneKnown:
		key := laneFor(doneOf, doneLane)
		if doneLane.json {
			// The function's name, which the caller declared itself.
			read["name"] = true
		}
		text, ok := ev[doneLane.whole].(string)
		if !ok {
			// The lane is over all the same.
			err = r.responsesFinish(key)
			break
		}
		var whole string
		if whole, err = r.responsesWhole(key, text); err == nil {
			ev[doneLane.whole], changed = whole, true
			read[doneLane.whole] = true
		}

	case responsesLifecycle[kind]:
		response, ok := ev["response"].(map[string]any)
		if !ok {
			break
		}
		if responsesTerminal[kind] {
			err = r.responsesFinishWhere(func(laneKey) bool { return true })
		}
		if err == nil {
			err = r.responsesResponse(response)
		}
		changed, read["response"] = true, true

	case kind == "response.output_item.added", kind == "response.output_item.done":
		item, ok := ev["item"].(map[string]any)
		if !ok {
			break
		}
		if id, _ := item["id"].(string); id != "" {
			st.itemIDs[group] = id
		}
		if kind == "response.output_item.done" {
			err = r.responsesFinishWhere(func(key laneKey) bool { return key.group == group })
		}
		if err == nil {
			err = r.responsesItem(group, item)
		}
		changed, read["item"] = true, true

	case kind == "response.content_part.added", kind == "response.content_part.done":
		if part, ok := ev["part"].(map[string]any); ok {
			err = r.responsesPart(group, intField(ev["content_index"]), part)
			changed, read["part"] = true, true
		}

	case kind == "response.reasoning_summary_part.added", kind == "response.reasoning_summary_part.done":
		if part, ok := ev["part"].(map[string]any); ok {
			err = r.responsesPart(group, intField(ev["summary_index"]), part)
			changed, read["part"] = true, true
		}

	case kind == "response.output_text.annotation.added":
		// A citation: a title, an address, a file name. Read whole.
		if annotation, present := ev["annotation"]; present && holdsText(annotation) {
			governed, ok, gerr := r.responsesValue(annotation)
			switch {
			case gerr != nil:
				err = gerr
			case ok:
				ev["annotation"], changed = governed, true
				read["annotation"] = true
			default:
				r.documentFailed = true
			}
		}

	case responsesStatusEvents[kind]:

	case kind == "error":
		// The provider's own diagnostic, as Anthropic's is.
		read["code"], read["message"], read["param"] = true, true, true

	default:
		// Named once, as itself, and not again field by field below.
		for name := range ev {
			read[name] = true
		}
		r.unread[responsesName(kind)]++
	}
	if err != nil {
		return nil, false, err
	}

	for name, value := range ev {
		if !responsesEventFraming[name] && !read[name] && holdsText(value) {
			r.unread[name]++
		}
	}

	tails := st.pending
	st.pending = nil
	if sequenced {
		if st.seqShift != 0 {
			ev["sequence_number"] = json.Number(strconv.FormatInt(original+st.seqShift, 10))
			changed = true
		}
		st.seqNext = original + 1
	}
	return tails, changed, nil
}

func (st *responsesState) fed(key laneKey, text string) {
	b := st.raw[key]
	if b == nil {
		b = &strings.Builder{}
		st.raw[key] = b
	}
	b.WriteString(text)
}

// responsesFinish ends a lane: what it still held goes out as a delta of
// its own, ahead of the event being handled, and the whole of what it was
// fed and what it released is kept for the copies that follow.
func (r *LaneRelay) responsesFinish(key laneKey) error {
	g, open := r.open[key]
	if !open {
		return nil
	}
	st := &r.responses
	tail, err := g.Close()
	delete(r.open, key)
	if err != nil {
		return err
	}
	raw := ""
	if b := st.raw[key]; b != nil {
		raw = b.String()
	}
	delete(st.raw, key)
	st.finished[key] = responsesText{raw: raw, governed: string(g.Released())}
	if len(tail) > 0 {
		st.pending = append(st.pending, r.tail(key, string(tail)))
	}
	return nil
}

// responsesFinishWhere ends every open lane that matches, in a fixed
// order.
func (r *LaneRelay) responsesFinishWhere(match func(laneKey) bool) error {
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
	for _, key := range keys {
		if err := r.responsesFinish(key); err != nil {
			return err
		}
	}
	return nil
}

// responsesWhole is what to send in place of a text that arrived whole.
//
// If it is the text a lane was fed, it is what that lane released: the
// caller gets the same words whichever copy its client reads, and the
// text is counted once. Otherwise it is governed here, as one complete
// text, and remembered for the copies after it.
func (r *LaneRelay) responsesWhole(key laneKey, text string) (string, error) {
	if err := r.responsesFinish(key); err != nil {
		return "", err
	}
	st := &r.responses
	if done, ok := st.finished[key]; ok && done.raw == text {
		return done.governed, nil
	}
	if text == "" {
		return "", nil
	}
	context := TextPlain
	if jsonLane(key.kind) {
		context = TextJSON
	}
	governed, err := r.governWhole(text, context)
	if err != nil {
		return "", err
	}
	st.finished[key] = responsesText{raw: text, governed: governed}
	return governed, nil
}

// governWhole governs one complete text with a governor of its own.
func (r *LaneRelay) governWhole(text string, context TextContext) (string, error) {
	g := r.newGovernor(context)
	r.all = append(r.all, g)
	released, err := g.Write([]byte(text))
	if err != nil {
		return "", err
	}
	tail, err := g.Close()
	if err != nil {
		return "", err
	}
	return string(released) + string(tail), nil
}

// responsesValue governs a value that arrived whole and is not a lane's
// text: a string as prose, anything else as a JSON document. Once per
// distinct value — the response object is sent three times, and counting
// the caller's own instructions three times would describe a reply that
// was never sent. ok false means it could not be put back governed and
// goes on as it arrived.
func (r *LaneRelay) responsesValue(v any) (any, bool, error) {
	var written bytes.Buffer
	enc := json.NewEncoder(&written)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, false, nil
	}
	sum := sha256.Sum256(written.Bytes())
	st := &r.responses
	if governed, seen := st.governed[sum]; seen {
		return governed, true, nil
	}
	var governed any
	if text, isString := v.(string); isString {
		out, err := r.governWhole(text, TextPlain)
		if err != nil {
			return nil, false, err
		}
		governed = out
	} else {
		out, ok, err := r.document(v)
		if err != nil || !ok {
			return nil, ok, err
		}
		governed = out
	}
	st.governed[sum] = governed
	return governed, true, nil
}

// responsesFields governs every field of an object that holds text and is
// not in skip, in a fixed order: what the governors released, in the order
// they were made, is what the receipt is issued over.
func (r *LaneRelay) responsesFields(obj map[string]any, skip map[string]bool) error {
	names := make([]string, 0, len(obj))
	for name, value := range obj {
		if !skip[name] && holdsText(value) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		governed, ok, err := r.responsesValue(obj[name])
		if err != nil {
			return err
		}
		if !ok {
			r.unread[name]++
			r.documentFailed = true
			continue
		}
		obj[name] = governed
	}
	return nil
}

// responsesResponse governs the response object of a lifecycle event: its
// output item by item, and everything else — the echo of the request, the
// status, an error — field by field.
func (r *LaneRelay) responsesResponse(response map[string]any) error {
	switch output := response["output"].(type) {
	case nil:
	case []any:
		for index, o := range output {
			item, ok := o.(map[string]any)
			if !ok {
				r.unread["output"]++
				continue
			}
			if err := r.responsesItem(index, item); err != nil {
				return err
			}
		}
	default:
		if holdsText(output) {
			r.unread["output"]++
		}
	}
	return r.responsesFields(response, map[string]bool{"output": true})
}

// responsesItem governs one output item.
func (r *LaneRelay) responsesItem(group int, item map[string]any) error {
	kind, _ := item["type"].(string)
	skip := map[string]bool{}
	parts := func(field string) error {
		skip[field] = true
		switch list := item[field].(type) {
		case nil:
		case []any:
			for index, p := range list {
				part, ok := p.(map[string]any)
				if !ok {
					r.unread["part"]++
					continue
				}
				if err := r.responsesPart(group, index, part); err != nil {
					return err
				}
			}
		default:
			if holdsText(list) {
				r.unread[field]++
			}
		}
		return nil
	}

	own, hasText := responsesItemText[kind]
	switch {
	case kind == "message":
		if err := parts("content"); err != nil {
			return err
		}
	case kind == "reasoning":
		if err := parts("summary"); err != nil {
			return err
		}
		if err := parts("content"); err != nil {
			return err
		}
		skip["encrypted_content"] = true
		if sealed, _ := item["encrypted_content"].(string); sealed != "" {
			r.unread["encrypted_content"]++
		}
	case hasText:
		skip[own.field] = true
		switch text := item[own.field].(type) {
		case nil:
		case string:
			whole, err := r.responsesWhole(laneKey{group: group, kind: own.lane}, text)
			if err != nil {
				return err
			}
			item[own.field] = whole
		default:
			if holdsText(text) {
				r.unread[own.field]++
			}
		}
	case responsesItemDocuments[kind]:
	default:
		r.unread["item_"+orName(kind, "untyped")]++
	}
	return r.responsesFields(item, skip)
}

// responsesPart governs one content part of an item, or one part of a
// reasoning summary.
func (r *LaneRelay) responsesPart(group, index int, part map[string]any) error {
	kind, _ := part["type"].(string)
	// logprobs is the text again, a token at a time. Named, and left as it
	// arrived: governing it would find nothing whole and count it twice.
	skip := map[string]bool{"logprobs": true}
	if holdsText(part["logprobs"]) {
		r.unread["logprobs"]++
	}
	own, known := responsesPartText[kind]
	if !known {
		r.unread["part_"+orName(kind, "untyped")]++
		return r.responsesFields(part, skip)
	}
	skip[own.field] = true
	switch text := part[own.field].(type) {
	case nil:
	case string:
		whole, err := r.responsesWhole(laneKey{group: group, kind: own.lane, sub: index}, text)
		if err != nil {
			return err
		}
		part[own.field] = whole
	default:
		if holdsText(text) {
			r.unread[own.field]++
		}
	}
	return r.responsesFields(part, skip)
}

// responsesTail is the event that carries a lane's held text: a delta of
// the lane's own kind, placed and numbered so a client files it with the
// ones the provider sent.
func (r *LaneRelay) responsesTail(key laneKey, text string) map[string]any {
	st := &r.responses
	e := map[string]any{"type": key.kind + ".delta", "output_index": key.group, "delta": text}
	if id := st.itemIDs[key.group]; id != "" {
		e["item_id"] = id
	}
	if sub := responsesLanes[key.kind].sub; sub != "" {
		e[sub] = key.sub
	}
	if key.kind == "response.output_text" {
		// Always present on this event in the reference, empty unless
		// asked for.
		e["logprobs"] = []any{}
	}
	if st.sequenced {
		e["sequence_number"] = st.seqNext + st.seqShift
		st.seqShift++
	}
	return e
}
