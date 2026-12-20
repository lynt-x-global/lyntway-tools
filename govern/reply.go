package govern

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// A model's reply read whole, governed the way one that streams is.
//
// # What the two paths disagreed about
//
// A value the model itself introduces — a card number nobody sent it. A
// streamed reply substituted it: the governor that restores the caller's
// own values knows where each one landed, so everything else in the text
// is the far end's, and is substituted like any other value. A reply read
// whole was restored and then only inspected. The reason given was that
// tokenising it "would re-substitute the caller's own values", which was
// true of the tool this path had — a scan of bytes after restoring cannot
// tell a value just handed back from one appearing for the first time —
// and was never a decision that the model's own values should pass. So
// the same call returned a substitute with stream on and the value itself
// with stream off.
//
// Decided on 9 December 2026: a reply read whole substitutes what the
// model introduced, exactly as a streamed one does, on model routes only.
// The caller of this function decides what a model route is. Not a tool
// result, which is substituted wholesale on its own path; not a payments
// route; not witness mode, where nothing is substituted.
//
// # How
//
// By the governor a stream uses, one per string. The reply is JSON; each
// string in it is decoded, governed as one complete text — restored,
// scanned, the values that were not restored substituted — and encoded
// again, so a value lands escaped for exactly where it sits. A string that
// is itself a JSON document, a tool call's arguments, is walked the same
// way one level down. That is the walk RestoreReply has always made, now
// with a second thing to do at each string, and it is the same function.
//
// Object keys are restored and nothing more. A key is the name of a field,
// not the data under it, and a detector reading it cannot tell: "jsonrpc"
// was once reported as a person and rewritten, which left valid JSON that
// was no longer the message it had been.

// ErrReplyNotJSON means a reply is not a JSON document, and nothing in it
// was substituted.
//
// On purpose. A model route also returns things that are not text: speech
// as audio, an image, a body still compressed. Governed as bytes, a run
// of them that happened to match a rule would be replaced, and the caller
// would be handed a file this service had corrupted. A stream is only
// ever substituted inside the text fields of a format that was
// recognised; this is the same line, drawn for a reply read whole. The
// caller restores and inspects such a reply as it always has.
var ErrReplyNotJSON = errors.New("govern: the reply is not a JSON document, so nothing in it is substituted")

// GovernedReply is a reply read whole, after governing.
type GovernedReply struct {
	// Content is what the caller is to receive.
	Content []byte
	// Findings is what each string's governor found, with what was done
	// about it: log_only for a value put back or left as it was, tokenize
	// for one substituted. Repeats of a class are left for the engine to
	// merge.
	Findings []receipt.Finding
	// SubstitutionFailed means a value the policy asked to substitute went
	// out as it arrived.
	SubstitutionFailed bool
}

// GovernReply governs a model's reply that was read whole.
//
// ErrStreamUnsafe means the reply holds something the policy refuses to
// release. Nothing is returned for it: the caller refuses the whole reply,
// as it always has when a reply is read whole. ErrReplyNotJSON means the
// reply is not a document; see the error.
func (e *Engine) GovernReply(scope *tokenize.Scope, body []byte, opts ...StreamOption) (*GovernedReply, error) {
	out := &GovernedReply{}
	govern := func(text []byte, context TextContext) ([]byte, error) {
		all := append(append([]StreamOption(nil), opts...), WithTextContext(context))
		if isEncodedData(text) {
			// A file, written out as text: an image a model generated,
			// audio, an embedding packed as base64. A megabyte of that
			// holds, by chance, runs that match a rule for a short
			// identifier, and replacing one hands the caller an image
			// this service has corrupted. It is recorded as it always was
			// and nothing in it is substituted — which is also what a
			// stream does with such a part, where it does not read it at
			// all.
			all = append(all, WithObserveOnly(true))
		}
		g := e.NewRestoringStreamGovernor(scope, all...)
		released, err := g.Whole(text)
		if err != nil {
			return nil, err
		}
		out.Findings = append(out.Findings, g.Findings()...)
		out.SubstitutionFailed = out.SubstitutionFailed || g.SubstitutionFailed()
		return released, nil
	}

	if !json.Valid(body) {
		return nil, ErrReplyNotJSON
	}

	var value func(text string) (string, error)
	value = func(text string) (string, error) {
		if isDocument(text) {
			inner, err := rewriteStrings([]byte(text), func(literal []byte, key bool) ([]byte, error) {
				return governLiteral(scope, literal, key, value)
			})
			return string(inner), err
		}
		governed, err := govern([]byte(text), TextPlain)
		return string(governed), err
	}
	content, err := rewriteStrings(body, func(literal []byte, key bool) ([]byte, error) {
		return governLiteral(scope, literal, key, value)
	})
	if err != nil {
		return nil, err
	}
	out.Content = content
	return out, nil
}

// governLiteral is one string literal of a reply being governed: a key is
// restored, a value is handed to value, and a string that comes back as
// it went in is left in the provider's own bytes.
func governLiteral(scope *tokenize.Scope, literal []byte, key bool, value func(string) (string, error)) ([]byte, error) {
	if key {
		return restoreLiteral(scope, literal)
	}
	var text string
	if err := json.Unmarshal(literal, &text); err != nil || text == "" {
		return literal, nil
	}
	governed, err := value(text)
	if err != nil {
		return nil, err
	}
	if governed == text {
		return literal, nil
	}
	return jsonString(governed), nil
}

// encodedDataFloor is the shortest string taken for encoded data. Below
// it a string of letters and digits is an identifier or a word, and is
// governed like any other.
const encodedDataFloor = 256

// isEncodedData reports whether a string is binary data written out as
// text: long, and made of the base64 and hex alphabets and line breaks
// and nothing else worth counting.
//
// By its alphabet and not by an absence of spaces, because prose in
// Chinese or Japanese has none either and must still be governed as
// prose. One character in fifty may be something else, which is room for
// the "data:image/png;base64," in front of a data URL and not for a
// sentence.
func isEncodedData(text []byte) bool {
	if len(text) < encodedDataFloor {
		return false
	}
	other := 0
	for _, c := range text {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '+', c == '/', c == '=', c == '-', c == '_', c == '\r', c == '\n':
		default:
			other++
		}
	}
	return other*50 <= len(text)
}

// isDocument reports whether a decoded string is itself a JSON document: a
// tool call's arguments, or a model asked to answer in JSON.
func isDocument(text string) bool {
	trimmed := bytes.TrimSpace([]byte(text))
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed)
}
