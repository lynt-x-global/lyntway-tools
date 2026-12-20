package govern

import (
	"bytes"
	"encoding/json"

	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// Putting a value back where a token was, in the form the place needs.
//
// # What was wrong
//
// Restoring was byte for byte: find the token, write the stored value over
// it. That is right for prose on a wire nobody parses, and it was applied
// to JSON. A reply is a JSON document, the model's words are a string
// inside it, and a tool call's arguments are a second JSON document inside
// that string. A stored value holding a quote, a backslash or a line break
// — a postal address has line breaks — written into any of those as it
// stands ends the string early or puts a raw control character in it, and
// the customer's client fails to parse a reply this service broke.
//
// The streamed path had the opposite fault for the same reason. It reads
// text after decoding it out of its event, puts the stored value in, and
// encodes the event again — so a value that was stored already escaped
// came out escaped twice, and the caller was handed literal backslashes.
//
// # What a stored value is
//
// Whatever bytes the detector matched. A request to a model is JSON, and
// it is scanned as bytes, so a value found in it is stored the way it was
// written there: escaped once. A value found somewhere that was not JSON
// is stored raw. Nothing records which, so it is read off the value: if it
// is legal as the inside of a JSON string and has an escape in it, it is
// taken to be escaped and is decoded; otherwise it is taken as it stands.
// The one case that reads wrong is a raw value that happens to spell a
// legal escape — a Windows path such as C:\new, captured from a body that
// was not JSON — and byte-for-byte restoring read that one wrong too.
//
// # The rule
//
// Decode the stored value once, to what it actually is, and then encode it
// for where it is going: not at all for prose, once for the inside of a
// JSON string, and once per level for a document inside a document. The
// buffered path and the streamed path now do the same thing by the same
// function, which is the only way they stay agreeing.

// trueValue is a stored value as the text it stands for.
func trueValue(stored []byte) []byte {
	if bytes.IndexByte(stored, '\\') < 0 {
		// No escape in it, so decoding could change nothing.
		return stored
	}
	quoted := make([]byte, 0, len(stored)+2)
	quoted = append(append(append(quoted, '"'), stored...), '"')
	var decoded string
	if json.Unmarshal(quoted, &decoded) != nil {
		// Not legal inside a JSON string: it was never escaped.
		return stored
	}
	return []byte(decoded)
}

// jsonStringBody is text as the inside of a JSON string: escaped, without
// the quotes.
func jsonStringBody(text []byte) []byte {
	quoted := jsonString(string(text))
	return quoted[1 : len(quoted)-1]
}

// jsonString is text as a JSON string literal.
//
// Not json.Marshal, which escapes <, > and & for a browser that is not
// there: legal, and it would hand a tool "a \u0026 b" for a value it gave
// us as "a & b".
func jsonString(text string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(text); err != nil {
		// Encoding a string does not fail; if it ever did, an empty
		// string is a legal one and a broken document is not.
		return []byte(`""`)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// mapRestored rewrites each restored value and returns the marks moved to
// match, so a detector can still tell a value just handed back from one
// appearing for the first time.
func mapRestored(content []byte, marks []tokenize.Restored, rewrite func([]byte) []byte) ([]byte, []tokenize.Restored) {
	if len(marks) == 0 {
		return content, marks
	}
	out := make([]byte, 0, len(content))
	moved := make([]tokenize.Restored, 0, len(marks))
	prev := 0
	for _, m := range marks {
		out = append(out, content[prev:m.Start]...)
		value := rewrite(content[m.Start:m.End])
		moved = append(moved, tokenize.Restored{Start: len(out), End: len(out) + len(value)})
		out = append(out, value...)
		prev = m.End
	}
	return append(out, content[prev:]...), moved
}

// restoreInContext restores the tokens in text that is known to be prose
// or the text of a JSON document, each value in the form that needs.
func restoreInContext(scope *tokenize.Scope, text []byte, context TextContext) ([]byte, []tokenize.Restored, error) {
	restored, marks, err := scope.RestoreMarking(text)
	if err != nil {
		return nil, nil, err
	}
	switch context {
	case TextPlain:
		restored, marks = mapRestored(restored, marks, trueValue)
	case TextJSON:
		restored, marks = mapRestored(restored, marks, func(v []byte) []byte { return jsonStringBody(trueValue(v)) })
	}
	return restored, marks, nil
}

// RestoreReply puts the caller's own values back into a reply read whole.
//
// A reply that is JSON is restored string by string: each string is
// decoded, restored as the prose or the nested document it is, and encoded
// again, so every value arrives escaped for exactly where it sits. A reply
// that is not JSON is restored byte for byte, as it always was.
//
// Bytes that hold no token are not touched. A reply with none in it comes
// back identical, and in one that has some, every string without a token —
// and everything that is not a string — is copied as it arrived, whatever
// spacing or escapes the provider chose.
func RestoreReply(scope *tokenize.Scope, body []byte) ([]byte, error) {
	// Asked of the scope, not of the text's shape alone: a name's
	// substitute has no shape, and a reply holding only those came back
	// from here untouched.
	if scope.CountSubstitutes(body) == 0 {
		return append([]byte(nil), body...), nil
	}
	if !json.Valid(body) {
		return scope.Restore(body)
	}
	return restoreDocument(scope, body)
}

// restoreDocument restores the strings of a document known to be valid
// JSON.
func restoreDocument(scope *tokenize.Scope, doc []byte) ([]byte, error) {
	return rewriteStrings(doc, func(literal []byte, _ bool) ([]byte, error) {
		return restoreLiteral(scope, literal)
	})
}

// restoreLiteral restores one string literal, and returns it untouched —
// in whatever spacing and escapes the provider chose — if it holds no
// token.
func restoreLiteral(scope *tokenize.Scope, literal []byte) ([]byte, error) {
	if scope.CountSubstitutes(literal) == 0 {
		return literal, nil
	}
	var text string
	if err := json.Unmarshal(literal, &text); err != nil {
		return literal, nil
	}
	restored, err := restoreString(scope, text)
	if err != nil {
		return nil, err
	}
	return jsonString(restored), nil
}

// rewriteStrings walks a document known to be valid JSON and replaces each
// string literal with what rewrite returns for it. Everything that is not
// a string is copied as it arrived.
//
// The one walk, used both to restore a reply and to govern one (reply.go),
// so the two cannot come to disagree about where a string starts and ends.
// key says the literal is an object's key: the name of a field rather than
// the data under it.
func rewriteStrings(doc []byte, rewrite func(literal []byte, key bool) ([]byte, error)) ([]byte, error) {
	out := make([]byte, 0, len(doc))
	for i := 0; i < len(doc); {
		if doc[i] != '"' {
			out = append(out, doc[i])
			i++
			continue
		}
		// Outside a string a quote opens one; inside, the only quote that
		// is not escaped closes it.
		end := i + 1
		for end < len(doc) && doc[end] != '"' {
			if doc[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(doc) {
			// Cannot happen in valid JSON; copied rather than guessed at.
			return append(out, doc[i:]...), nil
		}
		literal := doc[i : end+1]
		i = end + 1

		// A string followed by a colon is a key. Nothing else in JSON is.
		next := i
		for next < len(doc) && (doc[next] == ' ' || doc[next] == '\t' || doc[next] == '\n' || doc[next] == '\r') {
			next++
		}
		rewritten, err := rewrite(literal, next < len(doc) && doc[next] == ':')
		if err != nil {
			return nil, err
		}
		out = append(out, rewritten...)
	}
	return out, nil
}

// restoreString restores one decoded string: as a document if it is one —
// a tool call's arguments, or a model asked to answer in JSON — and as
// prose otherwise.
func restoreString(scope *tokenize.Scope, text string) (string, error) {
	trimmed := bytes.TrimSpace([]byte(text))
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		inner, err := restoreDocument(scope, []byte(text))
		return string(inner), err
	}
	restored, _, err := restoreInContext(scope, []byte(text), TextPlain)
	return string(restored), err
}
