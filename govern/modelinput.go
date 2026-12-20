package govern

import (
	"encoding/json"
	"unicode/utf16"
	"unicode/utf8"
)

// What the model tier is given to read.
//
// # Why not the whole content
//
// Until 11 December 2026 the analyzer was sent Request.Content as it
// stood. For a reply read whole that is the provider's JSON: keys,
// identifiers, enum values, token counts, and opaque fields the provider
// writes for itself. A Gemini part carries a thoughtSignature — a few
// hundred characters of base64 the model reads back on the next turn —
// on every part; the Responses API carries encrypted_content; every shape
// carries ids. A named-entity model can find nothing in any of that, and
// it is the slow part: its time grows with what it is handed. Live tests
// against Azure OpenAI and Gemini found request receipts full and reply
// receipts degraded, "the analyzer did not answer in time", over replies
// a sentence long. The budget was being spent on base64.
//
// A streamed reply never had the problem in that form, because what it
// hands the engine is the text of its lanes and not the events around
// them. But a tool call's arguments are a lane and a JSON document, so
// the model tier read their braces and keys as prose there too.
//
// # What is not given to it, and why that is not a weaker receipt
//
// The rules still scan every byte of Content: a card number inside a
// signature, an id or a key is found exactly as before. Only the model's
// input is narrowed, and only by things that are not words somebody wrote:
//
//   - JSON structure: keys, numbers, booleans, punctuation. A key is the
//     name of a field, not the data under it (see jsonkeys.go for what
//     reading one as data once broke).
//   - Encoded data: a file written out as text (isEncodedData).
//   - Opaque tokens: one unbroken run of identifier or base64 alphabet,
//     with letters and digits both, long enough that it is not a word
//     (isOpaqueToken). Ids, signatures, encrypted blobs.
//
// Every other string value goes to it, at whatever depth and under
// whatever key, including inside a document held in a string. Fields are
// chosen by what they hold rather than by name, because a name-based list
// is one a provider can outgrow without anybody noticing — a new field of
// prose that is on no list would simply stop being read, under a receipt
// that said the model tier ran. A field this file does not know is read.
//
// So a receipt whose model tier answered still says nothing it did not
// do: the model read every piece of text in the reply. What it did not
// read is not text, and the rules read that.

// TextRange is a half-open range of bytes in Request.Content.
type TextRange struct{ Start, End int }

// ModelInput names the parts of Request.Content the model tier reads.
//
// Nil on a Request means all of Content, which is right for anything
// that is prose already. Ranges must be in order and must not overlap;
// any that are not, or that fall outside Content, are dropped rather
// than guessed at.
type ModelInput struct {
	Ranges []TextRange
}

// modelSeparator is written between two ranges in what the analyzer is
// sent. A blank line, so that the end of one string and the start of the
// next are not read as one sentence: "Priya" closing one part and "Raman"
// opening the next are not a name. A span the analyzer reports across a
// separator is dropped for the same reason.
const modelSeparator = "\n\n"

// opaqueTokenFloor is the shortest unbroken run taken for an identifier
// rather than a word. Ids from the providers measured are 28 characters
// and longer (msg_…, chatcmpl-…, call_…, resp_…); a medical licence or
// a national id number, which the model tier is asked to find, is
// shorter. Below the floor a string is read, whatever it looks like.
const opaqueTokenFloor = 24

// ModelInputForJSON is the model tier's input for a JSON document: every
// string value that is text, at every depth, and nothing else. Nil when
// content is not a JSON document, which leaves the model tier reading all
// of it as before.
func ModelInputForJSON(content []byte) *ModelInput {
	if !json.Valid(content) {
		return nil
	}
	return &ModelInput{Ranges: textRangesOfJSON(content, 0, nil)}
}

// ModelInputForStream is the model tier's input for a stream governed by
// governors, whose Released bytes, concatenated in this order, are the
// Content of its receipt.
//
// A lane of prose is read whole, unless the whole of it is an identifier
// or encoded data (see modelMaterial). A lane holding a JSON document — a
// tool call's arguments — is read as a document: its string values and
// not its structure. A document that does not parse as released (a
// stream cut part way through one) is read whole rather than guessed at,
// which is what it was before this existed.
func ModelInputForStream(governors []*StreamGovernor) *ModelInput {
	in := &ModelInput{}
	at := 0
	for _, g := range governors {
		released := g.Released()
		start, end := at, at+len(released)
		at = end
		if start == end {
			continue
		}
		if g.context == TextJSON && json.Valid(released) {
			in.Ranges = textRangesOfJSON(released, start, in.Ranges)
			continue
		}
		// A lane is not always prose. The Responses relay governs each
		// string of a whole response object as a text of its own, ids
		// and all, so a lane can be one identifier from end to end.
		if !modelMaterial(released) {
			continue
		}
		in.Ranges = append(in.Ranges, TextRange{start, end})
	}
	return in
}

// ModelInput is ModelInputForStream over every governor this relay used.
func (r *LaneRelay) ModelInput() *ModelInput { return ModelInputForStream(r.all) }

// textRangesOfJSON appends to out the range of every string value in doc
// that is model material, shifted by base. doc must be valid JSON.
func textRangesOfJSON(doc []byte, base int, out []TextRange) []TextRange {
	for i := 0; i < len(doc); {
		if doc[i] != '"' {
			i++
			continue
		}
		end := i + 1
		for end < len(doc) && doc[end] != '"' {
			if doc[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(doc) {
			return out
		}
		open := i
		i = end + 1

		// A string followed by a colon is a key. Nothing else in JSON is.
		next := i
		for next < len(doc) && (doc[next] == ' ' || doc[next] == '\t' || doc[next] == '\n' || doc[next] == '\r') {
			next++
		}
		if next < len(doc) && doc[next] == ':' {
			continue
		}

		raw := doc[open+1 : end]
		text, at := decodeJSONString(raw)
		if len(text) == 0 {
			continue
		}
		if isDocument(string(text)) {
			// A document written into a string: a tool call's arguments.
			// Its values are found in the decoded text and carried back to
			// where they sit in the raw bytes, so the model reads the
			// values and not the escaped braces around them.
			for _, r := range textRangesOfJSON(text, 0, nil) {
				out = append(out, TextRange{base + open + 1 + at[r.Start], base + open + 1 + at[r.End]})
			}
			continue
		}
		if !modelMaterial(text) {
			continue
		}
		out = append(out, TextRange{base + open + 1, base + end})
	}
	return out
}

// modelMaterial reports whether a decoded string value is text the model
// tier can read: not a file written out as text, and not an identifier.
func modelMaterial(text []byte) bool {
	return !isEncodedData(text) && !isOpaqueToken(text)
}

// isOpaqueToken reports whether text is one unbroken run of an
// identifier's or base64's alphabet, with letters and digits both, at
// least opaqueTokenFloor long: an id, a signature, an encrypted blob.
//
// Letters and digits both, because a word has no digits and a number has
// no letters, and either may be what somebody wrote. Without a colon in
// the alphabet, so a URL is still read. With a dot, so a JWT is not.
func isOpaqueToken(text []byte) bool {
	if len(text) < opaqueTokenFloor {
		return false
	}
	letter, digit := false, false
	for _, c := range text {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9':
			digit = true
		case c == '+', c == '/', c == '=', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return letter && digit
}

// decodeJSONString decodes the inside of a JSON string literal, and says
// for each decoded byte where in raw the escape or character that produced
// it begins. at has one more entry than the decoded text, for its end.
// Nil when raw is not a valid literal's inside.
func decodeJSONString(raw []byte) (text []byte, at []int) {
	text = make([]byte, 0, len(raw))
	at = make([]int, 0, len(raw)+1)
	for i := 0; i < len(raw); {
		c := raw[i]
		if c != '\\' {
			text = append(text, c)
			at = append(at, i)
			i++
			continue
		}
		if i+1 >= len(raw) {
			return nil, nil
		}
		start := i
		var decoded []byte
		switch raw[i+1] {
		case '"', '\\', '/':
			decoded = []byte{raw[i+1]}
			i += 2
		case 'b':
			decoded, i = []byte{'\b'}, i+2
		case 'f':
			decoded, i = []byte{'\f'}, i+2
		case 'n':
			decoded, i = []byte{'\n'}, i+2
		case 'r':
			decoded, i = []byte{'\r'}, i+2
		case 't':
			decoded, i = []byte{'\t'}, i+2
		case 'u':
			r, ok := hex4(raw, i+2)
			if !ok {
				return nil, nil
			}
			i += 6
			if utf16.IsSurrogate(r) {
				if lo, ok := hex4(raw, i+2); ok && i+1 < len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
					if pair := utf16.DecodeRune(r, lo); pair != utf8.RuneError {
						r = pair
						i += 6
					}
				}
			}
			decoded = utf8.AppendRune(nil, r)
		default:
			return nil, nil
		}
		for range decoded {
			at = append(at, start)
		}
		text = append(text, decoded...)
	}
	at = append(at, len(raw))
	return text, at
}

func hex4(raw []byte, i int) (rune, bool) {
	if i+4 > len(raw) {
		return 0, false
	}
	var r rune
	for _, c := range raw[i : i+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}

// modelPiece is one range of Content as it sits in what the analyzer was
// sent.
type modelPiece struct {
	at      int // where the piece starts in what the analyzer was sent
	content TextRange
}

// text assembles the analyzer's input from in over content.
func (in *ModelInput) text(content []byte) ([]byte, []modelPiece) {
	var out []byte
	var pieces []modelPiece
	last := 0
	for _, r := range in.Ranges {
		if r.Start < last || r.End <= r.Start || r.End > len(content) {
			continue
		}
		if len(out) > 0 {
			out = append(out, modelSeparator...)
		}
		pieces = append(pieces, modelPiece{at: len(out), content: r})
		out = append(out, content[r.Start:r.End]...)
		last = r.End
	}
	return out, pieces
}

// toContent moves a span the analyzer reported, in the offsets of what it
// was sent, to the offsets of Content. False when it does not lie wholly
// inside one piece: across a separator it is two strings read as one.
//
// A zero-length span is a verdict on the whole message — the injection
// classifier's marker — and stays where the analyzer put it, at the start.
func toContent(start, end int, pieces []modelPiece) (int, int, bool) {
	if start == end {
		return start, end, start == 0
	}
	for _, p := range pieces {
		n := p.content.End - p.content.Start
		if start >= p.at && end <= p.at+n {
			shift := p.content.Start - p.at
			return start + shift, end + shift, true
		}
	}
	return 0, 0, false
}
