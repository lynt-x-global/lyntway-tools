package govern

import (
	"errors"
	"fmt"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// Findings that were not in the content as written.
//
// detect.ScanDecoded reads through base64, hex, percent-encoding, escapes,
// invisible characters, lookalike letters and split literals, and reports
// what it finds at the original encoded bytes. Two things follow for the
// engine, and both are about the receipt not claiming more than happened.
//
// A substitute can be put back only where the decoder can encode it the
// way the value was: a key alone in a base64 value, a percent-encoded key
// in a URL. Where it cannot — a key inside a base64 blob of other data, or
// two encodings deep — replacing the span would rewrite data the policy
// never asked about, and leaving it would release the value under a
// receipt that says it was substituted. Neither is acceptable, so a
// finding the policy would substitute or remove and that cannot be
// rewritten is refused instead: nothing leaves, and the receipt says
// block, which is what happened.
//
// And a decoder that stopped at one of its limits did not read everything.
// That is reported as a component that did not fully run, so the mode
// reads degraded rather than full.
//
// Where it is used: the body (engine.go) and the asides (aside.go). Not
// the stream governor (stream.go), which scans a buffer that grows as
// bytes arrive and releases a prefix once nothing in it can still become a
// finding; a base64 run is undecidable until it ends, and a value decoded
// across a boundary already released cannot be put back. Streams are
// replies, which this release does not read through.

// ComponentDecoding names the decoding pass, reported when a limit stopped
// it with content still left to decode.
const ComponentDecoding = "decoding"

// ComponentDecodedValues names what was not done to a value found only
// after decoding: the policy substitutes it, it cannot be written back in
// the form it came in, and nothing refused the action over it, so it went
// as it was.
const ComponentDecodedValues = "decoded-values"

var decodedValuesShortfall = receipt.Component{
	Name:   ComponentDecodedValues,
	Health: receipt.HealthDegraded,
	Detail: "a value the policy substitutes was found inside an encoding it could not be written back into; " +
		"it was recorded and forwarded as it was",
}

var decodingShortfall = receipt.Component{
	Name:   ComponentDecoding,
	Health: receipt.HealthDegraded,
	Detail: "a decoding limit was reached; some encoded content was not read",
}

// withDecodingShortfall reports a decoding pass that stopped at a limit.
func withDecodingShortfall(components []receipt.Component, health receipt.Health) ([]receipt.Component, receipt.Health) {
	return withCallerComponents(components, health, []receipt.Component{decodingShortfall})
}

// substituteFor is what replaces a span under a decision: the scope's
// token, or the redaction marker.
//
// Tokenize is deterministic for a scope and value, so asking for the token
// here and again in alter gives the same one; the mapping it records for a
// value that is then refused instead is a mapping nobody will hold a token
// for.
func substituteFor(scope *tokenize.Scope, s detect.Span, decision receipt.Decision) (string, error) {
	if decision == receipt.DecisionTokenize {
		if scope == nil {
			return "", tokenize.ErrScopeRequired
		}
		return scope.Tokenize(s.Class, s.Value)
	}
	return "[REDACTED:" + string(s.Class) + "]", nil
}

// canPutBack reports whether the substitute for a span can be written in
// its place. Always for a plain span. For a decoded one, asked with the
// substitute it would actually get, because Rewritable is true of the span
// and a particular substitute can still be unwritable — a base64 run whose
// alphabet was guessed refuses one that needs a '+' or a '-'.
func canPutBack(scope *tokenize.Scope, s detect.Span, decision receipt.Decision) bool {
	if s.Decoded == nil {
		return true
	}
	if !s.Decoded.Rewritable() {
		return false
	}
	r, err := substituteFor(scope, s, decision)
	if err != nil {
		// No scope: alter fails on that, as it always has, and says why.
		return true
	}
	_, ok := s.Decoded.Rewrite(r)
	return ok
}

// refuseUnrewritable turns a substitution the content cannot carry into a
// refusal: a decoded finding the policy would tokenise or redact, whose
// encoded span cannot be rewritten in its own form.
//
// A span inside the name of a JSON field is left alone, as alter leaves
// it: nothing would be rewritten there whatever the policy said, so there
// is nothing that could fail to happen.
//
// Not applied under inspection, which substitutes nothing and so promises
// nothing it could fail to deliver.
func refuseUnrewritable(p *Policy, req Request, spans []detect.Span, approved approvedValues,
	findings []receipt.Finding, decision receipt.Decision) ([]receipt.Finding, receipt.Decision) {
	var keys []keyRange
	keysRead := false
	refused := map[string]bool{}
	for _, s := range spans {
		if s.Decoded == nil {
			continue
		}
		d := decideSpan(p, req.Action.Target, req.KeyID, s, approved)
		if d != receipt.DecisionTokenize && d != receipt.DecisionRedact {
			continue
		}
		if !keysRead {
			keys, keysRead = jsonObjectKeys(req.Content), true
		}
		if withinKey(s.Start, s.End, keys) {
			continue
		}
		if !canPutBack(req.Scope, s, d) {
			refused[string(s.Class)] = true
		}
	}
	if len(refused) == 0 {
		return findings, decision
	}
	out := make([]receipt.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		if refused[out[i].Class] {
			out[i].Decision = strongest(out[i].Decision, receipt.DecisionBlock)
		}
	}
	return out, strongest(decision, receipt.DecisionBlock)
}

// applySubstitutes tokenises spans in text, writing each decoded one back
// in its own form. The spans are the ones canPutBack allowed.
func applySubstitutes(scope *tokenize.Scope, text []byte, spans []detect.Span) ([]byte, error) {
	if scope == nil {
		return nil, tokenize.ErrScopeRequired
	}
	out := make([]byte, 0, len(text))
	prev := 0
	for _, s := range spans {
		if s.Start < prev {
			return nil, fmt.Errorf("govern: spans overlap at offset %d", s.Start)
		}
		if s.End > len(text) {
			return nil, errors.New("govern: span extends past the end of content")
		}
		r, err := substituteFor(scope, s, receipt.DecisionTokenize)
		if err != nil {
			return nil, fmt.Errorf("govern: tokenising: %w", err)
		}
		if s.Decoded != nil {
			rw, ok := s.Decoded.Rewrite(r)
			if !ok {
				return nil, fmt.Errorf("govern: a value decoded from %s cannot be rewritten in place", s.Decoded.Via)
			}
			r = rw
		}
		out = append(out, text[prev:s.Start]...)
		out = append(out, r...)
		prev = s.End
	}
	return append(out, text[prev:]...), nil
}
