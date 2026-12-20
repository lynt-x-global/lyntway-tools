package govern

import (
	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// Text that travels with a request and is not in its body.
//
// The engine governs the bytes it is handed, and a caller hands it the
// body. Two things carry content and are not that. A URL's query string
// went to the provider unread — a search term, a customer's address in a
// lookup — under a receipt that said full. And a form-encoded body is
// handed over as it travels, where an @ is %40 and a space is +, so no
// rule matched an address or a card typed the way it is embossed; that
// was marked degraded, which is honest and found nothing.
//
// An Aside is one such value, decoded, given to the engine beside the
// content. It is scanned with the same rules and decided by the same
// policy, and what is found goes on the same receipt. What may be done to
// it is the caller's to say, because the caller knows what it is:
//
//   - Transform: substitute in it where the policy substitutes, and hand
//     the result back. Off, a value the policy substitutes is recorded as
//     found and left alone.
//   - Enforce: a class the policy refuses or holds in it refuses or holds
//     the whole action. Off, it is recorded as found and passed.
//
// Only the rules read an aside. The model tier is not asked about it; it
// reads sentences, and these are values.

// Aside is one piece of such text.
type Aside struct {
	Text []byte

	// Transform substitutes in the text where the policy substitutes.
	Transform bool

	// Enforce lets a class the policy refuses or holds in this text refuse
	// or hold the action.
	Enforce bool

	// Shortfall names a component to report, degraded, when the policy
	// asked for a substitution in this text and Transform was off, so the
	// receipt does not read as though everything the policy asked for was
	// done. Left empty where leaving the value alone is the rule and not a
	// shortfall — a payments route — and nothing is reported.
	Shortfall receipt.Component
}

// asideOutcome is what governing the asides of one request came to.
type asideOutcome struct {
	// texts is each aside after governing, in the order given.
	texts [][]byte
	// findings is by class, with what was done.
	findings []receipt.Finding
	// shortfalls are the components to report.
	shortfalls []receipt.Component
}

// governAsides scans each aside and does to it what it permits.
func (e *Engine) governAsides(req Request, ruleset *detect.Ruleset, policy *Policy) (asideOutcome, error) {
	var out asideOutcome
	if len(req.Asides) == 0 {
		return out, nil
	}
	approved := approvedSet(req.Approved)
	byClass := map[string]*receipt.Finding{}
	var order []string
	reported := map[string]bool{}

	for _, aside := range req.Asides {
		text := aside.Text
		// Read through encodings as the body is: a query string is where a
		// key travels base64- or double-encoded. See decoded.go.
		scanned, decoding := ruleset.ScanDecoded(text)
		if decoding.Exhausted && !reported[ComponentDecoding] {
			reported[ComponentDecoding] = true
			out.shortfalls = append(out.shortfalls, decodingShortfall)
		}
		spans := withoutSubstitutes(scanned, text, req.Scope)

		var toTokenize []detect.Span
		decisions := make([]receipt.Decision, len(spans))
		for i, sp := range spans {
			d := decideSpan(policy, req.Action.Target, req.KeyID, sp, approved)
			switch d {
			case receipt.DecisionBlock, receipt.DecisionRequireApproval:
				if !aside.Enforce {
					// Found, and passed: this text is not one the action
					// is refused over.
					d = receipt.DecisionLogOnly
				}
			case receipt.DecisionTokenize:
				putBack := canPutBack(req.Scope, sp, d)
				if aside.Transform && !req.Inspect && req.Scope != nil && putBack {
					toTokenize = append(toTokenize, sp)
				} else if aside.Transform && !req.Inspect && req.Scope != nil && aside.Enforce {
					// Decoded, and it cannot be put back in its own form:
					// refused, as in the body, rather than released under
					// a substitution that did not happen.
					d = receipt.DecisionBlock
				} else {
					d = receipt.DecisionLogOnly
					if !req.Inspect && aside.Shortfall.Name != "" && !reported[aside.Shortfall.Name] {
						reported[aside.Shortfall.Name] = true
						out.shortfalls = append(out.shortfalls, aside.Shortfall)
					}
					// The caller permitted a substitution here and the
					// policy asked for one; only the encoding stopped it.
					// That is not the caller's rule for this text — an
					// empty Shortfall says leaving it alone is the rule,
					// as on a payments route, and there Transform is off
					// — so it is reported on its own account, as the body
					// path would have reported it by refusing. A query
					// value is the case: it may be substituted, never
					// refuses, and names no shortfall of its own.
					if aside.Transform && !putBack && !req.Inspect && req.Scope != nil && !reported[ComponentDecodedValues] {
						reported[ComponentDecodedValues] = true
						out.shortfalls = append(out.shortfalls, decodedValuesShortfall)
					}
				}
			case receipt.DecisionRedact:
				// Removal is not done here; recorded as found.
				d = receipt.DecisionLogOnly
			}
			decisions[i] = d
		}
		if len(toTokenize) > 0 {
			applied, err := applySubstitutes(req.Scope, text, toTokenize)
			if err != nil {
				return out, err
			}
			text = applied
		}
		out.texts = append(out.texts, text)

		for i, sp := range spans {
			class := string(sp.Class)
			f := byClass[class]
			if f == nil {
				f = &receipt.Finding{Class: class, Decision: decisions[i]}
				byClass[class] = f
				order = append(order, class)
			}
			f.Count++
			f.Decision = strongest(f.Decision, decisions[i])
		}
	}
	for _, class := range order {
		out.findings = append(out.findings, *byClass[class])
	}
	return out, nil
}
