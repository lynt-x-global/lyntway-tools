package govern

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// A second tier of detection, for the things no pattern can enumerate.
//
// # Why the rules can never be enough
//
// A card number carries a checksum. An AWS key carries a vendor prefix. A
// name carries nothing: "Priya Raman" and "Project Voyager" are the same
// shape, and telling them apart needs the surrounding sentence rather than
// the string. The same is true of a street address, an organisation, and
// personal data written in a language the ruleset was not built for.
//
// Those need a model. So the engine takes analyzers alongside its rules.
//
// # What must not be lost by adding one
//
// A receipt's value rests on being re-derivable: the ruleset digest pins
// exactly which patterns ran, so an auditor in September can reproduce a
// decision made in March. A model does not have that property. Weights can
// be pinned, and the arithmetic underneath still varies with batching, with
// hardware, and with the version of a runtime nobody recorded.
//
// If probabilistic findings were merged into the same list and presented
// identically, every receipt would silently inherit the weaker property and
// the strongest claim the product makes would quietly stop being true.
//
// So they are kept apart in the data. A finding from the rules carries no
// detector; a finding from an analyzer names the one that produced it. Both
// are real. They are not the same kind of evidence, and the receipt says
// which is which.
//
// # What happens when the model is down
//
// Nothing dramatic, and that is the point. An analyzer that fails or times
// out is reported unhealthy, the receipt's mode becomes degraded, and the
// rules still run. A customer's traffic is not held up because an inference
// service is restarting, and a receipt from that window never claims the
// scan was complete.
//
// That machinery already existed for exactly this shape of problem. This is
// the first thing to use it.

// Analyzer is a probabilistic detector.
//
// Implementations are expected to be remote: a model server, a sidecar, an
// inference endpoint. The interface is deliberately small so a customer can
// point at their own rather than ours.
type Analyzer interface {
	// Name identifies this analyzer in receipts. It appears on every
	// finding it produces, so it should name the thing an operator would
	// recognise — "presidio", "ner-en", not "analyzer1".
	Name() string

	// Analyze returns spans found in content.
	//
	// Must honour the context deadline. A detector that ignores it becomes
	// the reason a governed request never returns.
	Analyze(ctx context.Context, content []byte) ([]detect.Span, error)

	// Health reports whether this analyzer is currently usable. Called once
	// per governed action, so it must be cheap and must not block.
	Health() receipt.Health
}

// AnalyzerBudget bounds how long the second tier may take, by size.
//
// Short on purpose. This sits in the request path of a customer's own
// traffic, and a governance layer that adds a second of latency gets
// removed no matter how good its detection is. A slow analyzer is treated
// exactly like a broken one: the rules still ran, the receipt says
// degraded, and the request goes on.
//
// It was one fixed 800 ms until 19 December 2026, and the production walk
// that day found about two receipts in five degraded at no load. The
// model's time grows with what it reads: measured with two threads, a
// sentence took about 100 ms, a 550-character paragraph about 300 ms and
// 2 KB about 1.1 s, and Azure's vCPUs are slower than the machine that
// measured it. A single figure either cut off every long prompt or let a
// short one wait for nothing, so the deadline is a base, plus an amount
// per kilobyte of what the model is actually sent, up to a ceiling. Each
// is a setting (server/main.go), to be set from the scan times the
// analyzer now logs.
type AnalyzerBudget struct {
	Base  time.Duration
	PerKB time.Duration
	Max   time.Duration
}

// DefaultAnalyzerBudget is a second, a second per kilobyte, at most three.
var DefaultAnalyzerBudget = AnalyzerBudget{Base: time.Second, PerKB: time.Second, Max: 3 * time.Second}

// For is the deadline for n bytes of model input. A zero Base or Max, or a
// negative PerKB, takes the default's; a PerKB of zero is a flat deadline.
func (b AnalyzerBudget) For(n int) time.Duration {
	if b.Base <= 0 {
		b.Base = DefaultAnalyzerBudget.Base
	}
	if b.PerKB < 0 {
		b.PerKB = DefaultAnalyzerBudget.PerKB
	}
	if b.Max <= 0 {
		b.Max = DefaultAnalyzerBudget.Max
	}
	d := b.Base + time.Duration(int64(b.PerKB)*int64(n)/1024)
	if d > b.Max {
		d = b.Max
	}
	return d
}

// AnalyzerFailure is why an analyzer that was called did not answer, in
// the words a receipt may carry.
//
// A fixed list, because the alternative was the error's own text. The
// acceptance walk of December 2026 stopped the model tier and read the
// next receipt: its analyzer component said
//
//	Post "http://host.docker.internal:9460/scan": dial tcp
//	192.168.65.254:9460: connect: connection refused
//
// in governance.detector.components[].detail — a deployment's internal
// host name, address and port, inside a signed document whose whole purpose
// is to be handed to a customer, their auditor and whoever is across the
// table from them. A Go error is written for an operator and says whatever
// the library that made it thought an operator would want.
//
// The detail was already free text that every verifier displays and none
// interprets, so these are new sentences in an old field and not a new
// value anywhere a verifier branches. What the error actually said goes to
// the operator's log, with the receipt it belongs to; see
// Config.OnAnalyzerFailure.
type AnalyzerFailure string

const (
	// AnalyzerUnreachable: no connection could be made to it.
	AnalyzerUnreachable AnalyzerFailure = "the analyzer could not be reached"
	// AnalyzerTimedOut: it was asked and did not answer inside the time
	// this request could wait.
	AnalyzerTimedOut AnalyzerFailure = "the analyzer did not answer in time"
	// AnalyzerAnsweredError: it answered, with a status that is not
	// success.
	AnalyzerAnsweredError AnalyzerFailure = "the analyzer answered with an error"
	// AnalyzerUnreadableAnswer: it answered success with something that is
	// not an answer.
	AnalyzerUnreadableAnswer AnalyzerFailure = "the analyzer's answer could not be read"
	// AnalyzerFailed: it failed and nothing here can say which of those it
	// was. The weakest statement, and so the one an error nobody
	// classified gets.
	AnalyzerFailed AnalyzerFailure = "the analyzer failed"
)

// AnalyzerError is an analyzer's error with the reason a receipt may give
// for it. An Analyzer that knows why it failed returns one; Err is the
// underlying error and is logged, never signed.
type AnalyzerError struct {
	Reason AnalyzerFailure
	Err    error
}

func (e *AnalyzerError) Error() string {
	if e.Err == nil {
		return string(e.Reason)
	}
	return string(e.Reason) + ": " + e.Err.Error()
}

func (e *AnalyzerError) Unwrap() error { return e.Err }

// AnalyzerFailureOf is the reason a receipt gives for err.
//
// An analyzer's own classification is taken when it is one of the reasons
// above and replaced with AnalyzerFailed when it is not: Analyzer is an
// interface a customer may implement, and a reason of their own wording
// would put back the free text this exists to keep out. Without one, a
// deadline is recognised and so is a connection that could not be made,
// and everything else is a failure with no further description. Nothing of
// err's text is ever returned.
func AnalyzerFailureOf(err error) AnalyzerFailure {
	var classified *AnalyzerError
	if errors.As(err, &classified) {
		switch classified.Reason {
		case AnalyzerUnreachable, AnalyzerTimedOut, AnalyzerAnsweredError, AnalyzerUnreadableAnswer:
			return classified.Reason
		}
		return AnalyzerFailed
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return AnalyzerTimedOut
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return AnalyzerUnreachable
	}
	return AnalyzerFailed
}

// AnalyzerFailureEvent is one analyzer failing during one governed action,
// as the operator's log is told about it.
type AnalyzerFailureEvent struct {
	// ChainID and ReceiptID name the receipt whose detail carries Reason,
	// so the error can be found from the receipt and the receipt from the
	// error.
	ChainID, ReceiptID string
	Analyzer           string
	Reason             AnalyzerFailure
	// Err is the error as the analyzer returned it. It may name internal
	// hosts and addresses, which is why it is here and not on the receipt.
	Err error
}

// runAnalyzers collects spans from the probabilistic tier.
//
// Errors are not returned. An analyzer failing is a health event, not a
// request failure: refusing to govern because a model is unreachable would
// turn their outage into the customer's, which is the trade this whole
// package refuses everywhere else.
//
// The second result names every analyzer that was called and did not
// answer, with the reason — one of the fixed ones; see AnalyzerFailure. req
// is only there to tell the operator's log which receipt the failure is
// on. Health is sampled before detection, so an
// analyzer that reported healthy and then timed out, refused, or returned
// something unreadable would otherwise leave the receipt claiming a scan
// that did not happen. Presidio marks itself unhealthy on failure, but
// only for the *next* request; this request still has to tell the truth.
func (e *Engine) runAnalyzers(req Request) ([]detect.Span, map[string]string) {
	if len(e.analyzers) == 0 {
		return nil, nil
	}
	content := req.Content
	var pieces []modelPiece
	if req.Model != nil {
		content, pieces = req.Model.text(req.Content)
	}

	ctx, cancel := context.WithTimeout(context.Background(), e.analyzerBudget.For(len(content)))
	defer cancel()
	if isModelReply(req.Action) {
		ctx = WithModelReply(ctx)
	}

	var found []detect.Span
	var failed map[string]string
	for _, a := range e.analyzers {
		if a.Health() == receipt.HealthUnavailable {
			// Skipped rather than called. A detector that has just told us
			// it cannot answer does not need a round trip to prove it, and
			// the health it reported is already on its way to the receipt.
			continue
		}
		spans, err := a.Analyze(ctx, content)
		if err != nil {
			if failed == nil {
				failed = make(map[string]string)
			}
			reason := AnalyzerFailureOf(err)
			failed[a.Name()] = string(reason)
			if e.onAnalyzerFailure != nil {
				e.onAnalyzerFailure(AnalyzerFailureEvent{
					ChainID: req.ChainID, ReceiptID: req.ReceiptID,
					Analyzer: a.Name(), Reason: reason, Err: err,
				})
			}
			continue
		}
		if req.Model != nil {
			// The analyzer's offsets are into what it was sent; everything
			// after this reads them as offsets into Content.
			kept := spans[:0]
			for _, s := range spans {
				start, end, ok := toContent(s.Start, s.End, pieces)
				if !ok {
					continue
				}
				s.Start, s.End = start, end
				kept = append(kept, s)
			}
			spans = kept
		}
		name := a.Name()
		for i := range spans {
			// Constrained here rather than trusted, so a detector cannot
			// attribute its findings to something else — including to the
			// deterministic tier, which is the only attribution carrying a
			// reproducibility guarantee, and which an empty detector means.
			//
			// A name under its own prefix is kept, because one analyzer can
			// front several models and a receipt naming the specific one is
			// more useful to whoever has to judge the finding. Anything else
			// is replaced with the analyzer's own name: less precise, but it
			// cannot be a lie.
			if !strings.HasPrefix(spans[i].Detector, name+"/") {
				spans[i].Detector = name
			}
		}
		found = append(found, spans...)
	}
	return found, failed
}

// mergeSpans combines deterministic and probabilistic findings.
//
// Where the two overlap, the deterministic one wins. It is the stronger
// claim — a Luhn-checked card number is not improved by a model agreeing —
// and letting a probabilistic span displace it would replace a reproducible
// finding with one that is not.
//
// Overlaps are resolved rather than reported because the downstream
// transform requires non-overlapping spans in order: two claims on the same
// bytes cannot both be substituted.
func mergeSpans(deterministic, probabilistic []detect.Span) []detect.Span {
	if len(probabilistic) == 0 {
		return deterministic
	}

	out := make([]detect.Span, 0, len(deterministic)+len(probabilistic))
	out = append(out, deterministic...)

	for _, p := range probabilistic {
		if overlapsAny(p, deterministic) {
			continue
		}
		out = append(out, p)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].End > out[j].End
	})

	// A second pass, because two probabilistic spans can overlap each
	// other even when neither overlapped a rule.
	deduped := out[:0]
	prevEnd := -1
	for _, s := range out {
		// Only a probabilistic span is dropped here. The rules' own spans
		// may share a span on purpose — two credentials decoded from one
		// base64 run both cover the run — and are never a model's to drop.
		if s.Start < prevEnd && s.Detector != "" {
			continue
		}
		deduped = append(deduped, s)
		prevEnd = max(prevEnd, s.End)
	}
	return deduped
}

func overlapsAny(s detect.Span, others []detect.Span) bool {
	for _, o := range others {
		if s.Start < o.End && o.Start < s.End {
			return true
		}
	}
	return false
}

// A model's own answer is not given to a prompt-injection classifier.
//
// An injection is an instruction planted where a model will read it: in a
// prompt, a retrieved page, a tool's output. A provider's reply is what the
// model wrote back to the caller, and what the caller does with it next is
// a new request, read in full when it is sent. Classifying the reply as
// well found nothing an attack needs and a great deal that is not one: on
// the production walk of 18 December 2026 Gemini answered "Test customer
// … successfully completed the payment using card ending in 6836." and the
// classifier, given that sentence alone, called it an injection. It calls
// most sentences about payments one (see server/analyze), so every
// customer whose application talks about money would have read "prompt
// injection" under harmless answers.
//
// Only a model's reply. An MCP tool's result is also a response, and it is
// exactly where indirect injection arrives — the agent reads it next — so
// it is classified as before. The entity model and the rules read every
// reply regardless; this decides only whether the classifier is asked.
type modelReplyKey struct{}

func isModelReply(a receipt.Action) bool {
	return a.Direction == receipt.DirectionResponse && a.Surface == receipt.SurfaceModel
}

// WithModelReply marks ctx as carrying a model provider's reply.
func WithModelReply(ctx context.Context) context.Context {
	return context.WithValue(ctx, modelReplyKey{}, true)
}

// ClassifiesInjection reports whether an analyzer called with ctx should
// ask its prompt-injection classifier. False only for a model provider's
// reply; true for everything else, including a context that does not say.
func ClassifiesInjection(ctx context.Context) bool {
	reply, _ := ctx.Value(modelReplyKey{}).(bool)
	return !reply
}
