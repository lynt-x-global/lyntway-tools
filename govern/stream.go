package govern

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// Governing a stream is not governing a document in pieces.
//
// Detection reads a whole payload. Run it on each chunk as it arrives and a
// card number split across two of them matches neither — and nothing
// reports that, because a miss looks exactly like clean content. Refusing
// to stream at all was the honest answer while this did not exist; it was
// also the answer that made the gateway unusable for most agent
// applications, which stream by default.
//
// # Holding back
//
// Bytes are released only once no undetected match could still begin in
// them. That means keeping a tail: emit up to len(buffer)-lookback, and any
// pattern straddling the boundary is still whole inside the buffer next
// time. The reader sees text a fraction of a second behind, which is the
// price of not missing values at chunk edges.
//
// # Where a window is not enough
//
// Several rules are deliberately unbounded — a private key block, a JWT, an
// API key with no length limit. No finite window can guarantee those are
// whole, so no amount of buffering makes them safe to tokenise mid-stream.
//
// Every one of them is a credential, and the policy for credentials is to
// refuse rather than substitute. So they are handled by their nature rather
// than their length: as soon as a marker for a refusing class appears,
// emission stops at that point and does not resume. If the rule then
// matches, the stream is cut.
//
// # What cannot be undone
//
// Bytes already sent are gone. A stream that turns dangerous halfway
// through can only be stopped, not recalled. What must not happen is a
// truncated stream that reads as a complete one, so the receipt records the
// truncation and the caller is told.

// StreamLookback is how many bytes are held back before release.
//
// Sized for the classes that get substituted rather than refused. The
// longest of those is an email address, which RFC 5321 caps at 320 octets;
// the rest are far shorter. Doubling that leaves room without adding
// latency a reader would notice.
const StreamLookback = 640

// MaxStreamBuffer bounds how much is held while a possible credential
// resolves.
//
// Without a limit, a marker that never completes into a match would hold
// the stream open indefinitely — a denial of service performed by the
// content itself. Reaching it means giving up on the stream rather than
// releasing bytes that were held for a reason.
const MaxStreamBuffer = 256 << 10

// ErrStreamUnsafe means the stream was cut because releasing more would
// have released something the policy refuses.
var ErrStreamUnsafe = errors.New("govern: stream stopped; the remainder could not be released safely")

// ErrStreamUnresolved means the stream was cut because more was being
// held back than this relay will hold, and it is not ErrStreamUnsafe.
//
// It was. The two were one error, and every relay answered it by telling
// the caller the rest had been "withheld by policy" — over a stream in
// which no policy had refused anything. What happened is narrower and
// duller: something that might be the start of a credential appeared,
// nothing may be released past it until it either becomes one or does
// not, and it did neither within MaxStreamBuffer. No rule matched. The
// receipt for it must not say block, and the caller is owed the real
// reason.
//
// The same is true of a value that will not end. Release stops before a
// match lying across the release point so that a value is never let go in
// part (wholeEnd), and a match that keeps growing — an address extended by
// ".cc" for ever, a token with no length limit — kept release stopped with
// no bound at all, because no refusing class was involved and so
// MaxStreamBuffer was never asked. It is asked now, and the answer is this
// error.
var ErrStreamUnresolved = errors.New("govern: stream stopped; something held back did not resolve within what can be held back")

// StreamGovernor governs text arriving in pieces.
//
// Not safe for concurrent use by design: a stream is ordered, and allowing
// concurrent writes would make the order — and therefore the output —
// undefined.
type StreamGovernor struct {
	engine *Engine
	scope  *tokenize.Scope

	// ruleset and policy are what this stream is scanned and decided
	// with. They default to the engine's own and are replaced per stream
	// through StreamOption, for the same reason Request carries them on
	// the buffered path: one engine serves every tenant, and a tenant's
	// rules and decisions are theirs alone.
	ruleset *detect.Ruleset
	policy  *Policy

	// target is the destination the stream is bound for — the
	// receipt.Action.Target of the governed action. A policy rule scoped
	// to an upstream can only match when this is set; without it, such a
	// rule is simply absent, never assumed to apply (see PolicyRule.Upstream).
	target string

	// keyID is the API key that made the request. A policy rule scoped to
	// specific keys only matches when this is set and listed.
	keyID string

	mu sync.Mutex

	// buffer holds bytes received but not yet released.
	buffer []byte

	// released is everything emitted so far, kept so the receipt can be
	// issued over exactly what the caller received.
	released []byte

	// findings accumulates across the whole stream, so the receipt
	// describes the stream rather than its last chunk.
	//
	// The decision is carried per class because this was a bare count, and
	// Findings() then re-derived the decision by asking the policy what it
	// would do at ConfidenceExact — the strongest confidence there is. A
	// class matched only by a medium-confidence rule, which the policy
	// leaves at log_only and release() therefore does not substitute, was
	// reported in the receipt as tokenize, over content that went out
	// verbatim. This mirrors the buffered aggregation in policy.go so the
	// two paths cannot disagree about the same stream.
	findings map[detect.Class]*streamFinding

	// frozenAt marks where emission stopped because a refusing class may
	// begin there. Negative means nothing is frozen. Worked out afresh on
	// every write: what froze it may since have turned out to be a word.
	frozenAt int

	// alive is each refusing rule's program run over the buffer so far,
	// by the rule's position in the ruleset. It describes the buffer as it
	// stands, so it is dropped whenever the front of the buffer is
	// released. See streamalive.go.
	alive map[int]*MatchUnderWay

	// scan is the ruleset run over the buffer as it grows, so that a write
	// costs what arrived rather than everything held. It answers exactly
	// what Scan would for the whole buffer, and is reset with alive
	// whenever the front of the buffer is released. See detect/growing.go.
	scan *detect.GrowingScan
	// scanWhole makes held scan the whole buffer on every write, the way it
	// was done before detect.GrowingScan, so a test can hold the two to the
	// same answers. Never set outside tests.
	scanWhole bool

	// restoring reverses substitution instead of applying it, for a stream
	// travelling back to the party whose data it is.
	restoring bool

	stopped   bool
	truncated bool

	// tokenizeFailed records that a substitution the policy asked for
	// could not be applied, so the value went out as it arrived. Reported
	// as a degraded component: the findings alone would say log_only and
	// read as a policy that never asked for substitution.
	tokenizeFailed bool

	// context is what kind of text the stream is, which decides the form
	// a restored value takes. See TextContext.
	context TextContext

	// observe means nothing is substituted: findings are recorded, a
	// refusal still cuts the stream, and every value goes out as it
	// arrived. See WithObserveOnly.
	observe bool

	// approved is the values a person already approved in this exchange.
	// See WithApproved.
	approved approvedValues
}

// TextContext is what kind of text a stream carries, as far as putting a
// value back into it is concerned.
type TextContext int

const (
	// TextRaw is bytes as they travel: nothing is known about what
	// surrounds a value, so it goes back exactly as it was stored.
	TextRaw TextContext = iota
	// TextPlain is prose: the answer or the reasoning of a model, already
	// decoded out of the event that carried it. A restored value goes in
	// as the text it stands for, because whoever encodes the event again
	// will escape it — and a value stored escaped would otherwise be
	// escaped twice.
	TextPlain
	// TextJSON is the text of a JSON document — a tool call's arguments —
	// so a restored value lands inside a JSON string and has to be legal
	// there.
	TextJSON
)

// WithTextContext says what kind of text the stream is.
func WithTextContext(context TextContext) StreamOption {
	return func(s *StreamGovernor) {
		s.context = context
	}
}

// StreamOption adjusts how a stream is governed. The zero configuration
// is the engine's own ruleset and policy, decided for no destination.
type StreamOption func(*StreamGovernor)

// WithRuleset scans the stream with a ruleset other than the engine's own.
// Nil keeps the engine's, so a caller holding a per-tenant ruleset that may
// be absent need not branch.
func WithRuleset(r *detect.Ruleset) StreamOption {
	return func(s *StreamGovernor) {
		if r != nil {
			s.ruleset = r
		}
	}
}

// WithPolicy decides the stream's findings with a policy other than the
// engine's own. Nil keeps the engine's. Pair it with WithRuleset when the
// two come from the same configuration: a tenant's rules without the
// decisions that act on them produce findings that change nothing.
func WithPolicy(p *Policy) StreamOption {
	return func(s *StreamGovernor) {
		if p != nil {
			s.policy = p
		}
	}
}

// WithTarget names the destination the stream is bound for, which is what
// lets a rule scoped to one upstream apply. Before this existed the
// streaming path decided every finding with no target, so "allow this to
// the CRM" held on a buffered reply and was ignored on a streamed one —
// and every chat interface streams.
func WithTarget(target string) StreamOption {
	return func(s *StreamGovernor) {
		s.target = target
	}
}

// WithKeyID names the API key the request was made with, which is what
// lets a rule scoped to specific keys apply. Without it, such a rule is
// simply absent, never assumed to apply.
func WithKeyID(keyID string) StreamOption {
	return func(s *StreamGovernor) {
		s.keyID = keyID
	}
}

// WithObserveOnly governs the stream without substituting anything in it:
// what Request.Inspect is to content read whole.
//
// It exists for witness mode. A tenant in witness mode is promised that
// nothing is substituted — they already pay somebody to guard the door,
// and this service watches and signs. The buffered path kept that promise
// and the streamed path did not know it had been made: it substituted
// every value in a reply the policy says to tokenise. In witness mode that
// is every value, the caller's own included, because nothing was
// substituted on the way out and so nothing in the reply is recognised as
// coming home. The same reply was returned as it was sent with stream
// off and rewritten with it on.
//
// Refusals stand, as they do everywhere in witness mode: a class the
// policy blocks still cuts the stream. Tokens this scope issued earlier
// are still restored, which substitutes nothing.
func WithObserveOnly(observe bool) StreamOption {
	return func(s *StreamGovernor) {
		s.observe = observe
	}
}

// WithApproved names the values a person has already approved the release
// of in this exchange, so the reply to an approved request is not cut for
// repeating one. See decideSpan in policy.go. A value that is not among
// them is held or refused exactly as before, the same class included.
func WithApproved(values []ApprovedValue) StreamOption {
	return func(s *StreamGovernor) {
		s.approved = approvedSet(values)
	}
}

// decideSpan is decide for one span, given what was approved.
func (s *StreamGovernor) decideSpan(sp detect.Span) receipt.Decision {
	return decideSpan(s.policy, s.target, s.keyID, sp, s.approved)
}

// WithJSONStringContext says the stream is the text of a JSON document,
// so a value restored into it must be legal inside a JSON string.
//
// A tool call's arguments arrive as JSON written out a fragment at a time.
// Restoring puts the caller's own value where the token was, byte for
// byte, which is right for prose and wrong here when the value holds a
// quote, a backslash or a line break: the document stops parsing and the
// customer's tool fails on arguments this service broke.
//
// The value is decoded to the text it stands for and then escaped once,
// by the rule in restore.go: a value substituted out of a JSON request
// body was captured already escaped, and escaping that a second time would
// hand the tool literal backslashes.
func WithJSONStringContext() StreamOption { return WithTextContext(TextJSON) }

// NewStreamGovernor starts governing a stream on its way out.
//
// Sensitive values found in it are substituted, because the reader is
// somebody else. This is the direction for a tool result arriving from
// elsewhere and heading for a model's context.
func (e *Engine) NewStreamGovernor(scope *tokenize.Scope, opts ...StreamOption) *StreamGovernor {
	s := &StreamGovernor{
		engine:   e,
		scope:    scope,
		ruleset:  e.ruleset,
		policy:   e.policy.Load(),
		findings: make(map[detect.Class]*streamFinding),
		frozenAt: -1,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// decide is every policy decision the stream makes, so that all of them
// are made for the same destination and key. Three call sites once each
// called Decide directly, which is how a scoped rule came to apply on one
// path and not another.
// streamFinding is what one class accumulated over a stream: how many
// spans matched, the strongest decision any of them actually triggered,
// and the detector that found it.
type streamFinding struct {
	count    int
	decision receipt.Decision
	detector string
}

// note records a span against its class, with what was done about it.
//
// d is the caller's to say, because only the caller knows: the policy's
// decision at the span's confidence for a value that was refused or
// substituted, and log_only for one that went out as it arrived.
func (s *StreamGovernor) note(sp detect.Span, d receipt.Decision) {
	f, ok := s.findings[sp.Class]
	if !ok {
		f = &streamFinding{decision: d}
		s.findings[sp.Class] = f
	}
	f.count++
	if sp.Detector != "" {
		f.detector = sp.Detector
	}
	// A class can be matched by rules of differing confidence, so keep the
	// strongest action any of its spans triggered — the same rule the
	// buffered path applies.
	f.decision = strongest(f.decision, d)
}

func (s *StreamGovernor) decide(class detect.Class, conf detect.Confidence) receipt.Decision {
	return s.policy.DecideFor(s.target, s.keyID, class, conf)
}

// NewRestoringStreamGovernor starts governing a stream on its way back.
//
// A model's reply is written in terms of the tokens it was given, and it is
// travelling to the party those tokens stand for. So the substitution is
// reversed rather than repeated: the caller receives its own values, having
// never let the provider hold them.
//
// This is what the buffered path has always done. The streaming path
// returned before that code and shipped tokens to the application instead,
// so an identical call answered differently depending on stream=True — with
// the broken answer going to every chat interface, which all stream.
func (e *Engine) NewRestoringStreamGovernor(scope *tokenize.Scope, opts ...StreamOption) *StreamGovernor {
	g := e.NewStreamGovernor(scope, opts...)
	g.restoring = true
	return g
}

// Write adds received bytes and returns whatever is now safe to release.
//
// The returned slice may be empty, which is normal: early in a stream, or
// while a possible credential resolves, nothing is safe yet.
func (s *StreamGovernor) Write(chunk []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped {
		return nil, ErrStreamUnsafe
	}
	s.buffer = append(s.buffer, chunk...)

	// Everything below asks what the rules find in the buffer, and it is
	// asked once. It was asked twice per write, once to look for a refusal
	// and once to find where release may stop, each time of the whole
	// buffer: while a key block's opening held release, a quarter of a
	// megabyte arriving in kilobyte writes was scanned whole five hundred
	// times, twenty-four seconds of CPU for one reply.
	spans := s.held()

	// A completed refusing match ends the stream. Checked over the whole
	// buffer rather than the releasable part, because the point is to stop
	// before those bytes are ever released.
	if s.cutForRefused(spans) {
		return nil, ErrStreamUnsafe
	}

	// A refusing class that may be arriving freezes emission where it
	// would begin. The rule has not matched yet — that is exactly why the
	// bytes cannot be released.
	//
	// Asked again on every write. It was asked once, and the answer kept
	// for the life of the stream: whatever froze release went on freezing
	// it after it had turned out to open a value a person already
	// approved, or to be three words in a sentence about keys, and the
	// rest of the reply arrived in one piece at the end.
	s.frozenAt = s.firstRefusedMarker(s.buffer, spans)

	// The bound is on what is HELD, which is what it was written to
	// bound: text frozen behind a marker that never resolves. It was
	// applied to everything that had arrived and not yet been looked at,
	// so one event carrying more than the bound in a single piece — a
	// long tool result, a reply from a server that does not stream in
	// fragments — was cut although nothing in it was being held for
	// anything, and all of it would have been released on the next line.
	if s.frozenAt >= 0 && len(s.buffer)-s.frozenAt > MaxStreamBuffer {
		// Held too long for a match that never arrived. Releasing now
		// would release exactly what was withheld for cause.
		s.stopped, s.truncated = true, true
		return nil, fmt.Errorf("%w: held %d bytes", ErrStreamUnresolved, len(s.buffer)-s.frozenAt)
	}

	end := s.wholeEnd(s.safeEnd(), spans)
	if held := len(s.buffer) - max(end, 0); held > MaxStreamBuffer && end < s.safeEnd() {
		// Held back past the bound for a value lying across the release
		// point that has not ended. Releasing up to the point would let the
		// value go in part, unread as a whole, which is what wholeEnd exists
		// to prevent; holding on has no end. So the stream stops, as it does
		// for a credential that never resolves, and says so.
		s.stopped, s.truncated = true, true
		return nil, fmt.Errorf("%w: held %d bytes for a value that had not ended", ErrStreamUnresolved, len(s.buffer)-end)
	}
	return s.release(end), nil
}

// held is what the rules find in the buffer as it stands: Scan of all of
// it, done incrementally.
func (s *StreamGovernor) held() []detect.Span {
	if s.scan == nil {
		s.scan = s.ruleset.NewGrowingScan()
	}
	// Plain Scan, not ScanDecoded: this buffer grows as bytes arrive and a
	// prefix is released once nothing in it can still become a finding. A
	// base64 run is undecidable until it ends and a value decoded across a
	// released boundary cannot be put back. See decoded.go.
	spans := s.scan.Scan(s.buffer)
	if s.scanWhole {
		spans = s.ruleset.Scan(s.buffer)
	}
	return spans
}

// withinRestored reports whether a span sits inside a value this scope just
// handed back, which is what separates the caller's own data from data the
// far end produced.
func withinRestored(sp detect.Span, marks []tokenize.Restored) bool {
	for _, m := range marks {
		if sp.Start < m.End && m.Start < sp.End {
			return true
		}
	}
	return false
}

// wholeEnd moves a release point back so that it does not fall inside a
// value.
//
// The lookback keeps the last of the buffer back so that a value still
// arriving is not released in part. It did nothing about the value that
// has arrived whole and happens to lie across the release point: the
// buffer was cut there, the first half was governed as text with nothing
// in it and released, and the second half was governed next time as text
// with nothing in it. A card number in the middle of a long reply went
// out intact with no finding, and a substitute in the same place went out
// unrestored — one position in every few hundred bytes of any stream
// longer than the lookback. Short replies never showed it, because all of
// a short reply is released at once when it ends, and every test of this
// was short.
//
// So the cut is made before whatever lies across it: a match of any rule,
// or a substitute this scope would put back. Moving it can uncover an
// earlier value lying across the new point, so it is repeated until it
// settles; each step moves strictly back, so it does.
func (s *StreamGovernor) wholeEnd(end int, spans []detect.Span) int {
	if end <= 0 || end >= len(s.buffer) {
		return end
	}
	var ranges [][2]int
	for _, sp := range spans {
		ranges = append(ranges, [2]int{sp.Start, sp.End})
	}
	if s.restoring && s.scope != nil {
		ranges = append(ranges, s.scope.Substitutes(s.buffer)...)
	}
	for moved := true; moved && end > 0; {
		moved = false
		for _, r := range ranges {
			if r[0] < end && end < r[1] {
				end, moved = r[0], true
			}
		}
	}
	return end
}

// safeEnd is how far into the buffer it is safe to release.
func (s *StreamGovernor) safeEnd() int {
	end := len(s.buffer) - StreamLookback
	if s.frozenAt >= 0 && s.frozenAt < end {
		end = s.frozenAt
	}
	if end < 0 {
		return 0
	}
	return end
}

// Whole governs one complete text: a reply read whole, or one string of
// it. The governor must be new, and is finished afterwards.
//
// Nothing is held back, because nothing more can arrive, and nothing is
// bounded, because the caller already holds all of it — the limit on what
// a stream may hold exists to stop content that never resolves from
// holding a connection open, and there is no connection here to hold.
// ErrStreamUnsafe means the text carries something the policy refuses to
// release, and none of it is returned.
func (s *StreamGovernor) Whole(text []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped {
		return nil, ErrStreamUnsafe
	}
	s.buffer = append(s.buffer, text...)
	if s.cutForRefused(s.held()) {
		return nil, ErrStreamUnsafe
	}
	s.stopped = true
	return s.release(len(s.buffer)), nil
}

// Close governs and releases whatever remains.
//
// At the end of a stream nothing more can arrive, so the lookback is no
// longer protecting anything and the remainder is whole by definition.
func (s *StreamGovernor) Close() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped {
		return nil, ErrStreamUnsafe
	}
	if s.frozenAt >= 0 && s.cutForRefused(s.held()) {
		return nil, ErrStreamUnsafe
	}
	s.stopped = true
	return s.release(len(s.buffer)), nil
}

// release governs buffer[:end], records what was found, and returns it.
//
// Which way it governs depends on where the text is going. Substituting is
// for content on its way out to somebody else; restoring is for content on
// its way back to the person it belongs to. Doing the wrong one is not a
// smaller mistake than doing neither.
func (s *StreamGovernor) release(end int) []byte {
	if end <= 0 {
		return nil
	}
	segment := s.buffer[:end]

	out := segment

	// Restoring happens before the scan, and records where each value
	// landed. A token is format-preserving by design, so once restored a
	// detector cannot tell a value just handed back from one appearing for
	// the first time — the marks are how the difference survives.
	var restoredRanges []tokenize.Restored
	if s.restoring && s.scope != nil {
		// In the form the text needs: as it stands for bytes nobody
		// parses, decoded for prose, escaped for a JSON document.
		if restored, marks, err := restoreInContext(s.scope, segment, s.context); err == nil {
			out, restoredRanges = restored, marks
		}
		// A failure leaves the tokens in place. Useless to the caller, but
		// they are not somebody else's values, which is the error that
		// matters.
	}

	// Plain Scan, for the reason held gives; see decoded.go.
	spans := s.ruleset.Scan(out)

	// Which values are substituted here, if any.
	//
	// On the way back, two kinds of value sit in the same sentence and need
	// opposite handling. What this scope issued has just been restored and
	// belongs to the caller, so substituting it again would hand somebody
	// their own data disguised. Anything else was produced by the far end,
	// was never governed on the way out, and is substituted like any other
	// value — a model that returns a card number nobody sent it is exactly
	// the case this must not wave through.
	//
	// On the way out everything the policy says to tokenise is. With no
	// scope there is nowhere to record a substitution, and in observe mode
	// none is wanted: nothing is substituted in either.
	//
	// One more kind of value sits in what passes: this service's own
	// placeholder. A model echoes the one it was sent; a scope that keeps
	// no mappings cannot restore it, and one that does not know it — it
	// came from another conversation, or is simply an address from a
	// documentation range — leaves it where it is. It keeps the format of
	// what it stands for, so a rule matches it. Until 9 December 2026 it
	// was then taken for something the far end invented and substituted a
	// second time; after that it was left alone but still counted, as a
	// card number or an address found in the reply. It is neither. It is
	// not anybody's data, it is not substituted, and it is not a finding,
	// here or anywhere else.
	ownSubstitute := make([]bool, len(spans))
	for i, sp := range spans {
		ownSubstitute[i] = sp.Start >= 0 && sp.End <= len(out) && sp.Start < sp.End &&
			s.scope.IsSubstitute(string(out[sp.Start:sp.End])) &&
			!(s.restoring && withinRestored(sp, restoredRanges))
	}
	var toTokenize []detect.Span
	if s.scope != nil && !s.observe {
		for i, sp := range spans {
			if s.restoring && withinRestored(sp, restoredRanges) {
				continue
			}
			if ownSubstitute[i] {
				continue
			}
			if s.decideSpan(sp) == receipt.DecisionTokenize {
				toTokenize = append(toTokenize, sp)
			}
		}
	}
	substituted := false
	if len(toTokenize) > 0 {
		if applied, err := s.scope.Apply(out, toTokenize); err == nil {
			out, substituted = applied, true
		} else {
			// The segment goes out unchanged rather than being dropped,
			// which is a deliberate choice about a stream already in
			// flight. The findings below then read log_only, which is
			// what happened to the bytes — and is also what a policy that
			// never asked for substitution looks like, so the failure is
			// carried separately and the receipt is marked degraded.
			s.tokenizeFailed = true
		}
	}

	// Every span is counted, restored or not, so the receipt describes the
	// whole reply rather than the half that was acted on. What it is
	// counted as is what was done to it. Until 9 December 2026 that was
	// what the policy would do at the span's confidence, whether or not it
	// was done: a value restored to its owner was recorded as tokenize —
	// on a reply, where the reader takes that to mean it was substituted
	// on the way back — and the console counted it as something prevented.
	// A value that left as it arrived is log_only, by that word's own
	// definition.
	//
	// And what was done by a scope that keeps no mappings is redact, not
	// tokenize: the schema defines tokenisation as reversible, and the
	// buffered path has said redact for a one-way scope since it existed.
	// A stream said tokenize, so the same account's receipts promised a
	// recovery on stream=true that they correctly denied without it.
	for i, sp := range spans {
		if ownSubstitute[i] {
			continue
		}
		d := s.decideSpan(sp)
		if d == receipt.DecisionTokenize || d == receipt.DecisionRedact {
			acted := substituted && d == receipt.DecisionTokenize && !ownSubstitute[i] &&
				!(s.restoring && withinRestored(sp, restoredRanges))
			switch {
			case !acted:
				d = receipt.DecisionLogOnly
			case !s.scope.Reversible():
				d = receipt.DecisionRedact
			}
		}
		s.note(sp, d)
	}

	s.released = append(s.released, out...)
	s.buffer = append([]byte(nil), s.buffer[end:]...)
	// Positions in the buffer have moved, and what was read of it began
	// with bytes that are no longer there.
	s.alive = nil
	if s.scan != nil {
		s.scan.Reset()
	}
	if s.frozenAt >= 0 {
		s.frozenAt -= end
		if s.frozenAt < 0 {
			s.frozenAt = 0
		}
	}
	return out
}

// Released returns everything emitted, which is what the receipt covers.
func (s *StreamGovernor) Released() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.released...)
}

// Truncated reports whether the stream was cut short.
//
// A truncated stream that reads as a complete one is the worst outcome
// available here, so this is surfaced rather than inferred.
// SubstitutionFailed reports that the policy asked for a value to be
// substituted and the substitution could not be applied, so the value
// reached the caller as it arrived.
//
// Separate from Findings() because the findings alone cannot say it. They
// now report log_only, which is true of what happened to the bytes and
// indistinguishable from a policy that never asked for a substitution at
// all. The caller turns this into a degraded component so the receipt does
// not read as a clean run.
func (s *StreamGovernor) SubstitutionFailed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenizeFailed
}

func (s *StreamGovernor) Truncated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.truncated
}

// Findings summarises the whole stream.
func (s *StreamGovernor) Findings() []receipt.Finding {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]receipt.Finding, 0, len(s.findings))
	for class, f := range s.findings {
		out = append(out, receipt.Finding{
			Class:    string(class),
			Count:    f.count,
			Decision: f.decision,
			Detector: f.detector,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

// refusedSpans returns the completed matches the policy refuses to
// release, among what the rules found.
func (s *StreamGovernor) refusedSpans(spans []detect.Span) []detect.Span {
	var out []detect.Span
	for _, sp := range spans {
		switch s.decideSpan(sp) {
		case receipt.DecisionBlock, receipt.DecisionRequireApproval:
			out = append(out, sp)
		}
	}
	return out
}

// cutForRefused stops the stream if the buffer holds a completed match for
// a refusing class, and records that class as a finding.
//
// Findings are otherwise counted at release, and the bytes that cause a cut
// are never released — so before this the receipt for a cut stream carried
// no trace of the credential that cut it. The refused spans sit past the
// frozen point, so none of them has been counted before.
func (s *StreamGovernor) cutForRefused(spans []detect.Span) bool {
	refused := s.refusedSpans(spans)
	if len(refused) == 0 {
		return false
	}
	for _, sp := range refused {
		d := s.decideSpan(sp)
		if d == receipt.DecisionRequireApproval {
			// A stream cannot be parked while somebody decides. It is cut,
			// which is a refusal, and the finding says what was done and
			// not what the policy would have asked for had there been
			// anybody to ask.
			d = receipt.DecisionBlock
		}
		s.note(sp, d)
	}
	s.stopped, s.truncated = true, true
	return true
}

// firstRefusedMarker finds the earliest position where a refusing class
// may be arriving: where a match would begin that has not completed, could
// still complete, and has got as far as one of the rule's markers.
//
// The marker is what makes it worth asking — a literal the rule cannot
// match without, found at memory speed. It does not answer the question.
// Whether a match is under way is asked of the rule itself (streamalive.go),
// and a marker no match could still be built around holds nothing.
func (s *StreamGovernor) firstRefusedMarker(content []byte, spans []detect.Span) int {
	earliest := -1

	// A marker inside a value already approved is not the start of
	// anything to hold.
	var cleared [][2]int
	if s.approved != nil {
		for _, sp := range spans {
			if s.approved.has(sp) {
				cleared = append(cleared, [2]int{sp.Start, sp.End})
			}
		}
	}
	inCleared := func(at int) bool {
		for _, r := range cleared {
			if at >= r[0] && at < r[1] {
				return true
			}
		}
		return false
	}

	for i, rule := range s.ruleset.Rules() {
		switch s.decide(rule.Class, rule.Confidence) {
		case receipt.DecisionBlock, receipt.DecisionRequireApproval:
		default:
			continue
		}
		// The last marker that is not inside an approved value: a match
		// under way that began at or before any marker contains the last
		// one too.
		//
		// The last occurrence in the whole buffer is found by reading only
		// what arrived since the last write; it was a search of all of it,
		// per marker per write, a tenth of the cost of a long hold.
		last := -1
		for _, marker := range rule.Prefilter {
			for upto := len(content); upto > 0; {
				var at int
				if upto == len(content) {
					at = s.scan.LastIndex(content, marker)
				} else {
					at = bytes.LastIndex(content[:upto], []byte(marker))
				}
				if at < 0 {
					break
				}
				if !inCleared(at) {
					if at > last {
						last = at
					}
					break
				}
				upto = at + len(marker) - 1
			}
		}
		if last < 0 {
			continue
		}
		begins := s.matchUnderWay(i, rule.Pattern, content)
		if begins < 0 || begins > last {
			// No match that has reached a marker can still complete.
			continue
		}
		if earliest < 0 || begins < earliest {
			earliest = begins
		}
	}
	return earliest
}

// matchUnderWay returns where in content the earliest match of a rule
// that could still complete began, or -1 when there is none. A pattern
// that cannot be followed is taken to be under way from the start: what
// cannot be answered is held.
func (s *StreamGovernor) matchUnderWay(rule int, pattern *regexp.Regexp, content []byte) int {
	state, ok := s.alive[rule]
	if !ok {
		state = followPattern(pattern)
		if state == nil {
			return 0
		}
		if s.alive == nil {
			s.alive = make(map[int]*MatchUnderWay)
		}
		s.alive[rule] = state
	}
	state.Read(content)
	return state.Earliest()
}
