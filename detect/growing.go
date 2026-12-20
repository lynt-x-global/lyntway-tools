package detect

import (
	"bytes"
	"crypto/sha256"
	"log"
	"regexp"
	"regexp/syntax"
	"unicode/utf8"
)

// Scanning text that grows.
//
// # What was wrong
//
// A stream governor holds back what it cannot yet release — everything
// after the start of what may be a credential, up to a quarter of a
// megabyte — and asked Scan about all of it on every write. The work for
// one write was the size of what was held, so the work for a stream was
// the square of it: a reply that opened a key block and then sent 256 KB
// in 1 KB pieces cost twenty-four seconds of CPU to govern, and anybody
// with an account can send one.
//
// # What is done instead
//
// GrowingScan answers exactly what Scan would answer for the whole of the
// text, every time, and does the work only for what changed. For each
// rule it keeps the matches found so far and the rule's program run over
// the text (underway.go), and decides from those two things alone whether
// the new bytes can have changed the rule's matches at all, and if they
// can, from where:
//
//   - A match is a path through the program from a start to an end, and
//     whether a path matches depends only on the text from its start to
//     one character past its end. Every path ending before the last
//     characters of the old text, which may have been half a character
//     then and a whole one now, is therefore the same path in the old text
//     and the new, and so is every path that failed there. The program is
//     carried only to four bytes short of the end, the widest character.
//     That is more than the argument needs — the program already stops
//     before an incomplete character, and the rest is read on a copy — but
//     it means no step of the argument depends on that detail; the tests
//     pass with less, and the margin costs nothing. So if no match ended
//     near or after the old end, in the
//     old text or the new, the rule has the same matches in both, and the
//     leftmost-first choice regexp makes among them is the same too. The
//     program run over the text says, as each character is read, whether a
//     match ended there; that is the check.
//
//   - When one did, the matches are found again, but only from the
//     earliest place a path could have been affected: the earliest start
//     of any thread of the program still alive at the point the program
//     had read to. A start before that had every one of its paths decided
//     by text that has not changed, so regexp would choose there what it
//     chose before. Matches up to that point are kept and the search
//     resumes after them.
//
// The decision costs reading each byte once per rule. The search, when it
// is needed, costs the distance back to the earliest thread still alive.
// That distance is short for nearly every rule, because a thread dies at
// the first character it cannot take; it is long for a rule whose thread
// can take anything — a key block reading towards its END line — and for
// that rule no match ending means no search at all, and a match ending
// means the key is complete and the stream is cut. It is long, too, for a
// match still growing at the end — an address extended on every write —
// whose earliest thread is its own start; there the match beginning at
// that start is carried from write to write rather than searched for again
// (anchored.go).
//
// What it does not change is the answer. The rules decide what a receipt
// says was found, and a receipt that said less than the content held
// because a cache was stale would be the failure this product exists to
// prevent. TestGrowingScanMatchesScan holds every answer to Scan's.

// growingFrom is how much text a GrowingScan holds before it keeps any
// state: below it, Scan on the whole is cheaper than keeping the state,
// and the work per write is still bounded by the size of a write plus this.
const growingFrom = 8 << 10

// GrowingScan scans text that only grows: each call to Scan is given what
// the previous call was given with more appended. It returns what
// Ruleset.Scan would return for the whole text.
//
// When the text stops being an extension of what came before — the front
// of the buffer was released — call Reset. A Scan that can see it was not
// given an extension resets itself, but it checks only the edges of what it
// saw before, so the caller must not rely on that.
//
// Not safe for concurrent use.
type GrowingScan struct {
	rs *Ruleset
	// from is growingFrom, which a test lowers to put short texts through
	// the incremental path.
	from int

	// n is the length of the text last seen, and edges are its first and
	// last bytes, by which an unannounced change is caught.
	n     int
	edges []byte

	// growing means the per-rule state below is built.
	growing  bool
	scannedN int
	rules    []growingRule
	spans    []Span

	// folded is foldCase of the text up to foldedTo, a character boundary
	// at least four bytes before the end, for the case-insensitive
	// prefilters.
	folded   []byte
	foldedTo int

	markers map[string]*markerSeen

	examined int
}

type growingRule struct {
	rule        Rule
	idx, reject int
	compiled    *growable

	// active means the rule's prefilter has passed. The text only grows,
	// so once passed it stays passed; until then the rule has no matches.
	active bool
	// litFrom and foldFrom are how far the text, and its folded form, have
	// been searched for the prefilter's literals.
	litFrom, foldFrom int

	follow *follower
	// tailMatch is whether a match ended between where follow stands and
	// the end of the text, at the last scan.
	tailMatch bool

	found []growingMatch

	// anchor follows the match beginning where the last search restarted,
	// so that a match still growing is not searched again from its start
	// on every write.
	anchor *anchored
}

type growingMatch struct {
	m    []int
	span Span
	ok   bool
}

type markerSeen struct {
	upto, last int
}

// growable is what a GrowingScan needs of a pattern, built once per pattern.
type growable struct {
	prog *syntax.Prog
	// resume finds the pattern's next match at or after a position with the
	// character before that position in view: `\A(?s:.)(?s:.)*?(` pattern
	// `)` run from the start of that character. regexp has no way to start
	// a search part-way into a text and still see what precedes it, which
	// \b and (?m)^ depend on; this is the unanchored search regexp itself
	// performs, written out, with one character of context in front.
	// That character is load-bearing: searching from the position itself
	// reads it as the start of the text, and the comparison with Scan fails
	// on a \b rule within a few hundred trials.
	resume *regexp.Regexp
	// whole means the pattern cannot be followed, or can match nothing at
	// all, and is searched in full on every scan.
	whole bool
}

// growables is keyed by pattern text and bounded, for the reason programs
// is (underway.go).
var growables patternCache[*growable]

func growableFor(re *regexp.Regexp) *growable {
	return growables.get(re.String(), func() *growable {
		g := &growable{whole: true}
		if prog := programFor(re); prog != nil {
			g.prog = prog
			// An empty match is delivered by regexp's FindAll under rules of
			// its own about where the next search starts, which resuming
			// does not reproduce. No built-in rule matches empty
			// (TestEveryBuiltInRuleCanBeScannedIncrementally).
			if !newFollower(prog).matchesEmpty() {
				if resume, err := regexp.Compile(`\A(?s:.)(?s:.)*?(` + re.String() + `)`); err == nil &&
					resume.NumSubexp() == re.NumSubexp()+1 {
					g.resume, g.whole = resume, false
				}
			}
		}
		if g.whole {
			// Correct, and searched whole on every write of a held stream:
			// the cost GrowingScan exists to remove. A custom rule like \d*
			// does this, and it should be visible rather than found in a
			// profile.
			// The pattern itself is never logged: a tenant's custom rule
			// often names a confidential project or customer, and server
			// logs are read by people that rule was not written for. A
			// fingerprint is enough to find it in the tenant's settings.
			sum := sha256.Sum256([]byte(re.String()))
			log.Printf("detect: a pattern (sha256 %x, %d bytes) cannot be scanned incrementally; held streams will rescan it in full", sum[:6], len(re.String()))
		}
		return g
	})
}

// NewGrowingScan starts scanning a text that will grow.
func (rs *Ruleset) NewGrowingScan() *GrowingScan {
	return &GrowingScan{rs: rs, from: growingFrom}
}

// Reset forgets everything: the next Scan is given a new text.
func (g *GrowingScan) Reset() {
	*g = GrowingScan{rs: g.rs, from: g.from, examined: g.examined}
}

// Examined is how many bytes the rules have been run over, summed over
// rules, since the scan was made: the work done. A Scan of the whole text
// counts its length once for every rule.
func (g *GrowingScan) Examined() int { return g.examined }

// continues reports whether content extends the text last seen, as far as
// its edges show.
func (g *GrowingScan) continues(content []byte) bool {
	if len(content) < g.n {
		return false
	}
	k := len(g.edges) / 2
	return bytes.Equal(content[:k], g.edges[:k]) && bytes.Equal(content[g.n-k:g.n], g.edges[k:])
}

func (g *GrowingScan) see(content []byte) {
	if !g.continues(content) {
		g.Reset()
	}
	g.n = len(content)
	k := min(32, len(content))
	g.edges = append(append(g.edges[:0], content[:k]...), content[len(content)-k:]...)
}

// Scan returns what Ruleset.Scan returns for content. The slice is the
// caller's.
func (g *GrowingScan) Scan(content []byte) []Span {
	g.see(content)
	switch {
	case g.growing && len(content) == g.scannedN:
	case g.growing:
		g.advance(content, false)
	case len(content) < g.from || g.scannedN == 0:
		// A text seen for the first time may never be seen again: a stream
		// that is releasing as it goes hands over a new buffer on every
		// write, and building the state for one would cost more than the
		// scan. It is built when the text comes back longer, which is what
		// a hold looks like.
		g.spans = g.rs.Scan(content)
		g.examined += len(content) * len(g.rs.rules)
	default:
		g.start(content)
	}
	g.scannedN = len(content)
	return append([]Span(nil), g.spans...)
}

// LastIndex returns bytes.LastIndex(content, marker), reading only what
// arrived since it was last asked about that marker.
func (g *GrowingScan) LastIndex(content []byte, marker string) int {
	g.see(content)
	if g.markers == nil {
		g.markers = make(map[string]*markerSeen)
	}
	seen, ok := g.markers[marker]
	if !ok {
		seen = &markerSeen{last: -1}
		g.markers[marker] = seen
	}
	from := min(max(0, seen.upto-(len(marker)-1)), len(content))
	if at := bytes.LastIndex(content[from:], []byte(marker)); at >= 0 {
		seen.last = from + at
	}
	seen.upto = len(content)
	return seen.last
}

func (g *GrowingScan) start(content []byte) {
	g.growing = true
	g.rules = make([]growingRule, len(g.rs.rules))
	for i, rule := range g.rs.rules {
		g.rules[i] = growingRule{
			rule:     rule,
			idx:      rule.Pattern.SubexpIndex("target"),
			reject:   rule.Pattern.SubexpIndex("reject"),
			compiled: growableFor(rule.Pattern),
		}
	}
	g.spans = nil
	g.advance(content, true)
}

// advance brings every rule up to content. resolve forces the findings to
// be resolved again even when no rule's matches changed.
func (g *GrowingScan) advance(content []byte, resolve bool) {
	stable := max(0, len(content)-utf8.UTFMax)
	g.foldTo(content, stable)
	var tailFolded []byte
	changed := resolve

	for i := range g.rules {
		gr := &g.rules[i]
		if !gr.active {
			if !g.admits(gr, content, &tailFolded) {
				continue
			}
			gr.active = true
			gr.found = g.findFrom(gr, content, 0)
			if !gr.compiled.whole {
				gr.follow = newFollower(gr.compiled.prog)
				gr.follow.read(content[:stable])
				gr.tailMatch = gr.follow.matchesToEnd(content)
				g.examined += len(content)
			}
			changed = true
			continue
		}
		if gr.compiled.whole {
			gr.found = g.findFrom(gr, content, 0)
			changed = true
			continue
		}

		// Where the program stood when the text was last scanned, and the
		// earliest start of any thread of it still alive there.
		read, alive := gr.follow.pos, gr.follow.earliest()
		endedBefore := gr.tailMatch
		gr.follow.read(content[:stable])
		g.examined += gr.follow.pos - read
		endedNow := gr.follow.lastMatch >= read
		gr.tailMatch = gr.follow.matchesToEnd(content)
		g.examined += len(content) - gr.follow.pos
		if !endedBefore && !endedNow && !gr.tailMatch {
			// No match ended at or after where the program stood, in the
			// old text or the new: the matches are the same.
			continue
		}

		// Every start before this one had all its paths decided by text
		// that has not changed.
		settled := read - 1
		if alive >= 0 && alive-1 < settled {
			settled = alive - 1
		}
		keep := 0
		for keep < len(gr.found) && gr.found[keep].m[0] <= settled {
			keep++
		}
		from := settled + 1
		if keep > 0 && gr.found[keep-1].m[1] > from {
			from = gr.found[keep-1].m[1]
		}
		resume := characterAtOrAfter(content, from)
		if keep < len(gr.found) && gr.found[keep].m[0] == resume {
			// The search restarts where a match began last time: the
			// leftmost match from here begins here if any match does, and
			// that one is kept up to date rather than searched for again
			// from its start (anchored.go).
			gr.found = append(gr.found[:keep], g.findAt(gr, content, resume)...)
		} else {
			gr.anchor = nil
			gr.found = append(gr.found[:keep], g.findFrom(gr, content, resume)...)
		}
		changed = true
	}

	if changed {
		var candidates []Span
		for i := range g.rules {
			for _, f := range g.rules[i].found {
				if f.ok {
					candidates = append(candidates, f.span)
				}
			}
		}
		g.spans = resolveOverlaps(candidates, g.rs.rules)
	}
}

// findFrom finds the rule's matches in content that a FindAll over the
// whole of it would find at or after from, which is where its search
// stood: a character boundary, and either the start or the end of a
// previous match or a place no earlier match can reach past.
func (g *GrowingScan) findFrom(gr *growingRule, content []byte, from int) []growingMatch {
	var raw [][]int
	if from == 0 {
		raw = gr.rule.Pattern.FindAllSubmatchIndex(content, -1)
		g.examined += len(content)
	} else {
		g.examined += len(content) - from
		for pos := from; pos < len(content); {
			_, w := utf8.DecodeLastRune(content[:pos])
			base := pos - w
			m := gr.compiled.resume.FindSubmatchIndex(content[base:])
			if m == nil {
				break
			}
			// Group 1 is the pattern's whole match, and the pattern's own
			// groups follow it.
			abs := make([]int, len(m)-2)
			for j := range abs {
				if abs[j] = m[j+2]; abs[j] >= 0 {
					abs[j] += base
				}
			}
			raw = append(raw, abs)
			pos = abs[1]
		}
	}
	out := make([]growingMatch, 0, len(raw))
	for _, m := range raw {
		sp, ok := gr.rule.candidate(content, m, gr.idx, gr.reject)
		out = append(out, growingMatch{m: m, span: sp, ok: ok})
	}
	return out
}

// findAt is findFrom for a search that starts where a match began last
// time. The match beginning there, if there still is one, comes from the
// rule's anchored matcher, which reads only what arrived; the search goes
// on from its end, or from the next character when none begins there.
func (g *GrowingScan) findAt(gr *growingRule, content []byte, at int) []growingMatch {
	if gr.anchor == nil || gr.anchor.start != at {
		gr.anchor = newAnchored(gr.compiled.prog, 2*(gr.rule.Pattern.NumSubexp()+1), content, at)
	}
	read := gr.anchor.pos
	gr.anchor.advance(content)
	g.examined += len(content) - read
	m := gr.anchor.match(content)
	if m == nil {
		_, w := runeAt(content, at)
		return g.findFrom(gr, content, at+max(w, 1))
	}
	sp, ok := gr.rule.candidate(content, m, gr.idx, gr.reject)
	return append([]growingMatch{{m: m, span: sp, ok: ok}}, g.findFrom(gr, content, m[1])...)
}

// characterAtOrAfter returns the first position at or after at where
// regexp, decoding content from its start, begins a character.
//
// Any byte that is not a UTF-8 continuation byte begins one, since no
// character decoded from before it can contain it. A continuation byte
// begins one when what precedes it does not decode into a character that
// covers it, which is settled by decoding from the nearest byte that is
// not one; more than three continuation bytes after that byte are each a
// broken character a byte wide.
func characterAtOrAfter(content []byte, at int) int {
	if at <= 0 {
		return 0
	}
	if at >= len(content) {
		return len(content)
	}
	lead := at
	for lead > 0 && at-lead < utf8.UTFMax && !utf8.RuneStart(content[lead]) {
		lead--
	}
	if !utf8.RuneStart(content[lead]) {
		return at
	}
	for lead < at {
		_, w := utf8.DecodeRune(content[lead:])
		lead += w
	}
	return lead
}

// foldTo extends folded to a character boundary at or past upto.
func (g *GrowingScan) foldTo(content []byte, upto int) {
	to := g.foldedTo
	for to < upto {
		if content[to] < utf8.RuneSelf {
			to++
			continue
		}
		_, w := utf8.DecodeRune(content[to:])
		to += w
	}
	if to > g.foldedTo {
		g.folded = append(g.folded, foldCase(content[g.foldedTo:to])...)
		g.foldedTo = to
	}
}

// admits is Rule.mayMatch for the text as it now stands, searching only
// what it has not searched before. tailFolded is the folded form of the
// text past foldedTo, made the first time a rule needs it.
func (g *GrowingScan) admits(gr *growingRule, content []byte, tailFolded *[]byte) bool {
	r := gr.rule
	if len(r.Prefilter) == 0 && len(r.PrefilterFold) == 0 {
		return true
	}
	for _, lit := range r.Prefilter {
		from := min(max(0, gr.litFrom-(len(lit)-1)), len(content))
		if bytes.Contains(content[from:], []byte(lit)) {
			return true
		}
	}
	gr.litFrom = len(content)
	if len(r.PrefilterFold) == 0 {
		return false
	}
	if *tailFolded == nil {
		*tailFolded = append([]byte{}, foldCase(content[g.foldedTo:])...)
	}
	for _, lit := range r.PrefilterFold {
		folded := foldCase([]byte(lit))
		from := min(max(0, gr.foldFrom-(len(folded)-1)), len(g.folded))
		if bytes.Contains(g.folded[from:], folded) {
			return true
		}
		// One that lies across the end of the folded text, or past it.
		edge := g.folded[max(0, len(g.folded)-(len(folded)-1)):]
		if bytes.Contains(append(append([]byte{}, edge...), *tailFolded...), folded) {
			return true
		}
	}
	gr.foldFrom = len(g.folded)
	return false
}
