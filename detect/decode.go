package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Reading what was written in another form.
//
// A credential reaches a model or a commit in shapes the rules were never
// written for: base64 in a Kubernetes manifest, \u-escapes from a JSON
// encoder, percent-encoding in a query string, a zero-width space somebody
// pasted, a Cyrillic letter in the prefix, a key split across two string
// literals. Each is still the credential — a model reads through all of
// them, and so does anybody holding the file — and on 15 Dec 2026 the
// benchmark caught none of the first four in 312 attempts.
//
// Nobody else decodes before redacting because a finding in decoded text
// sits at offsets that do not exist in the content, and replacing them
// would corrupt it. So every view built here carries a map from each byte
// it produced back to the bytes that produced it, a finding is reported at
// the original encoded span, and it says how it was found. Whether that
// span can be rewritten is a separate question with a separate answer:
// where a substitute can be encoded the same way and put back, Rewrite
// does it; where it cannot — a key inside a base64 blob of other data, or
// two layers deep — the finding says so, and the engine refuses rather
// than claim a replacement it did not make.
//
// # Limits
//
// A hostile payload can nest encodings, repeat them, and shape itself to
// make each pass expensive. Four bounds hold regardless, all counted per
// call:
//
//   - depth: decodeMaxDepth layers;
//   - views: decodeMaxViews pieces;
//   - memory: what decoding holds — each decoded byte with its map and its
//     copy in the scan arena — against a multiple of the content's length,
//     reserved before anything is allocated, so a generator stops before
//     it builds what it cannot afford rather than after;
//   - work: every pass a generator makes over a text is paid for before it
//     starts, against another multiple of the content's length, and every
//     generator is linear in what it reads.
//
// They are counted in bytes and passes rather than time on purpose: this
// package promises the same spans for the same content, and a wall-clock
// budget would make the answer depend on how busy the machine was. The
// first limit reached stops all further decoding and is reported in
// DecodeStats, so a caller can say part of the content was not read
// rather than imply it was. The first version of this file counted only
// decoded text: a 4 MiB body of "%41%42" cost 559 MB in maps nobody had
// charged, and a run of equal-length words made the group joiner rescan
// itself into minutes of CPU without ever reaching a limit.

const (
	// decodeMaxDepth is how many encodings deep a value is followed. Three
	// covers what pipelines do by accident — a base64 env value holding a
	// percent-encoded URL — without letting a payload that wraps itself
	// a hundred times buy a hundred passes.
	decodeMaxDepth = 3

	// decodeMaxViews bounds how many separate pieces are decoded per call.
	// Escapes close together share one view, so an ordinary body never
	// comes near it; reaching it marks the receipt degraded, which must
	// mean something.
	decodeMaxViews = 1 << 16

	// The memory allowance, in bytes: decodeMemBase plus decodeMemFactor
	// times the content's length.
	decodeMemBase   = 2 << 20
	decodeMemFactor = 4

	// What a decoded byte costs against it: the byte, its int32 origin,
	// its uint8 unit length, and its copy in the scan arena. A view whose
	// bytes all map by arithmetic (a base64 run, hex) keeps no map and
	// costs the byte and the copy.
	decodeCostMapped = 7
	decodeCostPlain  = 2

	// decodeCostView is what a view costs whatever it holds: its header,
	// its slice headers, its place in the lists and arenas that hold it, the
	// copy its parent keeps of its children. Measured, not guessed: at 256
	// the race build of the nested-base64 test overran its bound. Charged
	// because a body of short encoded runs makes many small views, and
	// tens of thousands of them, uncharged, were most of an overrun.
	decodeCostView = 512

	// The work allowance, in bytes read: decodeWorkBase plus
	// decodeWorkFactor times the content's length. The content itself
	// takes about nine passes; the rest is for what decodes out of it.
	decodeWorkBase   = 4 << 20
	decodeWorkFactor = 24

	// The allocation allowance: what decoding may allocate in all, freed
	// or not — decodeAllocBase plus decodeAllocFactor times the content.
	// The memory allowance above is what may be held at once, and the
	// pieces of a long stretch are released as they are read, so it no
	// longer bounds the total; this does, so that reading a body whole in
	// pieces still costs in proportion to the body.
	decodeAllocBase   = 2 << 20
	decodeAllocFactor = 6

	// decodePiece is the most of its parent one view decodes. A longer
	// stretch — a JSON body with an escape every sentence, prose dense with
	// em dashes, a URL-encoded form — is read in pieces of this size, each
	// scanned and released before the next is built. Refusing such a
	// stretch whole once it outgrew the memory allowance marked ordinary
	// megabyte bodies degraded with nothing in them decoded.
	decodePiece = 256 << 10

	// decodeSeam is how far each piece reaches back into the one before,
	// so a value a seam cuts is whole in the later piece. Longer than
	// anything a credential rule matches, PEM blocks included: an
	// RSA-4096 private key is about 3.3 KB.
	decodeSeam = 8 << 10

	// decodeMaxContent is the largest content decoded at all, so every
	// offset fits the int32 the maps hold. Far beyond any request body.
	decodeMaxContent = 1 << 30

	// decodeMinBase64 is the shortest base64 run worth decoding. Eighteen
	// bytes of plaintext; nothing a rule reports as a credential is shorter.
	decodeMinBase64 = 24

	// decodeMinHex is the shortest hex run worth decoding: sixteen bytes.
	decodeMinHex = 32

	// normaliseWindow is how far either side of an altered character the
	// normalised view reaches. A finding must touch an altered character
	// to be new, and no credential a rule matches is longer, so a
	// megabyte of prose with one zero-width joiner in it costs a window
	// rather than a second megabyte.
	normaliseWindow = 256

	// decodeEscapeGap is how far apart two escaped runs may be and still
	// share a view. A JSON body with every non-ASCII word escaped is one
	// view, not one per word.
	decodeEscapeGap = 256
)

// Decoding says how a span was found when it was not in the content as
// written. Nil on a span means the rules matched the bytes themselves.
type Decoding struct {
	// Via names each transformation that had to be undone, outermost
	// first and separated by "/": "base64", "percent", "base64/percent",
	// "zero-width", "concatenation". Never a value, so it may be logged.
	Via string

	rewrite func(replacement string) (string, bool)

	// Which base64 run, by view id, and where in it: two findings inside
	// the same blob share an original span and are told apart by this. An
	// id and not the view, so a finding does not keep the view alive.
	blob int
	a, b int
}

// Rewritable reports whether a replacement can be put where the span sits
// so that undoing the same transformations yields the replacement and
// leaves everything around it as it was.
//
// True is not a promise for every replacement: Rewrite can still refuse
// one it cannot write in the original form, so a caller must check what
// Rewrite returns for the replacement it actually has.
func (d *Decoding) Rewritable() bool { return d != nil && d.rewrite != nil }

// Rewrite returns the bytes to put in place of the span's [Start, End) in
// the original content: replacement, encoded the way the value was. False
// when that is not possible, and then the span must not be rewritten.
func (d *Decoding) Rewrite(replacement string) (string, bool) {
	if !d.Rewritable() {
		return "", false
	}
	return d.rewrite(replacement)
}

// DecodeStats describes how much of a ScanDecoded call's decoding ran.
type DecodeStats struct {
	// Views is how many decoded or normalised pieces were scanned.
	Views int

	// Exhausted is true when a limit stopped decoding with more left to
	// decode, so something in the content may not have been read.
	Exhausted bool
}

// ScanDecoded is Scan, plus whatever the rules find once encodings are
// undone and evasions are normalised.
//
// Every span Scan would report is reported unchanged. A span found only
// after decoding carries a Decoding, a Value that is the decoded text, and
// Start and End that cover the original bytes it came from. It takes the
// place of an overlapping span Scan found only when it outranks it (see
// mergeDecoded) — a hex string that happens to hold a phone-shaped run of
// digits is still the hex encoding of a key — and otherwise yields to it,
// because the bytes as written are the stronger evidence.
//
// Spans do not overlap, with one exception: findings of different values
// inside one base64 run all cover that run, because it is the smallest
// original span that holds any of them. Each is reported, and none of
// them can be rewritten.
//
// Deterministic, like Scan: the same content and ruleset give the same
// spans.
func (rs *Ruleset) ScanDecoded(content []byte) ([]Span, DecodeStats) {
	plain := rs.Scan(content)
	if len(content) == 0 {
		return plain, DecodeStats{}
	}
	if len(content) > decodeMaxContent {
		return plain, DecodeStats{Exhausted: true}
	}
	d := &decoder{
		rs:      rs,
		content: content,
		mem:     decodeMemBase + decodeMemFactor*len(content),
		alloc:   decodeAllocBase + decodeAllocFactor*len(content),
		work:    decodeWorkBase + decodeWorkFactor*len(content),
	}
	d.expand(&decView{text: content}, 0)
	decoded := append(d.spans, d.scanViews(d.views)...)
	if len(decoded) == 0 {
		return plain, d.stats
	}
	return mergeDecoded(plain, resolveDecoded(decoded, rs.rules), rs.rules), d.stats
}

// decView is a piece of text derived from its parent's text, and how each
// of its bytes maps back.
type decView struct {
	text []byte

	// parent is the text this was decoded from; nil for the content.
	parent *decView

	// How byte i maps to the parent's text, in one of three forms:
	//
	//   - wholeRun: every byte maps to [runS, runE), a base64 run;
	//   - stride > 0: byte i maps to runS + stride*i, a hex run;
	//   - otherwise start[i] and ulen[i]: the unit (an escape, a
	//     character) that produced it begins at start[i] and is ulen[i]
	//     bytes long. Every byte of a unit carries the same pair.
	wholeRun   bool
	stride     int
	runS, runE int
	start      []int32
	ulen       []uint8

	via string

	// secretsOnly confines what this view may report to credentials. A
	// base64 or hex decode, a join of fragments: none of those is text
	// anybody meant as prose, and a phone-shaped run in one is noise.
	//
	// Escapes are confined too, for a different reason. An address
	// percent-encoded in a query string is real personal data, but finding
	// it means rewriting URLs and JSON strings that have passed untouched
	// until now, and the benchmark that motivated this measured credentials.
	// Widening it to every class is a decision with its own evidence, not a
	// side effect of this one. Only the normalised view, whose changes are
	// evasions by construction, reports every class.
	secretsOnly bool

	// tail, when hasTail, is where a joined group's shorter last token
	// begins. That token may be the end of the value or the next word in
	// the sentence, and nothing in the text says which; a finding that
	// reaches into it is reported but never rewritten, so a substitution
	// cannot swallow the word after a key.
	hasTail bool
	tail    int

	// bind, when set, returns how to write a replacement for text[a:b]
	// back the way the view's transformation would have, or nil when it
	// cannot be. A binder rather than a function of the span, so what a
	// finding keeps is the little it needs — a quote character, an escape
	// style — and not the view: a piece of a long body is released once
	// read, and a finding in it must not hold it in memory.
	bind func(a, b int) func(replacement string) (string, bool)

	// id identifies the view to its findings; cost is what it reserved,
	// given back when it is released.
	id, cost int
}

// local maps text[i] to its unit in the parent's text.
func (v *decView) local(i int) (int, int) {
	switch {
	case v.wholeRun:
		return v.runS, v.runE
	case v.stride > 0:
		s := v.runS + v.stride*i
		return s, s + v.stride
	}
	s := int(v.start[i])
	return s, s + int(v.ulen[i])
}

// toContent maps text[a:b] to the original content, through every parent.
func (v *decView) toContent(a, b int) (int, int) {
	s, _ := v.local(a)
	_, e := v.local(b - 1)
	for p := v.parent; p != nil && p.parent != nil; p = p.parent {
		s, _ = p.local(s)
		_, e = p.local(e - 1)
	}
	return s, e
}

// emit appends one byte produced by the parent's unit [s, s+l).
func (v *decView) emit(c byte, s, l int) {
	v.text = append(v.text, c)
	v.start = append(v.start, decOffset(s))
	v.ulen = append(v.ulen, decUnitLen(l))
}

// decOffset narrows an offset for a map.
func decOffset(i int) int32 {
	return int32(i) // #nosec G115 -- ScanDecoded decodes nothing longer than decodeMaxContent (1 GiB), and every offset is into that content or a view no longer than it
}

// decUnitLen narrows a unit's length for a map. The longest unit is a
// surrogate pair of \u escapes, twelve bytes; a normalised character is at
// most four.
func decUnitLen(l int) uint8 {
	if l > 255 {
		l = 255
	}
	return uint8(l) // #nosec G115 -- clamped to 255 on the line above
}

func newMappedView(via string, capacity int) *decView {
	return &decView{
		via:   via,
		text:  make([]byte, 0, capacity),
		start: make([]int32, 0, capacity),
		ulen:  make([]uint8, 0, capacity),
	}
}

type decoder struct {
	rs      *Ruleset
	content []byte
	views   []*decView
	stats   DecodeStats

	// spans are the findings of views already scanned and released.
	spans []Span

	// mem, alloc and work are what is left of the three allowances.
	mem, alloc, work int

	// depth is the depth of the view whose children are being made, so
	// a generator that reads in pieces can expand each at the next.
	depth int

	ids int

	// stopped is set by the first limit reached; nothing decodes after.
	stopped bool

	// probing is set while asking, at the depth limit, whether there was
	// anything more to decode; found records that there was.
	probing, found bool

	// scratch is where a base64 or hex run is decoded on trial, so a run
	// that turns out to be binary costs nothing that stays allocated.
	scratch []byte
}

func (d *decoder) done() bool { return d.stopped || d.found }

func (d *decoder) exhaust() {
	d.stats.Exhausted = true
	d.stopped = true
}

// spend pays for reading n bytes, or stops decoding.
func (d *decoder) spend(n int) bool {
	if d.done() {
		return false
	}
	if n > d.work {
		d.exhaust()
		return false
	}
	d.work -= n
	return true
}

// reserve pays for n bytes of memory before they are allocated, or stops
// decoding.
func (d *decoder) reserve(n int) bool {
	if d.done() {
		return false
	}
	if n > d.mem || n > d.alloc {
		d.exhaust()
		return false
	}
	d.mem -= n
	d.alloc -= n
	return true
}

// refund gives memory back when a view is released. Not the
// allocation allowance: what was allocated was allocated.
func (d *decoder) refund(n int) { d.mem += n }

// trial returns a scratch buffer of n bytes, growing it within the
// allowance.
func (d *decoder) trial(n int) ([]byte, bool) {
	if cap(d.scratch) < n {
		grow := max(n, 2*cap(d.scratch))
		if !d.reserve(grow) {
			return nil, false
		}
		d.scratch = make([]byte, grow)
	}
	return d.scratch[:n], true
}

// add accepts a child of parent. Under probing it only records that a
// child existed.
func (d *decoder) add(parent, child *decView) bool {
	if d.done() || len(child.text) == 0 {
		return false
	}
	if d.probing {
		d.found = true
		return false
	}
	if len(d.views) >= decodeMaxViews || !d.reserve(decodeCostView) {
		d.exhaust()
		return false
	}
	child.cost += decodeCostView
	d.ids++
	child.id = d.ids
	child.parent = parent
	if parent.parent != nil {
		child.via = parent.via + "/" + child.via
		child.secretsOnly = child.secretsOnly || parent.secretsOnly
		// Two layers deep, a substitute would have to be encoded twice
		// and the outer layer may be a blob of other data: not attempted.
		child.bind = nil
	}
	d.views = append(d.views, child)
	d.stats.Views++
	return true
}

// expand derives every view of v's text and recurses into each.
func (d *decoder) expand(v *decView, depth int) {
	if d.stopped {
		return
	}
	if depth >= decodeMaxDepth {
		// Nothing more is decoded, but whether there was more is worth
		// knowing: that is the difference between "read all of it" and
		// "stopped". Asked by running the generators until the first
		// child, at the same cost as any other pass, and keeping nothing.
		d.probing = true
		decChildren(d, v)
		d.probing = false
		if d.found {
			d.found = false
			d.exhaust()
		}
		return
	}
	first := len(d.views)
	saved := d.depth
	d.depth = depth
	decChildren(d, v)
	d.depth = saved
	kids := append([]*decView(nil), d.views[first:]...)
	for _, c := range kids {
		d.expand(c, depth+1)
	}
}

// decGenerators is filled in init rather than declared with its value,
// because a generator that reads in pieces expands each piece, which runs
// the generators: a cycle Go refuses in a variable's initialiser.
var decGenerators []func(*decoder, *decView)

func init() {
	decGenerators = []func(*decoder, *decView){
		decNormalised, decBase64Runs, decHexRuns, decEscapeRuns, decSpacedChunks, decJoinedLiterals,
	}
}

// decChildren runs every single-step transformation over v's text, each
// paying for its pass first.
func decChildren(d *decoder, v *decView) {
	for _, g := range decGenerators {
		if !d.spend(len(v.text)) {
			return
		}
		g(d, v)
	}
}

// decArenaSeparator sits between views when they are scanned together. No
// rule matches across a NUL and a blank line, and a span that did would be
// dropped below anyway.
var decArenaSeparator = []byte("\n\x00\n\x00\n")

// scan runs the rules over every view laid end to end and maps each span
// back to the content.
//
// One pass per arena rather than one per view: Scan has a fixed cost per
// call in prefilter checks across every rule, and a payload with a
// thousand short escaped strings would otherwise pay it a thousand times.
// Two arenas, because views confined to credentials are read by the
// credential rules alone, which all carry prefilters, so a page of decoded
// JSON escapes does not pay for the card, phone and IBAN passes.
func (d *decoder) scanViews(all []*decView) []Span {
	var out []Span
	for _, secrets := range []bool{true, false} {
		size := 0
		var views []*decView
		for _, v := range all {
			if v.secretsOnly == secrets {
				views = append(views, v)
				size += len(v.text) + len(decArenaSeparator)
			}
		}
		if len(views) == 0 {
			continue
		}
		arena := make([]byte, 0, size)
		offsets := make([]int, len(views))
		for i, v := range views {
			offsets[i] = len(arena)
			arena = append(arena, v.text...)
			arena = append(arena, decArenaSeparator...)
		}
		var only func(Class) bool
		if secrets {
			only = confinedViewMayReport
		}
		out = append(out, d.mapBack(d.rs.scan(arena, only), offsets, views)...)
	}
	return out
}

// confinedViewMayReport says what a view confined by secretsOnly may
// report: credentials, and the terms a tenant listed themselves.
//
// The confinement exists because a built-in heuristic run over decoded
// base64 or a JSON string's escapes finds phone-shaped digits and names in
// text nobody meant as prose. A tenant's term is not a heuristic: it is a
// word they wrote down and asked to have found, and it was being lost to
// the most ordinary encoding there is. A JSON encoder that escapes
// non-ASCII — Python's does by default — sends "Falcon Ridge" with a
// no-break space or an en dash as Falcon\u00a0Ridge or Falcon\u2013Ridge,
// and the gateway, reading the body as sent, let both through a rule that
// blocked the same words typed plainly. Custom classes are always under
// "custom." (httpapi refuses any other), so no built-in class is widened.
func confinedViewMayReport(c Class) bool {
	return HasClassPrefix(c, "secret") || HasClassPrefix(c, "custom")
}

// release scans the views from mark on — a piece and everything decoded
// out of it — keeps their findings, and gives back their memory.
func (d *decoder) release(mark int) {
	gone := d.views[mark:]
	d.spans = append(d.spans, d.scanViews(gone)...)
	for i, v := range gone {
		d.refund(v.cost)
		gone[i] = nil
	}
	d.views = d.views[:mark]
}

// pieces decodes parent.text[lo:hi] with build: whole when it is no
// longer than decodePiece, and otherwise in pieces that each reach
// decodeSeam back into the one before. A piece is expanded, scanned and
// released before the next is built, so what is held at once is one
// piece and what decodes out of it. cut says where a piece may begin or
// end — never inside an escape or a character.
func (d *decoder) pieces(parent *decView, lo, hi int, cut func(i int) bool, build func(lo, hi int) *decView) {
	if hi-lo <= decodePiece {
		if w := build(lo, hi); w != nil {
			d.add(parent, w)
		}
		return
	}
	depth := d.depth
	text := parent.text
	for start := lo; start < hi && !d.done(); {
		end := hi
		if hi-start > decodePiece {
			end = decCut(text, start+decodePiece, hi, cut, 1)
		}
		from := start
		if start > lo {
			from = decCut(text, start-decodeSeam, lo, cut, -1)
		}
		mark := len(d.views)
		if w := build(from, end); w != nil && d.add(parent, w) {
			d.expand(w, depth+1)
			d.release(mark)
		}
		start = end
	}
}

// decCut looks from p towards limit (forwards when dir is 1, backwards
// when it is -1) for a position cut accepts, within 4 KiB; p, clamped to
// limit, when there is none.
func decCut(text []byte, p, limit int, cut func(int) bool, dir int) int {
	if (dir > 0 && p >= limit) || (dir < 0 && p <= limit) {
		return limit
	}
	for q, n := p, 0; n < 4096; q, n = q+dir, n+1 {
		if (dir > 0 && q >= limit) || (dir < 0 && q <= limit) {
			return limit
		}
		if q < len(text) && cut(q) {
			return q
		}
	}
	return p
}

// mapBack turns spans over an arena into spans over the content.
func (d *decoder) mapBack(spans []Span, offsets []int, views []*decView) []Span {
	var out []Span
	for _, sp := range spans {
		i := sort.SearchInts(offsets, sp.Start+1) - 1
		if i < 0 {
			continue
		}
		v := views[i]
		a, b := sp.Start-offsets[i], sp.End-offsets[i]
		if b > len(v.text) || a >= b {
			continue
		}
		if v.secretsOnly && !confinedViewMayReport(sp.Class) {
			continue
		}
		if !v.secretsOnly && sp.Confidence < ConfidenceModerate {
			// A weak heuristic over text that had to be reconstructed is
			// a guess about a guess.
			continue
		}
		os, oe := v.toContent(a, b)
		if os < 0 || oe > len(d.content) || os >= oe {
			continue
		}
		// What the rules could already read as written is not new, and
		// Scan has reported it.
		if bytes.Equal(d.content[os:oe], v.text[a:b]) {
			continue
		}
		dec := &Decoding{Via: v.via, a: a, b: b}
		if v.wholeRun {
			dec.blob = v.id
		}
		if v.bind != nil && alignedUnits(v, a, b) && !(v.hasTail && b > v.tail) {
			// Asked once now with a harmless replacement, so Rewritable
			// answers for this span rather than for the kind of view: a
			// key alone in a base64 run can be put back, the same key in
			// a blob of other data cannot.
			if rw := v.bind(a, b); rw != nil {
				if _, ok := rw("x"); ok {
					dec.rewrite = rw
				}
			}
		}
		sp.Start, sp.End = os, oe
		sp.Value = string(v.text[a:b])
		sp.Decoded = dec
		out = append(out, sp)
	}
	return out
}

// alignedUnits reports whether text[a:b] begins and ends on the boundary
// of a unit of the encoding — a whole escape, a whole character — rather
// than inside one, which no replacement could be put back into.
func alignedUnits(v *decView, a, b int) bool {
	if v.wholeRun || v.stride > 0 {
		return true
	}
	if a > 0 && v.start[a-1] == v.start[a] {
		return false
	}
	if b < len(v.text) && v.start[b] == v.start[b-1] {
		return false
	}
	return true
}

// resolveDecoded reduces decoded candidates to the set reported: one per
// original span, except that every distinct value found inside one base64
// run is kept, since they all share the run as their span and dropping
// all but one would hide a credential behind another.
func resolveDecoded(decoded []Span, rules []Rule) []Span {
	cands := append([]Span(nil), decoded...)
	kept := resolveOverlaps(cands, rules)
	type region struct{ s, e, blob int }
	groups := map[region][]*Decoding{}
	for _, k := range kept {
		if k.Decoded.blob != 0 {
			r := region{k.Start, k.End, k.Decoded.blob}
			groups[r] = append(groups[r], k.Decoded)
		}
	}
	if len(groups) == 0 {
		return kept
	}
	for _, c := range decoded {
		if c.Decoded.blob == 0 {
			continue
		}
		r := region{c.Start, c.End, c.Decoded.blob}
		members, ok := groups[r]
		if !ok {
			continue
		}
		clash := false
		for _, m := range members {
			if m == c.Decoded || (c.Decoded.a < m.b && m.a < c.Decoded.b) {
				clash = true
				break
			}
		}
		if !clash {
			groups[r] = append(members, c.Decoded)
			kept = append(kept, c)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].Start < kept[j].Start })
	return kept
}

// mergeDecoded adds decoded spans to plain ones. Where they overlap, the
// decoded span wins only when it strictly outranks every plain span it
// covers, by the order Scan resolves overlaps in — rule priority, then
// confidence; the bytes as written are otherwise the better evidence. A
// URL split across two literals is the case for priority: the plain scan
// reads the tail as an email address, at exact confidence, and the
// password the joined URL holds is the finding that matters.
func mergeDecoded(plain, decoded []Span, rules []Rule) []Span {
	if len(plain) == 0 {
		return decoded
	}
	priority := make(map[string]int, len(rules))
	for _, r := range rules {
		priority[r.ID] = r.Priority
	}
	outranks := func(a, b Span) bool {
		if pa, pb := priority[a.Rule], priority[b.Rule]; pa != pb {
			return pa > pb
		}
		return a.Confidence > b.Confidence
	}
	drop := make([]bool, len(plain))
	var keep []Span
	for _, ds := range decoded {
		// plain is sorted by Start and disjoint, so the overlapping ones
		// are a contiguous run.
		i := sort.Search(len(plain), func(i int) bool { return plain[i].End > ds.Start })
		j := i
		wins := true
		for ; j < len(plain) && plain[j].Start < ds.End; j++ {
			if !outranks(ds, plain[j]) {
				wins = false
			}
		}
		if !wins {
			continue
		}
		for k := i; k < j; k++ {
			drop[k] = true
		}
		keep = append(keep, ds)
	}
	out := make([]Span, 0, len(plain)+len(keep))
	for i, p := range plain {
		if !drop[i] {
			out = append(out, p)
		}
	}
	out = append(out, keep...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// ---- normalisation ---------------------------------------------------------

// decInvisible is what a pasted or crafted value can carry that a reader
// never sees: zero-width characters, bidirectional controls, the soft
// hyphen, and NUL.
func decInvisible(r rune) bool {
	switch {
	case r == 0, r == 0x00AD, r == 0x180E, r == 0x061C:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0xFEFF:
		return true
	}
	return false
}

func decBidi(r rune) bool {
	return r == 0x200E || r == 0x200F || r == 0x061C || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// decConfusables maps the Cyrillic and Greek letters that are drawn the
// same as a Latin one. Applied only inside a token that also holds Latin
// letters: a Russian sentence is not an evasion, and rewriting it into
// Latin would only manufacture text.
var decConfusables = map[rune]byte{
	// Cyrillic
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'х': 'x', 'у': 'y', 'к': 'k',
	'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l',
	'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'Ј': 'J', 'К': 'K',
	'М': 'M', 'О': 'O', 'Р': 'P', 'Ѕ': 'S', 'Т': 'T', 'Х': 'X', 'У': 'Y', 'Ԛ': 'Q', 'Ԝ': 'W',
	// Greek
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
}

// decLookalike maps fullwidth forms and the dashes that stand in for a
// hyphen-minus to the ASCII they imitate. Unlike a homoglyph these are
// never prose in another script, so they apply everywhere.
func decLookalike(r rune) (byte, bool) {
	switch {
	case r >= 0xFF01 && r <= 0xFF5E:
		return byte(r - 0xFEE0), true
	case r >= 0x2010 && r <= 0x2015, r == 0x2212, r == 0xFE63:
		return '-', true
	}
	return 0, false
}

func decSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// decNormaliser walks text once, deciding for each character whether it
// is dropped, mapped to an ASCII byte, or kept.
type decNormaliser struct {
	text         []byte
	tokenStart   int
	mixedChecked int
	mixed        bool
}

// step reports what the character at i becomes: kind is "" for a
// character kept as it is, and otherwise names the evasion; out is the
// ASCII byte it maps to, -1 when it is dropped, -2 when it is kept.
//
// Whether a token mixes scripts is read once per token, so a long token
// full of Cyrillic letters is not rescanned for each of them.
func (n *decNormaliser) step(i int) (size int, kind string, out int) {
	c := n.text[i]
	if c < utf8.RuneSelf {
		if decSpace(c) {
			n.tokenStart = i + 1
		}
		if c == 0 {
			return 1, "nul", -1
		}
		return 1, "", int(c)
	}
	r, size := utf8.DecodeRune(n.text[i:])
	switch {
	case decBidi(r):
		return size, "bidi", -1
	case decInvisible(r):
		return size, "zero-width", -1
	}
	if b, ok := decLookalike(r); ok {
		return size, "lookalike", int(b)
	}
	if b, ok := decConfusables[r]; ok {
		if n.mixedChecked != n.tokenStart {
			n.mixedChecked, n.mixed = n.tokenStart, decTokenHasLatin(n.text, n.tokenStart)
		}
		if n.mixed {
			return size, "homoglyph", int(b)
		}
	}
	return size, "", -2
}

// decNormalised removes what is invisible and maps what is a lookalike,
// one view per window around the changes, found in a single pass.
func decNormalised(d *decoder, v *decView) {
	text := v.text
	n := decNormaliser{text: text, mixedChecked: -1}
	wlo, whi := -1, -1
	for i := 0; i < len(text) && !d.done(); {
		size, kind, _ := n.step(i)
		if kind != "" {
			lo, hi := max(0, i-normaliseWindow), min(len(text), i+size+normaliseWindow)
			if wlo >= 0 && lo <= whi {
				whi = max(whi, hi)
			} else {
				if wlo >= 0 {
					decNormaliseRange(d, v, wlo, whi)
				}
				wlo, whi = lo, hi
			}
		}
		i += size
	}
	if wlo >= 0 {
		decNormaliseRange(d, v, wlo, whi)
	}
}

func decNormaliseRange(d *decoder, v *decView, lo, hi int) {
	text := v.text
	// Widen to whole tokens, so a window never starts or ends inside a
	// value and the mixed-script test sees the token it is about.
	for floor := lo - normaliseWindow; lo > 0 && lo > floor && !decSpace(text[lo-1]); {
		lo--
	}
	for ceil := hi + normaliseWindow; hi < len(text) && hi < ceil && !decSpace(text[hi]); {
		hi++
	}
	// A long window — prose with an em dash every sentence merges into
	// one — is read in pieces, cut at whitespace.
	d.pieces(v, lo, hi, func(i int) bool { return decSpace(text[i]) },
		func(lo, hi int) *decView { return decNormalisePiece(d, text, lo, hi) })
}

func decNormalisePiece(d *decoder, text []byte, lo, hi int) *decView {
	for lo > 0 && !utf8.RuneStart(text[lo]) {
		lo--
	}
	for hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi--
	}
	cost := decodeCostMapped * (hi - lo)
	if hi <= lo || !d.reserve(cost) {
		return nil
	}
	w := newMappedView("", hi-lo)
	w.cost = cost
	var kinds [6]string
	nk := 0
	note := func(k string) {
		for _, have := range kinds[:nk] {
			if have == k {
				return
			}
		}
		kinds[nk] = k
		nk++
	}
	n := decNormaliser{text: text, tokenStart: lo, mixedChecked: -1}
	for i := lo; i < hi; {
		size, kind, b := n.step(i)
		if kind != "" {
			note(kind)
		}
		switch {
		case b >= 0:
			w.emit(byte(b), i, size)
		case b == -2:
			for k := 0; k < size && i+k < len(text); k++ {
				w.emit(text[i+k], i, size)
			}
		}
		i += size
	}
	if nk == 0 {
		// A piece between the changes: nothing in it is new.
		d.refund(cost)
		return nil
	}
	names := append([]string(nil), kinds[:nk]...)
	sort.Strings(names)
	w.via = strings.Join(names, "+")
	// The original characters between the span's ends are replaced
	// wholesale: what was invisible goes, what was a lookalike becomes the
	// substitute's own character.
	w.bind = decVerbatim
	return w
}

// decVerbatim binds a replacement that goes back as itself.
func decVerbatim(a, b int) func(string) (string, bool) {
	return func(r string) (string, bool) { return r, true }
}

// decTokenHasLatin reports whether the whitespace-delimited token starting
// at from holds an ASCII letter.
func decTokenHasLatin(text []byte, from int) bool {
	for i := from; i < len(text) && !decSpace(text[i]); i++ {
		c := text[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// ---- base64 and hex -----------------------------------------------------

func decB64Std(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
}

func decB64Any(c byte) bool { return decB64Std(c) || c == '-' || c == '_' }

// decPrintable reports whether decoded bytes read as text rather than as
// binary. This is the precision gate: random data decodes to bytes that
// are almost never valid UTF-8 and printable, and scanning binary for
// patterns produces findings nobody can act on.
func decPrintable(b []byte) bool {
	if len(b) < 12 || !utf8.Valid(b) {
		return false
	}
	bad, letters := 0, 0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		i += size
		switch {
		case r == '\n' || r == '\r' || r == '\t':
		case r < 0x20 || r == 0x7F:
			bad++
		case r >= 0x80 && !unicode.IsPrint(r):
			bad++
		case unicode.IsLetter(r):
			letters++
		}
	}
	return letters > 0 && bad*50 <= len(b)
}

// decLooksBinary is a cheap first look at a decoded prefix, so a megabyte
// of image is refused after decoding 48 bytes of it rather than all of it.
func decLooksBinary(b []byte) bool {
	bad := 0
	for _, c := range b {
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F {
			bad++
		}
	}
	return bad > 2
}

// decBase64Runs decodes each run of the base64 alphabet that is long
// enough and decodes to text.
func decBase64Runs(d *decoder, v *decView) {
	text := v.text
	for i := 0; i < len(text) && !d.done(); {
		if !decB64Any(text[i]) {
			i++
			continue
		}
		j := i
		std, url := false, false
		for j < len(text) && decB64Any(text[j]) {
			switch text[j] {
			case '+', '/':
				std = true
			case '-', '_':
				url = true
			}
			j++
		}
		body := j
		for j < len(text) && j-body < 2 && text[j] == '=' {
			j++
		}
		start, end := i, j
		i = j
		if body-start < decodeMinBase64 || (std && url) {
			continue
		}
		padded := end > body
		// Nothing in the run says which alphabet it is when it holds
		// none of + / - _. Decoding does not care; a substitute written
		// back might, so it is refused if it would need one of those.
		guessed := !std && !url
		if guessed && !padded {
			// Unpadded base64 is overwhelmingly the URL-safe kind (JWTs,
			// signed URLs).
			url = true
		}
		var enc *base64.Encoding
		switch {
		case url && padded:
			enc = base64.URLEncoding
		case url:
			enc = base64.RawURLEncoding
		case padded:
			enc = base64.StdEncoding
		default:
			enc = base64.RawStdEncoding
		}
		run := text[start:end]
		if len(run) > 128 {
			probe := run[:64]
			buf, ok := d.trial(48)
			if !ok {
				return
			}
			if n, err := base64.RawStdEncoding.Decode(buf, decStdAlphabet(probe)); err != nil || decLooksBinary(buf[:n]) {
				continue
			}
		}
		buf, ok := d.trial(enc.DecodedLen(len(run)))
		if !ok {
			return
		}
		n, err := enc.Decode(buf, run)
		if err != nil || !decPrintable(buf[:n]) {
			continue
		}
		if !d.reserve(decodeCostPlain * n) {
			return
		}
		dec := append(make([]byte, 0, n), buf[:n]...)
		w := &decView{text: dec, via: "base64", secretsOnly: true, wholeRun: true, runS: start, runE: end,
			cost: decodeCostPlain * n}
		// The whole run is re-encoded, so a substitute goes back only
		// when the value is the whole of what was encoded — a key on its
		// own, give or take the newline `echo | base64` leaves. Inside a
		// blob of other data, rewriting the blob is a change to data the
		// policy never asked about, and is not attempted.
		w.bind = func(a, b int) func(string) (string, bool) {
			lead, tail := dec[:a], dec[b:]
			if len(bytes.TrimSpace(lead)) != 0 || len(bytes.TrimSpace(tail)) != 0 {
				return nil
			}
			ls, ts := string(lead), string(tail)
			return func(r string) (string, bool) {
				out := enc.EncodeToString([]byte(ls + r + ts))
				if guessed && strings.ContainsAny(out, "+/-_") {
					return "", false
				}
				return out, true
			}
		}
		d.add(v, w)
	}
}

// decStdAlphabet maps a URL-safe probe onto the standard alphabet, so one
// decoder can take the first look at either kind.
func decStdAlphabet(b []byte) []byte {
	if !bytes.ContainsAny(b, "-_") {
		return b
	}
	out := append([]byte(nil), b...)
	for i, c := range out {
		switch c {
		case '-':
			out[i] = '+'
		case '_':
			out[i] = '/'
		}
	}
	return out
}

func decAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// decHexRuns decodes each standalone run of hex digits that decodes to text.
func decHexRuns(d *decoder, v *decView) {
	text := v.text
	for i := 0; i < len(text) && !d.done(); {
		glued := i > 0 && decAlnum(text[i-1]) && !(i > 1 && text[i-2] == '0' && (text[i-1] == 'x' || text[i-1] == 'X'))
		if !isHex(text[i]) || glued {
			i++
			continue
		}
		j := i
		lower, upper := false, false
		for j < len(text) && isHex(text[j]) {
			if text[j] >= 'a' {
				lower = true
			} else if text[j] >= 'A' {
				upper = true
			}
			j++
		}
		start, end := i, j
		i = j
		if (end < len(text) && decAlnum(text[end])) || end-start < decodeMinHex || (end-start)%2 != 0 || (lower && upper) {
			continue
		}
		if end-start > 128 {
			buf, ok := d.trial(32)
			if !ok {
				return
			}
			if _, err := hex.Decode(buf, text[start:start+64]); err != nil || decLooksBinary(buf) {
				continue
			}
		}
		buf, ok := d.trial((end - start) / 2)
		if !ok {
			return
		}
		if _, err := hex.Decode(buf, text[start:end]); err != nil || !decPrintable(buf) {
			continue
		}
		if !d.reserve(decodeCostPlain * len(buf)) {
			return
		}
		dec := append(make([]byte, 0, len(buf)), buf...)
		w := &decView{text: dec, via: "hex", secretsOnly: true, stride: 2, runS: start, runE: end,
			cost: decodeCostPlain * len(dec)}
		w.bind = func(a, b int) func(string) (string, bool) {
			return func(r string) (string, bool) {
				s := hex.EncodeToString([]byte(r))
				if upper {
					s = strings.ToUpper(s)
				}
				return s, true
			}
		}
		d.add(v, w)
	}
}

// ---- escapes ----------------------------------------------------------------

// decEscapeRunEnd reports whether c ends a run that escapes are counted
// in: whitespace and the quotes that delimit a string in JSON, code or
// HTML.
func decEscapeRunEnd(c byte) bool {
	return decSpace(c) || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>'
}

// decEscapeKind is one escaping scheme: how to recognise an escape at a
// position, and how to write a byte back in it.
type decEscapeKind struct {
	name string
	// at decodes an escape starting at text[i] into out and returns how
	// many bytes it decoded to and how long the escape is; length 0 when
	// there is none. Into a fixed array, because an allocation per escape
	// in a body made of them is the memory bound gone.
	at func(text []byte, i int, out *[4]byte) (n, length int)
	// trigger is the byte every escape of this kind starts with.
	trigger byte
	// minEscapes is how many escapes a run needs before it is decoded.
	minEscapes int
	// encode writes one replacement byte as an escape.
	encode func(c byte, upper bool) string
	// safe reports whether a replacement byte may be written as itself.
	safe func(c byte) bool
}

func decHexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func decHexN(b []byte) (int, bool) {
	n := 0
	for _, c := range b {
		v := decHexVal(c)
		if v < 0 {
			return 0, false
		}
		n = n<<4 | v
	}
	return n, true
}

func decUnreserved(c byte) bool { return decAlnum(c) || c == '-' || c == '.' || c == '_' || c == '~' }

func decRune(out *[4]byte, r rune) int { return utf8.EncodeRune(out[:], r) }

var decEscapeKinds = []decEscapeKind{
	{
		name: "percent", trigger: '%', minEscapes: 1,
		at: func(t []byte, i int, out *[4]byte) (int, int) {
			if i+2 < len(t) {
				if n, ok := decHexN(t[i+1 : i+3]); ok {
					out[0] = byte(n)
					return 1, 3
				}
			}
			return 0, 0
		},
		encode: func(c byte, upper bool) string {
			if upper {
				return "%" + strings.ToUpper(hex.EncodeToString([]byte{c}))
			}
			return "%" + hex.EncodeToString([]byte{c})
		},
		safe: decUnreserved,
	},
	{
		name: "unicode-escape", trigger: '\\', minEscapes: 1,
		at: func(t []byte, i int, out *[4]byte) (int, int) {
			if i+1 >= len(t) {
				return 0, 0
			}
			switch t[i+1] {
			case 'u':
				if i+5 < len(t) {
					if n, ok := decHexN(t[i+2 : i+6]); ok {
						r := rune(n)
						if decSurrogate(r) {
							if i+11 < len(t) && t[i+6] == '\\' && t[i+7] == 'u' {
								if lo, ok := decHexN(t[i+8 : i+12]); ok && lo >= 0xDC00 && lo <= 0xDFFF && r < 0xDC00 {
									return decRune(out, 0x10000+(r-0xD800)<<10+rune(lo-0xDC00)), 12
								}
							}
							return 0, 0
						}
						return decRune(out, r), 6
					}
				}
			case 'x':
				if i+3 < len(t) {
					if n, ok := decHexN(t[i+2 : i+4]); ok {
						out[0] = byte(n)
						return 1, 4
					}
				}
			}
			return 0, 0
		},
		encode: func(c byte, upper bool) string {
			s := hex.EncodeToString([]byte{0, c})
			if upper {
				s = strings.ToUpper(s)
			}
			return `\u` + s
		},
		safe: func(c byte) bool { return c >= 0x20 && c < 0x7F && c != '\\' && c != '"' && c != '\'' },
	},
	{
		name: "html-entity", trigger: '&', minEscapes: 1,
		at: func(t []byte, i int, out *[4]byte) (int, int) {
			semi := bytes.IndexByte(t[i:min(len(t), i+12)], ';')
			if semi < 2 {
				return 0, 0
			}
			body := t[i+1 : i+semi]
			if body[0] == '#' {
				var n int
				var ok bool
				if len(body) > 2 && (body[1] == 'x' || body[1] == 'X') {
					n, ok = decHexN(body[2:])
				} else {
					n, ok = decDecimal(body[1:])
				}
				if !ok || n <= 0 || n > unicode.MaxRune || decSurrogate(rune(n)) {
					return 0, 0
				}
				return decRune(out, rune(n)), semi + 1
			}
			if c, ok := decNamedEntity(body); ok {
				out[0] = c
				return 1, semi + 1
			}
			return 0, 0
		},
		encode: func(c byte, upper bool) string { return "&#" + strconv.Itoa(int(c)) + ";" },
		safe: func(c byte) bool {
			return c >= 0x20 && c < 0x7F && c != '&' && c != '<' && c != '>' && c != '"' && c != '\''
		},
	},
	{
		// Quoted-printable, as far as it is cheap: =XX inside a run.
		// Two escapes at least, so KEY=AB in an env file is not read as
		// one; soft line breaks end the run like any newline.
		name: "quoted-printable", trigger: '=', minEscapes: 2,
		at: func(t []byte, i int, out *[4]byte) (int, int) {
			if i+2 < len(t) && decUpperHex(t[i+1]) && decUpperHex(t[i+2]) {
				n, _ := decHexN(t[i+1 : i+3])
				out[0] = byte(n)
				return 1, 3
			}
			return 0, 0
		},
		encode: func(c byte, upper bool) string {
			return "=" + strings.ToUpper(hex.EncodeToString([]byte{c}))
		},
		safe: func(c byte) bool { return c > 0x20 && c < 0x7F && c != '=' },
	},
}

// decNamedEntity looks an entity name up without converting it to a
// string, which would allocate once per entity.
func decNamedEntity(name []byte) (byte, bool) {
	switch string(name) {
	case "amp":
		return '&', true
	case "lt":
		return '<', true
	case "gt":
		return '>', true
	case "quot":
		return '"', true
	case "apos":
		return '\'', true
	case "sol":
		return '/', true
	case "colon":
		return ':', true
	case "period":
		return '.', true
	case "hyphen", "dash":
		return '-', true
	case "lowbar":
		return '_', true
	case "equals":
		return '=', true
	case "plus":
		return '+', true
	}
	return 0, false
}

func decUpperHex(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') }

func decSurrogate(r rune) bool { return r >= 0xD800 && r <= 0xDFFF }

func decDecimal(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 7 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// decEscapeRuns decodes each escaping scheme the text uses. Runs that use
// it and lie within decodeEscapeGap of each other share one view, decoded
// end to end with the bytes between them passed through: a body with
// every word escaped is one view, not one per word, which is what kept
// 4 MiB of escaped Cyrillic from reading as a decoding limit reached.
func decEscapeRuns(d *decoder, v *decView) {
	text := v.text
	for k := range decEscapeKinds {
		kind := &decEscapeKinds[k]
		if bytes.IndexByte(text, kind.trigger) < 0 {
			continue
		}
		if k > 0 && !d.spend(len(text)) {
			return
		}
		// saved is how much shorter the group decodes than it is written,
		// so its memory is reserved at what it will hold.
		gs, ge, saved := -1, -1, 0
		var scratch [4]byte
		for i := 0; i < len(text) && !d.done(); {
			if decEscapeRunEnd(text[i]) {
				i++
				continue
			}
			j := i
			escapes, shorter := 0, 0
			for j < len(text) && !decEscapeRunEnd(text[j]) {
				if text[j] == kind.trigger {
					if n, l := kind.at(text, j, &scratch); l > 0 {
						escapes++
						shorter += l - n
						j += l
						continue
					}
				}
				j++
			}
			if escapes >= kind.minEscapes {
				if gs >= 0 && i-ge <= decodeEscapeGap {
					ge, saved = j, saved+shorter
				} else {
					if gs >= 0 {
						decEscapesWidened(d, v, gs, ge, kind)
					}
					gs, ge, saved = i, j, shorter
				}
			}
			i = j
		}
		if gs >= 0 {
			decEscapesWidened(d, v, gs, ge, kind)
		}
	}
}

// decEscapeReach is how far past an escaped group its view reaches into
// the plain words either side.
//
// A group is the escaped tokens alone, which is all a credential needs: a
// key is one token. A phrase is not. "F\u0430lcon Ridge" — a Cyrillic
// letter as an encoder that guarantees ASCII writes it — decoded to a view
// holding "F\u0430lcon" and nothing after it, so a rule for the two words never
// saw them together, and the gateway let through what the same rule
// blocked typed plainly. Words either side are taken up to this many
// bytes, never across a quote, so a view does not run out of the string
// it belongs to. The length a tenant's term may be.
const decEscapeReach = 128

// decEscapesWidened decodes the group from:to with the plain words around
// it, within decEscapeReach and the enclosing string.
func decEscapesWidened(d *decoder, v *decView, from, to int, kind *decEscapeKind) {
	text := v.text
	quote := func(c byte) bool { return decEscapeRunEnd(c) && !decSpace(c) }
	for floor := from - decEscapeReach; from > 0 && from > floor && !quote(text[from-1]); {
		from--
	}
	for ceil := to + decEscapeReach; to < len(text) && to < ceil && !quote(text[to]); {
		to++
	}
	// Whole tokens only, so a widened edge never starts or ends inside a
	// word or an escape: back to the nearest space, or not widened.
	for from > 0 && !decSpace(text[from-1]) && !quote(text[from-1]) {
		from++
	}
	for to < len(text) && !decSpace(text[to]) && !quote(text[to]) {
		to--
	}
	decEscapes(d, v, from, to, decEscapedSize(text, from, to, kind), kind)
}

// decEscapes decodes text[from:to], which decodes to about size bytes.
func decEscapes(d *decoder, v *decView, from, to, size int, kind *decEscapeKind) {
	text := v.text
	if to-from <= decodePiece {
		if w := decEscapePiece(d, text, from, to, size, kind); w != nil {
			d.add(v, w)
		}
		return
	}
	// A long group is read in pieces, cut where no escape can be cut in
	// two: at a delimiter, or just before an escape begins.
	cut := func(i int) bool { return decEscapeRunEnd(text[i]) || text[i] == kind.trigger }
	d.pieces(v, from, to, cut, func(lo, hi int) *decView {
		if !d.spend(hi - lo) {
			return nil
		}
		return decEscapePiece(d, text, lo, hi, decEscapedSize(text, lo, hi, kind), kind)
	})
}

// decEscapedSize is how many bytes text[lo:hi] decodes to.
func decEscapedSize(text []byte, lo, hi int, kind *decEscapeKind) int {
	size := 0
	var buf [4]byte
	for i := lo; i < hi; {
		if text[i] == kind.trigger {
			if n, l := kind.at(text[:hi], i, &buf); l > 0 {
				size += n
				i += l
				continue
			}
		}
		size++
		i++
	}
	return size
}

// decEscapePiece decodes text[from:to], which decodes to about size bytes.
func decEscapePiece(d *decoder, text []byte, from, to, size int, kind *decEscapeKind) *decView {
	cost := decodeCostMapped * size
	if !d.reserve(cost) {
		return nil
	}
	w := newMappedView(kind.name, size)
	w.secretsOnly = true
	w.cost = cost
	upper, seen := false, false
	var buf [4]byte
	for i := from; i < to; {
		if text[i] == kind.trigger {
			if n, l := kind.at(text[:to], i, &buf); l > 0 {
				if !seen {
					seen = true
					upper = bytes.ContainsAny(text[i+1:i+l], "ABCDEF")
				}
				for _, c := range buf[:n] {
					w.emit(c, i, l)
				}
				i += l
				continue
			}
		}
		w.emit(text[i], i, 1)
		i++
	}
	// Written back the way it was found: escaped throughout if every
	// character of the value was, so a fully escaped string stays one, and
	// otherwise as itself wherever that is safe.
	w.bind = func(a, b int) func(string) (string, bool) {
		all := true
		for _, l := range w.ulen[a:b] {
			all = all && l > 1
		}
		return func(r string) (string, bool) {
			var sb strings.Builder
			for i := 0; i < len(r); i++ {
				c := r[i]
				if !all && kind.safe(c) {
					sb.WriteByte(c)
				} else {
					sb.WriteString(kind.encode(c, upper))
				}
			}
			return sb.String(), true
		}
	}
	return w
}

// ---- fragments --------------------------------------------------------------

// decChunkByte is any visible ASCII: a connection string read off a screen
// breaks wherever the groups fall, inside "://", "@" or a JSON quote.
func decChunkByte(c byte) bool { return c > 0x20 && c < 0x7F }

// decSpacedChunks joins a value somebody wrote out in groups — "sk-proj-
// 4f9aQ2x1 ..." read off a screenshot — when the groups look like one:
// three or more tokens of the same length, separated by single spaces, the
// last allowed to be shorter, and a third of them at least holding a
// digit. Ordinary words are not joined, because ordinary words rarely come
// in equal lengths with digits.
//
// One pass, holding only the group being built. A group that fails is
// abandoned whole and the next starts at the token that ended it; the
// first version restarted one token later and rescanned the rest, which
// made a body of identical words cost the square of its length.
func decSpacedChunks(d *decoder, v *decView) {
	text := v.text
	if bytes.IndexByte(text, ' ') < 0 {
		return
	}
	type group struct {
		open                         bool
		start, end, l, count, digits int
		tail                         int // start of a shorter last token, or -1
	}
	var g group
	finish := func() {
		if g.open && g.count >= 3 && 3*g.digits >= g.count {
			decSpacedView(d, v, g.start, g.end, g.tail)
		}
		g.open = false
	}
	for i := 0; i < len(text) && !d.done(); {
		c := text[i]
		if !decChunkByte(c) {
			if c != ' ' {
				finish()
			}
			i++
			continue
		}
		j, digit := i, false
		for j < len(text) && decChunkByte(text[j]) {
			if text[j] >= '0' && text[j] <= '9' {
				digit = true
			}
			j++
		}
		l := j - i
		next := g.open && g.end+1 == i && text[i-1] == ' '
		switch {
		case next && l == g.l:
			g.end, g.count = j, g.count+1
			if digit {
				g.digits++
			}
		case next && l < g.l && g.count >= 2:
			g.end, g.count, g.tail = j, g.count+1, i
			if digit {
				g.digits++
			}
			finish()
		default:
			finish()
			if l >= 4 && l <= 16 {
				g = group{open: true, start: i, end: j, l: l, count: 1, tail: -1}
				if digit {
					g.digits = 1
				}
			}
		}
		i = j
	}
	finish()
}

func decSpacedView(d *decoder, v *decView, start, end, tail int) {
	cost := decodeCostMapped * (end - start)
	if !d.reserve(cost) {
		return
	}
	w := newMappedView("spaced", end-start)
	w.secretsOnly = true
	w.cost = cost
	for k := start; k < end; k++ {
		if k == tail {
			w.hasTail, w.tail = true, len(w.text)
		}
		if v.text[k] != ' ' {
			w.emit(v.text[k], k, 1)
		}
	}
	w.bind = decVerbatim
	d.add(v, w)
}

func decQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// decNextLiteral finds the next string literal at or after from: a quoted
// run on one line with no whitespace, no backslash and no other quote in
// it — what a fragment of a key looks like, and not what a sentence in
// quotes looks like, so prose apostrophes do not pair up. qs and qe are
// its quotes.
//
// Linear: a scan that fails resumes where it stopped, never where it
// began, since nothing it passed over was a quote.
func decNextLiteral(text []byte, from int) (qs, qe int, ok bool) {
	for i := from; i < len(text); i++ {
		q := text[i]
		if !decQuote(q) {
			continue
		}
		j := i + 1
		for j < len(text) && j-i <= 512 && !decQuote(text[j]) && !decSpace(text[j]) && text[j] != '\\' {
			j++
		}
		if j < len(text) && text[j] == q && j > i+1 {
			return i, j, true
		}
		if j > i+1 {
			i = j - 1
		}
	}
	return 0, 0, false
}

// decJoinedLiterals joins string literals that code concatenates — 'sk-' +
// 'abc', "a" . "b", and the adjacent literals Python and C join across
// lines — into the one value they make. One pass, holding only the first
// and last literal of the chain being built.
func decJoinedLiterals(d *decoder, v *decView) {
	text := v.text
	if bytes.IndexAny(text, "\"'`") < 0 {
		return
	}
	firstQS, lastQS, lastQE, count := 0, 0, 0, 0
	for pos := 0; !d.done(); {
		qs, qe, ok := decNextLiteral(text, pos)
		if !ok {
			break
		}
		if count > 0 && decConcatSeparator(text, lastQE+1, qs) {
			lastQS, lastQE = qs, qe
			count++
		} else {
			if count >= 2 {
				decLiteralView(d, v, firstQS, lastQS)
			}
			firstQS, lastQS, lastQE, count = qs, qs, qe, 1
		}
		pos = qe + 1
	}
	if count >= 2 && !d.done() {
		decLiteralView(d, v, firstQS, lastQS)
	}
}

// decConcatSeparator reports whether text[from:to], between two literals,
// joins them: only whitespace, around at most one + . or .. operator.
func decConcatSeparator(text []byte, from, to int) bool {
	if to-from > 64 {
		return false
	}
	t := bytes.TrimFunc(text[from:to], func(r rune) bool { return r < 0x80 && decSpace(byte(r)) })
	switch string(t) {
	case "", "+", ".", "..":
		return true
	}
	return false
}

// decLiteralView builds the joined value of the literals from the one at
// firstQS to the one at lastQS, lexing them again: the same lexer from the
// same position finds the same literals, so nothing had to be kept.
func decLiteralView(d *decoder, v *decView, firstQS, lastQS int) {
	text := v.text
	_, lastQE, _ := decNextLiteral(text, lastQS)
	cost := decodeCostMapped * (lastQE - firstQS)
	if !d.reserve(cost) {
		return
	}
	w := newMappedView("concatenation", lastQE-firstQS)
	w.secretsOnly = true
	w.cost = cost
	for pos := firstQS; pos <= lastQS; {
		qs, qe, ok := decNextLiteral(text, pos)
		if !ok {
			break
		}
		for k := qs + 1; k < qe; k++ {
			w.emit(text[k], k, 1)
		}
		pos = qe + 1
	}
	// The value goes back as one literal, from inside the first quote it
	// touches to inside the last. That is valid source only when those two
	// quotes are the same character. Literal contents hold no quotes, so
	// the nearest quote either side of the span is the one that opens or
	// closes the literal it sits in.
	w.bind = func(a, b int) func(string) (string, bool) {
		os, _ := w.local(a)
		_, oe := w.local(b - 1)
		open := os - 1
		for open >= 0 && !decQuote(text[open]) {
			open--
		}
		closing := oe
		for closing < len(text) && !decQuote(text[closing]) {
			closing++
		}
		if open < 0 || closing >= len(text) || text[open] != text[closing] {
			return nil
		}
		q := text[open]
		return func(r string) (string, bool) {
			if strings.IndexByte(r, q) >= 0 {
				return "", false
			}
			return r, true
		}
	}
	d.add(v, w)
}
