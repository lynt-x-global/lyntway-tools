// Package detect implements the deterministic detection floor.
//
// This is tier one of the classification cascade: fast, exact, and
// reproducible. It is not a replacement for machine-learned detection — it
// is the layer that must keep working when the ML sidecar is unavailable,
// so that governance degrades to "less capable" rather than "absent".
//
// Two properties matter more than raw recall here.
//
// # Reproducibility
//
// Every result is attributable to an exact ruleset version and digest. A
// receipt claiming a finding must be re-derivable months later against the
// same rules, or it cannot be defended when someone disputes it. That rules
// out anything non-deterministic in this package: no model inference, no
// map iteration order leaking into output, no time-dependent behaviour.
//
// # Precision over recall
//
// A false positive here becomes a redaction that corrupts a customer's
// data, or a block that breaks their agent mid-workflow. Patterns that
// cannot be checked structurally — card numbers without Luhn, IBANs without
// mod-97 — are not shipped as high-confidence rules. Recall is what the ML
// tier is for.
package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Class identifies a category of sensitive data.
//
// Dotted and hierarchical so policy can address a family ("pii") or a
// specific type ("pii.email") without a separate grouping mechanism.
type Class string

// Confidence is a rule's reliability, 0–100.
//
// An integer rather than a float, deliberately. Confidence influences which
// findings are safe to enforce on automatically, and integers keep that
// decision reproducible across platforms and serialisation round trips.
type Confidence uint8

const (
	// ConfidenceExact is for patterns validated by a checksum or a
	// structurally unambiguous format. Safe to enforce on automatically.
	ConfidenceExact Confidence = 100

	// ConfidenceHigh is for distinctive patterns with a very low false
	// positive rate — vendor-prefixed credentials, PEM blocks.
	ConfidenceHigh Confidence = 90

	// ConfidenceModerate is for patterns that match real values reliably
	// but also match some legitimate text. Suitable for redaction, not for
	// blocking.
	ConfidenceModerate Confidence = 70

	// ConfidenceLow is for heuristics that need corroboration. Reported,
	// but never the sole basis for an enforcement action.
	ConfidenceLow Confidence = 40
)

// Span is one detected occurrence within a piece of content.
type Span struct {
	// Class is what was detected.
	Class Class

	// Rule is the identifier of the rule that matched, so a finding can be
	// traced to the exact pattern responsible.
	Rule string

	// Detector names what found this.
	//
	// Empty means the deterministic ruleset, which is the reproducible
	// tier: the same content and the same ruleset digest always yield the
	// same spans, which is what lets somebody re-derive a decision months
	// later. A named detector is a probabilistic one, and a finding from it
	// carries a different kind of claim — good recall, no guarantee that
	// re-running produces the same answer.
	//
	// The distinction reaches the receipt, because a reader deciding how
	// much to trust a finding needs to know which of those they are
	// holding.
	Detector string

	// Start and End are byte offsets into the scanned content, half-open.
	Start, End int

	// Confidence is the matching rule's reliability.
	Confidence Confidence

	// Value is the matched text.
	//
	// Held so that tokenisation can substitute deterministically. It never
	// leaves this process: receipts carry digests and counts, never
	// detected values. Callers must not log it.
	//
	// For a span with Decoded set, Value is the decoded text and is not
	// content[Start:End].
	Value string

	// Decoded is set when the value was found only after undoing an
	// encoding or an evasion, by ScanDecoded; nil when the rule matched the
	// bytes as written. Start and End then cover the original encoded
	// bytes, and Decoded says how they were read and whether a replacement
	// can be put back in the same form.
	Decoded *Decoding
}

// Len returns the span's length in bytes.
func (s Span) Len() int { return s.End - s.Start }

// Rule is one deterministic pattern.
type Rule struct {
	// ID uniquely identifies the rule within a ruleset and appears in
	// spans, so a disputed finding can be traced to its source.
	ID string

	// Class is what the rule detects.
	Class Class

	// Pattern is the regular expression. If it defines a capture group
	// named "target", that group is the reported span rather than the whole
	// match — which lets a rule require surrounding context without
	// redacting it.
	//
	// It must use regexp's default leftmost-first matching: compiled with
	// regexp.Compile or MustCompile, never CompilePOSIX or Longest(). Scan
	// recompiles the pattern from its source to run it anchored (see
	// startanchor.go), and regexp offers no way to ask which mode a
	// pattern was built in, so a leftmost-longest rule would silently
	// change what it matches.
	Pattern *regexp.Regexp

	// Confidence is the rule's reliability.
	Confidence Confidence

	// Validate optionally verifies a candidate match structurally: a Luhn
	// check for card numbers, mod-97 for IBANs. A rule with a validator
	// earns ConfidenceExact; one without does not.
	Validate func(string) bool

	// Priority breaks ties when spans overlap. Higher wins. A specific
	// rule must outrank a general one, or a vendor-prefixed token gets
	// reported as a generic high-entropy string.
	Priority int

	// Prefilter is a set of literal substrings, at least one of which must
	// appear in content for Pattern to have any chance of matching. When
	// none is present the pattern is skipped entirely.
	//
	// This is what keeps detection cost from growing linearly with the
	// rule count. A substring search runs at memory bandwidth; a regex
	// scan does not, and most content contains none of the vendor prefixes
	// that most rules look for.
	//
	// A prefilter that is not genuinely implied by the pattern silently
	// disables the rule, which is a security defect rather than a
	// performance regression. TestPrefiltersDoNotSuppressMatches exists to
	// catch that, and any new prefilter must be a literal the pattern
	// cannot match without.
	Prefilter []string

	// PrefilterFold is Prefilter for a case-insensitive pattern: the
	// literals and the content are both case-folded before comparing, the
	// way the (?i) flag folds, so "iGnOrE" cannot slip past a list that
	// spelled out "ignore", "Ignore" and "IGNORE". Either list passing is
	// enough to scan.
	//
	// It exists because the injection rules added in core-2026.09.19 had
	// no prefilter — the case-sensitive kind is how a (?i) rule quietly
	// stops matching — and running them on every byte tripled the cost of
	// scanning ordinary prose. The content is folded once per Scan, and
	// only if some rule carries one of these.
	PrefilterFold []string
}

// Ruleset is a versioned collection of rules.
//
// The version and digest are recorded in every receipt the ruleset
// contributes to. The digest pins the decision to exact rule content rather
// than to a mutable label, so editing a rule without bumping the version is
// still detectable.
type Ruleset struct {
	version string
	rules   []Rule
	digest  string
	gates   gates
	// fullSearch turns anchored execution off, so a test can compare it
	// with the plain search it must agree with.
	fullSearch bool
}

// gates is what lets Scan decide, before running a rule's pattern, that it
// cannot match. Everything in it is derived from the rules when the ruleset
// is built and parallel to rules; nothing is declared by hand.
type gates struct {
	raw, fold *literalSet
	// rawIDs[i] and foldIDs[i] index rule i's prefilter literals in raw and
	// fold. always[i] is set when a literal is empty, which every content
	// contains.
	rawIDs, foldIDs [][]int32
	always          []bool
	minDigits       []int

	// starts holds every rule's start literals, folded; anchored[i] is
	// rule i prepared to run only where one of them begins, or nil when
	// its pattern can start anywhere. See anchored.go.
	starts    *literalSet
	startLens []int
	startLits []string
	anchored  []*anchoredRule
}

// validatorIdentity names the function a rule validates with, so the
// digest covers it.
//
// Every validator in this package is a named function — there are no
// closures, and a test keeps it that way — so the name is stable across
// builds and changes when the validator is swapped or removed.
func validatorIdentity(v func(string) bool) string {
	if v == nil {
		return ""
	}
	return runtime.FuncForPC(reflect.ValueOf(v).Pointer()).Name()
}

// NewRuleset builds a ruleset and computes its digest.
//
// Rules are sorted by ID first, so the digest depends on rule content alone
// and not on the order they were declared in. Without that, reordering a
// slice would silently change every receipt's ruleset digest.
//
// The digest covers every field that decides what matches. It used to
// cover four — ID, class, pattern and confidence — and leave out the three
// that decide whether a rule runs and which of its matches survives:
// Priority, the two prefilters, and Validate. So deleting the Luhn check
// from the card rule changed what was detected while the version string
// and the digest both stayed byte-identical, and that digest is what every
// receipt carries as governance.policy.bundle_digest, documented as
// pinning the decision to bytes rather than to a mutable label. It pinned
// about half the decision.
//
// The prefilter lists are sorted before hashing for the same reason the
// rules are: their order cannot change behaviour, because mayMatch tries
// all of them, so it must not change the digest either.
func NewRuleset(version string, rules []Rule) *Ruleset {
	sorted := make([]Rule, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	writeField := func(b []byte) {
		h.Write(b)
		h.Write([]byte{0})
	}
	writeList := func(in []string) {
		list := make([]string, len(in))
		copy(list, in)
		sort.Strings(list)
		for _, lit := range list {
			writeField([]byte(lit))
		}
		// So ["a","b"] and ["ab"] cannot hash alike.
		writeField([]byte("|"))
	}

	writeField([]byte(version))
	for _, r := range sorted {
		writeField([]byte(r.ID))
		writeField([]byte(r.Class))
		writeField([]byte(r.Pattern.String()))
		writeField([]byte{byte(r.Confidence)})
		writeField([]byte(strconv.Itoa(r.Priority)))
		writeField([]byte(validatorIdentity(r.Validate)))
		writeList(r.Prefilter)
		writeList(r.PrefilterFold)
	}

	return &Ruleset{
		version: version,
		rules:   sorted,
		digest:  hex.EncodeToString(h.Sum(nil)),
		gates:   buildGates(sorted),
	}
}

// denseStarts: anchored execution is used while there is at most one start
// per this many bytes of content. Measured on real prose and code, an
// anchored attempt costs about as much as the plain search spends on a few
// dozen bytes.
const denseStarts = 32

func buildGates(rules []Rule) gates {
	g := gates{
		rawIDs:    make([][]int32, len(rules)),
		foldIDs:   make([][]int32, len(rules)),
		always:    make([]bool, len(rules)),
		minDigits: make([]int, len(rules)),
	}
	var rawLits, foldLits []string
	rawIndex, foldIndex := map[string]int32{}, map[string]int32{}
	intern := func(lit string, index map[string]int32, lits *[]string) int32 {
		if id, ok := index[lit]; ok {
			return id
		}
		id := int32(len(*lits)) // #nosec G115 -- one per distinct prefilter or start literal in the ruleset: a few thousand
		index[lit] = id
		*lits = append(*lits, lit)
		return id
	}
	for i, r := range rules {
		g.minDigits[i] = minDigits(r.Pattern.String())
		for _, lit := range r.Prefilter {
			if lit == "" {
				g.always[i] = true
				continue
			}
			g.rawIDs[i] = append(g.rawIDs[i], intern(lit, rawIndex, &rawLits))
		}
		for _, lit := range r.PrefilterFold {
			f := string(foldCase([]byte(lit)))
			if f == "" {
				g.always[i] = true
				continue
			}
			g.foldIDs[i] = append(g.foldIDs[i], intern(f, foldIndex, &foldLits))
		}
	}
	g.raw = newLiteralSet(rawLits)
	g.fold = newLiteralSet(foldLits)

	g.anchored = make([]*anchoredRule, len(rules))
	var startLits []string
	startIndex := map[string]int32{}
	for i, r := range rules {
		lits, lead := startLiterals(r.Pattern.String())
		if lits == nil {
			continue
		}
		// Only a rule whose attempts cost linear time in all is anchored:
		// one whose matches have a length limit, so each attempt reads a
		// window, or one whose only unlimited parts are runs of separators
		// (see unboundedOnlyOverSeparators). Any other rule can be made to
		// cost the square of the content. A limit on how many attempts are
		// made is not enough, because it does not limit how far each
		// reads: a review found the jwt rule taking 29 s against 58 ms for
		// a 1 MB body of "eyJ" followed by 527 dashes, repeated, under a
		// one-start-per-512-bytes limit. Such rules search the ordinary way.
		maxLen := maxMatchLen(r.Pattern.String())
		linear := maxLen >= 0
		if !linear && unboundedOnlyOverSeparators(r.Pattern.String()) {
			linear = true
			for _, l := range lits {
				if !hasAlnum(l) {
					linear = false
				}
			}
		}
		if !linear {
			continue
		}
		atStart, afterOne := newAnchoredRule(r.Pattern)
		ar := &anchoredRule{atStart: atStart, afterOne: afterOne, lead: lead, maxLen: maxLen}
		for _, l := range lits {
			ar.lits = append(ar.lits, intern(l, startIndex, &startLits))
		}
		g.anchored[i] = ar
	}
	g.starts = newLiteralSet(startLits)
	g.startLits = startLits
	for _, l := range startLits {
		g.startLens = append(g.startLens, len(l))
	}
	return g
}

// startPositions finds, in one pass, where in content each start literal
// begins, as offsets into content itself rather than its folded copy.
//
// What it keeps is bounded, because content is whatever a caller sends. A
// literal found more than once per denseStarts bytes is marked dense and
// not indexed — any rule that starts with it would run the ordinary search
// anyway — and no more positions are kept in all than half the content's
// length, two bytes per byte at most; literals past that are marked dense
// too. A one-letter
// start literal over 4 MB of letters once held a position for every byte
// for each of dozens of literals: 1.7 GB for one request.
func (g *gates) startPositions(content []byte) startIndex {
	folded, shifts := foldWithShifts(content)
	return g.startPositionsFolded(content, folded, shifts)
}

// startPositionsFolded is startPositions given content already folded, so a
// scan that has folded it for the prefilters does not fold it twice.
func (g *gates) startPositionsFolded(content, folded []byte, shifts []shift) startIndex {
	si := startIndex{
		pos:   make([][]int32, len(g.startLens)),
		dense: make([]bool, len(g.startLens)),
	}
	// Counted first, so what is kept is allocated once at its final size
	// rather than grown and thrown away.
	counts := make([]int32, len(g.startLens))
	g.starts.each(folded, func(id int32, _ int) { counts[id]++ })

	// Only a rule whose starts are sparse enough to run anchored needs its
	// literals indexed; a rule that will search the ordinary way anyway
	// should not spend the budget. What it does spend goes to the rarest
	// literals first, so one-letter literals that are everywhere cannot
	// crowd out the label words they share the budget with.
	needed := make([]bool, len(g.startLens))
	for _, ar := range g.anchored {
		if ar == nil {
			continue
		}
		total := 0
		for _, id := range ar.lits {
			total += int(counts[id])
		}
		if ar.lead {
			total *= 2
		}
		if total*denseStarts <= len(content) {
			for _, id := range ar.lits {
				needed[id] = true
			}
		}
	}
	var order []int
	for id, n := range counts {
		if n == 0 {
			continue
		}
		if !needed[id] {
			si.dense[id] = true
			continue
		}
		order = append(order, id)
	}
	sort.Slice(order, func(i, j int) bool { return counts[order[i]] < counts[order[j]] })
	budget := len(content)/2 + 1024
	for _, id := range order {
		n := int(counts[id])
		if n > budget {
			si.dense[id] = true
			continue
		}
		si.pos[id] = make([]int32, 0, n)
		budget -= n
	}
	g.starts.each(folded, func(id int32, end int) {
		if si.pos[id] != nil {
			si.pos[id] = append(si.pos[id], int32(original(shifts, end-g.startLens[id]))) // #nosec G115 -- an offset into content, and scan only anchors content up to math.MaxInt32 bytes
		}
	})
	return si
}

type startIndex struct {
	pos   [][]int32
	dense []bool
}

// startsFor merges a rule's literal positions into one sorted, distinct
// list, adding the character before each when the rule has a lead. It
// reports false when one of its literals was too common to index, and then
// the rule must be searched the ordinary way.
func (ar *anchoredRule) startsFor(content []byte, si startIndex) ([]int, bool) {
	return ar.startsWithin(content, si, len(content)/denseStarts)
}

// startsWithin is startsFor refusing, before it allocates anything, a rule
// with more than limit starts; a negative limit refuses none.
func (ar *anchoredRule) startsWithin(content []byte, si startIndex, limit int) ([]int, bool) {
	n := 0
	for _, id := range ar.lits {
		if si.dense[id] {
			return nil, false
		}
		n += len(si.pos[id])
	}
	if ar.lead {
		n *= 2
	}
	if limit >= 0 && n > limit {
		return nil, false
	}
	out := make([]int, 0, n)
	for _, id := range ar.lits {
		for _, p32 := range si.pos[id] {
			p := int(p32)
			out = append(out, p)
			if ar.lead && p > 0 {
				_, size := utf8.DecodeLastRune(content[:p])
				out = append(out, p-size)
			}
		}
	}
	sort.Ints(out)
	j := 0
	for i, p := range out {
		if i == 0 || p != out[j-1] {
			out[j] = p
			j++
		}
	}
	return out[:j], true
}

// Version returns the ruleset version, for the receipt's detector block.
func (rs *Ruleset) Version() string { return rs.version }

// Digest returns the hex SHA-256 of the ruleset's content.
func (rs *Ruleset) Digest() string { return rs.digest }

// Rules returns a copy of the ruleset's rules.
func (rs *Ruleset) Rules() []Rule {
	out := make([]Rule, len(rs.rules))
	copy(out, rs.rules)
	return out
}

// Scan finds every sensitive span in content.
//
// Overlapping matches are resolved so that exactly one rule claims any
// given byte: higher priority wins, then higher confidence, then the longer
// match. Without this, a GitHub token would be reported both as
// `secret.github_token` and as a generic high-entropy string, and the
// receipt would show two findings where there is one secret.
//
// Results are ordered by position, and Scan is safe for concurrent use.
func (rs *Ruleset) Scan(content []byte) []Span {
	return rs.scan(content, nil)
}

// scan is Scan over the rules only accepts, or every rule when only is
// nil. ScanDecoded uses it to read decoded credentials-only text with the
// credential rules alone, and skip the digit-shape rules that cost most.
func (rs *Ruleset) scan(content []byte, only func(Class) bool) []Span {
	var candidates []Span
	g := &rs.gates
	rawFound := g.raw.present(content)
	var foldFound []bool // folding costs a copy of the content; only if asked
	var startPos *startIndex
	var folded []byte
	var shifts []shift
	// Start positions are kept as int32, so content past that size is
	// searched the plain way; the gateway caps a body at a few megabytes,
	// but Scan is a library call and takes whatever it is given.
	anchor := !rs.fullSearch && len(content) <= math.MaxInt32
	fold := func() {
		if folded == nil {
			if anchor {
				folded, shifts = foldWithShifts(content)
			} else {
				folded = foldCase(content)
			}
		}
	}
	digits := countDigits(content)

	for i, rule := range rs.rules {
		if only != nil && !only(rule.Class) {
			continue
		}
		if digits < g.minDigits[i] {
			continue
		}
		if len(g.foldIDs[i]) > 0 && foldFound == nil {
			fold()
			foldFound = g.fold.present(folded)
		}
		if !g.mayMatch(i, rawFound, foldFound) {
			continue
		}
		idx := rule.Pattern.SubexpIndex("target")
		reject := rule.Pattern.SubexpIndex("reject")
		var matches [][]int
		if ar := g.anchored[i]; ar != nil && anchor {
			if startPos == nil {
				fold()
				si := g.startPositionsFolded(content, folded, shifts)
				startPos = &si
			}
			// Where the starts are dense — a rule that can begin at any
			// letter — one anchored attempt per start costs more than the
			// plain search. Both give the same matches; this only picks
			// the cheaper.
			if st, ok := ar.startsFor(content, *startPos); ok {
				matches = ar.findAllAnchored(content, st)
			} else {
				matches = rule.Pattern.FindAllSubmatchIndex(content, -1)
			}
		} else {
			matches = rule.Pattern.FindAllSubmatchIndex(content, -1)
		}
		for _, m := range matches {
			if sp, ok := rule.candidate(content, m, idx, reject); ok {
				candidates = append(candidates, sp)
			}
		}
	}

	return resolveOverlaps(candidates, rs.rules)
}

// candidate turns one match of the rule's pattern into the span it reports,
// or reports false when the match is refused. idx and reject are the
// pattern's "target" and "reject" group numbers.
func (rule Rule) candidate(content []byte, m []int, idx, reject int) (Span, bool) {
	// A "reject" capture group that matched means the context shows this
	// is part of something larger — the first twelve digits of a grouped
	// sixteen-digit number are not an Aadhaar number. RE2 has no lookahead,
	// so the context is matched and then refused.
	//
	// A pattern may name more than one group "reject" — context before the
	// value and context after it — and any of them matching refuses. reject
	// is the first; the rest are found by name.
	if reject > 0 {
		for g, name := range rule.Pattern.SubexpNames() {
			if name == "reject" && 2*g+1 < len(m) && m[2*g] >= 0 && m[2*g+1] > m[2*g] {
				return Span{}, false
			}
		}
	}
	start, end := m[0], m[1]
	// A "target" capture group narrows the reported span to the sensitive
	// part, leaving required context unredacted.
	if idx > 0 && 2*idx+1 < len(m) && m[2*idx] >= 0 {
		start, end = m[2*idx], m[2*idx+1]
	}
	value := string(content[start:end])

	if rule.Validate != nil && !rule.Validate(value) {
		return Span{}, false
	}
	// Applied here rather than rule by rule, so a rule added tomorrow gets
	// both without anybody remembering to ask: see IsPlaceholder and
	// partOfLongerToken.
	if HasClassPrefix(rule.Class, "secret") && IsPlaceholder(value) {
		return Span{}, false
	}
	if partOfLongerToken(rule.Class, content, start, end) || nhsNearMiss(rule.Class, content, start, end) {
		return Span{}, false
	}

	return Span{
		Class:      rule.Class,
		Rule:       rule.ID,
		Start:      start,
		End:        end,
		Confidence: rule.Confidence,
		Value:      value,
	}, true
}

// mayMatch reports whether the rule's prefilter permits scanning content.
//
// A rule with no prefilter of either kind always scans. folded is content
// passed through foldCase; it is only read when the rule has PrefilterFold.
func (g *gates) mayMatch(i int, rawFound, foldFound []bool) bool {
	if g.always[i] || (len(g.rawIDs[i]) == 0 && len(g.foldIDs[i]) == 0) {
		return true
	}
	for _, id := range g.rawIDs[i] {
		if rawFound[id] {
			return true
		}
	}
	for _, id := range g.foldIDs[i] {
		if foldFound[id] {
			return true
		}
	}
	return false
}

// mayMatch is the prefilter check done the slow way, one literal at a time.
// Scan no longer uses it; it stays as the reference the literal set is
// tested against.
func (r Rule) mayMatch(content, folded []byte) bool {
	if len(r.Prefilter) == 0 && len(r.PrefilterFold) == 0 {
		return true
	}
	for _, lit := range r.Prefilter {
		if bytes.Contains(content, []byte(lit)) {
			return true
		}
	}
	for _, lit := range r.PrefilterFold {
		if bytes.Contains(folded, foldCase([]byte(lit))) {
			return true
		}
	}
	return false
}

// foldCase maps every character to one representative of its case-folding
// orbit — the smallest code point in it, which is what regexp's (?i) treats
// as equal. Lowercasing would not do: the Kelvin sign folds with "k" under
// (?i) but stays itself under unicode.ToLower, so "Kill" would match a
// pattern for "kill" that a lowercased prefilter had already skipped.
//
// The output may differ in length from the input; it is only ever searched,
// never used for offsets.
func foldCase(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		c := b[0]
		if c < utf8.RuneSelf {
			// 'k' and 's' have non-ASCII partners, but their orbit's smallest
			// member is still the ASCII capital, so this agrees with the
			// general case below.
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			out = append(out, c)
			b = b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		if r == utf8.RuneError && size == 1 {
			// Invalid bytes can take part in no case-insensitive match of a
			// literal, so what they become does not matter; they must only
			// not become a letter.
			out = append(out, 0xff)
			continue
		}
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		out = utf8.AppendRune(out, least)
	}
	return out
}

// resolveOverlaps reduces candidates to a non-overlapping set.
func resolveOverlaps(candidates []Span, rules []Rule) []Span {
	if len(candidates) <= 1 {
		return candidates
	}

	priority := make(map[string]int, len(rules))
	for _, r := range rules {
		priority[r.ID] = r.Priority
	}

	// Sort by the winner-selection order: strongest claim first. Ties break
	// on rule ID so the outcome is deterministic for identical rules.
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if pa, pb := priority[a.Rule], priority[b.Rule]; pa != pb {
			return pa > pb
		}
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.Len() != b.Len() {
			return a.Len() > b.Len()
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.Rule < b.Rule
	})

	kept := keepNonOverlapping(candidates)
	sort.Slice(kept, func(i, j int) bool { return kept[i].Start < kept[j].Start })
	return kept
}

// keepNonOverlapping keeps each candidate, in the order given, that
// overlaps none already kept.
//
// It compared every candidate with every span kept so far, which is the
// square of the number of findings. A stream holding a quarter of a
// megabyte resolved its findings on every write, so a reply with an
// address every few dozen bytes cost more in this loop than in the
// patterns. Now each candidate asks a Fenwick tree whether any kept span
// covers one of the span boundaries inside it: two non-empty spans overlap
// exactly when the later of their starts lies inside both, and every start
// is a boundary. Kept spans are disjoint, so each boundary is marked once.
//
// An empty span overlaps a span that strictly contains its position and
// contains no boundary of its own, so it does not fit that test. None of
// the rules produces one; if one ever does, the comparison of every pair
// still gives the answer.
func keepNonOverlapping(candidates []Span) []Span {
	for _, c := range candidates {
		if c.Start >= c.End {
			return keepNonOverlappingPairwise(candidates)
		}
	}

	points := make([]int, 0, 2*len(candidates))
	for _, c := range candidates {
		points = append(points, c.Start, c.End)
	}
	sort.Ints(points)
	unique := points[:0]
	for i, p := range points {
		if i == 0 || p != points[i-1] {
			unique = append(unique, p)
		}
	}
	points = unique

	tree := make([]int, len(points)+1)
	covered := func(upto int) int { // boundaries covered among points[:upto]
		n := 0
		for i := upto; i > 0; i -= i & -i {
			n += tree[i]
		}
		return n
	}
	marked := make([]bool, len(points))

	var kept []Span
	for _, c := range candidates {
		lo, hi := sort.SearchInts(points, c.Start), sort.SearchInts(points, c.End)
		if covered(hi)-covered(lo) > 0 {
			continue
		}
		kept = append(kept, c)
		for p := lo; p < hi; p++ {
			if !marked[p] {
				marked[p] = true
				for i := p + 1; i < len(tree); i += i & -i {
					tree[i]++
				}
			}
		}
	}
	return kept
}

// keepNonOverlappingPairwise is keepNonOverlapping by comparing every pair:
// the definition the faster one is tested against.
func keepNonOverlappingPairwise(candidates []Span) []Span {
	var kept []Span
	for _, c := range candidates {
		overlaps := false
		for _, k := range kept {
			if c.Start < k.End && k.Start < c.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			kept = append(kept, c)
		}
	}
	return kept
}

// Counts aggregates spans by class, for the receipt's findings block.
//
// Returned sorted by class so that receipts for identical content are
// byte-identical. Map iteration order would otherwise leak into the signed
// payload and make receipts irreproducible.
func Counts(spans []Span) []ClassCount {
	byClass := make(map[Class]int)
	for _, s := range spans {
		byClass[s.Class]++
	}
	out := make([]ClassCount, 0, len(byClass))
	for c, n := range byClass {
		out = append(out, ClassCount{Class: c, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

// ClassCount is the number of spans found for one class.
type ClassCount struct {
	Class Class
	Count int
}

// HasClassPrefix reports whether class belongs to a family, so a policy can
// address "pii" and match "pii.email".
//
// Matching is on dot boundaries: "pii" matches "pii.email" but not
// "piita.x".
func HasClassPrefix(class Class, family string) bool {
	s := string(class)
	if s == family {
		return true
	}
	return strings.HasPrefix(s, family+".")
}
