package detect

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Anchored execution: running a rule's pattern only where a match can begin.
//
// Go's regexp tries every byte as a possible match start, and a pattern that
// opens with an alternation — a list of labels in twenty languages — gets
// no help from its literal-prefix shortcut. The labelled identifier rules
// added in December 2026 are all of that shape, and on ordinary text they
// cost 10–30 ms per 64 KB each, which took scanning from 70 ms to over
// 400 ms for 64 KB of real prose.
//
// Most of those patterns cannot begin a match anywhere except at one of a
// small set of words. startLiterals derives that set from the pattern; one
// pass over the content finds every place any rule's words begin; and the
// pattern is then run anchored at those places alone.
//
// The result is the same set of matches a full search finds, not an
// approximation of it. FindAll returns the leftmost match, then searches
// again from its end; the leftmost match is the leftmost position where an
// anchored match succeeds, and a match can only start where one of the
// words starts, so trying those positions in order and skipping any that
// fall inside the previous match reproduces it. The one thing a slice of
// the content loses is the character before it, which \b and (?m)^ read, so
// the anchored pattern consumes that character first and the offsets are
// shifted back. TestAnchoredScanMatchesFullScan holds this to the full
// search over the benchmark corpus, real files and generated text.

// maxStartLiterals caps the set derived for one pattern. Past it, the
// pattern simply runs the ordinary way.
const maxStartLiterals = 512

// maxStartLiteralLen is how many bytes of each start literal are kept.
const maxStartLiteralLen = 4

// startLiterals returns case-folded strings, at least one of which every
// match of the pattern begins with, or nil when no such set can be shown.
//
// Folding all of them, even for a case-sensitive pattern, only ever widens
// the set of places tried. Trying a place too many costs one anchored
// attempt that fails; trying one too few would be a missed finding, so the
// analysis is built to err in the first direction only.
func startLiterals(pattern string) (lits []string, lead bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, false
	}
	set, _ := prefixes(re)
	// Most labelled rules open with (?:^|[^\pL\pN]): a boundary that
	// consumes the character before the label rather than testing it, so
	// the match starts one character early and its first character can be
	// almost anything. Such a match starts either at a literal of what
	// follows or one character before it, and lead says to try both.
	if hasEmpty(set) && re.Op == syntax.OpConcat && len(re.Sub) > 1 && atMostOneChar(re.Sub[0]) {
		rest := &syntax.Regexp{Op: syntax.OpConcat, Sub: re.Sub[1:], Flags: re.Flags}
		set, _ = prefixes(rest)
		lead = true
	}
	if set == nil {
		return nil, false
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range set {
		if s == "" {
			// Some match can begin with anything at all.
			return nil, false
		}
		// regexp reads an invalid byte as U+FFFD one byte wide, while the
		// folded content turns it into 0xff and the literal holds U+FFFD's
		// three bytes, so such a start would never be found. No default
		// rule starts with it; a custom one simply runs the ordinary way.
		if strings.ContainsRune(s, utf8.RuneError) {
			return nil, false
		}
		// A match that starts with a literal also starts with any prefix of
		// it, so cutting every literal short keeps the set correct; it
		// only finds a few more places to try. Uncut, the sets for all
		// rules came to 26,000 literals and a 31 MB table.
		if len(s) > maxStartLiteralLen {
			s = s[:maxStartLiteralLen]
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, lead
}

func hasEmpty(set []string) bool {
	for _, s := range set {
		if s == "" {
			return true
		}
	}
	return false
}

// atMostOneChar reports whether re always matches either nothing or a
// single character.
func atMostOneChar(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary,
		syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpLiteral:
		return len(re.Rune) <= 1
	case syntax.OpCapture, syntax.OpQuest:
		return atMostOneChar(re.Sub[0])
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if !atMostOneChar(sub) {
				return false
			}
		}
		return true
	}
	return false
}

// prefixes returns a set S such that every string re matches starts with
// some member of S — already case-folded — and whether S is exact: whether
// every member is a whole match rather than only its start, so that what
// follows in a concatenation may be appended. nil means no finite set.
func prefixes(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		// Zero width: contributes nothing and is exact.
		return []string{""}, true
	case syntax.OpLiteral:
		return []string{foldString(string(re.Rune))}, true
	case syntax.OpCharClass:
		var out []string
		seen := map[string]bool{}
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] >= maxStartLiterals {
				return []string{""}, false
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				f := foldString(string(r))
				if !seen[f] {
					seen[f] = true
					out = append(out, f)
				}
				if len(out) > maxStartLiterals {
					return []string{""}, false
				}
			}
		}
		if len(out) == 0 {
			// A class that matches nothing: the pattern cannot get here.
			// Saying "anything" is the safe answer.
			return []string{""}, false
		}
		return out, true
	case syntax.OpCapture:
		return prefixes(re.Sub[0])
	case syntax.OpQuest:
		sub, exact := prefixes(re.Sub[0])
		return append(sub, ""), exact
	case syntax.OpPlus:
		sub, _ := prefixes(re.Sub[0])
		return sub, false
	case syntax.OpRepeat:
		if re.Min == 0 {
			sub, exact := prefixes(re.Sub[0])
			return append(sub, ""), exact && re.Max == 1
		}
		sub, exact := prefixes(re.Sub[0])
		return sub, exact && re.Min == 1 && re.Max == 1
	case syntax.OpAlternate:
		var out []string
		exact := true
		for _, s := range re.Sub {
			sub, e := prefixes(s)
			out = append(out, sub...)
			exact = exact && e
			if len(out) > maxStartLiterals {
				return []string{""}, false
			}
		}
		return out, exact
	case syntax.OpConcat:
		cur := []string{""}
		for _, s := range re.Sub {
			sub, exact := prefixes(s)
			if len(cur)*len(sub) > maxStartLiterals {
				// What is known so far is still a valid set of starts; it
				// only stops being exact.
				return cur, false
			}
			next := make([]string, 0, len(cur)*len(sub))
			for _, a := range cur {
				for _, b := range sub {
					next = append(next, a+b)
				}
			}
			cur = next
			if !exact {
				return cur, false
			}
		}
		return cur, true
	default:
		// Star, any-char, anything else: a match may start with anything.
		return []string{""}, false
	}
}

// foldString is foldCase for a string.
func foldString(s string) string { return string(foldCase([]byte(s))) }

// anchoredRule is a rule's pattern prepared for anchored execution.
type anchoredRule struct {
	lits []int32 // indexes into the shared start-literal set
	// lead: a match may also start one character before a literal.
	lead bool
	// maxLen is the most bytes any match can span, or -1 when a match has
	// no length limit. See findAllAnchored.
	maxLen int
	// atStart is the pattern anchored at the beginning of the input;
	// afterOne first consumes the one character before the start, so \b
	// and (?m)^ see what really precedes it. Compiled on first use: two
	// more programs for each of 450 rules held some 50 MB, and a rule whose
	// prefilter never passes in a process never needs either.
	atStart, afterOne func() *regexp.Regexp
}

func newAnchoredRule(p *regexp.Regexp) (atStart, afterOne func() *regexp.Regexp) {
	src := p.String()
	wrap := func(prefix string) func() *regexp.Regexp {
		return sync.OnceValue(func() *regexp.Regexp {
			re := regexp.MustCompile(prefix + `(?:` + src + `)`)
			// The wrapper adds no capture group, so group numbers —
			// target, reject — are the pattern's own. A wrapper that broke
			// that would misreport every span, so it is checked, not
			// assumed.
			if re.NumSubexp() != p.NumSubexp() {
				panic("detect: anchoring changed the capture groups of " + src)
			}
			return re
		})
	}
	return wrap(`\A`), wrap(`\A(?s:.)`)
}

// findAllAnchored is FindAllSubmatchIndex(content, -1) for a pattern whose
// every match starts at one of starts, which must be sorted and distinct.
func (ar *anchoredRule) findAllAnchored(content []byte, starts []int) [][]int {
	var out [][]int
	cursor := 0
	for _, s := range starts {
		if s < cursor {
			continue
		}
		// Each attempt reads only as far as a match could reach, plus one
		// character, so the end of a match still sees what really follows
		// it for \b and $. Without the limit, every attempt inside a long
		// run of letters read to the end of the run: thousands of attempts,
		// each the length of the run, over a 4 MB base64 image took 28 s.
		// A match no longer than maxLen ends, with its following character,
		// inside the window, so the window changes nothing a match can see.
		end := len(content)
		if ar.maxLen >= 0 && s+ar.maxLen+utf8.UTFMax < end {
			end = s + ar.maxLen + utf8.UTFMax
		}
		var m []int
		if s == 0 {
			m = ar.atStart().FindSubmatchIndex(content[:end])
		} else {
			// The character before s, whole, so a multi-byte letter is
			// read as a letter by \b.
			_, size := utf8.DecodeLastRune(content[:s])
			a := s - size
			m = ar.afterOne().FindSubmatchIndex(content[a:end])
			if m != nil {
				for i := range m {
					if m[i] >= 0 {
						m[i] += a
					}
				}
				// The whole match excludes the consumed character.
				m[0] = s
			}
		}
		if m == nil {
			continue
		}
		out = append(out, m)
		if m[1] > m[0] {
			cursor = m[1]
		} else {
			// FindAll never returns two matches at one place; an empty
			// match moves the search on by a character.
			cursor = s + 1
		}
	}
	return out
}

// foldWithShifts is foldCase that also records where the folded text has
// drifted from the original — every character whose folded form is shorter,
// as the Kelvin sign's K is — so a position found in folded text can be
// turned back into one in the original. Such characters are rare, so the
// record is short: a table with an offset for every byte would cost four
// times the content on every scan of anything not pure ASCII.
func foldWithShifts(b []byte) ([]byte, []shift) {
	ascii := true
	for _, c := range b {
		if c >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return foldCase(b), nil
	}
	out := make([]byte, 0, len(b))
	var shifts []shift
	cum := int32(0)
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		before := len(out)
		if r == utf8.RuneError && size == 1 {
			out = append(out, 0xff)
		} else {
			least := r
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if f < least {
					least = f
				}
			}
			out = utf8.AppendRune(out, least)
		}
		// gosec does not read an annotation on an if with an initialiser,
		// so the conversion stands on its own line.
		d := int32(size - (len(out) - before)) // #nosec G115 -- the difference in width of one character: at most three
		if d != 0 {
			cum += d
			shifts = append(shifts, shift{at: int32(len(out)), cum: cum}) // #nosec G115 -- scan folds with shifts only content up to math.MaxInt32 bytes
		}
		i += size
	}
	return out, shifts
}

// shift: from folded offset at onwards, the original is cum bytes further.
type shift struct{ at, cum int32 }

// original maps an offset in folded text to the original's. Folding never
// lengthens a character — the least member of a case orbit has the lowest
// code point, and UTF-8 never spends more bytes on a lower one — so cum
// only grows.
func original(shifts []shift, p int) int {
	lo, hi := 0, len(shifts)
	for lo < hi {
		mid := (lo + hi) / 2
		if int(shifts[mid].at) <= p {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return p
	}
	return p + int(shifts[lo-1].cum)
}

// maxMatchLen is the most bytes any match of the pattern can span, or -1 if
// there is no limit. Like the other analyses it may only err one way: an
// answer too large costs time, one too small would cut a match short.
func maxMatchLen(pattern string) int {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return -1
	}
	return maxBytes(re)
}

const unbounded = -1

func maxBytes(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				// A folded letter matches any member of its orbit, and
				// they need not be the same width: k and the Kelvin sign.
				n += utf8.UTFMax
			} else if w := utf8.RuneLen(r); w > 0 {
				n += w
			} else {
				// A surrogate or out-of-range rune has no UTF-8 width;
				// regexp reads such input as U+FFFD. Counting the widest
				// rune keeps the sum an upper bound.
				n += utf8.UTFMax
			}
		}
		return n
	case syntax.OpCharClass:
		// An invalid byte is read as U+FFFD but spans one byte, so the
		// widest rune in the class bounds it either way.
		if len(re.Rune) == 0 {
			return 0
		}
		w := utf8.RuneLen(re.Rune[len(re.Rune)-1])
		if w <= 0 {
			w = utf8.UTFMax
		}
		return w
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax
	case syntax.OpCapture:
		return maxBytes(re.Sub[0])
	case syntax.OpQuest:
		return maxBytes(re.Sub[0])
	case syntax.OpRepeat:
		if re.Max < 0 {
			return unbounded
		}
		sub := maxBytes(re.Sub[0])
		if sub == unbounded {
			return unbounded
		}
		return re.Max * sub
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			m := maxBytes(sub)
			if m == unbounded {
				return unbounded
			}
			n += m
		}
		return n
	case syntax.OpAlternate:
		n := 0
		for _, sub := range re.Sub {
			m := maxBytes(sub)
			if m == unbounded {
				return unbounded
			}
			n = max(n, m)
		}
		return n
	default:
		// Star, plus, anything unknown.
		return unbounded
	}
}

// unboundedOnlyOverSeparators reports whether every part of the pattern
// that can repeat without limit repeats a class of separators — spaces,
// tabs, newlines, punctuation, never a letter or digit.
//
// That is what makes anchored execution linear for such a pattern even
// though its matches have no length limit. An attempt reads far only by
// crossing a long run of separators; every start literal contains a letter
// or a digit (checked where this is used), so no attempt starts inside such
// a run; and an attempt can only reach a run from a start within the
// pattern's bounded parts' reach before it. So each run is read by a
// bounded number of attempts. A pattern that repeats letters without limit
// has no such bound: a start every few bytes inside one long word, each
// reading to its end, is the square of the content.
func unboundedOnlyOverSeparators(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	return separatorRepeats(re)
}

func separatorRepeats(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		return separatorClass(re.Sub[0])
	case syntax.OpRepeat:
		if re.Max < 0 && !separatorClass(re.Sub[0]) {
			return false
		}
	}
	for _, sub := range re.Sub {
		if !separatorRepeats(sub) {
			return false
		}
	}
	return true
}

// separatorClass: a single character that is never a letter or digit.
func separatorClass(re *syntax.Regexp) bool {
	var ranges []rune
	switch re.Op {
	case syntax.OpCharClass:
		ranges = re.Rune
	case syntax.OpLiteral:
		if len(re.Rune) != 1 || re.Flags&syntax.FoldCase != 0 {
			return false
		}
		ranges = []rune{re.Rune[0], re.Rune[0]}
	default:
		return false
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i+1]-ranges[i] > 256 {
			return false
		}
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsNumber(r) {
				return false
			}
		}
	}
	return true
}

// hasAlnum reports whether a folded literal contains a letter or digit.
func hasAlnum(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			return true
		}
	}
	return false
}
