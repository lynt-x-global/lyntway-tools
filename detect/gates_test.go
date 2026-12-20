package detect

import (
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// referenceScan is Scan as it was before any gate existed: every rule's
// pattern searched over the whole content, no prefilter, no digit count, no
// anchoring. Whatever the gates skip or the anchored search finds, the
// result must be exactly this.
func referenceScan(rs *Ruleset, content []byte) []Span {
	var candidates []Span
	for _, rule := range rs.rules {
		idx := rule.Pattern.SubexpIndex("target")
		reject := rule.Pattern.SubexpIndex("reject")
		for _, m := range rule.Pattern.FindAllSubmatchIndex(content, -1) {
			if sp, ok := rule.candidate(content, m, idx, reject); ok {
				candidates = append(candidates, sp)
			}
		}
	}
	return resolveOverlaps(candidates, rs.rules)
}

// rawMatches compares pattern matches rule by rule, before overlaps are
// resolved — a stricter check than Scan's output, where one rule's miss
// can hide behind another rule's span.
func gatedMatches(rs *Ruleset, i int, content []byte) [][]int {
	g := &rs.gates
	if countDigits(content) < g.minDigits[i] {
		return nil
	}
	raw := g.raw.present(content)
	fold := g.fold.present(foldCase(content))
	if !g.mayMatch(i, raw, fold) {
		return nil
	}
	if ar := g.anchored[i]; ar != nil {
		// Always anchored here, however dense the starts: Scan falls back
		// to the plain search when they are dense, and on short input they
		// nearly always are, so going through startsFor would compare the
		// plain search with itself. A review caught the first version of
		// this helper doing exactly that.
		st, _ := ar.startsWithin(content, everyStart(g, content), -1)
		return ar.findAllAnchored(content, st)
	}
	return rs.rules[i].Pattern.FindAllSubmatchIndex(content, -1)
}

// everyStart indexes every start literal's every position, with no budget
// and nothing marked dense.
func everyStart(g *gates, content []byte) startIndex {
	folded, shifts := foldWithShifts(content)
	si := startIndex{pos: make([][]int32, len(g.startLens)), dense: make([]bool, len(g.startLens))}
	g.starts.each(folded, func(id int32, end int) {
		si.pos[id] = append(si.pos[id], int32(original(shifts, end-g.startLens[id])))
	})
	return si
}

func checkGates(t *testing.T, rs *Ruleset, name string, content []byte) {
	t.Helper()
	for i, rule := range rs.rules {
		want := rule.Pattern.FindAllSubmatchIndex(content, -1)
		got := gatedMatches(rs, i, content)
		if len(want) == 0 && len(got) == 0 {
			continue
		}
		if !reflect.DeepEqual(want, got) {
			t.Errorf("%s: rule %s: gated search found %v, the full search %v", name, rule.ID, got, want)
		}
	}
	if want, got := referenceScan(rs, content), rs.Scan(content); !reflect.DeepEqual(want, got) {
		t.Errorf("%s: Scan found %d spans, the reference %d", name, len(got), len(want))
	}
}

// What a gate must never do is change what is found. A gate that wrongly
// skips a rule is not a slow scan, it is a silent miss, and a receipt that
// says a secret was not there.
//
// Every rule is searched both ways over everything, which is slow: the full
// sweep takes minutes. CI reads a fixed eighth of it, less under the race
// detector; set
// LYNTWAY_FULL_GATE_CHECK=1 to read all of it after changing a gate.
func TestAnchoredScanMatchesFullScan(t *testing.T) {
	rs := Default()
	every, generated, chunks := 8, 120, 1<<30
	if raceEnabled {
		// The race detector slows every pass many-fold and finds nothing
		// in a comparison of two results that a plain run would not.
		every, generated, chunks = 64, 30, 1
	}
	if os.Getenv("LYNTWAY_FULL_GATE_CHECK") != "" {
		every, generated, chunks = 1, 400, 1<<30
	}

	t.Run("benchmark corpus", func(t *testing.T) {
		for i, d := range buildCorpus() {
			if i%every != 0 {
				continue
			}
			checkGates(t, rs, "corpus document "+itoa(i), []byte(d.text))
			if t.Failed() {
				return
			}
		}
	})

	t.Run("repository files", func(t *testing.T) {
		if raceEnabled && chunks == 1 {
			// The deploy's image build runs these tests without the race
			// detector and reads them; under it, a handful of files took
			// over a minute and proved nothing the plain run does not.
			t.Skip("read by the plain run")
		}
		var files []string
		for _, pat := range []string{"*.go", "../govern/*.go", "../docs/*.md", "../*.md", "../httpapi/*.go"} {
			m, _ := filepath.Glob(pat)
			files = append(files, m...)
		}
		if len(files) < 20 {
			t.Fatalf("found only %d files to read", len(files))
		}
		for n, f := range files {
			if n%every != 0 {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			// In pieces, so a mismatch names a place one can read.
			for off, k := 0, 0; off < len(b) && k < chunks; off, k = off+8192, k+1 {
				end := min(off+8192, len(b))
				checkGates(t, rs, f, b[off:end])
			}
			if t.Failed() {
				return
			}
		}
	})

	t.Run("generated", func(t *testing.T) {
		r := rand.New(rand.NewSource(20261217))
		for i := 0; i < generated; i++ {
			checkGates(t, rs, "generated "+itoa(i), []byte(hostileText(r, rs)))
			if t.Failed() {
				return
			}
		}
	})
}

// hostileText strings together what gates are most likely to get wrong:
// the words patterns start with, in odd cases and joined to their
// neighbours; the letters whose case partners are not ASCII; bytes that are
// not UTF-8; and digit runs to follow them.
func hostileText(r *rand.Rand, rs *Ruleset) string {
	words := []string{}
	for _, rule := range rs.rules {
		words = append(words, rule.Prefilter...)
		words = append(words, rule.PrefilterFold...)
	}
	pieces := []string{
		" ", "_", "-", ":", "\n", "\t", "#", "№", "nº", "é", "K", "ſ", "\xff", "\xe2\x82", "ǅ",
		"123", "4111 1111 1111 1111", "GB82WEST12345698765432", "123-45-6789", "+14155552671",
		"8001015009087", "ABCPE1234F", "192.168.1.1", "=", "\"", "'", "password", "id", "nr",
	}
	var b strings.Builder
	n := 5 + r.Intn(60)
	for i := 0; i < n; i++ {
		var w string
		if r.Intn(2) == 0 && len(words) > 0 {
			w = words[r.Intn(len(words))]
		} else {
			w = pieces[r.Intn(len(pieces))]
		}
		switch r.Intn(4) {
		case 0:
			w = strings.ToUpper(w)
		case 1:
			w = strings.Map(func(c rune) rune {
				if r.Intn(2) == 0 {
					return c - 'a' + 'A'
				}
				return c
			}, w)
		}
		b.WriteString(w)
		if r.Intn(3) == 0 {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		if r.Intn(4) == 0 {
			for j := r.Intn(14); j > 0; j-- {
				b.WriteByte(byte('0' + r.Intn(10)))
			}
		}
	}
	return b.String()
}

func itoa(i int) string {
	const digits = "0123456789"
	if i < 10 {
		return digits[i : i+1]
	}
	return itoa(i/10) + digits[i%10:i%10+1]
}

func FuzzGatedScanAgreesWithFullScan(f *testing.F) {
	for _, s := range []string{
		"identity number 8001015009087",
		"x_SA-ID: 8001015009087",
		"Kennſiffer 12345678",
		"sozialversicherungsnummer: 756.1234.5678.97",
		"card 4111 1111 1111 1111",
		"\xffpassword=hunter2hunter2",
	} {
		f.Add([]byte(s))
	}
	rs := Default()
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 4096 {
			return
		}
		checkGates(t, rs, "fuzz", content)
	})
}

// The digit gate skips a rule when the content has fewer digits than any
// match of it could hold, so the count derived from a pattern must never be
// more than a real match contains. The differential test rarely meets a
// match at exactly the minimum; this checks every match in the corpus
// against it directly.
func TestMinDigitsNeverExceedsAMatch(t *testing.T) {
	rs := Default()
	docs := buildCorpus()
	every := 1
	if raceEnabled {
		every = 4
	}
	var all strings.Builder
	for i, d := range docs {
		if i%every != 0 {
			continue
		}
		all.WriteString(d.text)
		all.WriteString("\n")
	}
	content := []byte(all.String())
	tight := 0
	for i, rule := range rs.rules {
		need := rs.gates.minDigits[i]
		for _, m := range rule.Pattern.FindAllIndex(content, -1) {
			have := countDigits(content[m[0]:m[1]])
			if have < need {
				t.Fatalf("rule %s: a match with %d digits, %q, but the gate assumes at least %d",
					rule.ID, have, content[m[0]:m[1]], need)
			}
			if have == need && need > 0 {
				tight++
			}
		}
	}
	// If no match ever sits at its rule's minimum, an overcount by one would
	// pass above; the corpus has to contain some that do.
	if tight < 50 {
		t.Fatalf("only %d matches sit exactly at their rule's digit minimum; the check above proves little", tight)
	}
}

func TestMinDigitsOfKnownShapes(t *testing.T) {
	for pattern, want := range map[string]int{
		`\d{3}-\d{2}-\d{4}`:               9,
		`(?:\d{4}[ -]?){3}\d{4}`:          16,
		`ab\d?c`:                          0,
		`\d+`:                             1,
		`\d*`:                             0,
		`(?:\d{2}|x)\d`:                   1,
		`[0-9a-f]{8}`:                     0,
		`[0-9]{2,5}`:                      2,
		`(?i)acct 12`:                     2,
		`(?P<target>\d{6} ?\d{4} ?\d{3})`: 13,
	} {
		if got := minDigits(pattern); got != want {
			t.Errorf("minDigits(%s) = %d, want %d", pattern, got, want)
		}
	}
}

// Anchored execution tries a pattern once per place a match could start,
// which can cost more than one plain search when the places are many and
// each attempt reads far. These bodies are built to do exactly that — the
// words rules start with, back to back, inside long words, between long
// runs of separators — and a scan of them must stay within a small multiple
// of the plain search over the same body. Measured against the plain search
// rather than a clock, so the bound does not depend on the machine.
func TestAnchoredScanIsNeverMuchSlowerThanThePlainSearch(t *testing.T) {
	rs := Default()
	plain := *rs
	plain.fullSearch = true

	n := 1 << 20
	if raceEnabled {
		n = 64 << 10
	}
	var words []string
	seen := map[string]bool{}
	for i := range rs.rules {
		ar := rs.gates.anchored[i]
		if ar == nil {
			continue
		}
		for _, id := range ar.lits {
			w := strings.ToLower(lit(rs, id))
			if !seen[w] && len(words) < 64 {
				seen[w] = true
				words = append(words, w)
			}
		}
	}
	shapes := map[string][]byte{
		// Found by review: each is a start word followed by a long run the
		// rule's unlimited part reads, spaced just over 512 bytes apart so
		// a limit on the number of starts alone let them through.
		"jwt opener before long dash runs":        repeatTo("eyJ"+strings.Repeat("-", 527), n),
		"curl before long runs on one line":       repeatTo("curl "+strings.Repeat("x", 515), n),
		"start words back to back":                repeatTo(strings.Join(words, ""), n),
		"start words in long words":               repeatTo(strings.Join(words, "abcdefghij")+"abcdefghijklmnopqrstuvwxyz", n),
		"start words between long separator runs": repeatTo(strings.Join(words, strings.Repeat(" \t-._", 200)), n),
		"one start word, again and again":         repeatTo("identity", n),
		"one start word over separators":          repeatTo("identity number"+strings.Repeat(" ", 4000), n),
	}
	for name, content := range shapes {
		_, anchored := measure(func() { rs.Scan(content) })
		_, full := measure(func() { plain.Scan(content) })
		t.Logf("%s, %d KB: anchored %v, plain %v", name, len(content)>>10, anchored, full)
		if anchored > 3*full+100*time.Millisecond {
			t.Errorf("%s: anchored scan took %v against the plain search's %v", name, anchored, full)
		}
	}
}

// lit is the start literal with that index, folded.
func lit(rs *Ruleset, id int32) string {
	return rs.gates.startLits[id]
}

// A rule that reads letters without limit is never anchored. Counting its
// starts is not enough: spaced a little over the limit apart, each attempt
// still reads to the end of its run, and a review measured 36 s against
// 43 ms for 1 MB of this rule's own label followed by 515 letters, repeated.
func TestARuleThatReadsLettersWithoutLimitIsNeverAnchored(t *testing.T) {
	rs := NewRuleset("test", []Rule{{
		ID:            "quadratic",
		Class:         ClassGitHubToken,
		Pattern:       regexp.MustCompile(`(?i)label\pL*\d`),
		PrefilterFold: []string{"label"},
	}})
	if ar := rs.gates.anchored[0]; ar != nil {
		t.Fatalf("a rule that reads letters without limit was anchored: %+v", ar)
	}
	plain := *rs
	plain.fullSearch = true

	n := 256 << 10
	if raceEnabled {
		n = 32 << 10
	}
	for name, content := range map[string][]byte{
		"back to back": append(repeatTo("label", n), " 1"...),
		"spaced":       append(repeatTo("label"+strings.Repeat("a", 515), n), " 1"...),
	} {
		_, anchored := measure(func() { rs.Scan(content) })
		_, full := measure(func() { plain.Scan(content) })
		t.Logf("%s, %d KB: scan %v, plain %v", name, n>>10, anchored, full)
		if anchored > 3*full+100*time.Millisecond {
			t.Errorf("%s: scan took %v against the plain search's %v", name, anchored, full)
		}
	}
}

// Two shapes no default rule has, both found by review, each of which made
// the anchored search miss a match the full search finds. Padding makes the
// starts sparse enough that Scan anchors rather than falling back.
func TestAnchoringRefusesWhatItCannotFindOrMeasure(t *testing.T) {
	pad := strings.Repeat(" ", 200)
	for _, c := range []struct{ pattern, content string }{
		// An invalid byte reads as U+FFFD, one byte wide.
		{`\x{FFFD}abc`, "\xffabc" + pad},
		{`[\x{FFFD}z]abc`, pad + "\xffabc" + pad},
		{`(?:^|[^a-z])\x{FFFD}abc`, pad + "\xffabc" + pad},
		// A surrogate has no UTF-8 width and was once summed as -1, so the
		// window was 4 bytes and cut the 12-byte match without the group.
		{`ab(?:\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800})?cdefghijkl`, "abcdefghijkl" + pad},
		{`ab(?:\x{D800}{8})?cdefghijkl`, "abcdefghijkl" + pad},
		// The same past the point where start literals stop, so the U+FFFD
		// refusal above does not catch it first.
		{`ab\d{2}(?:\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800}\x{D800})?cdefghijkl`, "ab12cdefghijkl" + pad},
		{`abcdefghijkl`, "abcdefghijkl" + pad},
	} {
		rs := NewRuleset("test", []Rule{{ID: "r", Class: ClassGitHubToken, Pattern: regexp.MustCompile(c.pattern)}})
		if want, got := referenceScan(rs, []byte(c.content)), rs.Scan([]byte(c.content)); !reflect.DeepEqual(want, got) {
			t.Errorf("%s over %q: Scan found %v, the full search %v", c.pattern, c.content, got, want)
		}
		checkGates(t, rs, c.pattern, []byte(c.content))
	}
}
