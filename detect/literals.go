package detect

import (
	"regexp/syntax"
)

// literalSet answers, in one pass over the content, which of a fixed set of
// literals occur in it. It is an Aho-Corasick automaton compiled to a full
// transition table.
//
// It replaced a bytes.Contains per literal per rule. That was fast for each
// call and slow in sum: about 1,450 distinct literals across 459 rules meant
// some 1,500 passes over every message, 21 ms for 64 KB before a single
// pattern ran, and the cost grew with every rule added. One pass costs the
// same however many literals there are.
//
// Bytes are mapped to classes first — every byte that appears in no literal
// shares one class — so the table is states × classes rather than
// states × 256. It is built once, with the ruleset.
type literalSet struct {
	class   [256]uint8
	classes int
	next    []int32 // state*classes + class → state
	// out[s] lists the literals that end at state s, its own and those
	// reached through dictionary suffix links, so a match is read in one
	// step rather than by walking failure links during the scan.
	out [][]int32
	n   int
}

func newLiteralSet(lits []string) *literalSet {
	ls := &literalSet{n: len(lits)}

	used := [256]bool{}
	for _, l := range lits {
		for i := 0; i < len(l); i++ {
			used[l[i]] = true
		}
	}
	ls.classes = 1 // class 0: any byte no literal contains
	for b := 0; b < 256; b++ {
		if !used[b] {
			continue
		}
		// 255 distinct byte values plus the catch-all would overflow uint8;
		// no literal set here comes near it, and failing loudly beats a
		// wrong table.
		if ls.classes > 255 {
			panic("detect: literal set uses too many distinct bytes")
		}
		ls.class[b] = uint8(ls.classes) // #nosec G115 -- checked just above to be at most 255
		ls.classes++
	}

	// Trie, with -1 marking a missing edge until the failure links fill it.
	newState := func() int32 {
		for c := 0; c < ls.classes; c++ {
			ls.next = append(ls.next, -1)
		}
		ls.out = append(ls.out, nil)
		return int32(len(ls.out) - 1) // #nosec G115 -- states are bounded by the literals' total length, some thousands of bytes
	}
	newState()
	for id, l := range lits {
		s := int32(0)
		for i := 0; i < len(l); i++ {
			c := int(ls.class[l[i]])
			if ls.next[int(s)*ls.classes+c] < 0 {
				t := newState()
				ls.next[int(s)*ls.classes+c] = t
			}
			s = ls.next[int(s)*ls.classes+c]
		}
		ls.out[s] = append(ls.out[s], int32(id)) // #nosec G115 -- one per literal in the set
	}

	// Breadth-first: each state's failure target is shallower, so it is
	// complete before it is needed. Missing edges become the failure
	// target's edge, which turns the trie into a DFA.
	fail := make([]int32, len(ls.out))
	queue := make([]int32, 0, len(ls.out))
	for c := 0; c < ls.classes; c++ {
		t := ls.next[c]
		if t < 0 {
			ls.next[c] = 0
			continue
		}
		fail[t] = 0
		queue = append(queue, t)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		// Literals ending at the failure target also end here.
		ls.out[s] = append(ls.out[s], ls.out[fail[s]]...)
		for c := 0; c < ls.classes; c++ {
			t := ls.next[int(s)*ls.classes+c]
			f := ls.next[int(fail[s])*ls.classes+c]
			if t < 0 {
				ls.next[int(s)*ls.classes+c] = f
				continue
			}
			fail[t] = f
			queue = append(queue, t)
		}
	}
	return ls
}

// present reports which literals occur in content, indexed as given to
// newLiteralSet.
func (ls *literalSet) present(content []byte) []bool {
	found := make([]bool, ls.n)
	if ls.n == 0 {
		return found
	}
	// A state's outputs are recorded once; text that keeps revisiting the
	// same states — most of it — costs one table lookup per byte.
	seen := make([]bool, len(ls.out))
	s := int32(0)
	for _, b := range content {
		s = ls.next[int(s)*ls.classes+int(ls.class[b])]
		if !seen[s] {
			seen[s] = true
			for _, id := range ls.out[s] {
				found[id] = true
			}
		}
	}
	return found
}

// each calls fn for every occurrence of every literal in content, with the
// literal's index and the offset just past its last byte.
func (ls *literalSet) each(content []byte, fn func(id int32, end int)) {
	if ls.n == 0 {
		return
	}
	s := int32(0)
	for i, b := range content {
		s = ls.next[int(s)*ls.classes+int(ls.class[b])]
		for _, id := range ls.out[s] {
			fn(id, i+1)
		}
	}
}

// minDigits is the fewest ASCII digits any match of the pattern can contain.
//
// A rule whose every match carries nine digits cannot match a message that
// has eight, so it is skipped without running. That is what lets the
// digit-shape rules — cards, IBANs, phone numbers, national numbers, none of
// which has a literal to prefilter on — cost nothing on prose, which is most
// of what passes through.
//
// It is derived from the pattern rather than declared beside it, so it
// cannot drift from what the pattern matches. The analysis only ever
// undercounts: anything it does not understand counts as no digits, which
// makes the gate weaker, never wrong.
func minDigits(pattern string) int {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0
	}
	return digitsIn(re)
}

func digitsIn(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			if '0' <= r && r <= '9' {
				n++
			}
		}
		return n
	case syntax.OpCharClass:
		// Counts only when every character the class accepts is an ASCII
		// digit. An empty class matches nothing, but counting it as a digit
		// would be the analysis claiming more than it knows.
		if len(re.Rune) == 0 {
			return 0
		}
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i] < '0' || re.Rune[i+1] > '9' {
				return 0
			}
		}
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return digitsIn(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min <= 0 {
			return 0
		}
		return re.Min * digitsIn(re.Sub[0])
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			n += digitsIn(sub)
		}
		return n
	case syntax.OpAlternate:
		least := -1
		for _, sub := range re.Sub {
			if d := digitsIn(sub); least < 0 || d < least {
				least = d
			}
		}
		if least < 0 {
			return 0
		}
		return least
	default:
		// Star, quest, any-char, anchors, empty: nothing required.
		return 0
	}
}

func countDigits(content []byte) int {
	n := 0
	for _, b := range content {
		if '0' <= b && b <= '9' {
			n++
		}
	}
	return n
}
