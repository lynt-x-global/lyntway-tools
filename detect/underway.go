package detect

import (
	"regexp"
	"regexp/syntax"
	"sync"
	"unicode/utf8"
)

// A rule's program, run a character at a time over text that is still
// arriving.
//
// The standard library's regexp answers "did it match" and has no way to
// say "not yet, but it could"; its syntax package does compile a pattern to
// the same program the matcher runs, and running that program while keeping
// every position it could be in answers two questions the stream code
// needs. Where could a match that has not finished still begin (Earliest),
// which is what holds a stream back while a credential may be arriving.
// And did a match finish anywhere in the bytes just read, which is what
// lets GrowingScan leave a rule's matches alone when nothing new completed.
//
// It errs one way. An assertion that depends on a character which has not
// arrived is taken as satisfied, a pattern that cannot be compiled is not
// followed at all, and nothing is given up when an earlier alternative has
// already matched. Each of those keeps more threads alive than a perfect
// answer would — a stream held a moment longer, a rule rescanned that did
// not need it — and none hides a match that could still happen.
//
// This lived in govern until December 2026, when detect needed it too.

// thread is one position a rule's program could be in, and where in the
// text the match it belongs to began.
type thread struct {
	pc    int
	start int
}

// follower is one rule's program run over the text so far.
type follower struct {
	prog *syntax.Prog
	// pos is how much of the text has been read.
	pos int
	// before is the character before pos, or -1 at the start of the text.
	before rune
	// seeds is where the program stands after reading pos bytes, before
	// anything that depends on the next character is followed. Ordered
	// with the earliest beginning first, so that when two threads reach the
	// same instruction the one kept is the one that began earlier.
	seeds []thread

	// lastMatch is the furthest position at which a match was seen to end
	// while reading, or -1. A match ending at p is seen when the character
	// at p is read, because whether it ends there can depend on that
	// character (\b, $).
	lastMatch int

	next    []thread
	stack   []int
	visited []uint32
	queued  []uint32
	stamp   uint32
}

// patternCache holds what is built once per pattern: its program, and what
// GrowingScan needs of it.
//
// Keyed by the pattern's text, and bounded. It was keyed by the compiled
// *regexp.Regexp and never emptied, and a tenant's custom rules are
// compiled afresh every time the settings cache refreshes — once a minute —
// so every refresh added a new key for every custom rule and nothing was
// ever let go: about 11 KB per pattern per minute, for the life of the
// process. The same text compiles to the same program, so the text is the
// key, and a process that somehow sees more distinct patterns than the
// bound starts the cache again rather than growing without end.
type patternCache[T any] struct {
	mu      sync.Mutex
	entries map[string]T
}

// patternCacheBound is far more distinct patterns than the built-in rules
// and any tenant's custom ones; reaching it means something is minting
// patterns, and the cache is emptied rather than allowed to follow.
const patternCacheBound = 4096

func (c *patternCache[T]) get(pattern string, build func() T) T {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.entries[pattern]; ok {
		return v
	}
	if c.entries == nil || len(c.entries) >= patternCacheBound {
		c.entries = make(map[string]T)
	}
	v := build()
	c.entries[pattern] = v
	return v
}

func (c *patternCache[T]) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// programs is the compiled program for each pattern. Nil is a pattern
// that would not compile.
var programs patternCache[*syntax.Prog]

func programFor(re *regexp.Regexp) *syntax.Prog {
	if re == nil {
		return nil
	}
	return programs.get(re.String(), func() *syntax.Prog {
		// regexp.Compile parses with syntax.Perl and simplifies before
		// compiling; doing the same yields the program the matcher runs.
		if parsed, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
			if compiled, err := syntax.Compile(parsed.Simplify()); err == nil {
				return compiled
			}
		}
		return nil
	})
}

func newFollower(prog *syntax.Prog) *follower {
	return &follower{
		prog:      prog,
		before:    -1,
		lastMatch: -1,
		visited:   make([]uint32, len(prog.Inst)),
		queued:    make([]uint32, len(prog.Inst)),
	}
}

// anyAssertion is every assertion, for the end of the text held, where
// what follows is not known.
const anyAssertion = syntax.EmptyBeginLine | syntax.EmptyEndLine | syntax.EmptyBeginText |
	syntax.EmptyEndText | syntax.EmptyWordBoundary | syntax.EmptyNoWordBoundary

// follow walks from one seed through everything that consumes no
// character, and calls reach for each instruction that would consume one.
// It reports whether the walk reached a match.
func (a *follower) follow(seed thread, satisfied syntax.EmptyOp, reach func(inst *syntax.Inst, start int)) bool {
	matched := false
	a.stack = append(a.stack[:0], seed.pc)
	for len(a.stack) > 0 {
		pc := a.stack[len(a.stack)-1]
		a.stack = a.stack[:len(a.stack)-1]
		if a.visited[pc] == a.stamp {
			// Reached already, from a match that began no later.
			continue
		}
		a.visited[pc] = a.stamp
		inst := &a.prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			a.stack = append(a.stack, int(inst.Arg), int(inst.Out))
		case syntax.InstCapture, syntax.InstNop:
			a.stack = append(a.stack, int(inst.Out))
		case syntax.InstEmptyWidth:
			// Widened, not narrowed: the argument is the set of assertions
			// the instruction needs.
			if inst.Arg&^uint32(satisfied) == 0 {
				a.stack = append(a.stack, int(inst.Out))
			}
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			reach(inst, seed.start)
		case syntax.InstMatch:
			matched = true
		}
	}
	return matched
}

// consumes reports whether a character-consuming instruction takes r.
func consumes(inst *syntax.Inst, r rune) bool {
	switch inst.Op {
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return r != '\n'
	default:
		return inst.MatchRune(r)
	}
}

// step reads one character, r of width bytes, at a.pos. It reports whether
// a match ended at a.pos, which is decided with r in view.
func (a *follower) step(r rune, width int) bool {
	a.stamp++
	satisfied := syntax.EmptyOpContext(a.before, r)
	a.next = a.next[:0]
	matched := false
	reach := func(inst *syntax.Inst, start int) {
		if consumes(inst, r) && a.queued[inst.Out] != a.stamp {
			a.queued[inst.Out] = a.stamp
			a.next = append(a.next, thread{pc: int(inst.Out), start: start})
		}
	}
	for _, seed := range a.seeds {
		if a.follow(seed, satisfied, reach) {
			matched = true
		}
	}
	// A match may begin at any character.
	if a.follow(thread{pc: a.prog.Start, start: a.pos}, satisfied, reach) {
		matched = true
	}
	a.seeds, a.next = a.next, a.seeds
	a.before = r
	a.pos += width
	return matched
}

// read advances over text, which must begin with what was read before.
func (a *follower) read(text []byte) {
	for a.pos < len(text) {
		if !utf8.FullRune(text[a.pos:]) {
			// Half a character at the end of what has arrived. Reading it
			// as a broken one would drop a match the rest of it continues.
			return
		}
		r, width := utf8.DecodeRune(text[a.pos:])
		at := a.pos
		if a.step(r, width) {
			a.lastMatch = at
		}
	}
}

// matchesToEnd reports whether a match ends anywhere from a.pos to the end
// of text, reading the rest of it the way regexp does when the text really
// ends there: an incomplete character is a broken one, a byte wide, and
// after the last character comes the end of the text. Nothing is kept; the
// follower stands where it stood.
func (a *follower) matchesToEnd(text []byte) bool {
	seeds := append([]thread(nil), a.seeds...)
	pos, before := a.pos, a.before
	defer func() { a.seeds, a.pos, a.before = seeds, pos, before }()

	// a.step swaps a.seeds with a.next, so give it a scratch copy to run
	// over and leave the saved one untouched.
	a.seeds = append([]thread(nil), seeds...)
	for a.pos < len(text) {
		r, width := utf8.DecodeRune(text[a.pos:])
		if a.step(r, width) {
			return true
		}
	}
	a.stamp++
	satisfied := syntax.EmptyOpContext(a.before, -1)
	for _, seed := range a.seeds {
		if a.follow(seed, satisfied, func(*syntax.Inst, int) {}) {
			return true
		}
	}
	return a.follow(thread{pc: a.prog.Start, start: a.pos}, satisfied, func(*syntax.Inst, int) {})
}

// earliest returns where the earliest match still able to complete began,
// or -1 when none that has begun can.
func (a *follower) earliest() int {
	a.stamp++
	earliest := -1
	for _, seed := range a.seeds {
		a.follow(seed, anyAssertion, func(_ *syntax.Inst, start int) {
			if earliest < 0 || start < earliest {
				earliest = start
			}
		})
	}
	return earliest
}

// matchesEmpty reports whether the program can match without consuming a
// character, given the most favourable assertions.
func (a *follower) matchesEmpty() bool {
	a.stamp++
	return a.follow(thread{pc: a.prog.Start}, anyAssertion, func(*syntax.Inst, int) {})
}

// MatchUnderWay answers, for one pattern and text that is still arriving,
// whether a match has begun that could still complete.
type MatchUnderWay struct {
	state *follower
}

// FollowPattern starts following a pattern. Nil means the pattern could
// not be followed, and the caller has to decide what it does without an
// answer.
func FollowPattern(pattern *regexp.Regexp) *MatchUnderWay {
	prog := programFor(pattern)
	if prog == nil {
		return nil
	}
	return &MatchUnderWay{state: newFollower(prog)}
}

// Read advances over text, which must begin with whatever was read
// before: the same buffer, grown.
func (m *MatchUnderWay) Read(text []byte) { m.state.read(text) }

// Earliest returns where the earliest match that could still complete
// began, or -1 when no match that has begun can.
func (m *MatchUnderWay) Earliest() int { return m.state.earliest() }
