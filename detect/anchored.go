package detect

import (
	"regexp/syntax"
	"unicode/utf8"
)

// The match that begins at one place, kept up to date as the text grows.
//
// GrowingScan finds a rule's matches again from the earliest thread still
// alive whenever a match ends in what arrived. For most rules that is a few
// bytes back. For a match that is itself still growing at the end of the
// text — an address extended by ".cc" on every write, a token with no
// length limit — the earliest thread alive is the match's own start, so
// every write searched the whole match again: the square of its length,
// which a review measured at twelve times the time for four times the text.
//
// regexp has no way to carry a search over from one text to a longer one,
// so this runs the matcher regexp itself runs (its exec.go: add and step),
// anchored at the match's start, and keeps its threads between writes. It
// is the same leftmost-first machine, not an approximation of it: threads
// in priority order, captures saved and restored along each path, the
// lower-priority threads cut off when one matches, and a thread kept at an
// instruction only if no higher-priority thread reached it first. What
// regexp would report as the match beginning there, this reports, and
// TestGrowingScanMatchesScan holds the two to that.
//
// Its threads are carried only over text that cannot change: a character
// is read only when it and the one after it end at least four bytes short
// of the end, so neither can turn out to be half of a wider one. The end is
// settled on a copy, the way regexp settles it when the text really ends
// there.

type vmThread struct {
	pc  uint32
	cap []int
}

type anchored struct {
	prog *syntax.Prog
	// start is where every match this follows begins.
	start int
	// pos is the position of the next character to read. The threads in
	// run stand there, in priority order.
	pos int
	run []vmThread
	// matched and matchcap are the best match found so far, as regexp's
	// machine keeps them: a match by a thread of higher priority than any
	// still running replaces it.
	matched  bool
	matchcap []int

	next    []vmThread
	visited []uint32
	stamp   uint32
}

// newAnchored starts following the pattern's matches that begin at start,
// with ncap capture positions, in content as it stands.
func newAnchored(prog *syntax.Prog, ncap int, content []byte, start int) *anchored {
	a := &anchored{
		prog:     prog,
		start:    start,
		pos:      start,
		matchcap: make([]int, ncap),
		visited:  make([]uint32, len(prog.Inst)),
	}
	cap := make([]int, ncap)
	for i := range cap {
		cap[i] = -1
	}
	cap[0] = start
	before := rune(-1)
	if start > 0 {
		before, _ = utf8.DecodeLastRune(content[:start])
	}
	r, _ := runeAt(content, start)
	a.stamp++
	a.run = a.add(a.run[:0], uint32(prog.Start), start, cap, syntax.EmptyOpContext(before, r)) // #nosec G115 -- prog.Start indexes prog.Inst, whose instruction indexes are uint32 throughout regexp/syntax; regexp's own matcher makes this same conversion
	return a
}

// runeAt decodes the character at pos as regexp does, or -1 past the end.
func runeAt(content []byte, pos int) (rune, int) {
	if pos >= len(content) {
		return -1, 0
	}
	if c := content[pos]; c < utf8.RuneSelf {
		return rune(c), 1
	}
	return utf8.DecodeRune(content[pos:])
}

// add is regexp's machine.add: it follows pc through everything that reads
// no character and queues each instruction that reads one, or matches,
// with the captures of the path that reached it, unless a path of higher
// priority reached it first.
func (a *anchored) add(q []vmThread, pc uint32, pos int, cap []int, cond syntax.EmptyOp) []vmThread {
	if pc == 0 || a.visited[pc] == a.stamp {
		return q
	}
	a.visited[pc] = a.stamp
	inst := &a.prog.Inst[pc]
	switch inst.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		q = a.add(q, inst.Out, pos, cap, cond)
		q = a.add(q, inst.Arg, pos, cap, cond)
	case syntax.InstEmptyWidth:
		op := syntax.EmptyOp(inst.Arg) // #nosec G115 -- for InstEmptyWidth, regexp/syntax stores an EmptyOp bit set in Arg; the conversion is the one regexp/exec.go performs
		if op&^cond == 0 {
			q = a.add(q, inst.Out, pos, cap, cond)
		}
	case syntax.InstNop:
		q = a.add(q, inst.Out, pos, cap, cond)
	case syntax.InstCapture:
		if int(inst.Arg) < len(cap) {
			was := cap[inst.Arg]
			cap[inst.Arg] = pos
			q = a.add(q, inst.Out, pos, cap, cond)
			cap[inst.Arg] = was
		} else {
			q = a.add(q, inst.Out, pos, cap, cond)
		}
	case syntax.InstMatch, syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		q = append(q, vmThread{pc: pc, cap: append([]int(nil), cap...)})
	}
	return q
}

// step is regexp's machine.step in leftmost-first mode: every thread reads
// c at pos, in priority order, and a thread that has matched records its
// match and ends every thread below it.
func (a *anchored) step(pos, nextPos int, c rune, nextCond syntax.EmptyOp) {
	a.stamp++
	a.next = a.next[:0]
	for _, t := range a.run {
		inst := &a.prog.Inst[t.pc]
		if inst.Op == syntax.InstMatch {
			t.cap[1] = pos
			copy(a.matchcap, t.cap)
			a.matched = true
			break
		}
		if c >= 0 && consumes(inst, c) {
			a.next = a.add(a.next, inst.Out, nextPos, t.cap, nextCond)
		}
	}
	a.run, a.next = a.next, a.run
	a.pos = nextPos
}

// advance carries the threads over every character of content whose
// reading cannot change as content grows: the character and the one after
// it are both complete, at least four bytes short of the end.
func (a *anchored) advance(content []byte) {
	for len(a.run) > 0 {
		r, w := runeAt(content, a.pos)
		if a.pos+w+utf8.UTFMax > len(content) {
			return
		}
		r1, _ := runeAt(content, a.pos+w)
		a.step(a.pos, a.pos+w, r, syntax.EmptyOpContext(r, r1))
	}
}

// match returns the submatch positions of the match regexp would report
// beginning at start if content ended where it does, or nil when there is
// none. The threads carried between writes are not disturbed.
func (a *anchored) match(content []byte) []int {
	saved := *a
	a.run = make([]vmThread, len(saved.run))
	for i, t := range saved.run {
		a.run[i] = vmThread{pc: t.pc, cap: append([]int(nil), t.cap...)}
	}
	a.next = nil
	a.matchcap = append([]int(nil), saved.matchcap...)
	defer func() {
		visited, stamp := a.visited, a.stamp
		*a = saved
		a.visited, a.stamp = visited, stamp
	}()

	for len(a.run) > 0 {
		r, w := runeAt(content, a.pos)
		r1, _ := runeAt(content, a.pos+w)
		a.step(a.pos, a.pos+w, r, syntax.EmptyOpContext(r, r1))
		if w == 0 {
			break
		}
	}
	if !a.matched {
		return nil
	}
	return append([]int(nil), a.matchcap...)
}
