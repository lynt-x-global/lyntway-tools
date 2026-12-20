package govern

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// A stream held behind something that may be a credential is scanned once
// per byte, not once per write.
//
// A reply that opened a key block and then sent a quarter of a megabyte in
// kilobyte writes was scanned whole on every write, twice: twenty-four
// seconds of CPU to govern one reply, which anybody with an account could
// send. The work is counted rather than timed, so this does not depend on
// the machine: four times the text held must cost about four times the
// work, not sixteen.
func TestAHeldStreamCostsWhatArrivesNotWhatIsHeld(t *testing.T) {
	t.Parallel()
	engine, scope := streamEngine(t)
	work := func(kb int) int {
		g := engine.NewStreamGovernor(scope)
		if _, err := g.Write([]byte("Here it is:\n-----BE" + "GIN RSA PRIVATE KEY-----\n")); err != nil {
			t.Fatal(err)
		}
		chunk := bytes.Repeat([]byte("MIIEvQIBADANBgkqhkiG9w0BAQEF\n"), 1024/29)
		for i := 0; i < kb; i++ {
			if out, err := g.Write(chunk); err != nil || (i > 0 && len(out) > 0) {
				t.Fatalf("write %d: released %d bytes, %v; the key block should hold it all", i, len(out), err)
			}
		}
		return g.scan.Examined()
	}
	kb := 240
	if raceEnabled {
		kb = 120
	}
	small, large := work(kb/4), work(kb)
	if ratio := float64(large) / float64(small); ratio > 5 {
		t.Fatalf("four times as much held cost %.1f times the work (%d bytes examined against %d)", ratio, large, small)
	}
}

// A key that arrives in two writes inside a long hold is found at the
// write that completes it, as it was when the whole buffer was scanned.
//
// The key begins before the point the scan had read to at the previous
// write, so finding it means searching back from where the earliest thread
// still alive began, not from where the new bytes are. That is the step in
// GrowingScan most easily got wrong, and the one place its answers reach a
// stream's output while the stream is held: whether it is cut.
func TestAKeyCompletedInsideAHoldIsCutWhereItCompletes(t *testing.T) {
	t.Parallel()
	engine, _ := streamEngine(t)
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEF\n", 400)
	writes := []string{
		"Here it is:\n-----BE" + "GIN RSA PRIVATE KEY-----\n",
		body[:len(body)/2], body[len(body)/2:],
		"AKIA1234567", "890ABCDEF\n",
		"MIIEvQIBADANBgkqhkiG9w0BAQEF\n",
	}
	for _, whole := range []bool{true, false} {
		g := engine.NewStreamGovernor(fixedScope(t, 1))
		g.scanWhole = whole
		cutAt := -1
		for i, w := range writes {
			if _, err := g.Write([]byte(w)); err != nil {
				if !errors.Is(err, ErrStreamUnsafe) {
					t.Fatalf("write %d: %v", i, err)
				}
				cutAt = i
				break
			}
		}
		if cutAt != 4 {
			t.Errorf("scanning the whole buffer %v: cut at write %d, want 4, where the key completes", whole, cutAt)
		}
	}
}

// A value that never ends is not held for ever.
//
// Release stops before a value lying across the release point, so that it
// is never let go in part. An address extended by ".cc" on every write is
// such a value for as long as the writes go on, and nothing bounded the
// hold: no refusing class was involved, so MaxStreamBuffer was never
// asked, and the buffer, and the work of scanning it, grew with the
// stream. Past the bound the stream stops, as it does for a credential
// that never resolves: truncated, ErrStreamUnresolved and not a refusal,
// and not one byte of the value released.
func TestAValueThatNeverEndsIsNotHeldForEver(t *testing.T) {
	t.Parallel()
	engine, _ := streamEngine(t)
	g := engine.NewStreamGovernor(fixedScope(t, 2))
	const lead = "Write to priya@acme"
	var out []byte
	released, err := g.Write([]byte(lead))
	out = append(out, released...)
	chunk := bytes.Repeat([]byte(".cc"), 1024/3)
	writes := 0
	for err == nil && writes < 2*MaxStreamBuffer/len(chunk) {
		released, err = g.Write(chunk)
		out = append(out, released...)
		writes++
	}
	if !errors.Is(err, ErrStreamUnresolved) || errors.Is(err, ErrStreamUnsafe) {
		t.Fatalf("after %d writes the stream ended with %v, want ErrStreamUnresolved", writes, err)
	}
	if held := writes * len(chunk); held < MaxStreamBuffer || held > MaxStreamBuffer+2*len(chunk) {
		t.Errorf("stopped after holding %d bytes, want just past %d", held, MaxStreamBuffer)
	}
	if !g.Truncated() {
		t.Error("the stream was cut and does not say it was truncated")
	}
	if !strings.HasPrefix(lead, string(out)) || strings.Contains(string(out), "@") {
		t.Errorf("released %q: some of the value went out", out)
	}
	if _, err := g.Close(); err == nil {
		t.Error("a stopped stream closed cleanly")
	}
}

// fixedScope is a scope with a key of the caller's choosing, so two
// governors substitute a value with the same token and their output can be
// compared byte for byte.
func fixedScope(t *testing.T, seed byte) *tokenize.Scope {
	t.Helper()
	scope, err := tokenize.NewScope(bytes.Repeat([]byte{seed}, tokenize.KeySize), tokenize.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

var streamPieces = []string{
	"the ", "answer ", "is ", "\n", " ", ".", ",", "-", ":", "@",
	"priya@acme.co.uk", "dev.ananth@northbay.co.uk", "4111 1111 1111 1111", "5500 0055 5555 5559",
	"GB82 WEST 1234 5698 7654 32", "192.168.0.1", "+447700900412", "123-45-6789",
	"sk-", "task-based ", "PRIVATE KEY ", "-----BEGIN RSA ", "eyJ", "://", "café ", "😀", "\xe2\x82",
}

// streamText builds a long reply around one of a few shapes: nothing
// refused in it; a key that cuts it part-way; a key block opened early that
// holds everything after it and is closed late, or never; a number
// nobody approved.
func streamText(rng *rand.Rand, size int, shape int) string {
	filler := func(size int) string {
		var b strings.Builder
		for b.Len() < size {
			if rng.Intn(3) == 0 {
				b.WriteString(strings.Repeat("word ", 1+rng.Intn(30)))
				continue
			}
			b.WriteString(streamPieces[rng.Intn(len(streamPieces))])
			if rng.Intn(4) != 0 {
				// Mostly apart, sometimes run together: a value run into the
				// next is a different value, or none.
				b.WriteString(" ")
			}
		}
		return b.String()
	}
	// A key body: lines of base64, carrying now and then something another
	// rule finds that is spelled only in base64's alphabet, so the body
	// holds the stream and other rules still match inside the hold.
	keyBody := func(size int) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		var b strings.Builder
		for b.Len() < size {
			if rng.Intn(5) == 0 {
				b.WriteString([]string{"+447700900412", "4111111111111111", "AKIA1234567890ABCDEF", "192"}[rng.Intn(4)])
			}
			for i := 20 + rng.Intn(44); i > 0; i-- {
				b.WriteByte(alphabet[rng.Intn(len(alphabet))])
			}
			b.WriteString("\n")
		}
		return b.String()
	}
	const begin, end = "-----BE" + "GIN RSA PRIVATE KEY-----\n", "-----EN" + "D RSA PRIVATE KEY-----\n"
	head, body, tail := size/5, size*3/5, size/5
	switch shape % 5 {
	case 1:
		return filler(head+body) + " sk-" + "proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD " + filler(tail)
	case 2:
		return filler(head) + begin + keyBody(body) + end + filler(tail)
	case 3:
		// Opened and never closed: held to the end.
		return filler(head) + begin + keyBody(body+tail)
	case 4:
		return filler(head+body) + " 212-67-4589 " + filler(tail)
	}
	return filler(size)
}

type streamOutcome struct {
	out          string
	err          error
	findings     []receipt.Finding
	truncated    bool
	substitution bool
}

func runStream(t *testing.T, g *StreamGovernor, text string, pieces []int) streamOutcome {
	t.Helper()
	var o streamOutcome
	var out []byte
	at := 0
	for _, n := range pieces {
		released, err := g.Write([]byte(text[at : at+n]))
		at += n
		out = append(out, released...)
		if err != nil {
			o.err = err
			break
		}
	}
	if o.err == nil {
		tail, err := g.Close()
		out = append(out, tail...)
		o.err = err
	}
	o.out, o.findings, o.truncated, o.substitution = string(out), g.Findings(), g.Truncated(), g.SubstitutionFailed()
	return o
}

// The incremental scan changes nothing a stream does. The same replies,
// cut into the same random pieces, are governed twice — once scanning the
// whole buffer on every write as it was done before, once incrementally —
// and must release the same bytes, stop at the same write for the same
// reason, and report the same findings, decisions and degradation.
//
// Compared with the old way rather than with governing the text whole,
// because the two already differ, and not because of the scan: release
// governs each segment it lets go on its own, so where a cut falls right
// after "123-45-6789" in "123-45-6789word", or between "+447700900412"
// and the " 192.168.0.1" the phone rule would otherwise run on into, the
// cut reads as the end of the text and a value the whole text does not
// hold is found and substituted. The incremental scan reproduces that
// exactly; fixing it is a change to what streams do, and a separate one.
func TestTheIncrementalScanChangesNothingAStreamDoes(t *testing.T) {
	t.Parallel()
	engine, _ := streamEngine(t)
	held := &Policy{ID: "test", Version: "1", Rules: []PolicyRule{
		{Class: detect.ClassUSSSN, Decision: receipt.DecisionRequireApproval},
		{Class: detect.ClassEmail, Decision: receipt.DecisionTokenize},
		{Class: detect.ClassCreditCard, Decision: receipt.DecisionTokenize},
	}}
	kinds := []struct {
		name string
		make func(scope *tokenize.Scope) *StreamGovernor
	}{
		{"outbound", func(scope *tokenize.Scope) *StreamGovernor { return engine.NewStreamGovernor(scope) }},
		{"observed", func(scope *tokenize.Scope) *StreamGovernor {
			return engine.NewStreamGovernor(scope, WithObserveOnly(true))
		}},
		{"returning, one number approved", func(scope *tokenize.Scope) *StreamGovernor {
			return engine.NewRestoringStreamGovernor(scope, WithPolicy(held), WithTextContext(TextPlain),
				WithApproved([]ApprovedValue{{Class: detect.ClassUSSSN, Value: "123-45-6789"}}))
		}},
	}

	// Under the race detector, one reply of each shape and shorter ones,
	// still past the length at which the scan keeps state. Each comparison
	// scans the whole buffer on every write for the old way, which is the
	// square this change removed, and the race detector multiplies it.
	trials, size, spread, piece := 10, 12<<10, 10<<10, []int{128, 1024, 4096}
	if raceEnabled {
		trials, size, spread, piece = 5, 9<<10, 1<<10, []int{512, 2048, 4096}
	}
	for trial := 0; trial < trials; trial++ {
		rng := rand.New(rand.NewSource(int64(17 + trial)))
		text := streamText(rng, size+rng.Intn(spread), trial)
		var pieces []int
		for left := len(text); left > 0; {
			n := min(left, 1+rng.Intn(piece[rng.Intn(len(piece))]))
			pieces = append(pieces, n)
			left -= n
		}
		for _, kind := range kinds {
			name := fmt.Sprintf("trial %d, %s", trial, kind.name)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				old := kind.make(fixedScope(t, byte(trial)))
				old.scanWhole = true
				before := runStream(t, old, text, pieces)
				now := runStream(t, kind.make(fixedScope(t, byte(trial))), text, pieces)

				if now.out != before.out {
					i := 0
					for i < min(len(now.out), len(before.out)) && now.out[i] == before.out[i] {
						i++
					}
					t.Fatalf("%s: released text differs from byte %d:\n now %q\nwas %q", name, i,
						now.out[i:min(i+80, len(now.out))], before.out[i:min(i+80, len(before.out))])
				}
				if !errors.Is(now.err, before.err) && fmt.Sprint(now.err) != fmt.Sprint(before.err) {
					t.Fatalf("%s: stopped with %v, was %v", name, now.err, before.err)
				}
				if !reflect.DeepEqual(now.findings, before.findings) {
					t.Fatalf("%s: findings %+v, were %+v", name, now.findings, before.findings)
				}
				if now.truncated != before.truncated || now.substitution != before.substitution {
					t.Fatalf("%s: truncated %v and substitution failed %v, were %v and %v",
						name, now.truncated, now.substitution, before.truncated, before.substitution)
				}
			})
		}
	}
}

// A quarter of a megabyte in kilobyte writes, held behind the opening of a
// key block: the reply that cost twenty-four seconds to govern.
func BenchmarkAHeldStream(b *testing.B) {
	signer, err := receipt.GenerateEd25519Signer("k1")
	if err != nil {
		b.Fatal(err)
	}
	engine, err := New(Config{Signer: signer})
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct{ name, head, grow string }{
		{"key block", "-----BE" + "GIN RSA PRIVATE KEY-----\n", "MIIEvQIBADANBgkqhkiG9w0BAQEF\n"},
		// Not refused, so held only because it lies across the release
		// point; stopped at MaxStreamBuffer, however long the reply.
		{"address that never ends, 1 MB sent", "Write to priya@acme", ".cc"},
	} {
		b.Run(c.name, func(b *testing.B) {
			chunk := bytes.Repeat([]byte(c.grow), 1024/len(c.grow))
			for i := 0; i < b.N; i++ {
				g := engine.NewStreamGovernor(nil)
				if _, err := g.Write([]byte(c.head)); err != nil {
					b.Fatal(err)
				}
				for sent := 0; sent+len(chunk) < 4*MaxStreamBuffer; sent += len(chunk) {
					if _, err := g.Write(chunk); err != nil {
						break
					}
				}
			}
		})
	}
}
