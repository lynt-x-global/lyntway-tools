package govern

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// A value lying across the point a stream is released up to.
//
// The lookback keeps the end of the buffer back so that a value still
// arriving is not released in part. It did nothing for a value that had
// arrived whole and lay across the release point: the buffer was cut
// there, each half was governed as text with nothing in it, and the value
// went out intact with no finding — or, on the way back, a substitute went
// out unrestored. One position in every few hundred bytes of any stream
// longer than the lookback. Every earlier test of this was shorter than
// the lookback, where all of the text is released at once at the end.

// streamThrough writes text to a governor in pieces and returns all it
// released.
func streamThrough(t *testing.T, g *StreamGovernor, text string, piece int) string {
	t.Helper()
	var out []byte
	for i := 0; i < len(text); i += piece {
		released, err := g.Write([]byte(text[i:min(i+piece, len(text))]))
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		out = append(out, released...)
	}
	tail, err := g.Close()
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	return string(append(out, tail...))
}

// walkStep is the stride for a walk of a value's position from `from` to
// `to` through a stream written in pieces of `piece` bytes.
//
// Release points fall at multiples of the piece less the lookback, so where
// a value lies relative to the nearest one is its position modulo the
// piece. A stride with no factor in common with the piece, taken at least
// `piece` times, puts the value at every one of those offsets; the walks
// here are wider than that and visit each offset several times, at
// different distances into the stream.
//
// Under the race detector the walk takes `raceStep` instead, which still
// reaches every offset but visits each about once. The detector multiplies
// the cost of every regexp step nearly tenfold, and a walk on one goroutine
// gives it nothing to find after the first lap: what it is there to catch
// is two goroutines touching the same memory. The full walk is not lost —
// the image-build job runs `go test ./...` without -race on every pull
// request, and the deploy runs it again.
//
// Both strides are checked here, on every run, so neither can be edited
// into one that skips an offset.
func walkStep(t *testing.T, from, to, piece, step, raceStep int) int {
	t.Helper()
	for _, s := range []int{step, raceStep} {
		seen := make(map[int]bool, piece)
		for lead := from; lead < to; lead += s {
			seen[lead%piece] = true
		}
		if len(seen) != piece {
			t.Fatalf("a stride of %d from %d to %d reaches %d of the %d offsets from a release point in pieces of %d",
				s, from, to, len(seen), piece, piece)
		}
	}
	if raceEnabled {
		return raceStep
	}
	return step
}

func TestAValueAcrossTheReleasePointIsStillFoundAndSubstituted(t *testing.T) {
	t.Parallel()
	const card = "4111 1111 1111 1111"
	engine, scope := streamEngine(t)

	// Every position of the value relative to the release point, for two
	// sizes of piece: the release point is the end of what has arrived
	// less the lookback, so moving the value a byte at a time puts it
	// across the point at some position whatever the piece size.
	for _, piece := range []int{50, 7} {
		// Every byte for the larger piece; a coarser walk for the smaller,
		// which reaches every position anyway and costs seven times the
		// writes.
		from, to := StreamLookback-80, StreamLookback+140
		step := walkStep(t, from, to, piece, 1, 3)
		if piece == 7 {
			step = walkStep(t, from, to, piece, 11, 33)
		}
		for lead := from; lead < to; lead += step {
			text := strings.Repeat("x", lead) + " card " + card + " " + strings.Repeat("y ", 500)
			g := engine.NewStreamGovernor(scope)
			out := streamThrough(t, g, text, piece)

			if strings.Contains(out, card) || strings.Contains(out, "4111 1") {
				t.Fatalf("pieces of %d, %d bytes before it: the card, or part of it, was released:\n...%s...",
					piece, lead, out[lead:min(lead+40, len(out))])
			}
			findings := g.Findings()
			if len(findings) != 1 || findings[0].Class != "pci.card_number" || findings[0].Count != 1 || findings[0].Decision != receipt.DecisionTokenize {
				t.Fatalf("pieces of %d, %d bytes before it: findings = %+v", piece, lead, findings)
			}
			if !strings.HasPrefix(out, strings.Repeat("x", lead)+" card ") || !strings.HasSuffix(out, strings.Repeat("y ", 500)) {
				t.Fatalf("pieces of %d, %d bytes before it: the text around the value was altered", piece, lead)
			}
		}
	}
}

// The same on the way back, where what lies across the point is a
// substitute: the caller's card, their address, and a name, which has no
// shape and is known only to the exchange that issued it.
func TestASubstituteAcrossTheReleasePointIsStillRestored(t *testing.T) {
	t.Parallel()
	const card, name, email = "4111 1111 1111 1111", "Jordan Sample", "priya@acme.co.uk"
	engine, _ := streamEngine(t)
	base := replyScope(t)

	from, to := StreamLookback-120, StreamLookback+160
	step := walkStep(t, from, to, 31, 2, 9)
	for lead := from; lead < to; lead += step {
		scope := base.ForExchange()
		cardToken, _ := scope.Tokenize(detect.ClassCreditCard, card)
		nameToken, _ := scope.Tokenize(detect.ClassPersonName, name)
		emailToken, _ := scope.Tokenize(detect.ClassEmail, email)

		text := strings.Repeat("x", lead) + " to " + nameToken + " at " + emailToken + " card " + cardToken + " " + strings.Repeat("y ", 500)
		g := engine.NewRestoringStreamGovernor(scope, WithTextContext(TextPlain))
		out := streamThrough(t, g, text, 31)

		want := strings.Repeat("x", lead) + " to " + name + " at " + email + " card " + card + " " + strings.Repeat("y ", 500)
		if out != want {
			t.Fatalf("%d bytes before them, the reply came back as:\n...%s...\nwant\n...%s...",
				lead, out[lead:min(lead+110, len(out))], want[lead:lead+90])
		}
		// Put back, not substituted: every one of them is the caller's own.
		for _, f := range g.Findings() {
			if f.Decision != receipt.DecisionLogOnly {
				t.Fatalf("%d bytes before them: %s is recorded as %q", lead, f.Class, f.Decision)
			}
		}
	}
}

// What a person approved is a value. The stream governor passes that
// value, goes on releasing text after it, and still cuts for another value
// of the same class nobody was shown.
func TestAStreamPassesAnApprovedValueAndNoOther(t *testing.T) {
	held := &Policy{ID: "test", Version: "1", Rules: []PolicyRule{
		{Class: detect.ClassEmail, Decision: receipt.DecisionRequireApproval},
	}}
	engine, scope := streamEngine(t)
	const approved, other = "priya@acme.co.uk", "omar@contoso-clinic.example"
	approval := WithApproved([]ApprovedValue{{Class: detect.ClassEmail, Value: approved}})

	// Passed, and recorded as passed.
	g := engine.NewRestoringStreamGovernor(scope, WithPolicy(held), approval)
	text := "Write to " + approved + " today. " + strings.Repeat("More words follow. ", 80)
	if got := streamThrough(t, g, text, 40); got != text {
		t.Fatalf("the reply came back as %q", got)
	}
	if f := g.Findings(); len(f) != 1 || f[0].Decision != receipt.DecisionLogOnly {
		t.Errorf("findings = %+v", f)
	}

	// The text after an approved value goes on being released as it
	// arrives: release is not left frozen at the value until the end.
	g = engine.NewRestoringStreamGovernor(scope, WithPolicy(held), approval)
	released, err := g.Write([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(released) < len(text)-StreamLookback-len(approved) {
		t.Errorf("%d of %d bytes released; the stream is held at a value that was approved", len(released), len(text))
	}

	// Another value of the same class is not what was approved.
	g = engine.NewRestoringStreamGovernor(scope, WithPolicy(held), approval)
	_, err = g.Write([]byte("Write to " + approved + " and to " + other + " today."))
	if !errors.Is(err, ErrStreamUnsafe) {
		t.Fatalf("err = %v for a held value nobody approved", err)
	}
	for _, f := range g.Findings() {
		if f.Class == "pii.email" && f.Decision != receipt.DecisionBlock {
			t.Errorf("the cut is recorded as %q", f.Decision)
		}
	}
}

// The engine, read whole: the approved value is recorded and passed, a
// second value of the class is refused, and with nobody to ask the
// refusal is a block.
func TestTheEnginePassesAnApprovedValueAndNoOther(t *testing.T) {
	held := &Policy{ID: "test", Version: "1", Rules: []PolicyRule{
		{Class: detect.ClassEmail, Decision: receipt.DecisionRequireApproval},
	}}
	e, _ := storedEngine(t, nil)
	const approved, other = "priya@acme.co.uk", "omar@contoso-clinic.example"

	r := req("rcpt_approved_reply", "Write to "+approved+" today.", testScope(t))
	r.Policy, r.Inspect, r.CannotHold = held, true, true
	r.Approved = []ApprovedValue{{Class: detect.ClassEmail, Value: approved}}
	res, err := e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content == nil || res.Decision != receipt.DecisionLogOnly || res.Findings[0].Decision != receipt.DecisionLogOnly {
		t.Errorf("decision %q, findings %+v, released %v", res.Decision, res.Findings, res.Content != nil)
	}

	r.ReceiptID, r.Content = "rcpt_approved_reply_2", []byte("Write to "+approved+" and "+other+".")
	res, err = e.Govern(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content != nil || res.Decision != receipt.DecisionBlock || res.Findings[0].Decision != receipt.DecisionBlock {
		t.Errorf("decision %q, findings %+v, released %v", res.Decision, res.Findings, res.Content != nil)
	}
	if err := res.Receipt.Validate(); err != nil {
		t.Errorf("the schema rejects it: %v", err)
	}
}

// Moving the release point back can put it inside something else.
//
// An address substitute is followed directly by "@acme.co.uk", so the
// last word of the substitute is also the beginning of an email address:
// two things to keep whole, overlapping. A release point that falls in
// the email address past the end of the substitute is moved to where the
// address begins — which is inside the substitute. Moved once and no
// further, the substitute is cut in two there and neither half is put
// back, so the caller is handed half of an invented street.
func TestTheReleasePointIsMovedUntilItCutsNothing(t *testing.T) {
	t.Parallel()
	const address = "14 Example Street, Chennai"
	engine, _ := streamEngine(t)
	base := replyScope(t)

	cuts := 0
	from, to := StreamLookback-80, StreamLookback+120
	step := walkStep(t, from, to, 29, 3, 7)
	for lead := from; lead < to; lead += step {
		scope := base.ForExchange()
		substitute, err := scope.Tokenize(detect.ClassLocation, address)
		if err != nil {
			t.Fatal(err)
		}
		lastWord := substitute[strings.LastIndex(substitute, " ")+1:]
		text := strings.Repeat("x", lead) + " " + substitute + "@acme.co.uk " + strings.Repeat("y ", 500)

		// The case exists: for some first write the plain release point
		// lies in the email address and beyond the substitute.
		g := engine.NewRestoringStreamGovernor(scope, WithTextContext(TextPlain))
		const piece = 29
		for i := 0; i < len(text); i += piece {
			arrived := min(i+piece, len(text))
			point := arrived - StreamLookback
			subEnd := lead + 1 + len(substitute)
			if point > subEnd && point < subEnd+len("@acme.co.uk") {
				cuts++
			}
		}

		out := streamThrough(t, g, text, piece)
		if strings.Contains(out, lastWord) || !strings.Contains(out, address+"@acme.co.uk") {
			t.Fatalf("%d bytes before it, the reply came back as:\n...%s...", lead, out[lead:min(lead+70, len(out))])
		}
	}
	if cuts == 0 {
		t.Fatal("no release point fell in the address past the substitute, so the second move was never needed")
	}
}

// A marker is not a match beginning.
//
// A reply that talks about keys says the words a key block opens with. A
// stream stopped releasing at those words and held everything after them
// until it ended, or was cut as unresolved once it had held more than it
// will hold — over prose. The rule can no longer match as soon as what
// follows the words is not what follows them in a key, and from then on
// the reply flows.
func TestProseThatMentionsAKeyHeaderKeepsFlowing(t *testing.T) {
	t.Parallel()
	engine, scope := streamEngine(t)
	begin := "BEGIN PRIVATE " + "KEY"
	for name, mention := range map[string]string{
		"the words":                "Look for the line that says " + begin + " at the top of the file. ",
		"the words in a task list": "This is a task-based, risk-free approach: sk-then-what. See https://example.test/a for more. ",
		// The header line itself, dashes and all. Until the block rule
		// asked for a key's body between its delimiters, anything could
		// follow a header and still become a match, so this held to the
		// end of the stream.
		"the whole header line, quoted":   "A PEM file opens with `" + strings.Repeat("-", 5) + begin + strings.Repeat("-", 5) + "` and then base64. ",
		"the header line on its own line": "It looks like this:\n\n" + strings.Repeat("-", 5) + begin + strings.Repeat("-", 5) + "\n\nThe body follows it. ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := engine.NewStreamGovernor(scope)
			sentence := strings.Repeat("More of the answer follows here, one ordinary sentence after another. ", 5)
			// Longer than everything a stream will hold: held from the
			// mention on, this is cut as unresolved before it ends.
			// The mention arrives a few bytes at a time, so for a moment
			// "sk-th" is a key that has begun, and then it is not.
			total, got := len(mention), 0
			for i := 0; i < len(mention); i += 5 {
				released, err := g.Write([]byte(mention[i:min(i+5, len(mention))]))
				if err != nil {
					t.Fatal(err)
				}
				got += len(released)
			}
			for total < MaxStreamBuffer+64<<10 {
				out, err := g.Write([]byte(sentence))
				if err != nil {
					t.Fatalf("after %d bytes: %v", total, err)
				}
				total += len(sentence)
				got += len(out)
				// Flowing means never far behind: what a stream holds back
				// for values still arriving, and no more.
				if behind := total - got; behind > StreamLookback+len(sentence) {
					t.Fatalf("after %d bytes the stream is %d bytes behind; it stopped at the mention", total, behind)
				}
			}
			tail, err := g.Close()
			if err != nil {
				t.Fatal(err)
			}
			if got+len(tail) != total || g.Truncated() || len(g.Findings()) != 0 {
				t.Errorf("released %d of %d, truncated %v, findings %+v", got+len(tail), total, g.Truncated(), g.Findings())
			}
		})
	}
}

// And a key is still a key. One arriving a few bytes at a time is held
// from where its header begins — not from the marker inside the header —
// and the stream is cut before any of it is released, at every distance
// into the stream, and whether or not the reply talked about keys first.
//
// The body here is in short lines, which the rule for a key with no
// closing line does not take for one: only the whole block is a match, and
// that completes far further on than a stream keeps back for values still
// arriving. Nothing but the hold stands between this key and the caller.
func TestAKeyArrivingInPiecesIsHeldFromItsFirstByteAndCut(t *testing.T) {
	t.Parallel()
	engine, scope := streamEngine(t)
	dashes := strings.Repeat("-", 5)
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEF\n", 60)
	key := dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes + "\n" + body + dashes + "END RSA PRIVATE " + "KEY" + dashes
	if len(body) < 2*StreamLookback {
		t.Fatal("the key is not longer than the lookback, so it would be caught without being held")
	}
	for _, before := range []string{"", "A file like this has a PRIVATE " + "KEY in it, as you will see. "} {
		for _, lead := range []int{0, 40, StreamLookback - 10, StreamLookback + 300, 3000} {
			g := engine.NewStreamGovernor(scope)
			text := before + strings.Repeat("Some words first. ", lead/18+1)[:lead] + " " + key + " and after."
			var out []byte
			var cut error
			for i := 0; i < len(text) && cut == nil; i += 23 {
				var released []byte
				released, cut = g.Write([]byte(text[i:min(i+23, len(text))]))
				out = append(out, released...)
			}
			if !errors.Is(cut, ErrStreamUnsafe) {
				t.Fatalf("%d bytes before it: err = %v", lead, cut)
			}
			if strings.Contains(string(out), "BEGIN") || strings.Contains(string(out), dashes) || strings.Contains(string(out), "MIIE") {
				t.Fatalf("%d bytes before it, part of the key was released: ...%q", lead, out[max(0, len(out)-60):])
			}
			if f := g.Findings(); len(f) != 1 || f[0].Class != string(detect.ClassPrivateKey) || f[0].Decision != receipt.DecisionBlock {
				t.Fatalf("%d bytes before it: findings = %+v", lead, f)
			}
		}
	}
}

// Held, and then not a key after all: the opening of a header that turns
// into something else is released, with nothing lost and nothing found.
func TestAHeaderThatTurnsOutNotToBeOneIsReleasedWhole(t *testing.T) {
	engine, scope := streamEngine(t)
	dashes := strings.Repeat("-", 5)
	text := "Intro. " + dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes + " is how it starts, then comes base64 text. " +
		strings.Repeat("And the answer carries on. ", 60)
	g := engine.NewStreamGovernor(scope)
	if out := streamThrough(t, g, text, 17); out != text {
		t.Fatalf("the text came back changed: %q", out[:min(120, len(out))])
	}
}

// Whether a rule could still match, asked of the rule directly.
func TestWhetherAMatchIsStillUnderWay(t *testing.T) {
	const keyRule = `\b(sk-[A-Za-z0-9_-]{32,})\b`
	const blockRule = `(?s)-----BEGIN KEY-----.*?-----END KEY-----`
	for _, c := range []struct {
		name, pattern, text string
		want                int
	}{
		{"a key that has begun", keyRule, "a task-based plan: sk-abc", 19},
		{"a key that turned out to be a word", keyRule, "a task-based plan: sk-abc. And more", -1},
		{"inside a word is not a beginning", keyRule, "task-based", -1},
		{"a block whose end has not arrived", blockRule, "x -----BEGIN KEY----- anything at all", 2},
		{"words from a block's header and no header", blockRule, "the BEGIN KEY line", -1},
		// What follows the text is not known yet, so an assertion about it
		// is not known to fail.
		{"an assertion about what has not arrived", `end\b,[a-z]+`, "the end", 4},
		// Half of a two-byte character: the other half may be on its way.
		{"half a character", `caf\x{e9}s`, "caf\xc3", 0},
		{"the first died and the second has begun", `ab+c`, "abbb abbb", 5},
		{"several begun, and the earliest is the answer", `[ab]+c`, "xx abab", 3},
	} {
		pattern := regexp.MustCompile(c.pattern)
		whole := FollowPattern(pattern)
		if whole == nil {
			t.Fatalf("%s: the pattern could not be followed", c.name)
		}
		whole.Read([]byte(c.text))
		if got := whole.Earliest(); got != c.want {
			t.Errorf("%s: under way from %d, want %d", c.name, got, c.want)
		}
		// Read as it arrives, a byte at a time, the answer is the same.
		pieces := FollowPattern(pattern)
		for i := 1; i <= len(c.text); i++ {
			pieces.Read([]byte(c.text[:i]))
		}
		if got := pieces.Earliest(); got != c.want {
			t.Errorf("%s, a byte at a time: under way from %d, want %d", c.name, got, c.want)
		}
	}

	// A pattern that cannot be followed is held from the start, because
	// what cannot be answered is not released.
	engine, scope := streamEngine(t)
	unfollowable := regexp.MustCompile(`never compiled for following`)
	followPattern = func(re *regexp.Regexp) *MatchUnderWay {
		if re == unfollowable {
			return nil
		}
		return FollowPattern(re)
	}
	t.Cleanup(func() { followPattern = FollowPattern })
	if got := engine.NewStreamGovernor(scope).matchUnderWay(0, unfollowable, []byte("some text")); got != 0 {
		t.Errorf("a pattern that cannot be followed is under way from %d, want 0", got)
	}
}
