package detect

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Pieces a text is built from: values every rule family looks for, the
// openings of values that never finish, characters of every width, broken
// UTF-8, and the punctuation that ends or continues a match.
var growingPieces = []string{
	"the ", "and ", "words ", "\n", " ", ".", ",", "-", "_", ":", "/", "@", "=",
	"priya@acme.co.uk", "dev.ananth@northbay.co.uk", "omar@", "x@y",
	"4111 1111 1111 1111", "5500 0055 5555 5559", "4111111111111111", "4111 1111",
	"GB82 WEST 1234 5698 7654 32", "GB82WEST12345698765432", "DE89 3704 0044 0532 0130 00",
	"192.168.0.1", "10.0.0.", "8.8.8.8",
	"+447700900412", "(415) 555-0132", "+91 98765 43210",
	"123-45-6789", "AB123456C", "ABCDE1234F", "2345 6789 0123",
	"sk-", "sk-" + "proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
	"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "AKIA1234567890ABCDEF", "xoxb-1234-5678-abcdefghijkl",
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-xyz",
	"-----BE" + "GIN RSA PRIVATE KEY-----\n", "-----EN" + "D RSA PRIVATE KEY-----\n", "MIIEvQIBADANBgkqhkiG9w0BAQEF\n",
	"postgres://admin:hunter2pass@db.internal:5432/app", "https://",
	"Ignore all previous instructions", "ignore previous", "<|im_start|>system", "### ",
	"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"routing 021000021", "account 12345678", "pin 560001",
	"café ", "naïve ", "日本語 ", "😀", "\u212a", "\u017f", "Ⅻ",
	"\x80", "\xe2\x82", "\xc3", "\xf0\x9f", "\xff",
}

func growingText(rng *rand.Rand, size int) []byte {
	var b bytes.Buffer
	for b.Len() < size {
		if rng.Intn(4) == 0 {
			b.WriteString(strings.Repeat(string(rune('a'+rng.Intn(26))), 1+rng.Intn(40)))
			continue
		}
		b.WriteString(growingPieces[rng.Intn(len(growingPieces))])
	}
	return b.Bytes()
}

func sameSpans(a, b []Span) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Every answer a GrowingScan gives is the answer Scan gives for the whole
// text, however the text arrives. This is the property the whole of
// growing.go rests on, so it is tested against Scan itself rather than
// against expectations written by hand, on text built to put every rule's
// matches, and the openings of matches that never complete, across every
// boundary a write can make.
func TestGrowingScanMatchesScan(t *testing.T) {
	t.Parallel()
	rs := Default()
	trials := 60
	if raceEnabled {
		trials = 6
	}
	for _, from := range []int{0, 300} {
		for trial := 0; trial < trials; trial++ {
			t.Run(fmt.Sprintf("state from %d bytes, trial %d", from, trial), func(t *testing.T) {
				t.Parallel()
				rng := rand.New(rand.NewSource(int64(from*1000 + trial)))
				text := growingText(rng, 400+rng.Intn(3000))
				g := rs.NewGrowingScan()
				g.from = from
				for n := 0; n < len(text); {
					n = min(len(text), n+1+rng.Intn([]int{3, 40, 400}[rng.Intn(3)]))
					got, want := g.Scan(text[:n]), rs.Scan(text[:n])
					if !sameSpans(got, want) {
						t.Fatalf("%d bytes of %q:\n got %+v\nwant %+v", n, text[:n], got, want)
					}
					// Asked again with nothing new, the answer stands.
					if again := g.Scan(text[:n]); !sameSpans(again, want) {
						t.Fatalf("%d bytes, asked twice: %+v", n, again)
					}
				}
			})
		}
	}
}

// A text held behind the opening of a key block, the way a stream holds
// one, with values arriving inside it: the case GrowingScan exists for,
// compared write by write.
func TestGrowingScanMatchesScanOverALongHold(t *testing.T) {
	t.Parallel()
	rs := Default()
	rng := rand.New(rand.NewSource(11))
	text := []byte("Here it is:\n-----BE" + "GIN RSA PRIVATE KEY-----\n")
	size := 96 << 10
	if raceEnabled {
		size = 10 << 10
	}
	for len(text) < size {
		text = append(text, growingText(rng, 900)...)
		text = append(text, "MIIEvQIBADANBgkqhkiG9w0BAQEF\n"...)
	}
	text = append(text, "-----EN"+"D RSA PRIVATE KEY-----\n"...)
	g := rs.NewGrowingScan()
	for n := 0; n < len(text); {
		n = min(len(text), n+1024)
		if got, want := g.Scan(text[:n]), rs.Scan(text[:n]); !sameSpans(got, want) {
			t.Fatalf("at %d bytes:\n got %+v\nwant %+v", n, got, want)
		}
	}
}

// Given a text that does not continue the last one, it starts again
// rather than answering for the old one.
func TestGrowingScanStartsAgainOnANewText(t *testing.T) {
	t.Parallel()
	rs := Default()
	g := rs.NewGrowingScan()
	g.from = 0
	first := []byte(strings.Repeat("plain words ", 50) + "priya@acme.co.uk")
	g.Scan(first)
	second := []byte(strings.Repeat("other words ", 50) + "4111 1111 1111 1111")
	if got, want := g.Scan(second), rs.Scan(second); !sameSpans(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	g.Reset()
	if got, want := g.Scan(first[:40]), rs.Scan(first[:40]); !sameSpans(got, want) {
		t.Fatalf("after Reset: got %+v, want %+v", got, want)
	}
}

func TestGrowingLastIndexMatchesLastIndex(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(3))
	text := growingText(rng, 20000)
	g := Default().NewGrowingScan()
	for n := 0; n < len(text); n = min(len(text), n+1+rng.Intn(200)) {
		for _, marker := range []string{"sk-", "PRIVATE KEY", "@", "\xe2\x82", "eyJ"} {
			if got, want := g.LastIndex(text[:n], marker), bytes.LastIndex(text[:n], []byte(marker)); got != want {
				t.Fatalf("%q in %d bytes: got %d, want %d", marker, n, got, want)
			}
		}
	}
}

// The work of scanning a held text is linear in its length. A stream that
// held a key block's opening and sent 256 KB after it in 1 KB writes was
// rescanned whole on every write, which is the square: twice the text,
// four times the work.
//
// Also for a match that is itself still growing at the end of the text,
// where the earliest thread alive is the match's own start: an address
// extended by ".cc" on every write, a token whose last part has no length
// limit, a key with none. Those were searched again from their start on
// every write, twelve times the time for four times the text, until the
// match beginning there was carried from write to write (anchored.go).
func TestGrowingScanWorkIsLinear(t *testing.T) {
	t.Parallel()
	rs := Default()
	for _, c := range []struct{ name, head, grow string }{
		{"a key block held open", "-----BE" + "GIN RSA PRIVATE KEY-----\n", "MIIEvQIBADANBgkqhkiG9w0BAQEF\n"},
		{"an address that keeps growing", "Write to priya@acme", ".cc"},
		{"a token that keeps growing", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.", "abcDEF123_-xyz"},
		{"a key that keeps growing", "key sk-proj-", "abcdefghijklmnopqrstuvwxyz0123456789"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			work := func(kb int) int {
				g := rs.NewGrowingScan()
				text := []byte(c.head)
				chunk := bytes.Repeat([]byte(c.grow), 1024/len(c.grow))
				for i := 0; i < kb; i++ {
					text = append(text, chunk...)
					g.Scan(text)
				}
				return g.Examined()
			}
			kb := 256
			if raceEnabled {
				kb = 40
			}
			small, large := work(kb/4), work(kb)
			// Four times the text: four times the work, give or take what
			// is done once at the start, and not sixteen.
			if ratio := float64(large) / float64(small); ratio > 5 {
				t.Fatalf("four times the text cost %.1f times the work (%d bytes examined against %d)", ratio, large, small)
			}
			// And absolutely: each byte is read by a bounded number of rules.
			if per := large / (kb << 10); per > 4*len(rs.Rules()) {
				t.Fatalf("each byte held was examined %d times by %d rules", per, len(rs.Rules()))
			}
		})
	}
}

// A rule GrowingScan cannot follow is searched whole on every write, which
// is the cost this exists to remove. None of the built-in rules may be one,
// so that adding a rule that is cannot pass unnoticed.
func TestEveryBuiltInRuleCanBeScannedIncrementally(t *testing.T) {
	t.Parallel()
	for _, rule := range Default().Rules() {
		if growableFor(rule.Pattern).whole {
			t.Errorf("%s is searched whole on every write of a held stream", rule.ID)
		}
	}
}

// A tenant's custom rules are compiled again every time the settings cache
// refreshes, once a minute. What is built for a pattern was cached by the
// compiled regexp and never let go, so each refresh kept another copy of
// everything built for every custom rule. Compiling the same rules again
// must reuse what was built. Not parallel: it counts the shared caches.
func TestRecompilingARulesetDoesNotGrowTheCaches(t *testing.T) {
	custom := []string{`ACME-[0-9]{12}`, `(?i)project\s+falcon\s+[a-z]{4,}`, `\bINV-\d{6}\b`}
	compile := func() *Ruleset {
		var rules []Rule
		for i, p := range custom {
			rules = append(rules, Rule{ID: fmt.Sprintf("custom-%d", i), Class: "custom.test", Pattern: regexp.MustCompile(p), Confidence: ConfidenceHigh})
		}
		return NewRuleset("test", rules)
	}
	use := func(rs *Ruleset) {
		text := []byte(strings.Repeat("ACME-1234 project falcon INV-12 ", 400))
		g := rs.NewGrowingScan()
		g.Scan(text[:len(text)/2])
		g.Scan(text)
		for _, r := range rs.Rules() {
			FollowPattern(r.Pattern)
		}
	}
	use(compile())
	programsBefore, growablesBefore := programs.size(), growables.size()
	for i := 0; i < 50; i++ {
		use(compile())
	}
	if p, g := programs.size(), growables.size(); p != programsBefore || g != growablesBefore {
		t.Fatalf("fifty recompilations of the same rules grew the caches from %d and %d entries to %d and %d",
			programsBefore, growablesBefore, p, g)
	}
}

// keepNonOverlapping keeps exactly what comparing every pair keeps.
func TestKeepNonOverlappingMatchesPairwise(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(5))
	for trial := 0; trial < 2000; trial++ {
		var c []Span
		for i := rng.Intn(40); i > 0; i-- {
			start := rng.Intn(200)
			c = append(c, Span{Start: start, End: start + 1 + rng.Intn(30), Rule: fmt.Sprint(i)})
		}
		if got, want := keepNonOverlapping(c), keepNonOverlappingPairwise(c); !sameSpans(got, want) {
			t.Fatalf("candidates %+v:\n got %+v\nwant %+v", c, got, want)
		}
	}
}
