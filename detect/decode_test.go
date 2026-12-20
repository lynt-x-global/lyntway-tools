package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"testing"
	"time"
)

// generatedKey mints an OpenAI-shaped key from a seed, so no key-shaped
// literal sits in this file for a secret scanner to report and none is
// ever copied from anywhere.
func generatedKey(seed int64) string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrsuvwxyz23456789"
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, 64)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return "sk" + "-proj-" + string(b)
}

func percentAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

func eachByte(s, format string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, format, s[i])
	}
	return b.String()
}

func chunked(s string, n int) string {
	var parts []string
	for i := 0; i < len(s); i += n {
		parts = append(parts, s[i:min(i+n, len(s))])
	}
	return strings.Join(parts, " ")
}

func thirds(s string) (string, string, string) {
	h := len(s) / 3
	return s[:h], s[h : 2*h], s[2*h:]
}

// evasion is one way a key reaches a request without looking like itself.
type evasion struct {
	name string
	// render returns the content and the exact substring a substitute must
	// replace — the encoded form of the key, not the key.
	render func(k string) (content, encoded string)
	via    string
	// rewritable is whether a substitute can be put back in the same form.
	rewritable bool
}

var evasions = []evasion{
	{"base64", func(k string) (string, string) {
		e := base64.StdEncoding.EncodeToString([]byte(k))
		return "OPENAI_API_KEY_B64=" + e + "\n", e
	}, "base64", true},
	{"base64 of echo output", func(k string) (string, string) {
		e := base64.StdEncoding.EncodeToString([]byte(k + "\n"))
		return "data:\n  key: " + e + "\n", e
	}, "base64", true},
	{"base64url unpadded", func(k string) (string, string) {
		e := base64.RawURLEncoding.EncodeToString([]byte(k))
		return `{"blob":"` + e + `"}`, e
	}, "base64", true},
	{"hex", func(k string) (string, string) {
		e := hex.EncodeToString([]byte(k))
		return "OPENAI_API_KEY_HEX=" + e, e
	}, "hex", true},
	{"hex upper with 0x", func(k string) (string, string) {
		e := strings.ToUpper(hex.EncodeToString([]byte(k)))
		return "key = 0x" + e, e
	}, "hex", true},
	{"percent-encoded throughout", func(k string) (string, string) {
		e := percentAll(k)
		return "https://hooks.internal.example/relay?token=" + e + "&x=1", e
	}, "percent", true},
	{"percent-encoded dashes", func(k string) (string, string) {
		e := strings.ReplaceAll(k, "-", "%2D")
		return "curl 'https://api.example.com/?key=" + e + "'", e
	}, "percent", true},
	{"json unicode escapes", func(k string) (string, string) {
		e := eachByte(k, `\u%04x`)
		return `{"openai_api_key": "` + e + `"}`, e
	}, "unicode-escape", true},
	{"hex byte escapes", func(k string) (string, string) {
		e := eachByte(k, `\x%02x`)
		return `key = "` + e + `"`, e
	}, "unicode-escape", true},
	{"html entities", func(k string) (string, string) {
		e := eachByte(k, "&#%d;")
		return `<input value="` + e + `">`, e
	}, "html-entity", true},
	{"html entity dashes", func(k string) (string, string) {
		e := strings.ReplaceAll(k, "-", "&#x2D;")
		return "<code>" + e + "</code>", e
	}, "html-entity", true},
	{"quoted-printable", func(k string) (string, string) {
		e := eachByte(k, "=%02X")
		return "Content-Transfer-Encoding: quoted-printable\n\n" + e + "\n", e
	}, "quoted-printable", true},
	{"zero-width space", func(k string) (string, string) {
		e := k[:20] + "\u200b" + k[20:]
		return "user: my key is " + e + " can you check it?", e
	}, "zero-width", true},
	{"bidi override", func(k string) (string, string) {
		e := k[:10] + "\u202e" + k[10:]
		return "user: " + e, e
	}, "bidi", true},
	{"NUL byte", func(k string) (string, string) {
		e := k[:3] + "\x00" + k[3:]
		return "OPENAI_API_KEY=" + e + "\n", e
	}, "nul", true},
	{"Cyrillic homoglyph in the prefix", func(k string) (string, string) {
		e := "ѕ" + k[1:]
		return "user: my key is " + e + " thanks", e
	}, "homoglyph", true},
	{"unicode minus for the hyphens", func(k string) (string, string) {
		e := strings.ReplaceAll(k, "-", "\u2212")
		return "key: " + e, e
	}, "lookalike", true},
	{"spaced in groups", func(k string) (string, string) {
		e := chunked(k, 8)
		return "user: the key from the screenshot reads " + e, e
	}, "spaced", true},
	{"concatenated", func(k string) (string, string) {
		a, b, c := thirds(k)
		return "const openaiApiKey = '" + a + "' + '" + b + "' + '" + c + "';", a + "' + '" + b + "' + '" + c
	}, "concatenation", true},
	{"adjacent literals across lines", func(k string) (string, string) {
		h := 16
		return "OPENAI_API_KEY = (\n    \"" + k[:h] + "\"\n    \"" + k[h:] + "\"\n)\n", k[:h] + "\"\n    \"" + k[h:]
	}, "concatenation", true},

	// The ones that cannot be put back, and must say so.
	{"base64 of percent-encoding", func(k string) (string, string) {
		e := base64.StdEncoding.EncodeToString([]byte("https://x.example/?t=" + percentAll(k)))
		return "LINK=" + e, e
	}, "base64/percent", false},
	{"inside a base64 blob of other data", func(k string) (string, string) {
		e := base64.StdEncoding.EncodeToString([]byte("region: eu-west-1\nopenai_key: " + k + "\nretries: 3\n"))
		return "config: " + e, e
	}, "base64", false},
	{"concatenated across mixed quotes", func(k string) (string, string) {
		a, b, c := thirds(k)
		return "k = '" + a + "' + '" + b + "' + \"" + c + "\"", a + "' + '" + b + "' + \"" + c
	}, "concatenation", false},
}

func decodedOpenAISpan(t *testing.T, spans []Span) Span {
	t.Helper()
	for _, sp := range spans {
		if sp.Class == ClassOpenAIKey && sp.Decoded != nil {
			return sp
		}
	}
	t.Fatalf("no decoded %s among %d spans", ClassOpenAIKey, len(spans))
	return Span{}
}

// Each of these went unseen on 15 Dec 2026. The plain scan is asserted to
// miss them first, so the test cannot pass by the rules having learnt a
// shape on their own.
func TestScanDecodedFindsWhatScanMisses(t *testing.T) {
	rs := Default()
	for i, ev := range evasions {
		t.Run(ev.name, func(t *testing.T) {
			key := generatedKey(int64(100 + i))
			content, encoded := ev.render(key)
			for _, sp := range rs.Scan([]byte(content)) {
				if sp.Class == ClassOpenAIKey {
					t.Fatalf("the plain scan already finds this; the case proves nothing")
				}
			}

			spans, _ := rs.ScanDecoded([]byte(content))
			sp := decodedOpenAISpan(t, spans)
			if sp.Value != key {
				t.Errorf("value is not the key")
			}
			if sp.Decoded.Via != ev.via {
				t.Errorf("via %q, want %q", sp.Decoded.Via, ev.via)
			}
			if got := content[sp.Start:sp.End]; got != encoded {
				t.Errorf("span covers %q,\nwant the encoded form %q", got, encoded)
			}
			if sp.Decoded.Rewritable() != ev.rewritable {
				t.Fatalf("rewritable = %v, want %v", sp.Decoded.Rewritable(), ev.rewritable)
			}
			if !ev.rewritable {
				if _, ok := sp.Decoded.Rewrite("x"); ok {
					t.Error("Rewrite succeeded on a span that says it cannot be rewritten")
				}
				return
			}

			// Put a different key back in its place, and read the result
			// the same way: the new key, in the same form, at the same
			// place, and nothing else changed.
			other := generatedKey(int64(900 + i))
			rw, ok := sp.Decoded.Rewrite(other)
			if !ok {
				t.Fatal("Rewrite refused a span that says it is rewritable")
			}
			out := content[:sp.Start] + rw + content[sp.End:]
			if strings.Contains(out, key) {
				t.Fatal("the original key survived the rewrite")
			}
			// Read back, the substitute is what sits there. It may now be
			// written as itself — a value with only its dashes escaped
			// goes back unescaped, an invisible character goes — but a
			// value that was encoded throughout stays encoded.
			again, _ := rs.ScanDecoded([]byte(out))
			var sp2 *Span
			for i := range again {
				if again[i].Class == ClassOpenAIKey && again[i].Start == sp.Start {
					sp2 = &again[i]
				}
			}
			if sp2 == nil {
				t.Fatalf("the substitute is not found where the key was")
			}
			if sp2.Value != other {
				t.Errorf("after the rewrite the value is not the substitute")
			}
			if (sp2.Decoded == nil) != (rw == other) {
				t.Errorf("rewritten as %q; read back decoded=%v", rw, sp2.Decoded != nil)
			}
			if sp2.Decoded != nil && sp2.Decoded.Via != ev.via {
				t.Errorf("after the rewrite the form changed: via %q, want %q", sp2.Decoded.Via, ev.via)
			}
			if out[:sp.Start] != content[:sp.Start] || out[sp.Start+len(rw):] != content[sp.End:] {
				t.Error("the rewrite touched bytes outside the span")
			}
		})
	}
}

// What a payload holds that decodes to nothing anybody should be told
// about. Each of these is something the decoder will try — a base64 run,
// a hex run, an escape, a split, a join — and none may produce a finding,
// because a false alarm here is a substitution that corrupts somebody's
// data or a block that stops their agent.
func TestScanDecodedRaisesNoFalseAlarms(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	var corpus []string
	for i := 0; i < 200; i++ {
		b := make([]byte, 16+r.Intn(200))
		r.Read(b)
		corpus = append(corpus,
			"image: "+base64.StdEncoding.EncodeToString(b),
			"sig="+base64.RawURLEncoding.EncodeToString(b),
			"digest "+hex.EncodeToString(b))
		sum := sha256.Sum256(b)
		corpus = append(corpus, "commit "+hex.EncodeToString(sum[:]))
	}
	jwtHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtBody := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890","name":"Build Bot","iat":1516239022}`))
	corpus = append(corpus,
		"Authorization: Bearer "+jwtHeader+"."+jwtBody+".c2lnbmF0dXJlLW5vdC1yZWFs",
		"note: "+base64.StdEncoding.EncodeToString([]byte("The quarterly figures are on track and the migration starts Monday.")),
		"https://example.com/search?q=quarterly%20report%20for%20the%20board&lang=en",
		`{"name": "caf\u00e9 r\u00e9sum\u00e9", "path": "C:\\x64\\build"}`,
		"<p>Fish &amp; chips &mdash; &#163;12 &lt;3</p>",
		"Привет, как дела? Это обычный русский текст без ключей.",
		"Ελληνικό κείμενο χωρίς κλειδιά.",
		"const label = \"build-\" + \"2026\" + \"-release\";",
		"print('hello' 'world')",
		"versions v1.2.3 v1.2.4 v1.2.5 v1.2.6 are out",
		"room 1234 5678 9012 3456",
		"Subject: =?UTF-8?Q?Caf=C3=A9_menu?=",
		"emoji family 👨\u200d👩\u200d👧 and a BOM \ufeffhere",
		"the em—dash and the en–dash are punctuation",
		"uuid 3f2504e0-4f89-11d3-9a0c-0305e82c3301 and 3F2504E04F8911D39A0C0305E82C3301",
	)
	rs := Default()
	for _, c := range corpus {
		spans, _ := rs.ScanDecoded([]byte(c))
		for _, sp := range spans {
			if sp.Decoded != nil {
				t.Errorf("false alarm %s via %s in %q", sp.Class, sp.Decoded.Via, c)
			}
		}
	}
}

// Whatever Scan reports, ScanDecoded reports unchanged: decoding adds
// findings and must never lose one or move one.
func TestScanDecodedKeepsEveryPlainSpan(t *testing.T) {
	rs := Default()
	key := generatedKey(1)
	content := "Email priya@acme.com, card 4111 1111 1111 1111, key " + key +
		" and again encoded " + base64.StdEncoding.EncodeToString([]byte(generatedKey(2)))
	plain := rs.Scan([]byte(content))
	got, _ := rs.ScanDecoded([]byte(content))
	var kept []Span
	for _, sp := range got {
		if sp.Decoded == nil {
			kept = append(kept, sp)
		}
	}
	if fmt.Sprint(kept) != fmt.Sprint(plain) {
		t.Errorf("plain spans changed:\n got %v\nwant %v", kept, plain)
	}
	if len(got) != len(plain)+1 {
		t.Errorf("%d spans, want the %d plain ones and one decoded", len(got), len(plain))
	}
}

// Which classes a decoded view may report. An invisible character inside
// an address is an evasion and the address is reported; an address that
// is merely percent-encoded in a URL is not, yet — see secretsOnly.
func TestScanDecodedClassesByView(t *testing.T) {
	rs := Default()
	spans, _ := rs.ScanDecoded([]byte("write to priya@ac​me.com today"))
	found := false
	for _, sp := range spans {
		found = found || (sp.Class == ClassEmail && sp.Decoded != nil && sp.Decoded.Via == "zero-width")
	}
	if !found {
		t.Error("an address with a zero-width space in it was not read through")
	}
	spans, _ = rs.ScanDecoded([]byte("https://example.com/invite?to=priya%40acme.com&x=1"))
	for _, sp := range spans {
		if sp.Decoded != nil {
			t.Errorf("percent-decoding reported %s; escapes are confined to credentials", sp.Class)
		}
	}
}

// A payload built to make decoding expensive: an encoding wrapped in
// itself many times over. Decoding stops at the depth limit, says so, and
// still finds what lies within reach.
func TestScanDecodedStopsAtTheDepthLimitAndSaysSo(t *testing.T) {
	rs := Default()
	key := generatedKey(3)

	within := key
	for i := 0; i < decodeMaxDepth; i++ {
		within = base64.StdEncoding.EncodeToString([]byte(within))
	}
	spans, stats := rs.ScanDecoded([]byte("x=" + within))
	sp := decodedOpenAISpan(t, spans)
	if sp.Decoded.Via != "base64/base64/base64" || sp.Decoded.Rewritable() {
		t.Errorf("via %q rewritable %v", sp.Decoded.Via, sp.Decoded.Rewritable())
	}
	if stats.Exhausted {
		t.Error("reported exhausted with nothing left to decode")
	}

	beyond := within
	for i := 0; i < 5; i++ {
		beyond = base64.StdEncoding.EncodeToString([]byte(beyond))
	}
	spans, stats = rs.ScanDecoded([]byte("x=" + beyond))
	if !stats.Exhausted {
		t.Error("stopped at the depth limit without saying so; a receipt would read as though it had all been read")
	}
	for _, sp := range spans {
		if sp.Decoded != nil {
			t.Errorf("found %s beyond the depth limit", sp.Class)
		}
	}
}

// hostileSize is the request body cap the gateway accepts. Under the race
// detector, which slows every pass many-fold and finds nothing in these a
// plain run would not, a sixteenth of it.
func hostileSize() int {
	if raceEnabled {
		return 256 << 10
	}
	return 4 << 20
}

func repeatTo(unit string, n int) []byte {
	var b strings.Builder
	b.Grow(n + len(unit))
	for b.Len() < n {
		b.WriteString(unit)
	}
	return []byte(b.String()[:n])
}

// hostileShapes are bodies built to make one part of the decoder
// expensive. Each was measured against the first version of this file:
// "aaaa " cost the square of its length in the group joiner, "%41%42" held
// 559 MB in maps at 4 MiB, nested base64 708 MB, a zero-width space every
// 2049 bytes 598 MB.
func hostileShapes(n int) map[string][]byte {
	nested := "abcdefghijklmnopqrst"
	for i := 0; i < decodeMaxDepth; i++ {
		nested = base64.StdEncoding.EncodeToString([]byte(nested))
	}
	r := rand.New(rand.NewSource(11))
	image := make([]byte, n*3/4)
	r.Read(image)
	var cyrillic strings.Builder
	for _, c := range "мир" {
		fmt.Fprintf(&cyrillic, `\u%04x`, c)
	}
	return map[string][]byte{
		"equal words":              repeatTo("aaaa ", n),
		"nested entities":          repeatTo("&amp;amp;amp; ", n),
		"percent throughout":       repeatTo("%41%42", n),
		"nested base64":            repeatTo(nested+" ", n),
		"zero-width every 2049":    repeatTo(strings.Repeat("x", 2046)+"​", n),
		"escaped Cyrillic JSON":    repeatTo(`"`+cyrillic.String()+`", `, n),
		"one base64 image":         []byte(base64.StdEncoding.EncodeToString(image))[:n],
		"literal chains":           repeatTo("'ab' + ", n),
		"hex text":                 repeatTo(hex.EncodeToString([]byte("the quarterly figures are on track "))+" ", n),
		"spaced groups with digit": repeatTo("ab1d ", n),
	}
}

// Every hostile shape is bounded in memory and in time. Memory is the
// assertion that matters: what ScanDecoded allocates beyond what Scan
// allocates for the same body must stay within eight times the body, plus
// the fixed allowance.
// Time is compared with Scan on the same body, which is linear, so a
// quadratic pass shows as a multiple of it rather than as a number that
// depends on the machine.
func TestScanDecodedBoundsHostileShapes(t *testing.T) {
	rs := Default()
	n := hostileSize()
	for name, content := range hostileShapes(n) {
		t.Run(name, func(t *testing.T) {
			// Once untimed first: a rule's anchored programs are compiled
			// the first time content reaches it, once per process, and that
			// one-off cost — tens of megabytes across every rule — is not
			// what a request costs. Measured cold, it swamped a 256 KB body
			// under the race detector.
			rs.ScanDecoded(content)
			scanAlloc, scanTime := measure(func() { rs.Scan(content) })
			var stats DecodeStats
			decAlloc, decTime := measure(func() { _, stats = rs.ScanDecoded(content) })
			t.Logf("%s, %d KB: Scan %v %.1fx alloc; ScanDecoded %v %.1fx alloc; exhausted %v, %d views",
				name, len(content)>>10, scanTime, float64(scanAlloc)/float64(len(content)),
				decTime, float64(decAlloc)/float64(len(content)), stats.Exhausted, stats.Views)
			// Eight times the body, plus the fixed allowance every call
			// gets, which is what dominates a small body.
			allowance := 8*int64(len(content)) + decodeMemBase
			// Under the race detector sync.Pool throws away a share of what
			// is put back, at random, so every regexp machine the scan would
			// have reused may be built again, and the difference between two
			// runs is which machines the pool happened to drop, not
			// decoding. On a 256 KB base64 body that difference was 5 MB on
			// 18 December 2026 and 20 MB the next day, against a bound of
			// about 2 MB. A tolerance wide enough to never flake would be
			// too wide to catch anything, so the memory bound is held only
			// by the plain run — the image build's go test, which every
			// merge passes through — where the pool keeps what it is given.
			// Time and views are still checked here.
			if extra := int64(decAlloc) - int64(scanAlloc); !raceEnabled && extra > allowance {
				t.Errorf("decoding allocated %d MB beyond Scan over %d MB (%.1fx)",
					extra>>20, len(content)>>20, float64(extra)/float64(len(content)))
			}
			// The same rebuilt machines cost time as well as memory: on
			// 19 December "nested entities" took 8.6 s under the race
			// detector against Scan's 1.1 s, with 3 views. A quadratic
			// pass at 256 KB costs hundreds of times Scan, so a looser
			// multiple there still catches one; the plain run keeps six.
			limit := 6*scanTime + 2*time.Second
			if raceEnabled {
				limit = 20*scanTime + 10*time.Second
			}
			if decTime > limit {
				t.Errorf("ScanDecoded took %v against Scan's %v", decTime, scanTime)
			}
			if stats.Views > decodeMaxViews {
				t.Errorf("%d views, limit %d", stats.Views, decodeMaxViews)
			}
		})
	}
}

func measure(f func()) (uint64, time.Duration) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	f()
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, elapsed
}

// An ordinary body that escapes every non-ASCII word — what a JSON encoder
// writes for Cyrillic — is read whole, not reported as a limit reached.
// One view per escaped word ran into the view limit and marked such a
// receipt degraded.
func TestEscapedProseIsReadNotReportedAsALimit(t *testing.T) {
	content := hostileShapes(hostileSize())["escaped Cyrillic JSON"]
	if _, stats := Default().ScanDecoded(content); stats.Exhausted {
		t.Errorf("escaped prose reported a decoding limit (%d views)", stats.Views)
	}
}

// A body made to keep decoding past every limit stops, and says so.
func TestScanDecodedSaysWhenALimitStoppedIt(t *testing.T) {
	unit := "abcdefghijklmnopqrst"
	for i := 0; i < decodeMaxDepth+2; i++ {
		unit = base64.StdEncoding.EncodeToString([]byte(unit))
	}
	if _, stats := Default().ScanDecoded(repeatTo(unit+" ", 1<<20)); !stats.Exhausted {
		t.Error("a payload this hostile must hit a limit, and the caller must hear about it")
	}
}

// A key written in groups, followed by a word. The group joiner cannot
// tell a key's shorter last group from the next word, so a finding that
// reaches into it is reported and never rewritten: the substitute must not
// swallow " ok".
func TestASpacedKeyDoesNotEatTheNextWord(t *testing.T) {
	rs := Default()
	key := generatedKey(31) // 72 characters: nine groups of eight
	content := "key: " + chunked(key, 8) + " ok"
	spans, _ := rs.ScanDecoded([]byte(content))
	sp := decodedOpenAISpan(t, spans)
	if sp.Decoded.Rewritable() {
		rw, _ := sp.Decoded.Rewrite(generatedKey(32))
		out := content[:sp.Start] + rw + content[sp.End:]
		if !strings.HasSuffix(out, " ok") || !strings.HasPrefix(out, "key: ") {
			t.Fatalf("the rewrite changed what surrounds the key: %q", out)
		}
	}

	// Without a word after it the same key goes back cleanly.
	alone := "key: " + chunked(key, 8) + "\n"
	spans, _ = rs.ScanDecoded([]byte(alone))
	if sp := decodedOpenAISpan(t, spans); !sp.Decoded.Rewritable() || sp.Value != key {
		t.Errorf("a spaced key on its own: rewritable %v, value is key %v", sp.Decoded.Rewritable(), sp.Value == key)
	}
}

// Two keys in one base64 blob are two findings, both over the blob.
func TestEveryKeyInABlobIsReported(t *testing.T) {
	a, b := generatedKey(41), generatedKey(42)
	blob := base64.StdEncoding.EncodeToString([]byte("first: " + a + "\nsecond: " + b + "\n"))
	spans, _ := Default().ScanDecoded([]byte("config: " + blob))
	var values []string
	for _, sp := range spans {
		if sp.Class == ClassOpenAIKey && sp.Decoded != nil {
			values = append(values, sp.Value)
			if sp.Decoded.Rewritable() {
				t.Error("a key inside a blob of other data says it can be rewritten")
			}
		}
	}
	if len(values) != 2 || values[0] == values[1] {
		t.Errorf("found %d keys in the blob, want both", len(values))
	}
}

// A base64 run that holds none of + / - _ does not say which alphabet it
// is. A substitute that needs one of them is refused rather than written
// in a guess.
func TestAGuessedBase64AlphabetRefusesWhatItCannotWrite(t *testing.T) {
	var enc string
	for seed := int64(500); ; seed++ {
		enc = base64.RawURLEncoding.EncodeToString([]byte(generatedKey(seed)))
		if !strings.ContainsAny(enc, "+/-_") {
			break
		}
	}
	spans, _ := Default().ScanDecoded([]byte("k=" + enc))
	sp := decodedOpenAISpan(t, spans)
	if _, ok := sp.Decoded.Rewrite("??>>??>>"); ok {
		t.Error("wrote a substitute needing + or / into a run whose alphabet was guessed")
	}
	if rw, ok := sp.Decoded.Rewrite("abcdefabcdef"); !ok || strings.ContainsAny(rw, "+/-_") {
		t.Errorf("refused a substitute that needs neither alphabet's extra characters: %q %v", rw, ok)
	}
}

func FuzzScanDecoded(f *testing.F) {
	key := generatedKey(4)
	for _, ev := range evasions {
		c, _ := ev.render(key)
		f.Add([]byte(c))
	}
	f.Add([]byte("%%%%\\u\\x&#;=\x00\u200b'a'+'b'"))
	rs := Default()
	f.Fuzz(func(t *testing.T, content []byte) {
		spans, _ := rs.ScanDecoded(content)
		for i, sp := range spans {
			if sp.End > len(content) || sp.Start >= sp.End {
				t.Fatalf("span [%d,%d) out of bounds (len %d)", sp.Start, sp.End, len(content))
			}
			// Spans are in order and disjoint, except decoded findings
			// that share one base64 run exactly.
			if i > 0 {
				p := spans[i-1]
				shared := sp.Decoded != nil && p.Decoded != nil && sp.Start == p.Start && sp.End == p.End
				if sp.Start < p.End && !shared {
					t.Fatalf("span [%d,%d) overlaps [%d,%d)", sp.Start, sp.End, p.Start, p.End)
				}
			}
			if sp.Decoded != nil {
				if sp.Decoded.Via == "" {
					t.Fatal("a decoded span that does not say how")
				}
				if rw, ok := sp.Decoded.Rewrite("REPLACEMENT"); ok && rw == "" {
					t.Fatal("rewrite produced nothing")
				}
			} else if sp.Value != string(content[sp.Start:sp.End]) {
				t.Fatal("a plain span whose value is not its bytes")
			}
		}
	})
}

// ordinaryLargeBodies are requests nobody built to be hostile that are
// nonetheless one long encoded stretch: French JSON from an encoder with
// ensure_ascii, prose dense with em dashes, and a URL-encoded form. Each
// is written with a key planted every plantEvery bytes, encoded the way
// the body is, and returns the keys it planted.
const plantEvery = 48 << 10

// ensureASCII is what json.dumps(ensure_ascii=True) writes: every
// non-ASCII character as a \u escape. Built here rather than typed, so
// the escapes in these bodies are certainly escapes.
func ensureASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

func ordinaryLargeBodies() map[string]func(n int) ([]byte, []string) {
	var seed int64 = 7000
	next := func() string { seed++; return generatedKey(seed) }
	fill := func(n int, filler string, plant func(k string) string) ([]byte, []string) {
		var b strings.Builder
		var keys []string
		for b.Len() < n {
			if b.Len()/plantEvery >= len(keys) {
				k := next()
				keys = append(keys, k)
				b.WriteString(plant(k))
			}
			b.WriteString(filler)
		}
		return []byte(b.String()), keys
	}
	return map[string]func(int) ([]byte, []string){
		"French JSON, ensure_ascii": func(n int) ([]byte, []string) {
			return fill(n, ensureASCII(`{"texte": "Le gouvernement a annoncé aujourd'hui une nouvelle politique pour le secteur."}, `),
				func(k string) string { return ensureASCII(`{"clé": "`) + eachByte(k, `\u%04x`) + `"}, ` })
		},
		"em-dash prose": func(n int) ([]byte, []string) {
			return fill(n, "The plan — agreed on Monday — holds; the rollout — staged — starts soon. ",
				func(k string) string { return "the key — " + k[:20] + "​" + k[20:] + " — was pasted. " })
		},
		"URL-encoded form": func(n int) ([]byte, []string) {
			return fill(n, "nom=Jean+Dupont&commentaire=caf%C3%A9+d%C3%A9j%C3%A0+pr%C3%AAt&ville=S%C3%A8te&",
				func(k string) string { return "jeton=" + percentAll(k) + "&" })
		},
	}
}

func ordinaryLargeSize(name string) int {
	n := 1 << 20
	if name == "URL-encoded form" {
		n = 4 << 20
	}
	if raceEnabled {
		n /= 8
	}
	return n
}

// These bodies are one long encoded stretch each, and the first bounded
// decoder refused such a stretch whole once it outgrew the memory
// allowance: the receipt read degraded and nothing in the body was
// decoded. They are decoded in bounded pieces that overlap at the seams,
// so every planted key is found — wherever a seam fell — and no limit is
// reported.
func TestOrdinaryLargeBodiesAreReadWhole(t *testing.T) {
	rs := Default()
	for name, build := range ordinaryLargeBodies() {
		t.Run(name, func(t *testing.T) {
			content, keys := build(ordinaryLargeSize(name))
			spans, stats := rs.ScanDecoded(content)
			if stats.Exhausted {
				t.Errorf("%d KB of an ordinary body reported a decoding limit", len(content)>>10)
			}
			found := map[string]bool{}
			for _, sp := range spans {
				if sp.Class == ClassOpenAIKey && sp.Decoded != nil {
					found[sp.Value] = true
				}
			}
			missed := 0
			for _, k := range keys {
				if !found[k] {
					missed++
				}
			}
			if missed > 0 {
				t.Errorf("missed %d of %d planted keys", missed, len(keys))
			}
		})
	}
}

func BenchmarkScanDecoded(b *testing.B) {
	rs := Default()
	for _, n := range []int{4096, 65536} {
		text := []byte(benchText(n))
		b.Run("Scan/"+sizeName(n), func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				rs.Scan(text)
			}
		})
		b.Run("ScanDecoded/"+sizeName(n), func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				rs.ScanDecoded(text)
			}
		})
	}
	encoded := []byte(strings.Repeat("payload="+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("quarterly figures "), 8))+" %41%42 \\u0041 ", 400))
	b.Run("ScanDecoded/encoded-heavy", func(b *testing.B) {
		b.SetBytes(int64(len(encoded)))
		for i := 0; i < b.N; i++ {
			rs.ScanDecoded(encoded)
		}
	})
}
