package govern

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// largePrompt is what an agent sends when it pastes a working session into
// a model: prose, source with string literals, JSON with escaped and
// percent-encoded strings, digests, identifiers and one encoded blob. It
// holds no credential, so the number measures the cost of looking, which is
// what every request pays — not the cost of finding, which few do.
//
// Seeded, so a before and an after measure the same bytes.
func largePrompt(n int) []byte {
	r := mrand.New(mrand.NewSource(20261215))
	var b strings.Builder
	blob := make([]byte, 768)
	r.Read(blob)
	parts := []func(){
		func() {
			b.WriteString("We reviewed the quarterly figures and the migration plan is on track; the rollout starts Monday.\n")
		},
		func() {
			fmt.Fprintf(&b, "\tlog.Printf(\"handled %%s in %%v\", req.URL.Path, time.Since(start)) // %d\n", r.Intn(1e6))
		},
		func() {
			fmt.Fprintf(&b, "const label = \"build-\" + \"%d\" + \"-release\";\n", r.Intn(1e4))
		},
		func() {
			fmt.Fprintf(&b, "{\"name\": \"caf\\u00e9 r\\u00e9sum\\u00e9\", \"url\": \"https://example.com/search?q=quarterly%%20report%%20%d&lang=en\"}\n", r.Intn(100))
		},
		func() {
			sum := sha256.Sum256([]byte{byte(r.Intn(256))})
			fmt.Fprintf(&b, "commit %s\n", hex.EncodeToString(sum[:]))
		},
		func() {
			fmt.Fprintf(&b, "request_id=%08x-%04x-%04x-%04x-%012x\n", r.Uint32(), r.Intn(1<<16), r.Intn(1<<16), r.Intn(1<<16), r.Int63n(1<<48))
		},
		func() {
			fmt.Fprintf(&b, "<p>Fish &amp; chips &mdash; &#163;%d</p>\n", r.Intn(30))
		},
	}
	for b.Len() < n {
		if r.Intn(40) == 0 {
			b.WriteString("thumbnail: " + base64.StdEncoding.EncodeToString(blob) + "\n")
			continue
		}
		parts[r.Intn(len(parts))]()
	}
	return []byte(b.String()[:n])
}

// BenchmarkDecodingCost is the detection step alone on the same prompts,
// with and without decoding, side by side so a loaded machine slows both
// alike: the difference is what reading through encodings costs.
func BenchmarkDecodingCost(b *testing.B) {
	rs := detect.Default()
	for _, n := range []int{16 << 10, 256 << 10, 4 << 20} {
		content := largePrompt(n)
		b.Run(fmt.Sprintf("%dKB/Scan", n>>10), func(b *testing.B) {
			b.SetBytes(int64(len(content)))
			for i := 0; i < b.N; i++ {
				rs.Scan(content)
			}
		})
		b.Run(fmt.Sprintf("%dKB/ScanDecoded", n>>10), func(b *testing.B) {
			b.SetBytes(int64(len(content)))
			for i := 0; i < b.N; i++ {
				rs.ScanDecoded(content)
			}
		})
	}
}

// BenchmarkGovernLargePrompt is the gateway's latency budget for a large
// request: detection, policy, transform and a signed receipt, end to end.
func BenchmarkGovernLargePrompt(b *testing.B) {
	signer, _ := receipt.GenerateEd25519Signer("bench")
	e, _ := New(Config{Signer: signer})
	key := make([]byte, tokenize.KeySize)
	rand.Read(key)
	scope, _ := tokenize.NewScope(key, nil)

	for _, n := range []int{16 << 10, 256 << 10, 4 << 20} {
		content := largePrompt(n)
		b.Run(fmt.Sprintf("%dKB", n>>10), func(b *testing.B) {
			b.SetBytes(int64(len(content)))
			for i := 0; i < b.N; i++ {
				if _, err := e.Govern(Request{
					ChainID: "bench", ReceiptID: "r", Content: content,
					Action: receipt.Action{Surface: receipt.SurfacePrimitive, Direction: receipt.DirectionRequest, Method: "POST"},
					Actor:  receipt.Actor{Type: receipt.ActorAgent, ID: "a", Source: receipt.IdentityLyntwayKey},
					Scope:  scope,
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
