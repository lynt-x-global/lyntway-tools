package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// selfSignedChain is a three-receipt JSONL chain signed by a key named as a
// self-hosted deployment's, and the resolver for it.
func selfSignedChain(t *testing.T) ([]byte, receipt.KeyResolver) {
	t.Helper()
	signer, err := receipt.GenerateEd25519Signer("selfhosted-00aa11bb22cc33dd")
	if err != nil {
		t.Fatal(err)
	}
	b, err := receipt.NewChainBuilder("ce/openai", signer)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	for i := 0; i < 3; i++ {
		r, _ := signedReceipt(t, nil)
		r.Signature = nil
		r.ID = fmt.Sprintf("rcpt_%024d", i)
		r.Issuer = receipt.Issuer{KeyID: signer.KeyID()}
		if err := b.Issue(r); err != nil {
			t.Fatal(err)
		}
		line, _ := json.Marshal(r)
		buf.Write(append(line, '\n'))
	}
	return buf.Bytes(), receipt.StaticKeyResolver{signer.KeyID(): signer.Public()}
}

// -chain is what every document tells people to run, so it must say who
// signed, what that key can show, and what a chain check cannot show.
func TestChainModeNamesTheSignerAndTheLimitOfTheCheck(t *testing.T) {
	data, keys := selfSignedChain(t)
	text := captureStdout(t, func() {
		if code := verifyChain(data, keys, receipt.VerifyOptions{}, false); code != 0 {
			t.Errorf("exit %d", code)
		}
	})
	for _, want := range []string{"selfhosted-00aa11bb22cc33dd", "generated for itself", "seq 0 to 2", "before seq 0 or after seq 2"} {
		if !strings.Contains(text, want) {
			t.Errorf("chain output does not say %q:\n%s", want, text)
		}
	}
	raw := captureStdout(t, func() { verifyChain(data, keys, receipt.VerifyOptions{}, true) })
	var out struct {
		SignerNote string   `json:"signer_note"`
		Keys       []string `json:"chain_key_ids"`
		First      *uint64  `json:"chain_first_seq"`
		Last       *uint64  `json:"chain_last_seq"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if out.SignerNote == "" || len(out.Keys) != 1 || out.First == nil || *out.Last != 2 {
		t.Errorf("chain JSON lacks the signer note, keys or range: %s", raw)
	}
}

// A file that ends part-way through a receipt is named as a cut write, and
// does not verify.
func TestChainModeNamesAnIncompleteLastLine(t *testing.T) {
	data, keys := selfSignedChain(t)
	data = append(data, []byte(`{"version":"lyntway-receipt/1","id":"rcpt_cut`)...)
	var code int
	text := captureStdout(t, func() { code = verifyChain(data, keys, receipt.VerifyOptions{}, false) })
	if code == 0 {
		t.Error("a file with a cut last line verified")
	}
	if !strings.Contains(text+fmt.Sprint(code), "incomplete") && !strings.Contains(text, "did not finish") {
		t.Errorf("the failure does not say the last line is incomplete:\n%s", text)
	}
}
