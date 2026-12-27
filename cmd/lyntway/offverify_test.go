package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// `off` deletes the private keys that signed this laptop's receipts, and
// keeps the receipts. That is only honest if they still verify afterwards:
// evidence that dies with its key on the way out would make `off` an audit
// trail shredder with a kinder name. Both keys a laptop signs with are
// exercised — the one `keys sign` registered, and the machine key — then
// off runs, and the real verifier checks every file against the keys.json
// left beside them.
func TestReceiptsStillVerifyAfterOff(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain on PATH to build lyntway-verify")
	}
	home := freshHome(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}]}`)
	}))
	defer upstream.Close()
	send := func(base string) {
		resp, err := http.Post(base+"/v1/chat/completions", "application/json",
			strings.NewReader(`{"messages":[{"content":"card `+testCard+`"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	// The machine key, with nobody signed in.
	base, machine := startProxy(t, upstream.URL, proxyOptions{Name: "ollama"})
	send(base)
	machine.close()

	// The key `keys sign` wrote, under ~/.lyntway/keys, named by the config.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyDir := filepath.Join(home, ".lyntway", "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(keyDir, "signing-test.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(config{Origin: "http://127.0.0.1:9", Key: "k", KeyID: "signing-test", SigningKey: pemPath})
	if err := os.WriteFile(filepath.Join(home, ".lyntway", "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	base, signed := startProxy(t, upstream.URL, proxyOptions{Name: "lm-studio"})
	send(base)
	signed.close()
	if machine.keyNote == signed.keyNote {
		t.Fatalf("both proxies signed with %q; the keys sign key was not used, so half of this proves nothing", signed.keyNote)
	}

	out := quietUndo(t)
	if err := offCommand(nil); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"keys", "mcp-signing.key", "config.json"} {
		if _, err := os.Stat(filepath.Join(home, ".lyntway", gone)); err == nil {
			t.Errorf("~/.lyntway/%s survived off, so this proves nothing about verifying without it", gone)
		}
	}

	bin := filepath.Join(t.TempDir(), "lyntway-verify")
	if b, err := exec.Command("go", "build", "-o", bin, "../lyntway-verify").CombinedOutput(); err != nil {
		t.Fatalf("building lyntway-verify: %v\n%s", err, b)
	}
	keys := filepath.Join(home, ".lyntway", "receipts", "keys.json")
	for _, p := range []string{machine.receiptsPath, signed.receiptsPath} {
		if b, err := exec.Command(bin, "-chain", "-keys", keys, p).CombinedOutput(); err != nil {
			t.Errorf("%s no longer verifies after off: %v\n%s", filepath.Base(p), err, b)
		}
	}
	if !strings.Contains(out.String(), "public key") {
		t.Errorf("off did not say the public key stays beside the receipts:\n%s", out)
	}
}
