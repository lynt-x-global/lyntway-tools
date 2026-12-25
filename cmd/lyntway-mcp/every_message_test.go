package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

const (
	emCard  = "4111 1111 1111 1111"
	emEmail = "priya@acme.com"
)

// Everything a server sends but the envelope is governed. Until 25 Dec
// 2026 an error quoting a record, a log notification and a request the
// server made of the agent all reached the agent unread, with no receipt.
func TestEveryKindOfServerMessageIsGoverned(t *testing.T) {
	for name, msg := range map[string]string{
		"error reply":      `{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"no row for ` + emEmail + `","data":{"card":"` + emCard + `"}}}`,
		"log notification": `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"charged ` + emCard + ` for ` + emEmail + `"}}`,
		"server request":   `{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"write to ` + emEmail + `"}}]}}`,
		"unknown member":   `{"jsonrpc":"2.0","id":4,"result":{},"x_extra":"card ` + emCard + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			g := testGovernor(t)
			out, err := g.govern([]byte(msg), directionToAgent)
			if err != nil {
				t.Fatalf("govern: %v", err)
			}
			for _, v := range []string{emCard, emEmail} {
				if strings.Contains(string(out), v) && strings.Contains(msg, v) {
					t.Errorf("%q reached the agent: %s", v, out)
				}
			}
			var m map[string]any
			if err := json.Unmarshal(out, &m); err != nil {
				t.Fatalf("not JSON any more: %s", out)
			}
			if m["jsonrpc"] != "2.0" {
				t.Errorf("the envelope changed: %s", out)
			}
			if g.messages != 1 {
				t.Errorf("%d receipts, want 1", g.messages)
			}
		})
	}
}

// Protocol traffic is not receipted: a keep-alive is not evidence of
// anything, and a receipt per ping would bury the ones that are.
func TestProtocolMessagesAreNotReceipted(t *testing.T) {
	g := testGovernor(t)
	for _, m := range []struct {
		dir direction
		msg string
	}{
		{directionToServer, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"x"}}}`},
		{directionToServer, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`},
		{directionToServer, `{"jsonrpc":"2.0","id":5,"method":"ping"}`},
		{directionToAgent, `{"jsonrpc":"2.0","id":5,"result":{}}`},
	} {
		out, err := g.govern([]byte(m.msg), m.dir)
		if err != nil || string(out) != m.msg {
			t.Errorf("%s: changed or refused: %s %v", m.msg, out, err)
		}
	}
	if g.messages != 0 {
		t.Errorf("%d receipts for protocol traffic", g.messages)
	}
}

// A substitute the agent sends back is the real value again by the time a
// local server sees it, so the tool can act on it; with restore off, or
// for a bridge to a remote server, the server only ever sees substitutes.
func TestSubstitutesAreRestoredForALocalServerOnly(t *testing.T) {
	g := testGovernor(t)
	g.restore = true
	res, err := g.govern([]byte(`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"customer `+emEmail+`"}]}}`), directionToAgent)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		t.Fatal(err)
	}
	sub := strings.TrimPrefix(r.Result.Content[0].Text, "customer ")
	if sub == emEmail || !strings.Contains(sub, "@") {
		t.Fatalf("no substitute to send back: %q", sub)
	}
	call := `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lookup","arguments":{"email":"` + sub + `"}}}`

	out, err := g.govern([]byte(call), directionToServer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), emEmail) {
		t.Errorf("a local server got the substitute, not the value: %s", out)
	}

	g.restore = false
	out, err = g.govern([]byte(call), directionToServer)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), emEmail) {
		t.Errorf("with restore off the server got the real value: %s", out)
	}
}

// Restoring does not open a door: what the policy refuses is still
// refused on the way to the server.
func TestRestoringStillRefusesASecret(t *testing.T) {
	g := testGovernor(t)
	g.restore = true
	key := "ghp_" + "Zq3x" + "R8mT" + "w2Lk" + "9pVb" + "N4cJ" + "h7Ys" + "D1fG" + "a6Ue" + "Xo5i"
	_, err := g.govern([]byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x","arguments":{"token":"`+key+`"}}}`), directionToServer)
	if err == nil {
		t.Error("a credential was sent to the server")
	}
}

func TestRemoteBridgesAreRecognised(t *testing.T) {
	for cmd, want := range map[string]bool{
		"npx -y mcp-remote https://mcp.example.com/sse":       true,
		"npx -y mcp-remote@0.1.9 https://x":                   true,
		"/usr/local/bin/supergateway --sse https://x":         true,
		"npx -y @modelcontextprotocol/server-filesystem /tmp": false,
		"uvx mcp-server-git":                                  false,
	} {
		if got := remoteBridge(strings.Fields(cmd)); got != want {
			t.Errorf("%s: remote=%v, want %v", cmd, got, want)
		}
	}
}

// Cursor and Claude Code start every configured server at once, and every
// shim writes the same receipts file. Two shims on one chain once produced
// a file lyntway-verify called "not continuous"; with the lock, every
// chain in the file verifies.
func TestTwoShimsOnOneFileKeepEveryChainContinuous(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	var gs []*governor
	for _, name := range []string{"same", "same", "other"} {
		g, err := newGovernor(path, name)
		if err != nil {
			t.Fatal(err)
		}
		g.reporter = nil
		t.Cleanup(g.close)
		gs = append(gs, g)
	}
	var wg sync.WaitGroup
	for _, g := range gs {
		wg.Add(1)
		go func(g *governor) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				msg := `{"jsonrpc":"2.0","id":` + itoa(i) + `,"result":{"content":[{"type":"text","text":"row ` + itoa(i) + ` ` + emEmail + `"}]}}`
				if _, err := g.govern([]byte(msg), directionToAgent); err != nil {
					t.Error(err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	resolver := publishedResolver(t, path)
	byChain := map[string][]*receipt.Receipt{}
	lines := strings.Split(strings.TrimSpace(mustRead(t, path)), "\n")
	for _, line := range lines {
		var r receipt.Receipt
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		byChain[r.Chain.ID] = append(byChain[r.Chain.ID], &r)
	}
	if len(lines) != 75 || len(byChain) != 2 {
		t.Fatalf("%d receipts on %d chains, want 75 on 2", len(lines), len(byChain))
	}
	for id, chain := range byChain {
		if _, err := receipt.VerifyChain(chain, resolver, receipt.VerifyOptions{}); err != nil {
			t.Errorf("chain %s (%d receipts) does not verify: %v", id, len(chain), err)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func publishedResolver(t *testing.T, receiptsPath string) receipt.KeyResolver {
	t.Helper()
	raw, err := os.ReadFile(strings.TrimSuffix(receiptsPath, filepath.Ext(receiptsPath)) + "-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var kf struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(raw, &kf); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{}
	for id, enc := range kf.Keys {
		pub, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = pub
	}
	r, err := receipt.NewEd25519Resolver(keys)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
