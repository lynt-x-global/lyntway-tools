package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The Community Edition answers Portkey's webhook as the hosted service
// does: the whole body back with the values substituted, the reply put
// back, and every receipt on a chain that verifies.
func TestCEPortkeySubstitutesAndPutsBack(t *testing.T) {
	proxyHome(t)
	up := newRecordingUpstream(t)
	srv, s := startCE(t, t.TempDir(), up.URL, ceOptions{})

	post := func(body string) map[string]any {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/guardrail", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("status %d: %s", resp.StatusCode, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	reqJSON := `{"model":"m","seed":1,"messages":[{"role":"user","content":"write to ` + ceEmail + `"}]}`
	a := post(`{"request":{"json":` + reqJSON + `,"text":""},"provider":"openai","eventType":"beforeRequestHook"}`)
	td, _ := a["transformedData"].(map[string]any)
	reqOut, _ := td["request"].(map[string]any)
	changed, err := json.Marshal(reqOut["json"])
	if err != nil || reqOut == nil {
		t.Fatalf("no changed body: %v", a)
	}
	if strings.Contains(string(changed), ceEmail) || !strings.Contains(string(changed), `"seed":1`) {
		t.Fatalf("changed body: %s", changed)
	}
	var body struct {
		Messages []struct{ Content string } `json:"messages"`
	}
	_ = json.Unmarshal(changed, &body)
	sub := strings.TrimPrefix(body.Messages[0].Content, "write to ")

	resp := `{"choices":[{"message":{"role":"assistant","content":"sent to ` + sub + `"}}]}`
	r := post(`{"request":{"json":` + string(changed) + `},"response":{"json":` + resp + `,"statusCode":200},"eventType":"afterRequestHook"}`)
	td, _ = r["transformedData"].(map[string]any)
	back, _ := json.Marshal(td["response"])
	if !strings.Contains(string(back), "sent to "+ceEmail) {
		t.Errorf("reply not put back: %s", back)
	}

	lines := ceFileLines(t, s, "ceg-webhook.jsonl")
	if len(lines) != 2 {
		t.Fatalf("%d receipts, want 2", len(lines))
	}
	if _, err := receipt.VerifyChainJSON(lines, ceKeys(t, s), receipt.VerifyOptions{}); err != nil {
		t.Errorf("the webhook chain does not verify: %v", err)
	}
}
