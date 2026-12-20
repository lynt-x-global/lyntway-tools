package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// enrolAgainstAStub runs `lyntway device --key` against a server that issues
// deviceKey at activation and has no agent to download.
//
// The missing download is the point, not a shortcut. Everything after it runs
// the downloaded binary's --setup and then kills whatever holds the agent's
// ports, and there is no seam in front of either — so the flow is driven
// exactly as far as it can go without touching the machine running the suite.
// The credential decision under test sits before the download; the agent's
// own file is written after it, by writeAgentConfig, which the callers below
// exercise directly with the key this flow was issued.
func enrolAgainstAStub(t *testing.T, deviceKey string) (home, origin string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// An exported key counts as a sign-in when there is no file, and a
	// developer's shell may hold one.
	t.Setenv("LYNTWAY_API_KEY", "")

	oldReach := agentReachable
	agentReachable = func() bool { return false }
	t.Cleanup(func() { agentReachable = oldReach })

	// A closed stdin: nothing here may wait on a prompt.
	oldIn := stdin
	stdin = strings.NewReader("")
	t.Cleanup(func() { stdin = oldIn })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/on-device/activate" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "api_key": deviceKey})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	return home, srv.URL
}

func runEnrol(t *testing.T, origin string) string {
	t.Helper()
	var out strings.Builder
	old := stdout
	stdout = &out
	defer func() { stdout = old }()
	// A short made-up word, as sign_test.go's fixtures are: the stub accepts
	// anything, and a long literal after --key reads as a credential to the
	// secret scan, which then fails every open pull request.
	err := deviceInstall([]string{"--key", "enrol-once", "--url", origin})
	if err == nil || !strings.Contains(err.Error(), "download failed") {
		t.Fatalf("the flow was expected to stop at the download the stub does not serve; it returned %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Activated.") {
		t.Fatalf("the enrolment key was not activated, so nothing below is about a device key:\n%s", out.String())
	}
	return out.String()
}

// agentAuthToken is what the agent would authenticate with: the auth_token
// field of ~/.lyntway/agent/agent.json, the file and field
// server/cmd/lyntway-agent reads (agentConfig.AuthToken, configPath).
func agentAuthToken(t *testing.T, home string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(home, ".lyntway", "agent", "agent.json"))
	if err != nil {
		t.Fatalf("the agent has no config to read its key from: %v", err)
	}
	var cfg struct {
		AuthToken string `json:"auth_token"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.AuthToken
}

// A device key is scoped by the service to the routes an agent reports on;
// everything else answers 403 device_key_scope. `lyntway device --key` used to
// write the key it was issued over the CLI's own sign-in, so the command that
// enrolled a laptop also signed its owner out of plan, keys and setup, and
// said nothing. The account's key must come through untouched — to the byte,
// because the same file carries the signing key's path and the audience
// answer, and a rewrite that keeps the key can still drop those.
func TestEnrollingADeviceLeavesTheCLIsOwnSignInAlone(t *testing.T) {
	const deviceKey = "lw_device_key_issued_at_enrolment_0001"
	home, origin := enrolAgainstAStub(t, deviceKey)

	account := []byte(`{
  "origin": "https://console.example.com",
  "key": "lw_account_key_from_login_0001",
  "key_id": "key_abc123",
  "signing_key": "/somewhere/signing.key",
  "audience": "organisation"
}`)
	cfgPath := filepath.Join(home, ".lyntway", "config.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, account, 0o600); err != nil {
		t.Fatal(err)
	}

	printed := runEnrol(t, origin)

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, account) {
		t.Errorf("enrolling the device rewrote the CLI's sign-in.\nbefore:\n%s\nafter:\n%s", account, after)
	}
	if bytes.Contains(after, []byte(deviceKey)) {
		t.Error("the device key is in the CLI's config; every other command on this machine now answers 403 device_key_scope")
	}
	// Somebody who is signed in has nothing to do, so nothing is asked of them.
	if strings.Contains(printed, "lyntway login") {
		t.Errorf("a signed-in machine was told to run `lyntway login`:\n%s", printed)
	}

	// And the key does reach the one place the agent reads it from.
	if err := writeAgentConfig(origin, deviceKey, "test-host"); err != nil {
		t.Fatal(err)
	}
	if got := agentAuthToken(t, home); got != deviceKey {
		t.Errorf("agent.json auth_token = %q, want the device key", got)
	}
}

// With no sign-in there is nothing to preserve, and the tempting repair is to
// save the device key after all so that the machine "is signed in". It would
// be signed in with a key that is refused by every command a person runs next.
// The CLI stays signed out and says which command changes that.
func TestEnrollingADeviceDoesNotSignTheCLIInWithTheDeviceKey(t *testing.T) {
	const deviceKey = "lw_device_key_issued_at_enrolment_0002"
	home, origin := enrolAgainstAStub(t, deviceKey)

	printed := runEnrol(t, origin)

	cfgPath := filepath.Join(home, ".lyntway", "config.json")
	if body, err := os.ReadFile(cfgPath); err == nil {
		if bytes.Contains(body, []byte(deviceKey)) {
			t.Errorf("the device key was saved as the CLI's credential:\n%s", body)
		}
		var c config
		if json.Unmarshal(body, &c) == nil && c.Key != "" {
			t.Errorf("the CLI was signed in by an enrolment, with key %q", c.Key)
		}
	}
	if c, err := loadConfig(); err == nil && c.Key != "" {
		t.Errorf("loadConfig reports a sign-in (%q) on a machine nobody signed in on", c.Key)
	}
	if !strings.Contains(printed, "run `lyntway login`") {
		t.Errorf("the CLI was left signed out without saying how to sign in:\n%s", printed)
	}

	if err := writeAgentConfig(origin, deviceKey, "test-host"); err != nil {
		t.Fatal(err)
	}
	if got := agentAuthToken(t, home); got != deviceKey {
		t.Errorf("agent.json auth_token = %q, want the device key", got)
	}
}
