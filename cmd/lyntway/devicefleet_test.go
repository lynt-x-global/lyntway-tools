package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func quietInstall(t *testing.T) *strings.Builder {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	oldReach := agentReachable
	agentReachable = func() bool { return false }
	t.Cleanup(func() { agentReachable = oldReach })
	oldIn, oldOut := stdin, stdout
	var out strings.Builder
	stdin, stdout = strings.NewReader(""), &out
	t.Cleanup(func() { stdin, stdout = oldIn, oldOut })
	return &out
}

// A fleet key enrols machines until revoked; on the command line it is in
// every user's process list for as long as the install runs.
func TestAFleetKeyIsRefusedAsAnArgument(t *testing.T) {
	out := quietInstall(t)
	err := deviceInstall([]string{"--key", "lwfe_secretsecretsecret"})
	if err == nil || !strings.Contains(err.Error(), "LYNTWAY_ENROLL_KEY") {
		t.Fatalf("a fleet key on the command line was accepted: %v", err)
	}
	if strings.Contains(out.String(), "lwfe_secret") {
		t.Fatal("the refusal printed the key")
	}
}

// From the environment it is what activation sends.
func TestAFleetKeyIsReadFromTheEnvironment(t *testing.T) {
	quietInstall(t)
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = body.Token
		http.Error(w, `{"error":{"code":"invalid_token"}}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	t.Setenv("LYNTWAY_ENROLL_KEY", "lwfe_fromtheenvironment")
	if err := deviceInstall([]string{"--url", srv.URL}); err == nil {
		t.Fatal("a refused key installed")
	}
	if got != "lwfe_fromtheenvironment" {
		t.Fatalf("activation sent %q", got)
	}
}
