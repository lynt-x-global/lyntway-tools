package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The input each editor documents, field for field, so a contract read
// wrong fails here rather than on somebody's machine.
//
// Codex CLI: https://learn.chatgpt.com/docs/hooks — common fields plus
// "prompt", the "User prompt that's about to be sent".
// Gemini CLI: https://geminicli.com/docs/hooks/reference/ — common fields
// plus "prompt", "The original text submitted by the user."
var documentedPromptInputs = map[string]func(prompt string) string{
	"codex": func(prompt string) string {
		b, _ := json.Marshal(map[string]any{
			"session_id": "s1", "transcript_path": "/tmp/t.jsonl", "cwd": "/tmp/x",
			"hook_event_name": "UserPromptSubmit", "model": "gpt-5-codex",
			"permission_mode": "default", "turn_id": "t1", "prompt": prompt,
		})
		return string(b)
	},
	"gemini": func(prompt string) string {
		b, _ := json.Marshal(map[string]any{
			"session_id": "s1", "transcript_path": "/tmp/t.json", "cwd": "/tmp/x",
			"hook_event_name": "BeforeAgent", "timestamp": "2026-12-25T10:00:00Z", "prompt": prompt,
		})
		return string(b)
	},
}

// Both documented exit 2 with the reason on stderr as the block, and exit 0
// with nothing on stdout as success. Nothing may go to stdout on a block:
// Gemini parses stdout as JSON, and Codex adds plain stdout to the model's
// context — which is exactly where a refusal message must not end up.
func TestCodexAndGeminiAreAnsweredInTheirDocumentedContract(t *testing.T) {
	for flag, input := range documentedPromptInputs {
		t.Run(flag, func(t *testing.T) {
			code := -1
			prev := exit
			exit = func(c int) { code = c }
			defer func() { exit = prev }()

			out := capture(t, input("deploy with "+tOpenAI), func() {
				if err := hookPromptCommand([]string{"--" + flag}); err != nil {
					t.Fatal(err)
				}
			})
			if code != 2 || out != "" {
				t.Errorf("a key: exit %d, stdout %q; want exit 2 and nothing on stdout", code, out)
			}

			code = -1
			out = capture(t, input("fix the failing test"), func() {
				if err := hookPromptCommand([]string{"--" + flag}); err != nil {
					t.Fatal(err)
				}
			})
			if code != -1 || out != "" {
				t.Errorf("a clean prompt: exit %d, stdout %q; want exit 0 and silence", code, out)
			}
		})
	}
}

// Install writes the documented registration shape into the documented
// file, keeps what was there, and uninstall and undo take only ours.
func TestCodexAndGeminiHooksInstallWhereEachToolReadsThem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "")

	cases := []struct {
		h        promptHook
		event    string
		timeout  int
		path     string
		original string
	}{
		{codexHook, "UserPromptSubmit", 10, filepath.Join(home, ".codex", "hooks.json"),
			`{"description":"mine","hooks":{"Stop":[{"hooks":[{"type":"command","command":"notify.sh"}]}]}}`},
		{geminiHook, "BeforeAgent", 10000, filepath.Join(home, ".gemini", "settings.json"),
			`{"theme":"Default","hooksConfig":{"enabled":true},"hooks":{"BeforeAgent":[{"hooks":[{"type":"command","command":"theirs.sh"}]}]}}`},
	}
	for _, c := range cases {
		if got := c.h.file(); got != c.path {
			t.Fatalf("%s hooks file is %s, want %s", c.h.Name, got, c.path)
		}
		if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.path, []byte(c.original), 0o600); err != nil {
			t.Fatal(err)
		}
		out := capture(t, "", func() {
			if err := hookInstall([]string{"--" + c.h.Flag, "--yes"}); err != nil {
				t.Fatal(err)
			}
		})
		if c.h.AfterInstall != "" && !strings.Contains(out, c.h.AfterInstall) {
			t.Errorf("%s: the install did not say what is still needed:\n%s", c.h.Name, out)
		}

		body, _ := os.ReadFile(c.path)
		var doc struct {
			Hooks map[string][]struct {
				Matcher *string `json:"matcher"`
				Hooks   []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("%s: %s (%v)", c.h.Name, body, err)
		}
		var ours int
		for _, g := range doc.Hooks[c.event] {
			for _, e := range g.Hooks {
				if isOurHook(e.Command) {
					ours++
					if e.Type != "command" || e.Timeout != c.timeout || !strings.HasSuffix(e.Command, " hook prompt --"+c.h.Flag) {
						t.Errorf("%s entry: %+v", c.h.Name, e)
					}
				}
			}
		}
		if ours != 1 {
			t.Errorf("%s: %d entries of ours under %s, want 1: %s", c.h.Name, ours, c.event, body)
		}
		for _, keep := range []string{"notify.sh", "theirs.sh", "hooksConfig", "mine"} {
			if strings.Contains(c.original, keep) && !strings.Contains(string(body), keep) {
				t.Errorf("%s: %q was lost", c.h.Name, keep)
			}
		}
	}

	// undo takes every editor's entry and nothing else.
	out := capture(t, "", func() {
		if n := removeHooksEverywhere(); n != len(cases) {
			t.Errorf("undo removed %d hooks, want %d", n, len(cases))
		}
	})
	_ = out
	for _, c := range cases {
		body, _ := os.ReadFile(c.path)
		if strings.Contains(string(body), " hook prompt") {
			t.Errorf("%s: our entry survived undo: %s", c.h.Name, body)
		}
		for _, keep := range []string{"notify.sh", "theirs.sh", "hooksConfig"} {
			if strings.Contains(c.original, keep) && !strings.Contains(string(body), keep) {
				t.Errorf("%s: undo took %q", c.h.Name, keep)
			}
		}
	}
}

// Codex reads CODEX_HOME, so the hook goes there; one written to ~/.codex
// while Codex reads elsewhere is installed nowhere.
func TestTheCodexHookFollowsCodexHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CODEX_HOME", dir)
	if got, want := codexHooksFile(), filepath.Join(dir, "hooks.json"); got != want {
		t.Errorf("codex hooks file %s, want %s", got, want)
	}
}

// One editor at a time: two flags would leave which file was written to
// chance.
func TestHookInstallRefusesTwoEditorsAtOnce(t *testing.T) {
	if err := hookInstall([]string{"--codex", "--gemini", "--yes"}); err == nil {
		t.Error("two editors were accepted")
	}
}
