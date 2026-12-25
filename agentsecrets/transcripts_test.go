package agentsecrets

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The transcript stores that were missing until December 2026. Each case
// plants a key where that tool really writes its conversation, on each
// platform, and requires a finding at that exact path: a store this table
// does not name is not "clean", it is unread, and the report cannot tell
// the difference.
func TestTheMainTranscriptStoresAreRead(t *testing.T) {
	secret := fakeAnthropic()
	line := `{"role":"tool","content":"export ANTHROPIC_API_KEY=` + secret + `"}`

	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			home := t.TempDir()
			appData := filepath.Join(home, "AppData", "Roaming")
			// Where a VS Code build keeps its user directory, written out
			// per platform rather than by calling appSupport, so a mistake
			// there cannot agree with itself here.
			user := func(build string) string {
				switch goos {
				case "darwin":
					return filepath.Join(home, "Library", "Application Support", build, "User")
				case "windows":
					return filepath.Join(appData, build, "User")
				default:
					return filepath.Join(home, ".config", build, "User")
				}
			}

			want := map[string]string{ // path → tool
				filepath.Join(home, ".codex", "sessions", "2026", "12", "25", "rollout-2026-12-25T10-00-00-0001.jsonl"):                           "Codex",
				filepath.Join(home, ".codex", "archived_sessions", "rollout-2026-11-01T09-00-00-0002.jsonl"):                                      "Codex",
				filepath.Join(user("Code"), "globalStorage", "saoudrizwan.claude-dev", "tasks", "1735120000000", "api_conversation_history.json"): "Cline",
				filepath.Join(user("Cursor"), "globalStorage", "saoudrizwan.claude-dev", "tasks", "1735120000001", "ui_messages.json"):            "Cline",
				filepath.Join(user("VSCodium"), "globalStorage", "rooveterinaryinc.roo-cline", "tasks", "abc", "api_conversation_history.json"):   "Roo Code",
				filepath.Join(user("Windsurf"), "globalStorage", "rooveterinaryinc.roo-cline", "tasks", "def", "ui_messages.json"):                "Roo Code",
				filepath.Join(home, ".continue", "sessions", "7f1c.json"):                                                                         "Continue",
				filepath.Join(home, ".continue", "config.yaml"):                                                                                   "Continue",
				filepath.Join(home, ".local", "share", "opencode", "storage", "part", "ses_01", "prt_01.json"):                                    "opencode",
				filepath.Join(user("Code"), "workspaceStorage", "9a8b7c", "chatSessions", "0d1e2f.json"):                                          "GitHub Copilot",
				filepath.Join(user("Code - Insiders"), "globalStorage", "emptyWindowChatSessions", "3c4d.json"):                                   "GitHub Copilot",
			}
			for p := range want {
				write(t, p, line+"\n")
			}
			// Beside them, files the narrowed sources must not claim: a
			// note in Codex's sessions directory that is not a rollout, and
			// the per-workspace database that is not Copilot's chat.
			notMeant := []string{
				filepath.Join(home, ".codex", "sessions", "2026", "12", "25", "notes.txt"),
				filepath.Join(user("Code"), "workspaceStorage", "9a8b7c", "state.vscdb"),
			}
			for _, p := range notMeant {
				write(t, p, line+"\n")
			}

			res := Scan(Sources(Host{GOOS: goos, Home: home, AppData: appData}), DefaultRules())

			got := map[string]string{}
			for _, f := range res.Findings {
				got[f.Path] = f.Tool
			}
			for p, tool := range want {
				if got[p] != tool {
					t.Errorf("%s: found as %q, want a %s finding", strings.TrimPrefix(p, home), got[p], tool)
				}
			}
			for _, p := range notMeant {
				if tool, ok := got[p]; ok {
					t.Errorf("%s was reported as %s, but is not that tool's conversation", strings.TrimPrefix(p, home), tool)
				}
			}
			if !res.Complete() {
				t.Errorf("unread: %+v", res.Unread)
			}
		})
	}
}

// The npm description and the home page say the scanner reads what
// "Claude Code, Codex, Cursor and N others" leave on disk. That number is
// a claim about this table, so it is checked against it: adding a tool
// without changing the sentence, or the sentence without the tool, fails
// here. Counted from Sources alone — the per-project files add VS Code,
// and leaving it out can only understate.
func TestTheToolCountInTheCopyIsTrue(t *testing.T) {
	tools := map[string]bool{}
	for _, s := range Sources(Host{GOOS: "darwin", Home: "/h"}) {
		tools[s.Tool] = true
	}
	for _, named := range []string{"Claude Code", "Codex", "Cursor"} {
		if !tools[named] {
			t.Fatalf("%s is named in the copy and has no source", named)
		}
	}
	words := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}
	others := len(tools) - 3
	if others >= len(words) {
		t.Fatalf("%d others; extend the word list", others)
	}
	var names []string
	for k := range tools {
		names = append(names, k)
	}
	sort.Strings(names)
	sentence := "Claude Code, Codex, Cursor and " + words[others] + " others"
	// Whichever of these the tree has. The public lyntway-tools repository
	// is generated from this one and carries the npm package as npm/ and no
	// website, so a test that demanded the website broke every mirror run;
	// one that skipped the files it could not find would check nothing, so
	// it fails if it finds none.
	checked := 0
	for _, f := range []string{
		filepath.Join("..", "packages", "lyntway-cli", "package.json"),
		filepath.Join("..", "npm", "package.json"),
		filepath.Join("..", "frontend", "src", "app", "page.tsx"),
	} {
		body, err := os.ReadFile(f)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		checked++
		if !strings.Contains(string(body), sentence) {
			t.Errorf("%s does not say %q; the sources name %d tools: %s",
				f, sentence, len(tools), strings.Join(names, ", "))
		}
	}
	if checked == 0 {
		t.Fatal("none of the files that carry the tool count was found, so nothing was checked")
	}
}
