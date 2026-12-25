package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// A ~/.claude.json shaped the way Claude Code writes it: JSON.stringify
// with two-space indent, arrays one element per line, and a great deal
// that is not servers. Every key outside mcpServers here stands for state
// a person would lose if this tool rewrote the file wholesale.
func claudeJSONFixture(project string) string {
	p, _ := json.Marshal(project)
	return `{
  "numStartups": 412,
  "installMethod": "native",
  "autoUpdates": false,
  "tipsHistory": {
    "new-user-warmup": 7,
    "memory-command": 31
  },
  "oauthAccount": {
    "accountUuid": "00000000-0000-0000-0000-000000000000",
    "emailAddress": "someone@example.invalid"
  },
  "mcpServers": {
    "filesystem": {
      "type": "stdio",
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp"
      ],
      "env": {}
    },
    "hosted": {
      "type": "http",
      "url": "https://example.invalid/mcp"
    }
  },
  "projects": {
    ` + string(p) + `: {
      "allowedTools": [],
      "history": [
        {
          "display": "refactor the parser & keep <tags>",
          "pastedContents": {}
        }
      ],
      "mcpServers": {
        "sqlite": {
          "type": "stdio",
          "command": "uvx",
          "args": [
            "mcp-server-sqlite",
            "--db-path",
            "./dev.db"
          ],
          "env": {}
        }
      },
      "hasTrustDialogAccepted": true
    },
    "/nowhere/else": {
      "allowedTools": [],
      "hasTrustDialogAccepted": false
    }
  },
  "userID": "abc123",
  "firstStartTime": "2026-01-01T00:00:00.000Z"
}
`
}

// tempClaudeHome points the home directory at a temporary one for the length of
// the test, so nothing here can read or write the real ~/.claude.json.
func tempClaudeHome(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("USERPROFILE", h)
	if got := home(); got != h {
		t.Fatalf("home() = %q after setting HOME to %q; refusing to go on", got, h)
	}
	return h
}

// outsideServerMaps blanks every server map's value, leaving the bytes
// that must not change.
func outsideServerMaps(t *testing.T, b []byte) string {
	t.Helper()
	groups, err := mcpServerGroups(b)
	if err != nil {
		t.Fatal(err)
	}
	type span struct{ s, e int }
	var spans []span
	for _, g := range groups {
		s, e, ok, err := jsonValueAt(b, g...)
		if err != nil || !ok {
			t.Fatalf("group %v: ok=%v err=%v", g, ok, err)
		}
		spans = append(spans, span{s, e})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].s > spans[j].s })
	for _, sp := range spans {
		b = spliceJSON(b, sp.s, sp.e, []byte("{}"))
	}
	return string(b)
}

func decodeEntries(t *testing.T, path string) map[string]map[string]any {
	t.Helper()
	entries, err := mcpServerEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, e := range entries {
		var v map[string]any
		if err := json.Unmarshal(e.Raw, &v); err != nil {
			t.Fatal(err)
		}
		out[e.Label()] = v
	}
	return out
}

// The defect: claudeCodeConfig named ~/.claude/settings.json, where Claude
// Code keeps hooks and no servers, so init routed nothing and status said
// "0 of 0" on a machine full of servers.
func TestClaudeCodeServersAreReadFromHomeDotClaudeJSON(t *testing.T) {
	h := tempClaudeHome(t)
	want := filepath.Join(h, ".claude.json")
	if got := claudeCodeConfig(); got != want {
		t.Fatalf("claudeCodeConfig() = %q, want %q", got, want)
	}
	if err := os.WriteFile(want, []byte(claudeJSONFixture(filepath.Join(h, "proj"))), 0o600); err != nil {
		t.Fatal(err)
	}
	var tgt target
	for _, x := range scan() {
		if x.Name == "Claude Code" {
			tgt = x
		}
	}
	if tgt.Path != want || !tgt.Found {
		t.Fatalf("scan() Claude Code = %+v, want found at %s", tgt, want)
	}
	line := statusLineFor(tgt, config{}, func(string) string { return "" })
	if !strings.Contains(line, "0 of 3 tools routed") {
		t.Errorf("status before init:\n%s\nwant 0 of 3 (two user servers, one project server)", line)
	}
}

// Wrapping ~/.claude.json changes the server entries and nothing else:
// not a key order, not an indent, not the HTML characters in a prompt in
// the project history. The project's own servers are wrapped too.
func TestWrappingClaudeJSONLeavesEverythingElseByteForByte(t *testing.T) {
	h := tempClaudeHome(t)
	path := claudeCodeConfig()
	original := []byte(claudeJSONFixture(filepath.Join(h, "proj")))
	if err := os.WriteFile(path, original, 0o640); err != nil {
		t.Fatal(err)
	}
	before := decodeEntries(t, path)

	changed, saved, err := wrapMCP(path)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(changed)
	if want := []string{"filesystem", "lyntway (tool server)", "sqlite (proj)"}; !reflect.DeepEqual(changed, want) {
		t.Errorf("changed = %v, want %v", changed, want)
	}
	if saved == "" {
		t.Error("no backup was left")
	}

	after, _ := os.ReadFile(path)
	if outsideServerMaps(t, after) != outsideServerMaps(t, original) {
		t.Errorf("bytes outside the server maps changed:\n%s", after)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want the original 0640", info.Mode().Perm())
	}

	got := decodeEntries(t, path)
	for _, name := range []string{"filesystem", "sqlite (proj)"} {
		e := got[name]
		if !strings.Contains(e["command"].(string), "lyntway-mcp") {
			t.Errorf("%s not wrapped: %v", name, e)
		}
		if e["type"] != "stdio" {
			t.Errorf("%s lost its type field: %v", name, e)
		}
		// -chain <server name> -- <original command> <its args>: each
		// server on its own receipt chain, named as the person named it.
		args, _ := e["args"].([]any)
		server := strings.TrimSuffix(name, " (proj)")
		if len(args) < 4 || args[0] != "-chain" || args[1] != server || args[2] != "--" || args[3] != before[name]["command"] {
			t.Errorf("%s does not carry -chain %s and its original command after --: %v", name, server, args)
		}
	}
	if !reflect.DeepEqual(got["hosted"], before["hosted"]) {
		t.Errorf("a remote server was touched: %v", got["hosted"])
	}
}

// Undo takes the shim out of the entries and does not restore the backup,
// because Claude Code rewrites this file constantly and a restore would
// discard everything it saved since init.
func TestUndoingClaudeJSONKeepsWhatClaudeCodeWroteSince(t *testing.T) {
	h := tempClaudeHome(t)
	path := claudeCodeConfig()
	original := []byte(claudeJSONFixture(filepath.Join(h, "proj")))
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before := decodeEntries(t, path)
	if _, _, err := wrapMCP(path); err != nil {
		t.Fatal(err)
	}

	// Claude Code runs and saves.
	wrapped, _ := os.ReadFile(path)
	later := strings.Replace(string(wrapped), `"numStartups": 412`, `"numStartups": 413`, 1)
	if later == string(wrapped) {
		t.Fatal("fixture edit matched nothing")
	}
	if err := os.WriteFile(path, []byte(later), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := unwrapMCP(path); err != nil {
		t.Fatal(err)
	}
	if _, err := removeLyntwayMCPEntry(path); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), `"numStartups": 413`) {
		t.Error("undo discarded what Claude Code saved after init")
	}
	if got := decodeEntries(t, path); !reflect.DeepEqual(got, before) {
		t.Errorf("servers after undo differ from before init:\n got %v\nwant %v", got, before)
	}
	want := strings.Replace(outsideServerMaps(t, original), `"numStartups": 412`, `"numStartups": 413`, 1)
	if outsideServerMaps(t, body) != want {
		t.Errorf("undo changed bytes outside the server maps:\n%s", body)
	}
}

// A project's .mcp.json is shared through its repository and is never
// written; its servers are reported as not routed, and keep the tick off.
func TestAProjectMCPJSONIsReportedNotWrapped(t *testing.T) {
	h := tempClaudeHome(t)
	proj := filepath.Join(h, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	shared := []byte(`{"mcpServers":{"team-db":{"command":"node","args":["db.js"]}}}`)
	if err := os.WriteFile(filepath.Join(proj, ".mcp.json"), shared, 0o644); err != nil {
		t.Fatal(err)
	}
	path := claudeCodeConfig()
	if err := os.WriteFile(path, []byte(claudeJSONFixture(proj)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrapMCP(path); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(filepath.Join(proj, ".mcp.json")); string(body) != string(shared) {
		t.Errorf("a checked-in .mcp.json was rewritten:\n%s", body)
	}
	line := statusLineFor(target{Name: "Claude Code", Path: path, Kind: kindMCP, Found: true}, config{}, func(string) string { return "" })
	if !strings.Contains(line, "2 of 4 tools routed") {
		t.Errorf("status:\n%s\nwant 2 of 4: the remote server and the .mcp.json one count and are not routed", line)
	}
	if !strings.Contains(line, "not routed: team-db (proj)") {
		t.Errorf("status does not name the server left in .mcp.json:\n%s", line)
	}
	if strings.Contains(line, "✓") {
		t.Errorf("status ticks a Claude Code with an unrouted server:\n%s", line)
	}
}

// A dotfiles manager links ~/.claude.json into a repository; the link has
// to survive, pointing at the edited file.
func TestASymlinkedClaudeJSONStaysALink(t *testing.T) {
	h := tempClaudeHome(t)
	real := filepath.Join(h, "dotfiles", "claude.json")
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte(claudeJSONFixture(filepath.Join(h, "proj"))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, claudeCodeConfig()); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, _, err := wrapMCP(claudeCodeConfig()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(claudeCodeConfig())
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file: %v %v", info.Mode(), err)
	}
	if body, _ := os.ReadFile(real); !strings.Contains(string(body), "lyntway-mcp") {
		t.Error("the file behind the link was not edited")
	}
}

// When the file changes between read and replace, the stale edit is not
// written over it.
func TestAFileChangedUnderneathIsNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"a": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := replaceFileAtomically(path, []byte(`{"a": 1}`), []byte(`{"a": 3}`))
	if err != errChangedUnderneath {
		t.Fatalf("err = %v, want errChangedUnderneath", err)
	}
	if body, _ := os.ReadFile(path); string(body) != `{"a": 2}` {
		t.Errorf("file = %s, want the newer content kept", body)
	}
}

// The splice primitives, on the shapes that broke hand-written JSON
// editors elsewhere: escaped quotes and braces inside strings, an empty
// object, and deleting the first and the only member.
func TestTheSpliceReadsStringsAndEdgesCorrectly(t *testing.T) {
	doc := []byte(`{"x": "a \"}\" b", "mcpServers": {"one": {"command": "c"}}, "y": [1, {"z": "}"}]}`)
	s, e, ok, err := jsonValueAt(doc, "mcpServers", "one", "command")
	if err != nil || !ok || string(doc[s:e]) != `"c"` {
		t.Fatalf("value = %q ok=%v err=%v", doc[s:e], ok, err)
	}
	start, _, _, _ := jsonValueAt(doc, "mcpServers")
	out, changed, err := deleteJSONMember(doc, start, "one")
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if want := `{"x": "a \"}\" b", "mcpServers": {}, "y": [1, {"z": "}"}]}`; string(out) != want {
		t.Errorf("delete only member:\n got %s\nwant %s", out, want)
	}
	added, err := setJSONMember(out, start, "two", []byte(`{}`))
	if err != nil || !json.Valid(added) {
		t.Fatalf("%s %v", added, err)
	}
	two, err := setJSONMember(added, start, "three", []byte(`1`))
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := deleteJSONMember(two, start, "two")
	if err != nil || !json.Valid(first) || strings.Contains(string(first), "two") {
		t.Errorf("delete first member: %s %v", first, err)
	}
}
