package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// lyntwayOnPath makes guard --install believe lyntway is installed, so a
// test of what it writes does not depend on the machine running it.
func lyntwayOnPath(t *testing.T) {
	t.Helper()
	prev := guardLookPath
	guardLookPath = func(string) (string, error) { return "/usr/local/bin/lyntway", nil }
	t.Cleanup(func() { guardLookPath = prev })
}

// quietUndo captures what undo prints and keeps it away from the system
// commands that remove autostart entries, which a test must never run.
func quietUndo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevAuto, prevAgent := stdout, removeAutoStartFn, offAgentPresent
	stdout = &buf
	removeAutoStartFn = func() {}
	offAgentPresent = func() bool { return false }
	t.Cleanup(func() { stdout, removeAutoStartFn, offAgentPresent = prevOut, prevAuto, prevAgent })
	return &buf
}

func freshHome(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("USERPROFILE", h)
	t.Setenv("SHELL", "/bin/zsh")
	return h
}

const guardOnlyProfile = "export EDITOR=vim\n\n" + guardAliasOpen + "\n" +
	"claude() {\n  if command -v lyntway >/dev/null 2>&1; then\n    lyntway guard -- claude \"$@\"\n" +
	"  else\n    command claude \"$@\"\n  fi\n}\n" + guardAliasClose + "\nalias gs='git status'\n"

// Somebody who ran `guard --install` and never `init` has a profile with
// only the guard block in it. undo skipped any profile without the init
// marker, so the functions stayed — while the block's own comment, the
// help and the homepage all said undo removes them.
func TestUndoRemovesAGuardOnlyBlock(t *testing.T) {
	h := freshHome(t)
	out := quietUndo(t)
	profile := filepath.Join(h, ".zshrc")
	if err := os.WriteFile(profile, []byte(guardOnlyProfile), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := undo(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(profile)
	if strings.Contains(string(got), guardAliasOpen) || strings.Contains(string(got), "claude()") {
		t.Fatalf("the guard functions survived undo:\n%s\n--- undo said:\n%s", got, out)
	}
	if want := "export EDITOR=vim\nalias gs='git status'\n"; string(got) != want {
		t.Errorf("the person's own lines did not come back exactly:\nwant %q\ngot  %q", want, got)
	}
	if !strings.Contains(out.String(), "✓ "+profile) {
		t.Errorf("undo changed the profile without saying so:\n%s", out)
	}
}

// off is undo and more, so it must take the guard-only block too.
func TestOffRemovesAGuardOnlyBlock(t *testing.T) {
	h := freshHome(t)
	quietUndo(t)
	profile := filepath.Join(h, ".zshrc")
	if err := os.WriteFile(profile, []byte(guardOnlyProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := offCommand(nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(profile); strings.Contains(string(got), guardAliasOpen) {
		t.Fatalf("the guard functions survived off:\n%s", got)
	}
}

// Nothing was installed, so nothing may be reported as put back. undo
// ticked "PATH — removed ~/.lyntway/bin" on every macOS and Linux run,
// where there is no user PATH to edit, so an empty machine reported one
// change and "Nothing to put back" was unreachable.
func TestUndoOnAnUntouchedMachineClaimsNothing(t *testing.T) {
	freshHome(t)
	out := quietUndo(t)
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "✓") {
		t.Errorf("undo ticked a change on a machine it never touched:\n%s", out)
	}
	if !strings.Contains(out.String(), "Nothing to put back") {
		t.Errorf("undo did not say there was nothing to put back:\n%s", out)
	}
}

// Asking undo what it does must not do it, and neither may a stray word.
func TestUndoHelpPrintsHelpAndChangesNothing(t *testing.T) {
	h := freshHome(t)
	out := quietUndo(t)
	profile := filepath.Join(h, ".zshrc")
	if err := os.WriteFile(profile, []byte(guardOnlyProfile), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"--force", "--help"}} {
		out.Reset()
		if err := undoCommand(args); err != nil {
			t.Errorf("undo %v: %v", args, err)
		}
		if !strings.Contains(out.String(), "Usage:") || !strings.Contains(out.String(), "lyntway off") {
			t.Errorf("undo %v printed no usage, or none naming the way to remove the rest:\n%s", args, out)
		}
		if strings.Contains(out.String(), "Putting things back") {
			t.Errorf("undo %v ran the undo", args)
		}
	}
	for _, args := range [][]string{{"now"}, {"--yes"}} {
		if err := undoCommand(args); err == nil {
			t.Errorf("undo %v was accepted; an argument undo does not know must be refused", args)
		}
	}
	if got, _ := os.ReadFile(profile); string(got) != guardOnlyProfile {
		t.Fatalf("asking undo for help changed the profile:\n%s", got)
	}
}

func TestStatusHelpPrintsHelp(t *testing.T) {
	freshHome(t)
	out := quietUndo(t)
	if err := statusCommand([]string{"--help"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lyntway status") || !strings.Contains(out.String(), "Usage:") {
		t.Errorf("status --help printed no usage:\n%s", out)
	}
	if err := statusCommand([]string{"everything"}); err == nil {
		t.Error("status accepted an argument it does not take")
	}
}

// off said "remove everything" and left the sign-in, the API key in it,
// and the request-signing private key on disk. It now takes them, keeps
// the receipts, and says what is still here and how each goes.
func TestOffTakesTheSignInAndSigningKeysAndSaysWhatIsLeft(t *testing.T) {
	h := freshHome(t)
	out := quietUndo(t)
	dir := filepath.Join(h, ".lyntway")
	for _, d := range []string{"keys", "receipts"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"config.json":          `{"origin":"https://lyntway.example","key":"placeholder-not-a-key"}`,
		"keys/key_test.pem":    "placeholder",
		"receipts/keys.json":   "{}",
		"receipts/proxy.jsonl": "{}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := offCommand(nil); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"config.json", "keys"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); err == nil {
			t.Errorf("~/.lyntway/%s is still there after off", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "receipts", "proxy.jsonl")); err != nil {
		t.Error("off deleted the receipts without --receipts; they are evidence")
	}
	said := out.String()
	for _, want := range []string{
		"sign-in removed",
		"request-signing key",
		"The program itself.",
		"stays valid until you revoke it: https://lyntway.example/api-keys",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("off did not say %q:\n%s", want, said)
		}
	}
}

func TestBinaryRemovalNamesTheInstallMethod(t *testing.T) {
	home := "/Users/someone"
	for exe, want := range map[string]string{
		"/opt/homebrew/Cellar/lyntway/0.15.0/bin/lyntway":                       "brew uninstall lyntway",
		"/home/linuxbrew/.linuxbrew/Cellar/lyntway/0.15.0/bin/lyntway":          "brew uninstall lyntway",
		"/usr/local/lib/node_modules/lyntway/node_modules/@lyntway/cli/lyntway": "npm rm -g lyntway",
		"/Users/someone/.npm/_npx/abc123/node_modules/lyntway/bin/lyntway":      "nothing is installed",
		"/Users/someone/.lyntway/bin/lyntway":                                   "rm -r ~/.lyntway",
		"/usr/local/bin/lyntway":                                                "delete that file",
		"":                                                                      "brew uninstall lyntway, npm rm -g lyntway",
	} {
		if got := binaryRemoval(exe, home); !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want it to contain %q", exe, got, want)
		}
	}
}

// Under npx the homepage's own sequence wrote the guard functions, said
// the tools now ran governed, and every one fell through to the bare tool
// because `lyntway` was not on PATH.
func TestGuardInstallRefusesWhenLyntwayIsNotOnPath(t *testing.T) {
	h := freshHome(t)
	prev := guardLookPath
	guardLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { guardLookPath = prev })

	profile := filepath.Join(h, ".zshrc")
	if err := os.WriteFile(profile, []byte("export A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := installGuardAlias(&out); err == nil {
		t.Error("guard --install succeeded with lyntway off PATH")
	}
	if got, _ := os.ReadFile(profile); string(got) != "export A=1\n" {
		t.Errorf("the profile was written anyway:\n%s", got)
	}
	if !strings.Contains(out.String(), "brew install lynt-x-global/lyntway/lyntway") {
		t.Errorf("the refusal did not give the install line:\n%s", out.String())
	}
}

// Every command, asked for --help, prints something and changes nothing
// in the home directory. Run against the built binary, because the bug
// this guards — undo ignoring its arguments — lived in main's dispatch,
// which no unit test of a command function passes through.
func TestEveryCommandsHelpActsOnNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "lyntway")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("building the CLI: %v\n%s", err, out)
	}

	var usage bytes.Buffer
	usageTo(&usage)
	seen := map[string]bool{}
	var commands []string
	for _, line := range strings.Split(usage.String(), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "lyntway" || f[1][0] < 'a' || f[1][0] > 'z' || seen[f[1]] {
			continue
		}
		seen[f[1]] = true
		commands = append(commands, f[1])
	}
	sort.Strings(commands)
	if len(commands) < 20 {
		t.Fatalf("read only %d commands from the usage; the parse is wrong: %v", len(commands), commands)
	}

	// The subcommands that change a machine, each of which has its own
	// argument handling and so its own chance to ignore --help.
	commands = append(commands, "keys migrate", "keys sign", "hook install", "hook uninstall",
		"agent install", "agent uninstall", "device uninstall", "device stop", "device start",
		"device restart", "connect --undo", "guard --install", "guard --uninstall")

	for _, cmd := range commands {
		for _, flag := range []string{"--help", "-h"} {
			home := t.TempDir()
			profile := filepath.Join(home, ".zshrc")
			if err := os.WriteFile(profile, []byte(guardOnlyProfile), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, home)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			c := exec.CommandContext(ctx, bin, append(strings.Fields(cmd), flag)...)
			c.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "SHELL=/bin/zsh",
				"PATH=/usr/bin:/bin", "LYNTWAY_URL=http://127.0.0.1:9", "NO_COLOR=1"}
			c.Stdin = strings.NewReader("")
			out, err := c.CombinedOutput()
			timedOut := ctx.Err() != nil
			cancel()

			if timedOut {
				t.Errorf("`lyntway %s %s` did not return: it is running, not printing help", cmd, flag)
				continue
			}
			if err != nil && cmd != "version" {
				t.Errorf("`lyntway %s %s` exited with %v:\n%s", cmd, flag, err, out)
			}
			if len(bytes.TrimSpace(out)) == 0 {
				t.Errorf("`lyntway %s %s` printed nothing", cmd, flag)
			}
			if after := snapshot(t, home); after != before {
				t.Errorf("`lyntway %s %s` changed the home directory:\nbefore:\n%s\nafter:\n%s", cmd, flag, before, after)
			}
		}
	}
}

// snapshot lists every file under dir with its contents, so any write
// shows as a difference.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if info.IsDir() {
			b.WriteString(rel + "/\n")
			return nil
		}
		body, _ := os.ReadFile(p)
		b.WriteString(rel + " " + string(body) + "\n")
		return nil
	})
	return b.String()
}
