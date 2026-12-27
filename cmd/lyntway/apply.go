package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Changing somebody's machine, reversibly.
//
// This edits files a developer depends on to work. That earns a standard
// higher than "it worked on mine": nothing is written without a backup
// beside it, every change is fenced by markers so it can be found again,
// and `lyntway undo` puts everything back. A tool that can break your
// editor and cannot unbreak it is not one anybody should run.
//
// Nothing is written at all until the person has seen the list and said
// yes. A tool that reconfigures a machine on launch is a tool people
// uninstall.

const (
	markerStart = "# >>> lyntway >>>"
	markerEnd   = "# <<< lyntway <<<"
)

// backup copies a file beside itself before it is changed.
//
// Named with the time rather than overwritten, so running init twice does
// not destroy the original state the first run preserved.
func backup(path string) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	dest := fmt.Sprintf("%s.lyntway-backup-%s", path, time.Now().UTC().Format("20060102-150405"))
	if err := os.WriteFile(dest, body, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}

// writeEnv adds the environment variables to a shell profile.
//
// Two variables per provider, not one. The base URL sends the SDK to the
// gateway; the credential is what lets it in. The gateway authenticates
// our key and forwards the provider's, and an SDK has one field for both,
// so setting the base URL alone sends the customer's own provider key as
// the bearer and every call is refused. That is what this did for a while,
// while `status` reported the shell routed.
//
// The provider's key is not something this command knows, so the pairing
// is done by the shell at start-up from whatever the profile already sets.
// A key set later, or in a .env file the application reads itself, is not
// reached, which is why `status` checks the live environment rather than
// this file.
//
// The signing lines are written only when `keys sign` has run: an absent
// LYNTWAY_SIGNING_KEY is how an SDK knows not to sign, and a line pointing
// at a file that does not exist would turn every request into an error.
func writeEnv(path string, c config) (string, error) {
	origin, key := c.Origin, c.Key
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}

	var saved string
	if len(existing) > 0 {
		if saved, err = backup(path); err != nil {
			return "", err
		}
	}

	// Any previous block is removed rather than appended to, so running
	// this twice does not leave two blocks disagreeing about the base URL.
	body := removeBlock(string(existing))

	// PowerShell shares the `#` comment with the Bourne family and nothing
	// else: no `export`, and variables live under the env: drive. Keyed on
	// the file's own suffix, like fish below, so the syntax follows the
	// profile being written rather than the machine writing it.
	// ANTHROPIC_BASE_URL is deliberately absent. Claude Code reads it
	// and routes its own API calls through the gateway, where the default
	// policy blocks the secrets that appear in any conversation. The
	// result is a 403 on every prompt after a restart. Anthropic SDK
	// traffic is routed per-app: `lyntway guard`, the .env migration, or
	// a manual ANTHROPIC_BASE_URL in the application's own environment.
	var lines []string
	if isPowerShell(path) {
		lines = []string{
			markerStart,
			"# Added by `lyntway init`. Remove with `lyntway undo`.",
			"# Your AI traffic is routed through Lyntway so it can be recorded.",
			`$env:PATH = "$HOME\.lyntway\bin;$env:PATH"`,
			fmt.Sprintf(`$env:OPENAI_BASE_URL = %q`, origin+"/gw/openai/v1"),
			fmt.Sprintf(`$env:LYNTWAY_KEY = %q`, key),
			"# The gateway authenticates the Lyntway key and forwards yours. OpenAI's",
			"# SDK has one field for both, so they are joined with a tilde — only when",
			"# your own key is set, and only once, so a profile read twice is not",
			"# paired twice.",
		}
	} else {
		lines = []string{
			markerStart,
			"# Added by `lyntway init`. Remove with `lyntway undo`.",
			"# Your AI traffic is routed through Lyntway so it can be recorded.",
			`export PATH="$HOME/.lyntway/bin:$PATH"`,
			fmt.Sprintf("export OPENAI_BASE_URL=%q", origin+"/gw/openai/v1"),
			fmt.Sprintf("export LYNTWAY_KEY=%q", key),
			"# The gateway authenticates the Lyntway key and forwards yours. OpenAI's",
			"# SDK has one field for both, so they are joined with a tilde — only when",
			"# your own key is set, and only once, so a profile read twice is not",
			"# paired twice.",
		}
	}
	lines = append(lines, pairingLines(path)...)
	if c.SigningKey != "" {
		lines = append(lines, "# Requests are signed with this key, so the receipt records who sent them.")
		if isPowerShell(path) {
			lines = append(lines,
				fmt.Sprintf(`$env:LYNTWAY_SIGNING_KEY = %q`, c.SigningKey),
				fmt.Sprintf(`$env:LYNTWAY_KEY_ID = %q`, c.KeyID))
		} else {
			lines = append(lines,
				fmt.Sprintf("export LYNTWAY_SIGNING_KEY=%q", c.SigningKey),
				fmt.Sprintf("export LYNTWAY_KEY_ID=%q", c.KeyID))
		}
	}
	lines = append(lines, markerEnd, "")
	block := strings.Join(lines, "\n")

	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	// The directory may not exist. On Windows the PowerShell profile lives
	// under Documents\WindowsPowerShell, which is absent until something
	// writes a profile, so a fresh machine would fail here with a bare
	// "no such file or directory" naming a path nobody chose.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body+block), 0o600); err != nil {
		return "", err
	}
	return saved, nil
}

// pairingLines are the shell-specific half of the block.
//
// fish shares neither `case` nor `[` with the Bourne family, so its lines
// are written in its own syntax. `export` itself is fine: fish ships it as
// a compatibility function, which is why the base URLs above need no
// special case.
func pairingLines(profile string) []string {
	if isPowerShell(profile) {
		return []string{
			`if ($env:OPENAI_API_KEY -and $env:OPENAI_API_KEY -notlike "*~*") { $env:OPENAI_API_KEY = "$env:LYNTWAY_KEY~$env:OPENAI_API_KEY" }`,
		}
	}
	if strings.HasSuffix(profile, ".fish") {
		return []string{
			`if set -q OPENAI_API_KEY; and not string match -q '*~*' -- $OPENAI_API_KEY; set -gx OPENAI_API_KEY "$LYNTWAY_KEY~$OPENAI_API_KEY"; end`,
		}
	}
	return []string{
		`if [ -n "$OPENAI_API_KEY" ]; then case "$OPENAI_API_KEY" in *~*) ;; *) export OPENAI_API_KEY="$LYNTWAY_KEY~$OPENAI_API_KEY" ;; esac; fi`,
	}
}

// removeBlock strips a previously written block, markers included.
func removeBlock(body string) string {
	start := strings.Index(body, markerStart)
	if start < 0 {
		return body
	}
	end := strings.Index(body[start:], markerEnd)
	if end < 0 {
		// A start with no end means somebody edited by hand and left it
		// broken. Truncating to the marker is the least destructive
		// reading: everything before it was theirs.
		return strings.TrimRight(body[:start], "\n") + "\n"
	}
	end += start + len(markerEnd)
	rest := strings.TrimLeft(body[end:], "\n")
	return strings.TrimRight(body[:start], "\n") + "\n" + rest
}

// installSelf copies the lyntway and lyntway-mcp binaries to ~/.lyntway/bin/
// so they can be run from any terminal without remembering where they were
// extracted. Running `lyntway undo` six months later should not require
// finding the original download.
func installSelf() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	binDir := filepath.Join(h, ".lyntway", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}

	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, _ = filepath.EvalSymlinks(self)
	srcDir := filepath.Dir(self)

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	for _, name := range []string{"lyntway", "lyntway-mcp"} {
		src := filepath.Join(srcDir, name+ext)
		dst := filepath.Join(binDir, name+ext)
		if !exists(src) {
			continue
		}
		if sameFile(src, dst) {
			continue
		}
		if err := copyFile(src, dst); err != nil {
			return "", fmt.Errorf("copying %s: %w", name, err)
		}
	}

	return binDir, nil
}

func sameFile(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o755); err == nil {
		return nil
	} else if !replaceInUse(dst, data) {
		return err
	}
	return nil
}

// replaceInUse overwrites a file another process is holding open, and
// reports whether it managed it.
//
// Windows refuses to write a file that is in use and an executable stays
// in use while it runs, so copying a new lyntway.exe over the one in
// ~/.lyntway/bin fails with "The process cannot access the file because it
// is being used by another process". The first Windows tester hit exactly
// that, and because the hook install refuses when the durable copy cannot
// be made, neither editor got a hook — on a machine where everything else
// had worked.
//
// Renaming a file in use is allowed where overwriting it is not. The old
// one is moved aside and the new one written in its place; the process
// still running keeps the file it already opened, which is correct, and
// the next run clears the leftovers once nothing holds them.
//
// On failure the old file is put back, so a machine is never left with no
// binary at a path something else is about to run.
func replaceInUse(dst string, data []byte) bool {
	aside := dst + ".old-" + time.Now().UTC().Format("20060102150405")
	if err := os.Rename(dst, aside); err != nil {
		return false
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		_ = os.Rename(aside, dst)
		return false
	}
	sweepReplaced(dst)
	return true
}

// sweepReplaced removes the copies moved aside by earlier runs. Each stays
// until nothing holds it, so this is best effort by design and says
// nothing when a file is still in use.
func sweepReplaced(dst string) {
	matches, err := filepath.Glob(dst + ".old-*")
	if err != nil {
		return
	}
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// addToUserPath adds a directory to the user's PATH on Windows.
// On macOS and Linux the shell profile block handled by writeEnv already
// exports $HOME/.lyntway/bin onto PATH.
func addToUserPath(dir string) error {
	if runtime.GOOS != "windows" {
		return nil
	}

	// Already there — nothing to do.
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(dir)) {
			return nil
		}
	}

	// Modify the user-level PATH through the registry. Using setx directly
	// can silently truncate a long PATH, so we read and append through
	// .NET instead.
	script := fmt.Sprintf(
		`$p = [Environment]::GetEnvironmentVariable('PATH','User');`+
			` if (-not $p) { $p = '' };`+
			` $d = '%s';`+
			` if ($p -split ';' | Where-Object { $_.Trim() -ieq $d }) { exit 0 };`+
			` [Environment]::SetEnvironmentVariable('PATH', ($p.TrimEnd(';') + ';' + $d), 'User')`,
		dir)
	return exec.Command("powershell", "-NoProfile", "-Command", script).Run()
}

// removeFromUserPath removes dir from the user-level PATH on Windows, and
// reports whether there was anything to remove. Called by undo so
// ~/.lyntway/bin does not outlive the install.
//
// The answer matters because undo prints a tick for it: off Windows there
// is no user PATH to edit, and reporting a removal that never happened is
// a receipt claiming more than happened, in CLI form.
func removeFromUserPath(dir string) (bool, error) {
	if runtime.GOOS != "windows" {
		return false, nil
	}
	script := fmt.Sprintf(
		`$p = [Environment]::GetEnvironmentVariable('PATH','User');`+
			` if (-not $p) { Write-Output 'unchanged'; exit 0 };`+
			` $d = '%s';`+
			` if (-not @($p -split ';' | Where-Object { $_.Trim() -ieq $d }).Count) { Write-Output 'unchanged'; exit 0 };`+
			` $parts = $p -split ';' | Where-Object { $_.Trim() -ine $d -and $_.Trim() -ne '' };`+
			` [Environment]::SetEnvironmentVariable('PATH', ($parts -join ';'), 'User');`+
			` Write-Output 'changed'`,
		dir)
	out, err := exec.Command("powershell", "-NoProfile", "-Command", script).Output()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "changed", nil
}

// removeLyntwayMCPEntry removes the "lyntway" tool server entry from an
// MCP config file. wrapMCP adds this entry beside the wrapped servers and
// unwrapping leaves it, so undo takes it out here; left behind, it points
// a client at a binary that may no longer exist.
func removeLyntwayMCPEntry(path string) (bool, error) {
	changed, err := editJSONFile(path, func(b []byte) ([]byte, error) {
		start, _, found, err := jsonValueAt(b, "mcpServers")
		if err != nil || !found || b[start] != '{' {
			return nil, nil
		}
		out, ok, err := deleteJSONMember(b, start, "lyntway")
		if err != nil || !ok {
			return nil, nil
		}
		return out, nil
	})
	if os.IsNotExist(err) {
		return false, nil
	}
	return changed, err
}

// shimPath returns the absolute path to the lyntway-mcp binary.
//
// Prefers the installed location (~/.lyntway/bin/) which survives the
// download directory being deleted. Falls back to the directory beside
// this binary, then to a bare name for PATH lookup.
func shimPath() string {
	name := "lyntway-mcp"
	if runtime.GOOS == "windows" {
		name = "lyntway-mcp.exe"
	}

	// Prefer the installed copy — it is the permanent one.
	if h, err := os.UserHomeDir(); err == nil {
		installed := filepath.Join(h, ".lyntway", "bin", name)
		if exists(installed) {
			return installed
		}
	}

	// Fall back to beside this binary.
	self, err := os.Executable()
	if err != nil {
		return "lyntway-mcp"
	}
	shim := filepath.Join(filepath.Dir(self), name)
	if exists(shim) {
		return shim
	}
	return "lyntway-mcp"
}

// wrapMCP rewrites a config so every server runs through the shim.
//
// The original command and arguments are preserved after `--`, so undoing
// this is a matter of removing the wrapper rather than reconstructing what
// was there.
//
// The file is edited by splicing, never decoded and re-encoded, and
// replaced atomically; jsonsplice.go says why ~/.claude.json made that
// necessary.
func wrapMCP(path string) (changed []string, saved string, err error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	shim, self := shimPath(), selfPath()
	// A dry run first, so a file with nothing to wrap gets no backup and
	// no write.
	if _, planned, err := wrapMCPBytes(body, shim, self); err != nil || len(planned) == 0 {
		return nil, "", err
	}
	if saved, err = backup(path); err != nil {
		return nil, "", err
	}
	_, err = editJSONFile(path, func(b []byte) ([]byte, error) {
		out, ch, err := wrapMCPBytes(b, shim, self)
		changed = ch
		return out, err
	})
	if err != nil {
		return nil, "", err
	}
	return changed, saved, nil
}

// unwrapMCP takes every server in a config back out of the shim.
//
// This replaced restoring the newest backup, which is what undo did for
// MCP configs until December 2026. For ~/.claude.json a restore is
// destructive: Claude Code rewrites that file on nearly every run, so a
// backup from the day of `init` would erase every project, trust decision
// and setting saved since — the mistake undo once made with shell
// profiles. Wrapping keeps the original after "--" and touches no other
// field, so taking it out needs no backup at all. The backups are still
// written, as the copy a person can reach for by hand.
func unwrapMCP(path string) ([]string, error) {
	var changed []string
	_, err := editJSONFile(path, func(b []byte) ([]byte, error) {
		out, ch, err := unwrapMCPBytes(b)
		changed = ch
		return out, err
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}

// isPowerShell reports whether this profile is read by PowerShell, which
// shares the # comment with the Bourne family and nothing else.
func isPowerShell(profile string) bool {
	return strings.EqualFold(filepath.Ext(profile), ".ps1")
}
