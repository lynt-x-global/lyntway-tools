package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// `lyntway off` — the way out, in one command.
//
// # Why this exists when `undo` already did most of it
//
// `undo` reverses what was done to a person's own files: the editor
// configuration, the shell profile, the .env files `keys migrate`
// rewrote, the hooks, the MCP entries, ~/.lyntway/bin on PATH. It
// deliberately leaves Lyntway's own directory alone, because somebody
// putting one change back has not asked to lose their key or their
// receipts.
//
// What it does not do is remove the on-device agent, and it does not
// remove the state this tool wrote for itself. So "uninstall it" was two
// commands and a directory to delete by hand, and the promise on the box
// is that unplugging leaves nothing behind. A security tool that is hard
// to remove is a security tool people are right not to install.
//
// # Why the agent goes first
//
// The agent is the only part that can take a machine off the network.
// It has done it twice: an untrusted CA on 1 October and HTTP_PROXY
// exports stranded in the login profiles on 26 October, where it sets the
// proxy two ways and the recovery path knew one. If anything here fails
// it has to be the thing that happens after the network is back, not
// before — so the agent is removed first and a failure is reported and
// carried on from rather than returned.
//
// # What is kept, and said
//
// Receipts. They are the evidence; they are the one thing in this
// directory that is not ours to throw away, and a tool that deleted an
// audit trail on the way out would be the opposite of this product.
// Printed as a path, so somebody who does want them gone knows where.
//
// And the binaries. A program cannot honestly delete the file it is
// running from on every platform, and how it should go depends on how it
// came — brew, npm, the install script — so the closing lines name the
// one command that removes this copy, and say that the API key stays
// valid on the account until somebody revokes it. Until 26 Dec 2026 this
// help said "remove everything" while the sign-in, the API key in it and
// the request-signing key all stayed on disk, and no page said how to
// remove the program itself.
func offCommand(args []string) error {
	keepReceipts := true
	for _, a := range args {
		switch a {
		case "--help", "-h":
			fmt.Fprint(stdout, offUsage)
			return nil
		case "--receipts":
			keepReceipts = false
		default:
			return fmt.Errorf("lyntway off takes --receipts or nothing, not %q", a)
		}
	}

	fmt.Fprint(stdout, "\nTaking Lyntway off this machine.\n")

	// Read before anything is removed: the agent's uninstall deletes the
	// same file, and the closing lines need to know whether a key was
	// held so they can say it is still valid on the account.
	signedIn := readOwnConfig()

	// The agent first, and its failure is not fatal: see above.
	if offAgentPresent() {
		fmt.Fprint(stdout, "\nThe on-device agent:\n")
		if err := deviceUninstall([]string{"--local"}); err != nil {
			fmt.Fprintf(stdout, "  ✗ %v\n", err)
			fmt.Fprint(stdout, "  `lyntway device uninstall` on its own reports more. "+
				"Carrying on with the rest.\n")
		}
	}

	// Lyntway's own state, which undo leaves alone on purpose — before
	// undo rather than after, so undo's own closing summary is the last
	// thing on the screen instead of being followed by a second "Done".
	if !keepReceipts {
		if n := removeReceipts(); n > 0 {
			fmt.Fprintf(stdout, "\n  ✓ %d receipt file(s) deleted\n", n)
		}
	}
	for _, f := range ownStateBeforeUndo() {
		remove(f.path, f.what)
	}

	if err := undo(); err != nil {
		return err
	}

	// The record of what was changed goes last, and only after undo has
	// read it. Deleting it first — which the first version of this did —
	// leaves undo with nothing to restore and every migrated .env still
	// pointing at the gateway, which is the opposite of what the command
	// says on the box.
	remove(filepath.Join(home(), ".lyntway", "undo.json"), "the record of what was changed")

	// The sign-in and the request-signing keys, after undo because
	// nothing in undo needs them and a failure above should leave a
	// machine that can still reach its account.
	remove(filepath.Join(home(), ".lyntway", "config.json"), "sign-in removed, with the API key it held")
	keyFiles := removeDir(filepath.Join(home(), ".lyntway", "keys"), "request-signing key(s) deleted")

	if keepReceipts {
		if dir := receiptsDir(); dir != "" && isDir(dir) {
			// Stated from authority, not humility. "Verifies without us"
			// is on this repository's never-say list: it invites the
			// question of why anybody would need to, and the fact is
			// simply that the signature and the key are both in the
			// directory.
			// `lyntway-verify` is a separate binary, not a subcommand —
			// there is no `lyntway verify`, and printing one would send
			// somebody to a command that does not exist at the moment
			// they are trying to check their own evidence.
			fmt.Fprintf(stdout, "\nThe receipts are still in %s, and the public key\n"+
				"that signed them is in the same directory. Anyone can check them\n"+
				"there:\n\n"+
				"  lyntway-verify -chain -keys %s/keys.json %s/<file>.jsonl\n\n"+
				"(with no install: npx -p lyntway lyntway-verify, the same arguments)\n\n"+
				"`lyntway off --receipts` deletes them instead.\n",
				relativeToHome(dir), relativeToHome(dir), relativeToHome(dir))
		}
	}

	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	fmt.Fprint(stdout, leftBehind(signedIn, keyFiles > 0, exe, home(), runtime.GOOS))
	return nil
}

// offAgentPresent decides whether off runs the agent's uninstall. A
// variable so a test of off can never reach the agent of the machine
// running it: the health probe is a real port, and a developer's laptop
// may well have an agent answering on it.
var offAgentPresent = func() bool { return sidecarHealthy() || agentInstalled() }

const offUsage = `lyntway off — take Lyntway off this machine

Usage:
  lyntway off [--receipts]

Removes the on-device agent first, then does everything lyntway undo
does: the blocks in your shell profiles (the guard --install functions
included), the MCP entries, the prompt hooks and the .env files keys
migrate rewrote. Then it deletes this tool's own state: the sign-in in
~/.lyntway/config.json and the API key it holds, the request-signing keys
in ~/.lyntway/keys, this machine's receipt-signing keys and the
registered databases. No network is needed.

What it keeps, and says so at the end:
  - the signed receipts in ~/.lyntway/receipts, unless --receipts is given:
    they are evidence, and nothing here deletes an audit trail unasked.
    The keys.json beside them holds the public keys, so they still verify
    once the private keys are gone
  - the program itself, because how it goes depends on how it came:
      brew uninstall lyntway          (Homebrew)
      npm rm -g lyntway               (npm)
      rm -r ~/.lyntway                (the install script; receipts too)
  - the backups written beside each file it changed
  - the API key on your account, which stays valid until you revoke it
    in the console under API keys

Flags:
  --receipts   delete the signed receipts as well
`

// readOwnConfig reads the sign-in this machine holds, only to say what
// happens to its key once the file is gone. The environment is not
// consulted: off removes files, and a key in the environment is not one.
func readOwnConfig() config {
	var c config
	if p, err := configPath(); err == nil {
		if raw, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(raw, &c)
		}
	}
	return c
}

// removeDir deletes a directory and its files, says how many, and treats
// an absent directory as nothing to report.
func removeDir(dir, what string) int {
	if !isDir(dir) {
		return 0
	}
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(stdout, "  ✗ %s — %v\n", relativeToHome(dir), err)
		return 0
	}
	fmt.Fprintf(stdout, "  ✓ %s — %d %s\n", relativeToHome(dir), n, what)
	return n
}

// leftBehind is the closing statement of `off`: what is still on this
// machine or on the account, and the one line that removes each. Pure, so
// every install method can be tested without installing anything.
func leftBehind(c config, hadSigningKeys bool, exe, home, goos string) string {
	var b strings.Builder
	b.WriteString("\nStill here, by design:\n\n")
	b.WriteString("  The program itself. " + binaryRemoval(exe, home) + "\n")
	if c.Key != "" {
		origin := c.Origin
		if origin == "" {
			origin = defaultOrigin
		}
		fmt.Fprintf(&b, "  The API key on your account. It was removed from this machine, and it\n"+
			"  stays valid until you revoke it: %s/api-keys\n", strings.TrimRight(origin, "/"))
	}
	if hadSigningKeys && goos == "darwin" {
		b.WriteString("  If you ran `keys sign --keychain`, a copy of the signing key is in the\n" +
			"  login keychain: security delete-generic-password -s lyntway\n")
	}
	b.WriteString("\n")
	return b.String()
}

// binaryRemoval names the command that removes the copy of lyntway that
// is running, judged from where it runs. A guess that is wrong costs a
// command that does nothing; a missing line cost people the knowledge
// that the program was still installed at all.
func binaryRemoval(exe, home string) string {
	slash := filepath.ToSlash(exe)
	switch {
	case exe == "":
		return "Remove it the way it was installed: brew uninstall lyntway, npm rm -g lyntway,\n  or rm -r ~/.lyntway for the install script."
	case strings.Contains(slash, "/_npx/"):
		return "npx ran it from its cache, so nothing is installed;\n  `npm cache clean --force` clears the cache."
	case strings.Contains(slash, "/Cellar/") || strings.Contains(slash, "/homebrew/") || strings.Contains(slash, "/linuxbrew/"):
		return "Installed with Homebrew: brew uninstall lyntway"
	case strings.Contains(slash, "/node_modules/"):
		return "Installed with npm: npm rm -g lyntway"
	case home != "" && strings.HasPrefix(slash, filepath.ToSlash(filepath.Join(home, ".lyntway"))+"/"):
		return "Installed by the install script into ~/.lyntway/bin:\n  rm -r ~/.lyntway removes it, and the receipts with it."
	default:
		return "It runs from " + exe + "; delete that file to remove it."
	}
}

// ownStateBeforeUndo is the state this tool wrote for itself that undo
// does not need, which `undo` is right to leave alone and `off` has to
// take.
//
// The signing seed goes even when the receipts stay. It is a private key,
// and leaving one behind after "remove everything" would be wrong whatever
// it signs; the receipts it already signed still verify, because what a
// verifier needs is the public key, and that is written beside them.
func ownStateBeforeUndo() []struct{ path, what string } {
	h := home()
	if h == "" {
		return nil
	}
	dir := filepath.Join(h, ".lyntway")
	return []struct{ path, what string }{
		{filepath.Join(dir, upstreamsFile), "registered databases removed"},
		{filepath.Join(dir, "dbgateway-signing.key"), "local signing key deleted"},
		// The machine key the proxy, guard and lyntway-mcp sign with when
		// there is no `keys sign` key. Its public half is published in the
		// keys.json beside every receipt it signed, which stays, so the
		// receipts still verify after it is gone; the test
		// TestReceiptsStillVerifyAfterOff runs the verifier to prove it.
		{filepath.Join(dir, "mcp-signing.key"), "this machine's receipt-signing key deleted (its public key stays beside the receipts)"},
	}
}

// remove deletes one path and says so, treating an absent file as
// nothing to report rather than as a failure.
func remove(path, what string) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err == nil {
		fmt.Fprintf(stdout, "  ✓ %s — %s\n", relativeToHome(path), what)
	} else if !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stdout, "  ✗ %s — %v\n", relativeToHome(path), err)
	}
}

// receiptsDir is where the local signers write.
func receiptsDir() string {
	h := home()
	if h == "" {
		return ""
	}
	return filepath.Join(h, ".lyntway", "receipts")
}

// removeReceipts deletes the receipt directory and reports how many files
// went with it.
//
// Counted before the delete rather than after, so the number printed is
// what was actually there.
func removeReceipts() int {
	dir := receiptsDir()
	if dir == "" {
		return 0
	}
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		fmt.Printf("  ✗ %s — %v\n", relativeToHome(dir), err)
		return 0
	}
	return n
}

// agentInstalled reports whether the agent left anything behind, so `off`
// can run its uninstall on a machine where the agent is not currently
// answering.
//
// Health is not the question. An agent that is installed and stopped is
// exactly the case that most needs removing: it is the one that comes
// back at the next login with a proxy nobody remembers setting.
func agentInstalled() bool {
	h := home()
	if h == "" {
		return false
	}
	for _, p := range []string{
		filepath.Join(h, ".lyntway", "sidecar"),
		filepath.Join(h, ".lyntway", "agent"),
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
