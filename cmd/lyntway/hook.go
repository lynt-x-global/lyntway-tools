package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Catching a key before it is sent, at the one moment it can still be
// caught.
//
// The gateway sees a prompt after the tool has sent it. A coding assistant
// runs a hook before that, on the machine, with the prompt on stdin — and
// a hook that finds a key can refuse the prompt, so the key goes nowhere.
// The check is local and sends nothing: the prompt is read, the credential
// rules run over it, and the process exits. Nothing else this repository
// does could honestly say "it was not sent"; this can.
//
// Each editor names the event differently, keeps it in a different file,
// and wants the refusal given differently — see promptHooks. Claude Code
// calls it UserPromptSubmit and takes exit status 2 as "block and discard
// the prompt", with stderr as the reason shown. Cursor calls it
// beforeSubmitPrompt and reads a JSON answer from stdout instead; its
// documentation does not promise that an exit status blocks that event,
// so the JSON form is used for it and nothing is assumed.

func hook(args []string) error {
	if len(args) == 0 {
		hookUsage()
		return fmt.Errorf("say which: prompt, install or uninstall")
	}
	switch args[0] {
	case "prompt":
		return hookPromptCommand(args[1:])
	case "install":
		return hookInstall(args[1:])
	case "uninstall":
		return hookUninstall(args[1:])
	case "help", "-h", "--help":
		hookUsage()
		return nil
	default:
		hookUsage()
		return fmt.Errorf("no hook command called %q", args[0])
	}
}

func hookUsage() {
	var flags, files []string
	for _, h := range promptHooks {
		if h.Flag != "" {
			flags = append(flags, "--"+h.Flag)
		}
		files = append(files, fmt.Sprintf("      %-14s %s\n", h.Name, h.Where))
	}
	choice := "[" + strings.Join(flags, "|") + "]"
	fmt.Fprint(os.Stderr, "lyntway hook — stop a provider key leaving in a prompt or a commit\n"+
		"\n"+
		"Usage:\n"+
		"  lyntway hook install "+choice+" [--git] [--yes]\n"+
		"      Register the check with one editor — Claude Code unless a flag names\n"+
		"      another — or with --git as git pre-commit and pre-push hooks in the\n"+
		"      current repository. The file is backed up beside itself first.\n"+
		"      Remove with `hook uninstall` or `lyntway undo`.\n"+
		"\n"+
		strings.Join(files, "")+
		"\n"+
		"  lyntway hook prompt "+choice+"\n"+
		"      What the editor runs. Reads the prompt on stdin, looks for provider keys\n"+
		"      and other credentials, and refuses the prompt if one is there. Nothing\n"+
		"      is sent anywhere by this command; the prompt is read and dropped.\n"+
		"\n"+
		"  lyntway hook uninstall "+choice+" [--git]\n"+
		"      Take the entry out again.\n")
}

// replyKind is how an editor wants to be told a prompt may not go.
type replyKind int

const (
	// replyExit2 is exit status 2 with the reason on stderr, and silence
	// and status 0 to let the prompt through.
	replyExit2 replyKind = iota
	// replyCursor is {"continue": bool, "user_message": …} on stdout,
	// status 0 either way.
	replyCursor
)

// promptHook is one editor's prompt-submit hook.
//
// One table, because install, uninstall, undo, status and `secure` all
// have to agree about which editors exist and where their entries live. A
// hook added to install and forgotten in undo is an entry somebody cannot
// remove with the command that promises to put everything back; one
// forgotten in status is a protection nobody can see has lapsed.
type promptHook struct {
	Name  string // as people know it
	Flag  string // the flag that selects it; "" for Claude Code, the default
	Event string // the event name, exactly as the editor spells it
	Where string // the file, as shown to people

	file func() string

	// Flat entries are {"command": …}. Nested ones are Claude Code's
	// {"hooks": [{"type": "command", "command": …, "timeout": …}]}.
	Flat bool
	// Timeout is the nested entry's limit, in whatever unit that editor
	// documents. Scanning a prompt takes milliseconds; the limit is there
	// so a wedged process never holds a prompt hostage.
	Timeout int
	// Version is written as the file's "version" when it has none.
	Version string

	Reply replyKind

	// AfterInstall is said once the entry is written, when the editor
	// needs something done before it takes effect.
	AfterInstall string

	// Unseen is what status cannot see about an entry that is present,
	// said beside the tick so the tick does not claim it.
	Unseen string
}

var claudeHook = promptHook{
	Name: "Claude Code", Event: "UserPromptSubmit", Where: "~/.claude/settings.json",
	file: claudeHooksFile, Timeout: 10, Reply: replyExit2,
	AfterInstall: "Claude Code reads the file when it starts; restart a running session.",
}

var cursorHook = promptHook{
	Name: "Cursor", Flag: "cursor", Event: "beforeSubmitPrompt", Where: "~/.cursor/hooks.json",
	file: cursorHooksFile, Flat: true, Version: "1", Reply: replyCursor,
}

// Codex CLI's UserPromptSubmit, read 25 Dec 2026 at
// https://learn.chatgpt.com/docs/hooks (developers.openai.com/codex/hooks
// redirects there). The user file is $CODEX_HOME/hooks.json, else
// ~/.codex/hooks.json; the entry has Claude Code's nested shape; the prompt
// arrives in "prompt"; exit 2 with the reason on stderr blocks; timeout is
// in seconds. Codex runs a new or changed non-managed hook only after the
// person reviews and trusts it in /hooks, so writing the file is not the
// same as the hook running — both the install and status say so, and
// neither can see whether it has been trusted.
var codexHook = promptHook{
	Name: "Codex CLI", Flag: "codex", Event: "UserPromptSubmit", Where: "~/.codex/hooks.json ($CODEX_HOME)",
	file: codexHooksFile, Timeout: 10, Reply: replyExit2,
	AfterInstall: "Codex runs a new hook only after you trust it: open Codex and approve it under /hooks.",
	Unseen:       "once trusted in Codex's /hooks, which this cannot see",
}

// Gemini CLI's BeforeAgent, read 25 Dec 2026 at
// https://geminicli.com/docs/hooks/reference/ and
// https://geminicli.com/docs/hooks/. It fires after the person submits a
// prompt and before planning; the prompt arrives in "prompt"; exit 2 "aborts
// the turn and erases the prompt from context" with stderr as the reason;
// anything else non-zero is a warning and the CLI continues, which is the
// fail-open this hook relies on everywhere. Timeout is in milliseconds. No
// matcher is written: the reference documents matchers only for tool
// events.
//
// This is independent of guard, which cannot govern Gemini CLI's traffic
// (guardUngovernable): the hook reads what the person typed, on this
// machine, before any request exists.
var geminiHook = promptHook{
	Name: "Gemini CLI", Flag: "gemini", Event: "BeforeAgent", Where: "~/.gemini/settings.json",
	file: geminiHooksFile, Timeout: 10000, Reply: replyExit2,
	AfterInstall: "Gemini CLI reads the file when it starts; restart a running session.",
}

// promptHooks is every editor `hook install` can register with.
//
// Considered on 25 Dec 2026 and left out, because no current, documented
// contract lets a hook refuse a prompt: GitHub Copilot CLI drops the output
// of a userPromptSubmitted hook (docs.github.com/en/copilot/reference/
// hooks-reference); VS Code's agent hooks are in preview and its page
// defers to that same reference; Windsurf's Cascade hooks page now
// redirects to Devin Desktop's, which has no pre_user_prompt; Cline's hooks
// page is a stub pointing at JavaScript SDK plugins. Guessing a contract
// would install a hook that looks like protection and is not.
var promptHooks = []promptHook{claudeHook, cursorHook, codexHook, geminiHook}

// hookFlags registers one boolean flag per editor that has one, and
// returns the editor chosen: Claude Code when none was set, an error when
// more than one was.
func hookFlags(fs *flag.FlagSet, verb string) func() (promptHook, error) {
	set := map[string]*bool{}
	for _, h := range promptHooks {
		if h.Flag != "" {
			set[h.Flag] = fs.Bool(h.Flag, false, verb+" "+h.Name+" instead of Claude Code")
		}
	}
	return func() (promptHook, error) {
		chosen, n := claudeHook, 0
		for _, h := range promptHooks {
			if p := set[h.Flag]; p != nil && *p {
				chosen = h
				n++
			}
		}
		if n > 1 {
			return promptHook{}, fmt.Errorf("name one editor at a time")
		}
		return chosen, nil
	}
}

// hookInput is the part of what the editor sends that matters here.
// Claude Code and Cursor both call the field "prompt"; everything else
// they send is ignored and never leaves the process.
type hookInput struct {
	Prompt string `json:"prompt"`
}

// maxPrompt bounds what is read. A prompt bigger than this is not one a
// person typed, and reading without limit is how a hook becomes the slow
// part of every keystroke.
const maxPrompt = 8 << 20

// checkPrompt reads the editor's JSON and decides. It returns the message
// to show when the prompt should be refused, and nothing when it may go.
func checkPrompt(in io.Reader) (refusal string, err error) {
	body, err := io.ReadAll(io.LimitReader(in, maxPrompt))
	if err != nil {
		return "", err
	}
	var input hookInput
	if err := json.Unmarshal(body, &input); err != nil {
		return "", fmt.Errorf("the hook's input is not the JSON an editor sends: %v", err)
	}
	hits := findKeys(input.Prompt, 1)
	if len(hits) == 0 {
		return "", nil
	}
	return refusalMessage(hits), nil
}

// refusalMessage is what the person sees instead of an answer.
//
// It names the first key and counts the rest: a prompt with three keys in
// it needs the person to look at the prompt, not read three paragraphs.
// The advice depends on what was found. A provider key has a home —
// `keys migrate` — and a GitHub token or a private key does not, and
// telling somebody to migrate a private key would send them somewhere
// that cannot help.
func refusalMessage(hits []keyHit) string {
	first := hits[0]
	var b strings.Builder
	if first.Last4 == "" || first.Class == "secret.private_key" {
		fmt.Fprintf(&b, "That looks like a %s.", strings.ToLower(first.Label[:1])+first.Label[1:])
	} else {
		fmt.Fprintf(&b, "That looks like %s %s (…%s).", article(first.Label), first.Label, first.Last4)
	}
	// A refusal over a prompt that visibly holds no key reads as a false
	// alarm and teaches the person to add lyntway:allow without looking.
	// Naming the encoding is what makes the refusal believable.
	if first.Decoded != "" {
		fmt.Fprintf(&b, " Found after %s.", describeDecoded(first.Decoded))
	}
	if len(hits) > 1 {
		fmt.Fprintf(&b, " %d more found.", len(hits)-1)
	}
	b.WriteString(" It was not sent.")
	if first.Upstream != "" {
		b.WriteString(" Store it with `lyntway keys migrate` or paste a Lyntway key instead.")
	} else {
		b.WriteString(" Take it out of the prompt and send the rest.")
	}
	// The way through, named every time.
	//
	// Without this the message blocks somebody and tells them to delete
	// the thing they were asking about. Pasting a log line, an error, or
	// a .env to ask what is wrong with it is the most ordinary thing a
	// person does with a coding agent, and all three contain the string
	// this refuses on. A guard with no stated way past it is a guard
	// somebody removes the first time it is wrong — and then they have
	// no guard at all, which is a worse outcome than the prompt going.
	//
	// Safe to advertise: UserPromptSubmit carries what the person typed,
	// so the only one who can add the marker is the person whose key it
	// is. It is the same marker `lyntway scan` has always honoured.
	b.WriteString(" If you meant to send it, add lyntway:allow to that line.")
	return b.String()
}

func article(noun string) string {
	switch strings.ToLower(noun[:1]) {
	case "a", "e", "i", "o", "x":
		// "an OpenAI key", "an xAI key" — x is pronounced with a vowel.
		return "an"
	}
	return "a"
}

// hookPromptCommand is what the editor runs on every prompt.
//
// Exit statuses are the editor's contract, not ours. For Claude Code: 0
// lets the prompt through, 2 blocks and discards it with stderr shown,
// anything else is reported and the prompt proceeds — so a broken hook
// never stops somebody working, it only stops protecting them. For
// Cursor the answer is JSON on stdout and the exit status is 0 either
// way.
func hookPromptCommand(args []string) error {
	fs := flag.NewFlagSet("hook prompt", flag.ExitOnError)
	which := hookFlags(fs, "answer")
	_ = fs.Parse(args)
	h, err := which()
	if err != nil {
		return err
	}

	refusal, err := checkPrompt(stdin)
	switch h.Reply {
	case replyCursor:
		answer := map[string]any{"continue": true}
		if err != nil {
			// Cursor is told to go on: a hook that cannot read its
			// input has no grounds to stop anybody.
			fmt.Fprintf(os.Stderr, "lyntway hook prompt: %v\n", err)
		} else if refusal != "" {
			answer = map[string]any{"continue": false, "user_message": refusal}
		}
		encoded, _ := json.Marshal(answer)
		fmt.Fprintln(stdout, string(encoded))
		return nil
	}
	if err != nil {
		return err
	}
	if refusal == "" {
		return nil
	}
	fmt.Fprintln(os.Stderr, refusal)
	exit(2)
	return nil
}

// exit is os.Exit, swapped by tests that need the command to return.
var exit = os.Exit

// The hook entry, as each editor's settings file expects it.

func claudeHooksFile() string {
	if h := home(); h != "" {
		return filepath.Join(h, ".claude", "settings.json")
	}
	return ""
}

func cursorHooksFile() string {
	if h := home(); h != "" {
		return filepath.Join(h, ".cursor", "hooks.json")
	}
	return ""
}

// codexHooksFile honours CODEX_HOME, because Codex does: a hook written to
// ~/.codex while Codex reads another directory is installed nowhere.
func codexHooksFile() string {
	if d := strings.TrimSpace(os.Getenv("CODEX_HOME")); d != "" {
		return filepath.Join(d, "hooks.json")
	}
	if h := home(); h != "" {
		return filepath.Join(h, ".codex", "hooks.json")
	}
	return ""
}

func geminiHooksFile() string {
	if h := home(); h != "" {
		return filepath.Join(h, ".gemini", "settings.json")
	}
	return ""
}

// hookCommand is the command line the editor will run. The binary is
// named by absolute path: the editor's PATH is not the terminal's, and a
// hook that fails to start protects nobody while looking installed.
func hookCommand(h promptHook) string {
	path := selfPath()
	if strings.ContainsAny(path, " \t\"") {
		path = fmt.Sprintf("%q", path)
	}
	if h.Flag != "" {
		return path + " hook prompt --" + h.Flag
	}
	return path + " hook prompt"
}

// ensureDurableSelf copies the running binary to ~/.lyntway/bin so that the
// absolute path hookCommand is about to write keeps resolving.
//
// The first real install on a working machine wrote
// `/private/tmp/lyntway hook prompt`, because that is where the binary had
// been built. macOS sweeps /tmp; `npx lyntway secure` runs out of the npx
// cache, which npm evicts. Either way the hook later names a file that is
// gone, exits 127, and the editor treats that as a hook that failed — so the
// prompt is sent, unprotected, with nothing on screen to say the protection
// lapsed. Fail-open is right for a crash and wrong as a steady state.
//
// It copies os.Executable() rather than calling installSelf, which looks for
// a sibling *named* "lyntway" and silently copies nothing when the packaging
// used another name. That is the same silent lapse one step earlier.
func ensureDurableSelf() (string, error) {
	name := "lyntway"
	if runtime.GOOS == "windows" {
		name = "lyntway.exe"
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}

	dst := filepath.Join(h, ".lyntway", "bin", name)
	if sameFile(self, dst) {
		return dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	if err := copyFile(self, dst); err != nil {
		return "", err
	}
	return dst, nil
}

// selfPath prefers the copy ensureDurableSelf plants, which outlives the
// directory the binary was downloaded or built into.
func selfPath() string {
	name := "lyntway"
	if runtime.GOOS == "windows" {
		name = "lyntway.exe"
	}
	if h := home(); h != "" {
		if installed := filepath.Join(h, ".lyntway", "bin", name); exists(installed) {
			return installed
		}
	}
	self, err := os.Executable()
	if err != nil {
		return name
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		return resolved
	}
	return self
}

// isOurHook recognises the entry this wrote, however the path was quoted.
func isOurHook(command string) bool {
	return strings.Contains(command, "lyntway") && strings.Contains(command, " hook prompt")
}

func hookInstall(args []string) error {
	fs := flag.NewFlagSet("hook install", flag.ExitOnError)
	which := hookFlags(fs, "install for")
	git := fs.Bool("git", false, "install a git pre-commit hook in the current repository")
	yes := fs.Bool("yes", false, "do not ask before writing")
	_ = fs.Parse(args)

	if *git {
		return hookInstallGit(*yes)
	}

	h, err := which()
	if err != nil {
		return err
	}
	path, editor := h.file(), h.Name
	if path == "" {
		return fmt.Errorf("this machine has no home directory")
	}

	// Before the path is shown or written, not after: the line printed
	// below has to be the line the editor will actually run, and a hook
	// that cannot be made durable is a protection that will lapse without
	// saying so. Refusing here gives a named, fixable reason instead.
	if _, err := ensureDurableSelf(); err != nil {
		return fmt.Errorf("keeping a copy of this binary in ~/.lyntway/bin, so the hook does not "+
			"stop working when this one is cleaned up: %w", err)
	}

	// The explanation is for somebody about to be asked. With --yes
	// nobody is being asked, and `secure` has already explained and taken
	// the answer — so printing it there put "Cursor will run this before
	// every prompt" into the middle of a failure that had just said
	// nothing was written. Two sentences contradicting each other, in one
	// message, about whether the machine was changed.
	if !*yes {
		fmt.Fprintf(stdout, "\n%s will run this before every prompt:\n\n  %s\n\n", editor, hookCommand(h))
		fmt.Fprintf(stdout, "It reads the prompt, looks for provider keys and other credentials, and refuses\n")
		fmt.Fprintf(stdout, "the prompt if one is there. It sends nothing anywhere.\n\n")
		if !ask(fmt.Sprintf("Add it to %s? A backup is written first. [y/N] ", path)) {
			fmt.Fprintln(stdout, "Nothing was changed.")
			return nil
		}
	}

	changed, saved, err := writeHook(path, h)
	if err != nil {
		return err
	}
	if !changed {
		fmt.Fprintf(stdout, "  · %s — already installed\n", path)
		return nil
	}
	fmt.Fprintf(stdout, "  ✓ %s\n", path)
	if saved != "" {
		fmt.Fprintf(stdout, "      backup: %s\n", filepath.Base(saved))
	}
	uninstall := "lyntway hook uninstall"
	if h.Flag != "" {
		uninstall += " --" + h.Flag
	}
	fmt.Fprintf(stdout, "\nRemove it with `%s` or `lyntway undo`.\n", uninstall)
	if h.AfterInstall != "" {
		fmt.Fprintln(stdout, h.AfterInstall)
	}
	return nil
}

func hookUninstall(args []string) error {
	fs := flag.NewFlagSet("hook uninstall", flag.ExitOnError)
	which := hookFlags(fs, "remove from")
	git := fs.Bool("git", false, "remove the git pre-commit hook from the current repository")
	_ = fs.Parse(args)

	if *git {
		return hookUninstallGit()
	}

	h, err := which()
	if err != nil {
		return err
	}
	path := h.file()
	removed, err := removeHook(path, h, true)
	if err != nil {
		return err
	}
	if !removed {
		fmt.Fprintf(stdout, "  · %s — nothing to remove\n", path)
		return nil
	}
	fmt.Fprintf(stdout, "  ✓ %s — hook removed\n", path)
	return nil
}

// hookBackupSuffix keeps these backups apart from the ones `init` writes
// to the same file. `undo` restores the newest `.lyntway-backup-*` of a
// settings file to take the MCP wrapping out, and a hook backup written
// later would be the newest — restoring it would put the wrapping back.
const hookBackupSuffix = ".lyntway-hook-backup-"

func backupHooksFile(path string) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	dest := path + hookBackupSuffix + time.Now().UTC().Format("20060102-150405")
	return dest, os.WriteFile(dest, body, 0o600)
}

// hookEntry is the entry this writes for one editor.
func hookEntry(h promptHook) any {
	if h.Flat {
		return map[string]any{"command": hookCommand(h)}
	}
	return map[string]any{"hooks": []map[string]any{{
		"type":    "command",
		"command": hookCommand(h),
		"timeout": h.Timeout,
	}}}
}

// writeHook adds the entry to an editor's settings file, creating the
// file when there is none. Everything else in the file is kept as it was.
func writeHook(path string, h promptHook) (changed bool, saved string, err error) {
	doc, err := readJSONObject(path)
	if err != nil {
		return false, "", err
	}

	// Flat (Cursor):     {"version": 1, "hooks": {"beforeSubmitPrompt": [{"command": …}]}}
	// Nested (Claude):   {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": …, "timeout": …}]}]}}
	event := h.Event
	hooks := map[string]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil {
			return false, "", fmt.Errorf("%s has a \"hooks\" entry this does not understand; nothing written", path)
		}
	}
	var groups []json.RawMessage
	if raw, ok := hooks[event]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return false, "", fmt.Errorf("%s has a %q entry this does not understand; nothing written", path, event)
		}
	}
	// An entry of ours already there is replaced when its command line has
	// changed, not reported as installed.
	//
	// Our entry used to be a stop condition, so a hook naming a binary that
	// had since been swept out of /tmp or evicted from the npx cache was
	// answered with "already installed" — the one reading that is told they
	// are protected by a path that resolves to nothing. It is also how a
	// reinstall picks up a new location after an upgrade.
	ours := -1
	for i, g := range groups {
		if hookGroupIsOurs(g, h) {
			ours = i
			break
		}
	}
	if ours >= 0 && hookGroupCommand(groups[ours], h) == hookCommand(h) {
		return false, "", nil
	}

	encoded, err := json.Marshal(hookEntry(h))
	if err != nil {
		return false, "", err
	}
	if ours >= 0 {
		groups[ours] = encoded
	} else {
		groups = append(groups, encoded)
	}
	if hooks[event], err = json.Marshal(groups); err != nil {
		return false, "", err
	}
	if doc["hooks"], err = json.Marshal(hooks); err != nil {
		return false, "", err
	}
	if h.Version != "" {
		if _, ok := doc["version"]; !ok {
			doc["version"] = json.RawMessage(h.Version)
		}
	}

	if exists(path) {
		if saved, err = backupHooksFile(path); err != nil {
			return false, "", err
		}
	}
	return true, saved, writeJSONObject(path, doc)
}

// removeHook takes our entry out and leaves the rest. With backup, the
// file is copied first; `undo` passes false because the backup it just
// restored from is still there.
func removeHook(path string, h promptHook, backup bool) (bool, error) {
	if !exists(path) {
		return false, nil
	}
	doc, err := readJSONObject(path)
	if err != nil {
		return false, err
	}
	event := h.Event
	hooks := map[string]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil {
			return false, nil
		}
	}
	var groups []json.RawMessage
	if raw, ok := hooks[event]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return false, nil
		}
	}
	kept := groups[:0]
	for _, g := range groups {
		if !hookGroupIsOurs(g, h) {
			kept = append(kept, g)
		}
	}
	if len(kept) == len(groups) {
		return false, nil
	}
	if len(kept) == 0 {
		delete(hooks, event)
	} else if hooks[event], err = json.Marshal(kept); err != nil {
		return false, err
	}
	if len(hooks) == 0 {
		delete(doc, "hooks")
	} else if doc["hooks"], err = json.Marshal(hooks); err != nil {
		return false, err
	}
	if backup {
		if _, err := backupHooksFile(path); err != nil {
			return false, err
		}
	}
	return true, writeJSONObject(path, doc)
}

// hookGroupIsOurs recognises an entry this command wrote, in the editor's
// shape. A group somebody else wrote that also runs lyntway is treated as
// ours too: there is no second reason to run this command.
func hookGroupIsOurs(group json.RawMessage, h promptHook) bool {
	return hookGroupCommand(group, h) != ""
}

// hookGroupCommand returns the command line in one of our entries, so a
// stale one can be told apart from a current one, and nothing for an entry
// that is not ours.
func hookGroupCommand(group json.RawMessage, h promptHook) string {
	if h.Flat {
		var g struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(group, &g) != nil || !isOurHook(g.Command) {
			return ""
		}
		return g.Command
	}
	var g struct {
		Hooks []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if json.Unmarshal(group, &g) != nil {
		return ""
	}
	for _, c := range g.Hooks {
		if isOurHook(c.Command) {
			return c.Command
		}
	}
	return ""
}

// installedHookCommand is the command line of our entry in an editor's
// file, and whether the file could be read at all. Empty when there is no
// entry of ours.
func installedHookCommand(h promptHook) (command string, readable bool) {
	path := h.file()
	if path == "" || !exists(path) {
		return "", true
	}
	doc, err := readJSONObject(path)
	if err != nil {
		return "", false
	}
	hooks := map[string]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok && json.Unmarshal(raw, &hooks) != nil {
		return "", false
	}
	var groups []json.RawMessage
	if raw, ok := hooks[h.Event]; ok && json.Unmarshal(raw, &groups) != nil {
		return "", false
	}
	for _, g := range groups {
		if c := hookGroupCommand(g, h); c != "" {
			return c, true
		}
	}
	return "", true
}

// hookBinary is the program a hook command line runs: the part before
// " hook prompt", unquoted when hookCommand quoted it.
func hookBinary(command string) string {
	i := strings.Index(command, " hook prompt")
	if i < 0 {
		return ""
	}
	bin := strings.TrimSpace(command[:i])
	if unquoted, err := strconv.Unquote(bin); err == nil {
		return unquoted
	}
	return bin
}

// promptHookStatusLines say, for `lyntway status`, which editors refuse a
// prompt that carries a key.
//
// Until 25 Dec 2026 status said nothing about the hook at all, and the one
// state worth catching is the one that looks installed: an entry naming a
// binary that has since gone — swept out of /tmp, evicted from the npx
// cache. The editor runs a missing file, treats the failure as a broken
// hook, and sends the prompt. That is a cross here, never a tick, with the
// command that repairs it (writeHook rewrites a stale entry of ours).
//
// An editor whose directory is not on this machine gets no line: listing
// software somebody does not have as "not installed" is noise that buries
// the line that matters.
func promptHookStatusLines() []string {
	var out []string
	for _, h := range promptHooks {
		path := h.file()
		if path == "" || !isDir(filepath.Dir(path)) {
			continue
		}
		out = append(out, promptHookStatusLine(h, exists))
	}
	return out
}

func promptHookStatusLine(h promptHook, present func(string) bool) string {
	name := "Prompt hook — " + h.Name
	install := "lyntway hook install"
	if h.Flag != "" {
		install += " --" + h.Flag
	}
	command, readable := installedHookCommand(h)
	switch {
	case !readable:
		return fmt.Sprintf("  ? %-46s %s could not be read", name, h.file())
	case command == "":
		return fmt.Sprintf("  · %-46s not installed — `%s`", name, install)
	}
	bin := hookBinary(command)
	if bin == "" || !present(bin) {
		return fmt.Sprintf("  ✗ %-46s installed, but it runs %s, which is not there;\n"+
			"      %s sends every prompt unchecked until `%s` repairs it", name, orDefaultName(bin, "nothing"), h.Name, install)
	}
	if h.Unseen != "" {
		return fmt.Sprintf("  ~ %-46s installed; refuses a prompt that carries a key %s", name, h.Unseen)
	}
	return fmt.Sprintf("  ✓ %-46s refuses a prompt that carries a key", name)
}

// removeHooksEverywhere is what `undo` calls: every editor and the
// current directory's git hook, no backup.
func removeHooksEverywhere() (n int) {
	for _, h := range promptHooks {
		path := h.file()
		if path == "" {
			continue
		}
		removed, err := removeHook(path, h, false)
		if err != nil {
			fmt.Fprintf(stdout, "  ✗ %s — %v\n", path, err)
			continue
		}
		if removed {
			fmt.Fprintf(stdout, "  ✓ %s — hook removed\n", path)
			n++
		}
	}
	if gitDir := findGitDir("."); gitDir != "" {
		for _, h := range gitHooks {
			removed, err := removeGitHook(gitDir, h.Name, h.Start, h.End)
			if err != nil {
				fmt.Fprintf(stdout, "  ✗ git %s — %v\n", h.Name, err)
				continue
			}
			if removed {
				fmt.Fprintf(stdout, "  ✓ git %s — hook removed\n", h.Name)
				n++
			}
		}
	}
	return n
}

// Git pre-commit hook: a shell script that runs `lyntway scan --staged`
// before every commit. It is a shell script, not a Go binary, because
// pre-commit hooks must start quickly and shell is what git invokes by
// default. The script delegates to `lyntway scan`, which is already the
// right tool for finding provider keys in files.
//
// It filtered the staged list to paths matching `\.env` until 2 November
// 2026, which is where a developer most often leaves a key and nowhere
// near the only place. A Stripe key in billing.py and an AWS secret in
// terraform.tfvars both committed cleanly through this hook while
// `lyntway scan` found each of them in milliseconds when pointed at the
// same files — the scanner was never asked. A hook that refuses some
// commits is read as a hook that refuses the wrong ones, which is worse
// than no hook: it is the reason somebody stops checking by hand.
//
// `scan --staged` reads the staged content itself, so the shell no longer
// walks a file list. That removes the quoting this block used to need —
// an unquoted expansion once split "My Project/.env" into two paths that
// did not exist, and the commit was refused without anything having been
// read.

const (
	gitHookStart = "# >>> lyntway-scan >>>"
	gitHookEnd   = "# <<< lyntway-scan <<<"
)

// gitHookBlock is the fenced block written into .git/hooks/pre-commit.
// The scanner binary is called by name, not absolute path: the hook runs
// in the same shell as `git commit`, so PATH is the developer's PATH.
var gitHookBlock = strings.Join([]string{
	gitHookStart,
	"# lyntway: refuse a commit that carries a provider key.",
	"# Remove this block or run `lyntway hook uninstall --git` to stop.",
	// Exit here rather than letting the block's status fall out of the
	// script. The hook is appended to whatever was already there, and
	// anything added after it would otherwise decide the commit.
	`lyntway scan --staged || exit 1`,
	gitHookEnd,
}, "\n")

const (
	gitPushHookStart = "# >>> lyntway-push >>>"
	gitPushHookEnd   = "# <<< lyntway-push <<<"
)

// gitPushHookBlock refuses a push that carries a provider key.
//
// # Why this exists when there is already a pre-commit hook
//
// A pre-commit hook checks one commit at the moment it is written, and it
// is the easiest thing in git to skip: `--no-verify`, a rebase, a merge, a
// commit made before the hook was installed, or a branch pushed from a
// machine that never had it. Nothing about a repository's history is
// guaranteed to have passed through it. The push is the last moment the
// content is still private, and it is the one place a check is worth
// having even if everything before it was bypassed.
//
// # Why it scans the range rather than the diff
//
// `--diff` compares two tips, so a key added in one commit and removed in
// the next is invisible to it — the tips agree and the key is in the
// middle, which is exactly the shape of somebody noticing and "fixing" it
// before pushing. The key still publishes. `--history` over the range
// reads what every commit in it added, which is what is actually about to
// leave this machine.
//
// A branch git has never seen has no remote side to compare against, so
// the whole branch is read. On a large repository's first push that is
// slow, and it is also the one push where nothing has ever been checked.
var gitPushHookBlock = strings.Join([]string{
	gitPushHookStart,
	"# lyntway: refuse a push that carries a provider key.",
	"# Remove this block or run `lyntway hook uninstall --git` to stop.",
	`lyntway_zero=0000000000000000000000000000000000000000`,
	// git feeds one line per ref being pushed on stdin.
	`while read -r lyntway_local_ref lyntway_local_sha lyntway_remote_ref lyntway_remote_sha; do`,
	// Deleting a branch publishes nothing.
	`  [ "$lyntway_local_sha" = "$lyntway_zero" ] && continue`,
	`  if [ "$lyntway_remote_sha" = "$lyntway_zero" ]; then`,
	`    lyntway_range="$lyntway_local_sha"`,
	`  else`,
	`    lyntway_range="$lyntway_remote_sha..$lyntway_local_sha"`,
	`  fi`,
	`  lyntway scan --history "$lyntway_range" || exit 1`,
	`done`,
	gitPushHookEnd,
}, "\n")

// gitHooks are the two guards `hook install --git` writes.
//
// Named in one place because every call site — install, uninstall and
// undo — must agree about which files carry a lyntway block. A hook added
// here and forgotten in undo is a block somebody cannot remove with the
// command that promises to put everything back.
var gitHooks = []struct {
	Name  string
	Block string
	Start string
	End   string
	What  string
}{
	{"pre-commit", gitHookBlock, gitHookStart, gitHookEnd, "refuses a commit that carries a key"},
	{"pre-push", gitPushHookBlock, gitPushHookStart, gitPushHookEnd, "refuses a push whose commits carry one"},
}

// findGitDir walks up from dir until it finds a .git directory.
func findGitDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(abs, ".git")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return ""
		}
		abs = parent
	}
}

// gitHookInstalled reports whether the pre-commit hook already contains
// the lyntway block.
func gitHookInstalled(gitDir, name, marker string) bool {
	body, err := os.ReadFile(filepath.Join(gitDir, "hooks", name))
	if err != nil {
		return false
	}
	return strings.Contains(string(body), marker)
}

// hookInstallGit adds the lyntway block to .git/hooks/pre-commit.
func hookInstallGit(yes bool) error {
	gitDir := findGitDir(".")
	if gitDir == "" {
		return fmt.Errorf("not in a git repository")
	}
	missing := gitHooks[:0:0]
	for _, h := range gitHooks {
		if !gitHookInstalled(gitDir, h.Name, h.Start) {
			missing = append(missing, h)
		}
	}
	if len(missing) == 0 {
		fmt.Fprintln(stdout, "  · git hooks already installed")
		return nil
	}

	// Both, because they answer different questions. A pre-commit hook is
	// the easiest thing in git to skip — --no-verify, a rebase, a commit
	// made before it was installed — and the push is the last moment the
	// content is still private.
	fmt.Fprintf(stdout, "\nTwo git hooks will be added:\n\n")
	for _, h := range missing {
		fmt.Fprintf(stdout, "  %-12s %s\n", h.Name, h.What)
	}
	fmt.Fprintf(stdout, "\nBoth check locally and send nothing anywhere.\n\n")
	if !yes && !ask(fmt.Sprintf("Add them to %s? [y/N] ", filepath.Join(gitDir, "hooks"))) {
		fmt.Fprintln(stdout, "Nothing was changed.")
		return nil
	}

	for _, h := range missing {
		if err := writeGitHook(gitDir, h.Name, h.Block, h.Start); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  ✓ %s\n", filepath.Join(gitDir, "hooks", h.Name))
	}
	fmt.Fprintln(stdout, "\nRemove them with `lyntway hook uninstall --git` or `lyntway undo`.")
	return nil
}

// hookUninstallGit removes the lyntway block from .git/hooks/pre-commit.
func hookUninstallGit() error {
	gitDir := findGitDir(".")
	if gitDir == "" {
		return fmt.Errorf("not in a git repository")
	}
	any := false
	for _, h := range gitHooks {
		removed, err := removeGitHook(gitDir, h.Name, h.Start, h.End)
		if err != nil {
			return err
		}
		path := filepath.Join(gitDir, "hooks", h.Name)
		if removed {
			fmt.Fprintf(stdout, "  ✓ %s — hook removed\n", path)
			any = true
			continue
		}
		fmt.Fprintf(stdout, "  · %s — nothing to remove\n", path)
	}
	_ = any
	return nil
}

// writeGitHook appends the lyntway block to .git/hooks/pre-commit,
// creating the file with a shebang when it does not exist.
func writeGitHook(gitDir, name, block, marker string) error {
	dir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	text := string(body)
	if strings.Contains(text, marker) {
		return nil // already present
	}

	if len(body) == 0 {
		text = "#!/bin/sh\n"
	} else if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += "\n" + block + "\n"

	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		return err
	}
	return nil
}

// removeGitHook takes the lyntway block out of .git/hooks/pre-commit.
// If nothing meaningful remains, the file is removed.
func removeGitHook(gitDir, name, start, end string) (bool, error) {
	path := filepath.Join(gitDir, "hooks", name)
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	text := string(body)
	if !strings.Contains(text, start) {
		return false, nil
	}

	startAt := strings.Index(text, start)
	endAt := strings.Index(text, end)
	if endAt < 0 {
		return false, nil
	}
	endAt += len(end)
	// Remove the block and any trailing newline.
	if endAt < len(text) && text[endAt] == '\n' {
		endAt++
	}
	// Remove a leading blank line before the block.
	if startAt > 0 && text[startAt-1] == '\n' {
		startAt--
	}
	rest := text[:startAt] + text[endAt:]

	// If only the shebang remains, delete the file.
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || trimmed == "#!/bin/sh" || trimmed == "#!/usr/bin/env bash" {
		return true, os.Remove(path)
	}
	return true, os.WriteFile(path, []byte(rest), 0o755)
}

func readJSONObject(path string) (map[string]json.RawMessage, error) {
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return nil, err
	}
	doc := map[string]json.RawMessage{}
	if len(strings.TrimSpace(string(body))) == 0 {
		return doc, nil
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		// What it actually is, not only what it is not.
		//
		// A Windows tester hit this on Cursor's hooks.json and the
		// message named neither the shape nor a way forward, so the only
		// move left was to send us the file. An editor writing JSON with
		// comments, a trailing comma, or an array instead of an object
		// are all different problems with different answers.
		// An empty array carries no configuration, so there is nothing to
		// lose by replacing it, and this is the shape a scaffolded file
		// most often has. An array of primitives ([1,2], [true], etc.)
		// is equally not a hooks configuration — Cursor's hooks are an
		// object with event names as keys, and no array of non-objects
		// can be one.
		if isHarmlessJSONArray(body) {
			return map[string]json.RawMessage{}, nil
		}
		return nil, fmt.Errorf("%s: %s; nothing written.\n\n%s", path,
			describeJSON(body, err), hookByHand(path))
	}
	return doc, nil
}

// describeJSON says what a file that is not a JSON object turned out to
// be, in the words somebody would use to fix it.
// hookByHand is the way out when the file cannot be edited safely.
//
// Refusing is right — an unrecognised shape is somebody's working
// configuration, and a security tool that rewrites one has done more harm
// than the hook prevents. But refusing and stopping leaves a person with
// no hook and no next step, which is what the October acceptance run hit
// on Cursor. The exact block is printed so the fix is a paste.
func hookByHand(path string) string {
	h := claudeHook
	for _, p := range promptHooks {
		if p.file() == path {
			h = p
		}
	}
	entry, _ := json.Marshal(hookEntry(h))
	return "Add this to it by hand, inside the \"hooks\" object:\n\n" +
		"  \"" + h.Event + "\": [" + string(entry) + "]\n\n" +
		"If the file holds something this does not understand, move it aside and run this\n" +
		"again — a backup is written either way, and `lyntway undo` puts everything back."
}

// isHarmlessJSONArray returns true when body is a JSON array that
// cannot be a valid hooks configuration: either empty or containing
// only primitives (numbers, strings, booleans, nulls). An array of
// objects might be someone's working config in an unexpected shape;
// an array of integers never is.
func isHarmlessJSONArray(body []byte) bool {
	var arr []json.RawMessage
	if json.Unmarshal(body, &arr) != nil {
		return false
	}
	for _, elem := range arr {
		trimmed := strings.TrimSpace(string(elem))
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return false
		}
	}
	return true
}

func describeJSON(body []byte, err error) string {
	trimmed := strings.TrimSpace(string(body))
	switch {
	case strings.HasPrefix(trimmed, "["):
		return "this is a JSON array, not an object"
	case strings.Contains(trimmed, "//") || strings.Contains(trimmed, "/*"):
		return "this looks like JSON with comments, which is not JSON"
	case strings.Contains(err.Error(), "invalid character '}'"),
		strings.Contains(err.Error(), "invalid character ']'"):
		return "there is a trailing comma"
	case !strings.HasPrefix(trimmed, "{"):
		if len(trimmed) > 40 {
			trimmed = trimmed[:40] + "…"
		}
		return fmt.Sprintf("it does not start with { — it starts %q", trimmed)
	}
	return "it is not valid JSON: " + err.Error()
}

func writeJSONObject(path string, doc map[string]json.RawMessage) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return os.WriteFile(path, append(out, '\n'), mode)
}
