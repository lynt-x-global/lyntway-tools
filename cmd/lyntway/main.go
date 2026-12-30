// Command lyntway points this machine's AI tools at Lyntway.
//
// # Why a command rather than a page of instructions
//
// The alternative is documentation: eight tools, eight settings screens,
// and a developer who gives up at the third. Nobody adopts a governance
// layer they have to install eight times, so the install is one command
// and the tool finds what is here.
//
//	lyntway login          connect this machine to an account
//	lyntway init           find what is installed and route it through us
//	lyntway keys migrate   move provider keys out of a project's .env files
//	lyntway keys sign      give this key a signing keypair
//	lyntway hook install   refuse a prompt that carries a provider key
//	lyntway scan           find provider keys in files or a diff
//	lyntway guard -- CMD   run one command with its model traffic governed
//	lyntway share          turn a receipt into a link anyone can check
//	lyntway plan           what this account is on, and what it has used
//	lyntway status         what is configured, and what is not covered
//	lyntway undo           put everything back
//
// # What it will not do
//
// It will not change anything before showing you the list and asking. It
// will not write to a file without leaving a backup beside it. It will not
// claim to cover a tool it cannot reach — JetBrains AI Assistant is named
// in the output precisely because nothing here can help with it, and
// finding that out later is worse than reading it now.
//
// # Where detection happens
//
// Two different answers, and the difference matters.
//
// Traffic to a model provider is routed through the gateway, so it is
// inspected there. That content was already leaving this machine for
// OpenAI or Anthropic; it now passes through us on the way.
//
// Tool results from MCP servers are inspected here, on this machine, by
// the shim. That content might never have left at all — a database tool
// returning a customer record — and sending it anywhere to be checked
// would be the disclosure this exists to prevent.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// stdout and stdin are swapped by tests, which capture everything a command
// prints and assert that no key value is in it. Printing straight to
// os.Stdout would make that assertion impossible to write.
var (
	stdout io.Writer = os.Stdout
	stdin  io.Reader = os.Stdin
)

// version is stamped at link time by the release workflow. "dev" means a
// build from source, which is a useful thing for a support conversation to
// be able to establish in one line.
var version = "dev"

func main() {
	// Asked before flag.Parse, which owns every argument that begins with
	// a dash: an undefined one is answered with "flag provided but not
	// defined" and exit 2. The dispatch below listed -v, --version, -h and
	// --help as aliases and flag.Parse meant none of them could reach it,
	// so `lyntway --version` — the form nearly every other tool takes —
	// answered a version question with a parse error.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "-version", "--version":
			fmt.Println(version)
			return
		case "-h", "-help", "--help":
			printUsage()
			return
		}
	}

	flag.Usage = printUsage
	flag.Parse()

	args := flag.Args()

	// Before anything else, and whatever was asked for. See strandedrun.go.
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	repairStrandedProxyOnRun(first, os.Stderr, time.Now())
	if len(args) == 0 {
		// A machine that has never signed in is shown what is on it
		// before it is asked for anything. See firstrun.go for why the
		// ordering matters.
		if firstRunWanted() {
			cliCommand = "first-run"
			dir, _ := os.Getwd()
			if err := firstRun(dir); err != nil {
				fmt.Fprintf(os.Stderr, "lyntway: %v\n", err)
				os.Exit(1)
			}
			return
		}
		cliCommand = "setup"
		if err := setup(nil); err != nil {
			fmt.Fprintf(os.Stderr, "lyntway: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var err error
	cliCommand = args[0]
	switch args[0] {
	case "setup":
		err = setup(args[1:])
	case "login":
		err = login(args[1:])
	case "init":
		err = initialise(args[1:])
	case "connect":
		err = connectCommand(args[1:])
	case "keys":
		cliCommand = "keys"
		if len(args) > 1 {
			cliCommand = "keys-" + args[1]
		}
		err = keys(args[1:])
	case "hook":
		err = hook(args[1:])
	case "scan":
		err = scanCommand(args[1:])
	case "secure":
		cliCommand = "secure"
		err = secureCommand(args[1:])
	case "history":
		cliCommand = "history"
		err = historyCommand(args[1:])
	case "guard":
		err = guardCmd(args[1:])
	case "share":
		err = shareCmd(args[1:])
	case "proxy":
		err = proxyCmd(args[1:])
	case "up":
		err = upCmd(args[1:])
	case "device":
		cliCommand = "device"
		err = deviceCommand(args[1:])
	case "agent":
		err = agentCommand(args[1:])
	case "mcp-server":
		cliCommand = "mcp-server"
		err = mcpServer(args[1:])
	case "readiness":
		cliCommand = "readiness"
		err = readiness(args[1:])
	case "plan":
		cliCommand = "plan"
		err = planCommand(args[1:])
	case "status":
		err = statusCommand(args[1:])
	case "undo":
		err = undoCommand(args[1:])
	case "off":
		cliCommand = "off"
		err = offCommand(args[1:])
	case "version":
		fmt.Println(version)
	case "help":
		printUsage()
	default:
		writeUnknownCommand(os.Stderr, args[0])
		printUsage()
		os.Exit(2)
	}

	// A flag set that was asked for --help has already printed its usage
	// and returns flag.ErrHelp. Reporting that as "lyntway: flag: help
	// requested" with exit 1 told a script, and the person reading it,
	// that asking for help had failed.
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway: %v\n", err)
		os.Exit(1)
	}
}

// printUsage writes to stdout, because `lyntway --help | less` showed an
// empty pager while the list went to the terminal behind it. An unknown
// command still prints it, after its own complaint on stderr.
func printUsage() { usageTo(stdout) }

// usageTo exists so a test can read the list of commands. Five documents
// outside this binary tell people and their agents what to run, and the
// only thing that stops them naming a command this binary does not have is
// a test that reads both.
func usageTo(w io.Writer) {
	fmt.Fprint(w, `lyntway — point this machine's AI tools at Lyntway

Start here:
  lyntway connect        in a project: scan, sign in or create an account, move
                         the .env keys (after asking), then send a test request
  lyntway setup          every AI tool on this machine at once: sign in, scan,
                         migrate keys, route tools

Connect:
  lyntway login          connect this machine to an account
                         (--region us for one in the United States region)
  lyntway connect URL    put Lyntway in front of one database or API
  lyntway init           the routing step of setup on its own: find what is
                         installed and route it through Lyntway
  lyntway keys migrate   move provider keys out of a project's .env files
  lyntway keys sign      give this key a signing keypair

Find and stop leaked keys:
  lyntway scan           find provider keys in files, in a diff before it is pushed,
                         or (--history) in every commit the repository still carries
  lyntway hook install   have Claude Code, Cursor, Codex or Gemini CLI refuse a
                         prompt that carries a key
  lyntway secure         find what your AI tools have already seen, and stop the
                         next one reaching a model
  lyntway history        the same look, report only — never changes anything

Govern traffic:
  lyntway guard -- CMD   run one command with its model traffic governed, and
                         nothing on this machine changed
  lyntway proxy          govern Ollama or LM Studio on this machine
  lyntway device         install the on-device governance agent
  lyntway device doctor  check the agent's health
  lyntway mcp-server     MCP tool server for AI agents (runs over stdio)
  lyntway up             the Community Edition: a self-hosted gateway for every
                         provider on one port, signing a receipt for each call

Check and prove:
  lyntway status         what is configured, and what is not covered
                         (before you sign in: what AI software is on this
                         machine, what your agents can reach, and which of
                         those have a credential sitting in the config)
  lyntway agent          report which AI tools are on this machine (--explain says what)
  lyntway readiness      ask the endpoints your AI reached what they answer with no key,
                         and (--mcp) whether an MCP server is safe for an agent to use
  lyntway share          turn a receipt into a link anyone can check
  lyntway plan           what this account is on, and what it has used
  lyntway version        which build this is

Undo and remove:
  lyntway connect --undo put this project's .env files back from their backups
  lyntway undo           put back every file this tool changed; keeps your sign-in,
                         signing key and receipts in ~/.lyntway
  lyntway off            undo, then remove the on-device agent, the sign-in and the
                         signing key too, with no network needed (receipts are kept)

Running lyntway with no arguments reports what is on this machine, and
once you are signed in is the same as lyntway setup. Nothing is sent
anywhere to produce that report and no account is needed for it.

Nothing is changed until you have seen the list and agreed, and every file
that is changed is backed up beside itself first.
`)
}

// defaultOrigin is where `login` goes when no address is given. Self-hosted
// deployments pass --url.
const defaultOrigin = "https://lyntway.com"

// config is what this machine remembers.
type config struct {
	Origin string `json:"origin"`
	Key    string `json:"key"`

	// KeyID is the identifier of Key, when it is known. A key approved
	// through a device link arrives with its id; one pasted from the
	// console does not, so `keys sign` asks for it then.
	KeyID string `json:"key_id,omitempty"`

	// SigningKey is the path of the private key `keys sign` wrote. The
	// path, never the key: the key is on disk under 0600 and this file
	// is read by `status`, which must not need it.
	SigningKey string `json:"signing_key,omitempty"`

	// Audience is "organisation" or "personal", answered once during
	// setup and remembered so nothing asks twice.
	//
	// It changes what is offered, never what is enforced: a team is
	// offered invitations and a fleet agent, one person is not, and both
	// get the same governance. Kept here rather than on the server
	// because it shapes this machine's prompts and the server has no use
	// for it — a field nobody reads is a field that goes stale.
	Audience string `json:"audience,omitempty"`
}

func configPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("this machine has no home directory: %w", err)
	}
	return filepath.Join(h, ".lyntway", "config.json"), nil
}

// loadConfig finds the key and address this machine should use.
//
// The file `lyntway login` writes, then the environment. `readiness
// --upload` and `--sign` answered "not signed in" on a CI runner with
// LYNTWAY_API_KEY set — the one place `--fail-on-new` exists to run and
// the one place `lyntway login` cannot be completed — so the environment
// had to count for something.
//
// It counts only when there is no file, and that order is deliberate. The
// first version of this put the environment first, to match what
// `lyntway agent` documents. It broke a test by sending a proxy's reports
// to the real lyntway.com instead of the test's own server, which is the
// same thing it would have done to somebody who had run `lyntway login`
// and happened to have LYNTWAY_API_KEY left in their shell from something
// else: their traffic quietly reported somewhere they did not choose.
//
// `agent` keeps the opposite order on purpose and says so — it is a
// daemon an RMM tool deploys by setting the environment, where no login
// has happened. A person at a terminal has logged in deliberately, and
// that is the stronger signal.
//
// LYNTWAY_URL without a key is not a sign-in either: an address with
// nothing to authenticate with is not credentials.
func loadConfig() (config, error) {
	path, err := configPath()
	if err != nil {
		return config{}, err
	}
	if body, err := os.ReadFile(path); err == nil {
		var c config
		if err := json.Unmarshal(body, &c); err != nil {
			return config{}, fmt.Errorf("the saved settings are unreadable; run `lyntway login` again")
		}
		return c, nil
	}

	if key := strings.TrimSpace(os.Getenv("LYNTWAY_API_KEY")); key != "" {
		origin := strings.TrimRight(strings.TrimSpace(os.Getenv("LYNTWAY_URL")), "/")
		if origin == "" {
			origin = defaultOrigin
		}
		return config{Origin: origin, Key: key}, nil
	}

	body, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("not signed in on this machine — run `lyntway login` first")
	}
	var c config
	if err := json.Unmarshal(body, &c); err != nil {
		return config{}, fmt.Errorf("the saved settings are unreadable; run `lyntway login` again")
	}
	return c, nil
}

// saveConfig writes what this machine remembers, and returns where.
func saveConfig(c config) (string, error) {
	path, err := configPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	body, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	// 0600: this file holds a credential.
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func login(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	origin := fs.String("url", defaultOrigin, "the Lyntway address to use; wins over --region")
	region := fs.String("region", "", "the region your company signed up in: eu (https://lyntway.com, the default) or us (https://us.lyntway.com)")
	key := fs.String("key", "", "an API key from your console; without one, this machine is linked from the browser")
	keyID := fs.String("key-id", "", "the id of that key, shown beside it at /api-keys (only needed later, by `keys sign`)")
	sendScan := fs.Bool("send-scan", false, "on a machine already signed in, send the first scan's key types and counts (no values, fingerprints or file names) to your console")
	_ = fs.Parse(args)
	if *sendScan {
		return sendKeptScan()
	}
	urlGiven := false
	fs.Visit(func(f *flag.Flag) { urlGiven = urlGiven || f.Name == "url" })
	chosen, err := originForRegion(*region, *origin, urlGiven)
	if err != nil {
		return err
	}

	c := config{Origin: chosen, Key: strings.TrimSpace(*key), KeyID: strings.TrimSpace(*keyID)}
	if c.Origin == "" {
		return fmt.Errorf("an address is needed: --url https://lyntway.com")
	}

	if c.Key == "" {
		// A machine that already has a working key should not silently
		// create another. Check first, and let the person decide.
		if prev, err := loadConfig(); err == nil && prev.Key != "" {
			prefix := prev.Key
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			fmt.Fprintf(stdout, "\nThis machine already has a key (%s…) pointed at %s.\n", prefix, prev.Origin)
			answer := askLine("Use the existing key? [Y/n] ")
			if answer == "" || answer == "y" || answer == "yes" {
				fmt.Fprintf(stdout, "Keeping the existing key.\n")
				return nil
			}
		}

		// No key given: link this machine from the browser. The server
		// issues the key once somebody signed in there approves, so
		// nothing is pasted and the key's id is known from the start.
		got, err := linkLogin(c.Origin, hostLabel(), openBrowser, nil)
		switch {
		case err == nil:
			c.Key, c.KeyID = got.APIKey, got.KeyID
			if got.Origin != "" {
				c.Origin = strings.TrimRight(got.Origin, "/")
			}
		case errors.Is(err, errLinkUnsupported):
			// An older or self-hosted server without self-service signup
			// cannot issue a key this way; the console still can.
			fmt.Fprintf(stdout, "%s does not offer browser linking, so a key from its console is needed.\n", c.Origin)
		default:
			return err
		}
	}

	if c.Key == "" {
		// Read as ordinary input rather than hidden. This is a key the
		// person just copied from their own console, and a hidden field
		// somebody cannot see they have pasted into causes more failed
		// logins than it prevents shoulder surfing.
		c.Key = askRaw("API key: ")
	}
	if c.Key == "" {
		return fmt.Errorf("a key is needed")
	}

	// A machine signing in again keeps its signing key: the keypair
	// belongs to the key id, and a fresh login with the same id must not
	// silently drop it.
	if prev, err := loadConfig(); err == nil && prev.SigningKey != "" && (c.KeyID == "" || c.KeyID == prev.KeyID) {
		c.SigningKey = prev.SigningKey
		if c.KeyID == "" {
			c.KeyID = prev.KeyID
		}
	}

	path, err := saveConfig(c)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nSaved to %s\n", path)
	// One next step, and it is the console: it now shows this machine,
	// and it is where connecting a project or every tool here is offered.
	// Two commands here competed with it.
	afterLogin(c)
	return nil
}

func initialise(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	yes := fs.Bool("yes", false, "do not ask before changing anything")
	_ = fs.Parse(args)

	c, err := loadConfig()
	if err != nil {
		return err
	}

	targets := scan()

	fmt.Print("\nLooking at this machine…\n\n")
	var actionable []target
	for _, t := range targets {
		switch {
		case t.Found && t.Kind != kindManual:
			fmt.Printf("  ✓ %-46s found\n", t.Name)
			actionable = append(actionable, t)
		case t.Found && t.Kind == kindManual:
			fmt.Printf("  ~ %-46s found, needs two lines from you\n", t.Name)
		default:
			reason := t.Why
			if reason == "" {
				reason = "not installed"
			}
			fmt.Printf("  ✗ %-46s %s\n", t.Name, reason)
		}
	}

	if len(actionable) == 0 {
		fmt.Println("\nNothing here can be configured automatically.")
		printManual(c, targets)
		return nil
	}

	if !*yes {
		fmt.Print("\nRoute these through Lyntway? Every file is backed up first. [y/N] ")
		in := bufio.NewReader(os.Stdin)
		line, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Nothing was changed.")
			return nil
		}
	}

	fmt.Println()

	// Install to ~/.lyntway/bin/ so `lyntway undo` works from any terminal
	// without remembering where the download was extracted.
	binDir, installErr := installSelf()
	if installErr != nil {
		fmt.Printf("  ~ could not install to ~/.lyntway/bin: %v\n", installErr)
	} else {
		fmt.Printf("  ✓ Installed to %s\n", binDir)
		if err := addToUserPath(binDir); err != nil {
			fmt.Printf("    (could not add to PATH automatically — add %s yourself)\n", binDir)
		}
	}

	for _, t := range actionable {
		switch t.Kind {
		case kindEnv:
			saved, err := writeEnv(t.Path, c)
			if err != nil {
				fmt.Printf("  ✗ %s — %v\n", t.Name, err)
				continue
			}
			fmt.Printf("  ✓ %s — base URLs and LYNTWAY_KEY written\n", t.Path)
			if saved != "" {
				fmt.Printf("      backup: %s\n", filepath.Base(saved))
			}
			// Not "routed". The base URL is half of it; the other half is
			// a credential the gateway accepts, and whether the shell will
			// have one is only knowable once a shell has read the block.
			if os.Getenv("OPENAI_API_KEY") != "" {
				fmt.Println("      OPENAI_API_KEY is paired with your Lyntway key when a new shell starts,")
				fmt.Println("      provided it is set before this block.")
			} else {
				fmt.Println("      No OPENAI_API_KEY is set in this shell. When you set one, pair it:")
				fmt.Printf("        %s\n", setEnvLine("OPENAI_API_KEY", c.Key+"~YOUR_OPENAI_KEY"))
			}
			fmt.Println("      Anthropic SDK traffic: use `lyntway guard` or set ANTHROPIC_BASE_URL per-app.")
			fmt.Println("      Run `lyntway status` in a new terminal to confirm before relying on it.")

		case kindMCP:
			changed, saved, err := wrapMCP(t.Path)
			if err != nil {
				fmt.Printf("  ✗ %s — %v\n", t.Name, err)
				continue
			}
			if len(changed) == 0 {
				fmt.Printf("  · %s — already routed, or nothing to route\n", t.Name)
			} else {
				fmt.Printf("  ✓ %s — %s\n", t.Name, strings.Join(changed, ", "))
				if saved != "" {
					fmt.Printf("      backup: %s\n", filepath.Base(saved))
				}
			}
			if t.Path == claudeCodeConfig() {
				if note := projectFileNote(claudeProjectMCPServers(t.Path)); note != "" {
					fmt.Printf("      %s\n", note)
				}
			}

		case kindJSON:
			fmt.Printf("  ~ %s — set its base URL to %s/gw/openai/v1\n", t.Name, c.Origin)
		}
	}

	printManual(c, targets)

	// What the account's policy does, not a promise that nothing will. This
	// said "Watching only. Nothing is blocked and nothing is changed", which
	// is the opposite of how an account starts: watching only is a setting
	// that is off until an owner turns it on, and the default policy refuses
	// credentials and substitutes card numbers and personal data. The CLI
	// cannot see which this account is, so it says what applies unless
	// somebody has changed it.
	fmt.Println("\nRouted traffic is governed by your account's policy. Unless an owner has changed it,")
	fmt.Println("a recognised credential is refused before it leaves, card numbers and personal data")
	fmt.Println("are replaced with stand-in values, and everything else passes unchanged.")
	fmt.Println("To record without changing anything, switch to just watching in Settings.")
	fmt.Println("\nOpen a new terminal for the shell settings to take effect.")
	fmt.Println("Undo everything with `lyntway undo`.")
	return nil
}

// printManual explains the tools that cannot be automated.
//
// Printed every time rather than only on failure, because somebody whose
// team uses JetBrains needs to see it in the output rather than discover
// it when an auditor asks why that traffic is missing.
func printManual(c config, targets []target) {
	var manual []target
	for _, t := range targets {
		if t.Kind == kindManual {
			manual = append(manual, t)
		}
	}
	if len(manual) == 0 {
		return
	}

	fmt.Println("\nNot done automatically:")
	for _, t := range manual {
		fmt.Printf("\n  %s\n    %s\n", t.Name, t.Why)
		if t.Name == "Cursor" {
			fmt.Printf("\n    Settings → Models → Override OpenAI Base URL:\n")
			fmt.Printf("      %s/gw/openai/v1\n", c.Origin)
			fmt.Printf("    API key:\n")
			fmt.Printf("      %s~YOUR_OPENAI_KEY\n", c.Key)
			fmt.Printf("    (the two keys joined by a tilde — Cursor has only one field)\n")
			fmt.Printf("\n    This covers models you add with your own key. Anything\n")
			fmt.Printf("    included in Cursor's subscription goes to their servers\n")
			fmt.Printf("    and cannot be routed here by any setting.\n")
		}
	}
}

func status() error {
	c, err := loadConfig()
	if err != nil {
		if firstRunWanted() {
			return firstRun("")
		}
		return err
	}
	line, raw := signedInLineWithBody(c, statusClient)
	fmt.Fprintf(stdout, "\n%s\n", line)
	if len(raw) > 0 {
		printProviderKeyExpiry(raw, c.Origin)
	}
	fmt.Fprintln(stdout)

	for _, t := range scan() {
		fmt.Fprintln(stdout, statusLineFor(t, c, os.Getenv))
	}
	fmt.Fprintln(stdout, signingStatusLine(c, os.Getenv))
	for _, line := range promptHookStatusLines() {
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintln(stdout, guardAliasStatusLine(shellProfile(), exec.LookPath))
	if pidPath, err := proxyPIDPath(); err == nil {
		fmt.Fprintln(stdout, proxyStatusLine(pidPath, probeProxy))
	}

	fmt.Fprintln(stdout, "\nAnything not listed here is not being recorded. That is what the")
	fmt.Fprintln(stdout, "coverage page in your console is for.")
	return nil
}

// statusClient bounds the one call `status` makes. Shorter than the API
// client's: a machine that is offline should learn so in seconds, not
// sit on a status command for half a minute.
var statusClient = &http.Client{Timeout: 8 * time.Second}

// signedInLineWithBody is signedInLine but also returns the raw response
// body on success, so the caller can inspect provider keys without a
// second request.
func signedInLineWithBody(c config, client *http.Client) (string, []byte) {
	signer, err := loadRequestSigner(c)
	if err != nil {
		return fmt.Sprintf("Signed in to %s, but this machine cannot sign its requests: %v", c.Origin, err), nil
	}
	status, raw, err := doAPI(client, c, signer, http.MethodGet, "/v1/keys/providers", nil)
	switch {
	case err != nil:
		return fmt.Sprintf("Signed in to %s, which could not be reached just now (%v)", c.Origin, err), nil
	case status == http.StatusUnauthorized:
		return fmt.Sprintf("Signed in to %s, but the service refuses this key: %s", c.Origin, apiMessage(status, raw)), nil
	case status == http.StatusOK:
		return "Signed in to " + c.Origin, raw
	default:
		return fmt.Sprintf("Signed in to %s, which answered the check with %s", c.Origin, apiMessage(status, raw)), nil
	}
}

// statusLineFor says where one target stands, in one line.
//
// Separated from status so every branch can be exercised without a machine
// that happens to have the right tools installed. The branch that was
// missing — a JSON-configured tool that is present — was missing precisely
// because nothing could reach it from a test.
func statusLineFor(t target, c config, getenv func(string) string) string {
	switch {
	case t.Kind == kindEnv && t.Path != "":
		body, _ := os.ReadFile(t.Path)
		if !strings.Contains(string(body), markerStart) {
			return fmt.Sprintf("  ✗ %-46s not routed", t.Name)
		}
		return shellStatusLine(t, c, getenv)

	case t.Kind == kindMCP && t.Found:
		entries, err := mcpServerEntries(t.Path)
		if err != nil {
			return fmt.Sprintf("  ? %-46s unreadable", t.Name)
		}
		// A project's .mcp.json is counted in the total and never wrapped,
		// so a Claude Code with one cannot read as fully routed. Leaving
		// those servers out of the count would make the tick a claim about
		// a subset that nobody chose.
		var project []mcpEntryRef
		if t.Path == claudeCodeConfig() {
			project = claudeProjectMCPServers(t.Path)
			entries = append(entries, project...)
		}
		var wrapped, total int
		var names []string
		for _, e := range entries {
			if e.Name == "lyntway" {
				continue // our own remote connection, not a tool to wrap
			}
			total++
			if alreadyWrapped(e.Raw) {
				wrapped++
			}
			names = append(names, e.Label())
		}
		sort.Strings(names)
		line := fmt.Sprintf("  %s %-46s %d of %d tools routed",
			tick(wrapped == total && wrapped > 0), t.Name, wrapped, total)
		if len(names) > 0 {
			line += "\n      servers: " + strings.Join(names, ", ")
		}
		if note := projectFileNote(project); note != "" {
			line += "\n      " + note
		}
		return line

	case t.Kind == kindJSON && t.Found:
		// Installed, and waiting on a step only a person can take. Without
		// this branch it fell through to "not installed", which is the
		// worst thing status could say about it: somebody reads that as
		// nothing to do, and an unrouted tool sits there until an auditor
		// asks why its traffic is missing.
		return fmt.Sprintf("  ~ %-46s found, needs its base URL set by hand", t.Name)

	case t.Kind == kindManual:
		return fmt.Sprintf("  ~ %-46s not covered by this command", t.Name)

	default:
		return fmt.Sprintf("  ✗ %-46s not installed", t.Name)
	}
}

// shellStatusLine reports the shell this command is running in.
//
// The block being in the profile used to be the whole test, and it was
// the wrong test: a profile can hold the block while the shell reading it
// has no provider key, or has one set after the block, or has the pair in
// a header the gateway never authenticates. Each of those returns 401 on
// every call, and "routed" was the last word anybody would have used for
// it. So the live environment is what is checked — which also means a
// terminal opened before init honestly reads as not yet routed.
func shellStatusLine(t target, c config, getenv func(string) string) string {
	var routed, broken []string
	var detail []string

	// OpenAI: one field, so the two keys travel joined in the bearer.
	switch {
	case getenv("OPENAI_BASE_URL") != c.Origin+"/gw/openai/v1":
		// Not pointed at us in this shell; nothing to say about the key.
	case getenv("OPENAI_API_KEY") == "":
		detail = append(detail, "OpenAI: no OPENAI_API_KEY in this shell. When you set one, pair it:",
			"  "+setEnvLine("OPENAI_API_KEY", c.Key+"~YOUR_OPENAI_KEY"))
	case !paired(getenv("OPENAI_API_KEY"), c.Key):
		broken = append(broken, "OpenAI")
		detail = append(detail, "OpenAI: OPENAI_API_KEY is not paired with your Lyntway key, so every call is refused (401). Set:",
			"  "+setEnvLine("OPENAI_API_KEY", c.Key+"~YOUR_OPENAI_KEY"))
	default:
		routed = append(routed, "OpenAI")
	}

	// Anthropic: its SDK sends ANTHROPIC_API_KEY in x-api-key and
	// ANTHROPIC_AUTH_TOKEN as the bearer. The gateway authenticates the
	// bearer alone, so the Lyntway key goes in the token and the provider
	// key stays where it was.
	switch {
	case getenv("ANTHROPIC_BASE_URL") != c.Origin+"/gw/anthropic":
	case strings.Contains(getenv("ANTHROPIC_API_KEY"), "~"):
		broken = append(broken, "Anthropic")
		detail = append(detail, "Anthropic: ANTHROPIC_API_KEY carries the tilde pair, but Anthropic's SDK sends it in a header",
			"  the gateway does not authenticate, so every call is refused (401). Keep your own key there and set:",
			"  "+setEnvLine("ANTHROPIC_AUTH_TOKEN", c.Key))
	case getenv("ANTHROPIC_API_KEY") == "":
		detail = append(detail, "Anthropic: no ANTHROPIC_API_KEY in this shell; nothing to route until one is set.")
	case getenv("ANTHROPIC_AUTH_TOKEN") != c.Key:
		broken = append(broken, "Anthropic")
		detail = append(detail, "Anthropic: ANTHROPIC_AUTH_TOKEN is not your Lyntway key, so every call is refused (401). Set:",
			"  "+setEnvLine("ANTHROPIC_AUTH_TOKEN", c.Key))
	default:
		routed = append(routed, "Anthropic")
	}

	var mark, summary string
	switch {
	case len(broken) > 0:
		mark, summary = "✗", strings.Join(broken, " and ")+" refused — see below"
	case len(routed) > 0:
		mark, summary = "✓", strings.Join(routed, " and ")+" routed"
	case len(detail) > 0:
		mark, summary = "·", "pointed at Lyntway; no provider key in this shell yet"
	default:
		mark, summary = "·", "configured; open a new terminal for it to take effect"
	}

	lines := []string{fmt.Sprintf("  %s %-46s %s", mark, t.Name, summary)}
	for _, d := range detail {
		lines = append(lines, "      "+d)
	}
	return strings.Join(lines, "\n")
}

// paired reports whether value is our key joined to a non-empty provider
// key. Ours alone with a trailing tilde authenticates and then forwards no
// credential, which the provider reports as a failure on our side.
func paired(value, key string) bool {
	return strings.HasPrefix(value, key+"~") && len(value) > len(key)+1
}

func tick(ok bool) string {
	if ok {
		return "✓"
	}
	return "·"
}

// helpOnly settles the arguments of a command that takes none: --help
// prints the usage and reports that the command must not run, anything
// else is refused.
//
// `undo` and `status` once ignored their arguments entirely, so
// `lyntway undo --help` — typed by somebody who wanted to read what undo
// does before trusting it — performed the undo. device.go records the
// same bug in `device --help`, which installed the agent.
func helpOnly(name string, args []string, usage string) (run bool, err error) {
	for _, a := range args {
		switch a {
		case "--help", "-h", "-help", "help":
			fmt.Fprint(stdout, usage)
			return false, nil
		}
	}
	if len(args) > 0 {
		return false, fmt.Errorf("lyntway %s takes no arguments, not %q; `lyntway %s --help` says what it does", name, args[0], name)
	}
	return true, nil
}

const undoUsage = `lyntway undo — put back every file this tool changed

Usage:
  lyntway undo

Takes out what setup, init, connect, keys migrate, guard --install and
hook install wrote: the fenced blocks in your shell profiles, the MCP
entries in your editors, the prompt hooks, and the .env files keys
migrate rewrote, which come back from their backups. The backups stay
beside each file until you delete them.

It keeps Lyntway's own directory, ~/.lyntway: your sign-in (which holds
your API key), any signing key, your receipts and the installed binaries.
Somebody putting one change back has not asked to lose those.

To remove those as well, run lyntway off. The API key itself stays
active on your account until you revoke it in the console.
`

const statusUsage = `lyntway status — what is configured on this machine, and what is not covered

Usage:
  lyntway status

Signed in, it lists each tool this machine has and whether it reaches
Lyntway, the signing key, the prompt hooks, the guard functions and the
local proxy. Before you sign in, it reports what AI software is on this
machine and what your agents can reach. It changes nothing.
`

func statusCommand(args []string) error {
	if run, err := helpOnly("status", args, statusUsage); !run {
		return err
	}
	return status()
}

func undoCommand(args []string) error {
	if run, err := helpOnly("undo", args, undoUsage); !run {
		return err
	}
	return undo()
}

func undo() error {
	fmt.Fprint(stdout, "\nPutting things back…\n\n")
	var restored int

	for _, t := range scan() {
		if t.Path == "" || !exists(t.Path) {
			continue
		}
		switch t.Kind {
		case kindEnv:
			body, err := os.ReadFile(t.Path)
			if err != nil {
				continue
			}
			hasInit := strings.Contains(string(body), markerStart)
			hasGuard := strings.Contains(string(body), guardAliasOpen)
			// Either marker is reason to edit. Until 26 Dec 2026 only the
			// init marker was, so a profile holding just the guard block —
			// somebody who ran `guard --install` and never `init` — was
			// skipped, and undo and off both left the functions in place
			// while the block's own comment promised undo removed them.
			if !hasInit && !hasGuard {
				continue
			}
			// Both fenced blocks come out, and the backup is not
			// restored, so anything else added to the profile since is
			// kept. `guard --install` writes a second block under its own
			// markers, and undo removed only the first — then restored the
			// profile wholesale from the backup two steps below, which put
			// the first block back and discarded every edit made since.
			next := string(body)
			if hasInit {
				next = removeBlock(next)
			}
			if hasGuard {
				var ok bool
				if next, ok = stripGuardAliasBlock(next); !ok {
					fmt.Fprintf(stdout, "  ✗ %s — the lyntway guard block has no closing marker, so it was\n"+
						"    edited by hand; remove it yourself rather than letting this guess where it ends\n", t.Path)
				}
			}
			if next == string(body) {
				continue
			}
			if err := os.WriteFile(t.Path, []byte(next), 0o600); err != nil {
				fmt.Fprintf(stdout, "  ✗ %s — %v\n", t.Path, err)
				continue
			}
			fmt.Fprintf(stdout, "  ✓ %s\n", t.Path)
			restored++

		case kindMCP:
			// Unwrapped, not restored from the backup: see unwrapMCP.
			changed, err := unwrapMCP(t.Path)
			if err != nil {
				fmt.Fprintf(stdout, "  ✗ %s — %v\n", t.Name, err)
				continue
			}
			if len(changed) > 0 {
				fmt.Fprintf(stdout, "  ✓ %s — %s\n", t.Name, strings.Join(changed, ", "))
				restored++
			}
		}
	}

	// An older init wrapped servers in ~/.claude/settings.json, the file it
	// wrongly took for Claude Code's. Only the server map is touched here;
	// the hooks in that file are removeHooksEverywhere's.
	if legacy := legacyClaudeCodeSettings(); exists(legacy) {
		if changed, err := unwrapMCP(legacy); err != nil {
			fmt.Fprintf(stdout, "  ✗ %s — %v\n", legacy, err)
		} else if len(changed) > 0 {
			fmt.Fprintf(stdout, "  ✓ %s — %s\n", legacy, strings.Join(changed, ", "))
			restored++
		}
		if ok, err := removeLyntwayMCPEntry(legacy); err == nil && ok {
			fmt.Fprintf(stdout, "  ✓ %s — removed lyntway tool server\n", legacy)
			restored++
		}
	}

	// Files `keys migrate` rewrote are restored from their backups, since
	// the rewrite changed lines outside the fenced block.
	n, err := undoRecorded()
	if err != nil {
		fmt.Fprintf(stdout, "  ✗ %v\n", err)
	}
	restored += n

	// After the settings restore above, not before: a backup that
	// predates `hook install` has no hook in it, and one written after it
	// has, so the entry is taken out of whatever was just put back.
	restored += removeHooksEverywhere()

	// The "lyntway" tool server entry was added beside the wrapped
	// servers, and backup restore usually takes it out — but a missing
	// backup leaves it behind, so strip it directly.
	for _, t := range scan() {
		if t.Kind != kindMCP || t.Path == "" || !exists(t.Path) {
			continue
		}
		if ok, err := removeLyntwayMCPEntry(t.Path); err != nil {
			fmt.Fprintf(stdout, "  ✗ %s — %v\n", t.Name, err)
		} else if ok {
			fmt.Fprintf(stdout, "  ✓ %s — removed lyntway tool server\n", t.Name)
			restored++
		}
	}

	// Remove ~/.lyntway/bin from PATH so it does not outlive the install.
	if h := home(); h != "" {
		binDir := filepath.Join(h, ".lyntway", "bin")
		// Ticked only when the PATH really changed. On macOS and Linux
		// there is no user PATH to edit — the profile block carried the
		// export and came out above — and the old unconditional tick made
		// undo on an untouched machine report one change and never say
		// "Nothing to put back".
		changed, err := removeFromUserPath(binDir)
		switch {
		case err != nil:
			fmt.Fprintf(stdout, "  ✗ PATH — %v\n", err)
		case changed:
			fmt.Fprintln(stdout, "  ✓ PATH — removed ~/.lyntway/bin")
			restored++
		}
	}

	// Remove scheduled tasks that the on-device agent or its proxy
	// guardian created. Without this, a person who runs `lyntway undo`
	// instead of `lyntway device uninstall` is left with tasks that fire
	// into binaries that no longer exist, producing an error popup on
	// every login.
	removeAutoStartFn()

	if restored == 0 {
		fmt.Fprintln(stdout, "  Nothing to put back.")
		return nil
	}
	fmt.Fprintf(stdout, "\nDone. Backups are left in place; delete them when you are satisfied.\n")
	fmt.Fprintln(stdout, "Open a new terminal for the shell settings to take effect.")
	return nil
}

// writeUnknownCommand says which build is running and how to get a newer
// one.
//
// A tester ran `npx lyntway secure` against a build predating the command
// and read "no command called \"secure\"" as the product not having the
// feature — on the day the npm page told them to run it. npx reuses what
// it already has, a global install or its own cache, so an old binary
// answering a new instruction is the ordinary case rather than the odd
// one, and the message that met them named no way through.
func writeUnknownCommand(w io.Writer, name string) {
	fmt.Fprintf(w, "lyntway: no command called %q\n", name)
	fmt.Fprintf(w, "This is lyntway %s. If you expected %q, it may have arrived in a later\n", version, name)
	fmt.Fprintf(w, "release than the one running here — `npx lyntway@latest %s`, or `brew upgrade\n", name)
	fmt.Fprintf(w, "lyntway`. The commands this build has are below.\n\n")
}

// setEnvLine is how to set a variable in the shell the reader is using.
//
// Every one of these printed `export NAME="value"` on Windows, where it
// is not a command. The first Windows tester was shown it directly under
// a line confirming their PowerShell profile had been written — advice in
// one language about a file in another.
//
// PowerShell is decided by the platform rather than the profile path
// here, because this is about the terminal somebody is typing into, not
// about a file being edited.
func setEnvLine(name, value string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`$env:%s = "%s"`, name, value)
	}
	return fmt.Sprintf(`export %s="%s"`, name, value)
}
