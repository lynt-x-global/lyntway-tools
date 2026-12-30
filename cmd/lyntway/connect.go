package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lynt-x-global/lyntway-tools/agentsecrets"
	"github.com/lynt-x-global/lyntway-tools/detect"
)

// `lyntway connect` — the developer's front door: from a project directory
// to the first request that went through Lyntway, in about a minute.
//
// # The order, and why it is this order
//
//  1. Look, with no account and no network. What is in the project and in
//     the coding agents' own files is worth knowing whether or not the
//     person ever signs up, and a first screen that asks for an account
//     before saying anything is a sign-up wall.
//  2. Name the provider keys in the .env files — providers and variables,
//     never values.
//  3. Sign in, only if this machine is not already, through the browser
//     link `lyntway login` uses. No password is ever typed here.
//  4. Ask, once, before any key leaves the machine. Default no.
//  5. Make one request through the gateway with what the .env now holds,
//     to the provider's model list, which spends no tokens.
//  6. Say what is covered and what is not.
//
// Nothing before step 4 sends a provider key anywhere, and when this
// machine is already signed in nothing before step 4 touches the network
// at all. connect_test.go holds both of those against a server that
// records every request.
//
// # Why the asking is not a picker
//
// Connecting used to mean opening a console, browsing 385 provider cards,
// clicking one, and pasting a key. Every step of that asks the person to
// tell us something we can already see: the keys are on their disk and
// the catalog knows which provider a key belongs to from the characters it
// starts with. So this offers a list and asks yes or no.
//
// # Why it changes nothing itself
//
// The only mutation is `keys migrate`, called as it is: already tested
// against the files it rewrites, and already recorded so `lyntway undo`
// — and `lyntway connect --undo`, which is the same restore narrowed to
// this directory — can put each file back byte for byte. A connect
// command that wrote its own changes would be a new thing for undo to
// miss, and the rule this tool is held to is that nobody is ever stuck
// with a machine they cannot put back.

// connectFindings is what one project offers to connect.
type connectFindings struct {
	// Migratable are keys `keys migrate` can move into Lyntway.
	Migratable []keyHit
	// Named is every other key found: recognised by the deterministic
	// rules or by the catalog, and not movable from here — nothing in
	// this tool holds a Stripe key for anybody.
	//
	// It is everything that is not migratable, deliberately. The first
	// version bucketed by Upstream and Catalog and silently dropped
	// anything with neither, which is how a live Stripe key found by the
	// gateway's own rules appeared in `lyntway scan` and not here. A
	// screen that shows fewer keys than the scanner found teaches people
	// the scanner is wrong.
	Named []keyHit
	// Scanned is how many files the project scan read, and ScanErr is set
	// when the walk did not finish, so "nothing found" is never said
	// about files that were never opened.
	Scanned int
	Skipped int
	ScanErr error
	// Routable are the tools on this machine `init` could point at
	// Lyntway. connect does not route them — it is about one project —
	// and names them under what it did not cover.
	Routable []target
	// MCP is what the agents on this machine are configured to reach.
	MCP mcpDiscovery
}

func takeConnectFindings(dir string) connectFindings {
	var f connectFindings

	hits, scanned, skipped, err := scanPaths([]string{dir})
	f.Scanned, f.Skipped, f.ScanErr = scanned, len(skipped), err
	for _, h := range hits {
		if h.Upstream != "" {
			f.Migratable = append(f.Migratable, relativeTo(dir, h))
			continue
		}
		f.Named = append(f.Named, relativeTo(dir, h))
	}

	for _, t := range scan() {
		if t.Found && t.Kind != kindManual {
			f.Routable = append(f.Routable, t)
		}
	}

	h := currentHost(false)
	f.MCP = discoverMCP(mcpSources(h, projectRoots(h)))
	return f
}

func printConnectFindings(f connectFindings) {
	files := fmt.Sprintf("%d file%s read", f.Scanned, pluralS(f.Scanned))
	if f.Skipped > 0 {
		files += fmt.Sprintf(", %d skipped as binary or too large (`lyntway scan` names them)", f.Skipped)
	}
	switch n := len(f.Migratable) + len(f.Named); {
	case f.ScanErr != nil:
		fmt.Fprintf(stdout, "   This project: the scan stopped early (%v); %s.\n", f.ScanErr, files)
	case n == 0:
		fmt.Fprintf(stdout, "   This project: no credentials in the %s.\n", files)
	default:
		fmt.Fprintf(stdout, "   This project: %d credential%s in the %s\n", n, pluralS(n), files)
	}
	// Widths from what is printed, not fixed. A fixed 26 for the label
	// pushed "Password in a connection URL" two characters into the next
	// column, and the row stopped lining up with the ones above it.
	all := append(append([]keyHit{}, f.Migratable...), f.Named...)
	whereW, labelW := 20, 16
	for _, h := range all {
		whereW = max(whereW, utf8.RuneCountInString(fmt.Sprintf("%s:%d", h.File, h.Line)))
		labelW = max(labelW, utf8.RuneCountInString(h.Label))
	}
	row := func(h keyHit, what string) {
		where := fmt.Sprintf("%s:%d", h.File, h.Line)
		fmt.Fprintf(stdout, "     %-*s %-*s …%s   %s\n", whereW, where, labelW, h.Label, h.Last4, what)
	}
	for _, h := range f.Migratable {
		row(h, movableWhere(h.File))
	}
	for _, h := range f.Named {
		row(h, "recognised, not moved from here")
	}

	if len(f.MCP.Servers) > 0 {
		withCred := 0
		for _, s := range f.MCP.Servers {
			if s.HasCredentials {
				withCred++
			}
		}
		fmt.Fprintf(stdout, "   MCP servers your agents are configured to reach: %d", len(f.MCP.Servers))
		if withCred > 0 {
			fmt.Fprintf(stdout, ", %d with a credential in the config", withCred)
		}
		fmt.Fprintln(stdout)
	}
}

// movableWhere says what connect can do about a provider key, which
// depends on the file as much as the key.
//
// The scanner marks every OpenAI-shaped key as one `keys migrate` could
// hold, and the first run of this screen said "can be moved into Lyntway"
// beside the placeholder in .env.example — a file migrate never opens, on
// purpose — and would have said it beside a key hardcoded in source, which
// no rewrite of a .env reaches.
func movableWhere(file string) string {
	base := filepath.Base(file)
	switch {
	case strings.HasPrefix(base, ".env.example") || strings.HasPrefix(base, ".env.sample") || strings.HasPrefix(base, ".env.template"):
		return "an example file; never moved"
	case contains(envFiles, base):
		return "can be moved into Lyntway"
	default:
		return "not in a .env file, so not moved; code holding it is not covered"
	}
}

// historySummary is the one line step 1 says about the coding agents'
// own files: how many credentials they have already seen.
type historySummary struct {
	Credentials int
	Files       int
	Unread      int
	// Stopped is how many files were left unread because the time budget
	// ran out, and Budget is that budget.
	Stopped int
	Budget  time.Duration
	Err     error

	// Classes counts the credentials by class, and Places is how many
	// files held one. The first run's summary needs both; nothing else in
	// here names a file or a value, and these do not either.
	Classes map[string]int
	Places  int
}

// connectHistory reads what the coding agents on this machine wrote to
// disk — the same read `lyntway history` does, with the same allowlist —
// and keeps only the counts. The list belongs to `lyntway history`; a
// front door that printed every sighting would bury the question it is
// about to ask.
var connectHistory = func(budget time.Duration) historySummary {
	home, err := os.UserHomeDir()
	if err != nil {
		return historySummary{Err: err}
	}
	sources := agentsecrets.Sources(agentsecrets.Host{
		GOOS:         runtime.GOOS,
		Home:         home,
		AppData:      os.Getenv("APPDATA"),
		LocalAppData: os.Getenv("LOCALAPPDATA"),
	})
	opts := agentsecrets.ScanOptions{MostRecentFirst: true, Progress: historyProgress(time.Now(), stderrIsTerminal())}
	if budget > 0 {
		opts.Deadline = time.Now().Add(budget)
	}
	res := agentsecrets.ScanWith(sources, agentsecrets.DefaultRules(), opts)
	clearProgress()
	allow, err := agentsecrets.LoadAllow(filepath.Join(home, ".lyntway"))
	if err != nil {
		// Reported rather than read as "allows nothing", for the reason
		// `lyntway history` gives: the two look the same and are not.
		return historySummary{Err: fmt.Errorf("reading the allowlist: %w", err)}
	}
	res = res.Excluding(allow)
	creds := res.Credentials()
	classes := map[string]int{}
	for _, c := range creds {
		classes[c.Class]++
	}
	places := map[string]bool{}
	for _, f := range res.Findings {
		places[f.Path] = true
	}
	return historySummary{Credentials: len(creds), Files: res.Files, Unread: len(res.Unread),
		Stopped: res.Stopped, Budget: budget, Classes: classes, Places: len(places)}
}

// historyProgress is the counter step 1 prints while it reads, on stderr
// and only to a terminal: a script reading stdout gets the summary and
// nothing else. Throttled by time rather than by file, because the files
// that take longest are the ones a per-file counter stalls on.
func historyProgress(started time.Time, terminal bool) func(files, total int, bytes int64) {
	if !terminal {
		return nil
	}
	var last time.Time
	return func(files, total int, bytes int64) {
		now := time.Now()
		if now.Sub(last) < 200*time.Millisecond && files != total {
			return
		}
		last = now
		fmt.Fprintf(os.Stderr, "\r\033[K   reading your coding agents' files… %d of %d, %d MB, %s",
			files, total, bytes>>20, now.Sub(started).Round(time.Second))
	}
}

func printHistorySummary(h historySummary) {
	switch {
	case h.Err != nil:
		fmt.Fprintf(stdout, "   Your coding agents' own files: not read (%v).\n", h.Err)
	case h.Stopped > 0:
		// Never "none": what was left unread is the larger part of the
		// claim, and it is said before anything is said about the rest.
		found := "none in those"
		if h.Credentials > 0 {
			found = fmt.Sprintf("%d credential%s already seen in those", h.Credentials, pluralS(h.Credentials))
		}
		fmt.Fprintf(stdout, "   Your coding agents' own files: scan stopped after %d file%s (%s budget), %d left unread;\n"+
			"     %s, most recent first. Run `lyntway history` for the rest.\n",
			h.Files, pluralS(h.Files), h.Budget, h.Stopped, found)
	case h.Credentials > 0:
		fmt.Fprintf(stdout, "   Your coding agents' own files: %d credential%s already seen in %d file%s read — `lyntway history` lists them.\n",
			h.Credentials, pluralS(h.Credentials), h.Files, pluralS(h.Files))
	default:
		fmt.Fprintf(stdout, "   Your coding agents' own files: none in the %d file%s read.\n", h.Files, pluralS(h.Files))
	}
	// "None" over files that could not be opened is a claim about files
	// nobody read, so the gap is said beside it.
	if h.Err == nil && h.Unread > 0 {
		fmt.Fprintf(stdout, "     %d file%s could not be read; `lyntway history` names them.\n", h.Unread, pluralS(h.Unread))
	}
}

// providerName is how a provider is called on a screen.
func providerName(upstream string) string {
	switch upstream {
	case "openai":
		return "OpenAI"
	case "anthropic":
		return "Anthropic"
	case "gemini":
		return "Google Gemini"
	case "xai":
		return "xAI"
	case "mistral":
		return "Mistral"
	case "groq":
		return "Groq"
	case "composio":
		return "Composio"
	case "arcade":
		return "Arcade"
	}
	return upstream
}

// printNotMoved names the keys this command leaves where they are, and
// the databases among them that have somewhere to go.
func printNotMoved(named []keyHit) {
	if n := len(named); n > 0 {
		// One sentence that says why. It used to say "nothing here holds a
		// credential for that provider" beside a Groq key, which the
		// gateway routes, and then pointed at "the catalog entry named
		// above", which nothing above had named.
		fmt.Fprintf(stdout, "   %d other credential%s in this project %s not moved: this command moves only\n"+
			"   model-provider keys (%s) out of .env files; store any other key in the console,\n"+
			"   under Integrations → Providers.\n", n, pluralS(n), map[bool]string{true: "is", false: "are"}[n == 1],
			movableProviders())
	}

	// The databases among them have somewhere to go, and this screen is
	// where somebody is looking. Before the gateway could be reached
	// without an account they were listed under "not moved" and that was
	// the end of it, which is how a working 4,814-line database proxy
	// stayed invisible to everybody who ran this command.
	if urls := connectableURLs(named); len(urls) > 0 {
		noun := "are database connection strings"
		if len(urls) == 1 {
			noun = "is a database connection string"
		}
		fmt.Fprintf(stdout, "   %d of those %s, and those can be proxied from\n"+
			"   here with no account — the receipts are signed on this machine:\n",
			len(urls), noun)
		for i, u := range urls {
			if i == 3 {
				fmt.Fprintf(stdout, "     … and %d more.\n", len(urls)-3)
				break
			}
			fmt.Fprintf(stdout, "     lyntway connect %s\n", u)
		}
	}
}

// movableProviders names, for a screen, the providers whose keys this
// command moves — read from providerShapes, so a provider added there is
// named here without a second edit.
func movableProviders() string {
	var names []string
	seen := map[string]bool{}
	for _, p := range providerShapes {
		if p.Upstream == "composio" || p.Upstream == "arcade" || seen[p.Upstream] {
			continue // tool platforms, not model providers
		}
		seen[p.Upstream] = true
		names = append(names, providerName(p.Upstream))
	}
	return strings.Join(names, ", ")
}

// connectableURLs names the database connection strings among the keys
// that cannot be migrated, as a command somebody can paste.
//
// Reads the value's own file rather than the finding, because the scanner
// deliberately keeps the credential out of keyHit — so the line printed
// here has to be a redacted form rebuilt from the file, and a file that
// has changed since the scan simply yields nothing.
func connectableURLs(named []keyHit) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range named {
		if h.Class != string(detect.ClassURLPassword) {
			continue
		}
		body, err := os.ReadFile(h.File)
		if err != nil {
			continue
		}
		lines := strings.Split(string(body), "\n")
		if h.Line < 1 || h.Line > len(lines) {
			continue
		}
		for _, field := range strings.Fields(lines[h.Line-1]) {
			if i := strings.Index(field, "://"); i <= 0 {
				continue
			}
			// Strip an assignment, quotes and a trailing comma, which is
			// what a .env line and a source literal respectively put
			// around the value.
			if i := strings.IndexByte(field, '='); i >= 0 && !strings.Contains(field[:i], "://") {
				field = field[i+1:]
			}
			field = strings.Trim(field, `"',;`)
			c, err := readConnectable(field)
			if err != nil || c.Kind != kindDatabase {
				continue
			}
			if red := c.Redacted(); !seen[red] {
				seen[red] = true
				out = append(out, red)
			}
		}
	}
	return out
}

// connectOptions are the flags of `lyntway connect` with no target.
type connectOptions struct {
	// Yes answers the one question in advance, for a script. Without it
	// and without a terminal to ask at, nothing is moved.
	Yes bool
	// Replace lets a key in this project replace the one the organisation
	// already stores for the same provider. Never implied by Yes: a stored
	// key may be what another project runs on.
	Replace bool
	// URL is where to sign in when this machine is not signed in yet.
	URL string
	// ScanBudget bounds the read of the coding agents' own files in step
	// 1. Zero means no limit.
	ScanBudget time.Duration
}

// defaultScanBudget is how long step 1 spends on the coding agents' files.
// A machine with a long Claude Code history took six minutes, in silence,
// before connect said anything else; `lyntway history` is where the whole
// read belongs.
const defaultScanBudget = 20 * time.Second

func connectUsage() {
	fmt.Fprint(os.Stderr, "lyntway connect — from this project to the first request through Lyntway\n\n"+
		"Usage:\n"+
		"  lyntway connect [--yes] [--replace] [--url URL] [--scan-budget 20s]\n"+
		"                                        move this project's provider keys and test them\n"+
		"  lyntway connect --undo                put this project's .env files back\n"+
		"  lyntway connect <url> [--yes]         put Lyntway in front of one database or API\n\n"+
		"With no argument, in a project directory:\n"+
		"  1. scans the project and your coding agents' own files for credentials —\n"+
		"     on this machine, sending nothing;\n"+
		"  2. names the provider keys in the .env files (.env.example is never read);\n"+
		"  3. signs you in through the browser if this machine is not signed in —\n"+
		"     no password is typed here;\n"+
		"  4. asks before any key leaves the machine (default no). On yes, the keys\n"+
		"     are stored with Lyntway and only the lines that held them change; every\n"+
		"     other line is left byte for byte, and the file is backed up beside itself;\n"+
		"  5. makes one request through the gateway with the new settings, to the\n"+
		"     provider's model list, which spends no tokens;\n"+
		"  6. says what is covered and what is not.\n\n"+
		"Without a terminal, keys are moved only with --yes. Under --yes a key the\n"+
		"organisation already stores for a provider is never replaced: the .env is\n"+
		"pointed at Lyntway and uses the stored key, and nothing is uploaded for it.\n"+
		"--replace replaces it instead. --scan-budget bounds the read of your coding\n"+
		"agents' files in step 1 (0 for no limit); `lyntway history` reads all of them.\n\n"+
		"`lyntway connect --undo`\n"+
		"restores this directory's files from their backups; the keys stay stored with\n"+
		"Lyntway until you remove them in the console.\n\n"+
		"With a URL: a PostgreSQL, MySQL or MongoDB connection string, or an HTTP\n"+
		"API's base address. Needs no account — the receipts are signed on this\n"+
		"machine.\n")
}

func connectCommand(args []string) error {
	opts := connectOptions{ScanBudget: defaultScanBudget}
	undo := false
	var named []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes" || a == "-y":
			opts.Yes = true
		case a == "--undo":
			undo = true
		case a == "--replace":
			opts.Replace = true
		case a == "--scan-budget" || strings.HasPrefix(a, "--scan-budget="):
			v, inline := strings.CutPrefix(a, "--scan-budget=")
			if !inline {
				if i+1 >= len(args) {
					return fmt.Errorf("--scan-budget needs a duration: --scan-budget 20s, or 0 for no limit")
				}
				i++
				v = args[i]
			}
			d, err := time.ParseDuration(v)
			if v == "0" {
				d, err = 0, nil
			}
			if err != nil || d < 0 {
				return fmt.Errorf("--scan-budget needs a duration such as 20s or 2m, or 0 for no limit, not %q", v)
			}
			opts.ScanBudget = d
		case a == "--url":
			if i+1 >= len(args) {
				return fmt.Errorf("--url needs an address: --url https://lyntway.com")
			}
			i++
			opts.URL = args[i]
		case strings.HasPrefix(a, "--url="):
			opts.URL = strings.TrimPrefix(a, "--url=")
		case a == "--help" || a == "-h":
			connectUsage()
			return nil
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("lyntway connect takes a URL, --yes, --replace, --undo, --url or --scan-budget, not %q", a)
			}
			named = append(named, a)
		}
	}

	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	if undo {
		if len(named) > 0 {
			return fmt.Errorf("--undo puts back this directory's files; it takes no target")
		}
		return connectUndo(dir)
	}

	// A named target is a different command from discovery: the person
	// has already decided what they want, so nothing is searched for and
	// nothing else on the machine is touched.
	if len(named) > 0 {
		if len(named) > 1 {
			return fmt.Errorf("one thing at a time: %d were named", len(named))
		}
		return connectOne(named[0], opts.Yes)
	}
	return connectProject(dir, opts)
}

// accountQuestion is asked before connect opens a browser on a machine with
// no key. "Done" is the word the approval page at /link ends on, so the
// person knows which page to wait for before coming back.
const accountQuestion = "\n   Create a free account or sign in? Your browser opens; come back here when it says done. [Y/n] "

// connectSignIn is `lyntway login`, a variable so a test can stand in for
// the browser and see exactly when, in the order, sign-in happens.
var connectSignIn = login

// errNoTerminal is the refusal to move keys with nobody to ask.
var errNoTerminal = errors.New("not moving any key: there is no terminal to ask at. " +
	"Run this in a terminal, or pass --yes to agree in advance")

// connectProject is the six steps, in order.
func connectProject(dir string, opts connectOptions) error {
	fmt.Fprint(stdout, "\nlyntway connect\n")

	// ── 1. Look. No account, no network. ──
	fmt.Fprint(stdout, "\n1. What is here — read on this machine; nothing has been sent anywhere\n\n")
	f := takeConnectFindings(dir)
	printConnectFindings(f)
	printHistorySummary(connectHistory(opts.ScanBudget))

	// ── 2. Name the provider keys. Still nothing sent. ──
	//
	// Read with the key this machine already holds, when it holds one, so
	// a line an earlier run rewrote reads as already routed rather than
	// as a key to move. loadConfig reads the disk and the environment;
	// it does not call anybody.
	c, cerr := loadConfig()
	known := ""
	if cerr == nil {
		known = c.Key
	}
	fmt.Fprint(stdout, "\n2. Provider keys in this project's .env files\n\n")
	cands, err := findCandidates(dir, nil, known)
	if err != nil && !strings.HasPrefix(err.Error(), "no .env file") {
		return err
	}
	var movable []candidate
	for _, it := range cands {
		where := filepath.Base(it.File)
		if it.Skip != "" {
			fmt.Fprintf(stdout, "   · %-24s in %-12s %s\n", it.Var, where, it.Skip)
			continue
		}
		fmt.Fprintf(stdout, "   → %-14s %-24s in %s\n", providerName(it.Upstream), it.Var, where)
		movable = append(movable, it)
	}
	if len(movable) == 0 {
		if err != nil {
			fmt.Fprintf(stdout, "   No .env file here (%s are read; .env.example never is).\n", strings.Join(envFiles, ", "))
		} else {
			fmt.Fprint(stdout, "   None that Lyntway can hold.\n")
		}
		if len(f.Named) > 0 {
			fmt.Fprintln(stdout)
			printNotMoved(f.Named)
		}
		fmt.Fprint(stdout, "\nNothing was changed. `lyntway init` routes the AI tools on this machine,\n"+
			"and `lyntway status` says what is covered and what is not.\n")
		return nil
	}
	if len(f.Named) > 0 {
		fmt.Fprintln(stdout)
		printNotMoved(f.Named)
	}

	// Refused here, before sign-in, so a script without --yes neither
	// starts a browser link nobody will approve nor moves anything.
	if !opts.Yes && !stdinIsTerminal() {
		return errNoTerminal
	}

	// ── 3. Sign in, only if needed. ──
	fmt.Fprint(stdout, "\n3. Account\n")
	if cerr != nil || c.Key == "" {
		if !firstRunWanted() {
			// The settings file is there and unreadable. Signing in over
			// it would hide the damage; the error says what to do.
			return cerr
		}
		fmt.Fprint(stdout, "   This machine is not signed in. No password is typed here: the browser\n"+
			"   signs you in, or makes a free account, and the Lyntway key comes straight\n"+
			"   back to this terminal.\n")
		// Asked, not assumed. Everything above needed no account, and the
		// first-run report used to end with a browser opening by itself,
		// which read as the scan having been a way to get somebody to sign
		// up. Most people at this line have no account, so the question
		// names that first; "sign in" alone sent them to a form for an
		// account they did not have. Under --yes the question was answered
		// in advance.
		if !opts.Yes && !askYes(accountQuestion) {
			fmt.Fprint(stdout, "Nothing was moved, and every file is as it was. Run `lyntway connect` again\n"+
				"when you want an account; the scan above needs none.\n")
			return nil
		}
		var loginArgs []string
		if opts.URL != "" {
			loginArgs = append(loginArgs, "--url", opts.URL)
		}
		prevAgain := linkAgain
		linkAgain = "lyntway connect"
		err := connectSignIn(loginArgs)
		linkAgain = prevAgain
		if err != nil {
			return fmt.Errorf("signing in: %w. Nothing was moved", err)
		}
		if c, err = loadConfig(); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "   Signed in to %s.\n", c.Origin)
	}

	// ── 4. Ask. Default no. ──
	n := len(movable)
	fmt.Fprint(stdout, "\n4. Moving the keys\n")
	fmt.Fprint(stdout, "   Sealed means encrypted at rest with a key the service holds — not a key you\n"+
		"   hold. The backup written beside each file is the only other copy.\n")
	agreed := opts.Yes
	// Whether the server can route each provider is not known yet: nothing
	// reaches the network before this answer, signed in or not, and asking
	// the server which routes it has is reaching it. So the question does
	// not promise the count, and migrateProject asks the server before
	// anything is sent and names whatever it cannot take.
	prompt := fmt.Sprintf("\nMove %d provider key%s to Lyntway? %s stored sealed for your organisation, "+
		"and your .env will use one Lyntway key and the Lyntway address instead. A key for a provider "+
		"this server has no route for stays where it is. [y/N] ", n, pluralS(n), plural(n, "It will be", "They will be"))
	if opts.Yes {
		fmt.Fprint(stdout, strings.TrimSuffix(prompt, " [y/N] ")+" — yes, from --yes\n")
	} else {
		agreed = ask(prompt)
	}
	if !agreed {
		fmt.Fprint(stdout, "Nothing was moved, and every file is as it was.\n")
		return nil
	}

	consented := map[string]bool{}
	for _, it := range movable {
		consented[it.File+"\x00"+it.Var] = true
	}
	moved, err := migrateProject(dir, c, migrateOptions{
		Yes: true,
		// A key the server already holds for the same provider is asked
		// about by migrate itself; under --yes nobody is there to answer.
		// The answer that changes nothing another project depends on is
		// to leave the stored key as it is — and still point this .env at
		// Lyntway, so the stored key is the one used. Leaving the file
		// alone too ended in "Nothing was changed", which is not what
		// anybody running connect --yes wanted. --replace is the only way
		// a stored key is replaced.
		Keep:      opts.Yes && !opts.Replace,
		UseStored: opts.Yes && !opts.Replace,
		Replace:   opts.Replace,
		Started:   time.Now(),
		Only:      func(it candidate) bool { return consented[it.File+"\x00"+it.Var] },
		Again:     "lyntway connect",
	})
	if err != nil {
		return err
	}
	if len(moved) == 0 {
		fmt.Fprint(stdout, "\nNo file was changed, so there is nothing to test.\n")
		if opts.Yes {
			fmt.Fprint(stdout, "No key could be stored or pointed at Lyntway; the lines above say why.\n")
		}
		printConnectCoverage(c, nil, f.Routable)
		return nil
	}
	fmt.Fprint(stdout, "\nTo put the files back: lyntway connect --undo\n")

	// ── 5. Prove it. ──
	failed := proveConnected(c, moved)

	// ── 6. Say what is covered. ──
	printConnectCoverage(c, moved, f.Routable)
	if failed > 0 {
		return fmt.Errorf("%d test request%s did not succeed; the .env change is in place and `lyntway connect --undo` reverses it",
			failed, pluralS(failed))
	}
	return nil
}

// probeClient bounds the one test request. A model list answers in well
// under a second; anything slower is a network problem worth reporting.
var probeClient = &http.Client{Timeout: 20 * time.Second}

// connectProbe is the request that proves one provider is reached through
// the gateway, built from what the rewritten .env holds — the variables
// the provider's SDK will read, not what this tool believes it wrote.
type connectProbe struct {
	Upstream string
	URL      string
	Header   http.Header
	// Skip says why no request is made for this provider.
	Skip string
}

// modelListPath is each provider's model list below the base URL its SDK
// is given. A model list is the one call every provider answers with no
// tokens spent, which is why it is the test: proving the route must not
// cost the customer anything.
var modelListPath = map[string]string{
	"openai":    "/models", // its base URL carries /v1 already
	"anthropic": "/v1/models",
	"gemini":    "/v1/models",
	"xai":       "/v1/models",
	"mistral":   "/v1/models",
	"groq":      "/openai/v1/models",
}

// planProbe builds the test request for one migrated key.
func planProbe(c config, it candidate, env map[string]string) connectProbe {
	p := connectProbe{Upstream: it.Upstream, Header: http.Header{}}
	path, ok := modelListPath[it.Upstream]
	if !ok {
		p.Skip = "has no request this tool knows to be free, so none was made"
		return p
	}
	baseVar := baseURLVar(it.Upstream, it.Var)
	base := strings.TrimRight(env[baseVar], "/")
	// A base URL set on purpose to somewhere else is left alone by the
	// rewrite, and then this key's SDK does not come here at all. Testing
	// the gateway directly would report a route the application does not
	// take.
	if !strings.HasPrefix(base, strings.TrimRight(c.Origin, "/")+"/") {
		p.Skip = fmt.Sprintf("%s points at %s, not at Lyntway, so this SDK still goes there; "+
			"change that line to %s", baseVar, base, gatewayURL(c.Origin, it.Upstream))
		return p
	}
	p.URL = base + path
	switch it.Upstream {
	case "anthropic":
		// The SDK sends ANTHROPIC_AUTH_TOKEN as the bearer; see rewriteEnv.
		p.Header.Set("Authorization", "Bearer "+env["ANTHROPIC_AUTH_TOKEN"])
		p.Header.Set("anthropic-version", "2023-06-01")
	case "gemini":
		p.Header.Set("x-goog-api-key", env[it.Var])
	default:
		p.Header.Set("Authorization", "Bearer "+env[it.Var])
	}
	return p
}

// envValues reads one .env file's assignments, the last definition of a
// variable winning.
func envValues(path string) map[string]string {
	out := map[string]string{}
	body, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range parseEnv(string(body)) {
		if l.Key != "" {
			out[l.Key] = l.Value
		}
	}
	return out
}

// proveConnected makes one request per provider moved, and returns how
// many did not succeed.
func proveConnected(c config, moved []candidate) int {
	fmt.Fprint(stdout, "\n5. Proving it — one request per provider through the gateway, to the model\n"+
		"   list, which spends no tokens\n\n")
	failed := 0
	seen := map[string]bool{}
	for _, it := range moved {
		if seen[it.Upstream] {
			continue
		}
		seen[it.Upstream] = true
		p := planProbe(c, it, envValues(it.File))
		name := providerName(it.Upstream)
		if p.Skip != "" {
			fmt.Fprintf(stdout, "   · %s: %s.\n", name, p.Skip)
			continue
		}
		req, err := http.NewRequest(http.MethodGet, p.URL, nil)
		if err != nil {
			fmt.Fprintf(stdout, "   ✗ %s: %v\n", name, err)
			failed++
			continue
		}
		req.Header = p.Header
		resp, err := probeClient.Do(req)
		if err != nil {
			fmt.Fprintf(stdout, "   ✗ %s: could not reach %s: %v\n", name, c.Origin, err)
			failed++
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		rcpt := resp.Header.Get("X-Lyntway-Receipt")
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			fmt.Fprintf(stdout, "   ✓ %s answered through Lyntway (GET %s → %d)", name, strings.TrimPrefix(p.URL, c.Origin), resp.StatusCode)
			if rcpt != "" {
				fmt.Fprintf(stdout, ", receipt %s", rcpt)
			}
			fmt.Fprintln(stdout)
		case rcpt != "":
			// The gateway forwarded it and signed a receipt, so the
			// refusal is the provider's — of the key Lyntway now holds.
			fmt.Fprintf(stdout, "   ✗ %s refused the request Lyntway forwarded (%d, receipt %s): %s\n", name, resp.StatusCode, rcpt, apiMessage(resp.StatusCode, raw))
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				fmt.Fprintf(stdout, "     That is the provider refusing the key that was in your .env; it may be revoked or for another account.\n")
			}
			failed++
		default:
			fmt.Fprintf(stdout, "   ✗ %s: Lyntway answered %d and forwarded nothing: %s\n", name, resp.StatusCode, apiMessage(resp.StatusCode, raw))
			failed++
		}
	}
	fmt.Fprintf(stdout, "\n   See it: %s/traffic\n", strings.TrimRight(c.Origin, "/"))
	return failed
}

// printConnectCoverage says what this did and did not put behind Lyntway.
//
// The last thing on the screen, because it is the part nobody can find out
// any other way: an application that reads these variables is covered,
// and everything else on the machine is exactly as covered as it was.
func printConnectCoverage(c config, moved []candidate, routable []target) {
	fmt.Fprint(stdout, "\n6. What this covers, and what it does not\n\n")
	if len(moved) > 0 {
		var vars []string
		seen := map[string]bool{}
		for _, it := range moved {
			for _, v := range []string{it.Var, baseURLVar(it.Upstream, it.Var)} {
				if !seen[v] {
					seen[v] = true
					vars = append(vars, v)
				}
			}
		}
		fmt.Fprintf(stdout, "   Covered: code that reads %s from this project's\n"+
			"   environment. Only that code goes through Lyntway.\n\n", strings.Join(vars, ", "))
	}
	fmt.Fprint(stdout, "   Not covered:\n"+
		"     · code that hardcodes a provider's address or key — it never reads these variables\n"+
		"     · models bundled with an editor (Cursor, Copilot and similar) — they go to the vendor\n"+
		"     · local model servers such as Ollama or LM Studio — `lyntway proxy` governs those\n")
	fmt.Fprint(stdout, "     · the other AI tools on this machine — `lyntway init` routes the ones it can\n")
	for _, t := range routable {
		fmt.Fprintf(stdout, "         found here: %s\n", t.Name)
	}
	fmt.Fprint(stdout, "     · browser tabs — chat sites are pasted into, not called through a key\n")
	fmt.Fprint(stdout, "\n   `lyntway status` says the same for the whole machine.\n")
}

// connectUndo puts this directory's rewritten .env files back from their
// backups — the same restore `lyntway undo` does, narrowed to here.
func connectUndo(dir string) error {
	fmt.Fprint(stdout, "\nPutting this project's files back…\n\n")
	n, err := undoRecordedIn(dir)
	if err != nil {
		return err
	}
	if n == 0 {
		fmt.Fprint(stdout, "  Nothing here to put back: no file under this directory is recorded as\n"+
			"  changed by `lyntway connect` or `lyntway keys migrate`.\n")
		return nil
	}
	fmt.Fprint(stdout, "\nDone. The backups are left beside the files; delete them when you are satisfied.\n")
	origin := defaultOrigin
	if c, err := loadConfig(); err == nil && c.Origin != "" {
		origin = c.Origin
	}
	fmt.Fprintf(stdout, "The keys stored with Lyntway are still stored. Remove them at %s/api-keys\n"+
		"if you no longer want them there.\n", strings.TrimRight(origin, "/"))
	return nil
}

// relativeTo rewrites a finding's path for a screen, leaving the finding
// otherwise as it was.
func relativeTo(dir string, h keyHit) keyHit {
	h.File = relativePath(dir, h.File)
	return h
}

// connectOne puts Lyntway in front of a single thing named on the
// command line.
//
// # Why this needs no account when the rest of connect does
//
// Routing a model call needs an account because the receipt has to be
// signed by a key that is not kept on the machine being recorded. The
// database gateway signs on the machine, with the key at
// ~/.lyntway/dbgateway-signing.key — the same arrangement `lyntway proxy`
// already has. So this works offline and says what that costs: a receipt
// that says a laptop signed it, which is evidence of a different weight
// from one the service signed. Never implied either way; the plan below
// prints it.
//
// # Why the connection string is not rewritten here
//
// Pointing an application at 127.0.0.1:15432 before anything listens
// there stops the application working, and the failure looks like the
// database being down. That is the shape of the two lockouts this tool
// has already caused. So the gateway is registered and started first, and
// the application's own configuration is the person's next step with the
// line printed for them to paste.
func connectOne(arg string, yes bool) error {
	c, err := readConnectable(arg)
	if err != nil {
		return err
	}

	switch c.Kind {
	case kindRefused:
		// The reason is the whole of the message, so it goes in the
		// error and main prints it once. Printing the detail here and
		// returning a short error as well — the pattern the scan
		// commands use, where the summary is a count — produced a bare
		// "lyntway:" line under the explanation.
		return errors.New(c.Why)

	case kindHTTP:
		// Honest about which half exists. An HTTP API is governed by
		// pointing its SDK at the gateway, which is `init`'s job and
		// needs an account — and saying so is better than a plan that
		// cannot be carried out.
		fmt.Fprintf(stdout, "\n%s is an HTTP API.\n\n", c.Host)
		fmt.Fprint(stdout, "Those are governed by pointing the SDK at the gateway rather than by a\n"+
			"listener on this machine, which is what `lyntway init` does and what needs\n"+
			"an account:\n  lyntway login\n  lyntway init\n\n"+
			"`lyntway connect` with no argument finds the ones already on this machine.\n")
		return nil

	case kindDatabase:
		return connectDatabase(c, yes)
	}
	return fmt.Errorf("unrecognised target kind %q", c.Kind)
}

// connectDatabase registers one database with the local gateway.
func connectDatabase(c connectable, yes bool) error {
	name := upstreamName(c)

	upstream := c.Host
	if c.Port != "" {
		upstream += ":" + c.Port
	}

	fmt.Fprintf(stdout, "\n%s at %s\n\n", driverLabel(c.Driver), upstream)
	fmt.Fprint(stdout, "Lyntway would sit between your application and it:\n\n")
	fmt.Fprintf(stdout, "  your app connects to    127.0.0.1:%s\n", c.LocalPort)
	fmt.Fprintf(stdout, "  Lyntway connects to     %s\n", upstream)
	fmt.Fprint(stdout, "  every statement         read, checked, and a receipt signed\n\n")

	// The provenance, before the question and not after it.
	fmt.Fprint(stdout, "The receipts say this machine signed them. That is not the same as\n"+
		"evidence the service signed — `lyntway login` makes it so, and this works\n"+
		"without an account either way.\n")

	if !yes {
		switch askLine("\nConnect? [Y/n] ") {
		case "", "y", "yes":
		default:
			fmt.Fprintln(stdout, "Stopped. Nothing was changed.")
			return nil
		}
	}

	path, err := upstreamsPath()
	if err != nil {
		return err
	}
	lines, err := writeUpstream(path, c.Upstream(name))
	if err != nil {
		return fmt.Errorf("registering the database: %w", err)
	}

	fmt.Fprintf(stdout, "\nRegistered %q in %s.\n", name, relativeToHome(path))
	if len(lines) > 1 {
		fmt.Fprintf(stdout, "%d databases are registered now.\n", len(lines))
	}

	fmt.Fprint(stdout, "\nStart the gateway:\n  lyntway-dbgateway\n\n")
	fmt.Fprintf(stdout, "Then point your application at it, and keep your own credentials — the\n"+
		"gateway dials the upstream with whatever the client presents:\n\n"+
		"  %s\n\n", exampleDSN(c))
	fmt.Fprint(stdout, "Change that only once the gateway is running. Pointing an application\n"+
		"at a port nothing is listening on looks exactly like the database being\n"+
		"down.\n")
	return nil
}

// upstreamName is what to call this database in the gateway and on a
// receipt.
//
// Taken from the host rather than asked for. The first label of a managed
// database's hostname is the thing a person recognises — "ep-cool-shape"
// for Neon, "cluster0" for Atlas — and a name nobody chose is better than
// a prompt nobody wanted.
func upstreamName(c connectable) string {
	host := c.Host
	if i := strings.IndexByte(host, '.'); i > 0 {
		host = host[:i]
	}
	host = strings.Trim(host, "-")
	if host == "" || host == "localhost" || host == "127" {
		return c.Driver
	}
	return host
}

func driverLabel(driver string) string {
	switch driver {
	case "postgresql":
		return "PostgreSQL"
	case "mysql":
		return "MySQL"
	case "mongodb":
		return "MongoDB"
	}
	return driver
}

// exampleDSN is the connection string to paste, with the password left as
// the person's own to fill in rather than echoed back from the one they
// typed.
func exampleDSN(c connectable) string {
	switch c.Driver {
	case "postgresql":
		return "postgres://USER:PASSWORD@127.0.0.1:" + c.LocalPort + "/DATABASE"
	case "mysql":
		return "mysql://USER:PASSWORD@127.0.0.1:" + c.LocalPort + "/DATABASE"
	case "mongodb":
		return "mongodb://USER:PASSWORD@127.0.0.1:" + c.LocalPort + "/DATABASE"
	}
	return "127.0.0.1:" + c.LocalPort
}

func relativeToHome(path string) string {
	if h := home(); h != "" && strings.HasPrefix(path, h) {
		return "~" + path[len(h):]
	}
	return path
}
