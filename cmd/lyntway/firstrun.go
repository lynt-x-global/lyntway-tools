package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The first thing a person sees.
//
// `lyntway` with no arguments used to go straight to `setup`, whose first
// step is signing in. That ordering put every piece of value behind an
// account: somebody who installed us to find out what their agents could
// reach was asked for a key before being told anything. The scan that
// answers their question needs no account and no network, so it now runs
// first and the account is offered afterwards, as a way to start recording
// rather than as the price of looking.
//
// Nothing here reaches the network. Every fact below comes from this
// machine's own configuration files and its process list, which is also
// why the closing paragraph says so: the report is worth less than the
// sentence explaining what it did not do.
//
// This prints a picture and exits 0. It is deliberately not a check that
// fails — `lyntway scan` is the one built to gate a commit, and giving two
// commands the same exit semantics would make the gate ambiguous.

// firstRunReport is what the first run found, separated from printing so
// every branch can be exercised without a machine that happens to have
// the right tools on it.
type firstRunReport struct {
	Hostname string
	OS       string
	User     string

	Apps []aiApp
	MCP  mcpDiscovery

	// Keys are provider keys in the directory the command was run in.
	// ScannedFiles is how many files were read; KeyScanError is set when
	// the directory could not be walked in full, so "no keys" is never
	// said about files that were never opened.
	Keys         []keyHit
	ScannedFiles int
	KeyScanError error

	// KeysNotLookedFor is set when no directory was scanned at all, which
	// is what `lyntway status` does before sign-in. The section was still
	// printed, as "None in the 0 files read", in a project whose .env held
	// a live key: a sentence that is true word for word and tells the
	// reader the opposite of what a scan would. The zero value is "looked",
	// so a report built anywhere else keeps saying what it found.
	KeysNotLookedFor bool

	// Agents is what was reaching an AI service when this looked, which is
	// the only part of this report that can name something the person did
	// not already know was on their machine.
	Agents agentDiscovery

	// History is the read of the coding agents' own files — the one
	// `lyntway history` does, under a time budget. Nil when it was not
	// run, which is `lyntway status` before sign-in: that screen has to be
	// quick, and a section saying "none" over files never read is the
	// mistake KeysNotLookedFor exists to prevent.
	History *historySummary

	// SummaryKeptAt is where the classes-and-counts summary was written,
	// so the screen can say that it wrote a file. Empty when none was.
	SummaryKeptAt string
}

// firstRunHistoryBudget bounds the read of the agents' files on the first
// screen. Shorter than connect's twenty seconds: this screen is the whole
// command, and somebody who ran `npx lyntway` to see what it does is not
// yet willing to wait. A stopped read says so and how far it got.
const firstRunHistoryBudget = 10 * time.Second

// credentialCount is how many configured MCP servers have a credential
// sitting in the file beside them. It is the one number on this screen
// that tends to surprise the person reading it.
func (r firstRunReport) credentialCount() int {
	var n int
	for _, s := range r.MCP.Servers {
		if s.HasCredentials {
			n++
		}
	}
	return n
}

func takeFirstRunReport(dir string) firstRunReport {
	h := currentHost(false)
	procs, _ := listProcesses(h.GOOS)

	r := firstRunReport{
		Hostname: hostname(),
		OS:       reportOS(h.GOOS),
		User:     h.User,
		Apps:     withPublishers(h.GOOS, inventory(h, procs)),
		MCP:      discoverMCP(mcpSources(h, projectRoots(h))),
		// Bounded, because resolving the AI hosts is the one step here
		// that can be slow on a cold cache or behind a captive portal,
		// and a first run that stalls is a first run nobody finishes.
		Agents: discoverAgents(h.GOOS, 4*time.Second),
	}
	if v := osVersion(h.GOOS); v != "" {
		r.OS += " " + v
	}

	// Only the directory the command was run in, never the home folder.
	// A first run that walked everything would take minutes and read
	// files nobody asked us to open.
	if dir != "" {
		hits, scanned, _, err := scanPaths([]string{dir})
		for i := range hits {
			hits[i].File = relativePath(dir, hits[i].File)
		}
		r.Keys, r.ScannedFiles, r.KeyScanError = hits, scanned, err
	} else {
		r.KeysNotLookedFor = true
	}
	return r
}

// printFirstRunProtection says what already stands between this machine's
// AI tools and a leaked key: the prompt hook in each editor, and the guard
// shell functions. Signed-in `lyntway status` said this from v0.15.0, but a
// machine with no account — the way almost everybody first runs it — got
// this report instead and was never told whether the hook it installed was
// in effect, or pointing at a binary that is gone. Both are read from this
// machine's own files; nothing is sent.
func printFirstRunProtection() {
	lines := promptHookStatusLines()
	guard := guardAliasStatusLine(shellProfile(), exec.LookPath)
	if len(lines) == 0 && guard == "" {
		return
	}
	fmt.Fprint(stdout, "\nWhat already stands in the way\n")
	for _, l := range lines {
		fmt.Fprintln(stdout, l)
	}
	if guard != "" {
		fmt.Fprintln(stdout, guard)
	}
}

func printFirstRun(r firstRunReport) {
	fmt.Fprintf(stdout, "\nlyntway — what is on this machine\n\n")

	where := r.Hostname
	for _, part := range []string{r.OS, r.User} {
		if part != "" {
			where += " · " + part
		}
	}
	fmt.Fprintf(stdout, "  %s\n", where)

	printFirstRunApps(r)
	writeAgentSightings(stdout, r.Agents)
	printFirstRunMCP(r)
	if r.History != nil {
		printFirstRunFindings(r)
	} else {
		printFirstRunKeys(r)
	}
	printFirstRunProtection()

	// "Nothing left this machine" was the sentence here, and it was not
	// quite true: recognising which connections go to an AI service means
	// looking up those services' addresses, and a DNS query leaves the
	// machine. What did not leave is anything about this machine, which is
	// the claim that matters and the one made now.
	fmt.Fprint(stdout, "\nNothing about this machine was sent anywhere. Everything above was read\n"+
		"from its own files and process list; the only network use was looking up\n"+
		"the addresses of known AI services, to recognise connections to them. No\n"+
		"traffic was watched, no value was copied out of any file, and no account\n"+
		"was needed.\n")
	if r.SummaryKeptAt != "" {
		// Said, because a command that only looks has no business writing
		// a file without mentioning it.
		fmt.Fprintf(stdout, "\nA count of what was found — key types and numbers, no values, file names\n"+
			"or paths — was kept in %s, for `lyntway login` to offer to send.\n", r.SummaryKeptAt)
	}

	fmt.Fprint(stdout, "\nNothing here is being recorded yet.\n\n")

	// One next step. This screen used to end in a menu of six commands —
	// secure, history, guard, keys migrate, setup, agent --explain — and a
	// first-time reader who is offered six things does none of them. The
	// account is offered only now, after the results, and signing in is
	// where the console takes over: it shows this machine connected and
	// offers each of those as the next thing to do. The look itself never
	// needed an account, and still does not.
	fmt.Fprint(stdout, "Next: lyntway login\n")
}

// printFirstRunFindings is the one summary of credentials on the first
// screen: the coding agents' own files and the folder the command ran in,
// counted together, so the person reads one number rather than two
// sections that each say something different about the same machine.
func printFirstRunFindings(r firstRunReport) {
	h := *r.History
	found, declared := splitDeclared(r.Keys)
	folderPlaces := map[string]bool{}
	for _, k := range found {
		folderPlaces[k.File] = true
	}
	folderRead := r.KeyScanError == nil && !r.KeysNotLookedFor
	historyRead := h.Err == nil

	n := len(found) + h.Credentials
	places := len(folderPlaces) + h.Places
	files := r.ScannedFiles + h.Files

	fmt.Fprint(stdout, "\nKeys and tokens on this machine\n")
	if n > 0 {
		fmt.Fprintf(stdout, "  Found %d key%s in %d place%s: %d in your coding agents' own files, %d in this folder.\n",
			n, pluralS(n), places, pluralS(places), h.Credentials, len(found))
		// The agents' count is of distinct values and the folder's is of
		// lines, so one key in both is counted in each. Said only where it
		// can have happened.
		if h.Credentials > 0 && len(found) > 0 {
			fmt.Fprint(stdout, "  The same key in both places would be counted twice.\n")
		}
	} else if folderRead && historyRead && h.Stopped == 0 && h.Unread == 0 {
		fmt.Fprintf(stdout, "  None in the %d file%s read: %d of your coding agents' own, %d in this folder.\n",
			files, pluralS(files), h.Files, r.ScannedFiles)
	} else {
		// Never "none" over an incomplete look; what was not read is said
		// below, and this line claims only what was.
		fmt.Fprintf(stdout, "  None in the %d file%s this could read — an incomplete look, not a clean machine.\n",
			files, pluralS(files))
	}

	const shown = 5
	for i, k := range found {
		if i == shown {
			fmt.Fprintf(stdout, "  …and %d more in this folder.\n", len(found)-shown)
			break
		}
		fmt.Fprintf(stdout, "  %s:%d\t%s\t…%s\n", k.File, k.Line, k.Label, k.Last4)
	}
	if len(declared) > 0 {
		fmt.Fprintf(stdout, "  %d more sit in a secret scanner's own configuration and are not counted.\n", len(declared))
	}

	switch {
	case h.Err != nil:
		fmt.Fprintf(stdout, "  Your coding agents' own files were not read: %v\n", h.Err)
	case h.Stopped > 0:
		fmt.Fprintf(stdout, "  The read of your coding agents' files stopped at its %s budget with %d file%s left, most recent read first.\n",
			h.Budget, h.Stopped, pluralS(h.Stopped))
	}
	if h.Err == nil && h.Unread > 0 {
		fmt.Fprintf(stdout, "  %d of your coding agents' files could not be read.\n", h.Unread)
	}
	if r.KeyScanError != nil {
		fmt.Fprintf(stdout, "  This folder was not fully read: %v\n", r.KeyScanError)
	}
}

func printFirstRunApps(r firstRunReport) {
	if len(r.Apps) == 0 {
		fmt.Fprint(stdout, "\nAI tools\n"+
			"  None found. Application folders, editor extensions and the process\n"+
			"  list are where this looks; anything installed somewhere else is not\n"+
			"  seen from here.\n")
		return
	}

	fmt.Fprintf(stdout, "\nAI tools (%d)\n", len(r.Apps))
	for _, a := range r.Apps {
		state := "installed"
		if a.Running {
			state = "running"
		}
		version := a.Version
		if version == "" {
			version = "version unknown"
		}
		fmt.Fprintf(stdout, "  %-40s %-10s %-22s %s\n", a.Name, state, version, publisherColumn(a))
	}
	fmt.Fprint(stdout, "\n  \"publisher not established\" is normal for anything a package manager\n"+
		"  built, and is not a finding on its own. A signature names who built\n"+
		"  something; it never says what it does.\n")
}

// publisherColumn is the publisher as one short cell.
//
// An entry with no publisher at all prints nothing rather than a dash: an
// editor extension has no binary of its own to ask about, and a column
// saying "none" would be a verdict on something that was never examined.
func publisherColumn(a aiApp) string {
	if a.Publisher == nil {
		return ""
	}
	switch a.Publisher.State {
	case publisherSigned:
		return a.Publisher.Name
	case publisherBroken:
		return "SIGNATURE DOES NOT VERIFY"
	case publisherNone:
		return "publisher not established"
	default:
		return "publisher not checked"
	}
}

func printFirstRunMCP(r firstRunReport) {
	// What could not be read is said before what was found, so a short
	// list is never mistaken for a complete one.
	var caveats []string
	if n := len(r.MCP.Unreadable); n > 0 {
		caveats = append(caveats, fmt.Sprintf("%d config file%s could not be read", n, pluralS(n)))
	}
	if r.MCP.NotLocal > 0 {
		caveats = append(caveats, fmt.Sprintf("%d is in cloud storage and was not fetched", r.MCP.NotLocal))
	}

	if len(r.MCP.Servers) == 0 {
		fmt.Fprint(stdout, "\nMCP servers\n")
		// "None configured in 0 files read" states a fact about nothing.
		// When no client file was found at all, that is what to say, and
		// it means something different: not that the agents reach
		// nothing, but that nothing here has told us either way.
		if r.MCP.Read == 0 {
			fmt.Fprint(stdout, "  No MCP client config file was found on this machine, so there is\n"+
				"  nothing here that says what your agents can reach.\n")
		} else {
			fmt.Fprintf(stdout, "  None configured in the %d client file%s read.\n",
				r.MCP.Read, pluralS(r.MCP.Read))
		}
		if len(caveats) > 0 {
			fmt.Fprintf(stdout, "  %s.\n", capitalise(strings.Join(caveats, ", and ")))
		}
		return
	}

	fmt.Fprintf(stdout, "\nMCP servers your agents are configured to reach (%d)\n", len(r.MCP.Servers))

	// Credentialled servers last, where the eye lands, and in a stable
	// order so two runs on an unchanged machine print the same screen.
	servers := make([]mcpServerInfo, len(r.MCP.Servers))
	copy(servers, r.MCP.Servers)
	sort.SliceStable(servers, func(i, j int) bool {
		return !servers[i].HasCredentials && servers[j].HasCredentials
	})

	for _, s := range servers {
		client := r.MCP.Labels[s]
		if client == "" {
			client = s.Client
		}
		host := s.Host
		if host == "" {
			host = "local process"
		}
		note := ""
		if s.HasCredentials {
			note = "   credential in config"
		}
		line := fmt.Sprintf("  %-22s %-24s %-22s%s", client, s.Name, host, note)
		fmt.Fprintln(stdout, strings.TrimRight(line, " "))
	}

	if n := r.credentialCount(); n > 0 {
		has, them := "have", "them"
		if n == 1 {
			has, them = "has", "it"
		}
		fmt.Fprintf(stdout, "\n  %d of these %s a credential written into the config file beside\n"+
			"  %s. Anything that can read that file can read the credential.\n", n, has, them)
	}
	if len(caveats) > 0 {
		fmt.Fprintf(stdout, "\n  %s.\n", capitalise(strings.Join(caveats, ", and ")))
	}
}

func printFirstRunKeys(r firstRunReport) {
	if r.KeysNotLookedFor {
		fmt.Fprint(stdout, "\nProvider keys in this directory\n"+
			"  Not looked for by this command. `lyntway scan` reads this directory.\n")
		return
	}
	if r.KeyScanError != nil {
		fmt.Fprintf(stdout, "\nProvider keys in this directory\n"+
			"  Not fully read: %v\n"+
			"  Run `lyntway scan` in a directory you can read.\n", r.KeyScanError)
		return
	}
	// Values a secret scanner's own configuration vouches for are left out
	// of the count and out of the list. This is the first screen anybody
	// sees, and in a repository with a gitleaks allowlist it was almost
	// entirely that allowlist — 73 keys here, 68 of them this repository's
	// own test fixtures, with the top five all from .gitleaks.toml. A
	// first impression that is mostly false is worse than no scan.
	// `lyntway scan` still prints them, below the findings and labelled.
	found, declared := splitDeclared(r.Keys)
	if len(found) == 0 {
		fmt.Fprintf(stdout, "\nProvider keys in this directory\n  None in the %d file%s read.\n",
			r.ScannedFiles, pluralS(r.ScannedFiles))
		if len(declared) > 0 {
			fmt.Fprintf(stdout, "  %d more sit in a secret scanner's own configuration; `lyntway scan` lists them.\n",
				len(declared))
		}
		return
	}

	fmt.Fprintf(stdout, "\nProvider keys in this directory (%d)\n", len(found))
	const shown = 5
	for i, h := range found {
		if i == shown {
			fmt.Fprintf(stdout, "  …and %d more — `lyntway scan` lists them all.\n", len(found)-shown)
			break
		}
		fmt.Fprintf(stdout, "  %s:%d\t%s\t…%s\n", h.File, h.Line, h.Label, h.Last4)
	}
	if len(declared) > 0 {
		fmt.Fprintf(stdout, "  %d more sit in a secret scanner's own configuration and are not counted here.\n",
			len(declared))
	}
}

// firstRun is the no-argument command for a machine that has never signed
// in. dir is the directory to look for keys in; empty skips that section.
//
// With a directory it also reads the coding agents' own files, and keeps a
// summary of what it found — classes and counts, nothing else — for
// `lyntway login` to offer to send. Kept rather than re-read at login
// because what is offered must be exactly what the person was shown.
func firstRun(dir string) error {
	r := takeFirstRunReport(dir)
	if dir != "" {
		h := connectHistory(firstRunHistoryBudget)
		r.History = &h
	}
	if r.History != nil {
		if path, err := saveFirstScan(summariseFirstRun(r, time.Now())); err == nil {
			r.SummaryKeptAt = path
		}
	}
	printFirstRun(r)
	return nil
}

// firstRunWanted reports whether this machine has never been signed in,
// which is the only state in which the opening picture should stand in for
// a command.
//
// The test is for the config file's absence, not for loadConfig failing.
// A file that exists and will not parse is a different state with a
// different fix, and showing the picture there would tell somebody they
// have no account when what they have is damaged settings — the same
// mistake as a receipt reading stronger than the truth, in the other
// direction.
//
// It asks the disk only. A network check here would make the opening
// screen wait on a timeout, and `setup` and `status` both verify the key
// against the service anyway.
func firstRunWanted() bool {
	path, err := configPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

func hostname() string {
	n, err := os.Hostname()
	if err != nil || n == "" {
		return "this machine"
	}
	return n
}

// relativePath shows a finding's file relative to where the command was
// run. An absolute path is unreadable on a screen that has to be taken in
// at a glance, and it is the same file either way. A path outside the
// directory keeps its absolute form, because ../../.. is worse than both.
func relativePath(dir, file string) string {
	rel, err := filepath.Rel(dir, filepath.FromSlash(file))
	if err != nil || strings.HasPrefix(rel, "..") {
		return file
	}
	return filepath.ToSlash(rel)
}
