package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// What `lyntway login` tells the console about this machine.
//
// Two things, sent separately and for different reasons.
//
// The device report says this machine signed in. It is the same report
// `lyntway setup` sends, with every surface at "none": signing in routes
// nothing, and a report that said otherwise would have the console showing
// coverage that does not exist. The console's devices source then reads
// "connected", marked attested, because the machine said it and the service
// watched nothing.
//
// The scan summary is what the first run found — key types and counts —
// and goes only after a one-line statement of exactly that, and a yes. It
// rides on the same device report rather than on /v1/attest: an attestation
// is a receipt for an action, it lands in the activity feed beside AI calls
// and counts against the account's metered quota, and a look at files on
// disk is not an action anything was sent in. See DeviceSecretScan in
// httpapi/devices.go for the server's half of the same argument.

// firstScanFile is where the first run keeps its summary.
const firstScanFile = "first-scan.json"

// firstScanSummary is the whole of what can be sent. There is no field for
// a value, a fingerprint, the last four characters, or a path; a summary
// cannot carry what its type has nowhere to hold.
type firstScanSummary struct {
	ScannedAt string         `json:"scanned_at"`
	Scope     []string       `json:"scope"`
	FilesRead int            `json:"files_read"`
	Complete  bool           `json:"complete"`
	Places    int            `json:"places"`
	Classes   map[string]int `json:"classes"`
}

// scanClassShape is the service's own check on a class name
// (httpapi/devices.go, secretScanClassPattern). A class outside it would
// have the whole report refused, so it is counted as secret.other instead.
var scanClassShape = regexp.MustCompile(`^[a-z0-9_]{1,40}(\.[a-z0-9_]{1,40}){1,3}$`)

// summariseFirstRun reduces a first-run report to classes and counts.
func summariseFirstRun(r firstRunReport, now time.Time) firstScanSummary {
	s := firstScanSummary{ScannedAt: now.UTC().Format(time.RFC3339), Classes: map[string]int{}, Complete: true}
	add := func(class string, n int) {
		if !scanClassShape.MatchString(class) {
			class = "secret.other"
		}
		s.Classes[class] += n
	}
	if r.History != nil {
		s.Scope = append(s.Scope, "agent_history")
		h := *r.History
		s.FilesRead += h.Files
		s.Places += h.Places
		for c, n := range h.Classes {
			add(c, n)
		}
		if h.Err != nil || h.Stopped > 0 || h.Unread > 0 {
			s.Complete = false
		}
	}
	if !r.KeysNotLookedFor {
		s.Scope = append(s.Scope, "folder")
		s.FilesRead += r.ScannedFiles
		found, _ := splitDeclared(r.Keys)
		files := map[string]bool{}
		for _, k := range found {
			add(k.Class, 1)
			files[k.File] = true
		}
		s.Places += len(files)
		if r.KeyScanError != nil {
			s.Complete = false
		}
	}
	return s
}

func firstScanPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lyntway", firstScanFile), nil
}

func saveFirstScan(s firstScanSummary) (string, error) {
	path, err := firstScanPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", err
	}
	return path, os.WriteFile(path, body, 0o600)
}

func loadFirstScan() (firstScanSummary, bool) {
	path, err := firstScanPath()
	if err != nil {
		return firstScanSummary{}, false
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return firstScanSummary{}, false
	}
	var s firstScanSummary
	if json.Unmarshal(body, &s) != nil || len(s.Scope) == 0 {
		return firstScanSummary{}, false
	}
	return s, true
}

// wire is the summary in the shape the device report carries it.
func (s firstScanSummary) wire() *deviceSecretScan {
	out := &deviceSecretScan{ScannedAt: s.ScannedAt, Scope: s.Scope, FilesRead: s.FilesRead,
		Complete: s.Complete, Places: s.Places, Findings: []deviceSecretClass{}}
	for c, n := range s.Classes {
		if n > 0 {
			out.Findings = append(out.Findings, deviceSecretClass{Class: c, Count: n})
		}
	}
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].Class < out.Findings[j].Class })
	return out
}

// total is how many keys the summary counts.
func (s firstScanSummary) total() int {
	n := 0
	for _, c := range s.Classes {
		n += c
	}
	return n
}

// consentLine is the one line shown before the summary is sent. It names
// every field that goes and the ones that do not, because "a summary" is
// not something anybody can agree to.
func (s firstScanSummary) consentLine(origin string) string {
	return fmt.Sprintf("Send the first scan's summary to %s — %d key type%s with a count for each, %d file%s read, %d place%s found, and when — and no values, fingerprints, last four characters or file names? [y/N] ",
		origin, len(s.Classes), pluralS(len(s.Classes)), s.FilesRead, pluralS(s.FilesRead), s.Places, pluralS(s.Places))
}

// loginDeviceReport is this machine as signing in leaves it: known, and
// routing nothing.
func loginDeviceReport(deviceID string, scan *deviceSecretScan) deviceReport {
	hostname, _ := os.Hostname()
	u := ""
	if cur, err := user.Current(); err == nil {
		u = shortUser(cur.Username)
	}
	none := func(surface, detail string) coverageEntry {
		return coverageEntry{Surface: surface, Level: "none", Detail: detail}
	}
	return deviceReport{
		DeviceID: deviceID, Kind: "laptop", Hostname: hostname,
		OS: reportOS(runtime.GOOS), OSVersion: osVersion(runtime.GOOS),
		Agent: "lyntway-cli/" + version, User: u,
		Coverage: []coverageEntry{
			none("browser", "Signed in only; the browser extension is not installed by the CLI."),
			none("desktop_apps", "Signed in only; nothing on this machine routes through Lyntway yet."),
			none("local_models", "Signed in only; run `lyntway proxy` to cover local models."),
			none("mcp", "Signed in only; no MCP server is wrapped yet."),
			none("server_env", "Signed in only; this configures nothing on servers."),
			none("outbound", "Signed in only; no connection is being watched."),
		},
		AIApps: []aiApp{}, MCPServers: []mcpServerInfo{}, Destinations: []destination{},
		// Zero: no destination was counted, over no period.
		WindowSeconds: 0,
		ReportedAt:    time.Now().UTC().Format(time.RFC3339),
		SecretScan:    scan,
	}
}

var errSummaryRefused = errors.New("this server does not take a scan summary")

// sendLoginReport posts the device report and says what became of it.
func sendLoginReport(c config, scan *deviceSecretScan) error {
	h := home()
	if h == "" {
		return errors.New("this machine has no home directory to keep its device id in")
	}
	id, _, err := loadDeviceID(filepath.Join(h, ".lyntway"), true)
	if err != nil {
		return err
	}
	signer, _ := loadRequestSigner(c)
	status, raw, err := doAPI(statusClient, c, signer, http.MethodPost, "/v1/devices/report", loginDeviceReport(id, scan))
	if err != nil {
		return err
	}
	if status == http.StatusBadRequest && scan != nil && strings.Contains(string(raw), "secret_scan") {
		// A server older than this CLI refuses a field it does not know,
		// and refuses the whole report with it. The machine was already
		// reported without one, so nothing is lost but the summary.
		return errSummaryRefused
	}
	if status != http.StatusOK {
		return errors.New(apiMessage(status, raw))
	}
	return nil
}

// afterLogin reports the machine, offers the scan summary, and names the
// one next step. Failures are said and never stop the login: the key is
// saved, and the console can be reached without either report.
func afterLogin(c config) {
	if err := sendLoginReport(c, nil); err != nil {
		fmt.Fprintf(stdout, "\nThis machine could not be reported to your console: %v\n", err)
	} else {
		fmt.Fprint(stdout, "\nThis machine now shows on your console as connected — reported by this machine,\n"+
			"so marked attested. Nothing on it routes through Lyntway yet.\n")
		if scan, ok := loadFirstScan(); ok {
			offerScanSummary(c, scan)
		}
	}
	fmt.Fprintf(stdout, "\nNext: open %s/start\n", strings.TrimRight(c.Origin, "/"))
}

// scanConsented is whether an answer agrees to sending the summary. Only a
// typed yes does. Enter, an empty line, piped input and end of input all
// mean no: the founder's decision of 29 December 2026 was that anything
// leaving the machine about its keys waits for somebody to say so, and a
// default of yes is a decision made for them by whoever pressed Enter to
// get past the screen.
func scanConsented(answer string) bool {
	return answer == "y" || answer == "yes"
}

func offerScanSummary(c config, scan firstScanSummary) {
	fmt.Fprintln(stdout)
	if !scanConsented(askLine(scan.consentLine(c.Origin))) {
		fmt.Fprint(stdout, "Not sent: the key types and counts stay on this machine. To send them later: lyntway login --send-scan\n")
		return
	}
	sendScanSummary(c, scan)
}

// sendKeptScan is `lyntway login --send-scan`: the yes given later, for
// somebody who said no, or was not asked, at sign-in. Typing the flag is
// the consent, so it asks nothing; it still says exactly what went.
func sendKeptScan() error {
	c, err := loadConfig()
	if err != nil || c.Key == "" {
		return errors.New("this machine is not signed in; run `lyntway login` first")
	}
	scan, ok := loadFirstScan()
	if !ok {
		return errors.New("there is no first scan on this machine to send; run `lyntway` with no arguments in a project folder first")
	}
	sendScanSummary(c, scan)
	return nil
}

// sendScanSummary sends the kept summary and says what became of it. The
// caller has the person's yes: the question above, or --send-scan typed.
func sendScanSummary(c config, scan firstScanSummary) {
	switch err := sendLoginReport(c, scan.wire()); {
	case errors.Is(err, errSummaryRefused):
		fmt.Fprintf(stdout, "%s does not take a scan summary yet, so it was not sent.\n", c.Origin)
	case err != nil:
		fmt.Fprintf(stdout, "The summary was not sent: %v\n", err)
	default:
		n := scan.total()
		fmt.Fprintf(stdout, "Sent: %d key%s across %d type%s, counts only.\n", n, pluralS(n), len(scan.Classes), pluralS(len(scan.Classes)))
	}
}
