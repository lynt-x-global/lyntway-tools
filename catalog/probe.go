package catalog

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
)

// What the last weekly probe found, as data the server can read.
//
// # Why a file in the repository
//
// The console's picker says "Address checked 27 Dec" beside an entry, and
// hides one the provider stopped answering for. Both need the probe's
// answer, and until December 2026 that answer existed only as a table in a
// workflow log and an issue a person read. The server could not see it, so
// the picker could either invent a date or say nothing.
//
// The smallest thing that makes the date true is the probe writing its
// result here (lyntway-catalog probe --write catalog/probe.json) and the
// weekly job proposing it as a pull request. The file ships in the binary
// like the entries do, so a deployment says what was checked as of the
// build it is running — never a later result it has not got, and never a
// date it made up.
//
// # Why every result carries a fingerprint
//
// An entry corrected after the probe is not the entry the probe checked.
// Without the fingerprint, a fixed entry would stay hidden as failed until
// the next Sunday, and an entry broken by an edit would keep the old
// "checked" date it no longer deserves. A result whose fingerprint does
// not match the entry as it is now is not used at all: the entry then
// carries no date, which is the weakest thing the picker can say.

// Probe results, as the prober writes them.
const (
	ProbePass    = "pass"
	ProbeFail    = "fail"
	ProbeSkip    = "skip"
	ProbeExcused = "excused"
)

// ProbeRun is one run of the prober.
type ProbeRun struct {
	// CheckedAt is when the run started, RFC 3339 in UTC.
	CheckedAt string                 `json:"checked_at"`
	Entries   map[string]ProbeResult `json:"entries"`
}

// ProbeResult is what one entry got.
type ProbeResult struct {
	Result string `json:"result"`
	// Status is the HTTP status the provider answered, 0 when nothing did
	// or the entry was skipped.
	Status      int    `json:"status,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

//go:embed probe.json
var probeFile []byte

var latestProbe = mustParseProbe(probeFile)

func mustParseProbe(b []byte) ProbeRun {
	var run ProbeRun
	if err := json.Unmarshal(b, &run); err != nil {
		// A bad results file ships the same way a bad entry would, so it
		// stops the program the same way rather than serving a picker
		// that silently says nothing was ever checked.
		panic("catalog: probe.json is not a probe run: " + err.Error())
	}
	return run
}

// Fingerprint names the parts of an entry the probe proves: where the key
// goes, in what shape, and the path it was checked against. The label and
// the note can change without the probe's answer changing.
func Fingerprint(e Entry) string {
	b, _ := json.Marshal([]string{
		e.Name, e.URL, e.URLTemplate, string(e.Surface), e.AuthScheme,
		e.AuthHeader, e.AuthUser, e.AuthPrefix, e.AuthUserField, e.ProbePath,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// ProbeFor returns the last probe's result for an entry and when that run
// happened, only when the result is about the entry as it now stands.
func ProbeFor(e Entry) (result ProbeResult, checkedAt string, ok bool) {
	r, found := latestProbe.Entries[e.Name]
	if !found || r.Fingerprint != Fingerprint(e) {
		return ProbeResult{}, "", false
	}
	return r, latestProbe.CheckedAt, true
}
