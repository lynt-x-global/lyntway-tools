package catalog

import (
	_ "embed"
	"encoding/json"
	"time"
)

// Which entries were proved end to end: a real call through a real route,
// answered and recorded (cmd/lyntway-e2e, docs/E2E-CATALOG-TESTS.md).
//
// The picker's "Tested end-to-end" badge is the strongest thing it says,
// so it is earned narrowly: only "passed", only in the latest run, and
// only while that run is at most eight days old — one weekly run plus a
// day's grace. A stale pass is not shown, because a provider can change in
// a week and the badge would then be a claim about a call nobody has made
// since. Skipped, failed and anything unknown earn nothing.

// E2EMaxAge is how old the latest run may be and still earn a badge.
const E2EMaxAge = 8 * 24 * time.Hour

const e2eSchema = "lyntway.e2e-catalog/1"

type e2eRun struct {
	Schema  string `json:"schema"`
	RunAt   string `json:"run_at"`
	Results []struct {
		ID     string `json:"id"`
		Result string `json:"result"`
	} `json:"results"`
}

//go:embed e2e/results.json
var e2eFile []byte

// TestedEndToEnd returns the entries the latest run passed and when it ran,
// or nothing when the run is too old, unreadable or of a schema this build
// does not know. Never an error that stops the program: no badge is the
// honest answer to a results file we cannot read.
func TestedEndToEnd(now time.Time) (names []string, runAt string) {
	return testedEndToEnd(e2eFile, now)
}

func testedEndToEnd(raw []byte, now time.Time) ([]string, string) {
	var run e2eRun
	if err := json.Unmarshal(raw, &run); err != nil || run.Schema != e2eSchema {
		return nil, ""
	}
	at, err := time.Parse(time.RFC3339, run.RunAt)
	if err != nil || now.Sub(at) > E2EMaxAge || at.After(now.Add(time.Hour)) {
		return nil, ""
	}
	var names []string
	for _, r := range run.Results {
		if r.Result != "passed" {
			continue
		}
		if _, known := For(r.ID); known {
			names = append(names, r.ID)
		}
	}
	return names, run.RunAt
}
