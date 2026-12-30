package catalog

import (
	"testing"
	"time"
)

// Only "passed", only in a run at most eight days old, only for an entry
// we list: the badge is the strongest thing the picker says.
func TestTestedEndToEndIsEarnedNarrowly(t *testing.T) {
	run := []byte(`{"schema":"lyntway.e2e-catalog/1","run_at":"2026-12-29T19:38:35Z","results":[
		{"id":"clerk","result":"passed"},
		{"id":"jira","result":"failed"},
		{"id":"zendesk","result":"skipped"},
		{"id":"not-an-entry","result":"passed"}]}`)
	at := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

	names, runAt := testedEndToEnd(run, at)
	if len(names) != 1 || names[0] != "clerk" || runAt != "2026-12-29T19:38:35Z" {
		t.Fatalf("got %v at %q; want only clerk", names, runAt)
	}
	if names, _ := testedEndToEnd(run, at.Add(8*24*time.Hour)); len(names) != 0 {
		t.Errorf("a run more than eight days old still earned %v", names)
	}
	if names, _ := testedEndToEnd([]byte(`{"schema":"lyntway.e2e-catalog/2","run_at":"2026-12-29T19:38:35Z","results":[{"id":"clerk","result":"passed"}]}`), at); len(names) != 0 {
		t.Errorf("a schema this build does not know earned %v", names)
	}
	if names, _ := testedEndToEnd([]byte(`not json`), at); len(names) != 0 {
		t.Errorf("an unreadable file earned %v", names)
	}
	// The committed file must at least parse under the schema.
	if _, at := TestedEndToEnd(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)); at == "" {
		t.Error("catalog/e2e/results.json is not a readable run of schema lyntway.e2e-catalog/1")
	}
}
