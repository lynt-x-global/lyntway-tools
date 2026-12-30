package catalog

import "testing"

// A result is about the entry the prober saw. Once the address, scheme or
// path changes, the old verdict must stop applying — otherwise a corrected
// entry stays hidden as failed and a broken one keeps its "checked" date.
func TestAProbeResultStopsApplyingWhenTheEntryChanges(t *testing.T) {
	e, ok := For("clerk")
	if !ok {
		t.Fatal("clerk is not in the catalog")
	}
	r, at, ok := ProbeFor(e)
	if !ok || r.Result != ProbePass || at == "" {
		t.Fatalf("clerk: result %+v at %q ok=%v; probe.json should carry the run that checked it", r, at, ok)
	}
	for _, change := range []func(*Entry){
		func(e *Entry) { e.URL = "https://api.clerk.dev/v1" },
		func(e *Entry) { e.ProbePath = "/me" },
		func(e *Entry) { e.AuthScheme = AuthSchemeRaw },
	} {
		changed := e
		change(&changed)
		if _, _, ok := ProbeFor(changed); ok {
			t.Errorf("a changed entry (%+v) still carried the old probe result", changed)
		}
	}
	// The label and note are words, not what the probe proved.
	reworded := e
	reworded.Note = "different words"
	if _, _, ok := ProbeFor(reworded); !ok {
		t.Error("rewording an entry's note discarded its probe result")
	}
}
