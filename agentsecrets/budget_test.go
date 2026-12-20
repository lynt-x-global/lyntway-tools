package agentsecrets

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A scan with somewhere else to be: `lyntway connect` read a long Claude
// Code history for six minutes, in silence, before asking its question.

func manyTranscripts(t *testing.T, n int) []Source {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%03d.jsonl", i)), []byte(`{"text":"ordinary"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []Source{{Tool: "Claude Code", Kind: KindTranscript, Format: FormatJSONL, Path: dir, Dir: true}}
}

// A deadline that has passed reads nothing more, and says how much it left:
// the result is not complete, so nobody may call it clean.
func TestAScanPastItsDeadlineSaysWhatItLeftUnread(t *testing.T) {
	sources := manyTranscripts(t, 40)
	res := ScanWith(sources, DefaultRules(), ScanOptions{Deadline: time.Now().Add(-time.Second)})
	if res.Stopped != 40 || res.Files != 0 {
		t.Fatalf("stopped %d, read %d; want 40 and 0", res.Stopped, res.Files)
	}
	if res.Complete() {
		t.Error("a scan that read none of its files reports itself complete")
	}

	whole := ScanWith(sources, DefaultRules(), ScanOptions{Deadline: time.Now().Add(time.Minute)})
	if whole.Stopped != 0 || whole.Files != 40 || !whole.Complete() {
		t.Errorf("with time to spare: stopped %d, read %d, complete %v", whole.Stopped, whole.Files, whole.Complete())
	}
}

// The progress callback is told the total, so a counter can say "of".
func TestProgressIsToldHowManyFilesThereAre(t *testing.T) {
	var lastTotal, calls int
	ScanWith(manyTranscripts(t, 5), DefaultRules(), ScanOptions{Progress: func(files, total int, _ int64) {
		calls++
		lastTotal = total
	}})
	if calls != 5 || lastTotal != 5 {
		t.Errorf("called %d times with total %d", calls, lastTotal)
	}
}

// Under a deadline the files worth reading go first: configuration and
// prompt history before transcripts, and within a kind the newest first.
func TestTheMostRelevantFilesAreReadFirst(t *testing.T) {
	now := time.Now()
	jobs := []scanJob{
		{src: Source{Kind: KindTranscript}, path: "old-transcript", mod: now.Add(-48 * time.Hour)},
		{src: Source{Kind: KindFileCopy}, path: "file-copy", mod: now},
		{src: Source{Kind: KindTranscript}, path: "new-transcript", mod: now},
		{src: Source{Kind: KindPrompts}, path: "prompts", mod: now.Add(-72 * time.Hour)},
		{src: Source{Kind: KindConfig}, path: "config", mod: now.Add(-96 * time.Hour)},
	}
	readingOrder(jobs)
	want := []string{"config", "prompts", "new-transcript", "old-transcript", "file-copy"}
	for i, j := range jobs {
		if j.path != want[i] {
			t.Fatalf("position %d is %s; the order is %v", i, j.path, jobs)
		}
	}
}
