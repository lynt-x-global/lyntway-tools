package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The Community Edition's record: the receipt files, and an index rebuilt
// from them.
//
// # Why there is no database
//
// The JSONL files the listener appends to are the record, one per chain,
// in exactly the form lyntway-verify reads. Anything else stored beside
// them would be a second copy that could disagree with the first, and the
// copy a verifier never reads is the one that would be wrong. So the index
// the UI pages through is built from the files at start and extended as
// receipts are written, and is thrown away on exit. A receipt's full body
// is read back from its line when somebody opens it.

// ceEntry is what the list shows for one receipt.
type ceEntry struct {
	ID         string         `json:"id"`
	Chain      string         `json:"chain"`
	Seq        uint64         `json:"seq"`
	File       string         `json:"file"`
	IssuedAt   string         `json:"issued_at"`
	Direction  string         `json:"direction"`
	Method     string         `json:"method"`
	Target     string         `json:"target,omitempty"`
	Decision   string         `json:"decision"`
	Mode       string         `json:"mode"`
	Provenance string         `json:"provenance"`
	Findings   []ceEntryFound `json:"findings,omitempty"`

	// Where its line is, so opening one receipt reads one line rather
	// than the whole file.
	off int64
	n   int
}

type ceEntryFound struct {
	Class    string `json:"class"`
	Label    string `json:"label"`
	Count    int    `json:"count"`
	Decision string `json:"decision"`
	// Model is set when a model formed the opinion; empty means a rule
	// matched. The UI must show the difference the receipt records.
	Model string `json:"model,omitempty"`
}

func ceEntryFor(r *receipt.Receipt, file string, at receiptAt) ceEntry {
	e := ceEntry{
		off:       at.off,
		n:         at.n,
		ID:        r.ID,
		File:      file,
		IssuedAt:  r.IssuedAt,
		Direction: string(r.Action.Direction),
		Method:    r.Action.Method,
		Target:    r.Action.Target,
		Decision:  string(r.Governance.Decision),
		Mode:      string(r.Governance.Mode),
	}
	e.Chain, e.Seq = r.Chain.ID, r.Chain.Seq
	// Absent provenance reads as the weakest, never the strongest.
	e.Provenance = string(receipt.ProvenanceAsserted)
	if r.Evidence != nil && r.Evidence.Provenance != "" {
		e.Provenance = string(r.Evidence.Provenance)
	}
	for _, f := range r.Governance.Findings {
		e.Findings = append(e.Findings, ceEntryFound{
			Class: f.Class, Label: detect.Label(detect.Class(f.Class)),
			Count: f.Count, Decision: string(f.Decision), Model: f.Detector,
		})
	}
	return e
}

// ceStore is the index over one receipts directory.
type ceStore struct {
	dir string

	mu      sync.RWMutex
	entries []ceEntry // in the order written; newest last
	byID    map[string]int
}

// ceReceiptFiles lists the receipt files in dir: a provider route's
// (ce-<route>.jsonl) and a guardrail chain's (ceg-….jsonl).
func ceReceiptFiles(dir string) ([]string, error) {
	var out []string
	for _, pattern := range []string{"ce-*.jsonl", ceGuardPrefix + "*.jsonl"} {
		m, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	sort.Strings(out)
	return out, nil
}

// openCEStore reads every receipt file in dir into the index.
func openCEStore(dir string) (*ceStore, error) {
	s := &ceStore{dir: dir, byID: map[string]int{}}
	files, err := ceReceiptFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		if err := s.absorb(path); err != nil {
			return nil, err
		}
	}
	// Files are read one after another; the list is by time across them.
	sort.SliceStable(s.entries, func(i, j int) bool { return s.entries[i].IssuedAt < s.entries[j].IssuedAt })
	for i, e := range s.entries {
		s.byID[e.ID] = i
	}
	return s, nil
}

func (s *ceStore) absorb(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	base := filepath.Base(path)
	rd := bufio.NewReaderSize(f, 64<<10)
	var off int64
	for line := 1; ; line++ {
		raw, err := rd.ReadBytes('\n')
		start := off
		off += int64(len(raw))
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			// A last line with no newline is a write a crash cut short.
			// The file is repaired before it is opened (receiptfile.go),
			// so meeting one here means that repair failed; said, not
			// skipped silently.
			fmt.Fprintf(os.Stderr, "lyntway up: %s line %d is incomplete and is not listed\n", base, line)
			break
		}
		body := bytes.TrimSpace(raw)
		if len(body) > 0 {
			var r receipt.Receipt
			if jerr := json.Unmarshal(body, &r); jerr != nil {
				// Not skipped silently. A line that does not parse is
				// damage, and the verifier will say so; the index says it
				// could not read it rather than pretending the file is
				// shorter than it is.
				fmt.Fprintf(os.Stderr, "lyntway up: %s line %d is not a receipt and is not listed: %v\n", base, line, jerr)
			} else {
				s.entries = append(s.entries, ceEntryFor(&r, base, receiptAt{off: start, n: len(bytes.TrimRight(raw, "\r\n"))}))
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// add records a receipt that was just written to file at at.
func (s *ceStore) add(r *receipt.Receipt, file string, at receiptAt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[r.ID] = len(s.entries)
	s.entries = append(s.entries, ceEntryFor(r, file, at))
}

// list returns up to limit entries, newest first, older than the entry
// named by before when it is set.
func (s *ceStore) list(limit int, before string) (out []ceEntry, total int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	end := len(s.entries)
	if before != "" {
		if i, ok := s.byID[before]; ok {
			end = i
		}
	}
	for i := end - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.entries[i])
	}
	return out, len(s.entries)
}

func (s *ceStore) entry(id string) (ceEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i, ok := s.byID[id]
	if !ok {
		return ceEntry{}, false
	}
	return s.entries[i], true
}

// raw reads one receipt's line back out of its file, by the offset the
// index holds, and checks that the line there is the receipt asked for.
func (s *ceStore) raw(id string) ([]byte, ceEntry, error) {
	e, ok := s.entry(id)
	if !ok || !ceFileName(e.File) || e.off < 0 || e.n <= 0 {
		return nil, e, os.ErrNotExist
	}
	f, err := os.Open(filepath.Join(s.dir, e.File))
	if err != nil {
		return nil, e, err
	}
	defer f.Close()
	line := make([]byte, e.n)
	if _, err := f.ReadAt(line, e.off); err != nil {
		return nil, e, err
	}
	var head struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(line, &head) != nil || head.ID != id {
		return nil, e, fmt.Errorf("the line at the indexed offset of %s is not receipt %s", e.File, id)
	}
	return line, e, nil
}

// lines returns every non-empty line of one receipt file. The name must
// be one the index produced; anything else is refused, so a request cannot
// name a path outside the directory.
func (s *ceStore) lines(file string) ([][]byte, error) {
	if !ceFileName(file) {
		return nil, errors.New("not a receipt file")
	}
	data, err := os.ReadFile(filepath.Join(s.dir, file))
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, l := range bytes.Split(data, []byte("\n")) {
		if l = bytes.TrimSpace(l); len(l) > 0 {
			out = append(out, l)
		}
	}
	return out, nil
}

// files lists the receipt files that exist, by name.
func (s *ceStore) files() []string {
	paths, _ := ceReceiptFiles(s.dir)
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, filepath.Base(p))
	}
	sort.Strings(out)
	return out
}

func ceFileName(name string) bool {
	if !(strings.HasPrefix(name, "ce-") || strings.HasPrefix(name, ceGuardPrefix)) || !strings.HasSuffix(name, ".jsonl") || len(name) > 120 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return !strings.Contains(name, "..")
}

func ceJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
