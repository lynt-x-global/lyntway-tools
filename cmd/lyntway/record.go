package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Remembering what `keys migrate` changed, so `undo` can find it.
//
// `init` needs no record: it edits files at known locations and finds
// them again by scanning. A .env file can be anywhere on the disk, so the
// path and its backup are written down at the moment the file is changed.
// The record holds paths only — the original values are in the backups,
// which sit beside the files under the owner's permissions.

type undoRecord struct {
	Files []changedFile `json:"files"`

	// Gitignores are directories whose .gitignore gained the backup
	// pattern, so undo can take the line out again.
	Gitignores []string `json:"gitignores,omitempty"`
}

type changedFile struct {
	Path   string `json:"path"`
	Backup string `json:"backup"`
	At     string `json:"at"`
}

func recordPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lyntway", "undo.json"), nil
}

func loadRecord() (undoRecord, error) {
	path, err := recordPath()
	if err != nil {
		return undoRecord{}, err
	}
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return undoRecord{}, nil
	}
	if err != nil {
		return undoRecord{}, err
	}
	var r undoRecord
	if err := json.Unmarshal(body, &r); err != nil {
		return undoRecord{}, fmt.Errorf("the record of changes at %s is unreadable: %w", path, err)
	}
	return r, nil
}

func saveRecord(r undoRecord) error {
	path, err := recordPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

// undoRecorded restores every file the record names from its backup and
// returns how many were put back.
//
// The backup is copied rather than renamed, so the backup stays: a second
// undo is harmless, and the person decides when the originals go.
func undoRecorded() (int, error) {
	return undoRecordedWhere(func(string) bool { return true })
}

// undoRecordedIn is undoRecorded for the files under one directory, which
// is what `lyntway connect --undo` puts back: the project somebody is
// standing in, and not a different project migrated last week.
func undoRecordedIn(dir string) (int, error) {
	return undoRecordedWhere(func(path string) bool { return within(dir, path) })
}

// within reports whether path is dir or below it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// undoRecordedWhere restores the recorded files that wanted admits.
//
// # Why the oldest backup wins
//
// A file migrated twice — once, then again after somebody added a second
// key — has two entries, each with the backup taken just before its own
// rewrite. Restoring them in the order they were recorded wrote the
// original first and then overwrote it with the second backup, which is
// the file after the first migration: undo left the first key's line
// pointing at Lyntway and said it had put the file back. The earliest
// backup is the file as it was before this tool touched it, so that is
// the one restored, and every entry for the path is then done with.
func undoRecordedWhere(wanted func(path string) bool) (int, error) {
	r, err := loadRecord()
	if err != nil {
		return 0, err
	}
	var restored, forgotten int
	var remaining []changedFile
	done := map[string]bool{}
	keepAll := func(from int, path string) {
		for _, g := range r.Files[from:] {
			if g.Path == path {
				remaining = append(remaining, g)
			}
		}
	}
	for i, f := range r.Files {
		if !wanted(f.Path) {
			remaining = append(remaining, f)
			continue
		}
		if done[f.Path] {
			continue
		}
		done[f.Path] = true

		// The earliest entry for this path whose backup can be read.
		// Entries are appended as files are changed, so the first one
		// found from here is the oldest.
		var body []byte
		var from changedFile
		for _, g := range r.Files[i:] {
			if g.Path != f.Path {
				continue
			}
			if b, err := os.ReadFile(g.Backup); err == nil {
				body, from = b, g
				break
			}
		}
		if body == nil {
			// A file that is gone, whose backup is also gone, needs
			// nothing done and is dropped from the record.
			//
			// A Windows tester ran undo and got fourteen of these in a
			// row, every one naming a Go test's temporary directory from
			// three weeks earlier. The directories had been swept, the
			// backups with them, and there was nothing to restore
			// anywhere — but the output said "restore it by hand"
			// fourteen times and a successful undo read as a broken one.
			//
			// When the file is still there and the backup is not, the
			// problem is real and is still reported: something was
			// changed and cannot be put back.
			if _, statErr := os.Stat(f.Path); os.IsNotExist(statErr) {
				forgotten++
				continue
			}
			fmt.Fprintf(stdout, "  ✗ %s — its backup %s is gone; restore it by hand\n", f.Path, filepath.Base(f.Backup))
			keepAll(i, f.Path)
			continue
		}
		mode := os.FileMode(0o600)
		if info, err := os.Stat(f.Path); err == nil {
			mode = info.Mode().Perm()
		}
		if err := os.WriteFile(f.Path, body, mode); err != nil {
			fmt.Fprintf(stdout, "  ✗ %s — %v\n", f.Path, err)
			keepAll(i, f.Path)
			continue
		}
		fmt.Fprintf(stdout, "  ✓ %s (from %s)\n", f.Path, filepath.Base(from.Backup))
		restored++
	}
	// Said once, with a number, rather than once per entry. These are
	// almost always a test run's temporary directories, swept along with
	// their backups, and a line each buried the real result.
	if forgotten > 0 {
		fmt.Fprintf(stdout, "  · %d record%s dropped — the file and its backup are both gone, so there was nothing to put back\n",
			forgotten, pluralS(forgotten))
	}
	var keptIgnores []string
	for _, dir := range r.Gitignores {
		if !wanted(filepath.Join(dir, ".gitignore")) {
			keptIgnores = append(keptIgnores, dir)
			continue
		}
		if ok, err := unignoreBackups(dir); err != nil {
			fmt.Fprintf(stdout, "  ✗ %s — %v\n", filepath.Join(dir, ".gitignore"), err)
		} else if ok {
			fmt.Fprintf(stdout, "  ✓ %s — backup pattern removed\n", filepath.Join(dir, ".gitignore"))
		}
	}
	r.Files = remaining
	r.Gitignores = keptIgnores
	if err := saveRecord(r); err != nil {
		return restored, err
	}
	return restored, nil
}
