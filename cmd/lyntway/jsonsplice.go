package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Editing a JSON file somebody else owns, one value at a time.
//
// The MCP configs used to be decoded into a map and re-encoded, which sorts
// every key and reflows every line. For Claude Desktop's small file that
// was ugly; for ~/.claude.json it is not acceptable. Claude Code rewrites
// that file on nearly every run and keeps far more in it than servers —
// the account, per-project history, trust decisions, feature caches — and
// a security tool that reorders all of it to change three entries has made
// the diff unreadable and every later comparison meaningless.
//
// So the edit is a splice: find the byte range of the one value that has
// to change and replace that range. Everything outside it is the bytes
// that were there. A full JSON parser would be more general and is not
// needed; this reads exactly enough of the grammar to find value
// boundaries, and json.Valid on the result is the backstop.

// jsonMember is one key of an object: where its key starts and where its
// value starts and ends, as byte offsets into the document.
type jsonMember struct {
	Name     string
	KeyStart int
	ValStart int
	ValEnd   int
}

var errNotJSONObject = errors.New("not a JSON object")

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// scanJSONString returns the offset just past the string opening at i.
func scanJSONString(b []byte, i int) (int, error) {
	if i >= len(b) || b[i] != '"' {
		return 0, fmt.Errorf("expected a string at byte %d", i)
	}
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated string at byte %d", i)
}

// scanJSONValue returns the offset just past the value starting at i.
func scanJSONValue(b []byte, i int) (int, error) {
	if i >= len(b) {
		return 0, errors.New("unexpected end of JSON")
	}
	switch b[i] {
	case '"':
		return scanJSONString(b, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(b); j++ {
			switch b[j] {
			case '"':
				end, err := scanJSONString(b, j)
				if err != nil {
					return 0, err
				}
				j = end - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return j + 1, nil
				}
			}
		}
		return 0, fmt.Errorf("unterminated value at byte %d", i)
	default:
		j := i
		for j < len(b) && !bytes.ContainsAny(b[j:j+1], ",}] \t\r\n") {
			j++
		}
		if j == i {
			return 0, fmt.Errorf("unexpected %q at byte %d", b[i], i)
		}
		return j, nil
	}
}

// jsonObjectMembers lists the members of the object whose '{' is at open,
// in file order, and returns the offset of its closing '}'.
func jsonObjectMembers(b []byte, open int) ([]jsonMember, int, error) {
	if open >= len(b) || b[open] != '{' {
		return nil, 0, errNotJSONObject
	}
	var out []jsonMember
	i := skipJSONSpace(b, open+1)
	if i < len(b) && b[i] == '}' {
		return nil, i, nil
	}
	for {
		keyStart := i
		keyEnd, err := scanJSONString(b, i)
		if err != nil {
			return nil, 0, err
		}
		var name string
		if err := json.Unmarshal(b[keyStart:keyEnd], &name); err != nil {
			return nil, 0, err
		}
		i = skipJSONSpace(b, keyEnd)
		if i >= len(b) || b[i] != ':' {
			return nil, 0, fmt.Errorf("expected ':' at byte %d", i)
		}
		valStart := skipJSONSpace(b, i+1)
		valEnd, err := scanJSONValue(b, valStart)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, jsonMember{Name: name, KeyStart: keyStart, ValStart: valStart, ValEnd: valEnd})
		i = skipJSONSpace(b, valEnd)
		if i >= len(b) {
			return nil, 0, errors.New("unexpected end of JSON")
		}
		switch b[i] {
		case ',':
			i = skipJSONSpace(b, i+1)
		case '}':
			return out, i, nil
		default:
			return nil, 0, fmt.Errorf("unexpected %q at byte %d", b[i], i)
		}
	}
}

// jsonValueAt finds the value at a path of object keys. found is false when
// any key along the way is absent; an error means the document is not
// shaped as JSON at all.
func jsonValueAt(b []byte, path ...string) (start, end int, found bool, err error) {
	start = skipJSONSpace(b, 0)
	end, err = scanJSONValue(b, start)
	if err != nil {
		return 0, 0, false, err
	}
	for _, key := range path {
		if b[start] != '{' {
			return 0, 0, false, nil
		}
		members, _, err := jsonObjectMembers(b, start)
		if err != nil {
			return 0, 0, false, err
		}
		next := -1
		// Last wins, as it does for encoding/json and for JavaScript, so a
		// duplicated key is edited where its reader will look.
		for k, m := range members {
			if m.Name == key {
				next = k
			}
		}
		if next < 0 {
			return 0, 0, false, nil
		}
		start, end = members[next].ValStart, members[next].ValEnd
	}
	return start, end, true, nil
}

func spliceJSON(b []byte, start, end int, with []byte) []byte {
	out := make([]byte, 0, len(b)-(end-start)+len(with))
	out = append(out, b[:start]...)
	out = append(out, with...)
	return append(out, b[end:]...)
}

// lineIndent returns the whitespace before pos on its line, and whether pos
// is the first non-space byte of that line.
func lineIndent(b []byte, pos int) (string, bool) {
	i := pos
	for i > 0 && (b[i-1] == ' ' || b[i-1] == '\t') {
		i--
	}
	return string(b[i:pos]), i == 0 || b[i-1] == '\n'
}

// marshalJSON encodes without HTML escaping: a path or an argument holding
// '&' or '>' should read in the file as the person wrote it.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// setJSONMember replaces a member's value inside the object at open, or
// adds the member after the last one when it is absent. The added member
// follows the layout of its neighbours: on its own line at their indent
// when they are one per line, inline when they are not.
func setJSONMember(b []byte, open int, name string, value []byte) ([]byte, error) {
	members, closing, err := jsonObjectMembers(b, open)
	if err != nil {
		return nil, err
	}
	for k := len(members) - 1; k >= 0; k-- {
		if members[k].Name == name {
			return spliceJSON(b, members[k].ValStart, members[k].ValEnd, value), nil
		}
	}
	key, err := marshalJSON(name)
	if err != nil {
		return nil, err
	}
	member := append(append(key, ':', ' '), value...)
	if len(members) == 0 {
		return spliceJSON(b, open+1, closing, member), nil
	}
	last := members[len(members)-1]
	sep := []byte(", ")
	if indent, own := lineIndent(b, last.KeyStart); own {
		sep = []byte(",\n" + indent)
	}
	return spliceJSON(b, last.ValEnd, last.ValEnd, append(sep, member...)), nil
}

// deleteJSONMember removes a member, and the comma that joined it to a
// neighbour, from the object at open. It reports whether anything changed.
func deleteJSONMember(b []byte, open int, name string) ([]byte, bool, error) {
	members, closing, err := jsonObjectMembers(b, open)
	if err != nil {
		return nil, false, err
	}
	k := -1
	for i, m := range members {
		if m.Name == name {
			k = i
		}
	}
	switch {
	case k < 0:
		return b, false, nil
	case len(members) == 1:
		return spliceJSON(b, open+1, closing, nil), true, nil
	case k == 0:
		return spliceJSON(b, members[0].KeyStart, members[1].KeyStart, nil), true, nil
	default:
		return spliceJSON(b, members[k-1].ValEnd, members[k].ValEnd, nil), true, nil
	}
}

// errChangedUnderneath means the file was rewritten between reading it and
// replacing it. Claude Code rewrites ~/.claude.json on its own schedule; a
// replace that ignored that would throw away whatever it just saved.
var errChangedUnderneath = errors.New("the file changed while it was being edited")

// replaceFileAtomically writes next in place of path, provided path still
// holds was. The write goes to a temporary file beside it and is renamed
// over, so a reader — Claude Code starting in another terminal — sees the
// old file or the new one and never half of either. The original's mode is
// kept, and a symlink is followed, so a dotfiles manager's link still
// points at the file it manages rather than being replaced by a copy.
func replaceFileAtomically(path string, was, next []byte) error {
	if !json.Valid(next) {
		// Not reachable from a correct splice. Checked anyway, because the
		// cost of being wrong is somebody's editor refusing to start.
		return errors.New("the edited file would not be valid JSON; nothing was written")
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".lyntway-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename has happened
	if _, err := tmp.Write(next); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, info.Mode().Perm()); err != nil {
		return err
	}
	// The window between this read and the rename is microseconds, not
	// zero. Narrowing it to that is what is possible without a lock that
	// Claude Code does not take.
	now, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, was) {
		return errChangedUnderneath
	}
	return os.Rename(tmpName, path)
}

// editJSONFile applies edit to the file's current bytes and replaces it,
// starting again from a fresh read when the file changes underneath. edit
// returns nil to mean there is nothing to write.
func editJSONFile(path string, edit func([]byte) ([]byte, error)) (bool, error) {
	for attempt := 0; ; attempt++ {
		was, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		next, err := edit(was)
		if err != nil {
			return false, err
		}
		if next == nil || bytes.Equal(next, was) {
			return false, nil
		}
		err = replaceFileAtomically(path, was, next)
		if errors.Is(err, errChangedUnderneath) && attempt < 4 {
			continue
		}
		return err == nil, err
	}
}
