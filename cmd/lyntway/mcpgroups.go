package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// mcpEntryRef is one server in a config, with the scope it was found in:
// "" for the file's own server map, a project path for a server that
// ~/.claude.json keeps under that project or that a project's .mcp.json
// declares.
type mcpEntryRef struct {
	Scope string
	Name  string
	Raw   json.RawMessage
}

// Label is how a person tells two servers of the same name apart.
func (e mcpEntryRef) Label() string {
	if e.Scope == "" {
		return e.Name
	}
	return e.Name + " (" + filepath.Base(e.Scope) + ")"
}

// mcpServerGroups lists every server map in a config, as key paths into
// it: the top-level "mcpServers", and each "projects".<path>."mcpServers".
// Only ~/.claude.json has the second shape, and no other config has a
// top-level "projects" holding server maps, so one reader serves all.
func mcpServerGroups(b []byte) ([][]string, error) {
	start, _, _, err := jsonValueAt(b)
	if err != nil {
		return nil, err
	}
	top, _, err := jsonObjectMembers(b, start)
	if err != nil {
		return nil, err
	}
	var groups [][]string
	for _, m := range top {
		if m.Name == "mcpServers" && b[m.ValStart] == '{' {
			groups = append(groups, []string{"mcpServers"})
		}
	}
	for _, m := range top {
		if m.Name != "projects" || b[m.ValStart] != '{' {
			continue
		}
		projects, _, err := jsonObjectMembers(b, m.ValStart)
		if err != nil {
			return nil, err
		}
		for _, p := range projects {
			if b[p.ValStart] != '{' {
				continue
			}
			inner, _, err := jsonObjectMembers(b, p.ValStart)
			if err != nil {
				return nil, err
			}
			for _, s := range inner {
				if s.Name == "mcpServers" && b[s.ValStart] == '{' {
					groups = append(groups, []string{"projects", p.Name, "mcpServers"})
				}
			}
		}
	}
	return groups, nil
}

func groupScope(g []string) string {
	if len(g) == 3 {
		return g[1]
	}
	return ""
}

// mcpServerEntries reads every server a config declares, in file order.
func mcpServerEntries(path string) ([]mcpEntryRef, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	groups, err := mcpServerGroups(b)
	if err != nil {
		return nil, fmt.Errorf("this file is not JSON this understands: %w", err)
	}
	var out []mcpEntryRef
	for _, g := range groups {
		start, _, _, err := jsonValueAt(b, g...)
		if err != nil {
			return nil, err
		}
		members, _, err := jsonObjectMembers(b, start)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			out = append(out, mcpEntryRef{Scope: groupScope(g), Name: m.Name, Raw: json.RawMessage(b[m.ValStart:m.ValEnd])})
		}
	}
	return out, nil
}

// claudeProjectMCPFiles lists the .mcp.json files in the projects
// ~/.claude.json knows about.
//
// Read, never written. A .mcp.json is committed to the repository so a
// whole team gets the same servers; wrapping it would commit the absolute
// path of the shim on this laptop, which is wrong on every other machine
// and turns a security tool into a broken checkout for colleagues who
// never ran it. So these servers are counted, named, and reported as not
// routed, which is the truth about them.
func claudeProjectMCPFiles(claudeJSON string) []string {
	const limit = 200 // a long-lived install has opened thousands of directories
	b, err := os.ReadFile(claudeJSON)
	if err != nil {
		return nil
	}
	var doc struct {
		Projects map[string]json.RawMessage `json:"projects"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	keys := make([]string, 0, len(doc.Projects))
	for k := range doc.Projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		if len(out) >= limit {
			break
		}
		if p := filepath.Join(k, ".mcp.json"); exists(p) {
			out = append(out, p)
		}
	}
	return out
}

// claudeProjectMCPServers reads the servers in those files, each scoped to
// its project.
func claudeProjectMCPServers(claudeJSON string) []mcpEntryRef {
	var out []mcpEntryRef
	for _, f := range claudeProjectMCPFiles(claudeJSON) {
		entries, err := mcpServerEntries(f)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Scope != "" {
				continue
			}
			e.Scope = filepath.Dir(f)
			out = append(out, e)
		}
	}
	return out
}

// projectFileNote says, for init and status, which servers were left in a
// project's .mcp.json and why. Empty when there are none.
func projectFileNote(entries []mcpEntryRef) string {
	var unwrapped []string
	for _, e := range entries {
		if !alreadyWrapped(e.Raw) {
			unwrapped = append(unwrapped, e.Label())
		}
	}
	if len(unwrapped) == 0 {
		return ""
	}
	return fmt.Sprintf("not routed: %s — in a project's .mcp.json, which is shared "+
		"through the repository, so it is left for you to change", strings.Join(unwrapped, ", "))
}

// wrapMCPBytes routes every server in a config through the shim and
// returns the edited document and the servers it changed. Nothing outside
// the changed entries moves; see jsonsplice.go.
//
// Within an entry only "command" and "args" are replaced. Every other
// field — "type", "env", "cwd", whatever a client adds next year — stays
// as it was, so unwrapping is the exact inverse. The first version built a
// fresh entry from command, args and env, and silently dropped the rest.
func wrapMCPBytes(b []byte, shim, self string) ([]byte, []string, error) {
	groups, err := mcpServerGroups(b)
	if err != nil {
		return nil, nil, fmt.Errorf("this file is not JSON this understands: %w", err)
	}
	var changed []string
	topHasLyntway, hasTop := false, false
	for _, g := range groups {
		start, _, _, err := jsonValueAt(b, g...)
		if err != nil {
			return nil, nil, err
		}
		members, _, err := jsonObjectMembers(b, start)
		if err != nil {
			return nil, nil, err
		}
		if len(g) == 1 {
			hasTop = true
		}
		for _, m := range members {
			if m.Name == "lyntway" {
				// Our own tool server or remote connection. Wrapping it
				// would govern traffic to ourselves through ourselves.
				if len(g) == 1 {
					topHasLyntway = true
				}
				continue
			}
			// Offsets move with every splice, so each entry is found again
			// in the document as it now stands.
			es, ee, found, err := jsonValueAt(b, append(append([]string{}, g...), m.Name)...)
			if err != nil || !found {
				return nil, nil, fmt.Errorf("finding %s again: %v", m.Name, err)
			}
			entry := b[es:ee]
			if entry[0] != '{' || alreadyWrapped(entry) {
				continue
			}
			var s struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			}
			if err := json.Unmarshal(entry, &s); err != nil || s.Command == "" {
				// Left exactly as it was. A server shaped in a way this does
				// not understand is one to leave alone, not to guess at.
				continue
			}
			// The chain is named after the server as the person named it.
			// The shim's default is the launching command, so every server
			// started with npx shared one chain — "github" and "postgres" in
			// one sequence, which tells an auditor nothing about either.
			next, err := setCommandAndArgs(entry, shim, append([]string{"-chain", m.Name, "--", s.Command}, s.Args...))
			if err != nil {
				return nil, nil, err
			}
			b = spliceJSON(b, es, ee, next)
			changed = append(changed, mcpEntryRef{Scope: groupScope(g), Name: m.Name}.Label())
		}
	}

	// The tool server lets the agent call lyntway_migrate, lyntway_watch
	// and the rest. Added only when this run is writing the file anyway,
	// so a config with nothing to wrap is left untouched, and only to the
	// top-level map: one copy is enough, and a project's list is not the
	// place for a tool that is about the whole machine.
	if len(changed) > 0 && hasTop && !topHasLyntway && self != "" {
		// A struct, so command reads before args as every other entry does.
		entry, err := marshalJSON(struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}{self, []string{"mcp-server"}})
		if err != nil {
			return nil, nil, err
		}
		start, _, _, err := jsonValueAt(b, "mcpServers")
		if err != nil {
			return nil, nil, err
		}
		if b, err = setJSONMember(b, start, "lyntway", entry); err != nil {
			return nil, nil, err
		}
		changed = append(changed, "lyntway (tool server)")
	}
	return b, changed, nil
}

// unwrapMCPBytes is wrapMCPBytes run backwards: every entry running
// through the shim gets back the command and arguments it carried after
// "--". An entry wrapped some other way is left alone, because what it ran
// before cannot be known.
func unwrapMCPBytes(b []byte) ([]byte, []string, error) {
	groups, err := mcpServerGroups(b)
	if err != nil {
		return nil, nil, fmt.Errorf("this file is not JSON this understands: %w", err)
	}
	var changed []string
	for _, g := range groups {
		start, _, _, err := jsonValueAt(b, g...)
		if err != nil {
			return nil, nil, err
		}
		members, _, err := jsonObjectMembers(b, start)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range members {
			es, ee, found, err := jsonValueAt(b, append(append([]string{}, g...), m.Name)...)
			if err != nil || !found {
				return nil, nil, fmt.Errorf("finding %s again: %v", m.Name, err)
			}
			entry := b[es:ee]
			if entry[0] != '{' || !alreadyWrapped(entry) {
				continue
			}
			var s struct {
				Args []string `json:"args"`
			}
			if json.Unmarshal(entry, &s) != nil {
				continue
			}
			// The original command follows the first "--". Shim flags come
			// before it (-chain since 25 Dec 2026), so it is searched for
			// rather than expected first; an entry wrapped before that, with
			// "--" first, unwraps the same way.
			sep := -1
			for i, a := range s.Args {
				if a == "--" {
					sep = i
					break
				}
			}
			if sep < 0 || sep+1 >= len(s.Args) {
				continue
			}
			next, err := setCommandAndArgs(entry, s.Args[sep+1], s.Args[sep+2:])
			if err != nil {
				return nil, nil, err
			}
			b = spliceJSON(b, es, ee, next)
			changed = append(changed, mcpEntryRef{Scope: groupScope(g), Name: m.Name}.Label())
		}
	}
	return b, changed, nil
}

func setCommandAndArgs(entry []byte, command string, args []string) ([]byte, error) {
	if args == nil {
		args = []string{}
	}
	cmd, err := marshalJSON(command)
	if err != nil {
		return nil, err
	}
	arr, err := marshalJSON(args)
	if err != nil {
		return nil, err
	}
	out, err := setJSONMember(entry, 0, "command", cmd)
	if err != nil {
		return nil, err
	}
	return setJSONMember(out, 0, "args", arr)
}
