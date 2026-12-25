package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Finding what is on this machine, and being honest about what is not.
//
// Every tool here keeps its settings somewhere different and changes where
// without warning. So detection is deliberately conservative: a file that
// is missing, unreadable or shaped unexpectedly is reported as "not found"
// rather than guessed at, because the failure mode of guessing is a
// rewritten config and a developer whose editor stopped working.
//
// The list is also deliberately short. Six tools somebody actually uses
// beats forty they do not, and each one here has been chosen because its
// settings file is documented and stable enough to edit.

// target is something on this machine that can be pointed at us.
type target struct {
	// Name is what a person calls it.
	Name string

	// Path is the file that would be changed, when there is one.
	Path string

	// Kind decides how it is configured.
	Kind targetKind

	// Found reports whether it is on this machine.
	Found bool

	// Why explains a target that cannot be used, in the terms of somebody
	// who is going to have to solve it another way.
	Why string
}

type targetKind string

const (
	kindEnv    targetKind = "shell"  // environment variables in a profile
	kindJSON   targetKind = "json"   // a JSON settings file
	kindMCP    targetKind = "mcp"    // MCP servers to wrap
	kindManual targetKind = "manual" // cannot be automated
)

func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

// exists reports whether a path is a readable file.
func exists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// claudeCodeConfig is where Claude Code keeps its MCP servers: ~/.claude.json,
// a file in the home directory itself and not under ~/.claude/.
//
// This returned ~/.claude/settings.json until December 2026. Claude Code
// reads hooks and permissions from that file and servers from this one, so
// on a machine with five servers configured `init` said "nothing to route"
// and `status` said "0 of 0 tools routed" — a clean bill for a tool none of
// whose servers were governed. The inventory in agent_mcp.go had always
// read the right file; the two disagreed and nothing compared them.
//
// ~/.claude.json holds servers in two places: "mcpServers" at the top for
// the user's own, and "projects"."<path>"."mcpServers" for servers added
// with `claude mcp add` inside one project. Both are read and both are
// wrapped; see mcpServerGroups. A project's checked-in .mcp.json is read
// and never written; see claudeProjectMCPFiles.
func claudeCodeConfig() string {
	h := home()
	if h == "" {
		return ""
	}
	return filepath.Join(h, ".claude.json")
}

// legacyClaudeCodeSettings is the file claudeCodeConfig used to name. Only
// undo reads it, to take back anything an older `init` wrapped there.
func legacyClaudeCodeSettings() string {
	h := home()
	if h == "" {
		return ""
	}
	return filepath.Join(h, ".claude", "settings.json")
}

// claudeDesktopConfig is where Claude Desktop keeps its MCP servers.
func claudeDesktopConfig() string {
	h := home()
	if h == "" {
		return ""
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(h, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		return filepath.Join(os.Getenv("APPDATA"), "Claude", "claude_desktop_config.json")
	default:
		return filepath.Join(h, ".config", "Claude", "claude_desktop_config.json")
	}
}

// cursorMCPConfig is where Cursor keeps its MCP servers.
// Same mcpServers structure as Claude Desktop, single location on all platforms.
func cursorMCPConfig() string {
	h := home()
	if h == "" {
		return ""
	}
	return filepath.Join(h, ".cursor", "mcp.json")
}

// ollamaReachable checks whether an Ollama server is responding at addr.
func ollamaReachable(addr string) bool {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get(addr + "/api/version")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

// ollamaRunning reports whether Ollama is listening on the default port.
func ollamaRunning() bool {
	return ollamaReachable("http://127.0.0.1:11434")
}

// shellProfile picks the file where environment variables belong.
//
// The login shell decides, not the operating system: somebody running zsh
// on Linux is not helped by having their bashrc edited.
func shellProfile() string {
	h := home()
	if h == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return powershellProfile(h)
	}
	shell := filepath.Base(os.Getenv("SHELL"))
	switch shell {
	case "zsh":
		return filepath.Join(h, ".zshrc")
	case "bash":
		// .bash_profile on macOS, .bashrc elsewhere — which one a login
		// shell reads differs, and editing the wrong one leaves somebody
		// wondering why nothing happened.
		if runtime.GOOS == "darwin" {
			return filepath.Join(h, ".bash_profile")
		}
		return filepath.Join(h, ".bashrc")
	case "fish":
		return filepath.Join(h, ".config", "fish", "config.fish")
	default:
		return ""
	}
}

// powershellProfile is where PowerShell reads a per-user profile.
//
// Windows sets no $SHELL, so the switch below fell through to "" and the
// summary reported the shell as "not installed" — on a machine that has
// one, with nothing said about why and no way through. The consequence was
// not cosmetic: the shell entry is what routes anything using the standard
// SDKs, so on Windows that was every Python and Node application, silently.
// Found by the first person to run this on Windows, which no test could
// have done: filepath.Join resolves at compile time, so a Mac asking what
// a Windows machine would do gets a Mac's answer.
//
// Two profiles exist and the names are not interchangeable: PowerShell 7
// reads Documents\PowerShell, Windows PowerShell 5.1 reads
// Documents\WindowsPowerShell. Whichever directory is already there is the
// one in use; with both, 7 wins because a machine that has it is running
// it. With neither, 5.1 is written, because it ships with Windows and 7
// does not.
//
// Documents itself may be redirected into OneDrive, in which case the real
// Documents is empty and writing there edits a file PowerShell will never
// read. OneDrive's copy is preferred when it exists for that reason.
func powershellProfile(home string) string {
	const name = "Microsoft.PowerShell_profile.ps1"

	docs := []string{}
	if od := strings.TrimSpace(os.Getenv("OneDrive")); od != "" {
		docs = append(docs, filepath.Join(od, "Documents"))
	}
	docs = append(docs, filepath.Join(home, "OneDrive", "Documents"), filepath.Join(home, "Documents"))

	var fallback string
	for _, d := range docs {
		if !isDir(d) {
			continue
		}
		for _, edition := range []string{"PowerShell", "WindowsPowerShell"} {
			if dir := filepath.Join(d, edition); isDir(dir) {
				return filepath.Join(dir, name)
			}
		}
		if fallback == "" {
			fallback = filepath.Join(d, "WindowsPowerShell", name)
		}
	}
	if fallback != "" {
		return fallback
	}
	return filepath.Join(home, "Documents", "WindowsPowerShell", name)
}

// scan looks at this machine and reports what it found.
func scan() []target {
	h := home()
	var found []target

	// The shell, which covers anything using the standard SDKs.
	profile := shellProfile()
	found = append(found, target{
		Name:  "Your shell (any app using the standard SDKs)",
		Path:  profile,
		Kind:  kindEnv,
		Found: profile != "",
		Why: func() string {
			if profile == "" {
				return "the shell in $SHELL is not one this knows how to edit; set OPENAI_BASE_URL yourself"
			}
			return ""
		}(),
	})

	// Claude Desktop, and the MCP servers it spawns.
	cd := claudeDesktopConfig()
	found = append(found, target{
		Name:  "Claude Desktop",
		Path:  cd,
		Kind:  kindMCP,
		Found: exists(cd),
	})

	// Claude Code, the same server shape as Desktop in a different file.
	cc := claudeCodeConfig()
	found = append(found, target{
		Name:  "Claude Code",
		Path:  cc,
		Kind:  kindMCP,
		Found: exists(cc),
	})

	// Cursor keeps its settings in the VS Code layout.
	cursor := ""
	if h != "" {
		switch runtime.GOOS {
		case "darwin":
			cursor = filepath.Join(h, "Library", "Application Support", "Cursor", "User", "settings.json")
		case "windows":
			cursor = filepath.Join(os.Getenv("APPDATA"), "Cursor", "User", "settings.json")
		default:
			cursor = filepath.Join(h, ".config", "Cursor", "User", "settings.json")
		}
	}
	found = append(found, target{
		Name:  "Cursor",
		Path:  cursor,
		Kind:  kindManual,
		Found: exists(cursor),
		Why: "only the models you add with your own key can be routed. Whatever " +
			"comes with Cursor's own subscription goes to their servers and " +
			"nothing here changes that. Two lines to paste, printed below.",
	})

	// Cursor MCP servers — same wrapping as Claude Desktop/Code.
	cursorMCP := cursorMCPConfig()
	found = append(found, target{
		Name:  "Cursor MCP",
		Path:  cursorMCP,
		Kind:  kindMCP,
		Found: cursorMCP != "" && exists(cursorMCP),
	})

	// Continue, in VS Code or JetBrains.
	cont := ""
	if h != "" {
		cont = filepath.Join(h, ".continue", "config.json")
	}
	found = append(found, target{
		Name:  "Continue",
		Path:  cont,
		Kind:  kindJSON,
		Found: exists(cont),
	})

	// Ollama, the most common local model server.
	found = append(found, target{
		Name:  "Ollama",
		Kind:  kindManual,
		Found: ollamaRunning(),
		Why:   "running on 127.0.0.1:11434; front it with `lyntway proxy`",
	})

	// Said out loud rather than omitted. Somebody whose team uses this
	// needs to know it is not covered, and finding that out later is worse.
	found = append(found, target{
		Name:  "JetBrains AI Assistant",
		Kind:  kindManual,
		Found: false,
		Why: "cannot be pointed anywhere else, so its traffic is invisible to this. " +
			"Nothing you configure changes that.",
	})

	return found
}

// mcpServers reads the servers a config declares.
func mcpServers(path string) (map[string]json.RawMessage, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("this file is not JSON this understands: %w", err)
	}
	return doc.Servers, nil
}

// alreadyWrapped reports whether a server entry already runs through us.
//
// Checked so running init twice does not nest the shim inside itself,
// which would work by accident and be impossible to reason about.
func alreadyWrapped(entry json.RawMessage) bool {
	var s struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(entry, &s); err != nil {
		return false
	}
	return strings.Contains(s.Command, "lyntway-mcp")
}
