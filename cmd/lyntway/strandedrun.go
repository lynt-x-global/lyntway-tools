package main

import (
	"io"
	"os"
	"time"
)

// The repair for a stranded proxy existed, was tested from both directions,
// and still did not save the machine it was written on.
//
// It ran from one place: the device status report. That is the command a
// person runs once they suspect Lyntway. But the symptom of a stranded
// proxy is that nothing on the machine connects — curl, git, npm, an
// editor's assistant — and that points at the network, the VPN or the
// editor long before it points here. On 3 November 2026 a second editor
// window lost its assistant for a day while the repair sat one command
// away, behind a diagnosis nobody had a reason to make. A fix that needs
// the right guess first is not a fix for a failure whose whole nature is
// that it looks like something else.
//
// So every run looks. Any lyntway command at all — a scan, a git hook
// firing on commit, a version check — is now enough to put the machine
// back, and a hook fires without anybody deciding to run anything.
//
// # What it costs, and why that matters
//
// This is on the path of every commit through the hook, so the common case
// has to be nearly free: it reads the login profiles, which are a few
// hundred bytes, and stops when none carries the agent's block. Only a
// machine that has the block pays for a connection attempt, and only a
// machine where that fails pays for anything more.
//
// # Why it is not eager
//
// Removing a proxy that is in use is the opposite failure and just as bad:
// the machine leaves governance and the receipts simply stop. Three things
// have to be true before anything is touched. Nothing is listening at the
// address the profile exports. The agent does not answer on its own ports
// either. And the profile was not written in the last minute — setup
// switches the proxy on as a step of its own, which can land before the
// agent's listener is up, and this can run in that gap from a hook on
// another terminal.
//
// # Where it speaks
//
// On stderr, never stdout: the command being run may be printing JSON or
// SARIF for a tool to parse, and a sentence in the middle of that would
// break a pipeline to report a repair.

// strandedGrace is how recently a profile may have been written and still
// be left alone. Longer than any agent takes to start listening, shorter
// than anybody waits before deciding their network is broken.
const strandedGrace = time.Minute

// profileModified is a variable so a test can age a file without sleeping.
var profileModified = func(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// repairStrandedProxyOnRun is called once at the start of every command.
func repairStrandedProxyOnRun(command string, w io.Writer, now time.Time) {
	// These two manage the agent and its proxy themselves, and one of
	// them is how an agent gets started: repairing underneath a start
	// would race the very thing being started.
	if command == "device" || command == "agent" {
		return
	}
	stranded := shellProfileProxies()
	if len(stranded) == 0 {
		return
	}
	for _, e := range stranded {
		if now.Sub(profileModified(e.Path)) < strandedGrace {
			return
		}
	}
	if agentReachable() {
		return
	}
	clearStrandedProxyTo(w)
}
