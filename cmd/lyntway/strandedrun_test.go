package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// strandedRig is a home whose login profile exports the agent's proxy,
// with every answer the repair asks for under the test's control.
type strandedRig struct {
	profile string
	out     bytes.Buffer
	now     time.Time
}

func newStrandedRig(t *testing.T, listening, agentUp bool, written time.Duration) *strandedRig {
	t.Helper()
	h := t.TempDir()
	withHome(t, h)
	rig := &strandedRig{profile: filepath.Join(h, ".zprofile"), now: time.Now()}
	write(t, rig.profile, "export EDITOR=vim\n\n"+proxyRCMarker+
		"\nexport HTTP_PROXY=http://127.0.0.1:19090\nexport HTTPS_PROXY=http://127.0.0.1:19090\n")

	restore := stubListening(t, func(string) bool { return listening })
	t.Cleanup(restore)

	prevPoints, prevReach, prevMod := proxyPointsAt, agentReachable, profileModified
	proxyPointsAt = func(string) bool { return false }
	agentReachable = func() bool { return agentUp }
	profileModified = func(string) time.Time { return rig.now.Add(-written) }
	t.Cleanup(func() { proxyPointsAt, agentReachable, profileModified = prevPoints, prevReach, prevMod })
	return rig
}

func (r *strandedRig) exported(t *testing.T) bool {
	t.Helper()
	return strings.Contains(read(t, r.profile), "HTTPS_PROXY")
}

// The failure of 3 November 2026: the repair existed and nobody ran the one
// command that reached it, because nothing about a dead network says
// "Lyntway". Any command has to be enough, and a scan is the one a git hook
// runs without anybody choosing to.
func TestAnyCommandPutsBackAMachineWhoseAgentDied(t *testing.T) {
	rig := newStrandedRig(t, false, false, time.Hour)

	repairStrandedProxyOnRun("scan", &rig.out, rig.now)

	if rig.exported(t) {
		t.Fatal("the export is still in the profile, so every new shell still has no network")
	}
	if !strings.Contains(read(t, rig.profile), "export EDITOR=vim") {
		t.Error("the user's own profile lines were removed")
	}
	if !strings.Contains(rig.out.String(), "19090") {
		t.Errorf("the repair did not say what it found:\n%s", rig.out.String())
	}
}

// The report goes where it was pointed and nowhere else. The caller points
// it at stderr; anything on stdout would land in the middle of a scan's
// JSON or SARIF and break whatever reads it.
func TestTheRepairOnEveryRunNeverWritesToStdout(t *testing.T) {
	rig := newStrandedRig(t, false, false, time.Hour)
	var captured bytes.Buffer
	prev := stdout
	stdout = &captured
	defer func() { stdout = prev }()

	repairStrandedProxyOnRun("scan", &rig.out, rig.now)

	if captured.Len() != 0 {
		t.Errorf("the repair wrote to stdout, where a parser is reading:\n%s", captured.String())
	}
	if rig.out.Len() == 0 {
		t.Error("the repair said nothing at all, so the person never learns why their network came back")
	}
}

// The opposite error. Each of these is a machine that is, or is about to
// be, governed; clearing its proxy ends the receipts without a word.
func TestTheRepairOnEveryRunLeavesAGovernedMachineAlone(t *testing.T) {
	for _, tc := range []struct {
		name      string
		listening bool
		agentUp   bool
		written   time.Duration
		command   string
	}{
		{"something is listening at the exported address", true, true, time.Hour, "scan"},
		{"the port is silent but the agent answers on its own", false, true, time.Hour, "scan"},
		{"setup wrote the export seconds ago and the listener is not up yet", false, false, 5 * time.Second, "scan"},
		{"the command is the one that starts the agent", false, false, time.Hour, "device"},
		{"the command is the agent's own", false, false, time.Hour, "agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newStrandedRig(t, tc.listening, tc.agentUp, tc.written)
			repairStrandedProxyOnRun(tc.command, &rig.out, rig.now)
			if !rig.exported(t) {
				t.Error("the export was removed from a machine that should have been left alone")
			}
			if rig.out.Len() != 0 {
				t.Errorf("nothing was repaired and something was still said:\n%s", rig.out.String())
			}
		})
	}
}

// A machine that never had the agent pays nothing for this: no connection
// is attempted and the agent is not probed, because this runs on every
// commit through the hook.
func TestAMachineWithNoAgentBlockIsNotProbed(t *testing.T) {
	h := t.TempDir()
	withHome(t, h)
	write(t, filepath.Join(h, ".zprofile"), "export HTTPS_PROXY=http://corporate.example:3128\n")

	restore := stubListening(t, func(string) bool {
		t.Error("a connection was attempted on a machine with no agent block")
		return false
	})
	defer restore()
	prev := agentReachable
	agentReachable = func() bool { t.Error("the agent was probed on a machine with no agent block"); return false }
	defer func() { agentReachable = prev }()

	var out bytes.Buffer
	repairStrandedProxyOnRun("scan", &out, time.Now())

	if out.Len() != 0 {
		t.Errorf("something was said about a proxy that is not ours:\n%s", out.String())
	}
	if !strings.Contains(read(t, filepath.Join(h, ".zprofile")), "corporate.example") {
		t.Error("a proxy the user set themselves was removed")
	}
}
