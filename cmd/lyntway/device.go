package main

// `lyntway device` installs the on-device governance agent.
//
// The whole point is that an IT admin can type `npx lyntway device` on a
// machine and walk away. Every step — auth, download, CA, proxy, autostart,
// sidecar — runs from here without a second command.
//
// This lives in the root module (zero third-party deps), so anything that
// needs the server module's code is done by shelling out to the downloaded
// agent binary. The boundary is deliberate: the CLI downloads the agent,
// then the agent does the platform-specific work it already knows how to do.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func deviceCommand(args []string) error {
	// --help anywhere wins over the subcommand. `device uninstall --help`
	// read only --url, --region and --local and then uninstalled the
	// agent; `device stop --help` stopped it. The subcommands below take
	// their own flags, and none of them is called help.
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "-help" {
			deviceUsage()
			return nil
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "doctor":
			return deviceDoctor()
		case "uninstall":
			return deviceUninstall(args[1:])
		case "start":
			return deviceStart()
		case "stop":
			return deviceStop()
		case "restart":
			_ = deviceStop()
			time.Sleep(2 * time.Second)
			return deviceStart()
		case "status":
			return deviceStatus()
		case "help", "-h", "--help":
			deviceUsage()
			return nil
		}
		// Anything that looks like a flag but is not one we know is a typo, and
		// installing an agent is not a reasonable response to a typo. Every
		// unrecognised argument used to fall through to deviceInstall, so
		// `lyntway device --help` installed the agent and configured it.
		for _, a := range args {
			if strings.HasPrefix(a, "-") && !knownInstallFlag(a) {
				deviceUsage()
				return fmt.Errorf("device: no option called %q", a)
			}
		}
	}
	return deviceInstall(args)
}

// knownInstallFlag reports whether deviceInstall's flag parser understands this
// argument. It has to agree with the loop in deviceInstall; the test asserts
// that every flag that loop reads is listed here.
func knownInstallFlag(a string) bool {
	switch {
	case a == "--key" || strings.HasPrefix(a, "--key="):
		return true
	case a == "--url" || strings.HasPrefix(a, "--url="):
		return true
	case a == "--region" || strings.HasPrefix(a, "--region="):
		return true
	case a == "--no-proxy":
		return true
	}
	return false
}

// deviceUsage writes to the package's stdout rather than calling
// fmt.Println, so a test can read it. It is the only place the offline
// escape from a lockout is documented, which makes it the one piece of
// help text worth asserting on.
func deviceUsage() {
	fmt.Fprintln(stdout, `lyntway device — install and manage the on-device governance agent

Usage:
  lyntway device [--key KEY] [--region eu|us] [--url URL] [--no-proxy]
                                                        install and enrol
  lyntway device start | stop | restart | status        control a running agent
  lyntway device doctor                                 check its health
  lyntway device uninstall                              remove it
  lyntway device uninstall --local                      remove it with no network

Options:
  --key KEY    an enrollment key from the console at /on-device. Single-use,
               and it expires. Without one, and with nothing already signed in,
               the install stops rather than leaving an agent that cannot report.

Environment:
  LYNTWAY_ENROLL_KEY  a fleet key (lwfe_…) from Machines › Enrol, for an RMM to
               deploy to many machines. Never passed as --key: an argument is
               visible to every user in the process list.
  --region R   the region your company signed up in: eu (https://lyntway.com,
               the default) or us (https://us.lyntway.com)
  --url URL    a self-hosted Lyntway; wins over --region
  --no-proxy   install without changing this machine's system proxy
  --local      remove the agent without an uninstall token. For a machine
               whose network the agent itself has broken, which is the one
               case where asking the server for permission cannot work. Does
               the same thing locally; cannot report it, so the removal will
               not appear in the console.

"lyntway off" removes the agent and everything else this tool changed, and
never needs a network.`)
}

func deviceStart() error {
	bin := agentBinaryPath()
	if !exists(bin) {
		return fmt.Errorf("agent not installed — run 'npx lyntway device' first")
	}
	fmt.Println("  Starting Lyntway agent...")
	if runtime.GOOS == "windows" {
		if exec.Command("schtasks", "/Run", "/TN", "LyntwayAgent").Run() == nil {
			return nil
		}
		launcher := filepath.Join(home(), ".lyntway", "agent", "start-agent.vbs")
		if exists(launcher) {
			return exec.Command("wscript.exe", launcher).Run()
		}
	}
	cmd := exec.Command(bin, agentDaemonArgs()...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}

func deviceStop() error {
	bin := agentBinaryPath()
	if !exists(bin) {
		return fmt.Errorf("agent not installed")
	}
	fmt.Println("  Stopping Lyntway agent...")
	cmd := exec.Command(bin, "--stop")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func deviceStatus() error {
	if firstRunWanted() {
		fmt.Fprintln(stdout, "\nNot set up. Run `lyntway setup` first, then `lyntway device install`.")
		return nil
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:9090/health")
	if err != nil {
		fmt.Fprintln(stdout, "  Agent: not running")
	} else {
		resp.Body.Close()
		fmt.Fprintln(stdout, "  Agent: running")
	}
	resp, err = client.Get("http://127.0.0.1:8092/health")
	if err != nil {
		fmt.Fprintln(stdout, "  Sidecar: not running")
	} else {
		resp.Body.Close()
		fmt.Fprintln(stdout, "  Sidecar: running")
	}
	return nil
}

// ── Welcome ─────────────────────────────────────────────────────────────

const banner = `
  ┌─────────────┐
  │ █         █ │
  │             │  ██       ██    ██ ███    ██ ████████ ██     ██  █████  ██    ██
  │    █ █ █    │  ██        ██  ██  ████   ██    ██    ██     ██ ██   ██  ██  ██
  │  █ █   █ █  │  ██         ████   ██ ██  ██    ██    ██  █  ██ ███████   ████
  │  █       █  │  ██          ██    ██  ██ ██    ██    ██ ███ ██ ██   ██    ██
  │      █      │  ███████     ██    ██   ████    ██     ███ ███  ██   ██    ██
  │  █ █ █ █ █  │
  └─────────────┘  On-Device Governance Agent

`

// killExistingAgent stops any running agent process by killing whatever
// holds ports 9090 (proxy) and 9091 (IPC). Without this, a stale process
// from a previous install blocks the new one from binding.
func killExistingAgent() {
	agentBin := agentBinaryPath()
	if exists(agentBin) {
		cmd := exec.Command(agentBin, "--stop")
		cmd.Stdout = nil
		cmd.Stderr = nil
		_ = cmd.Run()
	}
	// Belt and suspenders: kill anything still on our ports.
	for _, port := range []string{"9090", "9091"} {
		killProcessOnPort(port)
	}
}

// killProcessOnPort finds and kills the process listening on a TCP port.
func killProcessOnPort(port string) {
	if runtime.GOOS == "windows" {
		out, err := exec.Command("netstat", "-ano").Output()
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "LISTENING") {
				continue
			}
			if !strings.Contains(line, "127.0.0.1:"+port) && !strings.Contains(line, "0.0.0.0:"+port) {
				continue
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 5 {
				continue
			}
			pid := fields[len(fields)-1]
			if pid == "0" {
				continue
			}
			_ = exec.Command("taskkill", "/F", "/PID", pid).Run()
		}
		return
	}
	// macOS / Linux: lsof + kill
	out, err := exec.Command("lsof", "-ti", "tcp:"+port).Output()
	if err != nil {
		return
	}
	for _, pid := range strings.Fields(strings.TrimSpace(string(out))) {
		_ = exec.Command("kill", "-9", pid).Run()
	}
}

// ── Install ─────────────────────────────────────────────────────────────

func deviceInstall(args []string) error {
	fmt.Fprint(stdout, banner)

	// Step 1: check if agent is already running. Through the seam, so a
	// test can say "no agent" on a machine that has one — this used to call
	// agentHealthy() directly, and the no-key test began returning nil the
	// first time it ran beside a real install.
	if agentReachable() {
		fmt.Fprintln(stdout, "  The Lyntway agent is already running on this machine.")
		fmt.Fprintln(stdout, "  Run `lyntway device doctor` for diagnostics.")
		fmt.Fprintln(stdout)
		return nil
	}

	// Step 2: authenticate — either with a one-time key or browser link.
	origin := defaultOrigin
	var apiKey, keyID string

	// Parse flags.
	var enrollKey, region string
	var noProxy, urlGiven bool
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--key" && i+1 < len(args):
			enrollKey = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--key="):
			enrollKey = strings.TrimPrefix(args[i], "--key=")
		case args[i] == "--url" && i+1 < len(args):
			origin = strings.TrimRight(args[i+1], "/")
			urlGiven = true
			i++
		case strings.HasPrefix(args[i], "--url="):
			origin = strings.TrimRight(strings.TrimPrefix(args[i], "--url="), "/")
			urlGiven = true
		case args[i] == "--region" && i+1 < len(args):
			region = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--region="):
			region = strings.TrimPrefix(args[i], "--region=")
		case args[i] == "--no-proxy":
			noProxy = true
		}
	}
	// --region names a hosted region; --url, given as well, wins.
	var regionErr error
	if origin, regionErr = originForRegion(region, origin, urlGiven); regionErr != nil {
		return regionErr
	}

	fmt.Fprintln(stdout, "Step 1/5: Authentication")

	// A fleet key enrols any number of machines until it is revoked, so it
	// must not sit in the process list, where every user on the machine
	// can read an argument for as long as the install runs. The reporting
	// install refuses --key for the same reason; a single-use token, which
	// dies in five minutes, may still be passed as one.
	if strings.HasPrefix(enrollKey, fleetEnrolKeyPrefix) {
		fmt.Fprintln(stdout, "  That is a fleet key, and a fleet key never goes on the command line.")
		fmt.Fprintln(stdout, "  Put it in the environment instead:")
		fmt.Fprintln(stdout, "    LYNTWAY_ENROLL_KEY='<from your RMM secret store>' lyntway device")
		return fmt.Errorf("device: a fleet key was passed as an argument; pass it in LYNTWAY_ENROLL_KEY")
	}
	if enrollKey == "" {
		enrollKey = strings.TrimSpace(os.Getenv("LYNTWAY_ENROLL_KEY"))
	}

	if enrollKey == "" {
		// Try existing config first.
		if c, err := loadConfig(); err == nil && c.Key != "" {
			prefix := c.Key
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			fmt.Fprintf(stdout, "  This machine is already signed in (%s…).\n", prefix)
			answer := askLine("  Use the existing key? [Y/n] ")
			if answer == "" || answer == "y" || answer == "yes" {
				apiKey, keyID = c.Key, c.KeyID
				origin = c.Origin
			}
		}

		// If still no key, prompt interactively.
		if apiKey == "" {
			enrollKey = askRaw("  Enter your enrollment key: ")
		}
	}

	if enrollKey != "" {
		// One-time enrollment key from the console or email.
		fmt.Fprintf(stdout, "  Activating with enrollment key…\n")
		result, err := activateEnrollKey(origin, enrollKey)
		if err != nil {
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "  The enrollment key was not accepted.")
			if strings.HasPrefix(enrollKey, fleetEnrolKeyPrefix) {
				fmt.Fprintln(stdout, "  This fleet key may have been revoked.")
			} else {
				fmt.Fprintln(stdout, "  Keys are single-use and expire after 5 minutes.")
			}
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "  If you have dashboard access, generate a new key from Machines → Enforcing → Enrol a machine.")
			fmt.Fprintln(stdout, "  If you do not have access, contact your administrator.")
			fmt.Fprintf(stdout, "  Support: support@lyntway.com\n")
			return fmt.Errorf("enrollment failed: %w", err)
		}
		apiKey = result.APIKey
		fmt.Fprintln(stdout, "  Activated.")
		fmt.Fprintln(stdout)
	}

	// No key, from the arguments, from an existing sign-in, or from the prompt.
	//
	// This used to carry on: the prompt reads from stdin, its error is
	// discarded, and a closed stdin gives an empty line — so a non-interactive
	// run skipped activation entirely, downloaded the agent, wrote a config with
	// an empty auth_token and printed "Configured." An agent that cannot
	// authenticate reports nothing, and an install that says it worked is worse
	// than one that stops, because nobody goes looking.
	if apiKey == "" {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "  No enrollment key, and this machine is not signed in.")
		fmt.Fprintln(stdout, "  Generate one from the console at /on-device, then:")
		fmt.Fprintln(stdout, "    lyntway device --key KEY")
		return fmt.Errorf("device: no enrollment key, so there is nothing to install against")
	}

	// A key issued by enrolment is the agent's, and is never saved as this
	// CLI's own sign-in.
	//
	// It used to be: whatever key the install ended up with was written to
	// ~/.lyntway/config.json "so the agent binary can find them" — but the
	// agent has never read that file. It reads ~/.lyntway/agent/agent.json,
	// which step 3 below writes. What the save did do was replace the
	// account key `lyntway login` had put there with a device key, and the
	// service scopes a device key to the five routes an agent reports on
	// and answers 403 device_key_scope to everything else. So `lyntway
	// device --key` signed the CLI out of plan, keys, setup and the rest
	// while printing nothing about it (acceptance follow-up, Dec 2026).
	//
	// With no enrolment key the install is running on the CLI's own
	// sign-in, and that path is left exactly as it was.
	if enrollKey == "" {
		c := config{Origin: origin, Key: apiKey, KeyID: keyID}
		if prev, err := loadConfig(); err == nil && prev.SigningKey != "" {
			c.SigningKey = prev.SigningKey
			if c.KeyID == "" {
				c.KeyID = prev.KeyID
			}
		}
		if _, err := saveConfig(c); err != nil {
			return fmt.Errorf("saving credentials: %w", err)
		}
	} else if prev, err := loadConfig(); err != nil || prev.Key == "" {
		fmt.Fprintln(stdout, "  This key is for the agent only. For the other commands, run `lyntway login`.")
		fmt.Fprintln(stdout)
	}

	// Step 3: download the agent binary.
	fmt.Fprintln(stdout, "Step 2/5: Downloading agent binary")
	agentPath, err := downloadAgent(origin)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	fmt.Fprintf(stdout, "  Installed to %s\n\n", agentPath)

	// Step 4: write agent config so the binary can authenticate heartbeats.
	// The CLI already activated with the server (Step 1), so we write the
	// config directly rather than shelling out to the agent's own --enroll
	// (which would try to consume the enrollment token a second time).
	fmt.Fprintln(stdout, "Step 3/5: Configuring agent")
	hostname, _ := os.Hostname()
	if err := writeAgentConfig(origin, apiKey, hostname); err != nil {
		return fmt.Errorf("writing agent config: %w", err)
	}
	fmt.Fprintln(stdout, "  Configured.")
	fmt.Fprintln(stdout)

	// Step 5: setup — CA, proxy, autostart.
	fmt.Fprintln(stdout, "Step 4/5: System setup (CA, proxy, autostart)")
	setupArgs := []string{"--setup"}
	if noProxy {
		// Recorded for the daemon, which is what points the machine at the
		// proxy. Said with its limit, because this used to print
		// "Skipping system proxy" over a flag that reached nothing: the
		// autostart entry the agent registers carries its own command
		// line, so the preference holds for the agent started here and
		// not for the one a later login starts.
		agentNoSystemProxy = true
		setupArgs = append(setupArgs, "--no-system-proxy")
		fmt.Fprintln(stdout, "  The system proxy will stay off (--no-proxy).")
		fmt.Fprintln(stdout, "  This applies to the agent started now. Autostart registers its own")
		fmt.Fprintln(stdout, "  command, so after a reboot run `lyntway device --no-proxy` again, or")
		fmt.Fprintln(stdout, "  `lyntway agent uninstall` to remove autostart entirely.")
	}
	if err := runAgentSetup(agentPath, setupArgs); err != nil {
		// Not fatal: the agent runs, the extension can hand it files, and
		// whatever opts in is governed. But the machine is deliberately NOT
		// pointed at the proxy until the OS trusts the CA, and that is said
		// here in plain words. This used to print "CA installed" over a
		// logged failure, and the person went on believing their HTTPS was
		// inspected.
		fmt.Fprintln(stdout, "  Setup finished with a problem:")
		fmt.Fprintf(stdout, "    %v\n", err)
		fmt.Fprintln(stdout, "  Autostart and the sidecar are in place. The system proxy is OFF until this")
		fmt.Fprintln(stdout, "  machine trusts the agent's CA, so HTTPS keeps working but is not inspected.")
		fmt.Fprintln(stdout, "  To trust it (you may be asked for your password):")
		fmt.Fprintln(stdout, "    "+trustCACommand(runtime.GOOS))
		fmt.Fprintln(stdout, "  then restart the agent, or run: lyntway device install again.")
		fmt.Fprintln(stdout)
	} else {
		fmt.Fprintln(stdout, "  CA trusted by this machine, autostart registered.")
		fmt.Fprintln(stdout)
	}

	// Fallback: if the agent binary could not create the scheduled task
	// (e.g. Windows blocked fork/exec of schtasks.exe for a downloaded
	// binary), the CLI creates it directly — via schtasks if elevated,
	// otherwise via the registry Run key.
	if runtime.GOOS == "windows" {
		if exec.Command("schtasks", "/Query", "/TN", "LyntwayAgent").Run() != nil {
			ensureAgentAutostart(agentPath)
		}
	}

	// Step 6: health check.
	fmt.Fprintln(stdout, "Step 5/5: Health check")

	// On Windows, installWindowsService already ran /Run on the scheduled
	// task. Give it a moment and check — do NOT kill and re-start, because
	// the scheduled-task instance is the one that survives terminal close.
	// On other platforms, start a detached process as before.
	if !agentHealthy() {
		// Wait for the scheduled-task or launchd instance to come up.
		for i := 0; i < 20; i++ {
			if agentHealthy() {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !agentHealthy() {
		// Still not up — kill anything stale and start fresh.
		killExistingAgent()
		if runtime.GOOS == "windows" {
			// Try the scheduled task first; if that doesn't exist (registry
			// fallback was used), start via the VBS launcher or directly.
			if exec.Command("schtasks", "/Run", "/TN", "LyntwayAgent").Run() != nil {
				launcher := filepath.Join(home(), ".lyntway", "agent", "start-agent.vbs")
				if exists(launcher) {
					_ = exec.Command("wscript.exe", launcher).Run()
				} else {
					_ = startAgent(agentPath)
				}
			}
		} else {
			if err := startAgent(agentPath); err != nil {
				fmt.Fprintf(stdout, "  Could not start agent: %v\n", err)
			}
		}
		for i := 0; i < 20; i++ {
			if agentHealthy() {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	if agentHealthy() {
		fmt.Fprintln(stdout, "  Agent is running and healthy.")
	} else {
		fmt.Fprintln(stdout, "  Agent installed but not yet responding.")
		fmt.Fprintln(stdout, "  Run `lyntway device doctor` to diagnose.")
	}

	fmt.Fprintln(stdout, "\nDone. This device is now governed by Lyntway.")
	fmt.Fprintln(stdout, "View it in your console at "+origin+"/on-device")
	fmt.Fprintln(stdout, "\nIf your browser was open during install, close it")
	fmt.Fprintln(stdout, "completely and reopen it so it picks up the proxy.")
	return nil
}

// ── Uninstall ────────────────────────────────────────────────────────────

func deviceUninstall(args []string) error {
	fmt.Fprintln(stdout, "Lyntway On-Device Agent — Uninstall")
	fmt.Fprintln(stdout, strings.Repeat("─", 50))

	// Parse --url and --local.
	origin := defaultOrigin
	localOnly := false
	var region string
	var urlGiven bool
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--url" && i+1 < len(args):
			origin = strings.TrimRight(args[i+1], "/")
			urlGiven = true
			i++
		case strings.HasPrefix(args[i], "--url="):
			origin = strings.TrimRight(strings.TrimPrefix(args[i], "--url="), "/")
			urlGiven = true
		case args[i] == "--region" && i+1 < len(args):
			region = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--region="):
			region = strings.TrimPrefix(args[i], "--region=")
		case args[i] == "--local":
			localOnly = true
		}
	}
	// --region names a hosted region; --url, given as well, wins.
	var regionErr error
	if origin, regionErr = originForRegion(region, origin, urlGiven); regionErr != nil {
		return regionErr
	}

	// Load saved config for origin and machine identity.
	if c, err := loadConfig(); err == nil && c.Origin != "" {
		origin = c.Origin
	}

	// The token gate, and the one way past it.
	//
	// Asking an administrator for a token is right: an agent an employee
	// can remove is not a control. But every step below this point is
	// local, and verifying the token needs the network — so the agent
	// that has broken the network is the agent that cannot be removed.
	// It has broken the network twice (an untrusted CA on 1 October,
	// stranded HTTP_PROXY exports on 26 October), and on both days this
	// command was the recovery path and could not run.
	//
	// A machine nobody can recover is a worse outcome for the
	// organisation than an agent removed without a token, so when the
	// server cannot be reached the removal proceeds and says so. The
	// control survives as the record rather than as the lock: the
	// removal is unreported, this prints that in those words, and
	// `lyntway device doctor` reports it again afterwards.
	if !localOnly {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "  An uninstall token is required. Ask your administrator to")
		fmt.Fprintln(stdout, "  generate one in the console: Machines → Enforcing → the machine's menu → Uninstall.")
		fmt.Fprintln(stdout)
		token := askRaw("  Enter uninstall token: ")
		if token == "" {
			return fmt.Errorf("no uninstall token provided")
		}

		// Verify the token with the server.
		fmt.Fprintln(stdout, "  Verifying token…")
		payload, _ := json.Marshal(map[string]string{"token": token})
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Post(origin+"/v1/on-device/verify-uninstall", "application/json", strings.NewReader(string(payload)))
		if err != nil {
			// Not a dead end. This is the lockout case, and the way out
			// has to be printed here where somebody is already stuck.
			fmt.Fprintf(stdout, "  Could not reach %s: %v\n\n", origin, err)
			fmt.Fprint(stdout, "  If this machine has no working network, the agent itself may be why.\n"+
				"  Remove it without a token:\n\n"+
				"    lyntway device uninstall --local\n\n"+
				"  That does exactly the same thing to this machine. It cannot tell your\n"+
				"  administrator, so the removal will not appear in the console.\n")
			return fmt.Errorf("could not reach %s", origin)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			fmt.Fprintln(stdout, "  Token was not accepted. It may have expired or already been used.")
			return fmt.Errorf("server returned %d: %s", resp.StatusCode, string(raw))
		}
		fmt.Fprintln(stdout, "  Token verified.")
		fmt.Fprintln(stdout)
	} else {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "  Removing locally, without a token.")
		fmt.Fprintln(stdout, "  This will not be reported to your administrator.")
		fmt.Fprintln(stdout)
	}

	// Step 1: Stop the agent — gracefully first, then force-kill the ports.
	fmt.Fprintln(stdout, "Step 1/6: Stopping agent")
	killExistingAgent()
	fmt.Fprintln(stdout, "  Agent stopped.")

	// Step 2: Stop and remove the AI sidecar.
	fmt.Fprintln(stdout, "Step 2/6: Removing sidecar")
	removeSidecar()
	fmt.Fprintln(stdout, "  Sidecar removed.")

	// Step 3: Remove system configuration (proxy, CA, autostart).
	// Done directly instead of via --uninstall because the token has
	// already been consumed by the verify call above.
	fmt.Fprintln(stdout, "Step 3/6: Removing system configuration")
	agentBin := agentBinaryPath()
	if exists(agentBin) {
		// Disable system proxy first — most critical, keeps internet working.
		_ = exec.Command(agentBin, "--disable-system-proxy").Run()
		fmt.Fprintln(stdout, "  System proxy disabled.")

		_ = exec.Command(agentBin, "--uninstall-ca").Run()
		fmt.Fprintln(stdout, "  CA certificate removed.")

		// Remove autostart (scheduled task / launchd / systemd).
		removeAutoStart()
		fmt.Fprintln(stdout, "  Autostart removed.")

		// Clean up sidecar env var on Windows.
		if runtime.GOOS == "windows" {
			_ = exec.Command("powershell", "-NoProfile", "-Command",
				`[Environment]::SetEnvironmentVariable("LYNTWAY_SIDECAR_PROFILE", $null, "User")`).Run()
		}
	} else {
		// No binary — do proxy cleanup directly so internet is not broken.
		disableProxyDirect()
		fmt.Fprintln(stdout, "  Agent binary not found, proxy cleaned up directly.")
	}

	// Flush the WinHTTP proxy cache so browsers that read it (Edge, Chrome)
	// pick up the cleared setting without a restart.
	if runtime.GOOS == "windows" {
		_ = exec.Command("netsh", "winhttp", "reset", "proxy").Run()
	}

	// Always clean up CA env vars directly — even when the binary is gone
	// or --uninstall-ca failed. A stale NODE_EXTRA_CA_CERTS pointing at a
	// deleted cert file breaks Node.js apps (Claude Code, Cursor, etc.).
	clearCAEnvVarsDirect()

	// Step 4: Remove the agent binary.
	fmt.Fprintln(stdout, "Step 4/6: Removing agent binary")
	if exists(agentBin) {
		if err := os.Remove(agentBin); err != nil {
			fmt.Fprintf(stdout, "  Warning: could not remove %s: %v\n", agentBin, err)
		} else {
			fmt.Fprintf(stdout, "  Removed %s\n", agentBin)
		}
	} else {
		fmt.Fprintln(stdout, "  Already removed.")
	}

	// Step 5: Remove config.
	fmt.Fprintln(stdout, "Step 5/6: Removing credentials")
	cfgPath, err := configPath()
	if err == nil && exists(cfgPath) {
		if err := os.Remove(cfgPath); err != nil {
			fmt.Fprintf(stdout, "  Warning: could not remove %s: %v\n", cfgPath, err)
		} else {
			fmt.Fprintf(stdout, "  Removed %s\n", cfgPath)
		}
	} else {
		fmt.Fprintln(stdout, "  No credentials found.")
	}

	// Step 6: Undo everything `setup` and `init` changed — MCP wrapping,
	// shell env blocks, hooks, PATH entries. Without this, an uninstalled
	// agent leaves broken hooks and dead proxy references behind, and every
	// tool that read those settings (Claude Code, Cursor) shows errors on
	// the next launch. This was the single worst user experience this
	// product has produced: the person saw dozens of errors, concluded the
	// uninstall was broken, and had to clean up by hand.
	fmt.Fprintln(stdout, "Step 6: Restoring editor and shell configuration")
	_ = undo()

	// Clean up empty directories.
	h := home()
	if h != "" {
		agentDir := filepath.Join(h, ".lyntway", "agent")
		os.RemoveAll(agentDir) // agent config + CA certs
		binDir := filepath.Join(h, ".lyntway", "bin")
		os.Remove(binDir) // only succeeds if empty
		lyntDir := filepath.Join(h, ".lyntway")
		os.Remove(lyntDir) // only succeeds if empty
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Done. The Lyntway agent has been removed from this device.")
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "If your browser shows \"No internet\" or a proxy error, close it")
	fmt.Fprintln(stdout, "completely (check Task Manager for remaining processes) and reopen it.")
	fmt.Fprintln(stdout, "Browsers cache proxy settings and may not pick up the change until restarted.")
	return nil
}

// ── Doctor ──────────────────────────────────────────────────────────────

// agentProxyAddr is where the agent listens, from its own config rather than a
// constant. The doctor printed 127.0.0.1:9090 unconditionally, which is a
// reassuring line about a port the agent may not be using.
func agentProxyAddr() string {
	if b, err := os.ReadFile(filepath.Join(home(), ".lyntway", "agent", "agent.json")); err == nil {
		var cfg struct {
			ListenAddr string `json:"listen_addr"`
		}
		if json.Unmarshal(b, &cfg) == nil && strings.TrimSpace(cfg.ListenAddr) != "" {
			return cfg.ListenAddr
		}
	}
	return "127.0.0.1:9090"
}

// clearStrandedProxy undoes the one failure of this product that stops somebody
// working.
//
// The agent points the machine's system proxy at itself. On a graceful shutdown
// it puts that back, and launchd restarts it after a crash so the startup clean
// runs. Neither covers an agent that was killed and did not come back: the proxy
// setting outlives the process, every browser is told to send to a port nothing
// is listening on, and the machine has no network until a person works out why.
//
// That happened three times while testing this, and it is the worst thing this
// software can do to somebody — far worse than failing to detect a card number.
// So the doctor, which is what a person runs when something is wrong, checks for
// it and puts it back rather than printing a diagnosis they then have to act on.
//
// Nothing is listening at this point, so there is no risk of disabling a proxy
// that is in use: that is exactly the condition this branch is under.
// proxyPointsAt and clearProxy are variables so a test can exercise the decision
// without changing the network settings of the machine running the suite. There
// is no other way to cover this: the branch's whole purpose is to act on the real
// system, and a test that called it for real would take the developer offline.
var (
	proxyPointsAt = systemProxyPointsAt
	clearProxy    = clearSystemProxyDirect
	// agentReachable is a variable for the same reason: the doctor's healthy
	// branch cannot otherwise be reached in a test without standing up an IPC
	// listener, and that branch is where it prints the address it believes the
	// proxy is on — the line that used to be a constant.
	agentReachable = agentHealthy
)

// strandedExport is a proxy the agent exported into a login profile that
// nothing is listening on any more.
type strandedExport struct {
	Path string // the profile carrying it
	Addr string // host:port it points at
}

// shellProfileProxies reports the agent's proxy exports that now point
// nowhere.
//
// The address comes out of the profile rather than from the agent's
// config, and that is the whole point. On the machine this was found on
// there was no config file at all, so agentProxyAddr() answered the
// built-in default of 127.0.0.1:9090 while the profiles exported 19090 —
// a check keyed on the configured port would have compared against a port
// nobody was using and reported the machine healthy. What is broken is
// whatever the shell is being told, so that is what gets probed.
func shellProfileProxies() []strandedExport {
	h := home()
	if h == "" {
		return nil
	}
	var found []strandedExport
	seen := map[string]bool{}
	for _, rc := range shellProfiles {
		rcPath := filepath.Join(h, rc)
		data, err := os.ReadFile(rcPath)
		if err != nil {
			continue
		}
		for _, addr := range proxyAddrsInBlock(string(data)) {
			if listeningAt(addr) {
				continue
			}
			if seen[rcPath+addr] {
				continue
			}
			seen[rcPath+addr] = true
			found = append(found, strandedExport{Path: rcPath, Addr: addr})
		}
	}
	return found
}

// proxyAddrsInBlock pulls the host:port out of the export lines under the
// agent's marker. Separate from the file reading so the parsing is
// testable without a home directory.
func proxyAddrsInBlock(contents string) []string {
	var addrs []string
	inBlock := false
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == proxyRCMarker {
			inBlock = true
			continue
		}
		if !inBlock {
			continue
		}
		if !strings.HasPrefix(trimmed, "export ") {
			inBlock = false
			continue
		}
		name, value, ok := strings.Cut(strings.TrimPrefix(trimmed, "export "), "=")
		if !ok {
			continue
		}
		// NO_PROXY is a list of exemptions, not an address to reach.
		switch strings.ToUpper(strings.TrimSpace(name)) {
		case "HTTP_PROXY", "HTTPS_PROXY":
		default:
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		value = strings.TrimPrefix(strings.TrimPrefix(value, "http://"), "https://")
		value = strings.TrimSuffix(value, "/")
		if host, port, err := net.SplitHostPort(value); err == nil && host != "" && port != "" {
			addrs = append(addrs, value)
		}
	}
	return addrs
}

// listeningAt reports whether anything accepts a connection at addr. A
// variable so a test can decide the answer without opening a port.
var listeningAt = func(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func clearStrandedProxy() { clearStrandedProxyTo(stdout) }

// clearStrandedProxyTo is clearStrandedProxy writing somewhere chosen by the
// caller. The doctor reports on stdout because its report is the output; the
// check made on every run may not, because that run's stdout can be JSON or
// SARIF that something else is about to parse.
func clearStrandedProxyTo(stdout io.Writer) {
	addr := agentProxyAddr()
	system := proxyPointsAt(addr)
	exported := shellProfileProxies()
	if !system && len(exported) == 0 {
		return
	}

	// Reported and cleared separately, because a machine can be in either
	// state alone and the one that was missed for a week was the second.
	if len(exported) > 0 {
		for _, e := range exported {
			fmt.Fprintf(stdout, "\n  %s exports a proxy at %s and nothing is listening there.\n",
				filepath.Base(e.Path), e.Addr)
		}
		fmt.Fprintln(stdout, "  Every command-line tool in a new shell would have no network —")
		fmt.Fprintln(stdout, "  curl, git, pip, npm, az, gh. Taking it back out.")
		removeShellMarkerBlock(proxyRCMarker)
		fmt.Fprintln(stdout, "  Done. Open a new terminal, or run:")
		fmt.Fprintln(stdout, "    unset HTTP_PROXY HTTPS_PROXY NO_PROXY")
	}

	if !system {
		return
	}
	fmt.Fprintf(stdout, "\n  The system proxy still points at %s and nothing is listening there.\n", addr)
	fmt.Fprintln(stdout, "  Every browser on this machine would have no network. Putting it back.")

	bin := agentBinaryPath()
	if exists(bin) {
		if err := exec.Command(bin, "--disable-system-proxy").Run(); err == nil {
			flushProxyCache()
			fmt.Fprintln(stdout, "  Done — the system proxy is off.")
			fmt.Fprintln(stdout, "  If your browser still shows a proxy error, close it completely and reopen it.")
			return
		}
	}
	// No agent binary, or it failed. Do it directly rather than leave somebody
	// offline with an explanation.
	if clearProxy() {
		flushProxyCache()
		fmt.Fprintln(stdout, "  Done — the system proxy is off.")
		fmt.Fprintln(stdout, "  If your browser still shows a proxy error, close it completely and reopen it.")
		return
	}
	fmt.Fprintln(stdout, "  Could not change it automatically. On a Mac:")
	fmt.Fprintln(stdout, "    networksetup -setwebproxystate Wi-Fi off")
	fmt.Fprintln(stdout, "    networksetup -setsecurewebproxystate Wi-Fi off")
}

// flushProxyCache clears the WinHTTP proxy cache so that browsers pick up
// a cleared system proxy without a full restart.
func flushProxyCache() {
	if runtime.GOOS == "windows" {
		_ = exec.Command("netsh", "winhttp", "reset", "proxy").Run()
	}
}

func deviceDoctor() error {
	fmt.Fprintln(stdout, "Lyntway On-Device Agent")
	fmt.Fprintln(stdout, strings.Repeat("─", 50))

	// Agent process.
	if agentReachable() {
		info, err := agentStatus()
		if err == nil && info != nil {
			if v, ok := info["version"].(string); ok {
				fmt.Fprintf(stdout, "  Agent:     running (version %s)\n", v)
			} else {
				fmt.Fprintln(stdout, "  Agent:     running")
			}
			if uptime, ok := info["uptime"].(string); ok {
				fmt.Fprintf(stdout, "  Uptime:    %s\n", uptime)
			}
		} else {
			fmt.Fprintln(stdout, "  Agent:     running")
		}
		fmt.Fprintf(stdout, "  Proxy:     %s ✓\n", agentProxyAddr())
	} else {
		fmt.Fprintln(stdout, "  Agent:     not running")
		fmt.Fprintln(stdout, "  Proxy:     not responding")
		// The state that takes a machine off the network: nothing is
		// listening, and every browser is still being told to send here.
		clearStrandedProxy()
	}

	// Config.
	c, err := loadConfig()
	if err != nil {
		fmt.Fprintln(stdout, "  Auth:      not signed in")
	} else {
		fmt.Fprintf(stdout, "  API:       connected to %s\n", c.Origin)
	}

	// Agent binary.
	agentBin := agentBinaryPath()
	if exists(agentBin) {
		fmt.Fprintf(stdout, "  Binary:    %s ✓\n", agentBin)
	} else {
		fmt.Fprintln(stdout, "  Binary:    not found")
	}

	// Sidecar.
	if sidecarHealthy() {
		fmt.Fprintln(stdout, "  Sidecar:   healthy ✓")
	} else {
		fmt.Fprintln(stdout, "  Sidecar:   not running")
	}

	// RAM.
	fmt.Fprintf(stdout, "  Platform:  %s/%s\n", runtime.GOOS, runtime.GOARCH)

	fmt.Fprintln(stdout, strings.Repeat("─", 50))
	return nil
}

// ── Helpers ─────────────────────────────────────────────────────────────

// agentHealthy probes whether the agent process is running. It tries the
// proxy port, the IPC port, and on Windows the named pipe — any one
// responding is enough.
func agentHealthy() bool {
	client := &http.Client{Timeout: 2 * time.Second}
	for _, addr := range []string{
		"http://127.0.0.1:9090/status",
		"http://127.0.0.1:9091/status",
	} {
		resp, err := client.Get(addr)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
	}
	// On Windows, check if the process is alive by name.
	if runtime.GOOS == "windows" {
		out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq lyntway-agent.exe", "/NH").Output()
		if err == nil && strings.Contains(string(out), "lyntway-agent.exe") {
			return true
		}
	}
	return false
}

// agentStatus returns the agent's status JSON, if reachable.
func agentStatus() (map[string]interface{}, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:9090/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var info map[string]interface{}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, err
	}
	return info, nil
}

// sidecarHealthy probes the AI sidecar.
func sidecarHealthy() bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:8092/health")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// agentBinaryPath returns where the agent binary should be installed.
func agentBinaryPath() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	h := home()
	if h == "" {
		return "lyntway-agent" + ext
	}
	return filepath.Join(h, ".lyntway", "bin", "lyntway-agent"+ext)
}

// downloadAgent fetches the agent binary from the service and installs it.
func downloadAgent(origin string) (string, error) {
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	filename := fmt.Sprintf("lyntway-agent_%s_%s%s", goos, goarch, ext)
	url := origin + "/dl/on-device/" + filename

	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("reaching %s: %w", origin, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("server returned %d for %s", resp.StatusCode, filename)
	}

	dest := agentBinaryPath()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}

	// Write to a temp file, then rename — so a partial download never
	// leaves a broken binary behind.
	tmp, err := os.CreateTemp(filepath.Dir(dest), "lyntway-agent-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()

	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return "", err
	}
	tmp.Close()

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		os.Remove(tmpPath)
		return "", err
	}

	// On Windows, remove the Zone.Identifier alternate data stream that
	// marks the binary as downloaded from the internet. Without this,
	// Windows may block the binary from launching system tools like
	// schtasks.exe ("Access is denied" from fork/exec).
	if runtime.GOOS == "windows" {
		_ = os.Remove(dest + ":Zone.Identifier")
	}

	return dest, nil
}

// fleetEnrolKeyPrefix is httpapi's fleetKeyPrefix.
const fleetEnrolKeyPrefix = "lwfe_"

// activateEnrollKey uses a one-time enrollment token against the service.
type enrollResult struct {
	APIKey string `json:"api_key"`
}

func activateEnrollKey(origin, token string) (enrollResult, error) {
	hostname, _ := os.Hostname()
	payload, _ := json.Marshal(map[string]string{
		"token":         token,
		"machine_id":    fmt.Sprintf("dev-%s-%s-%s", hostname, runtime.GOOS, runtime.GOARCH),
		"hostname":      hostname,
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"agent_version": version,
	})

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Post(origin+"/v1/on-device/activate", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		return enrollResult{}, fmt.Errorf("reaching %s: %w", origin, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return enrollResult{}, fmt.Errorf("server returned %d: %s", resp.StatusCode, string(raw))
	}
	var result struct {
		Status    string `json:"status"`
		APIKey    string `json:"api_key"`
		EmailHint string `json:"email_hint"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return enrollResult{}, fmt.Errorf("invalid response: %w", err)
	}

	// Two-step verification: server sent a 6-digit code to the employee's
	// email. Prompt for it and complete the activation.
	if result.Status == "verify_email" {
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "  A verification code has been sent to %s\n", result.EmailHint)
		code := askRaw("  Enter code: ")
		if code == "" {
			return enrollResult{}, fmt.Errorf("no verification code entered")
		}
		return verifyEnrollCode(origin, result.SessionID, code)
	}

	return enrollResult{APIKey: result.APIKey}, nil
}

func verifyEnrollCode(origin, sessionID, code string) (enrollResult, error) {
	payload, _ := json.Marshal(map[string]string{
		"session_id": sessionID,
		"code":       code,
	})
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Post(origin+"/v1/on-device/verify", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		return enrollResult{}, fmt.Errorf("reaching %s: %w", origin, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return enrollResult{}, fmt.Errorf("verification failed: %s", string(raw))
	}
	var result struct {
		Status string `json:"status"`
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return enrollResult{}, fmt.Errorf("invalid response: %w", err)
	}
	return enrollResult{APIKey: result.APIKey}, nil
}

// writeAgentConfig writes the agent's config file directly. The CLI has
// already activated the enrollment token and received an API key, so we
// skip the agent's own --enroll path (which would try to consume the
// token a second time and fail).
func writeAgentConfig(origin, apiKey, hostname string) error {
	agentDir := filepath.Join(home(), ".lyntway", "agent")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		return err
	}
	cfg := map[string]string{
		"auth_token":   apiKey,
		"api_base_url": origin,
		"machine_id":   fmt.Sprintf("dev-%s-%s-%s", hostname, runtime.GOOS, runtime.GOARCH),
		"hostname":     hostname,
		"listen_addr":  "127.0.0.1:9090",
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(agentDir, "agent.json"), data, 0o600)
}

// runAgentSetup shells out to the agent binary for CA + proxy + autostart.
// trustCACommand is the command that makes this machine trust the agent's
// CA, for the platform the person is on. The macOS one was printed on every
// platform, which on Windows is advice that cannot be followed.
func trustCACommand(goos string) string {
	switch goos {
	case "windows":
		return `certutil -user -addstore Root "%USERPROFILE%\.lyntway\agent\ca.crt"`
	case "linux":
		return "sudo cp ~/.lyntway/agent/ca.crt /usr/local/share/ca-certificates/lyntway-agent.crt && sudo update-ca-certificates"
	default:
		return "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/.lyntway/agent/ca.crt"
	}
}

func runAgentSetup(agentPath string, extraArgs []string) error {
	cmd := exec.Command(agentPath, extraArgs...)
	cmd.Stdout = stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// ensureAgentAutostart registers the agent to start at logon.
// It tries schtasks first (identical to what the agent binary does), and
// falls back to the HKCU Run registry key when schtasks is denied — which
// happens whenever the shell is not elevated.
func ensureAgentAutostart(agentPath string) {
	dir := filepath.Join(home(), ".lyntway", "agent")
	launcher := filepath.Join(dir, "start-agent.vbs")
	vbs := fmt.Sprintf(`Set s=CreateObject("WScript.Shell")
s.RegWrite "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer","127.0.0.1:9090","REG_SZ"
s.RegWrite "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable",1,"REG_DWORD"
s.Run """%s"" --daemon",0,False
WScript.Sleep 5000
Set wmi=GetObject("winmgmts:")
Set ps=wmi.ExecQuery("SELECT ProcessId FROM Win32_Process WHERE Name='chrome.exe'")
If ps.Count > 0 Then
  s.Run "cmd /c taskkill /F /IM chrome.exe >nul 2>&1 & timeout /t 2 /nobreak >nul & start """" ""C:\Program Files\Google\Chrome\Application\chrome.exe"" --proxy-server=http://127.0.0.1:9090",0,False
End If
`, agentPath)
	// VBScript on recent Windows builds rejects LF-only line endings.
	vbs = strings.ReplaceAll(vbs, "\r\n", "\n")
	vbs = strings.ReplaceAll(vbs, "\n", "\r\n")
	_ = os.WriteFile(launcher, []byte(vbs), 0644)

	tr := fmt.Sprintf(`wscript.exe "%s"`, launcher)
	err := exec.Command("schtasks", "/Create", "/TN", "LyntwayAgent",
		"/TR", tr, "/SC", "ONLOGON", "/RL", "LIMITED", "/F").Run()
	if err == nil {
		_ = exec.Command("schtasks", "/Run", "/TN", "LyntwayAgent").Run()
		return
	}

	// schtasks /SC ONLOGON needs admin. Fall back to the registry Run key
	// which works for any user without elevation.
	_ = exec.Command("reg", "add",
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
		"/v", "LyntwayAgent", "/t", "REG_SZ", "/d", tr, "/f").Run()

	// The registry Run key only fires on the next login, so start the
	// agent now via the VBS launcher.
	_ = exec.Command("wscript.exe", launcher).Run()
}

// agentNoSystemProxy carries `lyntway device --no-proxy` to the daemon.
//
// The flag was parsed, printed as "Skipping system proxy (--no-proxy)",
// and then never passed to anything — setupArgs was []string{"--setup"}
// whatever it said. The agent does support it, as --no-system-proxy, and
// honours it in the daemon, which is what points the machine at the proxy;
// setup() deliberately does not, because enabling a proxy before the
// listener is bound breaks the internet until the daemon comes up.
var agentNoSystemProxy bool

// agentDaemonArgs is the daemon command line, so the two places that start
// it cannot disagree about it.
func agentDaemonArgs() []string {
	args := []string{"--daemon"}
	if agentNoSystemProxy {
		args = append(args, "--no-system-proxy")
	}
	return args
}

// startAgent starts the agent binary in daemon mode.
func startAgent(agentPath string) error {
	cmd := exec.Command(agentPath, agentDaemonArgs()...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// removeAutoStartFn is what undo calls, replaceable so a test of undo does
// not run launchctl, schtasks or systemctl on the machine running it.
var removeAutoStartFn = removeAutoStart

// removeAutoStart deletes the OS-level autostart registration.
func removeAutoStart() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("schtasks", "/Delete", "/TN", "Lyntway Agent", "/F").Run()
		_ = exec.Command("schtasks", "/Delete", "/TN", "LyntwayProxyGuardian", "/F").Run()
		_ = exec.Command("reg", "delete",
			`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
			"/v", "LyntwayAgent", "/f").Run()
	case "darwin":
		plist := filepath.Join(home(), "Library", "LaunchAgents", "com.lyntway.agent.plist")
		_ = exec.Command("launchctl", "unload", plist).Run()
		os.Remove(plist)
	case "linux":
		_ = exec.Command("systemctl", "--user", "stop", "lyntway-agent").Run()
		_ = exec.Command("systemctl", "--user", "disable", "lyntway-agent").Run()
		svc := filepath.Join(home(), ".config", "systemd", "user", "lyntway-agent.service")
		os.Remove(svc)
	}
}

// removeSidecar stops the AI sidecar service, kills any lingering Python
// process, removes the scheduled task / service file, and deletes the
// sidecar directory. Mirrors uninstallSidecar in the agent binary.
func removeSidecar() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("schtasks", "/End", "/TN", "LyntwaySidecar").Run()
		_ = exec.Command("schtasks", "/Delete", "/TN", "LyntwaySidecar", "/F").Run()
		// Kill the sidecar by port — the process may be python, python3, or a
		// venv wrapper, so matching by name misses it. Port 8092 is definitive.
		_ = exec.Command("powershell", "-NoProfile", "-Command",
			`$c = Get-NetTCPConnection -LocalPort 8092 -State Listen -ErrorAction SilentlyContinue; `+
				`if ($c) { Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue }`).Run()
		// Also try by name as a fallback for older systems where
		// Get-NetTCPConnection may not be available.
		_ = exec.Command("powershell", "-NoProfile", "-Command",
			`Get-Process -Name python,python3 -ErrorAction SilentlyContinue | `+
				`Where-Object { $_.Path -match 'lyntway' } | Stop-Process -Force`).Run()
	case "darwin":
		_ = exec.Command("launchctl", "unload", "-w",
			"/Library/LaunchDaemons/com.lyntway.sidecar.plist").Run()
		_ = os.Remove("/Library/LaunchDaemons/com.lyntway.sidecar.plist")
		userPlist := filepath.Join(home(), "Library", "LaunchAgents", "com.lyntway.sidecar.plist")
		_ = exec.Command("launchctl", "unload", userPlist).Run()
		_ = os.Remove(userPlist)
	case "linux":
		_ = exec.Command("systemctl", "disable", "--now", "lyntway-sidecar").Run()
		_ = os.Remove("/etc/systemd/system/lyntway-sidecar.service")
		_ = exec.Command("systemctl", "--user", "stop", "lyntway-sidecar").Run()
		_ = exec.Command("systemctl", "--user", "disable", "lyntway-sidecar").Run()
		svc := filepath.Join(home(), ".config", "systemd", "user", "lyntway-sidecar.service")
		_ = os.Remove(svc)
	}
	// Kill by port — the process may be python, python3, or a venv wrapper.
	// Port 8092 is definitive regardless of process name.
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		out, _ := exec.Command("lsof", "-ti", "tcp:8092").CombinedOutput()
		pid := strings.TrimSpace(string(out))
		if pid != "" {
			_ = exec.Command("kill", "-9", pid).Run()
		}
		_ = exec.Command("pkill", "-9", "-f",
			filepath.Join(home(), ".lyntway", "sidecar", "venv")).Run()
	}
	dir := filepath.Join(home(), ".lyntway", "sidecar")
	_ = os.RemoveAll(dir)
}

// clearCAEnvVarsDirect removes NODE_EXTRA_CA_CERTS and related env vars
// without needing the agent binary. Used during uninstall so a stale
// env var pointing at a deleted cert file does not break Node.js apps.
func clearCAEnvVarsDirect() {
	caEnvVars := []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}
	switch runtime.GOOS {
	case "windows":
		for _, name := range caEnvVars {
			_ = exec.Command("powershell", "-NoProfile", "-Command",
				fmt.Sprintf(`[Environment]::SetEnvironmentVariable("%s", $null, "User")`, name)).Run()
		}
	case "darwin", "linux":
		removeShellMarkerBlock(caRCMarker)
	}
}

// The comment the agent writes above each block it appends to a login
// profile, and the only handle anything has for taking it back out again.
// Named here as constants because three separate places used to spell them
// as literals and one of them — the proxy block — was never spelled at all.
const (
	caRCMarker    = "# lyntway-agent ca"
	proxyRCMarker = "# lyntway-agent proxy"
)

// removeShellMarkerBlock deletes a marker comment and the exports under it
// from every login profile that carries it.
//
// The block has to go rather than be commented out: the agent decides
// whether to append by looking for the marker anywhere in the file, so a
// commented-out marker would stop the proxy ever being set up again and
// the symptom would be a proxy that silently never comes back.
func removeShellMarkerBlock(marker string) {
	h := home()
	if h == "" {
		return
	}
	for _, rc := range shellProfiles {
		rcPath := filepath.Join(h, rc)
		data, err := os.ReadFile(rcPath)
		if err != nil {
			continue
		}
		if !strings.Contains(string(data), marker) {
			continue
		}
		lines := strings.Split(string(data), "\n")
		var out []string
		skip := false
		for _, line := range lines {
			if strings.TrimSpace(line) == marker {
				skip = true
				continue
			}
			if skip && strings.HasPrefix(strings.TrimSpace(line), "export ") {
				continue
			}
			skip = false
			out = append(out, line)
		}
		// Preserve the mode the file already had. 0o644 was hard-coded here
		// and a profile the user had tightened would silently be widened.
		mode := os.FileMode(0o644)
		if info, err := os.Stat(rcPath); err == nil {
			mode = info.Mode().Perm()
		}
		_ = os.WriteFile(rcPath, []byte(strings.Join(out, "\n")), mode)
	}
}

// disableProxyDirect removes the system proxy without needing the agent
// binary.  Used when the binary is already gone.
func disableProxyDirect() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("reg", "add",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").Run()
		_ = exec.Command("reg", "delete",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			"/v", "ProxyServer", "/f").Run()
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY"} {
			_ = exec.Command("powershell", "-NoProfile", "-Command",
				fmt.Sprintf(`[Environment]::SetEnvironmentVariable("%s", $null, "User")`, name)).Run()
		}
	case "darwin":
		for _, svc := range []string{"Wi-Fi", "Ethernet"} {
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
		}
		// The agent sets the proxy two ways, because they reach different
		// software: the system setting is what browsers read, and the
		// exports in the login profiles are what curl, git, pip, npm and
		// the cloud CLIs read. Turning off only the first left every
		// command-line tool on the machine pointed at a dead port, which
		// is how this was found on 26 Oct 2026 — az could not reach Azure
		// and nothing in the product could explain why.
		removeShellMarkerBlock(proxyRCMarker)
	case "linux":
		_ = exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").Run()
		removeShellMarkerBlock(proxyRCMarker)
	}
}

// systemProxyPointsAt reports whether this machine is configured to send HTTP
// traffic to addr.
//
// Read from the operating system rather than from our own records, because the
// case that matters is exactly the one where our records are gone: the agent was
// killed, its state may be inconsistent, and the only truth is what the network
// settings say.
func systemProxyPointsAt(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	// SplitHostPort accepts ":" and "127.0.0.1:" — empty halves, no error —
	// and an empty half made the substring checks below match any enabled
	// proxy at all. Found the first time a test ran on a machine whose proxy
	// was actually on. Nothing with an empty host or port is an address.
	if err != nil || host == "" || port == "" {
		return false
	}
	switch runtime.GOOS {
	case "darwin":
		for _, svc := range networkServices() {
			out, err := exec.Command("networksetup", "-getwebproxy", svc).Output()
			if err != nil {
				continue
			}
			// Enabled and pointing at us. Both halves matter: a disabled
			// setting that still records the address is harmless. Matched
			// per line, not by substring, so port 90 does not match 9090.
			enabled, server, portLine := false, "", ""
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				switch {
				case line == "Enabled: Yes":
					enabled = true
				case strings.HasPrefix(line, "Server: "):
					server = strings.TrimPrefix(line, "Server: ")
				case strings.HasPrefix(line, "Port: "):
					portLine = strings.TrimPrefix(line, "Port: ")
				}
			}
			if enabled && server == host && portLine == port {
				return true
			}
		}
	case "windows":
		out, err := exec.Command("reg", "query",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			"/v", "ProxyServer").Output()
		if err == nil && strings.Contains(string(out), addr) {
			return true
		}
	case "linux":
		out, err := exec.Command("gsettings", "get", "org.gnome.system.proxy.http", "port").Output()
		if err == nil && strings.TrimSpace(string(out)) == port {
			return true
		}
	}
	return false
}

// networkServices lists the network services to ask about on a Mac. Hard-coding
// Wi-Fi would miss a machine on Ethernet or a dock.
func networkServices() []string {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return []string{"Wi-Fi", "Ethernet"}
	}
	return parseNetworkServices(string(out))
}

// parseNetworkServices reads networksetup's listing.
//
// Separate so the empty case is reachable in a test: a parser that returns
// nothing means no service is asked about, so a stranded proxy is reported as
// fine and somebody stays offline. That is the branch worth pinning.
func parseNetworkServices(out string) []string {
	var svcs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// The first line is a preamble, and a leading asterisk marks a disabled
		// service.
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	if len(svcs) == 0 {
		return []string{"Wi-Fi", "Ethernet"}
	}
	return svcs
}

// clearSystemProxyDirect turns the proxy off without the agent binary, for the
// case where it has been removed but its setting has not.
func clearSystemProxyDirect() bool {
	switch runtime.GOOS {
	case "darwin":
		ok := false
		for _, svc := range networkServices() {
			if exec.Command("networksetup", "-setwebproxystate", svc, "off").Run() == nil {
				ok = true
			}
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
		}
		return ok
	case "windows":
		return exec.Command("reg", "add",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").Run() == nil
	case "linux":
		return exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").Run() == nil
	}
	return false
}
