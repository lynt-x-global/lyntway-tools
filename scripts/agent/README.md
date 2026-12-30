# Installing the Lyntway agent from an RMM

`install.sh` (macOS, Linux) and `install.ps1` (Windows) download the
`lyntway` binary from a lyntway-tools release, check it against that
release's `SHA256SUMS`, and run `lyntway agent install`. Run by an RMM as
root or SYSTEM, they install for the whole machine; run by a person, for
that person.

The key is always an environment variable, never an argument. Arguments
are visible to every user in the process list; the scripts refuse any, and
the binary refuses `--key`.

```bash
# macOS / Linux, as root from the RMM's script runner
export LYNTWAY_API_KEY='<from the RMM secret store>'
export LYNTWAY_AGENT_MODE=laptop   # or server
bash install.sh
```

```powershell
# Windows, as SYSTEM from the RMM's script runner
$env:LYNTWAY_API_KEY = '<from the RMM secret store>'
powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
```

Pin `LYNTWAY_VERSION` and `LYNTWAY_SHA256` in a fleet rollout, so every
machine installs bytes somebody has looked at rather than whatever
`latest` is on the day.

What the agent collects, and what it never does: `lyntway agent --explain`,
also in the repository README. `lyntway agent --dry-run` prints the exact
report without sending it; the last report actually sent is kept as
`last-report.json` in the agent's state directory.

## Where things go

| | Per user | Whole machine |
|---|---|---|
| macOS service | `~/Library/LaunchAgents/com.lyntway.agent.plist` | `/Library/LaunchDaemons/com.lyntway.agent.plist` |
| Linux service | `~/.config/systemd/user/lyntway-agent.service` | `/etc/systemd/system/lyntway-agent.service` |
| Windows | scheduled task "Lyntway Agent", at logon | scheduled task "Lyntway Agent", at boot as SYSTEM |
| State and key | `~/.lyntway/agent` | `/Library/Application Support/Lyntway`, `/var/lib/lyntway`, `C:\ProgramData\Lyntway` |

The key file (`agent.json`) is readable by root or SYSTEM only. The device
id is not a secret and is left readable by the person at the machine
(`~/.lyntway/device_id` for a per-user install; `device_id` in the state
directory, which is traversable but not listable, for a machine-wide one),
so the browser extension can later say it is the same device.

`lyntway agent uninstall` removes the service and keeps the state, so a
reinstall is the same device; `--purge` removes that too.

## What needs elevation

Nothing, for the basics. A per-user install inventories that user's apps,
MCP configuration and connections. Run as root, the agent reads the
console user's configuration and sees every process's connections, which
on macOS a normal user cannot (`lsof` shows only their own). On Linux the
connection table is readable by anyone but the owning process is only
known for the caller's own processes without root. Server mode reads
`/srv`, `/opt`, `/var/www`, `/app`, `/home`, `/root` and
`/etc/systemd/system`, and sees only what the user it runs as may read.

## The enforcing agent, from an RMM

The agent that governs traffic on the machine (`lyntway device`) enrols
with a key from the console. For one laptop that is a single-use token
that lives five minutes. For a fleet it is a **fleet key**: Machines ›
Enrol › Fleet keys, one value that enrols any number of machines until it
is revoked. Each machine still receives a key of its own at enrolment, so
revoking the fleet key stops new enrolments and leaves every enrolled
machine running; retiring a machine is what stops one.

Like the reporting key, it goes in the environment and never on the
command line. `lyntway device` refuses a fleet key passed as `--key`.

```bash
# from the RMM's script runner, as the person who uses the machine
export LYNTWAY_ENROLL_KEY='<from the RMM secret store>'
lyntway device --no-proxy
```

`lyntway device` installs for the user it runs as, in that user's home.
An RMM that runs scripts as root or SYSTEM must run it as the signed-in
user (on macOS, `launchctl asuser "$uid" sudo -u "$user" -E lyntway
device --no-proxy`); run as root it enrols root, whose traffic is not the
traffic anybody wanted governed.

`--no-proxy` is the safe first rollout: the agent enrols and reports, and
the system proxy stays off until somebody has confirmed its certificate is
trusted on that machine.

## Code signing

What is signed today, said exactly:

- **The `lyntway` binary** — what `install.sh` and `install.ps1` download
  from a lyntway-tools release, and what runs `lyntway agent` — **has been
  signed since v0.15.0** (25 December 2026): on macOS with a Developer ID
  Application certificate, hardened runtime, and notarised by Apple; on
  Windows with Authenticode and an RFC 3161 timestamp, so the signature
  outlives the certificate. Each release publishes `signing.json` beside
  `SHA256SUMS` saying what was done (`scripts/build-tools-release.sh`).
  Linux binaries carry no platform signature; `SHA256SUMS` is the check.
- **The enforcing agent served at `/dl/on-device/`** is built inside the
  service image, in a stage with no signing identity, and is **not
  OS-signed** unless the deployment sets `LYNTWAY_AGENT_BIN_CDN` to a
  signed, published set.
  `install.sh` reads that set's `signing.json`, verifies the signature
  with `codesign` when it claims one, refuses to install over a signature
  that does not verify, and prints a warning when there is none.

Still to do: neither binary ships inside a signed `.pkg` (Developer ID
Installer) or an MSI, which is the shape Jamf, Kandji and Intune prefer to
deploy, and the enforcing agent has no signed set published by default.
The signing runbook is `docs/SIGNING.md`.
