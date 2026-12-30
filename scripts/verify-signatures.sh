#!/usr/bin/env bash
# Check a built release the way somebody who does not trust the build would.
#
# It re-reads the archives rather than the staging directory, because what a
# user receives is the archive, and it treats signing.json as a claim to be
# tested rather than as the answer: a manifest saying `signed: true` over
# binaries that do not verify is worse than one saying `false`, and it is
# the failure this script exists to catch.
#
# What it cannot check is named rather than passed over. Authenticode cannot
# be verified on a Mac without osslsigncode, and a tool reporting "all
# signatures valid" when it looked at three of five files is the kind of
# claim this product exists to make impossible.
#
# Usage: scripts/verify-signatures.sh <dist-dir>
set -euo pipefail

DIST="${1:?usage: verify-signatures.sh <dist-dir>}"
cd "$DIST"

red()   { printf '  \033[31m[fail]\033[0m  %s\n' "$*"; }
green() { printf '  \033[32m  [ok]\033[0m  %s\n' "$*"; }
grey()  { printf '  \033[36m[note]\033[0m  %s\n' "$*"; }
amber() { printf '  \033[33m[open]\033[0m  %s\n' "$*"; }

problems=0
unchecked=0

# ── The checksums ────────────────────────────────────────────────────

echo "Checksums"
[ -f SHA256SUMS ] || { red "no SHA256SUMS in $DIST"; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c SHA256SUMS >/dev/null 2>&1 && green "every archive matches SHA256SUMS" \
    || { red "SHA256SUMS does not match the archives"; problems=$((problems + 1)); }
else
  shasum -a 256 -c SHA256SUMS >/dev/null 2>&1 && green "every archive matches SHA256SUMS" \
    || { red "SHA256SUMS does not match the archives"; problems=$((problems + 1)); }
fi

# Every archive present must be named in SHA256SUMS. `shasum -c` only checks
# the entries it is given, so an archive added to the directory and not to
# the sums file passes a check that never looked at it.
for f in lyntway_*.tar.gz lyntway_*.zip; do
  [ -e "$f" ] || continue
  grep -q " \*\{0,1\}$f\$" SHA256SUMS || { red "$f is not named in SHA256SUMS"; problems=$((problems + 1)); }
done

# ── What the manifest claims ─────────────────────────────────────────

echo
echo "Manifest"
claims_signed=false
if [ -f signing.json ]; then
  claims_signed=$(tr -d ' \t' < signing.json | grep -o '"signed":[a-z]*' | cut -d: -f2 | head -1)
  grey "signing.json says signed: $claims_signed"
else
  amber "no signing.json — an installer will read this set as unsigned"
  unchecked=$((unchecked + 1))
fi

# ── The binaries inside ──────────────────────────────────────────────

echo
echo "Binaries"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# checked counts binaries this script actually looked at.
#
# Zero is not a pass. Run against the agent set — bare binaries, no
# archives — this script used to match no files, print an empty Binaries
# section and finish with "everything this machine can check, checked"
# over a manifest claiming signed: true. That is the exact claim its own
# header says it exists to make impossible, and the agent set is the worst
# place to make it, being the binary that installs a certificate authority
# into an operating system's trust store.
checked=0

check_macos_bin() {
  local label="$1" bin="$2" name
  name=$(basename "$bin")
  checked=$((checked + 1))
  if codesign --verify --strict "$bin" >/dev/null 2>&1; then
    local authority
    # -dvv, not -dv: codesign prints Authority= lines only from verbosity 2.
    # With -dv every Developer ID binary read as ad-hoc, which went unseen
    # until the first signed run (v0.14.1-rc.5) failed all eight of them
    # while Gatekeeper, three lines later, accepted every one.
    # And read into a variable before awk: awk leaves at the first match,
    # codesign takes SIGPIPE on the lines after it, and under pipefail that
    # ends the whole check (exit 141) — a trap -dv hid by never matching.
    local cs
    cs=$(codesign -dvv "$bin" 2>&1 || true)
    authority=$(awk -F'=' '/^Authority=/ { print $2; exit }' <<< "$cs")
    case "$authority" in
      "")
        # An ad-hoc signature is what the Go linker leaves on every
        # darwin/arm64 build, and `codesign --verify` passes on it. That is
        # the trap in checking signatures with --verify alone: the answer is
        # yes, and it means nothing a fleet accepts. So the authority is what
        # gets read, not the verification.
        if [ "$claims_signed" = "true" ]; then
          red "$label/$name: the manifest claims signed and this is an ad-hoc signature, not a Developer ID"
          problems=$((problems + 1))
        else
          grey "$label/$name: ad-hoc only (the Go linker's), as the manifest says — no Developer ID"
        fi
        ;;
      *)  green "$label/$name: $authority" ;;
    esac
  elif [ "$claims_signed" = "true" ]; then
    red "$label/$name: the manifest claims signed and the signature does not verify"
    problems=$((problems + 1))
  else
    grey "$label/$name: unsigned, as the manifest says"
  fi
  if command -v spctl >/dev/null 2>&1 && [ "$claims_signed" = "true" ]; then
    spctl -a -vv -t install "$bin" >/dev/null 2>&1 \
      && green "$label/$name: Gatekeeper accepts it (notarisation found)" \
      || amber "$label/$name: Gatekeeper refuses it — not notarised, or no route to Apple from here"
  fi
}

check_windows_bin() {
  local label="$1" bin="$2" name out
  name=$(basename "$bin")
  checked=$((checked + 1))
  if ! out=$(osslsigncode verify "$bin" 2>&1); then
    if [ "$claims_signed" = "true" ]; then
      red "$label/$name: the manifest claims signed and Authenticode does not verify"
      problems=$((problems + 1))
    else
      grey "$label/$name: unsigned, as the manifest says"
    fi
    return
  fi
  green "$label/$name: Authenticode signature present and well-formed"

  # A signature without a countersigned timestamp stops validating the day
  # the certificate expires, which for an OV certificate is within 366
  # days. Nothing about the binary changes; Windows simply has no evidence
  # it was signed while the certificate was live. install.ps1 then reads
  # Get-AuthenticodeSignature as not Valid and refuses to install — so an
  # untimestamped release does not degrade, it stops every Windows install
  # on a date nobody wrote down. Verified here because the wrapper is the
  # vendor's and the flag that does this is theirs to pass.
  case "$out" in
    *"signature is timestamped"*|*"Timestamp: "*|*"TSA's certificates"*)
      green "$label/$name: countersigned timestamp present"
      ;;
    *"Timestamp is not available"*|*"No signature timestamp"*)
      red "$label/$name: signed with NO timestamp — every install breaks when the certificate expires"
      problems=$((problems + 1))
      ;;
    *)
      amber "$label/$name: could not tell whether the signature is timestamped from this output"
      unchecked=$((unchecked + 1))
      ;;
  esac
}

for archive in lyntway_*.tar.gz lyntway_*.zip; do
  [ -e "$archive" ] || continue
  d="$work/$archive"; mkdir -p "$d"
  case "$archive" in
    *.tar.gz) tar -C "$d" -xzf "$archive" ;;
    *.zip)    unzip -q -d "$d" "$archive" ;;
  esac

  case "$archive" in
    *_darwin_*)
      if ! command -v codesign >/dev/null 2>&1; then
        amber "$archive: codesign is not on this machine; macOS signatures unchecked"
        unchecked=$((unchecked + 1))
        continue
      fi
      for bin in "$d"/*; do
        # The archives carry LICENSE and THIRD_PARTY_NOTICES.md beside the
        # binaries from v0.17.0, because Go's BSD licence asks that a binary
        # distribution reproduce its notice. They are text, never signed, and
        # the v0.17.0 run failed on both as "claims signed and does not
        # verify". They are skipped by exact name and nothing else is: a
        # stray file of any other name is still checked, and an unsigned
        # binary still fails however the archive is laid out.
        case "$(basename "$bin")" in
          LICENSE|THIRD_PARTY_NOTICES.md) continue ;;
        esac
        check_macos_bin "$archive" "$bin"
      done
      ;;
    *_windows_*)
      if command -v osslsigncode >/dev/null 2>&1; then
        for bin in "$d"/*.exe; do check_windows_bin "$archive" "$bin"; done
      else
        amber "$archive: osslsigncode is not here, so Authenticode is unchecked (brew install osslsigncode)"
        unchecked=$((unchecked + 1))
      fi
      ;;
    *_linux_*)
      grey "$archive: Linux binaries carry no OS-level signature; the checksum is the statement"
      ;;
  esac
done

# The agent set: bare binaries, published without archives.
#
# build-agent-release.sh writes them straight into the directory beside
# SHA256SUMS and signing.json, because that is the layout the installers
# read from the store. Nothing above matches a bare file, so until
# 2 November 2026 this whole set went unchecked.
for bin in lyntway-agent_*; do
  [ -e "$bin" ] || continue
  case "$bin" in
    *.json|SHA256SUMS) continue ;;
  esac
  case "$bin" in
    *_darwin_*)
      if command -v codesign >/dev/null 2>&1; then
        check_macos_bin "agent" "$bin"
      else
        amber "$bin: codesign is not on this machine; macOS signature unchecked"
        unchecked=$((unchecked + 1))
      fi
      ;;
    *_windows_*)
      if command -v osslsigncode >/dev/null 2>&1; then
        check_windows_bin "agent" "$bin"
      else
        amber "$bin: osslsigncode is not here, so Authenticode is unchecked (brew install osslsigncode)"
        unchecked=$((unchecked + 1))
      fi
      ;;
    *_linux_*)
      grey "$bin: Linux binaries carry no OS-level signature; the checksum is the statement"
      ;;
  esac
done

# ── What it adds up to ───────────────────────────────────────────────

echo
# Nothing inspected is a failure, not a pass. A directory this script
# cannot read is a directory it cannot vouch for, and the sentence at the
# bottom of a clean run is the one somebody quotes when they publish.
if [ "$checked" -eq 0 ]; then
  red "no binary in $DIST could be inspected — this script looked at nothing."
  red "that is not a pass. Check the directory is a release set and not something else."
  exit 1
fi
if [ "$problems" -gt 0 ]; then
  red "$problems problem(s). This release should not be published."
  exit 1
fi
if [ "$unchecked" -gt 0 ]; then
  amber "nothing failed, and $unchecked thing(s) could not be checked from this machine."
  amber "that is not the same as a clean result, and it is not reported as one."
  # The release workflow sets this: there, a signature it could not check
  # is one it must not publish, because the release notes and signing.json
  # will be read as saying it was checked.
  if [ "${LYNTWAY_VERIFY_STRICT:-0}" = 1 ]; then
    red "LYNTWAY_VERIFY_STRICT is set, so an unchecked signature fails the run."
    exit 1
  fi
  exit 0
fi
green "everything this machine can check, checked."
