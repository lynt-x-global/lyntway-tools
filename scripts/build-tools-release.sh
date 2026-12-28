#!/usr/bin/env bash
# Build — and, where there is an identity to do it with, sign — the public
# command-line archives for a lyntway-tools release.
#
# Until this script existed the archives were produced by an ad-hoc script on
# one laptop. That is how v0.7.0 shipped, and it is also how v0.7.0 was first
# cut against the wrong commit: nothing written down meant nothing to check.
#
# # What it builds
#
# Four binaries — lyntway, lyntway-verify, lyntway-mcp, lyntway-dbgateway —
# for six platforms, with LICENSE and THIRD_PARTY_NOTICES.md beside them,
# flat in the archive, version in the filename. Both of those shapes are from
# this project's release history: a wrapping directory breaks the Homebrew
# formula's bin.install, and an unversioned filename makes two downloads
# indistinguishable once they are on disk.
#
# It builds FROM THE MIRROR, never from the private tree, because a binary
# built from the private tree can depend on source the public repository does
# not contain and nobody finds out until somebody tries to build it.
#
# # Signing
#
# Signing is not optional-by-omission. With no identity configured the script
# refuses unless LYNTWAY_ALLOW_UNSIGNED=1 is set, so shipping unsigned is a
# decision somebody makes and not a thing that happens quietly. Either way it
# writes signing.json saying exactly what was done, and the install scripts
# read that file and print it.
#
#   macOS    LYNTWAY_MACOS_IDENTITY   "Developer ID Application: … (TEAMID)"
#            LYNTWAY_NOTARY_PROFILE   a notarytool keychain profile name
#            LYNTWAY_NOTARY_KEYCHAIN  the keychain holding that profile, when
#                                     it is not the login keychain (CI)
#   Windows  LYNTWAY_WINDOWS_SIGN_CMD a command taking one argument, the file
#                                     to sign in place
#
# The Windows signer is a command rather than a vendor because an Authenticode
# key has had to live in FIPS-validated hardware since June 2023, which means
# a cloud HSM and a vendor-specific tool — jsign, CodeSignTool, signtool with
# a KSP. Naming one here would hardcode a purchase that has not been made.
#
# # Reproducible
#
# Two builds of the same commit with the same Go produce the same archives,
# byte for byte, on macOS or Linux. The binaries always did; the archives did
# not, because tar and gzip record mtimes, owners and the host's own layout.
# scripts/releasetool.go packs them with every one of those fixed:
#
#   mtime   SOURCE_DATE_EPOCH if set, else the commit time of the mirror's
#           HEAD, else 2000-01-01. Never the clock.
#   vcs     from a git checkout, -buildvcs=true embeds the commit, and a
#           dirty tree is refused: Go would stamp "+dirty" into every binary
#           and nobody could rebuild what shipped. From a plain directory
#           (a scratch mirror) nothing is embedded, and the script says so.
#   flags   -trimpath, CGO off, GOAMD64=v1, GOARM64=v8.0, GOFLAGS cleared,
#           so a developer's environment cannot leak into the output.
#
# OS code signing ends this. A Developer ID or Authenticode signature
# carries its own timestamp, so a signed binary differs from its unsigned
# twin and from every other signing of it. What reproduces then is the
# unsigned build, which is what the SBOM's per-binary hashes describe only
# when nothing was signed — signing.json says which.
#
# It also writes lyntway_<version>.spdx.json, an SPDX 2.3 SBOM read from the
# build information inside each binary rather than from go.mod.
#
# Usage:
#   scripts/build-tools-release.sh <version> <mirror-dir> [out-dir]
#
# In lyntway-tools itself the mirror is the repository: <mirror-dir> is "."
# and out-dir must be outside it (see vcs above).
set -euo pipefail

VERSION="${1:?usage: build-tools-release.sh <version> <mirror-dir> [out-dir]}"
MIRROR="${2:?usage: build-tools-release.sh <version> <mirror-dir> [out-dir]}"
OUT="${3:-dist/tools-$VERSION}"

printf '%s\n' "$VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
  || { echo "not a semantic version: $VERSION" >&2; exit 1; }
[ -f "$MIRROR/go.mod" ] || { echo "$MIRROR is not a Go module checkout" >&2; exit 1; }
# The mirror is the public module. If it carries the private packages, the
# generator was not what produced it.
for forbidden in httpapi console server infra; do
  [ -d "$MIRROR/$forbidden" ] && { echo "$MIRROR contains $forbidden/ — that is not the mirror" >&2; exit 1; }
done

MACOS_IDENTITY="${LYNTWAY_MACOS_IDENTITY:-}"
NOTARY_PROFILE="${LYNTWAY_NOTARY_PROFILE:-}"
NOTARY_KEYCHAIN="${LYNTWAY_NOTARY_KEYCHAIN:-}"
WINDOWS_SIGN_CMD="${LYNTWAY_WINDOWS_SIGN_CMD:-}"
ALLOW_UNSIGNED="${LYNTWAY_ALLOW_UNSIGNED:-0}"

if [ -z "$MACOS_IDENTITY" ] && [ -z "$WINDOWS_SIGN_CMD" ] && [ "$ALLOW_UNSIGNED" != "1" ]; then
  cat >&2 <<'MSG'
No signing identity is configured, and this script will not produce an
unsigned release by default.

An unsigned agent is refused by every managed Mac and Windows fleet, and the
installer tells the person so in as many words. If that is genuinely what you
want for this build:

  LYNTWAY_ALLOW_UNSIGNED=1 scripts/build-tools-release.sh ...

Otherwise set LYNTWAY_MACOS_IDENTITY and LYNTWAY_WINDOWS_SIGN_CMD. See
docs/SIGNING.md.
MSG
  exit 1
fi

if [ -n "$MACOS_IDENTITY" ] && [ "$(uname -s)" != "Darwin" ]; then
  echo "LYNTWAY_MACOS_IDENTITY is set but codesign only exists on macOS" >&2
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
MIRROR="$(cd "$MIRROR" && pwd)"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Nothing from the caller's environment reaches the compiler except what is
# set here. GOFLAGS=-mod=mod or a stray GOAMD64=v3 on one laptop would build
# a different binary from the same commit and nothing would say why.
unset GOFLAGS GOOS GOARCH GOAMD64 GOARM64 GOEXPERIMENT GO386 GOARM
export CGO_ENABLED=0

if [ -d "$MIRROR/.git" ]; then
  case "$OUT/" in
    "$MIRROR"/*)
      echo "$OUT is inside the checkout. Go reads untracked files as a modified tree and would stamp +dirty into every binary; put the output elsewhere." >&2
      exit 1 ;;
  esac
  if [ -n "$(git -C "$MIRROR" status --porcelain)" ]; then
    echo "$MIRROR has uncommitted changes. A release is built from a commit, and Go would record this one as modified." >&2
    git -C "$MIRROR" status --short >&2
    exit 1
  fi
  # Go stamps the module version from a tag on HEAD, and falls back to a
  # pseudo-version when there is none. So a build of an untagged commit and
  # a build of the same commit once tagged are different binaries, and the
  # release would not reproduce from a fresh clone of the tag.
  if ! git -C "$MIRROR" tag --points-at HEAD | grep -qx "v$VERSION"; then
    if [ "${LYNTWAY_UNTAGGED_OK:-0}" != 1 ]; then
      echo "HEAD is not tagged v$VERSION. Go would record a pseudo-version, and nobody could rebuild this from the tag. Tag it first (or set LYNTWAY_UNTAGGED_OK=1 for a build that will not be published)." >&2
      exit 1
    fi
    echo "  note: HEAD is not tagged v$VERSION; these binaries carry a pseudo-version and are not a release"
  fi
  BUILDVCS=true
  COMMIT="$(git -C "$MIRROR" rev-parse HEAD)"
  : "${SOURCE_DATE_EPOCH:=$(git -C "$MIRROR" log -1 --format=%ct HEAD)}"
else
  BUILDVCS=false
  COMMIT=""
  echo "  note: $MIRROR is not a git checkout, so no commit is embedded in the binaries"
fi
# 2000-01-01, not the clock: a fallback that varies is not a fallback.
: "${SOURCE_DATE_EPOCH:=946684800}"
export SOURCE_DATE_EPOCH

# The packer is built for this host, once, from a file that is not part of
# either module's build.
TOOL="$OUT/.releasetool"
( cd "$HERE" && go build -o "$TOOL" ./releasetool.go )

CMDS="lyntway lyntway-verify lyntway-mcp lyntway-dbgateway"
macos_signed=0
windows_signed=0
notarized=0

build() {
  local goos=$1 goarch=$2 kind=$3
  local stage="$OUT/.stage"
  rm -rf "$stage"; mkdir -p "$stage"

  local members=""
  for cmd in $CMDS; do
    local bin="$stage/$cmd"
    [ "$goos" = windows ] && bin="$bin.exe"
    ( cd "$MIRROR" && GOOS="$goos" GOARCH="$goarch" GOAMD64=v1 GOARM64=v8.0 \
        go build -trimpath -buildvcs="$BUILDVCS" \
        -ldflags "-s -w -X main.version=$VERSION" \
        -o "$bin" "./cmd/$cmd" )
    members="$members $(basename "$bin")"
  done

  # Sign the binaries, not the archive. An archive signature says nothing
  # about the file after it is unpacked, and what runs on the machine is the
  # unpacked file.
  if [ "$goos" = darwin ] && [ -n "$MACOS_IDENTITY" ]; then
    for cmd in $CMDS; do
      # --options runtime is the hardened runtime, which notarisation
      # requires; --timestamp means the signature outlives the certificate.
      codesign --force --timestamp --options runtime \
        --sign "$MACOS_IDENTITY" "$stage/$cmd" >/dev/null
      codesign --verify --strict "$stage/$cmd"
    done
    macos_signed=1
  fi
  if [ "$goos" = windows ] && [ -n "$WINDOWS_SIGN_CMD" ]; then
    for cmd in $CMDS; do
      $WINDOWS_SIGN_CMD "$stage/$cmd.exe"
    done
    windows_signed=1
  fi

  # Notarise before archiving. notarytool takes a zip, a pkg or a dmg, never
  # a tar.gz, and a bare command-line binary cannot be stapled at all — the
  # ticket lives with Apple and Gatekeeper fetches it. So the zip here is a
  # transport for the notarisation request and is then thrown away; the
  # archive that ships is built from the same signed bytes.
  if [ "$goos" = darwin ] && [ -n "$MACOS_IDENTITY" ] && [ -n "$NOTARY_PROFILE" ]; then
    local notz="$OUT/.notarise-$goarch.zip"
    rm -f "$notz"
    ( cd "$stage" && zip -q -X "$notz" $members )
    echo "  notarising $goos/$goarch (this waits on Apple)"
    local kcargs=()
    [ -n "$NOTARY_KEYCHAIN" ] && kcargs=(--keychain "$NOTARY_KEYCHAIN")
    # Apple's verdict is read rather than the exit status: whether notarytool
    # exits non-zero for a submission Apple judged Invalid has not been
    # established here, and signing.json must not say "notarized" on the
    # strength of a tool that may have returned 0 on a refusal.
    #
    # Submit and wait are separate calls, and the wait has a limit. The first
    # signed run (v0.14.1-rc.4, 24 Dec 2026) sat in `submit --wait` for the
    # whole six-hour job limit and was cancelled having printed nothing — not
    # even whether the upload reached Apple, because `--wait` reports the
    # submission id only when it returns. Printing the id first means a stuck
    # run can be looked up with `notarytool info <id>` from anywhere, and the
    # timeout turns six silent hours into a failure that names the submission.
    local verdict status id timeout="${LYNTWAY_NOTARY_TIMEOUT:-45m}"
    verdict=$(xcrun notarytool submit "$notz" --keychain-profile "$NOTARY_PROFILE" \
      ${kcargs[@]+"${kcargs[@]}"} --output-format json)
    id=$(printf '%s' "$verdict" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))')
    if [ -z "$id" ]; then
      echo "notarytool submitted $goos/$goarch but returned no submission id: $verdict" >&2
      exit 1
    fi
    echo "  submitted $goos/$goarch to Apple: submission $id (waiting up to $timeout)"
    # wait's own exit status is not trusted either way — a timeout and a
    # refusal both end it — so the verdict comes from info afterwards.
    xcrun notarytool wait "$id" --keychain-profile "$NOTARY_PROFILE" \
      ${kcargs[@]+"${kcargs[@]}"} --timeout "$timeout" >/dev/null 2>&1 || true
    verdict=$(xcrun notarytool info "$id" --keychain-profile "$NOTARY_PROFILE" \
      ${kcargs[@]+"${kcargs[@]}"} --output-format json)
    status=$(printf '%s' "$verdict" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')
    if [ "$status" = "In Progress" ]; then
      echo "Apple had not answered for $goos/$goarch within $timeout (submission $id, still In Progress)." >&2
      echo "Nothing is wrong with the binary yet; re-run once 'xcrun notarytool info $id' says Accepted." >&2
      exit 1
    fi
    if [ "$status" != "Accepted" ]; then
      echo "notarisation of $goos/$goarch was not accepted: status '$status' (submission $id)" >&2
      [ -n "$id" ] && xcrun notarytool log "$id" --keychain-profile "$NOTARY_PROFILE" ${kcargs[@]+"${kcargs[@]}"} >&2 || true
      exit 1
    fi
    echo "  notarised $goos/$goarch: Accepted (submission $id)"
    rm -f "$notz"
    notarized=1
  fi

  # The licence and the notices go in after signing and notarisation, which
  # are for programs, and before packing. Go's licence (BSD-3) asks that a
  # binary distribution reproduce its notice in the materials provided with
  # it, and the archive is those materials. Missing either is a refusal, not
  # an archive quietly shipped without it.
  for doc in LICENSE THIRD_PARTY_NOTICES.md; do
    [ -f "$MIRROR/$doc" ] || { echo "the mirror has no $doc; refusing to build an archive without it" >&2; exit 1; }
    cp "$MIRROR/$doc" "$stage/$doc"
    members="$members $doc"
  done

  # Members named rather than passed as ".", so the archive carries no "./"
  # entries. That is the shape Homebrew consumes today; "." almost certainly
  # extracts the same, and "almost certainly" is how this project shipped a
  # broken archive before. The packer refuses anything but a bare name.
  if [ "$kind" = zip ]; then
    "$TOOL" zip "$OUT/lyntway_${VERSION}_${goos}_${goarch}.zip" "$SOURCE_DATE_EPOCH" "$stage" $members
  else
    "$TOOL" tar "$OUT/lyntway_${VERSION}_${goos}_${goarch}.tar.gz" "$SOURCE_DATE_EPOCH" "$stage" $members
  fi
  rm -rf "$stage"
  echo "  built ${goos}_${goarch}"
}

echo "building lyntway-tools $VERSION from $MIRROR"
build darwin  arm64 tar
build darwin  amd64 tar
build linux   arm64 tar
build linux   amd64 tar
build windows amd64 zip
# Windows on ARM. It compiles clean and a Copilot+ PC is an ordinary
# corporate laptop now; without an archive the npm installer refused outright
# and the PowerShell installer silently fetched the x64 build.
build windows arm64 zip

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum lyntway_${VERSION}_* > SHA256SUMS
else
  shasum -a 256 lyntway_${VERSION}_* > SHA256SUMS
fi

# After SHA256SUMS, because the document names the release by it.
"$TOOL" sbom "lyntway_${VERSION}.spdx.json" "$VERSION" "$SOURCE_DATE_EPOCH" .
rm -f "$TOOL"

# The manifest. Written from what the build actually did, never from what was
# configured — a set with an identity configured and a signing step that was
# skipped must not describe itself as signed.
signed=false
if [ "$macos_signed" = 1 ] || [ "$windows_signed" = 1 ]; then signed=true; fi
cat > signing.json <<JSON
{
  "signed": $signed,
  "version": "$VERSION",
  "built": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "commit": $( [ -n "$COMMIT" ] && printf '"%s"' "$COMMIT" || echo null ),
  "go": "$(cd "$MIRROR" && go env GOVERSION)",
  "source_date_epoch": $SOURCE_DATE_EPOCH,
  "macos": {
    "authority": $( [ "$macos_signed" = 1 ] && printf '"%s"' "$MACOS_IDENTITY" || echo null ),
    "notarized": $( [ "$notarized" = 1 ] && echo true || echo false )
  },
  "windows": {
    "authority": $( [ "$windows_signed" = 1 ] && printf '"%s"' "${LYNTWAY_WINDOWS_AUTHORITY:-signed by LYNTWAY_WINDOWS_SIGN_CMD}" || echo null )
  }
}
JSON
[ "$signed" = true ] || echo '  WARNING: unsigned, by explicit request (LYNTWAY_ALLOW_UNSIGNED=1)'

echo
# Asserted, not printed. This used to list the contents and leave a human
# to notice, which is how v0.2.1 shipped a Windows zip with no
# lyntway-mcp.exe in it: the release page was complete, the checksums were
# right, and `lyntway init` wrote an MCP config naming a binary that was
# not there. Nothing failed. A check somebody has to read is not a check.
echo "== every archive is flat and carries every tool, the licence and the notices =="
shape_ok=1
for f in lyntway_${VERSION}_*.tar.gz lyntway_${VERSION}_*.zip; do
  case "$f" in
    *.zip) listing=$(unzip -Z1 "$f"); suffix=".exe" ;;
    *)     listing=$(tar tzf "$f");  suffix="" ;;
  esac
  printf '%s: ' "$f"; echo "$listing" | tr '\n' ' '; echo
  for cmd in $CMDS; do
    if ! printf '%s\n' "$listing" | grep -qx "${cmd}${suffix}"; then
      echo "  ERROR: $f does not carry ${cmd}${suffix} at the archive root" >&2
      shape_ok=0
    fi
  done
  for doc in LICENSE THIRD_PARTY_NOTICES.md; do
    if ! printf '%s\n' "$listing" | grep -qx "$doc"; then
      echo "  ERROR: $f does not carry $doc at the archive root" >&2
      shape_ok=0
    fi
  done
  # Flat: a wrapping directory breaks the Homebrew formula's bin.install
  # and makes the npm installer report the platform as unsupported.
  if printf '%s\n' "$listing" | grep -q '/'; then
    echo "  ERROR: $f is not flat — a wrapping directory breaks brew and npm" >&2
    shape_ok=0
  fi
done
if [ "$shape_ok" -ne 1 ]; then
  echo "refusing to publish: an archive is the wrong shape" >&2
  exit 1
fi
echo
cat SHA256SUMS
echo
echo "Now check it independently:  scripts/verify-signatures.sh $OUT"
