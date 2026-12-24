# Verifying a release

Every release of these tools after v0.13.0 is built in this repository's
own GitHub Actions, from the tagged commit, by
[`.github/workflows/release.yml`](../.github/workflows/release.yml). Nothing
is uploaded from a laptop. What that gives you is four independent checks,
each answering a different question. You can run any of them without an
account with us and without asking us anything.

| Check | Question it answers | Tool |
|---|---|---|
| SHA256SUMS | Is this the file the release published? | `sha256sum` / `shasum` |
| Sigstore signature | Did this repository's release workflow, at this tag, publish it? | `cosign` |
| Build provenance | Which workflow run, commit and runner built it? | `gh attestation` |
| Rebuild | Does the source at that tag produce these exact bytes? | `go`, this repository |

Releases up to and including v0.13.0 were built by hand and carry only
SHA256SUMS. None of the checks below except the first applies to them.

## 1. Checksums

The npm installer, the Homebrew formula and `curl … | sh` all do this for you
and refuse to install on a mismatch. By hand:

```bash
V=0.14.0
gh release download "v$V" --repo lynt-x-global/lyntway-tools
sha256sum --ignore-missing -c SHA256SUMS            # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
```

A checksum only says the file matches a list. Whoever could change the file
on the release page could change the list too, which is what the next check
is for.

## 2. The Sigstore signature

Each asset has a `<asset>.sigstore.json` beside it: a
[Sigstore bundle](https://docs.sigstore.dev/about/bundle/) holding a
short-lived certificate, the signature, and proof that the signature was
recorded in Sigstore's public transparency log. There is no signing key for
anybody to steal. The certificate was issued to the release workflow for
the duration of one run, and it names the workflow file and the tag.

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
v3 or later:

```bash
V=0.14.0
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/lynt-x-global/lyntway-tools/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`Verified OK`, then check the archives against SHA256SUMS as in step 1. The
signature covers the list, and the list covers every archive. Each archive also
has its own bundle if you only want one:

```bash
cosign verify-blob "lyntway_${V}_darwin_arm64.tar.gz" \
  --bundle "lyntway_${V}_darwin_arm64.tar.gz.sigstore.json" \
  --certificate-identity "https://github.com/lynt-x-global/lyntway-tools/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Always pass both identity flags, with the exact tag.** Without them cosign
only checks that *somebody* signed the file with *some* Sigstore
certificate, and anybody can get one of those. A signature made by a fork, or
by this repository's workflow at a different tag, fails the command above,
and should.

## 3. Build provenance

GitHub records a signed [SLSA provenance](https://slsa.dev/spec/v1.0/provenance)
statement for every asset: the repository, the workflow, the commit, the
trigger and the run. With the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify "lyntway_${V}_linux_amd64.tar.gz" \
  --repo lynt-x-global/lyntway-tools \
  --signer-workflow lynt-x-global/lyntway-tools/.github/workflows/release.yml \
  --source-ref "refs/tags/v$V"
```

The SBOM (`lyntway_<version>.spdx.json`, SPDX 2.3) is attested against every
archive too:

```bash
gh attestation verify "lyntway_${V}_linux_amd64.tar.gz" \
  --repo lynt-x-global/lyntway-tools \
  --signer-workflow lynt-x-global/lyntway-tools/.github/workflows/release.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```

The SBOM is read from the build information Go embeds in each binary, the
same data `go version -m` prints, not from `go.mod`. For this module it lists
the Go standard library and nothing else, because the module has no
third-party dependencies. CI fails if one is added.

## 4. Rebuild it yourself

The strongest check: build the tag and compare bytes. You need Git and the
exact Go version named in `go.mod`.

```bash
V=0.14.0
git clone --branch "v$V" https://github.com/lynt-x-global/lyntway-tools
cd lyntway-tools
LYNTWAY_ALLOW_UNSIGNED=1 scripts/build-tools-release.sh "$V" . /tmp/rebuild
diff /tmp/rebuild/SHA256SUMS <(curl -fsSL "https://github.com/lynt-x-global/lyntway-tools/releases/download/v$V/SHA256SUMS")
```

No output from `diff` means your archives are identical to the published ones.
The release workflow runs this comparison itself on every release, with two
builds from separate caches, and fails if they differ. It works on macOS or
Linux. The archives are written by `scripts/releasetool.go` with fixed
timestamps, owners and ordering, and Go's compressor gives the same output on
any host.

The output directory must be outside the clone. Go records the commit in each
binary, and an untracked file in the tree would mark the build as modified.

### When the binaries are code-signed

`signing.json` says whether the binaries carry an Apple Developer ID or a
Windows Authenticode signature. Until then they do not, and macOS Gatekeeper
or Windows SmartScreen may warn on first run. Once they do, the rebuild check
changes: an OS signature embeds its own timestamp, so a signed binary never
matches a rebuild byte for byte. On a signed release only the macOS archives
differ: every Linux and Windows line of your rebuild's `SHA256SUMS` still
matches, and the release workflow refuses to publish if one does not.

For a macOS binary, compare what runs instead. `releasetool machocmp` checks
that a signed binary is your unsigned rebuild underneath: every load command,
and every byte of code and data up to where the signature begins.
`codesign --remove-signature` followed by `cmp` cannot show this, because
removing a signature leaves the signer's sizes in the header, so a binary and
the same binary re-signed still differ by a few bytes.

```bash
mkdir -p /tmp/pub && tar -xzf "lyntway_${V}_darwin_arm64.tar.gz" -C /tmp/pub
mkdir -p /tmp/mine && tar -xzf "/tmp/rebuild/lyntway_${V}_darwin_arm64.tar.gz" -C /tmp/mine
go run scripts/releasetool.go machocmp /tmp/pub/lyntway /tmp/mine/lyntway && echo "same code"
codesign -dv --verbose=2 /tmp/pub/lyntway     # who signed it
```

The release workflow runs this on every macOS binary before it publishes.

A Windows signature is appended to the end of the `.exe`, and signing
changes two header fields that say where it is and the file's checksum.
`releasetool pecmp` checks that a signed `.exe` is your unsigned rebuild
with exactly that added, and nothing else changed:

```bash
unzip -q "lyntway_${V}_windows_amd64.zip" -d /tmp/pubw
unzip -q "/tmp/rebuild/lyntway_${V}_windows_amd64.zip" -d /tmp/minew
go run scripts/releasetool.go pecmp /tmp/pubw/lyntway.exe /tmp/minew/lyntway.exe && echo "same code"
```

The workflow runs this on every Windows binary too. On Windows itself,
`Get-AuthenticodeSignature lyntway.exe` shows who signed it and whether the
signature carries a timestamp; on macOS or Linux, `osslsigncode verify`.

## What these checks do not tell you

- **That the code is safe.** They prove where a binary came from, not that
  the source is free of defects. The source is here to read, and the module's
  having no dependencies is meant to make that practical.
- **Anything about the hosted service.** These are the command-line tools.
  The gateway and console at lyntway.com are a separate deployment.
- **That an older release is signed.** v0.13.0 and earlier have checksums
  only.

The `lyntway` binary does not verify its own release signatures. A correct
Sigstore verifier needs Sigstore's trust root, which rotates and is
distributed through TUF, and a check that pinned an old copy would one day
reject genuine releases or accept a retired key. `cosign` and `gh` already do
this properly, so we point you at them rather than ship a weaker copy.

Found something that does not verify? That is a security report:
[SECURITY.md](../SECURITY.md).
