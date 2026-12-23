lyntway-tools v{{VERSION}}, built by [release.yml](https://github.com/lynt-x-global/lyntway-tools/blob/v{{VERSION}}/.github/workflows/release.yml) from commit `{{COMMIT}}`.

**What changed:** see [CHANGELOG.md](https://github.com/lynt-x-global/lyntway-tools/blob/v{{VERSION}}/CHANGELOG.md).

## Install

```bash
brew install lynt-x-global/lyntway/lyntway
npm install -g lyntway
curl -fsSL https://lyntway.com/install | sh
```

Or download the archive for your platform below. Each one holds four binaries
at its root: `lyntway`, `lyntway-verify`, `lyntway-mcp`, `lyntway-dbgateway`.

## Check what you downloaded

Every asset has a Sigstore signature beside it (`<asset>.sigstore.json`), made
by this repository's release workflow at this tag, with no long-lived key.
With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3
or later:

```bash
V={{VERSION}}
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/lynt-x-global/lyntway-tools/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
```

Or check GitHub's build provenance for one archive, with the
[GitHub CLI](https://cli.github.com):

```bash
gh attestation verify lyntway_${V}_linux_amd64.tar.gz --repo lynt-x-global/lyntway-tools \
  --signer-workflow lynt-x-global/lyntway-tools/.github/workflows/release.yml \
  --source-ref refs/tags/v$V
```

`lyntway_{{VERSION}}.spdx.json` is the SBOM: what each binary links, read from
the build information inside it. Two builds of this tag produce the same
archives byte for byte; how to rebuild and compare, and what each check does
and does not prove, is in
[docs/VERIFYING.md](https://github.com/lynt-x-global/lyntway-tools/blob/v{{VERSION}}/docs/VERIFYING.md).

`signing.json` says whether the binaries carry an operating-system code
signature (Apple Developer ID, Windows Authenticode). That is separate from the
Sigstore signatures above, and until it says `"signed": true` they do not:
macOS Gatekeeper and Windows SmartScreen may warn on first run.
