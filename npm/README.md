# lyntway

Point your project's AI traffic at Lyntway and get a signed receipt for
every call.

```bash
npx lyntway init
```

It looks at what is on this machine, shows you the list, and changes
nothing until you say yes. Every file it edits is backed up first and
fenced with markers, and `npx lyntway undo` puts everything back.

## Verifying a receipt

```bash
npx lyntway-verify receipt.json
```

No account, no network call to us, and no cooperation from us. That is the
point of the receipt: evidence you can hand to somebody who has no reason
to trust the company that issued it.

## What gets installed

The binary for your platform is downloaded from the public
[lyntway-tools](https://github.com/lynt-x-global/lyntway-tools) releases
and checked against that release's `SHA256SUMS` before it is made
executable. A mismatch installs nothing.

From lyntway-tools v0.14.0, every release is built in that repository's
own GitHub Actions and signed with Sigstore, so you can also check where the
binary came from. From v0.15.0 the macOS binaries are also signed with a
Developer ID and notarised, and the Windows ones carry an Authenticode
signature. The installer does not need `cosign` or `gh`; this is for
anybody who wants to check for themselves:

```bash
V=0.15.0   # the release this package installs: "lyntwayTools" in its package.json
gh release download "v$V" --repo lynt-x-global/lyntway-tools --pattern 'SHA256SUMS*'
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/lynt-x-global/lyntway-tools/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "lyntway_${V}_linux_amd64.tar.gz" --repo lynt-x-global/lyntway-tools \
  --signer-workflow lynt-x-global/lyntway-tools/.github/workflows/release.yml
```

The second command needs that archive downloaded too. What each check proves,
and how to rebuild a release byte for byte, is in
[docs/VERIFYING.md](https://github.com/lynt-x-global/lyntway-tools/blob/main/docs/VERIFYING.md).
The package itself is published with npm provenance from the same repository:
`npm audit signatures` checks it.

macOS, Linux and Windows, on x64 and arm64. Anywhere else:

```bash
brew install lynt-x-global/lyntway/lyntway
```

## Documentation

<https://lyntway.com/docs>
