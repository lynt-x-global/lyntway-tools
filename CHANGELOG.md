# Changelog

What changed in each release of the Lyntway tools. Each entry is a short summary; the full notes, archives and checksums are on the [release page](https://github.com/lynt-x-global/lyntway-tools/releases).

## [0.14.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.14.0) — 2026-12-23

The binaries do what v0.13.0's did. What changed is how they are built and how anyone can check them.

- Releases are now built, signed and attested by this repository's own workflow, `.github/workflows/release.yml`, from the tag. Before, they were built by hand from the mirror.
- Every asset has a Sigstore signature beside it (`<asset>.sigstore.json`), made by that workflow with no long-lived key. Each archive also carries GitHub build provenance and an SPDX SBOM attestation.
- Two builds of the same tag produce the same archives byte for byte, and the release fails if they do not. How to rebuild and compare, and what each check proves and does not prove, is in `docs/VERIFYING.md`.
- `signing.json` says whether the binaries carry an Apple or Windows code signature. For this release they do not, so Gatekeeper and SmartScreen may warn on first run.
- The npm package is now published by this repository's `publish-npm.yml` with `npm publish --provenance`, from a `cli-v*` tag, rather than from a laptop.

## [0.13.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.13.0) — 2026-12-22

An account on the hosted service lives in one region, Europe or the United States, and the CLI can now be told which.

- `lyntway login --region eu|us` and `lyntway device --region eu|us` (install and uninstall): `eu` is https://lyntway.com, `us` is https://us.lyntway.com. With no flag the CLI signs in where it always did, https://lyntway.com. `--url` still works and wins over `--region`, for a self-hosted deployment. The two addresses are fixed in the binary, not fetched, so no network answer can redirect a sign-in.
- The on-device agent's connection report counts https://us.lyntway.com as the gateway, as it already did https://lyntway.com, instead of listing it as an AI host reached around Lyntway.
- The advice on where to revoke a Lyntway key found in an agent transcript pointed at a page that did not exist. It now names `/api-keys` on the deployment this machine is signed in to, or https://lyntway.com when it is signed in to none.
- `govern`: a new `ErrChainBusy` error for a receipt chain that could not be taken in time. No receipt was issued and the caller may retry.

## [0.12.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.12.0) — 2026-12-20

This is the first release since the repository was opened to outside contributors.

- New national identifiers
- New credentials
- Encodings and evasions
- Fewer false findings
- One-pass scanning
- Streams scanned once per byte
- Tool calls read
- Receipts say why a stream stopped

## [0.11.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.11.0) — 2026-11-02

Thirty-eight commits since v0.10.1.

- `scan --history`
- `scan --check`
- `--format sarif`
- A pre-push hook
- Thirty-six secret classes where there were sixteen
- Faster scanning: a full-repository scan dropped from 87 to 25 seconds

## [0.10.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.10.1) — 2026-10-22

Two defects the October acceptance run found in the CLI.

- `lyntway guard` works again for anyone who ran `lyntway keys sign`
- A refused Cursor hook install now says what to do next

## [0.10.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.10.0) — 2026-10-22

Everything about an account was visible only to somebody signed in with a browser.

- `lyntway plan`: your plan, usage against its limits, and any notice that needs action, in the terminal

## [0.9.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.9.1) — 2026-10-21

**0.9.0 carries a crypto/x509 advisory.** [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809), reachable from `secure`.

- Nothing using the standard SDKs was routed at all
- The prompt hook could not install

## [0.9.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.9.0) — 2026-10-20

`lyntway secure` and `lyntway history` — a look back over what the coding agents on a machine have already written to disk, and the prompt hook that stops the next one, in one command and one question.

- Sends nothing
- Prints no value
- Changes no file
- Never claims a clean machine it did not read

## [0.8.3](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.8.3) — 2026-10-19

Three things that were built and could not be reached.

## [0.8.2](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.8.2) — 2026-10-18

Fixes a false positive that made lyntway guard block a coding agent in any repository documenting an example key.

## [0.8.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.8.1) — 2026-10-18

v0.8.0 rebuilt on go1.26.9.

## [0.8.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.8.0) — 2026-10-18

lyntway guard — run one command with its model traffic governed, and nothing on your machine changed.

## [0.7.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.7.0) — 2026-10-17

`lyntway` with no arguments, and `lyntway status` with no account, report what is on the machine instead of asking for a key.

## [0.6.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.6.0) — 2026-10-07

The on-device agent fixes, format-preserving substitution, Indian identifier classes, and OCR on Tesseract.

## [0.5.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.5.1) — 2026-09-30

A patch release with one fix, and it is the kind worth shipping on its own.

## [0.5.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.5.0) — 2026-09-30

199 commits since v0.4.0.

- Request bodies are no longer written to the agent's log
- Uploads over 1MB are no longer truncated

## [0.4.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.4.0) — 2026-09-19

`lyntway agent` inventories the AI tools on a laptop or server: AI apps and editor extensions, MCP server configurations and whether they hold credentials (never the values), and AI destinations from connection metadata only.

- `lyntway agent`
- RMM install scripts
- `lyntway readiness --mcp <url>` and `--docs <url>`

## [0.3.3](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.3.3) — 2026-09-15

Two defects found running the acceptance protocol, both in the path a new customer walks on their first afternoon.

## [0.3.2](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.3.2) — 2026-09-15

`lyntway readiness` with no `--scope` exited **0** on a machine that was not signed in.

## [0.3.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.3.1) — 2026-09-14

Continuous readiness: what your agents reached, what they installed, and what changed since last night.

- The endpoints your AI actually reached
- Asked what they answer with no credential
- The packages your project installs
- What changed since the last run
- `--sign`

## [0.3.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.3.0) — 2026-09-10

`lyntway setup`, an MCP tool server, and a `.env` watcher.

- `lyntway setup`
- MCP tool server
- `.env` watcher
- Cursor MCP servers and Ollama
- `keys migrate --keep`

## [0.2.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.2.1) — 2026-09-07

Fixes the CLI after `lyntway keys sign`: once the machine's public key is registered, the service refuses unsigned requests on that key, and v0.2.0's CLI kept sending its own key unsigned, so every command after `keys sign` failed.

## [0.2.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.2.0) — 2026-09-07

New commands: `lyntway login` (no key to paste), `lyntway keys migrate` (moves provider keys out of `.env` with a backup and `lyntway undo`), `lyntway keys sign` (register an Ed25519 key so requests are recorded as verified), `lyntway proxy` (Ollama and LM Studio, receipts signed on the machine), `lyntway hook prompt` (stops a pasted key before Claude Code or Cursor sends it), `lyntway scan` (keys in files or a pull request's diff; wrapped by the GitHub Action in `action/`).

## [0.1.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.1.1) — 2026-08-22

`/v1/demo` answers with the governed content, the decision, the findings and the receipt together.

## [0.1.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.1.0) — 2026-08-17

The first public release.
