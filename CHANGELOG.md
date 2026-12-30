# Changelog

What changed in each release of the Lyntway tools. Each entry is a short summary; the full notes, archives and checksums are on the [release page](https://github.com/lynt-x-global/lyntway-tools/releases).

## [0.17.1](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.17.1) — 2026-12-30

The v0.17.0 tag exists but was never released: its build stopped at the signature check, which read the new LICENSE and THIRD_PARTY_NOTICES.md in the macOS archives as unsigned binaries. Nothing was signed or published under 0.17.0. The check now skips those two files by name, and 0.17.1 is the same release with that fix.

The first run is one screen and one next step, and the scanner now reads keys the way the gateway does. One behaviour changes on upgrade; it is listed first.

**Changed behaviour**

- `lyntway login` asks before it sends the first scan's key types and counts, and the answer defaults to no: `[y/N]`. Only a typed "y" or "yes" sends it. Enter, an empty line, piped input and end of input all mean no, and a no says what stayed on the machine and how to send it later with `--send-scan`. No key value, file path or digest is ever sent.

**First run**

- `npx lyntway` on a new machine prints one summary over the project and the agent transcripts it reads (found N keys in M places, how many in each), under a ten-second budget, most recent files first. A read that stopped early or skipped files says so instead of reporting none. It ends on one line: `Next: lyntway login`.
- After sign-in, the CLI points at the account's start page, where the machine appears as soon as it reports.

**Scanning**

- `lyntway scan` decodes before it matches, as the gateway always has: keys inside base64 (a Kubernetes Secret, for example), percent-encoding, `\u` escapes, with a zero-width space or a look-alike letter inside, or split across two string literals are now reported. On the project's own benchmark of 702 encoded and evasive keys, the CLI used to find 140; it now runs the same decoding scan as the gateway, which finds 691.
- Ruleset `core-2026.12.28a`. Publishable keys sent in an `Authorization` header are no longer reported as secrets for the eleven vendors whose public keys every other rule already ignores (Stripe, Clerk, Supabase and others); a secret key in the same header still is. Korean resident numbers issued before 2020 and Spanish driving licences must now pass their check digit to be reported. New by-name rules for Azure ML endpoint keys, SignalR access keys, Azure webhook tokens, Bot Framework secrets and Azure DevOps tokens.
- A custom term matches however its words are joined: "Falcon Ridge" also matches "Falcon-Ridge", "falcon_ridge" and a double space.

**Connect and spend**

- `lyntway connect` and `lyntway keys migrate` ask the server which providers it can route before moving anything, leave a key it cannot take where it is, and say why in a sentence, not an API error.
- Session cost in the terminal uses the same list prices, and the same per-model prices you set, as the console's Spend page. A price for `gpt-4o` no longer applies to `gpt-4o-mini`.

**Packaging**

- Every release archive and the Community Edition image carry `LICENSE` and `THIRD_PARTY_NOTICES.md`.
- Catalog: seven entries the weekly address check failed were corrected or removed.

## [0.16.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.16.0) — 2026-12-27

The way into the CLI and the way out of it now do what they say. Two behaviours change on upgrade; they are listed first.

**Changed behaviour**

- `lyntway off` now deletes the sign-in, the API key stored with it and this machine's signing keys, as well as undoing every change and removing the on-device agent. Before, it said "remove everything" and kept all three. Receipts and the `keys.json` beside them are kept, so receipts signed on this laptop still verify after `off`. It ends by saying what is still there: the program itself (with the removal command for the way it was installed), the API key on the account until you revoke it, and the receipts.
- `lyntway connect` on a machine that is not signed in asks before it opens a browser: "Create a free account or sign in?" Answering no moves nothing and changes no file; the scan before it never needed an account. `--yes` answers it in advance.

**Help and uninstall**

- `lyntway --help` is grouped: Start here, Connect, Find and stop leaked keys, Govern traffic, Check and prove, Undo and remove.
- `--help` and `-h` never act. `lyntway undo --help` used to perform the undo, and `lyntway device uninstall --help` uninstalled the agent; both print help now, and `undo` and `status` refuse arguments they do not take. A help request exits 0.
- `undo` removes a shell profile block written by `guard --install` even when it is the only change in that file; before, the guard functions outlived both `undo` and `off`.
- `undo` and `off` no longer report "PATH removed" on macOS and Linux, where nothing was removed, so "Nothing to put back" is reachable again.
- `guard --install` refuses when `lyntway` is not on PATH, instead of writing shell functions that call a program the shell cannot find.

**Getting started**

- One first command everywhere: `lyntway connect` in a project, `lyntway setup` for the whole machine.
- Every reference to the verifier and the database gateway reads `npx -p lyntway lyntway-verify` / `npx -p lyntway lyntway-dbgateway`. They are commands inside the `lyntway` package, not packages of their own.

**Community Edition**

- The release workflow builds the Community Edition image, `ghcr.io/lynt-x-global/lyntway:<version>`, from the tagged tree, with build provenance pushed beside it. `latest` moves only when a release is published. Until the package is public, the README builds the image from source.

## [0.15.0](https://github.com/lynt-x-global/lyntway-tools/releases/tag/v0.15.0) — 2026-12-25

The first release with code-signed binaries, and the first with the Community Edition in this repository. Three behaviours change on upgrade; they are listed first.

**Changed behaviour**

- `lyntway guard` now substitutes a credential instead of refusing the request. A coding agent resends its whole conversation every turn, so once it had read a key from a file every later request was refused and the session was over. The model still never sees the key; a reply that quotes the substitute gets the real value back. Its policy is `pack.core.guard`. The prompt hook still stops a key you type, and `lyntway proxy` keeps the default policy.
- `lyntway-mcp` puts real values back into what the agent sends a server on this machine, so a tool asked to look up a substitute can act on it; the message is recorded, not changed, and anything the policy refuses is still refused. A bridge to a remote server (`mcp-remote`, `supergateway`, `mcp-proxy`) only ever sees substitutes. `-restore auto|on|off` overrides it.
- Wrapped MCP entries now carry `-chain <server name>` before `--`, so each server has its own receipt chain. `lyntway undo` unwraps both the old and the new form.

**Signed binaries**

- macOS binaries are signed with a Developer ID and notarised by Apple; Windows binaries carry an Authenticode signature with an RFC 3161 timestamp, through SSL.com eSigner. `signing.json` names both signers.
- The signed binaries are compared with the reproducible unsigned build: `releasetool machocmp` and `pecmp` show that under the signature it is the same code. How to check it yourself is in `docs/VERIFYING.md`.

**MCP**

- `lyntway-mcp` governs every message but its envelope, in both directions: results, errors, notifications and requests a server makes of the agent. Before, an error or a log notification carrying personal data reached the agent unread, with no receipt.
- Two or more shims on one receipts file no longer break each other's chains: they take a file lock across signing and appending, and the chain position is read from the file under it.
- Claude Code's MCP servers are found where Claude Code keeps them, `~/.claude.json`, including per-project entries, and wrapped by editing only those entries. A project's `.mcp.json` is reported as not routed and never written, because it is shared through the repository. `lyntway undo` now takes the shim back out rather than restoring a backup, so nothing Claude Code saved since is lost.

**Coding agents**

- `lyntway history` reads Codex session transcripts, Cline and Roo Code task histories, Continue sessions and `config.yaml`, opencode's storage and VS Code Copilot chat sessions.
- `lyntway status`, signed in or not, says whether the guard shell functions are in effect and, for each editor on the machine, whether the prompt hook is installed, missing, or pointing at a binary that is gone.
- `lyntway hook install --codex` (Codex `UserPromptSubmit`; Codex asks you to trust it under `/hooks` before it runs) and `--gemini` (Gemini CLI `BeforeAgent`).
- `lyntway guard -- gemini` refuses up front and says why: this release's local proxy cannot read Gemini's streamed replies, so a route would refuse every one.
- The end-of-session summary separates what was withheld (not sent) from what was sent with values substituted.

**Detection** (ruleset `core-2026.12.25a`)

- IPv6 addresses are detected, decided by the standard library's parser rather than a pattern.
- An email address with letters outside ASCII is reported whole; before, `expéditeur@…` was reported from the accent onward.
- An Aadhaar-shaped run of digits is no longer reported inside a longer spaced number (a card number's or an IBAN's tail) or on a YYYYMMDDhhmm timestamp.
- `bench/pii` scores the rules on a corpus nobody here labelled, Gretel's synthetic finance PII set: `go run ./bench/pii -fetch`, then `go run ./bench/pii`. The report says which of the changes above it prompted.

**Gateways and the Community Edition**

- `lyntway up` runs the Community Edition gateway from this repository, Apache-2.0.
- The `/v1/guardrail` webhook reads the check Portkey actually sends, and answers a Portkey check with `transformedData` when the policy substitutes, so values are replaced before the model and put back in the reply.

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
