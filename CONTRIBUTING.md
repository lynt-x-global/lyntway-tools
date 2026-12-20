# Contributing

Thank you for looking. Issues and pull requests are welcome here.

## How a change gets in

This repository is published from Lyntway's main repository by a script,
so a pull request is not merged with GitHub's button. A maintainer applies
it upstream, the next publish carries it here, and the pull request is
closed with a link to the release that contains it. **Your commit keeps
your name:** it is applied with you as author, or with a
`Co-authored-by:` trailer when it had to be adapted.

Before your first pull request is applied you will be asked to sign the
Contributor License Agreement, once, through a bot comment on the pull
request. It lets us ship your change in the hosted service as well as
here; the code you contribute stays under this repository's licence.

## Before you open one

```bash
go vet ./...
go test ./...
lyntway-verify -keys examples/keys.json examples/receipt.json   # must print VERIFIED
```

The module has **no third-party dependencies**, and a change that adds one
will not be applied: this is the code that checks receipts, and it has to
be readable in an afternoon.

## What makes a good change here

- **A detector rule** with a validator (a checksum, a known prefix) and
  tests for what it must find and what it must not. A rule that fires on
  ordinary text is worse than no rule.
- **A verifier message** that says more precisely what a receipt does and
  does not establish. A receipt must never be described as claiming more
  than it records.
- **Packaging** for a platform we do not cover yet.

Issues labelled `good first issue` are a place to start.

## Reporting a security problem

Not in a public issue: see [SECURITY.md](SECURITY.md).
