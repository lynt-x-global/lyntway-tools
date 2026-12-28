# Contributing

Thank you for looking. Issues and pull requests are welcome here.

## How a change gets in

This repository is published from Lyntway's main repository by a script,
so a pull request is not merged with GitHub's button. A maintainer applies
it upstream, the next publish carries it here, and the pull request is
closed with a link to the release that contains it. **Your commit keeps
your name:** it is applied with you as author, or with a
`Co-authored-by:` trailer when it had to be adapted.

Before your first pull request is applied, each author agrees to the
[Contributor License Agreement](CLA.md), once. A bot comments on the pull
request with the sentence to post. You keep your copyright: the agreement
is a licence, which lets us ship your change in the hosted service as well
as here, and it commits us in writing to keeping your contribution
available under this repository's licence ([PLEDGE.md](PLEDGE.md)). Your
GitHub username and that comment are recorded publicly; section 13 of the
agreement says what is kept and why. If your employer owns what you write,
it signs the [Corporate CLA](CLA-CORPORATE.md) instead of, or as well as,
you agreeing.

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
  ordinary text is worse than no rule. Rules live in `detect/` and nowhere
  else: the gateway, the CLI, the MCP governor and the browser extension
  all run that one package, and a second copy of the rules is how a tool
  ends up disagreeing with the receipts it writes. A new rule needs:
  - the rule in `detect/rules*.go` or `detect/ids_*.go`, with its validator;
  - a human name in `detect/labels.go` (`detect.Label`), so people read
    "Card number" beside `pci.card_number`, not the identifier alone;
  - vectors that must match and vectors that must not, including ordinary
    sentences in `falsealarm_test.go`;
  - synthetic values only. Never a real person's number or a live key,
    even a revoked one: the secret scanner reads every branch.
- **A Community Edition route or example.** `lyntway up` is in
  `cmd/lyntway/ce*.go`. Examples for SDKs and frameworks go in
  `examples/ce/`, and each one must run against a real `lyntway up`.
- **A verifier message** that says more precisely what a receipt does and
  does not establish. A receipt must never be described as claiming more
  than it records.
- **Packaging** for a platform we do not cover yet.

Issues labelled `good first issue` are a place to start.

## Reporting a security problem

Not in a public issue: see [SECURITY.md](SECURITY.md).
