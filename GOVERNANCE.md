# Governance

## Who decides

Lyntway is maintained by Lynt-X Global. The maintainers decide what is
merged, what is released and what is on the paid side of the line.

## How a change gets in

This repository is generated from Lyntway's main repository by a script.
A pull request here is reviewed here, applied upstream with you as author,
and shipped in the next release. The pull request is then closed with a
link to that release. One codebase serves this repository and the hosted
service, so there is no internal fork for your change to drift from.

## What is open and what is paid

The table in the README is the line, and it is published as it stands, with
no "coming soon" rows. Detection rules, the receipt format, the verifier
and the Community Edition gateway are open. Organisation-wide features of
the hosted service (team history, connectors, evidence push and packs,
sealed mode, SSO/SCIM, approvals, MSP tenancy, support) are paid.

A feature request that falls on the paid side is answered as such, with
the reason, rather than left open.

## Commitments

- **Licence.** Everything here is Apache-2.0, and [PLEDGE.md](PLEDGE.md)
  is our public commitment that it stays that way.
- **Contributor License Agreement.** [CLA.md](CLA.md), a licence grant and
  not an assignment, agreed once per author through a pull request comment.
  Companies sign [CLA-CORPORATE.md](CLA-CORPORATE.md).
- **No telemetry.** The tools and the Community Edition send nothing about
  you or your machine. They contact the network only to reach the
  providers you route to, or when you sign in.

## Security

See [SECURITY.md](SECURITY.md). Never in a public issue.
