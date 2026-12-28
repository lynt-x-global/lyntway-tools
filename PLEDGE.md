# What stays open

Lyntway is open core. This page says which parts are open and what we
promise about them. It is a public commitment by Lynt-X Global Tech
Limited, the company that publishes Lyntway, and its history in git is the
record of it.

## What is open

Everything in this repository is Lyntway's own code under the Apache
License 2.0, except the third-party material named below. It includes:

- `lyntway`, the command-line tool, with the local proxy, `lyntway guard`
  and the MCP tool server;
- the Community Edition gateway, `lyntway up`, and its container image;
- `lyntway-verify`, `lyntway-mcp` and `lyntway-dbgateway`;
- the receipt format, its specification, and the code that signs and
  checks receipts;
- the detection rules, their validators and their tests;
- the Python and JavaScript packages and the GitHub Action.

Three pieces of other people's work are in it, or in what it builds, each
used under its own licence and listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): the Go
standard library every binary is built with (BSD-3-Clause), the two fonts
the Community Edition's receipts page uses (SIL Open Font License 1.1,
with the licence beside each font), and the gitleaks key formats some
detector rules were learned from (MIT). From the release after 0.16.0,
the release archives and the container image carry the licence and those
notices.

## Our promises

1. **We will not relicense what is open.** Every release published here
   under Apache-2.0 stays available under Apache-2.0. We will not move this
   repository to a source-available licence (BSL, SSPL, the Elastic
   License or similar).
2. **Verification is free, forever.** Checking a receipt will never need
   an account, a licence key, a network call or a paid plan.
   `lyntway-verify` and the receipt specification stay open whatever else
   changes about the company.
3. **We do not take features out of the open edition to sell them.** Paid
   features are built on top. Something that ships open stays open.
4. **Contributions stay open.** Code contributed here is released under
   Apache-2.0 and stays available under it. The
   [Contributor License Agreement](CLA.md) is a licence grant, not a
   transfer of ownership, and it commits us to this in writing (section 5).
5. **No telemetry.** Nothing in this repository reports usage, crashes or
   anything about you or your machine to us. The tools use the network only
   to do what you asked: forwarding your AI traffic to the provider you
   chose, probing an address you gave `lyntway readiness`, asking a
   provider whether its key still works when you pass `lyntway scan
   --check` (the key goes to that provider, never to us), sharing a receipt
   with `lyntway share`, or signing in to a Lyntway account and using it.
   Installing through npm
   or the install script downloads the release from GitHub and checks it.

## What is paid

The hosted service and the Enterprise edition. They add
organisation-wide features: team history in the console, connectors,
evidence push and evidence packs, sealed mode, SSO and SCIM, approvals,
MSP tenancy, receipts signed by a key the customer did not generate, and
support. Prices are public at <https://lyntway.com/pricing>.

If we ever break one of these promises, this file is where you will find
out.
