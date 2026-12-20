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

macOS and Linux, on x64 and arm64. Anywhere else:

```bash
brew install lynt-x-global/lyntway/lyntway
```

## Documentation

<https://lyntway.com/docs>
