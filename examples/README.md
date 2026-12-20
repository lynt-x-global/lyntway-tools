# A receipt you can check right now

`receipt.json` is a signed Lyntway receipt and `keys.json` the public key it
was signed with (taken from `testdata/interop`, the cross-language test
vectors). With nothing installed but the verifier:

```bash
lyntway-verify -keys keys.json receipt.json
```

It prints `VERIFIED`. Change any character inside `receipt.json` and run it
again: it fails. That is the whole idea — the check needs no account, no
network and nobody's permission.

The people and addresses in it are made up.
