# @lyntway/govern

Govern content and verify signed action receipts. **Zero runtime dependencies.**

```bash
npm install @lyntway/govern
```

## Verify a receipt offline

No network, no Lyntway account. A receipt is only evidence if a third party
can check it without asking the issuer for permission.

```ts
import { verify } from "@lyntway/govern";

const result = await verify(receipt, {
  "lyntway-core-1": "TyjVG4H0Md9f4TJqWkTFXKDm1iHUPT5A80U1V0H+omM=",
});

if (result.valid && result.fullStrength) {
  console.log("governed:", result.decision);
}
```

**Check `fullStrength`, not `valid`, before showing a verified badge.** A
receipt can be cryptographically perfect and still attest that governance
was bypassed — a badge driven by `valid` alone claims more than the receipt
does. `result.warnings` explains what was degraded and why.

## Govern content

```ts
import { Lyntway } from "@lyntway/govern";

const lyntway = new Lyntway({ baseUrl, apiKey });

const res = await lyntway.govern({
  chainId: "ws_acme",
  content: "Customer priya@acme.com paid with 4111111111111111.",
  actor: { id: "agent_support", type: "agent" },
  action: { destination: "api.anthropic.com" },
});

console.log(res.content);
// Customer lynt-m2i5r72j2b5ve@tokenized.invalid paid with 9999482578971289.
```

Tokens preserve format: the email is still a valid address, the card still
passes Luhn, and both land in reserved ranges that cannot route. Downstream
validation keeps working instead of rejecting governed content.

Tokens are also stable within a `chainId`, so an agent can correlate the
same value across separate responses.

## Sign requests

A bearer key proves the caller holds a secret we issued. A signature
proves the request came from the holder of a private key we never saw,
and the receipt records the actor as `verified` rather than `asserted`.
That is the difference between "something with this key did it" and
"this machine did it".

```sh
lyntway keys sign            # writes ~/.lyntway/keys/<key_id>.pem, registers the public half
export LYNTWAY_SIGNING_KEY=~/.lyntway/keys/key_....pem
export LYNTWAY_KEY_ID=key_...
```

With both set, every request the client sends to the gateway carries an
RFC 9421 signature in the Web Bot Auth profile: `@method`, `@authority`,
`@path` and, when there is a body, `content-digest` over the exact bytes
sent. The bearer key is still sent; the signature upgrades identity, it
does not replace authentication. Signatures expire five minutes after they
are made.

Explicitly, or for your own HTTP client:

```ts
import { Lyntway, RequestSigner, signRequest } from "@lyntway/govern";

const signer = await RequestSigner.fromPemFile("key.pem", "key_...");
const lyntway = new Lyntway({ baseUrl, apiKey, signer });
const unsigned = new Lyntway({ baseUrl, apiKey, signer: false }); // whatever the environment says

const headers = await signRequest({ method: "POST", url, body, privateKey: pem, keyId: "key_..." });
// add Signature-Input, Signature and Content-Digest to the request; send body unchanged
```

What it does not do. A private key file can still be copied: keep it at
`0600`, and treat a copied key as a leaked one. Keychain and Secure Enclave
storage is planned, not built. Setting one variable without the other
rejects the first request rather than silently sending it unsigned — a
receipt that reads `asserted` for weeks because of a typo is the failure
this is meant to prevent. And a signature only means something once the
gateway has your public key: until it is registered against the key id,
the headers are carried and nothing checks them, and the receipt still
reads `asserted`.

Signing uses Web Crypto's Ed25519, like verification; reading the key file
named by the environment is the one Node-only step. The cross-language
test vectors are in `test/testdata/signing_vectors.json` and are verified
against the gateway's Go verifier.

## Requirements

Node 20+, Deno, Bun, or a current browser. Verification uses Web Crypto's
Ed25519 rather than a bundled curve implementation — this code decides
whether evidence is genuine, and an SDK is the wrong place to save a
dependency on hand-rolled cryptography.

## Interoperability

Receipts are canonicalised with RFC 8785 JCS. This implementation is tested
byte-for-byte against the Go reference on every commit, including unicode,
control characters, and HTML-sensitive characters — a single byte of
divergence would make every signature fail in a way that looks exactly like
tampering.

## License

Apache-2.0
