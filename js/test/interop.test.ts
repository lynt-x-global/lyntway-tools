/**
 * Cross-language canonicalisation contract.
 *
 * The fixture is generated and verified by the Go implementation. If this
 * suite fails, the TypeScript canonicaliser has diverged — and divergence
 * presents as a signature failure indistinguishable from tampering, which
 * is why it is checked directly against Go's bytes rather than only via
 * signature success.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { verify, signingInput, canonicalize, TRUNCATED_WARNING, ENDED_EARLY_WARNING } from "../src/index.js";
import type { Receipt, ReportedAction } from "../src/index.js";

/**
 * Locates the shared fixture by walking up from this file.
 *
 * A fixed relative path would break the moment the build output moved a
 * directory deeper, and the failure would look like a missing fixture
 * rather than a path bug.
 */
function findFixture(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i++) {
    const candidate = join(dir, "testdata", "interop", "receipts.json");
    if (existsSync(candidate)) return candidate;
    dir = dirname(dir);
  }
  throw new Error("could not locate testdata/interop/receipts.json");
}

const fixturePath = findFixture();

interface Fixture {
  keyId: string;
  publicKey: string;
  receipts: Receipt[];
  es256?: {
    keyId: string;
    publicKey: string;
    receipts: Receipt[];
    signingInputs: string[];
  };
  attested?: {
    rootKeyId: string;
    rootPublicKey: string;
    tenantKeyId: string;
    scope: string;
    receipts: Receipt[];
  };
  reported?: {
    keyId: string;
    publicKey: string;
    receipts: Receipt[];
    signingInputs: string[];
    expect: {
      id: string;
      decision: string;
      provenance: string;
      reported: ReportedAction | null;
      warning: string | null;
    }[];
  };
  signingInputs: string[];
}

const fixture: Fixture = JSON.parse(readFileSync(fixturePath, "utf8"));
const keys = { [fixture.keyId]: fixture.publicKey };

test("canonical bytes are byte-identical to Go", () => {
  const decoder = new TextDecoder();
  fixture.receipts.forEach((r, i) => {
    const ts = decoder.decode(signingInput(r));
    assert.equal(
      ts,
      fixture.signingInputs[i],
      `receipt ${r.id}: TypeScript canonicalisation diverged from Go`,
    );
  });
});

test("every Go-signed receipt verifies in TypeScript", async () => {
  for (const r of fixture.receipts) {
    const res = await verify(r, keys);
    assert.ok(res.valid, `receipt ${r.id} failed: ${res.error}`);
  }
});

test("a degraded receipt verifies but is not full strength", async () => {
  const degraded = fixture.receipts.find((r) => r.governance.mode === "degraded");
  assert.ok(degraded, "fixture has no degraded receipt");

  const res = await verify(degraded, keys);
  assert.ok(res.valid, "a degraded receipt must still verify");
  assert.equal(res.fullStrength, false, "a degraded receipt reported full strength");
  assert.ok(
    res.warnings.some((w) => w.includes("ml-sidecar")),
    `warnings do not name the failed component: ${res.warnings.join("; ")}`,
  );
});

test("tampering is detected", async () => {
  const tampered = structuredClone(fixture.receipts[0]!);
  tampered.governance.findings = [];
  const res = await verify(tampered, keys);
  assert.equal(res.valid, false, "a tampered receipt verified");
});

test("a wrong public key is rejected", async () => {
  const wrong = { [fixture.keyId]: Buffer.from(new Uint8Array(32).fill(7)).toString("base64") };
  const res = await verify(fixture.receipts[0]!, wrong);
  assert.equal(res.valid, false);
});

test("an unknown key id is reported, not silently accepted", async () => {
  const res = await verify(fixture.receipts[0]!, {});
  assert.equal(res.valid, false);
  assert.match(res.error ?? "", /not known to this verifier/);
});

test("requireFullStrength rejects a degraded receipt", async () => {
  const degraded = fixture.receipts.find((r) => r.governance.mode === "degraded")!;
  const res = await verify(degraded, keys, { requireFullStrength: true });
  assert.equal(res.valid, false);
});

test("a future-dated receipt is rejected beyond the skew limit", async () => {
  const r = fixture.receipts[0]!;
  const past = new Date(new Date(r.issued_at).getTime() - 60 * 60 * 1000);
  const res = await verify(r, keys, { now: past });
  assert.equal(res.valid, false);
  assert.match(res.error ?? "", /future/);
});

test("canonicalisation rejects non-integral numbers", () => {
  assert.throws(() => canonicalize({ x: 1.5 }), /floating-point/);
  assert.throws(() => canonicalize({ x: NaN }));
  // Integral values expressed as floats are fine — one unambiguous form.
  assert.equal(canonicalize({ x: 42.0 }), '{"x":42}');
});

test("canonicalisation does not escape HTML characters", () => {
  // JSON.stringify escapes these by default in many encoders; RFC 8785
  // does not, and escaping them would break interoperability.
  assert.equal(canonicalize('<a href="x">&'), '"<a href=\\"x\\">&"');
});

test("canonicalisation sorts keys by UTF-16 code unit", () => {
  assert.equal(canonicalize({ b: 1, a: 2, C: 3, A: 5 }), '{"A":5,"C":3,"a":2,"b":1}');
});

// The cross-language contract for per-tenant signing. A divergence here
// means one language accepts a receipt another rejects, so a customer's
// evidence would be valid only where they happened to check it.
const attested = fixture.attested;
const attestNow = new Date("2026-08-14T12:00:00Z");

test("the fixture exercises per-tenant attestation", () => {
  assert.ok(
    attested && attested.receipts.length > 0,
    "fixture holds no attested receipts, so this SDK is not held to the contract",
  );
});

test("an attested receipt verifies against the deployment key alone", async () => {
  // Deliberately holds no tenant key: none is ever published, and a
  // verifier must learn nothing about any other customer.
  const roots = { [attested!.rootKeyId]: attested!.rootPublicKey };

  for (const r of attested!.receipts) {
    assert.ok(r.issuer.key_attestation, "receipt carries no attestation");
    assert.notEqual(
      r.signature!.key_id,
      attested!.rootKeyId,
      "receipt is signed by the root key, so it does not exercise attestation",
    );
    const result = await verify(r, roots, { now: attestNow });
    assert.ok(result.valid, `attested receipt did not verify: ${result.error}`);
    assert.equal(result.keyId, attested!.tenantKeyId);
  }
});

test("a receipt cannot be moved onto another customer's chain", async () => {
  const roots = { [attested!.rootKeyId]: attested!.rootPublicKey };
  const moved: Receipt = JSON.parse(JSON.stringify(attested!.receipts[0]));
  moved.chain.id = "northbay/ws_elsewhere";

  const result = await verify(moved, roots, { now: attestNow });
  assert.equal(result.valid, false, "a receipt moved to another chain verified");
});

test("stripping the attestation does not fall back to trusting the key id", async () => {
  const roots = { [attested!.rootKeyId]: attested!.rootPublicKey };
  const stripped: Receipt = JSON.parse(JSON.stringify(attested!.receipts[0]));
  delete (stripped.issuer as Record<string, unknown>).key_attestation;

  const result = await verify(stripped, roots, { now: attestNow });
  assert.equal(result.valid, false, "a receipt without its attestation verified");
});

// Algorithm agility is only real if every implementation can check the
// second algorithm. A deployment whose signing key lives in an HSM will use
// P-256, and its customers' SDKs must not then reject every receipt.
const es256 = fixture.es256;

test("the fixture exercises ES256", () => {
  assert.ok(
    es256 && es256.receipts.length > 0,
    "fixture holds no ES256 receipts, so this SDK is not held to the contract",
  );
});

test("ES256 receipts verify", async () => {
  const keys = { [es256!.keyId]: es256!.publicKey };
  for (const r of es256!.receipts) {
    assert.equal(r.signature!.algorithm, "es256");
    const result = await verify(r, keys, { now: new Date("2026-08-14T12:00:00Z") });
    assert.ok(result.valid, `ES256 receipt did not verify: ${result.error}`);
    assert.equal(result.algorithm, "es256");
  }
});

test("ES256 canonical bytes match Go", () => {
  // ECDSA is randomised, so a signature match alone would not prove the two
  // implementations agree on what was signed.
  es256!.receipts.forEach((r, i) => {
    assert.equal(
      new TextDecoder().decode(signingInput(r)),
      es256!.signingInputs[i],
      `receipt ${r.id}: canonicalisation diverged from Go`,
    );
  });
});

test("a tampered ES256 signature is rejected", async () => {
  const keys = { [es256!.keyId]: es256!.publicKey };
  const tampered: Receipt = JSON.parse(JSON.stringify(es256!.receipts[0]));
  const raw = Buffer.from(tampered.signature!.value, "base64");
  raw[0] ^= 0x01;
  tampered.signature!.value = raw.toString("base64");

  const result = await verify(tampered, keys, { now: new Date("2026-08-14T12:00:00Z") });
  assert.equal(result.valid, false, "a tampered ES256 signature verified");
});

// A receipt whose digests cover a record about the traffic rather than the
// traffic. Signed here rather than taken from the fixture so the shape is
// visible in the test: a tunnel receipt is first-hand about the connection,
// carries no findings and no transform, and never read the bytes.
async function signedReceipt(shape: (r: Receipt) => void): Promise<{ receipt: Receipt; keys: Record<string, string> }> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const keyId = "key-test-subject";

  const r: Receipt = JSON.parse(JSON.stringify(fixture.receipts[0]));
  delete r.signature;
  delete r.anchors;
  r.issuer.key_id = keyId;
  r.governance.decision = "allow";
  r.governance.findings = [];
  r.evidence = { provenance: "observed", vantage: "proxy" };
  shape(r);

  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, signingInput(r) as BufferSource));
  r.signature = {
    key_id: keyId,
    algorithm: "ed25519",
    canonicalization: "jcs",
    value: Buffer.from(sig).toString("base64"),
  };
  return { receipt: r, keys: { [keyId]: Buffer.from(raw).toString("base64") } };
}

const subjectPhrase = "a record about the traffic, not the traffic itself";

test("a metadata receipt is reported as a record about the traffic", async () => {
  const { receipt, keys } = await signedReceipt((r) => { r.content.subject = "metadata"; });
  const result = await verify(receipt, keys);
  assert.ok(result.valid, `metadata receipt did not verify: ${result.error}`);
  const qualified = result.warnings.find((w) => w.includes(subjectPhrase));
  assert.ok(qualified, `no warning qualifies the digest: ${JSON.stringify(result.warnings)}`);
  assert.ok(qualified!.includes("without reading them"), qualified);
  assert.equal(result.subject, "metadata");
  // Observed stays: the issuer did handle the connection. The warning is
  // what stops "observed" beside a digest from reading as a hash of content.
  assert.equal(result.provenance, "observed");
});

test("an unknown subject reads as not the data, never stronger", async () => {
  const { receipt, keys } = await signedReceipt((r) => { r.content.subject = "headers"; });
  const result = await verify(receipt, keys);
  assert.ok(result.valid, `receipt with an unknown subject did not verify: ${result.error}`);
  const qualified = result.warnings.find((w) => w.includes(subjectPhrase));
  assert.ok(qualified, `an unknown subject was shown as if it were the data: ${JSON.stringify(result.warnings)}`);
  assert.ok(qualified!.includes('"headers"'), qualified);
  assert.equal(result.subject, "headers");
});

test("a payload receipt is not qualified", async () => {
  for (const r of fixture.receipts) {
    const result = await verify(r, keys);
    assert.ok(result.valid);
    assert.ok(
      !result.warnings.some((w) => w.includes(subjectPhrase)),
      `a payload receipt was qualified as if it were not the data: ${JSON.stringify(result.warnings)}`,
    );
    assert.equal(result.subject, "payload");
  }
});

// A stream cut by policy is the one receipt that carries "block" beside an
// output digest: the prefix was released before the refused class appeared.
test("a truncated stream is reported as cut", async () => {
  const cut = await signedReceipt((r) => {
    r.governance.decision = "block";
    r.content.truncated = true;
  });
  const result = await verify(cut.receipt, cut.keys);
  assert.ok(result.valid, `truncated receipt did not verify: ${result.error}`);
  assert.ok(cut.receipt.content.output_digest, "the fixture receipt carries no output digest to keep");
  assert.ok(
    result.warnings.includes(TRUNCATED_WARNING),
    `the cut stream was not reported: ${JSON.stringify(result.warnings)}`,
  );
  assert.equal(result.truncated, true);
  assert.ok(!result.warnings.includes(ENDED_EARLY_WARNING));

  // A stream that could not be read to its end is truncated too, and no
  // policy cut it: its decision is not block. It was reported as cut by
  // policy all the same.
  const ended = await signedReceipt((r) => {
    r.content.truncated = true;
  });
  assert.notEqual(ended.receipt.governance.decision, "block", "the fixture is a blocked receipt");
  const endedResult = await verify(ended.receipt, ended.keys);
  assert.ok(endedResult.valid, `truncated receipt did not verify: ${endedResult.error}`);
  assert.ok(
    endedResult.warnings.includes(ENDED_EARLY_WARNING) && !endedResult.warnings.includes(TRUNCATED_WARNING),
    `a stream no policy cut was not reported as that: ${JSON.stringify(endedResult.warnings)}`,
  );
  assert.equal(endedResult.truncated, true);

  for (const r of fixture.receipts) {
    const complete = await verify(r, keys);
    assert.ok(complete.valid, complete.error);
    assert.ok(!complete.warnings.includes(TRUNCATED_WARNING), "a complete receipt was reported as cut");
    assert.ok(!complete.warnings.includes(ENDED_EARLY_WARNING), "a complete receipt was reported as ended early");
    assert.equal(complete.truncated, false);
  }
});

// The cross-language contract for second-hand receipts.
//
// A receipt for traffic a device reported reads "allow" under full
// governance, because that is what the issuer decided about the report. The
// December 2026 acceptance walk found this SDK returning that and nothing
// else for a laptop that had tokenised a card number. The device's own
// account is now returned beside the decision, with one warning worded as
// the Go verifier and the Python SDK word it; the shared fixture is what
// keeps the three from drifting.
const reported = fixture.reported;
const ISSUER_OWN = "the decision is the issuer's own";

test("the fixture exercises reported decisions", () => {
  assert.ok(
    reported && reported.receipts.length > 0 && reported.expect.length === reported.receipts.length,
    "fixture holds no reported receipts, so this SDK is not held to the contract",
  );
  const kinds: string[] = reported!.expect.map((e) =>
    e.provenance === "observed" ? "observed" : e.reported ? "report" : "silence",
  );
  for (const kind of ["observed", "report", "silence"]) {
    assert.ok(kinds.includes(kind), `fixture has no ${kind} case`);
  }
});

test("a reported decision is returned beside the issuer's own, never in place of it", async () => {
  const ring = { [reported!.keyId]: reported!.publicKey };
  for (const [i, r] of reported!.receipts.entries()) {
    const want = reported!.expect[i]!;
    assert.equal(r.id, want.id);
    assert.equal(new TextDecoder().decode(signingInput(r)), reported!.signingInputs[i]);

    const result = await verify(r, ring);
    assert.ok(result.valid, `receipt ${r.id} failed: ${result.error}`);
    // The existing field keeps its meaning.
    assert.equal(result.decision, want.decision, `receipt ${r.id}: decision`);
    assert.equal(result.provenance, want.provenance);
    assert.deepEqual(result.reported ?? null, want.reported, `receipt ${r.id}: reported`);

    const carried = result.warnings.filter((w) => w.startsWith(ISSUER_OWN));
    assert.deepEqual(
      carried,
      want.warning === null ? [] : [want.warning],
      `receipt ${r.id}: the warning is not the one every verifier prints`,
    );
  }
});

test("a reported block cannot be read as allow from the warnings alone", async () => {
  const ring = { [reported!.keyId]: reported!.publicKey };
  const block = reported!.receipts.find((r) => r.id === "rcpt_interop_reported_block")!;
  const result = await verify(block, ring);
  assert.equal(result.decision, "allow");
  assert.equal(result.reported?.decision, "block");
  assert.ok(
    result.warnings.some((w) => w.includes('reported that it decided "block"')),
    `warnings do not carry the block: ${JSON.stringify(result.warnings)}`,
  );
});
