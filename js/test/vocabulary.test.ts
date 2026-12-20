/**
 * What this build does when a receipt uses a word it does not know.
 *
 * Two failures are possible and they point in opposite directions.
 *
 * Refusing a receipt because it names a surface added after this SDK shipped
 * reports a perfectly good signature as invalid, and a caller takes that to
 * mean tampered. Every installed verifier did exactly that the day the email
 * surface was added.
 *
 * Accepting a governance mode or a provenance this build cannot read is
 * worse, because the SDK then reports a strength the receipt may never have
 * claimed. This SDK had that bug: a provenance outside the three matched
 * neither branch in collectWarnings, produced no warning, and so read
 * exactly like `observed`.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  unreadableHonestyField,
  unreadableSurface,
  KNOWN_PROVENANCE,
  KNOWN_SURFACES,
  KNOWN_DECISIONS,
} from "../src/receipt.js";
import type { Receipt } from "../src/index.js";
import type { Decision } from "../src/receipt.js";

/** A receipt this build reads completely. */
function base(): Receipt {
  const digest = "a".repeat(64);
  return {
    version: "lyntway-receipt/1",
    id: "rcpt_vocab",
    issued_at: "2026-09-25T12:00:00Z",
    issuer: { key_id: "k1" },
    chain: { id: "c1", seq: 0 },
    action: { surface: "model", direction: "request", method: "POST /v1/x" },
    actor: { type: "service", id: "svc", source: "none", verified: false },
    content: { algorithm: "sha-256", input_digest: digest, output_digest: digest },
    governance: {
      mode: "full",
      decision: "allow",
      policy: { id: "p", version: "1" },
      detector: {
        engine: "e",
        engine_version: "1",
        ruleset_version: "r",
        health: "healthy",
      },
    },
  } as unknown as Receipt;
}

// The guard on everything below: the readable case really is readable, so a
// refusal elsewhere is about the field under test.
test("a receipt this build reads has no unreadable field", () => {
  assert.equal(unreadableHonestyField(base()), undefined);
  assert.equal(unreadableSurface("model"), undefined);
});

test("each honesty field refuses on its own", () => {
  const cases: [string, (r: Receipt) => void][] = [
    ["governance.mode", (r) => ((r.governance as { mode: string }).mode = "excellent")],
    ["governance.decision", (r) => ((r.governance as { decision: string }).decision = "vibes")],
    [
      "evidence.provenance",
      (r) =>
        ((r as { evidence?: unknown }).evidence = {
          provenance: "overheard",
          vantage: "somewhere",
        }),
    ],
  ];

  for (const [field, mutate] of cases) {
    const r = base();
    mutate(r);
    const why = unreadableHonestyField(r);
    assert.ok(why, `an unreadable ${field} was accepted`);
    assert.ok(why.includes(field), `the refusal did not name the field: ${why}`);
    // The words that would be a lie: the signature is checked before this
    // runs, so the bytes are known to be unaltered.
    assert.ok(
      why.includes("unaltered"),
      `the refusal left a caller to suspect tampering: ${why}`,
    );
  }
});

// The bug this file exists for. Before the fix, anything that was not
// "attested" or "asserted" fell through and read as first-hand.
test("a provenance outside the three is never read as observed", () => {
  for (const bad of ["overheard", "observed-ish", "OBSERVED", "", "1"]) {
    const r = base();
    (r as { evidence?: unknown }).evidence = { provenance: bad, vantage: "v" };
    assert.ok(
      unreadableHonestyField(r),
      `provenance ${JSON.stringify(bad)} was read as evidence this build can rely on`,
    );
  }
});

test("absent evidence is weak, not unreadable", () => {
  // Refusing here would reject the majority of honest receipts. It reads as
  // `asserted` and is warned about separately.
  const r = base();
  assert.equal((r as { evidence?: unknown }).evidence, undefined);
  assert.equal(unreadableHonestyField(r), undefined);
});

test("all three real provenance values stay readable", () => {
  for (const p of KNOWN_PROVENANCE) {
    const r = base();
    (r as { evidence?: unknown }).evidence = { provenance: p, vantage: "v" };
    assert.equal(unreadableHonestyField(r), undefined, `provenance ${p} was refused`);
  }
});

test("a surface from a newer build is tolerated and named", () => {
  const note = unreadableSurface("voice");
  assert.ok(note, "an unknown surface was not reported at all");
  assert.ok(note.includes("voice"), `the warning did not name the surface: ${note}`);
  assert.ok(
    note.includes("unaltered"),
    `the warning left a caller to suspect tampering: ${note}`,
  );
});

test("every surface this service issues is readable here", () => {
  // The literals are written out rather than taken from a constant: a
  // receipt already signed carries the string, so a rename is a silent break
  // of every receipt in the field, and a test using the constant would
  // rename along with it and stay green.
  for (const s of ["model", "mcp", "database", "http", "primitive", "email"]) {
    assert.equal(unreadableSurface(s), undefined, `surface ${s} is not readable here`);
    assert.ok(KNOWN_SURFACES.includes(s), `surface ${s} is missing from the known list`);
  }
});

test("a receipt with no surface is not a receipt from the future", () => {
  assert.equal(unreadableSurface(undefined), undefined);
});

/**
 * The runtime array and the compile-time union are one vocabulary with two
 * declarations in the same file, and they drifted: KNOWN_DECISIONS carried
 * `transform` and `hold`, which the engine has never emitted, while the
 * `Decision` union listed the correct six. A receipt is checked against the
 * array, so the wrong one was the one that mattered.
 *
 * Asserted against a list written out here rather than read from Go,
 * because this package is published on its own and a test that reads a
 * sibling directory skips wherever it is installed from npm — and a skipped
 * assertion is the failure this file exists to avoid. The Go side is held to
 * this same list by packages/lyntway-py's cross-language test, which does
 * read the source.
 */
test("the decisions this build knows are the ones the engine emits", () => {
  const fromGo: Decision[] = [
    "allow",
    "log_only",
    "tokenize",
    "redact",
    "require_approval",
    "block",
  ];
  assert.deepEqual(
    [...KNOWN_DECISIONS].sort(),
    [...fromGo].sort(),
    "KNOWN_DECISIONS and receipt.Decision in the Go module have drifted apart",
  );
});
