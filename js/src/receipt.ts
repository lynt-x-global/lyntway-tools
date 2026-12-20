/**
 * Receipt types and offline verification.
 *
 * Verification here uses Web Crypto rather than a hand-rolled Ed25519
 * implementation. This code decides whether evidence is genuine, and
 * shipping a bespoke curve implementation in an SDK other people embed
 * would be the wrong place to save a dependency. Web Crypto's Ed25519 is
 * available in Node 20+, Deno, Bun, and current browsers.
 */

import { canonicalBytes, canonicalize } from "./canonical.js";

/** Schema version this SDK understands. */
export const SCHEMA_VERSION = "lyntway-receipt/1";

/** How much governance actually ran. */
export type Mode = "full" | "degraded" | "bypassed";

/**
 * How the issuer came to know what a receipt describes.
 *
 * `observed` — the issuer handled the bytes; first-hand.
 * `attested` — another system reported the action; second-hand.
 * `asserted` — the caller described its own action; weakest.
 */
export type Provenance = "observed" | "attested" | "asserted";

/**
 * What a receipt's digests cover.
 *
 * `payload` — the data itself; the only form that can say what it contained.
 * `telemetry` — a record another system produced about the action.
 * `metadata` — what the issuer saw of a connection it carried but never read.
 *
 * Any other string is tolerated so that a receipt from a newer issuer still
 * verifies, and is treated as "not the data": an unknown subject must read
 * weak, never as a stronger claim than the values this build understands.
 */
export type ContentSubject = "payload" | "telemetry" | "metadata" | (string & {});

/**
 * A receipt's content subject, defaulting to the payload — which is what
 * every receipt issued before the field existed meant.
 */
export function effectiveSubject(receipt: Receipt): ContentSubject {
  return receipt.content?.subject ?? "payload";
}

/** Shared word for word with the CLI, the Python SDK and the verify page. */
export const TRUNCATED_WARNING = "stream cut by policy — digests cover the delivered prefix only";

/**
 * What a truncated receipt says when no policy cut it: the stream could not
 * be read to its end (a dropped connection, a line too long) and the
 * receipt's decision is not "block". Shared word for word with the CLI, the
 * Python SDK and the verify page. Every verifier used to say "cut by policy"
 * for both, which reported a provider's failed connection as the customer's
 * policy having stopped it.
 */
export const ENDED_EARLY_WARNING = "stream ended early, not by policy — digests cover the delivered prefix only";

/**
 * States what a digest covers when it is not the data, or returns undefined
 * for the payload. One phrase, shared with every other Lyntway verifier, so
 * a reader comparing tools sees the same qualification in each.
 */
export function subjectWarning(subject: ContentSubject): string | undefined {
  const head = "the digests cover a record about the traffic, not the traffic itself: ";
  switch (subject) {
    case "payload":
      return undefined;
    case "metadata":
      return (
        head +
        "the issuer carried the bytes without reading them, so nothing here attests to what they contained"
      );
    case "telemetry":
      return head + "another system reported the action, so nothing here attests to what it carried";
    default:
      return (
        head +
        `subject ${JSON.stringify(subject)} is not one this verifier knows, so nothing here attests to what the traffic contained`
      );
  }
}

/**
 * A receipt's provenance, defaulting to the weakest claim.
 *
 * Receipts issued before the field existed say nothing about how they were
 * obtained. Reading them as first-hand would be exactly the unearned upgrade
 * the field exists to prevent.
 */
/**
 * The vocabulary this build can read.
 *
 * Split in two, and the split is the honesty rule. The honesty fields — how
 * strong the claim is — fail hard when this build cannot read them, because
 * a reader that cannot tell `full` from `bypassed`, or `observed` from
 * `asserted`, has no business reporting on the receipt at all. Everything
 * else is tolerated with a warning: refusing a receipt over a surface added
 * after this SDK shipped would report a perfectly good signature as invalid,
 * which a reader takes to mean tampered. That is what every installed
 * verifier did the day the email surface was added.
 *
 * This SDK had the opposite bug, which is the worse direction: a provenance
 * outside the three matched neither branch in collectWarnings, produced no
 * warning, and so read exactly like `observed` — the strongest of the three.
 */
export const KNOWN_MODES = ["full", "degraded", "bypassed"];
/**
 * The decisions receipt.Decision in the Go module defines, and only those.
 *
 * This array carried `transform` and `hold`, which the engine has never
 * emitted and no receipt has ever held — while the `Decision` type union
 * below, in this same file, listed the correct six. So the compiler and the
 * runtime disagreed about the vocabulary, and the runtime was the one a
 * receipt is checked against: a decision no receipt should carry would have
 * been reported as a word this build knows.
 */
export const KNOWN_DECISIONS = [
  "allow",
  "log_only",
  "tokenize",
  "redact",
  "require_approval",
  "block",
];
export const KNOWN_PROVENANCE = ["observed", "attested", "asserted"];
export const KNOWN_SURFACES = [
  "model",
  "mcp",
  "database",
  "http",
  "primitive",
  "email",
];

/**
 * Why the receipt cannot be reported on, or undefined.
 *
 * The wording says illegible, not altered. The signature is checked before
 * this runs, so telling a reader the receipt was tampered with would be its
 * own overclaim — the mirror of the one this exists to prevent.
 */
export function unreadableHonestyField(receipt: Receipt): string | undefined {
  const refuse = (field: string, value: unknown) =>
    `${field} is ${JSON.stringify(String(value))}, which this build does not recognise: ` +
    "the signature is valid and the bytes are unaltered, but that field says how much the " +
    "receipt claims, so nothing here can be reported without it. A newer build will read it.";

  const g = receipt.governance ?? ({} as Receipt["governance"]);
  if (!KNOWN_MODES.includes(String(g?.mode))) return refuse("governance.mode", g?.mode);
  if (!KNOWN_DECISIONS.includes(String(g?.decision))) {
    return refuse("governance.decision", g?.decision);
  }
  // Absent evidence is not unreadable: it reads as `asserted`, the weakest
  // value, and is warned about separately.
  if (receipt.evidence && !KNOWN_PROVENANCE.includes(String(receipt.evidence.provenance))) {
    return refuse("evidence.provenance", receipt.evidence.provenance);
  }
  return undefined;
}

/** The warning for a surface this build cannot name, or undefined. */
export function unreadableSurface(surface: unknown): string | undefined {
  if (surface === undefined || KNOWN_SURFACES.includes(String(surface))) return undefined;
  return (
    `action.surface is ${JSON.stringify(String(surface))}, which this build does not recognise: ` +
    "the signature is valid and the bytes are unaltered, but this build cannot say what that " +
    "value means. A newer build may."
  );
}

export function effectiveProvenance(receipt: Receipt): Provenance {
  return receipt.evidence?.provenance ?? "asserted";
}

/** The enforcement action taken on content. */
export type Decision =
  | "allow"
  | "log_only"
  | "tokenize"
  | "redact"
  | "require_approval"
  | "block";

/** A detector subsystem's operational state. */
export type Health = "healthy" | "degraded" | "unavailable";

export interface Finding {
  class: string;
  count: number;
  decision: Decision;
}

export interface Component {
  name: string;
  health: Health;
  detail?: string;
}

export interface Detector {
  engine: string;
  engine_version: string;
  ruleset_version: string;
  health: Health;
  components?: Component[];
}

export interface Policy {
  id: string;
  version: string;
  bundle_digest?: string;
}

export interface Governance {
  mode: Mode;
  decision: Decision;
  findings?: Finding[];
  detector: Detector;
  policy: Policy;
}

export interface DelegationHop {
  type: string;
  id: string;
  source: string;
}

export interface Actor {
  type: string;
  id: string;
  source: string;
  verified: boolean;
  delegation?: DelegationHop[];
}

export interface Action {
  surface: string;
  direction: string;
  method: string;
  target?: string;
  destination?: string;
}

export interface Content {
  algorithm: string;
  input_digest: string;
  output_digest?: string;
  bytes: number;
  /** What the digests cover. Absent means the payload. */
  subject?: ContentSubject;
  /**
   * The digests cover the prefix of a stream that policy cut; the remainder
   * never reached the caller. Such a receipt carries `block` beside an
   * output digest, which on any other receipt would be a contradiction.
   */
  truncated?: boolean;
}

export interface Chain {
  id: string;
  seq: number;
  prev_hash: string;
}

export interface Anchor {
  type: "rfc3161" | "opentimestamps";
  value: string;
  anchored_at: string;
}

export interface Signature {
  algorithm: string;
  key_id: string;
  canonicalization: string;
  value: string;
}

export interface Receipt {
  version: string;
  id: string;
  issued_at: string;
  issuer: { key_id: string; name?: string; key_attestation?: KeyAttestation };
  /** How the issuer came to know what this receipt describes. */
  evidence?: { provenance: Provenance; vantage?: string; reported?: ReportedAction };
  chain: Chain;
  action: Action;
  actor: Actor;
  content: Content;
  governance: Governance;
  anchors?: Anchor[];
  signature?: Signature;
}

/**
 * A second-hand account of enforcement: what the system named in
 * `evidence.vantage` says it decided and found. Classes and counts, never
 * values.
 */
export interface ReportedAction {
  decision: Decision;
  findings?: { class: string; count: number; decision: Decision; detector?: string }[];
}

/** The outcome of verifying a receipt. */
export interface VerificationResult {
  /** The signature verified and the schema is sound. */
  valid: boolean;
  /**
   * No detector that ran reported a failure.
   *
   * Mode `full` means every detector the deployment configured ran — not
   * that it configured every detector this service can run. A receipt
   * cannot establish the latter, so no interface may claim it.
   *
   * Any interface showing a "verified" badge must consult this, not
   * `valid`. A receipt can be cryptographically perfect and still attest
   * that governance was bypassed; a badge driven by `valid` alone would
   * claim more than the receipt does.
   */
  fullStrength: boolean;
  mode?: Mode;
  /** How the issuer came to know what the receipt describes. */
  provenance?: Provenance;
  /** Where the issuer stood, or who reported to it. */
  vantage?: string;
  /**
   * The issuer's own decision. On an `attested` receipt that is its decision
   * about the report it was sent — never about the traffic, which it did
   * not see. What was done to the traffic is in `reported`.
   */
  decision?: Decision;
  /**
   * What the reporting system says it decided and found, on a receipt the
   * issuer only attested, exactly as signed under `evidence.reported`.
   * Absent on every other receipt, and on an attested one whose reporter
   * said nothing.
   *
   * Its own field, never folded into `decision`. A laptop proxy that
   * tokenised a card number produces a receipt whose decision is `allow`,
   * and code reading only that took the card for one that was let through.
   */
  reported?: ReportedAction;
  keyId?: string;
  algorithm?: string;
  issuedAt?: Date;
  /** SHA-256 of the signing input, hex. */
  digest?: string;
  /**
   * What the receipt's own digests cover. Anything but `payload` means a
   * record about the traffic, and `provenance` then describes how the
   * issuer knew of the connection, not that it read the content.
   */
  subject?: ContentSubject;
  /** The stream was cut, by policy or because it could not be read to its end; the digests cover the delivered prefix only. */
  truncated?: boolean;
  /**
   * Fields carrying vocabulary this build does not know, in receipt order.
   * Non-empty means the receipt came from a newer issuer: the signature is
   * good, but part of what it says is illegible here. Separate from
   * `warnings` because the remedy differs — a degraded receipt is as good
   * as it will get, this one reads in full under a newer build.
   */
  unrecognised?: string[];
  /** Conditions that do not invalidate the receipt but must be surfaced. */
  warnings: string[];
  /** Why verification failed, when it did. */
  error?: string;
}

/** Public keys, by key ID, as base64 or hex. */
export type KeyRing = Record<string, string>;

export interface VerifyOptions {
  /** Reject receipts issued longer ago than this, in milliseconds. */
  maxAgeMs?: number;
  /**
   * Tolerated clock skew for receipts issued in the future, in
   * milliseconds. Defaults to 300000 — five minutes, matching the
   * compliance profile's limit.
   */
  maxClockSkewMs?: number;
  /** Treat degraded or bypassed governance as a failure. */
  requireFullStrength?: boolean;
  /** Override the clock, for tests and historical verification. */
  now?: Date;
}

const DEFAULT_SKEW_MS = 300_000;

/**
 * Verifies a receipt offline.
 *
 * Makes no network requests and requires no Lyntway account. Supply the
 * issuer's public key — published at `/.well-known/lyntway-keys.json`, or
 * pinned however you prefer — and this checks the signature against the
 * canonical signing input.
 *
 * @param receipt - The receipt to verify.
 * @param keys - Public keys by key ID.
 * @param options - Optional policy for age, skew, and strength.
 */
/**
 * A signed statement that a key may issue receipts for a chain prefix.
 *
 * Travels inside the receipt so that verification needs only the issuer's
 * long-lived published key: no directory lookup, and no disclosure of which
 * other customers exist.
 */
export interface KeyAttestation {
  version: string;
  key_id: string;
  algorithm: string;
  public_key: string;
  scope: string;
  not_before?: string;
  not_after?: string;
  root_key_id: string;
  root_algorithm: string;
  signature: string;
}

/**
 * Separates an attestation signature from a receipt signature made by the
 * same key. The two structures can never canonicalize alike, but relying on
 * that is relying on an accident of the schemas rather than a stated rule.
 */
const ATTESTATION_DOMAIN = "lyntway-key-attestation-v1\u0000";
const ATTESTATION_VERSION = "lyntway-key-attestation/1";

/**
 * Checks the issuer's signed statement that a key may sign for a chain.
 *
 * The returned key must not be used when an error is reported.
 */
export async function verifyAttestation(
  attestation: KeyAttestation,
  keys: KeyRing,
  chainID: string | undefined,
  now: Date,
): Promise<{ publicKey?: Uint8Array; error?: string }> {
  if (attestation.version !== ATTESTATION_VERSION) {
    return { error: `unsupported key attestation version ${attestation.version}` };
  }
  if (!attestation.scope) {
    return { error: "key attestation has no scope, so it would authorise this key for any chain" };
  }
  if (!isSupportedAlgorithm(attestation.root_algorithm)) {
    return { error: `unsupported attestation algorithm ${attestation.root_algorithm}` };
  }

  const encodedRoot = keys[attestation.root_key_id];
  if (!encodedRoot) {
    return {
      error:
        `issuer key ${attestation.root_key_id} is not known to this verifier, ` +
        "so the authority for this receipt's key cannot be checked",
    };
  }

  // Everything but the signature is covered, since it cannot cover itself.
  const { signature, ...unsigned } = attestation as unknown as Record<string, unknown>;
  const message = new TextEncoder().encode(ATTESTATION_DOMAIN + canonicalize(unsigned));

  let ok: boolean;
  try {
    ok = await verifySignature(
      attestation.root_algorithm,
      decodeKey(encodedRoot, attestation.root_algorithm),
      message,
      base64ToBytes(attestation.signature),
    );
  } catch (e) {
    return { error: `key attestation could not be checked: ${(e as Error).message}` };
  }
  if (!ok) return { error: "the issuer did not sign this key attestation" };

  // Dates mean something only once the signature holds; before that they
  // are values an attacker chose.
  if (attestation.not_before && now.getTime() < Date.parse(attestation.not_before)) {
    return { error: `this key is not authorised until ${attestation.not_before}` };
  }
  if (attestation.not_after && now.getTime() > Date.parse(attestation.not_after)) {
    return { error: `this key's authorisation expired at ${attestation.not_after}` };
  }

  // Scope is what separates one customer from another. A valid attestation
  // proves the key is legitimate; only this proves it is legitimate for
  // this chain.
  if (typeof chainID !== "string" || !chainID.startsWith(attestation.scope)) {
    return {
      error: `key is authorised for ${attestation.scope} but the receipt is on chain ${chainID}`,
    };
  }

  return { publicKey: base64ToBytes(attestation.public_key) };
}

export async function verify(
  receipt: Receipt,
  keys: KeyRing,
  options: VerifyOptions = {},
): Promise<VerificationResult> {
  const fail = (error: string): VerificationResult => ({
    valid: false,
    fullStrength: false,
    warnings: [],
    error,
  });

  if (!receipt || typeof receipt !== "object") return fail("not a receipt");
  if (receipt.version !== SCHEMA_VERSION) {
    return fail(`unsupported receipt version ${receipt.version}`);
  }

  const sig = receipt.signature;
  if (!sig) return fail("no signature present");
  if (sig.canonicalization !== "jcs") {
    return fail(`unsupported canonicalization ${sig.canonicalization}`);
  }
  if (!isSupportedAlgorithm(sig.algorithm)) {
    // Refusing an unrecognised algorithm is the only safe response:
    // treating it as valid, or as one we do implement, would accept
    // signatures this code cannot actually check.
    return fail(`unsupported signature algorithm ${sig.algorithm}`);
  }

  // A receipt that disagrees with itself about which key signed it must not
  // be accepted, even if one of the two IDs resolves to a key that verifies.
  if (sig.key_id !== receipt.issuer?.key_id) {
    return fail(
      `signature key_id ${sig.key_id} does not match issuer key_id ${receipt.issuer?.key_id}`,
    );
  }

  const issuedAt = new Date(receipt.issued_at);
  if (Number.isNaN(issuedAt.getTime())) {
    return fail("issued_at is not a valid timestamp");
  }

  const now = options.now ?? new Date();
  const skew = options.maxClockSkewMs ?? DEFAULT_SKEW_MS;
  if (issuedAt.getTime() > now.getTime() + skew) {
    return fail("receipt was issued in the future, beyond the permitted clock skew");
  }
  if (options.maxAgeMs && now.getTime() - issuedAt.getTime() > options.maxAgeMs) {
    return fail("receipt is older than the maximum accepted age");
  }

  // Two ways to obtain the signing key, and the difference is the whole
  // security of per-customer keys.
  //
  // Without an attestation the key ID must resolve against keys this
  // verifier already trusts. With one, the receipt supplies its own public
  // key, and the only reason to believe it is the issuer's signature over
  // the statement that carries it. A verifier taking the embedded key on
  // faith would accept a receipt from anyone able to generate a keypair.
  let publicKeyBytes: Uint8Array;
  const attestation = receipt.issuer?.key_attestation;
  if (attestation) {
    const attested = await verifyAttestation(attestation, keys, receipt.chain?.id, now);
    if (attested.error) return fail(attested.error);
    if (attestation.key_id !== sig.key_id) {
      return fail(
        `attestation authorises key ${attestation.key_id} but the receipt is signed by ${sig.key_id}`,
      );
    }
    if (attestation.algorithm !== sig.algorithm) {
      return fail(
        `attestation names algorithm ${attestation.algorithm} but the receipt declares ${sig.algorithm}`,
      );
    }
    publicKeyBytes = attested.publicKey!;
  } else {
    const encoded = keys[sig.key_id];
    if (!encoded) return fail(`signing key ${sig.key_id} is not known to this verifier`);
    try {
      publicKeyBytes = decodeKey(encoded, sig.algorithm);
    } catch (e) {
      return fail(`public key for ${sig.key_id} is malformed: ${(e as Error).message}`);
    }
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64ToBytes(sig.value);
  } catch {
    return fail("signature is not valid base64");
  }

  const input = signingInput(receipt);

  let ok: boolean;
  try {
    ok = await verifySignature(sig.algorithm, publicKeyBytes, input, signatureBytes);
  } catch (e) {
    return fail(`verification failed: ${(e as Error).message}`);
  }
  if (!ok) return fail("signature verification failed");

  const unreadable = unreadableHonestyField(receipt);
  if (unreadable) return fail(unreadable);

  const unrecognised: string[] = [];
  const extra: string[] = [];
  const surfaceNote = unreadableSurface(receipt.action?.surface);
  if (surfaceNote) {
    unrecognised.push("action.surface");
    extra.push(surfaceNote);
  }

  const result: VerificationResult = {
    valid: true,
    // A build that cannot name what it read must not vouch for the whole of
    // it, whatever the receipt's own governance mode says.
    fullStrength: isFullStrength(receipt) && unrecognised.length === 0,
    mode: receipt.governance.mode,
    decision: receipt.governance.decision,
    provenance: effectiveProvenance(receipt),
    vantage: receipt.evidence?.vantage,
    reported: reportedAction(receipt),
    subject: effectiveSubject(receipt),
    truncated: receipt.content?.truncated === true,
    keyId: sig.key_id,
    algorithm: sig.algorithm,
    issuedAt,
    digest: await digestHex(input),
    unrecognised: unrecognised.length > 0 ? unrecognised : undefined,
    warnings: [...collectWarnings(receipt), ...extra],
  };

  if (options.requireFullStrength && !result.fullStrength) {
    return {
      ...result,
      valid: false,
      error: `governance mode is ${receipt.governance.mode} but full strength was required`,
    };
  }

  return result;
}

/**
 * Returns the exact bytes a receipt's signature covers.
 *
 * Signature and anchors are excluded: a signature cannot cover itself, and
 * anchors are obtained after signing — an anchor commits to the signed
 * receipt, so if the receipt also committed to the anchor neither could be
 * produced first.
 */
export function signingInput(receipt: Receipt): Uint8Array {
  const { signature: _signature, anchors: _anchors, ...unsigned } = receipt;
  return canonicalBytes(unsigned);
}

/**
 * Reports whether any detector that ran failed.
 *
 * Named `isFullStrength` since 0.1; the name is kept for compatibility and
 * overstates what it checks. It does not attest complete governance: a
 * deployment with no model tier returns true here all day.
 */
export function isFullStrength(receipt: Receipt): boolean {
  return (
    receipt.governance?.mode === "full" &&
    receipt.governance?.detector?.health === "healthy"
  );
}

/**
 * What the reporting system says it did, on an attested receipt. Undefined
 * for any receipt that is not attested: a first-hand receipt has one
 * account of the traffic, its own, and the issuer refuses to sign a second
 * beside it.
 */
export function reportedAction(receipt: Receipt): ReportedAction | undefined {
  if (effectiveProvenance(receipt) !== "attested") return undefined;
  const reported = receipt.evidence?.reported;
  return reported && typeof reported === "object" ? reported : undefined;
}

/**
 * A reported action on one line, by identifier. Shared word for word with
 * the Go verifier and the Python SDK; the interop fixture pins it in all
 * three.
 */
export function reportedSummary(reported: ReportedAction): string {
  const out = `"${reported.decision}"`;
  const findings = reported.findings ?? [];
  if (findings.length === 0) return out;
  return `${out} (${findings.map((f) => `${f.class} ×${f.count} → ${f.decision}`).join(", ")})`;
}

/**
 * Says whose decision an attested receipt's decision is.
 *
 * An attested receipt reads `allow` under full governance, because the
 * issuer examined a report and had nothing to refuse in it. Every verifier
 * returned that and stopped, so a laptop that tokenised a card number, or
 * refused a request outright, read as traffic that was let through. The
 * signed fields were never wrong; the reading was.
 *
 * A reporter that said nothing is stated as that, since silence would leave
 * `allow` standing alone again. A document attestation carrying only the
 * endpoint's default (`log_only`, no findings) says nothing here: nobody
 * decides anything about a file by hashing it.
 */
export function reportedWarning(receipt: Receipt): string | undefined {
  if (effectiveProvenance(receipt) !== "attested") return undefined;
  const reported = reportedAction(receipt);
  if (
    (effectiveSubject(receipt) as string) === "document" &&
    (!reported || (reported.decision === "log_only" && !reported.findings?.length))
  ) {
    return undefined;
  }
  const who = receipt.evidence?.vantage || "the reporting system";
  const head =
    "the decision is the issuer's own, about the report it was sent and not about what the report describes: ";
  if (!reported) return `${head}${who} reported no decision, so nothing here says what was done`;
  return (
    `${head}${who} reported that it decided ${reportedSummary(reported)}, ` +
    "which the issuer recorded and did not observe"
  );
}

function collectWarnings(receipt: Receipt): string[] {
  const warnings: string[] = [];
  const g = receipt.governance;

  if (g.mode === "degraded") {
    let msg = "governance ran in degraded mode";
    for (const c of g.detector.components ?? []) {
      if (c.health !== "healthy") msg += `; ${c.name} was ${c.health}`;
    }
    warnings.push(msg);
  } else if (g.mode === "bypassed") {
    warnings.push("governance was bypassed: this content passed unexamined");
  }

  if (!receipt.actor?.verified) {
    warnings.push("actor identity was asserted but not cryptographically verified");
  }
  const subject = subjectWarning(effectiveSubject(receipt));
  if (subject) warnings.push(subject);
  if (receipt.content?.truncated === true) {
    warnings.push(receipt.governance?.decision === "block" ? TRUNCATED_WARNING : ENDED_EARLY_WARNING);
  }

  const provenance = effectiveProvenance(receipt);
  if (provenance === "attested") {
    warnings.push(
      `this record is second-hand: ${receipt.evidence?.vantage} reported the action ` +
        "and the issuer recorded it, so the receipt is only as complete as that report",
    );
  } else if (provenance === "asserted") {
    warnings.push(
      receipt.evidence
        ? "the caller described its own action: this proves the description was governed, not that it was accurate"
        : "the receipt does not state how the issuer knew what it recorded, so it cannot be relied on as first-hand",
    );
  }

  const reported = reportedWarning(receipt);
  if (reported) warnings.push(reported);

  if (!receipt.anchors?.length) {
    warnings.push(
      "no external timestamp anchor: issuance time rests on the issuer's clock alone",
    );
  }
  if (g.decision === "log_only" && (g.findings?.length ?? 0) > 0) {
    warnings.push("findings were recorded but not enforced (log_only)");
  }

  return warnings;
}

async function verifySignature(
  algorithm: string,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto is unavailable; Node 20+, Deno, Bun, or a modern browser is required",
    );
  }
  if (algorithm === "es256") {
    // The signature is the fixed-width 64-byte r‖s form, which is exactly
    // what Web Crypto expects for ECDSA — no DER anywhere. A DER-wrapped
    // signature of the same key would be a different length and is
    // rejected here rather than being unwrapped, since accepting two
    // encodings of one signature invites a malleability argument.
    if (signature.length !== 64) return false;
    const key = await subtle.importKey(
      "raw",
      toBuffer(publicKey),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toBuffer(signature),
      toBuffer(message),
    );
  }

  const key = await subtle.importKey("raw", toBuffer(publicKey), "Ed25519", false, [
    "verify",
  ]);
  return subtle.verify("Ed25519", key, toBuffer(signature), toBuffer(message));
}

/** Algorithms this build can actually check. */
export const SUPPORTED_ALGORITHMS = ["ed25519", "es256"] as const;

function isSupportedAlgorithm(alg: string): boolean {
  return (SUPPORTED_ALGORITHMS as readonly string[]).includes(alg);
}

async function digestHex(bytes: Uint8Array): Promise<string> {
  const hash = await globalThis.crypto.subtle.digest("SHA-256", toBuffer(bytes));
  return [...new Uint8Array(hash)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Accepts a public key as base64 (any variant) or hex. */
/**
 * Expected raw public key sizes. Ed25519 keys are 32 bytes; a P-256 key is
 * an uncompressed point — one 0x04 tag byte and two 32-byte coordinates.
 */
const KEY_SIZES: Record<string, number> = { ed25519: 32, es256: 65 };

/**
 * Decodes a public key from base64 or hex.
 *
 * The expected length depends on the algorithm, so it has to be passed in.
 * Checking against a single size rejected every P-256 key as malformed,
 * which reads as a corrupt key rather than as a verifier that only knows
 * one algorithm.
 */
function decodeKey(encoded: string, algorithm = "ed25519"): Uint8Array {
  const s = encoded.trim();
  const expected = KEY_SIZES[algorithm];
  if (expected === undefined) throw new Error(`unsupported algorithm ${algorithm}`);

  // Hex is twice as long as its bytes. Only attempted at that exact length,
  // so a base64 string is never mistaken for hex.
  if (s.length === expected * 2 && /^[0-9a-fA-F]+$/.test(s)) {
    const out = new Uint8Array(expected);
    for (let i = 0; i < expected; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  const bytes = base64ToBytes(s);
  if (bytes.length !== expected) {
    throw new Error(`expected ${expected} bytes for ${algorithm}, got ${bytes.length}`);
  }
  return bytes;
}

function base64ToBytes(s: string): Uint8Array {
  // Normalise URL-safe alphabet and restore padding, so a key or signature
  // pasted from any tooling decodes.
  let normalized = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  while (normalized.length % 4 !== 0) normalized += "=";

  if (typeof atob === "function") {
    const binary = atob(normalized);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }
  // Node without atob in scope.
  return new Uint8Array(Buffer.from(normalized, "base64"));
}

function toBuffer(u: Uint8Array): ArrayBuffer {
  return u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;
}
