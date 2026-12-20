/**
 * @lyntway/govern — govern content and verify signed action receipts.
 *
 * Zero runtime dependencies. Verification is offline and requires no
 * Lyntway account: a receipt is only evidence if a third party can check it
 * without asking the issuer for permission.
 *
 * @example Verify a receipt offline
 * ```ts
 * import { verify } from "@lyntway/govern";
 *
 * const result = await verify(receipt, {
 *   "lyntway-core-1": "TyjVG4H0Md9f4TJqWkTFXKDm1iHUPT5A80U1V0H+omM=",
 * });
 *
 * // Consult fullStrength, not valid, before showing a "verified" badge:
 * // a receipt can be cryptographically perfect and still attest that
 * // governance was bypassed.
 * if (result.valid && result.fullStrength) {
 *   console.log("governed:", result.decision);
 * }
 * ```
 *
 * @example Govern content
 * ```ts
 * import { Lyntway } from "@lyntway/govern";
 *
 * const lyntway = new Lyntway({ baseUrl, apiKey });
 * const res = await lyntway.govern({
 *   chainId: "ws_acme",
 *   content: "Customer priya@acme.com paid with 4111111111111111.",
 *   actor: { id: "agent_support", type: "agent" },
 * });
 * console.log(res.content); // tokenised, still valid email and Luhn-valid card
 * ```
 *
 * @packageDocumentation
 */

export { canonicalize, canonicalBytes, CanonicalizationError } from "./canonical.js";
export { effectiveProvenance, effectiveSubject, subjectWarning, TRUNCATED_WARNING, ENDED_EARLY_WARNING } from "./receipt.js";
export { reportedAction, reportedSummary, reportedWarning } from "./receipt.js";
export {
  verify,
  signingInput,
  isFullStrength,
  SCHEMA_VERSION,
} from "./receipt.js";
export type {
  Receipt,
  VerificationResult,
  ReportedAction,
  VerifyOptions,
  KeyRing,
  Mode,
  Decision,
  Health,
  Finding,
  Component,
  Detector,
  Policy,
  Governance,
  Actor,
  Action,
  Content,
  Chain,
  Anchor,
  Signature,
  DelegationHop,
} from "./receipt.js";
export {
  RequestSigner,
  signRequest,
  importSigningKey,
  contentDigest,
  ENV_SIGNING_KEY,
  ENV_KEY_ID,
  DEFAULT_TTL_SECONDS,
} from "./signing.js";
export type {
  Signer,
  SignatureHeaders,
  SignRequestOptions,
  RequestSignerOptions,
} from "./signing.js";
export { Lyntway, LyntwayError } from "./client.js";
export type {
  ClientOptions,
  GovernRequest,
  GovernResponse,
  GovernAction,
  GovernActor,
} from "./client.js";
