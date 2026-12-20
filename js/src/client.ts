/**
 * Client for the govern primitive.
 */

import type { Decision, Finding, Mode, Receipt } from "./receipt.js";
import { RequestSigner, type Signer } from "./signing.js";

export interface GovernAction {
  surface?: "model" | "mcp" | "database" | "primitive";
  direction?: "request" | "response";
  method?: string;
  target?: string;
  /**
   * Where governed content was permitted to travel.
   *
   * Worth populating even though it is optional: it is the field an auditor
   * asks about first, and the one no single-plane tool can fill in honestly.
   */
  destination?: string;
}

export interface GovernActor {
  type?: "agent" | "human" | "service";
  id: string;
  source?: string;
  verified?: boolean;
  /** The chain of principals from human authority down to the acting agent. */
  delegation?: Array<{ type: string; id: string; source: string }>;
}

export interface GovernRequest {
  /**
   * Scopes the receipt chain and the token namespace.
   *
   * One chain per workspace, session, or agent — whatever boundary
   * completeness needs to be provable over. Tokens are stable within a
   * chain, which is what lets an agent correlate values across calls.
   */
  chainId: string;
  /** The content to govern. */
  content: string;
  receiptId?: string;
  action?: GovernAction;
  actor: GovernActor;
  /**
   * Request a synchronous external timestamp proof.
   *
   * Off by default. A timestamp authority round trip takes hundreds of
   * milliseconds against a governance pass measured in microseconds, so it
   * is opt-in for callers who need compliance-profile conformance.
   */
  anchor?: boolean;
}

export interface GovernResponse {
  /** The governed payload. Absent when the action was blocked. */
  content?: string;
  decision: Decision;
  mode: Mode;
  findings?: Finding[];
  receipt: Receipt;
  /** Conditions the caller should see, such as a failed anchoring attempt. */
  warnings?: string[];
}

export class LyntwayError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "LyntwayError";
    this.status = status;
    this.code = code;
  }
}

export interface ClientOptions {
  /** Base URL of the govern service. */
  baseUrl: string;
  /** Bearer token for authenticated endpoints. */
  apiKey: string;
  /** Request timeout in milliseconds. Defaults to 30000. */
  timeoutMs?: number;
  /** Override fetch, for tests or a custom transport. */
  fetch?: typeof globalThis.fetch;
  /**
   * Signs every authenticated request so the receipt can record the actor
   * as verified rather than asserted.
   *
   * Unset, the client reads `LYNTWAY_SIGNING_KEY` and `LYNTWAY_KEY_ID` from
   * the environment on first use and signs when both are set. `false` never
   * signs, whatever the environment says. The bearer key is sent either
   * way — the signature upgrades identity, it does not replace
   * authentication.
   */
  signer?: Signer | false;
}

/**
 * Client for a Lyntway govern deployment.
 */
export class Lyntway {
  readonly #baseUrl: string;
  readonly #apiKey: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof globalThis.fetch;
  #signer: Promise<Signer | undefined>;

  constructor(options: ClientOptions) {
    if (!options?.baseUrl) throw new Error("baseUrl is required");
    if (!options?.apiKey) throw new Error("apiKey is required");

    this.#baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.#apiKey = options.apiKey;
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);

    // Resolved lazily because reading a key file is asynchronous and a
    // constructor cannot await. A half-set environment rejects this
    // promise, and the first authenticated call surfaces that rather than
    // going out unsigned.
    if (options.signer === false) {
      this.#signer = Promise.resolve(undefined);
    } else if (options.signer) {
      this.#signer = Promise.resolve(options.signer);
    } else {
      this.#signer = RequestSigner.fromEnv();
      this.#signer.catch(() => {
        // Observed here so an unused, misconfigured client does not raise
        // an unhandled rejection; the real error reaches the first caller.
      });
    }
  }

  /** The signer in use, or `undefined` when requests go out unsigned. */
  signer(): Promise<Signer | undefined> {
    return this.#signer;
  }

  /**
   * Governs content and returns the governed output with a signed receipt.
   */
  async govern(request: GovernRequest): Promise<GovernResponse> {
    if (!request?.chainId) throw new Error("chainId is required");
    if (typeof request.content !== "string") {
      throw new Error("content must be a string");
    }
    if (!request.actor?.id) throw new Error("actor.id is required");

    const body = {
      chain_id: request.chainId,
      receipt_id: request.receiptId,
      content: request.content,
      anchor: request.anchor,
      action: {
        surface: request.action?.surface,
        direction: request.action?.direction,
        method: request.action?.method,
        target: request.action?.target,
        destination: request.action?.destination,
      },
      actor: {
        type: request.actor.type,
        id: request.actor.id,
        source: request.actor.source,
        verified: request.actor.verified ?? false,
        delegation: request.actor.delegation,
      },
    };

    return this.#post<GovernResponse>("/v1/govern", body, true);
  }

  /**
   * Fetches the deployment's published signing keys.
   *
   * Public and unauthenticated. Cache the result and verify offline rather
   * than calling this per receipt — a verifier that must reach the issuer
   * to check a receipt is a lookup service, and it fails exactly when the
   * issuer is the party in dispute.
   */
  async publicKeys(): Promise<Record<string, string>> {
    const res = await this.#request("GET", "/.well-known/lyntway-keys.json", undefined, false);
    const body = (await res.json()) as { keys?: Record<string, string> };
    return body.keys ?? {};
  }

  /** Reports whether the service is reachable and able to issue receipts. */
  async ready(): Promise<boolean> {
    try {
      const res = await this.#request("GET", "/readyz", undefined, false);
      return res.ok;
    } catch {
      return false;
    }
  }

  async #post<T>(path: string, body: unknown, auth: boolean): Promise<T> {
    const res = await this.#request("POST", path, body, auth);
    return (await res.json()) as T;
  }

  async #request(
    method: string,
    path: string,
    body: unknown,
    auth: boolean,
  ): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs);

    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const url = `${this.#baseUrl}${path}`;

      // Encoded once, here, and those exact bytes are both signed and sent.
      // Handing fetch the string and signing a separate encoding of it
      // would work until the day the two differed.
      const payload = body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body));

      if (auth) {
        headers["Authorization"] = `Bearer ${this.#apiKey}`;
        const signer = await this.#signer;
        if (signer) Object.assign(headers, await signer.sign(method, url, payload));
      }

      const res = await this.#fetch(url, {
        method,
        headers,
        body: payload,
        signal: controller.signal,
      });

      if (!res.ok) {
        let code = "http_error";
        let message = `request failed with status ${res.status}`;
        try {
          const err = (await res.json()) as { error?: { code?: string; message?: string } };
          if (err?.error?.code) code = err.error.code;
          if (err?.error?.message) message = err.error.message;
        } catch {
          // A non-JSON error body is not itself an error worth surfacing;
          // the status code already carries the useful information.
        }
        throw new LyntwayError(res.status, code, message);
      }

      return res;
    } finally {
      clearTimeout(timer);
    }
  }
}
