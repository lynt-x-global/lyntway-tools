/**
 * Sign requests so the gateway can record who sent them as verified.
 *
 * The profile is RFC 9421 HTTP Message Signatures, Web Bot Auth flavour, as
 * verified by the gateway's `webbotauth` package. A bearer key proves the
 * caller holds a secret we issued; a signature proves the request came from
 * the holder of a private key we never saw. The receipt records the second
 * as `verified` and the first as `asserted`, and that difference is the
 * whole point.
 *
 * Four components are covered, always in this order: `@method`,
 * `@authority`, `@path`, and — only when the request has a body —
 * `content-digest`. The authority binds the signature to the host it was
 * sent to; the digest binds it to the exact bytes. The parameters carry
 * `created`, `expires` (five minutes later), a random `nonce`, the Lyntway
 * `keyid`, `alg="ed25519"` and `tag="web-bot-auth"`. There is no
 * Signature-Agent header: a Lyntway key registers its public key against
 * its own key id rather than publishing a directory.
 *
 * Everything here must reproduce, byte for byte, what the verifier rebuilds
 * on the other side. The cross-language vectors in
 * `test/testdata/signing_vectors.json` are that contract, and the Go
 * verifier is what they are checked against.
 *
 * Crypto is Web Crypto — in Node that is `node:crypto`'s own `webcrypto`,
 * and it is what receipt verification in this package already uses. A
 * static `node:crypto` import would make the whole package Node-only, which
 * it is not; only reading a key *file* touches Node, and that is loaded on
 * demand.
 */

/** Path to a PKCS#8 PEM Ed25519 private key. */
export const ENV_SIGNING_KEY = "LYNTWAY_SIGNING_KEY";
/** The Lyntway key id (`key_…`) the public half was registered against. */
export const ENV_KEY_ID = "LYNTWAY_KEY_ID";

/**
 * Seconds from `created` to `expires`. Short on purpose: the longer a
 * signature stays valid, the longer a captured one is worth replaying.
 */
export const DEFAULT_TTL_SECONDS = 300;

const LABEL = "sig1";
const TAG = "web-bot-auth";
const ALG = "ed25519";

/** The headers that sign one request. Add all of them to the request. */
export interface SignatureHeaders {
  "Signature-Input": string;
  Signature: string;
  /** Present only when the request has a body. */
  "Content-Digest"?: string;
}

/** Anything that can sign a request. The client accepts any implementation. */
export interface Signer {
  sign(method: string, url: string, body?: Uint8Array): Promise<SignatureHeaders>;
}

export interface SignRequestOptions {
  method: string;
  /** The full URL the request is sent to. */
  url: string;
  /** The exact bytes to be sent. A string is encoded as UTF-8. */
  body?: Uint8Array | string;
  /** An imported Ed25519 key, or unencrypted PKCS#8 PEM text. */
  privateKey: CryptoKey | string;
  /** The Lyntway key id whose registered public key matches. */
  keyId: string;
  /** Unix seconds. Fixed only by the test vectors; leave unset in real use. */
  created?: number;
  /** Fixed only by the test vectors; leave unset in real use. */
  nonce?: string;
  ttlSeconds?: number;
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) {
    throw new Error(
      "Web Crypto is unavailable; Node 20+, Deno, Bun, or a modern browser is required",
    );
  }
  return s;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function base64ToBytes(s: string): Uint8Array {
  const binary = atob(s);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function toBuffer(u: Uint8Array): ArrayBuffer {
  return u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;
}

/**
 * Imports an unencrypted PKCS#8 PEM Ed25519 private key, which is what
 * `lyntway keys sign` writes.
 *
 * Any other key type is refused rather than signed with: the verifier only
 * speaks Ed25519, and a signature it cannot check makes the request look
 * tampered with instead of unsigned.
 */
export async function importSigningKey(pem: string): Promise<CryptoKey> {
  const match = /-----BEGIN ([A-Z ]+)-----([\s\S]*?)-----END \1-----/.exec(pem);
  if (!match) throw new Error("signing key is not PEM");
  if (match[1] !== "PRIVATE KEY") {
    throw new Error(
      `signing key is "${match[1]}", not an unencrypted PKCS#8 "PRIVATE KEY"`,
    );
  }
  const der = base64ToBytes(match[2].replace(/\s+/g, ""));
  try {
    return await subtle().importKey("pkcs8", toBuffer(der), { name: "Ed25519" }, false, [
      "sign",
    ]);
  } catch (err) {
    throw new Error(
      `signing key is not Ed25519, or this runtime cannot import it: ${String(err)}`,
    );
  }
}

/** The RFC 9530 `Content-Digest` value for a body: `sha-256=:…:`. */
export async function contentDigest(body: Uint8Array): Promise<string> {
  const hash = await subtle().digest("SHA-256", toBuffer(body));
  return "sha-256=:" + bytesToBase64(new Uint8Array(hash)) + ":";
}

/**
 * The `@authority` component: host lowercased, default port dropped.
 *
 * The verifier reads the Host header the request arrived with and strips
 * `:443` or `:80` according to the scheme. `fetch` and `urllib` both omit a
 * default port from Host themselves, so the two sides agree only if it is
 * dropped here too. WHATWG URL already does both, so `url.host` is exactly
 * the value wanted.
 */
function authorityOf(url: URL): string {
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`url must be http or https, got ${url.protocol}`);
  }
  if (!url.host) throw new Error("url has no host to bind the signature to");
  return url.host.toLowerCase();
}

/**
 * Serialises a structured-field string parameter.
 *
 * Escaping is refused rather than implemented. Key ids are `key_` and hex
 * and nonces are base64url, so a quote or backslash never occurs — and an
 * escape sequence is exactly the kind of detail two parsers disagree on, in
 * a way that reads as a bad signature.
 */
function quoted(value: string, name: string): string {
  if (!value || /["\\]/.test(value) || /[^\x20-\x7e]/.test(value)) {
    throw new Error(`${name} contains characters that cannot appear in a signature parameter`);
  }
  return `"${value}"`;
}

function newNonce(): string {
  const raw = new Uint8Array(16);
  globalThis.crypto.getRandomValues(raw);
  return bytesToBase64(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Returns the headers that sign one request.
 *
 * For people using their own HTTP client: call this with the method, the
 * full URL and the exact body about to be sent, and add every returned
 * header to the request. The body must then be sent unchanged — any
 * re-serialisation changes the digest and the signature fails as if
 * tampered with.
 */
export async function signRequest(options: SignRequestOptions): Promise<SignatureHeaders> {
  const { method, keyId } = options;
  if (!method) throw new Error("method is required");
  if (!keyId) throw new Error("keyId is required");
  const ttl = options.ttlSeconds ?? DEFAULT_TTL_SECONDS;
  if (!(ttl > 0)) throw new Error("ttlSeconds must be positive");

  const key =
    typeof options.privateKey === "string"
      ? await importSigningKey(options.privateKey)
      : options.privateKey;

  const url = new URL(options.url);
  const authority = authorityOf(url);
  const path = url.pathname || "/";
  const created = options.created ?? Math.floor(Date.now() / 1000);
  const nonce = options.nonce ?? newNonce();
  const expires = created + ttl;

  const body =
    typeof options.body === "string" ? new TextEncoder().encode(options.body) : options.body;

  const headers: SignatureHeaders = { "Signature-Input": "", Signature: "" };
  const components: Array<[string, string]> = [
    ["@method", method.toUpperCase()],
    ["@authority", authority],
    ["@path", path],
  ];
  if (body && body.byteLength > 0) {
    headers["Content-Digest"] = await contentDigest(body);
    components.push(["content-digest", headers["Content-Digest"]]);
  }

  const params =
    `;created=${created};expires=${expires}` +
    `;nonce=${quoted(nonce, "nonce")};keyid=${quoted(keyId, "keyId")}` +
    `;alg="${ALG}";tag="${TAG}"`;
  const inner = "(" + components.map(([name]) => `"${name}"`).join(" ") + ")" + params;

  // RFC 9421 §2.5: one line per covered component, then the parameters
  // line, newline-separated with nothing after the last.
  const lines = components.map(([name, value]) => `"${name}": ${value}`);
  lines.push(`"@signature-params": ${inner}`);
  const base = new TextEncoder().encode(lines.join("\n"));

  const signature = new Uint8Array(await subtle().sign("Ed25519", key, toBuffer(base)));
  headers["Signature-Input"] = `${LABEL}=${inner}`;
  headers.Signature = `${LABEL}=:${bytesToBase64(signature)}:`;
  return headers;
}

export interface RequestSignerOptions {
  /** An imported Ed25519 key, or unencrypted PKCS#8 PEM text. */
  privateKey: CryptoKey | string;
  keyId: string;
  ttlSeconds?: number;
}

/**
 * A private key and the key id it was registered against.
 */
export class RequestSigner implements Signer {
  readonly keyId: string;
  readonly #key: CryptoKey;
  readonly #ttl: number;

  private constructor(key: CryptoKey, keyId: string, ttl: number) {
    this.#key = key;
    this.keyId = keyId;
    this.#ttl = ttl;
  }

  static async create(options: RequestSignerOptions): Promise<RequestSigner> {
    if (!options?.keyId) throw new Error("keyId is required");
    const key =
      typeof options.privateKey === "string"
        ? await importSigningKey(options.privateKey)
        : options.privateKey;
    return new RequestSigner(key, options.keyId, options.ttlSeconds ?? DEFAULT_TTL_SECONDS);
  }

  /** Reads a PKCS#8 PEM file. Node only. */
  static async fromPemFile(path: string, keyId: string): Promise<RequestSigner> {
    return RequestSigner.create({ privateKey: await readTextFile(path), keyId });
  }

  /**
   * Builds a signer from `LYNTWAY_SIGNING_KEY` and `LYNTWAY_KEY_ID`, or
   * returns `undefined` when neither is set.
   *
   * Half a configuration throws. Somebody who exported the key path and
   * forgot the key id believes their requests are signed, and a client
   * that quietly sent them unsigned would have their receipts read
   * `asserted` for weeks before anyone noticed.
   */
  static async fromEnv(
    env: Record<string, string | undefined> | undefined = globalThis.process?.env,
  ): Promise<RequestSigner | undefined> {
    const path = env?.[ENV_SIGNING_KEY]?.trim() ?? "";
    const keyId = env?.[ENV_KEY_ID]?.trim() ?? "";
    if (!path && !keyId) return undefined;
    if (!path) {
      throw new Error(`${ENV_KEY_ID} is set but ${ENV_SIGNING_KEY} is not; both are needed to sign`);
    }
    if (!keyId) {
      throw new Error(`${ENV_SIGNING_KEY} is set but ${ENV_KEY_ID} is not; both are needed to sign`);
    }
    return RequestSigner.fromPemFile(path, keyId);
  }

  sign(
    method: string,
    url: string,
    body?: Uint8Array | string,
    fixed?: { created?: number; nonce?: string },
  ): Promise<SignatureHeaders> {
    return signRequest({
      method,
      url,
      body,
      privateKey: this.#key,
      keyId: this.keyId,
      ttlSeconds: this.#ttl,
      created: fixed?.created,
      nonce: fixed?.nonce,
    });
  }
}

/**
 * Reads a file through Node's fs, resolved at call time.
 *
 * The specifier is a variable so a browser bundler neither resolves nor
 * fails on `node:fs`; the branch is only ever reached when an environment
 * variable names a file, which only happens in Node.
 */
async function readTextFile(path: string): Promise<string> {
  const specifier = "node:fs/promises";
  const fs = (await import(/* @vite-ignore */ /* webpackIgnore: true */ specifier)) as {
    readFile(p: string, enc: string): Promise<string>;
  };
  return fs.readFile(path, "utf8");
}
