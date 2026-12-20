/**
 * Request signing: the vectors, the client, and the environment.
 *
 * The vectors in `test/testdata/signing_vectors.json` are the contract
 * shared with the Python SDK and checked against the Go verifier. The check
 * here does not stop at "the headers match": `verifyIndependently` rebuilds
 * the signature base from the vector's hand-written authority and path and
 * checks the Ed25519 signature with node:crypto — a different code path
 * from the Web Crypto signer — so a signer that derived the wrong host
 * would fail even if its own output were internally consistent.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, verify as nodeVerify } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  Lyntway,
  RequestSigner,
  signRequest,
  importSigningKey,
  contentDigest,
} from "../src/index.js";
import type { SignatureHeaders } from "../src/index.js";

function findVectors(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i++) {
    const candidate = join(dir, "test", "testdata", "signing_vectors.json");
    if (existsSync(candidate)) return candidate;
    dir = dirname(dir);
  }
  throw new Error("could not locate test/testdata/signing_vectors.json");
}

interface Vector {
  name: string;
  request: { method: string; url: string; body: string | null };
  created: number;
  nonce: string;
  expected: {
    authority: string;
    path: string;
    content_digest: string | null;
    signature_input: string;
    signature: string;
  };
}

interface Vectors {
  key_id: string;
  private_key_pem: string;
  public_key_b64: string;
  vectors: Vector[];
}

const VECTORS: Vectors = JSON.parse(readFileSync(findVectors(), "utf8"));
const KEY_ID = VECTORS.key_id;
const PEM = VECTORS.private_key_pem;

// The SPKI wrapper for a raw Ed25519 public key, so node:crypto can load it.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PUBLIC = createPublicKey({
  key: Buffer.concat([SPKI_PREFIX, Buffer.from(VECTORS.public_key_b64, "base64")]),
  format: "der",
  type: "spki",
});

/** Verifies the way the gateway does, with none of the signer's code. */
function verifyIndependently(
  signed: Record<string, string | undefined> | SignatureHeaders,
  method: string,
  authority: string,
  path: string,
  body: Uint8Array | undefined,
): void {
  const headers = signed as Record<string, string | undefined>;
  const input = headers["Signature-Input"];
  const sig = headers["Signature"];
  assert.ok(input && sig, "signature headers missing");
  const [label, inner] = [input.slice(0, input.indexOf("=")), input.slice(input.indexOf("=") + 1)];
  assert.equal(label, "sig1");
  const covered = inner.slice(1, inner.indexOf(")")).split(" ");

  const values: Record<string, string> = {
    '"@method"': method.toUpperCase(),
    '"@authority"': authority,
    '"@path"': path,
  };
  if (body && body.byteLength > 0) {
    const digest = "sha-256=:" + createHash("sha256").update(body).digest("base64") + ":";
    assert.equal(headers["Content-Digest"], digest);
    values['"content-digest"'] = digest;
    assert.deepEqual(covered, ['"@method"', '"@authority"', '"@path"', '"content-digest"']);
  } else {
    assert.equal(headers["Content-Digest"], undefined);
    assert.deepEqual(covered, ['"@method"', '"@authority"', '"@path"']);
  }

  const lines = covered.map((c) => `${c}: ${values[c]}`);
  lines.push(`"@signature-params": ${inner}`);
  const base = Buffer.from(lines.join("\n"), "utf8");

  assert.ok(sig.startsWith("sig1=:") && sig.endsWith(":"), `signature is not a byte sequence: ${sig}`);
  const bytes = Buffer.from(sig.slice("sig1=:".length, -1), "base64");
  assert.ok(nodeVerify(null, base, PUBLIC, bytes), "signature did not verify");
}

function bodyBytes(v: Vector): Uint8Array | undefined {
  return v.request.body === null ? undefined : new TextEncoder().encode(v.request.body);
}

// -- The cross-language vectors ----------------------------------------------

for (const v of VECTORS.vectors) {
  test(`vector ${v.name} is reproduced exactly`, async () => {
    const headers = await signRequest({
      method: v.request.method,
      url: v.request.url,
      body: bodyBytes(v),
      privateKey: PEM,
      keyId: KEY_ID,
      created: v.created,
      nonce: v.nonce,
    });
    assert.equal(headers["Content-Digest"], v.expected.content_digest ?? undefined);
    assert.equal(headers["Signature-Input"], v.expected.signature_input);
    assert.equal(headers.Signature, v.expected.signature);
  });

  test(`vector ${v.name} verifies against the hand-written authority and path`, () => {
    const headers: Record<string, string | undefined> = {
      "Signature-Input": v.expected.signature_input,
      Signature: v.expected.signature,
    };
    if (v.expected.content_digest !== null) headers["Content-Digest"] = v.expected.content_digest;
    verifyIndependently(headers, v.request.method, v.expected.authority, v.expected.path, bodyBytes(v));
  });
}

test("vector parameters are what the profile requires", () => {
  for (const v of VECTORS.vectors) {
    const input = v.expected.signature_input;
    assert.ok(input.includes(`;created=${v.created};expires=${v.created + 300};`));
    assert.ok(input.includes(`;keyid="${KEY_ID}";alg="ed25519";tag="web-bot-auth"`));
    assert.ok(!input.includes("signature-agent"));
  }
});

// -- The signer on its own --------------------------------------------------

test("a fresh signature verifies and nonces differ", async () => {
  const signer = await RequestSigner.create({ privateKey: PEM, keyId: KEY_ID });
  const body = new TextEncoder().encode('{"content": "hello"}');
  const a = await signer.sign("POST", "https://govern.lyntway.com/v1/govern", body);
  const b = await signer.sign("POST", "https://govern.lyntway.com/v1/govern", body);
  verifyIndependently(a, "POST", "govern.lyntway.com", "/v1/govern", body);
  verifyIndependently(b, "POST", "govern.lyntway.com", "/v1/govern", body);
  assert.notEqual(a["Signature-Input"], b["Signature-Input"], "two signatures reused a nonce");
});

test("a changed body no longer verifies", async () => {
  const body = '{"content": "hello"}';
  const headers = await signRequest({ method: "POST", url: "https://govern.lyntway.com/v1/govern", body, privateKey: PEM, keyId: KEY_ID });
  assert.throws(() =>
    verifyIndependently(headers, "POST", "govern.lyntway.com", "/v1/govern", new TextEncoder().encode('{"content": "hellp"}')),
  );
});

test("content digest is RFC 9530 sha-256", async () => {
  assert.equal(await contentDigest(new Uint8Array(0)), "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
});

test("a non-Ed25519 key is refused", async () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  await assert.rejects(importSigningKey(pem), /not Ed25519/);
});

test("a key id that cannot be quoted is refused", async () => {
  await assert.rejects(
    signRequest({ method: "GET", url: "https://govern.lyntway.com/", privateKey: PEM, keyId: 'key_"x' }),
  );
});

test("a url without a host is refused", async () => {
  await assert.rejects(signRequest({ method: "GET", url: "/v1/govern", privateKey: PEM, keyId: KEY_ID }));
});

// -- The client ---------------------------------------------------------------

interface Sent {
  url: string;
  headers: Record<string, string>;
  body: Uint8Array | undefined;
}

function capturingFetch(): { fetch: typeof globalThis.fetch; sent: Sent[] } {
  const sent: Sent[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    sent.push({
      url: String(input),
      headers: { ...(init?.headers as Record<string, string>) },
      body: init?.body instanceof Uint8Array ? init.body : undefined,
    });
    return new Response(JSON.stringify({ decision: "allow", mode: "full", receipt: {} }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof globalThis.fetch;
  return { fetch, sent };
}

const GOVERN = { chainId: "c", content: "hello", actor: { id: "agent_1" } };

test("the client signs the bytes it sends and keeps the bearer", async () => {
  const { fetch, sent } = capturingFetch();
  const signer = await RequestSigner.create({ privateKey: PEM, keyId: KEY_ID });
  const client = new Lyntway({ baseUrl: "https://govern.lyntway.com/", apiKey: "sk-test", fetch, signer });
  await client.govern(GOVERN);

  const [req] = sent;
  assert.equal(req.headers.Authorization, "Bearer sk-test", "the bearer must stay; the signature upgrades identity");
  assert.ok(req.body, "body was not sent as the signed bytes");
  verifyIndependently(req.headers, "POST", "govern.lyntway.com", "/v1/govern", req.body);
});

test("the client with signer false sends no signature", async () => {
  const { fetch, sent } = capturingFetch();
  const client = new Lyntway({ baseUrl: "https://govern.lyntway.com", apiKey: "sk-test", fetch, signer: false });
  await client.govern(GOVERN);
  const h = sent[0].headers;
  assert.equal(h["Signature"], undefined);
  assert.equal(h["Signature-Input"], undefined);
  assert.equal(h["Content-Digest"], undefined);
});

test("the client reads the signing configuration from the environment", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lyntway-sign-"));
  const pemPath = join(dir, "key.pem");
  writeFileSync(pemPath, PEM);
  const saved = { key: process.env.LYNTWAY_SIGNING_KEY, id: process.env.LYNTWAY_KEY_ID };
  process.env.LYNTWAY_SIGNING_KEY = pemPath;
  process.env.LYNTWAY_KEY_ID = KEY_ID;
  try {
    const { fetch, sent } = capturingFetch();
    const client = new Lyntway({ baseUrl: "http://localhost:8899", apiKey: "sk-test", fetch });
    await client.govern(GOVERN);
    const [req] = sent;
    assert.ok(req.headers["Signature-Input"]?.includes(`keyid="${KEY_ID}"`));
    verifyIndependently(req.headers, "POST", "localhost:8899", "/v1/govern", req.body);
  } finally {
    if (saved.key === undefined) delete process.env.LYNTWAY_SIGNING_KEY; else process.env.LYNTWAY_SIGNING_KEY = saved.key;
    if (saved.id === undefined) delete process.env.LYNTWAY_KEY_ID; else process.env.LYNTWAY_KEY_ID = saved.id;
  }
});

test("an unset environment means unsigned, and half of one is an error", async () => {
  assert.equal(await RequestSigner.fromEnv({}), undefined);
  await assert.rejects(RequestSigner.fromEnv({ LYNTWAY_SIGNING_KEY: "/nonexistent/key.pem" }), /LYNTWAY_KEY_ID/);
  await assert.rejects(RequestSigner.fromEnv({ LYNTWAY_KEY_ID: KEY_ID }), /LYNTWAY_SIGNING_KEY/);

  // Through the client, the error reaches the first authenticated call
  // rather than being swallowed into an unsigned request.
  const saved = { key: process.env.LYNTWAY_SIGNING_KEY, id: process.env.LYNTWAY_KEY_ID };
  process.env.LYNTWAY_SIGNING_KEY = "/nonexistent/key.pem";
  delete process.env.LYNTWAY_KEY_ID;
  try {
    const { fetch, sent } = capturingFetch();
    const client = new Lyntway({ baseUrl: "https://govern.lyntway.com", apiKey: "sk-test", fetch });
    await assert.rejects(client.govern(GOVERN), /LYNTWAY_KEY_ID/);
    assert.equal(sent.length, 0, "a misconfigured client sent a request anyway");
  } finally {
    if (saved.key === undefined) delete process.env.LYNTWAY_SIGNING_KEY; else process.env.LYNTWAY_SIGNING_KEY = saved.key;
    if (saved.id === undefined) delete process.env.LYNTWAY_KEY_ID; else process.env.LYNTWAY_KEY_ID = saved.id;
  }
});

test("SignatureHeaders carries only the three headers", async () => {
  const headers: SignatureHeaders = await signRequest({ method: "GET", url: "https://govern.lyntway.com/v1/keys", privateKey: PEM, keyId: KEY_ID });
  assert.deepEqual(Object.keys(headers).sort(), ["Signature", "Signature-Input"]);
});
