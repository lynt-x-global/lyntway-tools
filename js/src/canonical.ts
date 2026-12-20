/**
 * RFC 8785 JSON Canonicalization Scheme.
 *
 * This must produce byte-identical output to the Go implementation in
 * receipt/canonical.go. A single byte of divergence means every signature
 * fails to verify, and the failure looks exactly like tampering — which is
 * the worst possible way for an interoperability bug to present.
 *
 * The rules that actually bite:
 *
 *   - Object keys sort by UTF-16 code unit, not code point and not UTF-8
 *     byte order. The three agree for ASCII and diverge above U+FFFF.
 *   - Only seven characters take short escapes. Everything else below
 *     U+0020 takes a lowercase \u00xx escape, and nothing else is escaped
 *     at all — in particular not <, > or &, which many JSON encoders escape
 *     by default for HTML safety.
 *   - No insignificant whitespace anywhere.
 *
 * Numbers are deliberately restricted. RFC 8785 requires ECMAScript
 * Number::toString formatting, which is the largest source of
 * cross-language canonicalisation bugs. The receipt schema contains no
 * floating-point fields, so this implementation rejects non-integral
 * numbers rather than reimplementing shortest-round-trip formatting and
 * hoping it matches.
 */

export class CanonicalizationError extends Error {
  readonly path: string;

  constructor(path: string, reason: string) {
    super(`cannot canonicalize at ${path}: ${reason}`);
    this.name = "CanonicalizationError";
    this.path = path;
  }
}

/**
 * Serialises a value as canonical JSON per RFC 8785.
 *
 * @param value - Any JSON-representable value.
 * @returns The canonical JSON text.
 */
export function canonicalize(value: unknown): string {
  return write(value, "$");
}

/**
 * Serialises a value as canonical JSON and returns its UTF-8 bytes, which
 * is what a signature actually covers.
 */
export function canonicalBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalize(value));
}

function write(value: unknown, path: string): string {
  if (value === null) return "null";

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";

    case "string":
      return writeString(value);

    case "number":
      return writeNumber(value, path);

    case "bigint":
      return value.toString();

    case "object":
      if (Array.isArray(value)) {
        const parts = value.map((v, i) => write(v, `${path}[${i}]`));
        return `[${parts.join(",")}]`;
      }
      return writeObject(value as Record<string, unknown>, path);

    case "undefined":
      // An undefined value has no JSON representation. Silently dropping it
      // would change the signed bytes depending on how a caller happened to
      // build the object, so it is an error.
      throw new CanonicalizationError(path, "undefined has no canonical form");

    default:
      throw new CanonicalizationError(path, `unsupported type ${typeof value}`);
  }
}

function writeObject(obj: Record<string, unknown>, path: string): string {
  // Object.keys skips inherited and symbol keys, matching what JSON.stringify
  // would serialise, so the two agree on which members exist.
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined);
  keys.sort(compareUTF16);

  const parts = keys.map(
    (k) => `${writeString(k)}:${write(obj[k], `${path}.${k}`)}`,
  );
  return `{${parts.join(",")}}`;
}

/**
 * Compares two strings by UTF-16 code unit.
 *
 * JavaScript strings are already UTF-16 internally, and the default `<`
 * comparison on strings compares code units — so this is simply the
 * language's native ordering. It is spelled out rather than inlined because
 * the Go implementation has to work to achieve the same thing, and a future
 * reader comparing the two should see that they agree deliberately rather
 * than by luck.
 */
function compareUTF16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function writeNumber(n: number, path: string): string {
  if (!Number.isFinite(n)) {
    throw new CanonicalizationError(path, `${n} has no JSON representation`);
  }
  if (!Number.isInteger(n)) {
    throw new CanonicalizationError(
      path,
      `non-integral number ${n}: the receipt schema forbids floating-point ` +
        `values because RFC 8785 number formatting is not reproducible ` +
        `across implementations; use an integer in a fixed unit, or a string`,
    );
  }
  if (!Number.isSafeInteger(n)) {
    throw new CanonicalizationError(
      path,
      `integer ${n} exceeds the safe integer range and cannot round-trip`,
    );
  }
  // Integers have exactly one decimal representation in both JSON and
  // ECMAScript, so the two agree without any special formatting. Negative
  // zero is normalised because JSON has no signed zero.
  return Object.is(n, -0) ? "0" : n.toString();
}

const HEX = "0123456789abcdef";

function writeString(s: string): string {
  let out = '"';

  for (const ch of s) {
    switch (ch) {
      case '"':
        out += '\\"';
        break;
      case "\\":
        out += "\\\\";
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      default: {
        const code = ch.codePointAt(0)!;
        if (code < 0x20) {
          out += "\\u00" + HEX[(code >> 4) & 0xf] + HEX[code & 0xf];
        } else {
          // Everything else is emitted literally, including <, > and & —
          // JSON.stringify would escape those for HTML safety and break
          // interoperability.
          out += ch;
        }
        break;
      }
    }
  }

  return out + '"';
}
