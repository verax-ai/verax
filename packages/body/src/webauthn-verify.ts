/**
 * WebAuthn assertion checks for an HTTP approval, and the reading of a new
 * credential at enrolment, using only node:crypto and the CBOR decoder
 * already in @cedulon/cose. The body does not take a certificate stack to
 * verify one signature.
 */
import { constants, createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";

import { cborMap, decodeCbor, isCborMap, mapGet, type CborMap, type CborVal } from "@cedulon/cose";

/**
 * True when every item of `value` is a kind @cedulon/cose 0.21.0 decoded:
 * null, a boolean, an integer, text, a byte string, an array or a map, at any
 * depth and as a map label as well. The decoder bounds the depth.
 */
function plainCborOnly(value: CborVal): boolean {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") return true;
  if (value instanceof Uint8Array) return true;
  if (Array.isArray(value)) return value.every(plainCborOnly);
  if (isCborMap(value)) return value.$map.every(([label, item]) => plainCborOnly(label) && plainCborOnly(item));
  return false;
}

/**
 * `decodeCbor` as @cedulon/cose 0.21.0 answered it. 0.22.0 also reads a
 * two-byte simple value (32..255, such as simple(59), the SD-CWT
 * redacted-claim key) as `{ $simple }`; 0.21.0 refused it as
 * `cbor-unsupported`, and so does this. A passkey signs the operator in and
 * signs approvals, so a credential key, an attestation object and an
 * extensions map are read here and do not widen with the decoder.
 */
function decodeCredentialCbor(bytes: Uint8Array): CborVal {
  const value = decodeCbor(bytes);
  if (!plainCborOnly(value)) throw new Error("cbor-unsupported");
  return value;
}

/**
 * A COSE_Key that was enrolled before @cedulon/cose 0.16 may be a valid map
 * whose keys are not in the deterministic order 0.16 requires. Refusing it
 * would lock out that operator and make every approval they already signed
 * fail `verax verify`. This reads only the COSE_Key shape (a definite map of
 * at most 16 integer labels to integers or byte strings, no duplicates, no
 * trailing bytes) and is used for a key the store already holds, never for a
 * new enrolment. The public key it yields is the same as the canonical one;
 * the stored bytes are not rewritten.
 */
function decodeStoredCoseKey(bytes: Uint8Array): CborMap | null {
  let off = 0;
  const head = (): { major: number; value: number } | null => {
    if (off >= bytes.length) return null;
    const b = bytes[off++];
    const major = b >> 5;
    const info = b & 0x1f;
    if (info < 24) return { major, value: info };
    const width = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : 0;
    if (width === 0 || off + width > bytes.length) return null;
    let value = 0;
    for (let i = 0; i < width; i += 1) value = value * 256 + bytes[off++];
    // Only the key order may differ from the deterministic form; a head longer than it needs is refused.
    const floor = width === 1 ? 24 : width === 2 ? 256 : 65536;
    if (value < floor) return null;
    return { major, value };
  };
  const intOf = (h: { major: number; value: number }): number | null =>
    h.major === 0 ? h.value : h.major === 1 ? -1 - h.value : null;
  const top = head();
  if (!top || top.major !== 5 || top.value > 16) return null;
  const entries: [CborVal, CborVal][] = [];
  const seen = new Set<number>();
  for (let i = 0; i < top.value; i += 1) {
    const k = head();
    if (!k || (k.major !== 0 && k.major !== 1)) return null;
    const label = k.major === 0 ? k.value : -1 - k.value;
    if (seen.has(label)) return null;
    seen.add(label);
    const v = head();
    if (!v) return null;
    let value: CborVal;
    if (v.major === 0) value = v.value;
    else if (v.major === 1) value = -1 - v.value;
    else if (v.major === 4) {
      // key_ops (label 4) is an array of integers.
      if (v.value > 8) return null;
      const items: CborVal[] = [];
      for (let j = 0; j < v.value; j += 1) {
        const item = head();
        const n = item ? intOf(item) : null;
        if (n === null) return null;
        items.push(n);
      }
      value = items;
    } else if (v.major === 2) {
      if (v.value > 16384 || off + v.value > bytes.length) return null;
      value = bytes.slice(off, off + v.value);
      off += v.value;
    } else return null;
    entries.push([label, value]);
  }
  if (off !== bytes.length) return null;
  return cborMap(entries) as CborMap;
}

export type AssertionVerdict = { ok: true; counter: number; flags: number } | { ok: false; reason: string };

export type RegistrationVerdict =
  | { ok: true; credentialId: string; publicKeyCose: string; counter: number; flags: number }
  | { ok: false; reason: string };

/** The COSE algorithms `coseKeyToPublicKey` takes. An enrolment offers these and no others. */
export const COSE_ALGORITHMS: readonly number[] = [-7, -8, -257];

/** The shortest and the longest RSA modulus taken, for a sign-in as for an enrolment. */
export const RSA_MIN_BITS = 2048;
export const RSA_MAX_BITS = 8192;

type PostedAssertion = {
  response?: {
    clientDataJSON?: unknown;
    authenticatorData?: unknown;
    signature?: unknown;
  };
};

export type PostedRegistration = {
  id?: unknown;
  rawId?: unknown;
  response?: {
    clientDataJSON?: unknown;
    attestationObject?: unknown;
  };
};

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function fromBase64Url(value: string): Buffer | null {
  if (value === "") return null;
  const trimmed = value.replace(/=+$/u, "");
  if (trimmed === "" || !/^[A-Za-z0-9_-]+$/u.test(trimmed)) return null;
  const buf = Buffer.from(trimmed, "base64url");
  return buf.length === 0 ? null : buf;
}

function mapNum(map: CborMap, key: number): number | null {
  const value = mapGet(map, key);
  return typeof value === "number" && Number.isInteger(value) ? value : null;
}

function mapBytes(map: CborMap, key: number, length?: number): Uint8Array | null {
  const value = mapGet(map, key);
  if (!(value instanceof Uint8Array)) return null;
  if (value.length === 0) return null;
  if (length !== undefined && value.length !== length) return null;
  return value;
}

/**
 * COSE public key, base64url, to a node key. EC2 is P-256 / ES256, OKP is
 * Ed25519 / EdDSA, RSA is RS256 with an odd modulus of 2048 to 8192 bits
 * and the exponent 65537. Any other kty, alg, curve or RSA shape is refused.
 * A refusal returns null; this does not throw.
 */
/**
 * COSE label 3 of a stored credential key, or null when the stored-key path
 * of `coseKeyToPublicKey` does not accept it. A new enrolment is not read here.
 */
export function storedCoseKeyAlgorithm(base64urlCose: string): number | null {
  try {
    const bytes = fromBase64Url(base64urlCose);
    if (!bytes || coseKeyToPublicKey(base64urlCose, { storedKey: true }) === null) return null;
    let decoded: CborVal;
    try {
      decoded = decodeCredentialCbor(new Uint8Array(bytes));
    } catch (err) {
      if (!(err instanceof Error) || err.message !== "cbor-non-deterministic") return null;
      const stored = decodeStoredCoseKey(new Uint8Array(bytes));
      if (!stored) return null;
      decoded = stored;
    }
    if (!isCborMap(decoded)) return null;
    return mapNum(decoded, 3);
  } catch {
    return null;
  }
}

export function coseKeyToPublicKey(base64urlCose: string, opts: { storedKey?: boolean } = {}): KeyObject | null {
  try {
    const bytes = fromBase64Url(base64urlCose);
    if (!bytes) return null;
    let decoded: CborVal;
    try {
      decoded = decodeCredentialCbor(new Uint8Array(bytes));
    } catch (err) {
      if (!opts.storedKey || !(err instanceof Error) || err.message !== "cbor-non-deterministic") throw err;
      const stored = decodeStoredCoseKey(new Uint8Array(bytes));
      if (!stored) return null;
      decoded = stored;
    }
    if (!isCborMap(decoded)) return null;
    const kty = mapNum(decoded, 1);
    const alg = mapNum(decoded, 3);
    if (kty === 2 && alg === -7) {
      const x = mapBytes(decoded, -2, 32);
      const y = mapBytes(decoded, -3, 32);
      if (mapNum(decoded, -1) !== 1 || !x || !y) return null;
      return createPublicKey({
        format: "jwk",
        key: { kty: "EC", crv: "P-256", alg: "ES256", x: b64url(x), y: b64url(y) },
      });
    }
    if (kty === 1 && alg === -8) {
      const x = mapBytes(decoded, -2, 32);
      if (mapNum(decoded, -1) !== 6 || !x) return null;
      return createPublicKey({
        format: "jwk",
        key: { kty: "OKP", crv: "Ed25519", alg: "EdDSA", x: b64url(x) },
      });
    }
    if (kty === 3 && alg === -257) {
      const n = mapBytes(decoded, -1);
      const e = mapBytes(decoded, -2);
      if (!n || !e) return null;
      const key = createPublicKey({
        format: "jwk",
        key: { kty: "RSA", alg: "RS256", n: b64url(n), e: b64url(e) },
      });
      // A key that imports is not yet one to store. The modulus is odd and
      // from 2048 to 8192 bits, and the exponent is 65537, which is what
      // authenticators make; anything else is refused rather than reasoned about.
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS || (n[n.length - 1]! & 1) === 0) return null;
      return key.asymmetricKeyDetails?.publicExponent === 65537n ? key : null;
    }
    return null;
  } catch {
    return null;
  }
}

function signatureHolds(key: KeyObject, data: Buffer, signature: Buffer): boolean {
  try {
    const kind = key.asymmetricKeyType;
    if (kind === "ec") return cryptoVerify("sha256", data, { key, dsaEncoding: "der" }, signature);
    if (kind === "ed25519") return cryptoVerify(null, data, key, signature);
    if (kind === "rsa") {
      return cryptoVerify("sha256", data, { key, padding: constants.RSA_PKCS1_PADDING }, signature);
    }
    return false;
  } catch {
    return false;
  }
}

/** Why the client data is not what was asked for, or null when it is. */
function clientDataRefusal(
  clientBytes: Buffer,
  type: "webauthn.get" | "webauthn.create",
  expectedChallenge: string,
  expectedOrigins: readonly string[],
): string | null {
  let client: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try {
    const parsed: unknown = JSON.parse(clientBytes.toString("utf8"));
    if (!parsed || typeof parsed !== "object") return "bad-client-data";
    client = parsed as { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  } catch {
    return "bad-client-data";
  }
  if (client.type !== type) return "type";
  if (client.challenge !== expectedChallenge) return "challenge";
  if (typeof client.origin !== "string" || !expectedOrigins.includes(client.origin)) return "origin";
  // Absent or false only: a string such as "true" is not a same-origin answer either.
  if (client.crossOrigin !== undefined && client.crossOrigin !== false) return "cross-origin";
  return null;
}

/**
 * Check one authentication assertion. `expectedOrigins` is the caller's
 * allow-list; a caller that does not have one passes the origin it read
 * back, and says so at the call site. `crossOrigin: true` is refused.
 */
export function verifyAssertion(opts: {
  response: PostedAssertion;
  expectedChallenge: string;
  expectedOrigins: readonly string[];
  rpId: string;
  publicKeyCose: string;
}): AssertionVerdict {
  try {
    const clientB64 = opts.response.response?.clientDataJSON;
    const authB64 = opts.response.response?.authenticatorData;
    const sigB64 = opts.response.response?.signature;
    if (typeof clientB64 !== "string" || typeof authB64 !== "string" || typeof sigB64 !== "string") {
      return { ok: false, reason: "bad-assertion" };
    }
    const clientBytes = fromBase64Url(clientB64);
    const authenticatorData = fromBase64Url(authB64);
    const signature = fromBase64Url(sigB64);
    if (!clientBytes || !authenticatorData || !signature) return { ok: false, reason: "bad-assertion" };
    const refused = clientDataRefusal(clientBytes, "webauthn.get", opts.expectedChallenge, opts.expectedOrigins);
    if (refused) return { ok: false, reason: refused };
    if (authenticatorData.length < 37) return { ok: false, reason: "authenticator-data" };
    const rpIdHash = createHash("sha256").update(opts.rpId).digest();
    if (Buffer.compare(authenticatorData.subarray(0, 32), rpIdHash) !== 0) return { ok: false, reason: "rp-id" };
    const flags = authenticatorData[32];
    if (flags === undefined || (flags & 0x05) !== 0x05) return { ok: false, reason: "user-verification" };
    const counter = authenticatorData.readUInt32BE(33);
    const key = coseKeyToPublicKey(opts.publicKeyCose, { storedKey: true });
    if (!key) return { ok: false, reason: "public-key" };
    const clientHash = createHash("sha256").update(clientBytes).digest();
    const data = Buffer.concat([authenticatorData, clientHash]);
    if (!signatureHolds(key, data, signature)) return { ok: false, reason: "signature" };
    return { ok: true, counter, flags };
  } catch {
    return { ok: false, reason: "signature" };
  }
}

/** A credential key is a flat map; an honest one never nests this deep. */
const CBOR_SKIP_DEPTH = 4;

/**
 * Where the CBOR item that starts at `start` ends, or null when it is not one
 * this file reads. `decodeCbor` refuses bytes after an item, and in
 * authenticator data the credential key may be followed by an extensions map,
 * so the key's length has to be found before it can be decoded. Integers,
 * strings, arrays, maps and the three simple values, definite lengths under
 * 2^32 only. The slice this marks out is then decoded by
 * `decodeCredentialCbor`, which is the judge of what is in it.
 */
function cborItemEnd(bytes: Buffer, start: number, depth = 0): number | null {
  if (depth > CBOR_SKIP_DEPTH) return null;
  const ib = bytes[start];
  if (ib === undefined) return null;
  let at = start + 1;
  if (ib === 0xf4 || ib === 0xf5 || ib === 0xf6) return at;
  const major = ib >> 5;
  const ai = ib & 31;
  if (major > 5) return null;
  let n = ai;
  if (ai >= 24) {
    const width = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : 0;
    if (width === 0 || at + width > bytes.length) return null;
    n = bytes.readUIntBE(at, width);
    at += width;
  }
  if (major <= 1) return at;
  if (major === 2 || major === 3) return at + n <= bytes.length ? at + n : null;
  // Every item is at least one byte, so a count past what is left ends at the first one missing.
  const items = major === 4 ? n : n * 2;
  for (let i = 0; i < items; i += 1) {
    const next = cborItemEnd(bytes, at, depth + 1);
    if (next === null) return null;
    at = next;
  }
  return at;
}

function decoded(bytes: Uint8Array): CborVal | undefined {
  try {
    return decodeCredentialCbor(bytes);
  } catch {
    return undefined;
  }
}

/**
 * Read the credential a `navigator.credentials.create()` answer carries. This
 * proves nothing about the device: the attestation asked for is "none", any
 * other format is refused rather than believed, and what vouches for the
 * caller is whatever the caller checked before calling (at the door, a
 * pairing code from the machine). What it does establish is that the answer
 * was made for this challenge, origin and relying party with the user
 * verified, that every byte of the authenticator data is accounted for, and
 * that the key passes `coseKeyToPublicKey`, the same reading a sign-in
 * gives it. Nothing here
 * is signed, so it does not show the caller holds the private key: the
 * first sign-in does.
 */
export function verifyRegistration(opts: {
  response: PostedRegistration;
  expectedChallenge: string;
  expectedOrigins: readonly string[];
  rpId: string;
}): RegistrationVerdict {
  try {
    const clientB64 = opts.response.response?.clientDataJSON;
    const attestationB64 = opts.response.response?.attestationObject;
    if (typeof clientB64 !== "string" || typeof attestationB64 !== "string") {
      return { ok: false, reason: "bad-registration" };
    }
    const clientBytes = fromBase64Url(clientB64);
    const attestationBytes = fromBase64Url(attestationB64);
    if (!clientBytes || !attestationBytes) return { ok: false, reason: "bad-registration" };
    const refused = clientDataRefusal(clientBytes, "webauthn.create", opts.expectedChallenge, opts.expectedOrigins);
    if (refused) return { ok: false, reason: refused };

    const attestation = decoded(new Uint8Array(attestationBytes));
    if (attestation === undefined || !isCborMap(attestation)) return { ok: false, reason: "attestation" };
    if (mapGet(attestation, "fmt") !== "none") return { ok: false, reason: "attestation-format" };
    const statement = mapGet(attestation, "attStmt");
    if (statement === undefined || !isCborMap(statement) || statement.$map.length !== 0) {
      return { ok: false, reason: "attestation-statement" };
    }
    const rawAuthData = mapGet(attestation, "authData");
    if (!(rawAuthData instanceof Uint8Array)) return { ok: false, reason: "authenticator-data" };
    const authData = Buffer.from(rawAuthData);

    // rpIdHash 32, flags 1, counter 4, then aaguid 16 and the id's length 2.
    if (authData.length < 55) return { ok: false, reason: "authenticator-data" };
    const rpIdHash = createHash("sha256").update(opts.rpId).digest();
    if (Buffer.compare(authData.subarray(0, 32), rpIdHash) !== 0) return { ok: false, reason: "rp-id" };
    const flags = authData[32];
    if (flags === undefined || (flags & 0x05) !== 0x05) return { ok: false, reason: "user-verification" };
    if ((flags & 0x40) === 0) return { ok: false, reason: "attested-credential" };
    const counter = authData.readUInt32BE(33);

    const idLength = authData.readUInt16BE(53);
    const keyStart = 55 + idLength;
    if (idLength === 0 || idLength > 1023 || keyStart >= authData.length) {
      return { ok: false, reason: "credential-id" };
    }
    const credentialId = b64url(authData.subarray(55, keyStart));
    // The id the page names is the one the authenticator made, or this is two answers glued together.
    if (opts.response.id !== credentialId) return { ok: false, reason: "credential-id" };
    if (opts.response.rawId !== undefined && opts.response.rawId !== credentialId) {
      return { ok: false, reason: "credential-id" };
    }

    const keyEnd = cborItemEnd(authData, keyStart);
    if (keyEnd === null) return { ok: false, reason: "public-key" };
    if ((flags & 0x80) !== 0) {
      const extensions = keyEnd < authData.length ? decoded(new Uint8Array(authData.subarray(keyEnd))) : undefined;
      if (extensions === undefined || !isCborMap(extensions)) return { ok: false, reason: "extensions" };
    } else if (keyEnd !== authData.length) {
      return { ok: false, reason: "authenticator-data" };
    }
    const publicKeyCose = b64url(authData.subarray(keyStart, keyEnd));
    if (!coseKeyToPublicKey(publicKeyCose)) return { ok: false, reason: "public-key" };
    return { ok: true, credentialId, publicKeyCose, counter, flags };
  } catch {
    return { ok: false, reason: "bad-registration" };
  }
}
