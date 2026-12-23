/**
 * COSE Receipts from a SCITT Transparency Service (RFC 9943) over an RFC 9162
 * SHA-256 Merkle tree, read without the service.
 *
 * A receipt is a COSE_Sign1, normally tagged 18, whose protected header names
 * the verifiable data structure at label 395 (1 is RFC9162_SHA256) and whose
 * unprotected header carries, at label 396 key -1, one inclusion proof: the
 * CBOR array [tree_size, leaf_index, audit_path]. The payload is detached: it
 * is the tree root, which the verifier rebuilds from the leaf entry and the
 * path and then checks the signature over. A receipt carries no key id, so the
 * service key is always the reader's to supply.
 *
 * This is a second CBOR reader beside @cedulon/cose on purpose. That one reads
 * Cedulon's own objects and refuses tags, floats and non-empty unprotected
 * headers, which is right for them; a receipt written by someone else's
 * service uses all three.
 */
import { createHash, createPublicKey, verify as verifySignature, type KeyObject } from "node:crypto";
import { types } from "node:util";

/** Errors this module makes itself. They stay plain `Error` objects; the set tells them from native ones. */
const ownErrors = new WeakSet<object>();
function ownError(message: string): Error {
  const err = new Error(message);
  ownErrors.add(err);
  return err;
}
const isOwnError = (err: unknown): err is Error => typeof err === "object" && err !== null && ownErrors.has(err);

/**
 * Project-local COSE Verifiable Data Structure (label 395) value for this
 * project's own RFC 9162 SHA-512 Merkle log. Not registered with IANA and not
 * from a private-use range (RFC 9942 defines no private-use range for VDS
 * values). The inclusion proof stays at unprotected label 396 key -1 as part
 * of this local profile. There is no interoperability with other RFC 9942
 * readers; a registration of the structure and its proof type comes before any
 * use outside this project.
 */
export const VDS_RFC9162_SHA512 = -70512;

export class CborTag {
  readonly tag: number;
  readonly value: unknown;
  constructor(tag: number, value: unknown) {
    this.tag = tag;
    this.value = value;
  }
}

const MAX_BYTES = 65_536;
const MAX_DEPTH = 16;
const MAX_ITEMS = 4_096;

/** RFC 8949 definite-length items; floats and indefinite lengths are refused. */
export function decodeCborItem(bytes: Uint8Array): unknown {
  if (bytes.length > MAX_BYTES) throw ownError("cbor-too-large");
  let at = 0;
  let items = 0;
  const need = (n: number) => {
    if (at + n > bytes.length) throw ownError("cbor-eof");
  };
  const length = (ai: number): number => {
    if (ai < 24) return ai;
    const size = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : ai === 27 ? 8 : 0;
    if (size === 0) throw ownError("cbor-indefinite-or-reserved");
    need(size);
    let n = 0n;
    for (let i = 0; i < size; i += 1) n = (n << 8n) | BigInt(bytes[at + i]!);
    at += size;
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw ownError("cbor-int-too-large");
    return Number(n);
  };
  const item = (depth: number): unknown => {
    if (depth > MAX_DEPTH) throw ownError("cbor-too-deep");
    items += 1;
    if (items > MAX_ITEMS) throw ownError("cbor-too-many-items");
    need(1);
    const ib = bytes[at]!;
    at += 1;
    const major = ib >> 5;
    const ai = ib & 31;
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw ownError("cbor-simple-or-float");
    }
    const n = length(ai);
    switch (major) {
      case 0:
        return n;
      case 1:
        return -1 - n;
      case 2:
        need(n);
        at += n;
        return bytes.slice(at - n, at);
      case 3:
        need(n);
        at += n;
        return new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(at - n, at));
      case 4: {
        if (n > MAX_ITEMS) throw ownError("cbor-too-many-items");
        const out: unknown[] = [];
        for (let i = 0; i < n; i += 1) out.push(item(depth + 1));
        return out;
      }
      case 5: {
        if (n > MAX_ITEMS) throw ownError("cbor-too-many-items");
        const out = new Map<unknown, unknown>();
        for (let i = 0; i < n; i += 1) {
          const key = item(depth + 1);
          if (key instanceof Uint8Array || key instanceof Map || Array.isArray(key)) throw ownError("cbor-key-type");
          if (out.has(key)) throw ownError("cbor-duplicate-key");
          out.set(key, item(depth + 1));
        }
        return out;
      }
      case 6:
        return new CborTag(n, item(depth + 1));
      default:
        throw ownError("cbor-major");
    }
  };
  const value = item(0);
  if (at !== bytes.length) throw ownError("cbor-trailing");
  return value;
}

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.of((major << 5) | n);
  if (n < 0x100) return Buffer.of((major << 5) | 24, n);
  if (n < 0x10000) return Buffer.of((major << 5) | 25, n >> 8, n & 0xff);
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n, 1);
  return b;
}

/** RFC 9052 4.4: ["Signature1", body_protected, external_aad = h'', payload], CBOR-encoded. */
export function sign1Structure(protectedBytes: Uint8Array, payload: Uint8Array): Buffer {
  const text = Buffer.from("Signature1", "utf8");
  return Buffer.concat([
    head(4, 4),
    head(3, text.length),
    text,
    head(2, protectedBytes.length),
    protectedBytes,
    head(2, 0),
    head(2, payload.length),
    payload,
  ]);
}

export type Sign1 = {
  protectedBytes: Uint8Array;
  protectedHeader: Map<unknown, unknown>;
  unprotected: Map<unknown, unknown>;
  payload: Uint8Array | null;
  signature: Uint8Array;
};

function decodeSign1Inner(bytes: Uint8Array, requireTag18: boolean): Sign1 {
  let value = decodeCborItem(bytes);
  if (value instanceof CborTag) {
    if (value.tag !== 18) throw ownError(`cose-tag-${value.tag}`);
    value = value.value;
  } else if (requireTag18) {
    throw ownError("cose-untagged");
  }
  if (!Array.isArray(value) || value.length !== 4) throw ownError("cose-sign1-shape");
  const [p, u, payload, signature] = value as [unknown, unknown, unknown, unknown];
  if (!(p instanceof Uint8Array) || !(u instanceof Map) || !(signature instanceof Uint8Array)) {
    throw ownError("cose-sign1-members");
  }
  if (payload !== null && !(payload instanceof Uint8Array)) throw ownError("cose-sign1-payload");
  const protectedHeader = p.length === 0 ? new Map() : decodeCborItem(p);
  if (!(protectedHeader instanceof Map)) throw ownError("cose-protected-header");
  return { protectedBytes: p, protectedHeader, unprotected: u, payload, signature };
}

/** A COSE_Sign1, tagged 18 or untagged. */
export function decodeSign1(bytes: Uint8Array): Sign1 {
  return decodeSign1Inner(bytes, false);
}

/**
 * COSE algorithms a receipt may use, in the order `verifyCoseSignature` checks them.
 * EdDSA/Ed25519 (-8, -19), ES256 (-7) on prime256v1, ES384 (-35) on secp384r1.
 * The verifier keeps this array. Callers receive a frozen copy.
 */
const RECEIPT_RULES = [
  { alg: -8, keyType: "ed25519" },
  { alg: -19, keyType: "ed25519" },
  { alg: -7, keyType: "ec", curve: "prime256v1", digest: "sha256" },
  { alg: -35, keyType: "ec", curve: "secp384r1", digest: "sha384" },
] as const;

export const RECEIPT_ACCEPTANCE: typeof RECEIPT_RULES = Object.freeze(
  RECEIPT_RULES.map((rule) => Object.freeze({ ...rule })),
) as unknown as typeof RECEIPT_RULES;

/**
 * COSE algorithms required for a SHA-512 receipt pair: EdDSA/Ed25519 (-8)
 * paired with ML-DSA-87 (-50). Separate from `RECEIPT_ACCEPTANCE`.
 */
const RECEIPT_SHA512_PAIR_RULES = [
  { alg: -8, keyType: "ed25519" },
  { alg: -50, keyType: "ml-dsa-87" },
] as const;

export const RECEIPT_SHA512_PAIR_ACCEPTANCE: typeof RECEIPT_SHA512_PAIR_RULES = Object.freeze(
  RECEIPT_SHA512_PAIR_RULES.map((rule) => Object.freeze({ ...rule })),
) as unknown as typeof RECEIPT_SHA512_PAIR_RULES;

type VdsMerkleProfile = {
  readonly hash: "sha256" | "sha512";
  readonly nodeBytes: number;
  readonly vdsName: string;
};

/** Hash the local receipt inclusion proof uses (RFC 9162 SHA-256). */
export const RECEIPT_PROOF_HASH = "sha256";

/** Hash the SHA-512 receipt-pair inclusion proof uses (RFC 9162 SHA-512). */
export const RECEIPT_SHA512_PROOF_HASH = "sha512";

const VDS_MERKLE_PROFILES = new Map<number, VdsMerkleProfile>([
  [1, Object.freeze({ hash: RECEIPT_PROOF_HASH, nodeBytes: 32, vdsName: "RFC9162_SHA256" })],
  [VDS_RFC9162_SHA512, Object.freeze({ hash: RECEIPT_SHA512_PROOF_HASH, nodeBytes: 64, vdsName: "RFC9162_SHA512" })],
]);

// Fixed DER SPKI for an ML-DSA-87 public key (RFC 9881 OID 2.16.840.1.101.3.4.3.19,
// 2592 zero octets). Used only to test whether node:crypto names the key type.
const ML_DSA_87_PROBE_SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");

let cachedMlDsa87Supported: boolean | undefined;

/**
 * True only when `node:crypto` loads the fixed ML-DSA-87 SPKI and reports
 * `asymmetricKeyType === "ml-dsa-87"`. Does not sign, verify, generate a key,
 * or read the Node version string.
 */
export function mlDsa87Supported(): boolean {
  if (cachedMlDsa87Supported !== undefined) return cachedMlDsa87Supported;
  try {
    const spki = Buffer.concat([ML_DSA_87_PROBE_SPKI_PREFIX, Buffer.alloc(2592)]);
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    cachedMlDsa87Supported = (key.asymmetricKeyType as string | undefined) === "ml-dsa-87";
  } catch {
    cachedMlDsa87Supported = false;
  }
  return cachedMlDsa87Supported;
}

/** COSE algorithms a receipt may use: EdDSA/Ed25519 (-8, -19), ES256 (-7), ES384 (-35). */
export function verifyCoseSignature(alg: unknown, publicKeyPem: string, data: Buffer, signature: Uint8Array): boolean {
  const key = createPublicKey(publicKeyPem);
  for (const rule of RECEIPT_RULES) {
    if (alg !== rule.alg) continue;
    if (rule.keyType === "ed25519") {
      return key.asymmetricKeyType === "ed25519" && verifySignature(null, data, key, signature);
    }
    const curve = key.asymmetricKeyType === "ec" ? key.asymmetricKeyDetails?.namedCurve : undefined;
    return curve === rule.curve && verifySignature(rule.digest, data, { key, dsaEncoding: "ieee-p1363" }, signature);
  }
  return false;
}

const hashWith = (hash: "sha256" | "sha512", ...parts: Uint8Array[]) =>
  createHash(hash).update(Buffer.concat(parts)).digest();

const sha256 = (...parts: Uint8Array[]) => hashWith(RECEIPT_PROOF_HASH, ...parts);

function rootFromInclusionForProfile(
  leafEntry: Uint8Array,
  leafIndex: number,
  treeSize: number,
  path: readonly Uint8Array[],
  profile: VdsMerkleProfile,
): Buffer {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) {
    throw ownError("inclusion-index");
  }
  let fn = leafIndex;
  let sn = treeSize - 1;
  // RFC 9162 2.1.1: a leaf hashes as H(0x00 || entry), an interior node as H(0x01 || left || right).
  let r = hashWith(profile.hash, Buffer.of(0x00), leafEntry);
  for (const p of path) {
    if (p.length !== profile.nodeBytes) throw ownError("inclusion-node-size");
    if (sn === 0) throw ownError("inclusion-path-too-long");
    if (fn % 2 === 1 || fn === sn) {
      r = hashWith(profile.hash, Buffer.of(0x01), p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = hashWith(profile.hash, Buffer.of(0x01), r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) throw ownError("inclusion-path-too-short");
  return r;
}

/** RFC 9162 2.1.3.2: the root an inclusion proof yields for a leaf entry. */
export function rootFromInclusion(leafEntry: Uint8Array, leafIndex: number, treeSize: number, path: readonly Uint8Array[]): Buffer {
  return rootFromInclusionForProfile(leafEntry, leafIndex, treeSize, path, VDS_MERKLE_PROFILES.get(1)!);
}

const UNDERSTOOD = new Set<unknown>([1, 395]);

export type ReceiptStage = "receipt-decode" | "vds-gate" | "inclusion" | "receipt-sig";

export type ReceiptCheck =
  | { ok: true; root: string; treeSize: number; leafIndex: number; issuedAtSec?: number }
  | { ok: false; stage: ReceiptStage; reason: string };

type ParsedInclusionReceipt =
  | { ok: true; sign1: Sign1; vds: number; treeSize: number; leafIndex: number; path: Uint8Array[] }
  | { ok: false; stage: ReceiptStage; reason: string };

function parseInclusionReceipt(
  receipt: Uint8Array,
  expectedVds: number,
  requireTag18: boolean,
  allowNativeErrorMessage: boolean,
): ParsedInclusionReceipt {
  const profile = VDS_MERKLE_PROFILES.get(expectedVds)!;
  let sign1: Sign1;
  try {
    sign1 = decodeSign1Inner(receipt, requireTag18);
  } catch (err) {
    if (isOwnError(err)) return { ok: false, stage: "receipt-decode", reason: err.message };
    if (allowNativeErrorMessage) {
      return { ok: false, stage: "receipt-decode", reason: err instanceof Error ? err.message : String(err) };
    }
    throw err;
  }
  // RFC 9052 3.1: crit lists labels a reader must understand, is non-empty and
  // sits in the protected header. This reader understands alg and vds only.
  const crit = sign1.protectedHeader.get(2);
  if (crit !== undefined && (!Array.isArray(crit) || crit.length === 0 || !crit.every((l) => UNDERSTOOD.has(l)))) {
    return { ok: false, stage: "receipt-decode", reason: "a critical header this reader does not understand" };
  }
  if (sign1.unprotected.has(2)) return { ok: false, stage: "receipt-decode", reason: "crit in the unprotected header" };
  const vds = sign1.protectedHeader.get(395);
  if (vds !== expectedVds) return { ok: false, stage: "vds-gate", reason: `vds ${String(vds)} is not ${profile.vdsName}` };
  const vdp = sign1.unprotected.get(396);
  const proofs = vdp instanceof Map ? vdp.get(-1) : undefined;
  if (!Array.isArray(proofs) || proofs.length !== 1 || !(proofs[0] instanceof Uint8Array)) {
    return { ok: false, stage: "receipt-decode", reason: "no single inclusion proof at 396/-1" };
  }
  if (sign1.payload !== null) return { ok: false, stage: "receipt-decode", reason: "receipt payload is not detached" };
  let proof: unknown;
  try {
    proof = decodeCborItem(proofs[0]);
  } catch (err) {
    if (isOwnError(err)) return { ok: false, stage: "receipt-decode", reason: err.message };
    if (allowNativeErrorMessage) {
      return { ok: false, stage: "receipt-decode", reason: err instanceof Error ? err.message : String(err) };
    }
    throw err;
  }
  if (!Array.isArray(proof) || proof.length !== 3) return { ok: false, stage: "receipt-decode", reason: "inclusion proof shape" };
  const [treeSize, leafIndex, path] = proof as [unknown, unknown, unknown];
  if (typeof treeSize !== "number" || typeof leafIndex !== "number" || !Array.isArray(path) || !path.every((p) => p instanceof Uint8Array)) {
    return { ok: false, stage: "receipt-decode", reason: "inclusion proof members" };
  }
  return { ok: true, sign1, vds, treeSize, leafIndex, path: path as Uint8Array[] };
}

/**
 * Checks one receipt for one leaf entry under the service key the reader
 * holds. vds is read from the protected header only.
 */
export function verifyReceipt(receipt: Uint8Array, leafEntry: Uint8Array, publicKeyPem: string): ReceiptCheck {
  const parsed = parseInclusionReceipt(receipt, 1, false, true);
  if (!parsed.ok) return parsed;
  const profile = VDS_MERKLE_PROFILES.get(parsed.vds)!;
  let root: Buffer;
  try {
    root = rootFromInclusionForProfile(leafEntry, parsed.leafIndex, parsed.treeSize, parsed.path, profile);
  } catch (err) {
    return { ok: false, stage: "inclusion", reason: err instanceof Error ? err.message : String(err) };
  }
  let verified = false;
  try {
    verified = verifyCoseSignature(
      parsed.sign1.protectedHeader.get(1),
      publicKeyPem,
      sign1Structure(parsed.sign1.protectedBytes, root),
      parsed.sign1.signature,
    );
  } catch {
    verified = false;
  }
  if (!verified) return { ok: false, stage: "receipt-sig", reason: "signature does not verify over the rebuilt root" };
  // Optional CWT Claims (COSE header 15 / RFC 9597) with iat (CWT claim 6).
  let issuedAtSec: number | undefined;
  const cwt = parsed.sign1.protectedHeader.get(15);
  if (cwt instanceof Map) {
    const iat = cwt.get(6);
    if (typeof iat === "number" && Number.isSafeInteger(iat)) issuedAtSec = iat;
  }
  return issuedAtSec === undefined
    ? { ok: true, root: root.toString("hex"), treeSize: parsed.treeSize, leafIndex: parsed.leafIndex }
    : { ok: true, root: root.toString("hex"), treeSize: parsed.treeSize, leafIndex: parsed.leafIndex, issuedAtSec };
}

export type ReceiptPairStage = ReceiptStage | "receipt-key";
export type ReceiptPairHalf = "classic" | "pq" | "pair";

export type ReceiptPairCheck =
  | { ok: true; root: string; treeSize: number; leafIndex: number; issuedAtSec?: number }
  | { ok: false; half: ReceiptPairHalf; stage: ReceiptPairStage; reason: string };

export type Sha512ReceiptPairInput = {
  receipt: Uint8Array;
  pqReceipt: Uint8Array;
};

export type Sha512ReceiptPairKeys = {
  ed25519PublicKeyPem: string;
  mlDsa87PublicKeyPem: string;
};

type ParsedPairHalf =
  | { ok: true; sign1: Sign1; vds: number; treeSize: number; leafIndex: number; path: Uint8Array[]; issuedAtSec?: number }
  | { ok: false; half: "classic" | "pq"; stage: ReceiptPairStage; reason: string };

function parseSha512PairHalf(raw: unknown, half: "classic" | "pq", expectedAlg: number): ParsedPairHalf {
  if (!types.isUint8Array(raw)) {
    return { ok: false, half, stage: "receipt-decode", reason: "receipt-not-bytes" };
  }
  if (raw.length > MAX_BYTES) return { ok: false, half, stage: "receipt-decode", reason: "cbor-too-large" };
  // A copy in this realm: the decoder below tells byte strings by `instanceof Uint8Array`.
  const parsed = parseInclusionReceipt(new Uint8Array(raw), VDS_RFC9162_SHA512, true, false);
  if (!parsed.ok) return { ok: false, half, stage: parsed.stage, reason: parsed.reason };
  const alg = parsed.sign1.protectedHeader.get(1);
  if (alg !== expectedAlg) {
    return { ok: false, half, stage: "receipt-decode", reason: `alg ${String(alg)} is not expected here` };
  }
  let issuedAtSec: number | undefined;
  if (parsed.sign1.protectedHeader.has(15)) {
    const cwt = parsed.sign1.protectedHeader.get(15);
    if (!(cwt instanceof Map)) {
      return { ok: false, half, stage: "receipt-decode", reason: "cwt-claims-malformed" };
    }
    if (cwt.has(6)) {
      const iat = cwt.get(6);
      if (typeof iat !== "number" || !Number.isSafeInteger(iat) || iat < 0) {
        return { ok: false, half, stage: "receipt-decode", reason: "iat-malformed" };
      }
      issuedAtSec = iat;
    }
  }
  return {
    ok: true,
    sign1: parsed.sign1,
    vds: parsed.vds,
    treeSize: parsed.treeSize,
    leafIndex: parsed.leafIndex,
    path: parsed.path,
    issuedAtSec,
  };
}

function proofsEqual(
  a: { treeSize: number; leafIndex: number; path: readonly Uint8Array[] },
  b: { treeSize: number; leafIndex: number; path: readonly Uint8Array[] },
): boolean {
  if (a.treeSize !== b.treeSize || a.leafIndex !== b.leafIndex || a.path.length !== b.path.length) return false;
  for (let i = 0; i < a.path.length; i += 1) {
    if (!Buffer.from(a.path[i]!).equals(Buffer.from(b.path[i]!))) return false;
  }
  return true;
}

/**
 * Checks a paired Ed25519 + ML-DSA-87 COSE receipt over a SHA-512 RFC 9162
 * Merkle inclusion proof for one 64-octet leaf entry. Both halves are required;
 * malformed input never throws.
 */
export function verifySha512ReceiptPair(
  pair: Sha512ReceiptPairInput,
  leafEntry: Uint8Array,
  keys: Sha512ReceiptPairKeys,
): ReceiptPairCheck {
  try {
    if (pair === null || typeof pair !== "object" || keys === null || typeof keys !== "object") {
      return { ok: false, half: "pair", stage: "receipt-decode", reason: "input-malformed" };
    }
    const receipt: unknown = (pair as { receipt?: unknown }).receipt;
    const pqReceipt: unknown = (pair as { pqReceipt?: unknown }).pqReceipt;
    const entry: unknown = leafEntry;
    const ed25519PublicKeyPem: unknown = (keys as { ed25519PublicKeyPem?: unknown }).ed25519PublicKeyPem;
    const mlDsa87PublicKeyPem: unknown = (keys as { mlDsa87PublicKeyPem?: unknown }).mlDsa87PublicKeyPem;

    // Step 1: leaf entry is 64 octets.
    if (!types.isUint8Array(entry) || entry.length !== 64) {
      return { ok: false, half: "pair", stage: "inclusion", reason: "leaf-entry-size" };
    }

    // Steps 2, 3, 4 completely for the classic half, then for the ML-DSA half.
    const classic = parseSha512PairHalf(receipt, "classic", RECEIPT_SHA512_PAIR_RULES[0].alg);
    if (!classic.ok) return classic;
    const pq = parseSha512PairHalf(pqReceipt, "pq", RECEIPT_SHA512_PAIR_RULES[1].alg);
    if (!pq.ok) return pq;

    // Step 5: equal tree size, leaf index and path (decoded values, in order).
    if (!proofsEqual(classic, pq)) {
      return { ok: false, half: "pair", stage: "inclusion", reason: "proof-mismatch" };
    }

    // Step 6: equal iat, or absent in both.
    if (classic.issuedAtSec !== pq.issuedAtSec) {
      return { ok: false, half: "pair", stage: "receipt-decode", reason: "iat-mismatch" };
    }

    // Step 7: root from the one proof, with hash and node width from the checked VDS map.
    const profile = VDS_MERKLE_PROFILES.get(classic.vds)!;
    let root: Buffer;
    try {
      root = rootFromInclusionForProfile(entry, classic.leafIndex, classic.treeSize, classic.path, profile);
    } catch (err) {
      if (isOwnError(err)) {
        return { ok: false, half: "pair", stage: "inclusion", reason: err.message };
      }
      throw err;
    }

    // Step 8: Ed25519 public key.
    if (typeof ed25519PublicKeyPem !== "string") {
      return { ok: false, half: "classic", stage: "receipt-key", reason: "key-malformed" };
    }
    let ed25519Key: KeyObject;
    try {
      ed25519Key = createPublicKey(ed25519PublicKeyPem);
    } catch {
      return { ok: false, half: "classic", stage: "receipt-key", reason: "key-malformed" };
    }
    if (ed25519Key.asymmetricKeyType !== RECEIPT_SHA512_PAIR_RULES[0].keyType) {
      return { ok: false, half: "classic", stage: "receipt-key", reason: "key-type" };
    }

    // Step 9: ML-DSA-87 runtime support and public key.
    if (!mlDsa87Supported()) {
      return { ok: false, half: "pq", stage: "receipt-key", reason: "ml-dsa-87-unavailable" };
    }
    if (typeof mlDsa87PublicKeyPem !== "string") {
      return { ok: false, half: "pq", stage: "receipt-key", reason: "key-malformed" };
    }
    let mlDsa87Key: KeyObject;
    try {
      mlDsa87Key = createPublicKey(mlDsa87PublicKeyPem);
    } catch {
      return { ok: false, half: "pq", stage: "receipt-key", reason: "key-malformed" };
    }
    if ((mlDsa87Key.asymmetricKeyType as string | undefined) !== RECEIPT_SHA512_PAIR_RULES[1].keyType) {
      return { ok: false, half: "pq", stage: "receipt-key", reason: "key-type" };
    }

    // Step 10: classic signature, then ML-DSA-87 signature (empty context), over the rebuilt root.
    let classicVerified = false;
    try {
      classicVerified = verifySignature(
        null,
        sign1Structure(classic.sign1.protectedBytes, root),
        ed25519Key,
        classic.sign1.signature,
      );
    } catch {
      classicVerified = false;
    }
    if (!classicVerified) {
      return { ok: false, half: "classic", stage: "receipt-sig", reason: "signature does not verify over the rebuilt root" };
    }
    let pqVerified = false;
    try {
      pqVerified = verifySignature(
        null,
        sign1Structure(pq.sign1.protectedBytes, root),
        mlDsa87Key,
        pq.sign1.signature,
      );
    } catch {
      pqVerified = false;
    }
    if (!pqVerified) {
      return { ok: false, half: "pq", stage: "receipt-sig", reason: "signature does not verify over the rebuilt root" };
    }

    return classic.issuedAtSec === undefined
      ? { ok: true, root: root.toString("hex"), treeSize: classic.treeSize, leafIndex: classic.leafIndex }
      : {
          ok: true,
          root: root.toString("hex"),
          treeSize: classic.treeSize,
          leafIndex: classic.leafIndex,
          issuedAtSec: classic.issuedAtSec,
        };
  } catch {
    return { ok: false, half: "pair", stage: "receipt-decode", reason: "input-malformed" };
  }
}

export type CcfReceiptCheck =
  | { ok: true; root: string; commitEvidence: string }
  | { ok: false; stage: ReceiptStage; reason: string };

/**
 * Checks one receipt from a CCF ledger (vds 2, CCF_LEDGER_SHA256) for one
 * claims digest under the service key the reader holds. scitt-ccf-ledger
 * commits to the SHA-256 of the Signed Statement it registered.
 *
 * The inclusion proof at 396/-1 is the CBOR map {1: leaf, 2: path}. The leaf
 * is [internal transaction hash, commit evidence, claims digest] and hashes as
 * SHA-256(hash || SHA-256(evidence) || digest); each path step is
 * [left, node], hashed as SHA-256(node || acc) when left and SHA-256(acc ||
 * node) otherwise. The signature is over the root that yields.
 */
export function verifyCcfReceipt(receipt: Uint8Array, claimsDigest: Uint8Array, publicKeyPem: string): CcfReceiptCheck {
  const read = readCcfReceipt(receipt, claimsDigest);
  if (!read.ok) return read;
  let verified = false;
  try {
    verified = verifyCoseSignature(read.sign1.protectedHeader.get(1), publicKeyPem, sign1Structure(read.sign1.protectedBytes, read.root), read.sign1.signature);
  } catch {
    verified = false;
  }
  if (!verified) return { ok: false, stage: "receipt-sig", reason: "signature does not verify over the rebuilt root" };
  return { ok: true, root: read.root.toString("hex"), commitEvidence: read.commitEvidence };
}

export type CcfReceiptRead =
  | { ok: true; root: Buffer; commitEvidence: string; sign1: Sign1 }
  | { ok: false; stage: ReceiptStage; reason: string };

/**
 * The root a CCF receipt yields for `claimsDigest`, with no key: a receipt
 * that is not for this digest is refused here, and only the signature is left
 * for `verifyCcfReceipt`.
 */
export function readCcfReceipt(receipt: Uint8Array, claimsDigest: Uint8Array): CcfReceiptRead {
  if (claimsDigest.length !== 32) return { ok: false, stage: "inclusion", reason: "claims digest is not 32 octets" };
  let sign1: Sign1;
  try {
    sign1 = decodeSign1(receipt);
  } catch (err) {
    return { ok: false, stage: "receipt-decode", reason: err instanceof Error ? err.message : String(err) };
  }
  const crit = sign1.protectedHeader.get(2);
  if (crit !== undefined && (!Array.isArray(crit) || crit.length === 0 || !crit.every((l) => UNDERSTOOD.has(l)))) {
    return { ok: false, stage: "receipt-decode", reason: "a critical header this reader does not understand" };
  }
  if (sign1.unprotected.has(2)) return { ok: false, stage: "receipt-decode", reason: "crit in the unprotected header" };
  const vds = sign1.protectedHeader.get(395);
  if (vds !== 2) return { ok: false, stage: "vds-gate", reason: `vds ${String(vds)} is not CCF_LEDGER_SHA256` };
  const vdp = sign1.unprotected.get(396);
  const proofs = vdp instanceof Map ? vdp.get(-1) : undefined;
  if (!Array.isArray(proofs) || proofs.length !== 1 || !(proofs[0] instanceof Uint8Array)) {
    return { ok: false, stage: "receipt-decode", reason: "no single inclusion proof at 396/-1" };
  }
  if (sign1.payload !== null) return { ok: false, stage: "receipt-decode", reason: "receipt payload is not detached" };
  let proof: unknown;
  try {
    proof = decodeCborItem(proofs[0]);
  } catch (err) {
    return { ok: false, stage: "receipt-decode", reason: err instanceof Error ? err.message : String(err) };
  }
  const leaf = proof instanceof Map ? proof.get(1) : undefined;
  const path = proof instanceof Map ? proof.get(2) : undefined;
  if (!Array.isArray(leaf) || leaf.length !== 3 || !Array.isArray(path)) {
    return { ok: false, stage: "receipt-decode", reason: "inclusion proof shape" };
  }
  const [internalHash, evidence, leafDigest] = leaf as [unknown, unknown, unknown];
  if (
    !(internalHash instanceof Uint8Array) ||
    internalHash.length !== 32 ||
    typeof evidence !== "string" ||
    !(leafDigest instanceof Uint8Array) ||
    leafDigest.length !== 32
  ) {
    return { ok: false, stage: "receipt-decode", reason: "inclusion proof leaf members" };
  }
  const steps: Array<[boolean, Uint8Array]> = [];
  for (const step of path) {
    if (!Array.isArray(step) || step.length !== 2 || typeof step[0] !== "boolean" || !(step[1] instanceof Uint8Array) || step[1].length !== 32) {
      return { ok: false, stage: "receipt-decode", reason: "inclusion proof path members" };
    }
    steps.push([step[0], step[1]]);
  }
  if (!Buffer.from(leafDigest).equals(Buffer.from(claimsDigest))) {
    return { ok: false, stage: "inclusion", reason: "the receipt commits to another claims digest" };
  }
  let root = sha256(internalHash, sha256(Buffer.from(evidence, "utf8")), leafDigest);
  for (const [left, node] of steps) root = left ? sha256(node, root) : sha256(root, node);
  return { ok: true, root, commitEvidence: evidence, sign1 };
}
