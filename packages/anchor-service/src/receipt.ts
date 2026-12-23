/**
 * Issues COSE Sign1 receipts (RFC 9943) over an RFC 9162 inclusion proof for
 * one leaf entry. The payload is detached: it is the tree root the verifier
 * rebuilds from the leaf and the path.
 */
import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";

import { VDS_RFC9162_SHA512, mlDsa87Supported } from "@verax-ai/proxy";

import { CborTag, encodeCbor, sign1Structure } from "./cbor.ts";
import type { MerkleLog } from "./merkle.ts";

export type IssuedReceipt = {
  receipt: Buffer;
  treeSize: number;
  leafIndex: number;
  root: Buffer;
};

export type ReceiptPairKeys = {
  ed25519PrivateKeyPem: string;
  mlDsa87PrivateKeyPem: string;
};

export type IssuedReceiptPair = {
  receipt: Buffer;
  pqReceipt: Buffer;
  treeSize: number;
  leafIndex: number;
  root: Buffer;
};

export function publicKeyPemFromPrivate(privateKeyPem: string): string {
  return createPublicKey(createPrivateKey(privateKeyPem)).export({ type: "spki", format: "pem" }).toString();
}

function parsePrivateKey(privateKeyPem: unknown, expectedType: "ed25519" | "ml-dsa-87"): KeyObject {
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(privateKeyPem as string);
  } catch {
    throw new Error("receipt-key-malformed");
  }
  if ((privateKey.asymmetricKeyType as string | undefined) !== expectedType) {
    throw new Error("receipt-key-type");
  }
  return privateKey;
}

/**
 * Issues one COSE_Sign1 receipt (alg -8, VDS 1) over a SHA-256 Merkle log.
 * Refuses a log whose root is not 32 octets, as a SHA-512 log's is not
 * (`receipt-log-hash`), a malformed key (`receipt-key-malformed`), or any non-Ed25519 key (`receipt-key-type`).
 * Refusing external callers that pass another key type is intended.
 */
export function issueReceipt(log: MerkleLog, leafIndex: number, privateKeyPem: string): IssuedReceipt {
  const privateKey = parsePrivateKey(privateKeyPem, "ed25519");
  const { treeSize, path, root } = log.proof(leafIndex);
  if (root.length !== 32) throw new Error("receipt-log-hash");
  // IANA COSE Header Parameters: "CWT Claims" label 15 (RFC 9597).
  // IANA CWT Claims: "iat" (Issued At) claim key 6.
  const iat = Math.floor(Date.now() / 1000);
  const protectedBytes = encodeCbor(
    new Map<unknown, unknown>([
      [1, -8],
      [395, 1],
      [15, new Map<unknown, unknown>([[6, iat]])],
    ]),
  );
  const proofBytes = encodeCbor([treeSize, leafIndex, path]);
  const unprotected = new Map<unknown, unknown>([[396, new Map<unknown, unknown>([[-1, [proofBytes]]])]]);
  const signature = sign(null, sign1Structure(protectedBytes, root), privateKey);
  const receipt = encodeCbor(new CborTag(18, [protectedBytes, unprotected, null, new Uint8Array(signature)]));
  return { receipt, treeSize, leafIndex, root };
}

/**
 * Issues a paired Ed25519 (alg -8) and ML-DSA-87 (alg -50) receipt over a
 * SHA-512 Merkle log, both carrying `VDS_RFC9162_SHA512`, one inclusion proof,
 * and one `iat`. Validates the log hash, ML-DSA-87 runtime support, and both
 * keys before the first signature.
 */
export function issueReceiptPair(log: MerkleLog, leafIndex: number, keys: ReceiptPairKeys): IssuedReceiptPair {
  if (log.hash !== "sha512") throw new Error("receipt-log-hash");
  if (!mlDsa87Supported()) throw new Error("ml-dsa-87-unavailable");
  if (!keys || typeof keys !== "object") throw new Error("receipt-key-malformed");
  const ed25519Key = parsePrivateKey(keys.ed25519PrivateKeyPem, "ed25519");
  const mlDsa87Key = parsePrivateKey(keys.mlDsa87PrivateKeyPem, "ml-dsa-87");
  const { treeSize, path, root } = log.proof(leafIndex);
  const iat = Math.floor(Date.now() / 1000);
  const proofBytes = encodeCbor([treeSize, leafIndex, path]);
  const unprotected = new Map<unknown, unknown>([[396, new Map<unknown, unknown>([[-1, [proofBytes]]])]]);

  const protectedBytes = encodeCbor(
    new Map<unknown, unknown>([
      [1, -8],
      [395, VDS_RFC9162_SHA512],
      [15, new Map<unknown, unknown>([[6, iat]])],
    ]),
  );
  const signature = sign(null, sign1Structure(protectedBytes, root), ed25519Key);
  const receipt = encodeCbor(new CborTag(18, [protectedBytes, unprotected, null, new Uint8Array(signature)]));

  const pqProtectedBytes = encodeCbor(
    new Map<unknown, unknown>([
      [1, -50],
      [395, VDS_RFC9162_SHA512],
      [15, new Map<unknown, unknown>([[6, iat]])],
    ]),
  );
  const pqSignature = sign(null, sign1Structure(pqProtectedBytes, root), mlDsa87Key);
  const pqReceipt = encodeCbor(new CborTag(18, [pqProtectedBytes, unprotected, null, new Uint8Array(pqSignature)]));

  return { receipt, pqReceipt, treeSize, leafIndex, root };
}
