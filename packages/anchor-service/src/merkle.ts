/**
 * RFC 9162 Merkle tree over leaf entries using either SHA-256 or SHA-512.
 * A leaf hashes as H(0x00 || entry); an interior node as H(0x01 || left || right).
 * The tree-head and inclusion path follow RFC 9162 §2.1.1 / §2.1.3.2.
 */
import { createHash } from "node:crypto";
import { types } from "node:util";

/** Closed choice of hash algorithms this Merkle tree supports. */
export type MerkleHash = "sha256" | "sha512";

/** Default hash this Merkle tree uses for leaves and interior nodes (RFC 9162 SHA-256). */
export const MERKLE_HASH: "sha256" = "sha256";

/** SHA-512 hash for the paired-receipt Merkle log. */
export const MERKLE_HASH_SHA512: "sha512" = "sha512";

type MerkleSpec = {
  readonly hash: MerkleHash;
  readonly entryBytes: number;
};

const MERKLE_SPECS: Readonly<Record<MerkleHash, MerkleSpec>> = Object.freeze({
  sha256: Object.freeze({ hash: "sha256", entryBytes: 32 }),
  sha512: Object.freeze({ hash: "sha512", entryBytes: 64 }),
});

function resolveMerkleSpec(hash: unknown): MerkleSpec {
  if (hash === "sha256") return MERKLE_SPECS.sha256;
  if (hash === "sha512") return MERKLE_SPECS.sha512;
  throw new Error("merkle-hash-unsupported");
}

function digest(hash: MerkleHash, ...parts: Uint8Array[]): Buffer {
  return createHash(hash).update(Buffer.concat(parts)).digest();
}

/** SHA-256 leaf hash. Takes the entry only, so `entries.map(leafHash)` keeps working. */
export function leafHash(entry: Uint8Array): Buffer {
  return digest("sha256", Buffer.of(0x00), entry);
}

/** SHA-512 leaf hash. */
export function leafHashSha512(entry: Uint8Array): Buffer {
  return digest("sha512", Buffer.of(0x00), entry);
}

function nodeHash(left: Uint8Array, right: Uint8Array, hash: MerkleHash): Buffer {
  return digest(hash, Buffer.of(0x01), left, right);
}

/** Largest power of two strictly less than `n` (n >= 2). */
function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function treeHeadOf(hash: MerkleHash, leafHashes: readonly Uint8Array[]): Buffer {
  const walk = (leaves: readonly Uint8Array[]): Buffer => {
    if (leaves.length === 0) return digest(hash);
    if (leaves.length === 1) return Buffer.from(leaves[0]!);
    const k = largestPowerOfTwoLessThan(leaves.length);
    return nodeHash(walk(leaves.slice(0, k)), walk(leaves.slice(k)), hash);
  };
  return walk(leafHashes);
}

/** SHA-256 Merkle tree hash of `leafHashes` (already leaf-hashed). Empty -> SHA-256(""). */
export function treeHead(leafHashes: readonly Uint8Array[]): Buffer {
  return treeHeadOf("sha256", leafHashes);
}

/** SHA-512 Merkle tree hash of `leafHashes` (already leaf-hashed). Empty -> SHA-512(""). */
export function treeHeadSha512(leafHashes: readonly Uint8Array[]): Buffer {
  return treeHeadOf("sha512", leafHashes);
}

function inclusionPathOf(hash: MerkleHash, leafIndex: number, leafHashes: readonly Uint8Array[]): Buffer[] {
  if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= leafHashes.length) {
    throw new Error("inclusion-index");
  }
  const path: Buffer[] = [];
  const walk = (index: number, leaves: readonly Uint8Array[]): Buffer => {
    if (leaves.length === 1) return Buffer.from(leaves[0]!);
    const k = largestPowerOfTwoLessThan(leaves.length);
    if (index < k) {
      const left = walk(index, leaves.slice(0, k));
      const right = treeHeadOf(hash, leaves.slice(k));
      path.push(Buffer.from(right));
      return nodeHash(left, right, hash);
    }
    const left = treeHeadOf(hash, leaves.slice(0, k));
    const right = walk(index - k, leaves.slice(k));
    path.push(Buffer.from(left));
    return nodeHash(left, right, hash);
  };
  walk(leafIndex, leafHashes);
  return path;
}

/**
 * Inclusion path for `leafIndex` in a SHA-256 tree of these leaf hashes. Each step is
 * the sibling the verifier pairs with the running hash (RFC 9162 §2.1.3.2).
 */
export function inclusionPath(leafIndex: number, leafHashes: readonly Uint8Array[]): Buffer[] {
  return inclusionPathOf("sha256", leafIndex, leafHashes);
}

/** Inclusion path for `leafIndex` in a SHA-512 tree of these leaf hashes. */
export function inclusionPathSha512(leafIndex: number, leafHashes: readonly Uint8Array[]): Buffer[] {
  return inclusionPathOf("sha512", leafIndex, leafHashes);
}

export type LogLeaf = {
  /** Leaf entry: 32 octets for a SHA-256 log, 64 octets for a SHA-512 log. */
  entry: Buffer;
  ownerId: string;
  atMs: number;
};

/** In-memory RFC 9162 log rebuilt from the append-only store. */
export class MerkleLog {
  private readonly leaves: LogLeaf[] = [];
  private readonly hashes: Buffer[] = [];

  /** Hash of this log ("sha256" or "sha512"): an own member, fixed at construction and not enumerable. */
  declare readonly hash: MerkleHash;

  constructor(hash: MerkleHash = MERKLE_HASH) {
    Object.defineProperty(this, "hash", {
      value: resolveMerkleSpec(hash).hash,
      enumerable: false,
      writable: false,
      configurable: false,
    });
  }

  get size(): number {
    return this.leaves.length;
  }

  /** A copy of the leaf: a caller that changes it does not change the log. */
  leafAt(index: number): LogLeaf {
    const leaf = this.leaves[index];
    if (!leaf) throw new Error("leaf-index");
    return { ...leaf, entry: Buffer.from(leaf.entry) };
  }

  /** First leaf index for this owner and entry, or -1. */
  findLeaf(ownerId: string, entryHex: string): number {
    for (let i = 0; i < this.leaves.length; i += 1) {
      const leaf = this.leaves[i]!;
      if (leaf.ownerId === ownerId && leaf.entry.toString("hex") === entryHex) return i;
    }
    return -1;
  }

  append(leaf: LogLeaf): number {
    // The log keeps its own copy of the entry it checked and hashes that copy, both before either
    // list grows: a refused leaf leaves the log as it was, and the kept leaves always give the root.
    const given: unknown = leaf.entry;
    if (!types.isUint8Array(given) || given.length !== MERKLE_SPECS[this.hash].entryBytes) {
      throw new Error("leaf-entry-size");
    }
    const entry = Buffer.from(given);
    const { ownerId, atMs } = leaf;
    const hashed = this.hash === "sha512" ? leafHashSha512(entry) : leafHash(entry);
    const index = this.leaves.length;
    this.leaves.push({ entry, ownerId, atMs });
    this.hashes.push(hashed);
    return index;
  }

  root(): Buffer {
    return treeHeadOf(this.hash, this.hashes);
  }

  proof(leafIndex: number): { treeSize: number; leafIndex: number; path: Buffer[]; root: Buffer } {
    const treeSize = this.hashes.length;
    const path = inclusionPathOf(this.hash, leafIndex, this.hashes);
    return { treeSize, leafIndex, path, root: treeHeadOf(this.hash, this.hashes) };
  }
}
