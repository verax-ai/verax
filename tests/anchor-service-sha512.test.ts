import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import {
  existsSync,
  fstatSync,
  fsyncSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { createServer as createHttpServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { cborMap, encodeCbor, fixtureEd25519Pems } from "@cedulon/cose";
import {
  anchorEntryHash,
  anchorEntryHashSha512,
  checkpointStatement,
  checkpointStatementSha512,
  mlDsa87Supported,
  readIssuerChain,
  verifyReceipt,
  verifySha512ReceiptPair,
  type Sha512ReceiptPairKeys as ReceiptPairKeys,
} from "@verax-ai/proxy";
import { readAnchorEntries } from "../packages/proxy/src/anchors.ts";
import { readCheckpointStatementSha512 } from "../packages/proxy/src/signed-statement.ts";
import { decodeSign1, sign1Structure } from "../packages/proxy/src/transparency-receipt.ts";
import { CborTag, encodeCbor as encodeServiceCbor } from "../packages/anchor-service/src/cbor.ts";
import {
  EX_USAGE,
  MLDSA87_RUNTIME_UNSUPPORTED,
  MerkleLog,
  StoreUnavailableError,
  issueReceiptPair,
  loadConfig,
  openStore,
  openStoreSha512,
  parseStoreLine,
  startService,
  type RunningService,
  type ServiceConfig,
} from "../packages/anchor-service/src/index.ts";
import { storeLockPath } from "../packages/anchor-service/src/store-lock.ts";
import * as bodyEntry from "../packages/body/src/index.ts";
import {
  registerCheckpoint,
  registerCheckpointSha512,
  registerStatement,
  registerStatementSha512,
} from "../packages/body/src/anchor-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = join(root, "packages", "anchor-service", "src", "cli.ts");
const chainPem = readFileSync(join(root, "tests", "fixtures", "scitt-issuer", "chain.pem"), "utf8");
const issuerChain = readIssuerChain(chainPem);
const fixtureEd = fixtureEd25519Pems();

const REQUIRE_MLDSA = process.env.VERAX_REQUIRE_MLDSA === "1";

function requireMlDsa(t: { skip: (msg?: string) => void }): boolean {
  if (mlDsa87Supported()) return true;
  if (REQUIRE_MLDSA) {
    assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but this runtime does not support ML-DSA-87");
  }
  t.skip("runtime does not report ML-DSA-87 key type");
  return false;
}

const TOKEN = "test-sha512-anchor-token-20chars";
const TOKEN_HASH = createHash("sha256").update(TOKEN, "utf8").digest("hex");
const FIXED_64_A = "0123456789abcdef".repeat(4);
const FIXED_64_B = "fedcba9876543210".repeat(4);
const FIXED_128_A = "0123456789abcdef".repeat(8);
const FIXED_128_B = "fedcba9876543210".repeat(8);
const FIXED_128_C = "00112233445566778899aabbccddeeff".repeat(4);
const TEST_LOCK_BEAT_MS = 40;

// Base pins measured on unmodified 7bdf492.
const BASE_V1_STORE_BYTES =
  '{"v":1,"index":0,"prev":"0000000000000000000000000000000000000000000000000000000000000000","leaf_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","owner_id":"owner-a","at_ms":1700000000000}\n' +
  '{"v":1,"index":1,"prev":"042f92b310c3d136c5ebd3717d5d68e7d91df379a470d099ae9a0215d09b9801","leaf_hash":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","owner_id":"owner-b","at_ms":1700000001000}\n';

const BASE_PARSED_LINE_0 = {
  v: 1,
  index: 0,
  prev: "0000000000000000000000000000000000000000000000000000000000000000",
  leaf_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  owner_id: "owner-a",
  at_ms: 1700000000000,
};

const BASE_PARSED_LINE_1 = {
  v: 1,
  index: 1,
  prev: "042f92b310c3d136c5ebd3717d5d68e7d91df379a470d099ae9a0215d09b9801",
  leaf_hash: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  owner_id: "owner-b",
  at_ms: 1700000001000,
};

const BASE_PARSE_ERRORS = {
  notJson: "store line 3 is not JSON",
  notObject: "store line 3 is not a store row",
  oldFormat: "store is in an old format without line index and prev hash; start a new store file",
  badVersion: "store line 3 has an unsupported version",
  badIndex: "store line 3 has a bad index",
  badPrev: "store line 3 has a bad prev",
  badLeaf: "store line 3 has a bad leaf_hash",
  badOwner: "store line 3 has a bad owner_id",
  badAtMs: "store line 3 has a bad at_ms",
  extraField: "store line 3 has unexpected fields",
};

const BASE_REGISTER_ENTRY_HASH = "4884fdaafea47c29fea7159d0daddd9c085d6200e1359e85bb81736af6b7c837";
const BASE_REGISTER_KEYS = ["receipt_b64", "entry_hash", "leaf_index", "tree_size"];

const BASE_RC_VALID_UNCHECKED = {
  ok: true,
  checked: false,
  row: {
    v: 1,
    checkpointHash: FIXED_64_A,
    service: "https://ts.example",
    route: "register",
    entryHash: BASE_REGISTER_ENTRY_HASH,
    leafIndex: 0,
    treeSize: 1,
    receiptB64: "YWJj",
    atMs: 1700000005000,
  },
};

const BASE_RC_NON_CANONICAL_B64 = {
  ok: true,
  checked: false,
  row: {
    v: 1,
    checkpointHash: FIXED_64_A,
    service: "https://ts.example",
    route: "register",
    entryHash: BASE_REGISTER_ENTRY_HASH,
    leafIndex: 0,
    treeSize: 1,
    receiptB64: "YWJj!",
    atMs: 1700000005000,
  },
};

const BASE_RC_LEAF_EQ_SIZE = {
  ok: true,
  checked: false,
  row: {
    v: 1,
    checkpointHash: FIXED_64_A,
    service: "https://ts.example",
    route: "register",
    entryHash: BASE_REGISTER_ENTRY_HASH,
    leafIndex: 1,
    treeSize: 1,
    receiptB64: "YWJj",
    atMs: 1700000005000,
  },
};

const BASE_RC_WRONG_RECEIPT = {
  ok: false,
  reason: "wrong-receipt",
  message: "the service answered with a receipt for another entry, or no receipt",
};

const BASE_RC_UNVERIFIED = {
  ok: false,
  reason: "receipt-unverified",
  message: "receipt does not verify under the service key",
};

const BASE_RC_404 = {
  ok: false,
  reason: "unreachable",
  message: "HTTP 404",
};

const BASE_RC_401 = {
  ok: false,
  reason: "unauthorized",
  message: "HTTP 401",
};

const BASE_RC_DUP = {
  ok: false,
  reason: "register-answer-repeated-member",
  message: "register-answer-repeated-member",
};

const BASE_RS_STATEMENT_B64 =
  "0oRZA5ulAScPogF4V2RpZDp4NTA5OjA6c2hhMjU2OkM5T1RrZjJiQ0x6UHBkd3k0TmFaaUFJWENJTC1EQnVoLS1KUGxBdWlBcFE6OnN1YmplY3Q6Q046dmVyYXgtd2l0bmVzcwJ4TXZlcmF4LWxlZGdlcjowNmUzZmQ4ZmRhMjliYjYwYWI1OTU1N2RlNjFlZGIwYWVjZGIyMzExMzRiZTMwZTc1YjQ1NWY4ZTFiNzkyZmE5GCGCWQFgMIIBXDCCAQ6gAwIBAgIUc9wDA3zxyT+9H1dmUgQerDCr684wBQYDK2VwMCAxHjAcBgNVBAMMFVZlcmF4IFRlc3QgV2l0bmVzcyBDQTAgFw0yNjExMDYxNDAzNTFaGA8yMTI2MTAxMzE0MDM1MVowGDEWMBQGA1UEAwwNdmVyYXgtd2l0bmVzczAqMAUGAytlcAMhANdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Eao2AwXjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUWyeqVYkXl3DkdXWxYqHe2XuL/G0wHwYDVR0jBBgwFoAUaVJ8njnZPFo7K1/xKURZPEXnbnQwBQYDK2VwA0EAkGk2SMjzKCewPFuTyTAZ18QQuZmqz4aPItl78BADF152ayRyYpHi5+DbGkV/gsVODImQMP3Q344XY1oBAIjRAVkBazCCAWcwggEZoAMCAQICFA8pJnt/qZMGUTyK7w8zOgRCvkv9MAUGAytlcDAgMR4wHAYDVQQDDBVWZXJheCBUZXN0IFdpdG5lc3MgQ0EwIBcNMjYxMTA2MTQwMzUxWhgPMjEyNjEwMTMxNDAzNTFaMCAxHjAcBgNVBAMMFVZlcmF4IFRlc3QgV2l0bmVzcyBDQTAqMAUGAytlcAMhAKgiNOkG0cdckfpL6mD4LHgg2NXEdLjejbmtnPGcYKEYo2MwYTAdBgNVHQ4EFgQUaVJ8njnZPFo7K1/xKURZPEXnbnQwHwYDVR0jBBgwFoAUaVJ8njnZPFo7K1/xKURZPEXnbnQwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwBQYDK2VwA0EAGcepMUq0QHZbbqu1261tpsu6AC5O6/SWHeiXvAEPiDcOpvThCG/ifvBKfkJZfWVvtzsf53lJOJi7oWu+bwKWCxkBAi8ZAQNwYXBwbGljYXRpb24vY29zZaBYIAEjRWeJq83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vWEA96n2Q79AvbobiOqXg8zFhEKtMpc61ihU07xEQ1zDXwSo9lAhYA0wsrbbyNFBeNuvZ+A3jtyqwkZqX46hM5OYM";
const BASE_RS_RECEIPT_B64 =
  "0oRHogEnGQGLAqEZAYyhIIFYV6IBg1ggERERERERERERERERERERERERERERERERERERERERERFtZXZpZGVuY2UtYmFzZVggwgQDMKml0yqYfs0dupEJJNoFx8uc1l46acL75e6XSk8CgPZYQB8HsBiVi1UQd6/pP6n5ezIZ3jQvv51zXBndzhfTIEA03qu6J3EgZvBTufPJIv0GgnIFq7po07+lrUb8FBqUKgI=";

function sha256(buf: Buffer | Uint8Array | string): Buffer {
  return createHash("sha256").update(buf).digest();
}

function sha512(buf: Buffer | Uint8Array | string): Buffer {
  return createHash("sha512").update(buf).digest();
}

function sha512LeafHash(entry: Uint8Array): Buffer {
  return sha512(Buffer.concat([Buffer.of(0x00), entry]));
}

function sha512NodeHash(left: Uint8Array, right: Uint8Array): Buffer {
  return sha512(Buffer.concat([Buffer.of(0x01), left, right]));
}

function genEd25519(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function genMlDsa87(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = (
    generateKeyPairSync as unknown as (type: string) => {
      privateKey: { export: (opts: { type: string; format: string }) => string | Buffer };
      publicKey: { export: (opts: { type: string; format: string }) => string | Buffer };
    }
  )("ml-dsa-87");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function writeSecret(path: string, content: string): void {
  writeFileSync(path, content, { encoding: "utf8", mode: 0o600 });
}

function makeConfig(
  storePath: string,
  opts: {
    ed?: { privateKeyPem: string; publicKeyPem: string };
    mlDsa87Key?: { privateKeyPem: string; publicKeyPem: string };
    port?: number;
    ratePerMinute?: number;
  } = {},
): ServiceConfig {
  const ed = opts.ed ?? genEd25519();
  const pq = opts.mlDsa87Key;
  return {
    tokens: new Map([[TOKEN_HASH, "owner-a"]]),
    privateKeyPem: ed.privateKeyPem,
    publicKeyPem: ed.publicKeyPem,
    ...(pq ? { mlDsa87Key: pq } : {}),
    storePath,
    host: "127.0.0.1",
    port: opts.port ?? 0,
    ratePerMinute: opts.ratePerMinute ?? 60,
    headersTimeoutMs: 10_000,
    requestTimeoutMs: 30_000,
    keepAliveTimeoutMs: 5_000,
    maxConnections: 64,
  };
}

async function rejectsStartService(
  config: ServiceConfig,
  options: Parameters<typeof startService>[1],
  expected: RegExp | ((err: unknown) => boolean),
): Promise<void> {
  let started: RunningService | null = null;
  try {
    await assert.rejects(async () => {
      started = await startService(config, options);
    }, expected);
  } finally {
    if (started !== null) {
      try {
        await (started as RunningService).close();
      } catch {
        /* best effort cleanup on unexpected start */
      }
    }
  }
}

async function postJson(
  url: string,
  body: unknown,
  token: string | null = TOKEN,
): Promise<{ status: number; json: Record<string, unknown>; text: string }> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token !== null) headers.authorization = `Bearer ${token}`;
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: JSON.parse(text) as Record<string, unknown>, text };
}

function ccfReceiptFor(
  claimsDigest: Uint8Array,
  privateKey: Parameters<typeof nodeSign>[2],
  alg = -8,
): Uint8Array<ArrayBuffer> {
  const internalHash = Buffer.alloc(32, 0x11);
  const evidence = "evidence-base";
  const evidenceHash = sha256(Buffer.from(evidence, "utf8"));
  const rootHash = sha256(Buffer.concat([internalHash, evidenceHash, claimsDigest]));
  const protectedBytes = encodeCbor(
    cborMap([
      [1, alg],
      [395, 2],
    ]),
  );
  const proofBytes = encodeCbor(
    cborMap([
      [1, [new Uint8Array(internalHash), evidence, new Uint8Array(claimsDigest)]],
      [2, []],
    ]),
  );
  const unprotected = cborMap([[396, cborMap([[-1, [new Uint8Array(proofBytes)]]])]]);
  const toSign = sign1Structure(protectedBytes, rootHash);
  const signature =
    alg === -8
      ? new Uint8Array(nodeSign(null, toSign, privateKey))
      : new Uint8Array(nodeSign("sha256", toSign, { key: privateKey as never, dsaEncoding: "ieee-p1363" }));
  return new Uint8Array(Buffer.concat([Buffer.of(0xd2), encodeCbor([protectedBytes, unprotected, null, signature])]));
}

function flipLastSignatureByte(receiptBytes: Uint8Array): Buffer {
  const s = decodeSign1(receiptBytes);
  const sig = Buffer.from(s.signature);
  sig[sig.length - 1] = sig[sig.length - 1]! ^ 0xff;
  return encodeServiceCbor(
    new CborTag(18, [Buffer.from(s.protectedBytes), s.unprotected, s.payload, new Uint8Array(sig)]),
  );
}

function readSingleV3Row(row: unknown) {
  const dir = mkdtempSync(join(tmpdir(), "verax-v3-row-"));
  try {
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify(row)}\n`, "utf8");
    return readAnchorEntries(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The store holds exactly one complete line, the first of its chain, for `leafHash` under owner-a. */
function assertOnlyRow(path: string, v: 1 | 2, leafHash: string): void {
  const text = readFileSync(path, "utf8");
  assert.equal(text.indexOf("\n"), text.length - 1);
  const row = JSON.parse(text) as Record<string, unknown>;
  assert.equal(Number.isSafeInteger(row.at_ms), true);
  assert.deepEqual(row, {
    v,
    index: 0,
    prev: "0".repeat(v === 1 ? 64 : 128),
    leaf_hash: leafHash,
    owner_id: "owner-a",
    at_ms: row.at_ms,
  });
}

describe("MRK2: SHA-512 route registration and capsule_id grammar", () => {
  it("registers 128-hex identities, verifies pairs against computed SHA-512 roots, and refuses wrong widths/case/arrays", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-mrk2-"));
    const sha512Store = join(dir, "s512", "store.jsonl");
    const sha256Store = join(dir, "s256", "store.jsonl");
    mkdirSync(dirname(sha512Store), { recursive: true });
    mkdirSync(dirname(sha256Store), { recursive: true });

    const ed = genEd25519();
    const pq = genMlDsa87();
    const svc512 = await startService(makeConfig(sha512Store, { ed, mlDsa87Key: pq }), {
      lockBeatMs: TEST_LOCK_BEAT_MS,
    });
    const svc256 = await startService(makeConfig(sha256Store, { ed }), {
      lockBeatMs: TEST_LOCK_BEAT_MS,
    });
    try {
      assert.equal(svc512.mlDsa87PublicKeyPem, pq.publicKeyPem);
      assert.equal(svc256.mlDsa87PublicKeyPem, undefined);

      // Register first 128-hex identity
      const res1 = await postJson(`${svc512.url}/register-sha512`, { capsule_id: FIXED_128_A });
      assert.equal(res1.status, 200);
      assert.deepEqual(
        Object.keys(res1.json).sort(),
        ["entry_hash", "leaf_index", "pq_receipt_b64", "receipt_b64", "tree_size"],
      );
      const expectedEntry1 = sha512(Buffer.from(FIXED_128_A, "hex"));
      assert.equal(res1.json.entry_hash, expectedEntry1.toString("hex"));
      assert.equal(res1.json.leaf_index, 0);
      assert.equal(res1.json.tree_size, 1);

      const pairCheck1 = verifySha512ReceiptPair(
        {
          receipt: Buffer.from(res1.json.receipt_b64 as string, "base64"),
          pqReceipt: Buffer.from(res1.json.pq_receipt_b64 as string, "base64"),
        },
        expectedEntry1,
        { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
      );
      assert.equal(pairCheck1.ok, true);
      if (pairCheck1.ok) {
        assert.equal(pairCheck1.treeSize, 1);
        assert.equal(pairCheck1.leafIndex, 0);
        assert.equal(pairCheck1.root, sha512LeafHash(expectedEntry1).toString("hex"));
      }

      // Register second 128-hex identity and check 2-leaf root
      const res2 = await postJson(`${svc512.url}/register-sha512`, { capsule_id: FIXED_128_B });
      assert.equal(res2.status, 200);
      const expectedEntry2 = sha512(Buffer.from(FIXED_128_B, "hex"));
      assert.equal(res2.json.entry_hash, expectedEntry2.toString("hex"));
      assert.equal(res2.json.leaf_index, 1);
      assert.equal(res2.json.tree_size, 2);

      const pairCheck2 = verifySha512ReceiptPair(
        {
          receipt: Buffer.from(res2.json.receipt_b64 as string, "base64"),
          pqReceipt: Buffer.from(res2.json.pq_receipt_b64 as string, "base64"),
        },
        expectedEntry2,
        { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
      );
      assert.equal(pairCheck2.ok, true);
      if (pairCheck2.ok) {
        assert.equal(pairCheck2.treeSize, 2);
        assert.equal(pairCheck2.leafIndex, 1);
        const expectedRoot2 = sha512NodeHash(sha512LeafHash(expectedEntry1), sha512LeafHash(expectedEntry2));
        assert.equal(pairCheck2.root, expectedRoot2.toString("hex"));
      }

      // Invalid capsule_id on /register-sha512 leaves store unchanged
      const storeBytes512Before = readFileSync(sha512Store, "utf8");
      for (const bad of [FIXED_64_A, FIXED_128_A.toUpperCase(), [FIXED_128_A]]) {
        const badRes = await postJson(`${svc512.url}/register-sha512`, { capsule_id: bad });
        assert.equal(badRes.status, 400);
        assert.deepEqual(badRes.json, { error: "bad-capsule-id" });
      }
      assert.equal(readFileSync(sha512Store, "utf8"), storeBytes512Before);

      // Invalid capsule_id on /register leaves store unchanged
      const storeBytes256Before = readFileSync(sha256Store, "utf8");
      for (const bad of [FIXED_128_A, FIXED_64_A.toUpperCase(), [FIXED_64_A]]) {
        const badRes = await postJson(`${svc256.url}/register`, { capsule_id: bad });
        assert.equal(badRes.status, 400);
        assert.deepEqual(badRes.json, { error: "bad-capsule-id" });
      }
      assert.equal(readFileSync(sha256Store, "utf8"), storeBytes256Before);
    } finally {
      await svc512.close();
      await svc256.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Routes, isolation, locks, and side-by-side instances", () => {
  it("each instance rejects the other route with 404 before auth, and /register keeps exact 4 members", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-routes-"));
    const s512 = join(dir, "a", "store.jsonl");
    const s256 = join(dir, "b", "store.jsonl");
    mkdirSync(dirname(s512), { recursive: true });
    mkdirSync(dirname(s256), { recursive: true });

    const ed = genEd25519();
    const pq = genMlDsa87();
    const svc512 = await startService(makeConfig(s512, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS });
    const svc256 = await startService(makeConfig(s256, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS });
    try {
      // Other route with valid token and with no token -> 404 not-found
      for (const tok of [TOKEN, null]) {
        const r512 = await postJson(`${svc512.url}/register`, { capsule_id: FIXED_64_A }, tok);
        assert.equal(r512.status, 404);
        assert.deepEqual(r512.json, { error: "not-found" });

        const r256 = await postJson(`${svc256.url}/register-sha512`, { capsule_id: FIXED_128_A }, tok);
        assert.equal(r256.status, 404);
        assert.deepEqual(r256.json, { error: "not-found" });
      }

      // Pin: /register returns exact 4 base members
      const classic = await postJson(`${svc256.url}/register`, { capsule_id: FIXED_64_A });
      assert.equal(classic.status, 200);
      assert.deepEqual(Object.keys(classic.json), BASE_REGISTER_KEYS);
      assert.equal(classic.json.entry_hash, BASE_REGISTER_ENTRY_HASH);
      assert.equal(classic.json.leaf_index, 0);
      assert.equal(classic.json.tree_size, 1);
    } finally {
      await svc512.close();
      await svc256.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("isolates append latch, rate limits, store lock contention, and close between two instances", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-side-by-side-"));
    const ed = genEd25519();
    const pq = genMlDsa87();
    const toClose: RunningService[] = [];
    try {
      // 1. Append fails on SHA-512 -> latches SHA-512 only; SHA-256 continues with its own line and rate
      const s512a = join(dir, "latch1-512", "store.jsonl");
      const s256a = join(dir, "latch1-256", "store.jsonl");
      mkdirSync(dirname(s512a), { recursive: true });
      mkdirSync(dirname(s256a), { recursive: true });
      const svc512a = await startService(makeConfig(s512a, { ed, mlDsa87Key: pq, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
        appendRow: () => {
          throw new Error("disk full");
        },
      });
      toClose.push(svc512a);
      const svc256a = await startService(makeConfig(s256a, { ed, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(svc256a);

      assert.equal((await postJson(`${svc512a.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 500);
      assert.equal((await postJson(`${svc512a.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 503);

      const ok256 = await postJson(`${svc256a.url}/register`, { capsule_id: FIXED_64_A });
      assert.equal(ok256.status, 200);
      const v256 = verifyReceipt(
        Buffer.from(ok256.json.receipt_b64 as string, "base64"),
        Buffer.from(anchorEntryHash(FIXED_64_A, "register"), "hex"),
        ed.publicKeyPem,
      );
      assert.equal(v256.ok, true);
      assertOnlyRow(s256a, 1, anchorEntryHash(FIXED_64_A, "register"));
      // Rate limit of 1 on svc256a is now spent
      assert.equal((await postJson(`${svc256a.url}/register`, { capsule_id: FIXED_64_B })).status, 429);

      // 2. Append fails on SHA-256 -> latches SHA-256 only; SHA-512 continues with its own line and rate
      const s512b = join(dir, "latch2-512", "store.jsonl");
      const s256b = join(dir, "latch2-256", "store.jsonl");
      mkdirSync(dirname(s512b), { recursive: true });
      mkdirSync(dirname(s256b), { recursive: true });
      const svc256b = await startService(makeConfig(s256b, { ed, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
        appendRow: () => {
          throw new Error("disk full");
        },
      });
      toClose.push(svc256b);
      const svc512b = await startService(makeConfig(s512b, { ed, mlDsa87Key: pq, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(svc512b);

      assert.equal((await postJson(`${svc256b.url}/register`, { capsule_id: FIXED_64_A })).status, 500);
      assert.equal((await postJson(`${svc256b.url}/register`, { capsule_id: FIXED_64_A })).status, 503);

      const ok512 = await postJson(`${svc512b.url}/register-sha512`, { capsule_id: FIXED_128_A });
      assert.equal(ok512.status, 200);
      const v512 = verifySha512ReceiptPair(
        {
          receipt: Buffer.from(ok512.json.receipt_b64 as string, "base64"),
          pqReceipt: Buffer.from(ok512.json.pq_receipt_b64 as string, "base64"),
        },
        Buffer.from(anchorEntryHashSha512(FIXED_128_A), "hex"),
        { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
      );
      assert.equal(v512.ok, true);
      assertOnlyRow(s512b, 2, anchorEntryHashSha512(FIXED_128_A));
      assert.equal((await postJson(`${svc512b.url}/register-sha512`, { capsule_id: FIXED_128_B })).status, 429);

      // 3. Used-up rate in one does not count in the other (both directions)
      const s512r = join(dir, "rate-512", "store.jsonl");
      const s256r = join(dir, "rate-256", "store.jsonl");
      mkdirSync(dirname(s512r), { recursive: true });
      mkdirSync(dirname(s256r), { recursive: true });
      const r512 = await startService(makeConfig(s512r, { ed, mlDsa87Key: pq, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(r512);
      const r256 = await startService(makeConfig(s256r, { ed, ratePerMinute: 1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(r256);

      assert.equal((await postJson(`${r512.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 200);
      assert.equal((await postJson(`${r512.url}/register-sha512`, { capsule_id: FIXED_128_B })).status, 429);
      assert.equal((await postJson(`${r256.url}/register`, { capsule_id: FIXED_64_A })).status, 200);
      assert.equal((await postJson(`${r256.url}/register`, { capsule_id: FIXED_64_B })).status, 429);

      // 4. Second instance on a store path in use fails (both kinds over both kinds), running instance continues
      const sHold512 = join(dir, "hold-512", "store.jsonl");
      const sHold256 = join(dir, "hold-256", "store.jsonl");
      mkdirSync(dirname(sHold512), { recursive: true });
      mkdirSync(dirname(sHold256), { recursive: true });
      const hold512 = await startService(makeConfig(sHold512, { ed, mlDsa87Key: pq }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(hold512);
      const hold256 = await startService(makeConfig(sHold256, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS });
      toClose.push(hold256);

      await rejectsStartService(makeConfig(sHold512, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS }, /store already locked/);
      await rejectsStartService(makeConfig(sHold512, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS }, /store already locked/);
      await rejectsStartService(makeConfig(sHold256, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS }, /store already locked/);
      await rejectsStartService(makeConfig(sHold256, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS }, /store already locked/);
      assert.equal((await postJson(`${hold512.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 200);
      assert.equal((await postJson(`${hold256.url}/register`, { capsule_id: FIXED_64_A })).status, 200);

      // 5. Closing one of two instances leaves the other's store bytes & lock intact and still registering (both directions)
      // Direction A: close SHA-512, SHA-256 keeps going
      const sCloseA512 = join(dir, "closeA-512", "store.jsonl");
      const sCloseA256 = join(dir, "closeA-256", "store.jsonl");
      mkdirSync(dirname(sCloseA512), { recursive: true });
      mkdirSync(dirname(sCloseA256), { recursive: true });
      const cA512 = await startService(makeConfig(sCloseA512, { ed, mlDsa87Key: pq }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      const cA256 = await startService(makeConfig(sCloseA256, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS });
      toClose.push(cA256);
      assert.equal((await postJson(`${cA256.url}/register`, { capsule_id: FIXED_64_A })).status, 200);
      const bytes256Before = readFileSync(sCloseA256);
      const holder256Before = readFileSync(join(storeLockPath(sCloseA256), "holder"));
      await cA512.close();
      assert.deepEqual(readFileSync(sCloseA256), bytes256Before);
      assert.deepEqual(readFileSync(join(storeLockPath(sCloseA256), "holder")), holder256Before);
      assert.equal((await postJson(`${cA256.url}/register`, { capsule_id: FIXED_64_B })).status, 200);

      // Direction B: close SHA-256, SHA-512 keeps going
      const sCloseB512 = join(dir, "closeB-512", "store.jsonl");
      const sCloseB256 = join(dir, "closeB-256", "store.jsonl");
      mkdirSync(dirname(sCloseB512), { recursive: true });
      mkdirSync(dirname(sCloseB256), { recursive: true });
      const cB512 = await startService(makeConfig(sCloseB512, { ed, mlDsa87Key: pq }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      toClose.push(cB512);
      const cB256 = await startService(makeConfig(sCloseB256, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS });
      assert.equal((await postJson(`${cB512.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 200);
      const bytes512Before = readFileSync(sCloseB512);
      const holder512Before = readFileSync(join(storeLockPath(sCloseB512), "holder"));
      await cB256.close();
      assert.deepEqual(readFileSync(sCloseB512), bytes512Before);
      assert.deepEqual(readFileSync(join(storeLockPath(sCloseB512), "holder")), holder512Before);
      assert.equal((await postJson(`${cB512.url}/register-sha512`, { capsule_id: FIXED_128_B })).status, 200);
    } finally {
      for (const svc of toClose) {
        try {
          await svc.close();
        } catch {
          /* already closed */
        }
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("SHA-512 store (openStoreSha512) and v1 store pins", () => {
  it("writes exact v:2 SHA-512 lines, continues index across reopen, and keeps old pairs verifiable", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-store512-"));
    try {
      const p = join(dir, "sha512.jsonl");
      // Missing file creates empty store
      const st = openStoreSha512(p);
      assert.equal(st.log.hash, "sha512");
      assert.equal(st.log.size, 0);
      st.append({ leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1700000000000 });
      st.append({ leaf_hash: FIXED_128_B, owner_id: "owner-b", at_ms: 1700000001000 });
      st.close();

      const expectedLine0 =
        JSON.stringify({
          v: 2,
          index: 0,
          prev: "0".repeat(128),
          leaf_hash: FIXED_128_A,
          owner_id: "owner-a",
          at_ms: 1700000000000,
        }) + "\n";
      const expectedPrev1 = sha512(Buffer.from(expectedLine0, "utf8")).toString("hex");
      const expectedLine1 =
        JSON.stringify({
          v: 2,
          index: 1,
          prev: expectedPrev1,
          leaf_hash: FIXED_128_B,
          owner_id: "owner-b",
          at_ms: 1700000001000,
        }) + "\n";
      assert.equal(readFileSync(p, "utf8"), expectedLine0 + expectedLine1);

      // Reopen continues index
      const st2 = openStoreSha512(p);
      assert.equal(st2.log.size, 2);
      st2.append({ leaf_hash: FIXED_128_C, owner_id: "owner-a", at_ms: 1700000002000 });
      st2.close();
      const lines = readFileSync(p, "utf8").trim().split("\n");
      assert.equal(lines.length, 3);
      assert.equal((JSON.parse(lines[2]!) as { index: number }).index, 2);

      // Empty file opens cleanly
      const emptyPath = join(dir, "empty.jsonl");
      writeFileSync(emptyPath, "", "utf8");
      const stEmpty = openStoreSha512(emptyPath);
      const good = { leaf_hash: anchorEntryHashSha512(FIXED_128_A), owner_id: "owner-a", at_ms: 1 };
      for (const [row, message] of [
        [{ ...good, leaf_hash: good.leaf_hash.slice(0, 64) }, "store line 1 has a bad leaf_hash"],
        [{ ...good, leaf_hash: good.leaf_hash.toUpperCase() }, "store line 1 has a bad leaf_hash"],
        [{ ...good, owner_id: "" }, "store line 1 has a bad owner_id"],
        [{ ...good, at_ms: Number.NaN }, "store line 1 has a bad at_ms"],
      ] as const) {
        assert.throws(() => stEmpty.append(row), new RegExp(`^Error: ${message}$`));
        assert.equal(readFileSync(emptyPath).length, 0);
      }
      assert.equal(stEmpty.log.size, 0);

      // The row is read once: the pair that is checked is the pair that is written
      stEmpty.append(good);
      assert.throws(() => stEmpty.append({ ...good }), /^Error: store refuses a repeated \(owner_id, leaf_hash\) pair$/);
      const answers = ["owner-b", "owner-a"];
      stEmpty.append({ ...good, get owner_id() { return answers.shift() ?? "owner-a"; } });
      const twoNames = { toString: () => "owner-c", toJSON: () => "owner-a" } as unknown as string;
      for (const odd of [
        { ...good, owner_id: twoNames },
        { ...good, leaf_hash: twoNames },
        { ...good, at_ms: 1n as unknown as number },
      ]) {
        assert.throws(
          () => stEmpty.append(odd),
          /^Error: store row needs a string leaf_hash, a string owner_id and a number at_ms$/,
        );
      }
      stEmpty.close();
      const owners = readFileSync(emptyPath, "utf8").trimEnd().split("\n").map((line) => (JSON.parse(line) as { owner_id: string }).owner_id);
      assert.deepEqual(owners, ["owner-a", "owner-b"]);
      const reread = openStoreSha512(emptyPath);
      assert.equal(reread.log.size, 2);
      reread.close();

      // A row whose getter adds another row first: both stores give each row its own place and open again
      for (const [name, open, hash] of [
        ["nested-512", openStoreSha512, (h: string) => h],
        ["nested-256", openStore, (h: string) => h.slice(0, 64)],
      ] as const) {
        const nestedPath = join(dir, `${name}.jsonl`);
        const st = open(nestedPath);
        const row = { ...good, leaf_hash: hash(good.leaf_hash) };
        const adds = { ...row, get owner_id() { st.append({ ...row, owner_id: "owner-inner" }); return "owner-outer"; } };
        st.append(adds);
        st.close();
        const back = open(nestedPath);
        assert.equal(back.log.size, 2);
        back.close();
      }

      // The SHA-256 store still names a repeated pair before it writes out the row
      const classic = openStore(join(dir, "classic-order.jsonl"));
      const classicRow = { ...good, leaf_hash: good.leaf_hash.slice(0, 64) };
      classic.append(classicRow);
      assert.throws(
        () => classic.append({ ...classicRow, at_ms: 1n as unknown as number }),
        /^Error: store refuses a repeated \(owner_id, leaf_hash\) pair$/,
      );
      classic.close();

      // Torn last line of its own version drops tail and loads line 1
      const tornOwn = join(dir, "torn-own.jsonl");
      writeFileSync(tornOwn, expectedLine0 + '{"v":2,"index":1,"prev":"trun', "utf8");
      const stTorn = openStoreSha512(tornOwn);
      assert.equal(stTorn.log.size, 1);
      stTorn.close();
      assert.equal(readFileSync(tornOwn, "utf8"), expectedLine0);

      // Reopen through startService continues index and keeps old receipt pair verifiable
      if (mlDsa87Supported()) {
        const ed = genEd25519();
        const pq = genMlDsa87();
        const svcPath = join(dir, "reopen-svc.jsonl");
        const svc1 = await startService(makeConfig(svcPath, { ed, mlDsa87Key: pq }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
        });
        const first = await postJson(`${svc1.url}/register-sha512`, { capsule_id: FIXED_128_A });
        assert.equal(first.status, 200);
        assert.equal(first.json.leaf_index, 0);
        await svc1.close();

        const svc2 = await startService(makeConfig(svcPath, { ed, mlDsa87Key: pq }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
        });
        try {
          const second = await postJson(`${svc2.url}/register-sha512`, { capsule_id: FIXED_128_B });
          assert.equal(second.status, 200);
          assert.equal(second.json.leaf_index, 1);
          assert.equal(second.json.tree_size, 2);
          const oldCheck = verifySha512ReceiptPair(
            {
              receipt: Buffer.from(first.json.receipt_b64 as string, "base64"),
              pqReceipt: Buffer.from(first.json.pq_receipt_b64 as string, "base64"),
            },
            Buffer.from(anchorEntryHashSha512(FIXED_128_A), "hex"),
            { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
          );
          assert.equal(oldCheck.ok, true);
        } finally {
          await svc2.close();
        }
      } else if (REQUIRE_MLDSA) {
        assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but this runtime does not support ML-DSA-87");
      } else {
        void t;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses every invalid SHA-512 store line once with exact error messages", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-store512-bad-"));
    try {
      const valid0 =
        JSON.stringify({
          v: 2,
          index: 0,
          prev: "0".repeat(128),
          leaf_hash: FIXED_128_A,
          owner_id: "owner-a",
          at_ms: 1700000000000,
        }) + "\n";
      const prev1 = sha512(Buffer.from(valid0, "utf8")).toString("hex");
      const cases: Array<[string, string, string]> = [
        ["not-json", "{bad\n", "store line 1 is not JSON"],
        ["not-object", "[]\n", "store line 1 is not a store row"],
        ["blank", "   \n", "store line 1 is blank"],
        [
          "old-format",
          `${JSON.stringify({ leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store is in an old format without line index and prev hash; start a new store file",
        ],
        [
          "bad-version",
          `${JSON.stringify({ v: 3, index: 0, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 has an unsupported version",
        ],
        [
          "bad-index",
          `${JSON.stringify({ v: 2, index: -1, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 has a bad index",
        ],
        [
          "wrong-index-seq",
          `${JSON.stringify({ v: 2, index: 1, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 has index 1, expected 0",
        ],
        [
          "bad-prev-width",
          `${JSON.stringify({ v: 2, index: 0, prev: "0".repeat(64), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 has a bad prev",
        ],
        [
          "broken-prev",
          `${JSON.stringify({ v: 2, index: 0, prev: "1".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 breaks the prev-hash chain",
        ],
        [
          "bad-leaf-width",
          `${JSON.stringify({ v: 2, index: 0, prev: "0".repeat(128), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1 })}\n`,
          "store line 1 has a bad leaf_hash",
        ],
        [
          "bad-owner",
          `${JSON.stringify({ v: 2, index: 0, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "", at_ms: 1 })}\n`,
          "store line 1 has a bad owner_id",
        ],
        [
          "bad-at-ms",
          `${JSON.stringify({ v: 2, index: 0, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1.5 })}\n`,
          "store line 1 has a bad at_ms",
        ],
        [
          "extra-field",
          `${JSON.stringify({ v: 2, index: 0, prev: "0".repeat(128), leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1, extra: true })}\n`,
          "store line 1 has unexpected fields",
        ],
        [
          "duplicate-pair",
          valid0 +
            `${JSON.stringify({ v: 2, index: 1, prev: prev1, leaf_hash: FIXED_128_A, owner_id: "owner-a", at_ms: 1700000001000 })}\n`,
          "store line 2 repeats an (owner_id, leaf_hash) pair",
        ],
      ];
      for (const [name, body, expected] of cases) {
        const p = join(dir, `${name}.jsonl`);
        writeFileSync(p, body, "utf8");
        assert.throws(() => openStoreSha512(p), (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, expected);
          return true;
        });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses cross-version stores in both directions, preserves complete lines, handles torn tails/first lines, and leaves no lock", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cross-ver-"));
    try {
      const v1Line =
        JSON.stringify({
          v: 1,
          index: 0,
          prev: "0".repeat(64),
          leaf_hash: FIXED_64_A,
          owner_id: "owner-a",
          at_ms: 1700000000000,
        }) + "\n";
      const v2Line =
        JSON.stringify({
          v: 2,
          index: 0,
          prev: "0".repeat(128),
          leaf_hash: FIXED_128_A,
          owner_id: "owner-a",
          at_ms: 1700000000000,
        }) + "\n";

      // Direction 1: v:1 file opened as SHA-512
      const v1Complete = join(dir, "v1-complete.jsonl");
      writeFileSync(v1Complete, v1Line, "utf8");
      assert.throws(() => openStoreSha512(v1Complete), /^Error: store line 1 has an unsupported version$/);
      assert.equal(readFileSync(v1Complete, "utf8"), v1Line);

      const v1TornTail = join(dir, "v1-torn-tail.jsonl");
      writeFileSync(v1TornTail, v1Line + '{"v":1,"index":1,"trun', "utf8");
      assert.throws(() => openStoreSha512(v1TornTail), /^Error: store line 1 has an unsupported version$/);
      assert.equal(readFileSync(v1TornTail, "utf8"), v1Line);

      const v1TornFirst = join(dir, "v1-torn-first.jsonl");
      writeFileSync(v1TornFirst, '{"v":1,"index":0,"trun', "utf8");
      const opened512 = openStoreSha512(v1TornFirst);
      assert.equal(opened512.log.size, 0);
      opened512.close();
      assert.equal(readFileSync(v1TornFirst, "utf8"), "");

      // Direction 2: v:2 file opened as SHA-256
      const v2Complete = join(dir, "v2-complete.jsonl");
      writeFileSync(v2Complete, v2Line, "utf8");
      assert.throws(() => openStore(v2Complete), /^Error: store line 1 has an unsupported version$/);
      assert.equal(readFileSync(v2Complete, "utf8"), v2Line);

      const v2TornTail = join(dir, "v2-torn-tail.jsonl");
      writeFileSync(v2TornTail, v2Line + '{"v":2,"index":1,"trun', "utf8");
      assert.throws(() => openStore(v2TornTail), /^Error: store line 1 has an unsupported version$/);
      assert.equal(readFileSync(v2TornTail, "utf8"), v2Line);

      const v2TornFirst = join(dir, "v2-torn-first.jsonl");
      writeFileSync(v2TornFirst, '{"v":2,"index":0,"trun', "utf8");
      const opened256 = openStore(v2TornFirst);
      assert.equal(opened256.log.size, 0);
      opened256.close();
      assert.equal(readFileSync(v2TornFirst, "utf8"), "");

      // No lock directory left behind on refusal via startService
      const ed = genEd25519();
      await rejectsStartService(
        makeConfig(v2Complete, { ed }),
        { lockBeatMs: TEST_LOCK_BEAT_MS },
        /^Error: store line 1 has an unsupported version$/,
      );
      assert.equal(existsSync(storeLockPath(v2Complete)), false);

      if (mlDsa87Supported()) {
        const pq = genMlDsa87();
        await rejectsStartService(
          makeConfig(v1Complete, { ed, mlDsa87Key: pq }),
          { lockBeatMs: TEST_LOCK_BEAT_MS },
          /^Error: store line 1 has an unsupported version$/,
        );
        assert.equal(existsSync(storeLockPath(v1Complete)), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("pins v:1 store bytes and parseStoreLine results to the measured base", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-v1-pin-"));
    try {
      const p = join(dir, "v1.jsonl");
      const st = openStore(p);
      st.append({ leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1700000000000 });
      st.append({ leaf_hash: FIXED_64_B, owner_id: "owner-b", at_ms: 1700000001000 });
      st.close();
      const bytes = readFileSync(p, "utf8");
      assert.equal(bytes, BASE_V1_STORE_BYTES);

      assert.equal(parseStoreLine.length, 2);
      const lines = bytes.slice(0, -1).split("\n");
      assert.deepEqual(parseStoreLine(lines[0]!, 1), BASE_PARSED_LINE_0);
      assert.deepEqual(parseStoreLine(lines[1]!, 2), BASE_PARSED_LINE_1);

      const badCases: Array<[keyof typeof BASE_PARSE_ERRORS, string]> = [
        ["notJson", "{bad"],
        ["notObject", "[]"],
        ["oldFormat", JSON.stringify({ leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1 })],
        ["badVersion", JSON.stringify({ v: 2, index: 0, prev: "0".repeat(64), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1 })],
        ["badIndex", JSON.stringify({ v: 1, index: -1, prev: "0".repeat(64), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1 })],
        ["badPrev", JSON.stringify({ v: 1, index: 0, prev: "0".repeat(63), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1 })],
        ["badLeaf", JSON.stringify({ v: 1, index: 0, prev: "0".repeat(64), leaf_hash: "0".repeat(128), owner_id: "owner-a", at_ms: 1 })],
        ["badOwner", JSON.stringify({ v: 1, index: 0, prev: "0".repeat(64), leaf_hash: FIXED_64_A, owner_id: "", at_ms: 1 })],
        ["badAtMs", JSON.stringify({ v: 1, index: 0, prev: "0".repeat(64), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1.5 })],
        ["extraField", JSON.stringify({ v: 1, index: 0, prev: "0".repeat(64), leaf_hash: FIXED_64_A, owner_id: "owner-a", at_ms: 1, extra: 1 })],
      ];
      for (const [key, line] of badCases) {
        assert.throws(() => parseStoreLine(line, 3), (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, BASE_PARSE_ERRORS[key]);
          return true;
        });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Failures and retries on /register-sha512", () => {
  it("handles append failure, StoreUnavailableError, lost lock, replaced store, repeats, pre-written row, and signing error", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-fail512-"));
    const ed = genEd25519();
    const pq = genMlDsa87();
    try {
      // 1. Plain append error -> 500 then 503
      {
        const p = join(dir, "f1.jsonl");
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
          appendRow: () => {
            throw new Error("boom");
          },
        });
        try {
          const r1 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r1.status, 500);
          assert.deepEqual(r1.json, { error: "internal" });
          const r2 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r2.status, 503);
          assert.deepEqual(r2.json, { error: "store-unavailable" });
        } finally {
          await svc.close();
        }
      }

      // 2. StoreUnavailableError on append -> 503 at once and after
      {
        const p = join(dir, "f2.jsonl");
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
          appendRow: () => {
            throw new StoreUnavailableError("gone");
          },
        });
        try {
          const r1 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r1.status, 503);
          assert.deepEqual(r1.json, { error: "store-unavailable" });
          const r2 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r2.status, 503);
        } finally {
          await svc.close();
        }
      }

      // 3. Lost lock -> 503 at once and after
      {
        const p = join(dir, "f3.jsonl");
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS });
        try {
          rmSync(storeLockPath(p), { recursive: true, force: true });
          assert.equal((await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 503);
          assert.equal((await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 503);
        } finally {
          await svc.close();
        }
      }

      // 4. Replaced store file -> 503 at once and after
      {
        const p = join(dir, "f4.jsonl");
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS });
        try {
          const ok = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(ok.status, 200);
          unlinkSync(p);
          writeFileSync(p, "", "utf8");
          assert.equal((await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_B })).status, 503);
          assert.equal((await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 503);
        } finally {
          await svc.close();
        }
      }

      // 5. Repeated registration -> same leaf, one line, counts for rate
      {
        const p = join(dir, "f5.jsonl");
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq, ratePerMinute: 2 }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
        });
        try {
          const r1 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          const r2 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          const r3 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r1.status, 200);
          assert.equal(r2.status, 200);
          assert.equal(r1.json.leaf_index, 0);
          assert.equal(r2.json.leaf_index, 0);
          assert.equal(r2.json.tree_size, 1);
          assert.equal(r3.status, 429);
          assertOnlyRow(p, 2, anchorEntryHashSha512(FIXED_128_A));
        } finally {
          await svc.close();
        }
      }

      // 6. Row written with openStoreSha512 before start -> first index, one line, verifies
      {
        const p = join(dir, "f6.jsonl");
        const entry = anchorEntryHashSha512(FIXED_128_A);
        const st = openStoreSha512(p);
        st.append({ leaf_hash: entry, owner_id: "owner-a", at_ms: 1700000000000 });
        st.close();
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq }), { lockBeatMs: TEST_LOCK_BEAT_MS });
        try {
          const r = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r.status, 200);
          assert.equal(r.json.leaf_index, 0);
          assert.equal(r.json.tree_size, 1);
          assertOnlyRow(p, 2, anchorEntryHashSha512(FIXED_128_A));
          const check = verifySha512ReceiptPair(
            {
              receipt: Buffer.from(r.json.receipt_b64 as string, "base64"),
              pqReceipt: Buffer.from(r.json.pq_receipt_b64 as string, "base64"),
            },
            Buffer.from(entry, "hex"),
            { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
          );
          assert.equal(check.ok, true);
        } finally {
          await svc.close();
        }
      }

      // 7. Signing error on first registration -> 500, one line, no latch; retry succeeds at index 0, both count for rate
      {
        const p = join(dir, "f7.jsonl");
        let calls = 0;
        const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pq, ratePerMinute: 2 }), {
          lockBeatMs: TEST_LOCK_BEAT_MS,
          issueReceiptPair: (treeLog, leafIdx, keys) => {
            calls += 1;
            if (calls === 1) throw new Error("injected signing error");
            return issueReceiptPair(treeLog, leafIdx, keys);
          },
        });
        try {
          const r1 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r1.status, 500);
          assert.deepEqual(r1.json, { error: "internal" });
          assertOnlyRow(p, 2, anchorEntryHashSha512(FIXED_128_A));
          const written = readFileSync(p);

          const r2 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_A });
          assert.equal(r2.status, 200);
          assert.equal(r2.json.leaf_index, 0);
          assert.equal(r2.json.tree_size, 1);
          assert.deepEqual(readFileSync(p), written);
          const check = verifySha512ReceiptPair(
            {
              receipt: Buffer.from(r2.json.receipt_b64 as string, "base64"),
              pqReceipt: Buffer.from(r2.json.pq_receipt_b64 as string, "base64"),
            },
            Buffer.from(anchorEntryHashSha512(FIXED_128_A), "hex"),
            { ed25519PublicKeyPem: ed.publicKeyPem, mlDsa87PublicKeyPem: pq.publicKeyPem },
          );
          assert.equal(check.ok, true);

          // Rate limit is 2 and both r1 and r2 counted -> third request is 429
          const r3 = await postJson(`${svc.url}/register-sha512`, { capsule_id: FIXED_128_B });
          assert.equal(r3.status, 429);
        } finally {
          await svc.close();
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Configuration, CLI, start checks, port-in-use cleanup, and close error handling", () => {
  it("treats blank VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87 as unset and refuses bad files/keys via loadConfig and CLI", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cfg512-"));
    try {
      const ed = genEd25519();
      const tokensFile = join(dir, "tokens.json");
      const edKeyFile = join(dir, "ed.pem");
      const storePath = join(dir, "store.jsonl");
      writeSecret(tokensFile, JSON.stringify({ [TOKEN_HASH]: "owner-a" }));
      writeSecret(edKeyFile, ed.privateKeyPem);

      const baseEnv: NodeJS.ProcessEnv = {
        VERAX_ANCHOR_SVC_TOKENS: tokensFile,
        VERAX_ANCHOR_SVC_SIGNING_KEY: edKeyFile,
        VERAX_ANCHOR_SVC_STORE: storePath,
        VERAX_ANCHOR_SVC_PORT: "0",
      };

      // Blank variable gives today's service
      for (const blank of ["", "   \t "]) {
        const cfg = loadConfig({ ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: blank });
        assert.equal(cfg.mlDsa87Key, undefined);
      }

      if (mlDsa87Supported()) {
        // File breaks file rules: missing, directory, symlink (fake lstat), POSIX group-readable (fake lstat)
        const missingPath = join(dir, "no-such-key.pem");
        assert.throws(
          () => loadConfig({ ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: missingPath }),
          /^Error: cannot read ML-DSA-87 signing key$/,
        );
        const cliMissing = spawnSync(process.execPath, ["--experimental-strip-types", cliPath], {
          env: { ...process.env, ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: missingPath },
          encoding: "utf8",
        });
        assert.equal(cliMissing.status, EX_USAGE);
        assert.equal(cliMissing.stderr, "cannot read ML-DSA-87 signing key\n");
        assert.equal(existsSync(storePath), false);

        const dirPath = join(dir, "keydir");
        mkdirSync(dirPath);
        assert.throws(
          () => loadConfig({ ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: dirPath }),
          /^Error: ML-DSA-87 signing key must be a regular file$/,
        );
        const cliDir = spawnSync(process.execPath, ["--experimental-strip-types", cliPath], {
          env: { ...process.env, ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: dirPath },
          encoding: "utf8",
        });
        assert.equal(cliDir.status, EX_USAGE);
        assert.equal(cliDir.stderr, "ML-DSA-87 signing key must be a regular file\n");
        assert.equal(existsSync(storePath), false);

        // Symlink and POSIX mode checks via secretFile opts
        const pq = genMlDsa87();
        const pqFile = join(dir, "pq.pem");
        writeSecret(pqFile, pq.privateKeyPem);
        assert.throws(
          () =>
            loadConfig(
              { ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: pqFile },
              {
                secretFile: {
                  lstat: (p) => ({
                    mode: 0o600,
                    isSymbolicLink: () => p === pqFile,
                    isFile: () => p !== pqFile,
                  }),
                  platform: "linux",
                },
              },
            ),
          /^Error: ML-DSA-87 signing key must not be a symbolic link$/,
        );
        assert.throws(
          () =>
            loadConfig(
              { ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: pqFile },
              {
                secretFile: {
                  lstat: (p) => ({
                    mode: p === pqFile ? 0o640 : 0o600,
                    isSymbolicLink: () => false,
                    isFile: () => true,
                  }),
                  platform: "linux",
                },
              },
            ),
          /^Error: ML-DSA-87 signing key must not be readable or writable by group or others$/,
        );

        // Not an ML-DSA-87 private key (Ed25519 key in ML-DSA-87 slot, and non-key text)
        for (const badFile of [edKeyFile, tokensFile]) {
          assert.throws(
            () => loadConfig({ ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: badFile }),
            /^Error: ML-DSA-87 signing key is not an ML-DSA-87 private key$/,
          );
          const cliBad = spawnSync(process.execPath, ["--experimental-strip-types", cliPath], {
            env: { ...process.env, ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: badFile },
            encoding: "utf8",
          });
          assert.equal(cliBad.status, EX_USAGE);
          assert.equal(cliBad.stderr, "ML-DSA-87 signing key is not an ML-DSA-87 private key\n");
          assert.equal(existsSync(storePath), false);
        }

        // Valid ML-DSA-87 key loads
        const validCfg = loadConfig({ ...baseEnv, VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: pqFile });
        assert.equal(validCfg.mlDsa87Key?.privateKeyPem, pq.privateKeyPem);
        assert.equal(validCfg.mlDsa87Key?.publicKeyPem, pq.publicKeyPem);
      } else if (REQUIRE_MLDSA) {
        assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but this runtime does not support ML-DSA-87");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses hand-made bad keys in startService before taking the lock or creating the store", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-start-keys-"));
    try {
      const ed1 = genEd25519();
      const ed2 = genEd25519();
      const pq1 = genMlDsa87();
      const pq2 = genMlDsa87();

      const badConfigs: Array<[string, ServiceConfig]> = [
        [
          "ed25519-in-mldsa",
          makeConfig(join(dir, "s1.jsonl"), { ed: ed1, mlDsa87Key: ed2 }),
        ],
        [
          "other-ed-pub",
          makeConfig(join(dir, "s2.jsonl"), {
            ed: { privateKeyPem: ed1.privateKeyPem, publicKeyPem: ed2.publicKeyPem },
            mlDsa87Key: pq1,
          }),
        ],
        [
          "other-pq-pub",
          makeConfig(join(dir, "s3.jsonl"), {
            ed: ed1,
            mlDsa87Key: { privateKeyPem: pq1.privateKeyPem, publicKeyPem: pq2.publicKeyPem },
          }),
        ],
        [
          "malformed-pq-priv",
          makeConfig(join(dir, "s4.jsonl"), {
            ed: ed1,
            mlDsa87Key: { privateKeyPem: "not-a-pem", publicKeyPem: pq1.publicKeyPem },
          }),
        ],
        [
          "malformed-pq-pub",
          makeConfig(join(dir, "s5.jsonl"), {
            ed: ed1,
            mlDsa87Key: { privateKeyPem: pq1.privateKeyPem, publicKeyPem: "not-a-pem" },
          }),
        ],
        [
          "malformed-ed-pub",
          makeConfig(join(dir, "s6.jsonl"), {
            ed: { privateKeyPem: ed1.privateKeyPem, publicKeyPem: "not-a-pem" },
            mlDsa87Key: pq1,
          }),
        ],
      ];

      for (const [, cfg] of badConfigs) {
        await rejectsStartService(
          cfg,
          { lockBeatMs: TEST_LOCK_BEAT_MS },
          /^Error: signing keys cannot issue a verified SHA-512 receipt pair$/,
        );
        assert.equal(existsSync(cfg.storePath), false);
        assert.equal(existsSync(storeLockPath(cfg.storePath)), false);
      }

      // Check runs BEFORE taking the lock: held store path reports the key sentence, not the lock sentence
      const heldStore = join(dir, "held.jsonl");
      const running = await startService(makeConfig(heldStore, { ed: ed1, mlDsa87Key: pq1 }), {
        lockBeatMs: TEST_LOCK_BEAT_MS,
      });
      try {
        assert.equal((await postJson(`${running.url}/register-sha512`, { capsule_id: FIXED_128_A })).status, 200);
        const bytesBefore = readFileSync(heldStore);
        const holderBefore = readFileSync(join(storeLockPath(heldStore), "holder"));

        await rejectsStartService(
          makeConfig(heldStore, { ed: ed1, mlDsa87Key: ed2 }),
          { lockBeatMs: TEST_LOCK_BEAT_MS },
          /^Error: signing keys cannot issue a verified SHA-512 receipt pair$/,
        );
        assert.deepEqual(readFileSync(heldStore), bytesBefore);
        assert.deepEqual(readFileSync(join(storeLockPath(heldStore), "holder")), holderBefore);
      } finally {
        await running.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("closes store fd and releases lock on port-in-use, and settles close() and failed listen under injected errors", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-lifecycle-"));
    const blocker: Server = createHttpServer();
    await new Promise<void>((resolve) => blocker.listen(0, "127.0.0.1", () => resolve()));
    const addr = blocker.address();
    assert.ok(addr && typeof addr !== "string");
    const busyPort = addr.port;

    const ed = genEd25519();
    const kinds: Array<{ label: string; pq?: { privateKeyPem: string; publicKeyPem: string } }> = [
      { label: "sha256" },
    ];
    if (mlDsa87Supported()) {
      kinds.push({ label: "sha512", pq: genMlDsa87() });
    } else if (REQUIRE_MLDSA) {
      blocker.close();
      rmSync(dir, { recursive: true, force: true });
      assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but this runtime does not support ML-DSA-87");
    }

    try {
      for (const kind of kinds) {
        const pqKey = kind.pq;
        // 1. Port in use: fails with EADDRINUSE, fd is already EBADF before anything reopens it, lock dir is gone
        const storePath = join(dir, `busy-${kind.label}.jsonl`);
        let capturedFd = -1;
        await assert.rejects(
          () =>
            startService(makeConfig(storePath, { ed, mlDsa87Key: pqKey, port: busyPort }), {
              lockBeatMs: TEST_LOCK_BEAT_MS,
              openStore: {
                fileOps: {
                  writeSync,
                  fsyncSync: (fd) => {
                    capturedFd = fd;
                    fsyncSync(fd);
                  },
                },
              },
            }),
          (err: unknown) => {
            assert.equal((err as NodeJS.ErrnoException).code, "EADDRINUSE");
            return true;
          },
        );
        assert.ok(capturedFd >= 0);
        assert.throws(
          () => fstatSync(capturedFd),
          (err: unknown) => (err as NodeJS.ErrnoException).code === "EBADF",
        );
        assert.equal(existsSync(storeLockPath(storePath)), false);

        // 1b. A start that fails before it listens, and one that fails after: store, lock and port are given back
        for (const [when, member, reads] of [
          ["before", "headersTimeoutMs", 1],
          ["after", "host", 2],
        ] as const) {
          const p = join(dir, `config-${when}-${kind.label}.jsonl`);
          const good = makeConfig(p, { ed, mlDsa87Key: pqKey, port: 0 });
          const made = createHttpServer();
          let listening: boolean | undefined;
          let left: number = reads;
          const bad = Object.defineProperty({ ...good }, member, {
            get: () => {
              left -= 1;
              if (left === 0) {
                listening = made.listening;
                throw new Error(`config-${when}`);
              }
              return good[member];
            },
          });
          let fd = -1;
          await assert.rejects(
            () =>
              startService(bad, {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                createServer: () => made,
                openStore: {
                  fileOps: {
                    writeSync,
                    fsyncSync: (opened) => {
                      fd = opened;
                      fsyncSync(opened);
                    },
                  },
                },
              }),
            new RegExp(`^Error: config-${when}$`),
          );
          assert.ok(fd >= 0);
          assert.throws(
            () => fstatSync(fd),
            (err: unknown) => (err as NodeJS.ErrnoException).code === "EBADF",
          );
          assert.equal(existsSync(storeLockPath(p)), false);
          // The server was listening in the second case, and in neither is it listening now.
          assert.equal(listening, when === "after");
          assert.equal(made.listening, false);
          const again = await startService(good, { lockBeatMs: TEST_LOCK_BEAT_MS });
          await again.close();
        }

        // 1c. No server can be made: neither the store nor the lock is taken
        {
          const p = join(dir, `no-server-${kind.label}.jsonl`);
          const tried: string[] = [];
          await assert.rejects(
            () =>
              startService(makeConfig(p, { ed, mlDsa87Key: pqKey }), {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                createServer: () => {
                  tried.push(existsSync(storeLockPath(p)) ? "lock held" : "no lock");
                  throw new Error("no-server");
                },
                closeStore: () => tried.push("store"),
                releaseLock: () => tried.push("lock"),
              }),
            /^Error: no-server$/,
          );
          assert.deepEqual(tried, ["no lock"]);
          assert.equal(existsSync(p), false);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 1d. The start fails after it listens and the server's close() throws: store and lock are still given back
        {
          const p = join(dir, `server-close-err-${kind.label}.jsonl`);
          const good = makeConfig(p, { ed, mlDsa87Key: pqKey });
          const made = createHttpServer();
          const realClose = made.close.bind(made);
          const tried: string[] = [];
          made.close = () => {
            tried.push("server");
            realClose();
            throw new Error("injected-server-close");
          };
          let left = 2;
          const bad = Object.defineProperty({ ...good }, "host", {
            get: () => {
              left -= 1;
              if (left === 0) throw new Error("config-after");
              return good.host;
            },
          });
          await assert.rejects(
            () =>
              startService(bad, {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                createServer: () => made,
                closeStore: (close) => {
                  tried.push("store");
                  close();
                },
                releaseLock: (release) => {
                  tried.push("lock");
                  release();
                },
              }),
            /^Error: config-after$/,
          );
          assert.deepEqual(tried, ["server", "store", "lock"]);
          assert.equal(made.listening, false);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 2. Failed listen with error injected into closeStore only -> both tried, listen error reported
        {
          const p = join(dir, `busy-close-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          await assert.rejects(
            () =>
              startService(makeConfig(p, { ed, mlDsa87Key: pqKey, port: busyPort }), {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                closeStore: (realClose) => {
                  tried.push("store");
                  realClose();
                  throw new Error("injected-store-close");
                },
                releaseLock: (realRelease) => {
                  tried.push("lock");
                  realRelease();
                },
              }),
            (err: unknown) => (err as NodeJS.ErrnoException).code === "EADDRINUSE",
          );
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 3. Failed listen with error injected into releaseLock only -> both tried, listen error reported
        {
          const p = join(dir, `busy-lock-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          await assert.rejects(
            () =>
              startService(makeConfig(p, { ed, mlDsa87Key: pqKey, port: busyPort }), {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                closeStore: (realClose) => {
                  tried.push("store");
                  realClose();
                },
                releaseLock: (realRelease) => {
                  tried.push("lock");
                  realRelease();
                  throw new Error("injected-lock-release");
                },
              }),
            (err: unknown) => (err as NodeJS.ErrnoException).code === "EADDRINUSE",
          );
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 4. Failed listen with DIFFERENT errors in BOTH closeStore and releaseLock -> both tried, listen error reported
        {
          const p = join(dir, `busy-both-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          await assert.rejects(
            () =>
              startService(makeConfig(p, { ed, mlDsa87Key: pqKey, port: busyPort }), {
                lockBeatMs: TEST_LOCK_BEAT_MS,
                closeStore: (realClose) => {
                  tried.push("store");
                  realClose();
                  throw new Error("injected-store-close-both");
                },
                releaseLock: (realRelease) => {
                  tried.push("lock");
                  realRelease();
                  throw new Error("injected-lock-release-both");
                },
              }),
            (err: unknown) => (err as NodeJS.ErrnoException).code === "EADDRINUSE",
          );
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 5. close() with error in closeStore only -> both tried, rejects with store error
        {
          const p = join(dir, `close-store-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pqKey }), {
            lockBeatMs: TEST_LOCK_BEAT_MS,
            closeStore: (realClose) => {
              tried.push("store");
              realClose();
              throw new Error("store-close-boom");
            },
            releaseLock: (realRelease) => {
              tried.push("lock");
              realRelease();
            },
          });
          await assert.rejects(() => svc.close(), /^Error: store-close-boom$/);
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 6. close() with error in releaseLock only -> both tried, settles and rejects with lock error
        {
          const p = join(dir, `close-lock-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pqKey }), {
            lockBeatMs: TEST_LOCK_BEAT_MS,
            closeStore: (realClose) => {
              tried.push("store");
              realClose();
            },
            releaseLock: (realRelease) => {
              tried.push("lock");
              realRelease();
              throw new Error("lock-release-boom");
            },
          });
          await assert.rejects(() => svc.close(), /^Error: lock-release-boom$/);
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }

        // 7. close() with DIFFERENT errors in BOTH closeStore and releaseLock -> both tried, rejects with store error
        {
          const p = join(dir, `close-both-err-${kind.label}.jsonl`);
          const tried: string[] = [];
          const svc = await startService(makeConfig(p, { ed, mlDsa87Key: pqKey }), {
            lockBeatMs: TEST_LOCK_BEAT_MS,
            closeStore: (realClose) => {
              tried.push("store");
              realClose();
              throw new Error("store-error-first");
            },
            releaseLock: (realRelease) => {
              tried.push("lock");
              realRelease();
              throw new Error("lock-error-second");
            },
          });
          await assert.rejects(() => svc.close(), /^Error: store-error-first$/);
          assert.deepEqual(tried, ["store", "lock"]);
          assert.equal(existsSync(storeLockPath(p)), false);
        }
      }
    } finally {
      await new Promise<void>((resolve) => blocker.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Client registerCheckpointSha512", () => {
  it("completes a full HTTP round with keys and without keys, returning rows accepted by the v:3 reader", async (t) => {
    if (!requireMlDsa(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-cli-reg512-"));
    const ed = genEd25519();
    const pq = genMlDsa87();
    const svc = await startService(makeConfig(join(dir, "store.jsonl"), { ed, mlDsa87Key: pq }), {
      lockBeatMs: TEST_LOCK_BEAT_MS,
    });
    try {
      const fixedNow = () => 1700000010000;
      const keys: ReceiptPairKeys = {
        ed25519PublicKeyPem: ed.publicKeyPem,
        mlDsa87PublicKeyPem: pq.publicKeyPem,
      };
      const withKeys = await registerCheckpointSha512(svc.url, FIXED_128_A, keys, fetch, fixedNow, TOKEN);
      assert.equal(withKeys.ok, true);
      if (withKeys.ok) {
        assert.equal(withKeys.checked, true);
        assert.equal(withKeys.row.v, 3);
        assert.equal(withKeys.row.route, "register");
        assert.equal(withKeys.row.checkpointHash, FIXED_128_A);
        assert.equal(withKeys.row.entryHash, anchorEntryHashSha512(FIXED_128_A));
        assert.equal(withKeys.row.leafIndex, 0);
        assert.equal(withKeys.row.treeSize, 1);
        assert.equal(withKeys.row.atMs, 1700000010000);
        const read = readSingleV3Row(withKeys.row);
        assert.deepEqual(read.entries, [{ kind: "sha512", row: withKeys.row, line: 1 }]);
      }

      const withoutKeys = await registerCheckpointSha512(svc.url, FIXED_128_B, null, fetch, fixedNow, TOKEN);
      assert.equal(withoutKeys.ok, true);
      if (withoutKeys.ok) {
        assert.equal(withoutKeys.checked, false);
        assert.equal(withoutKeys.row.leafIndex, 1);
        assert.equal(withoutKeys.row.treeSize, 2);
        const read = readSingleV3Row(withoutKeys.row);
        assert.deepEqual(read.entries, [{ kind: "sha512", row: withoutKeys.row, line: 1 }]);
      }
    } finally {
      await svc.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("never falls back to /register on 404, enforces form/size/position rules without keys, and refuses redirects and repeated members", async () => {
    const entryHash = anchorEntryHashSha512(FIXED_128_A);
    const fixedNow = () => 1700000020000;
    const validB64A = Buffer.from("classic-bytes").toString("base64");
    const validB64B = Buffer.from("pq-bytes").toString("base64");

    // 404 -> unreachable, 1 request only, never /register
    const seenUrls: string[] = [];
    const fetch404 = (async (input: string | URL | Request) => {
      seenUrls.push(String(input));
      return new Response('{"error":"not-found"}', { status: 404, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    const res404 = await registerCheckpointSha512("https://ts.example", FIXED_128_A, null, fetch404, fixedNow);
    assert.deepEqual(res404, { ok: false, reason: "unreachable", message: "HTTP 404" });
    assert.deepEqual(seenUrls, ["https://ts.example/register-sha512"]);

    const baseAnswer = () => ({
      receipt_b64: validB64A,
      pq_receipt_b64: validB64B,
      entry_hash: entryHash,
      leaf_index: 0,
      tree_size: 1,
    });
    const fetchOf = (body: unknown) =>
      (async () =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as typeof fetch;

    // Arbitrary canonical receipts accepted without keys, checked: false, v:3 reader accepts
    const arbitrary = await registerCheckpointSha512("https://ts.example", FIXED_128_A, null, fetchOf(baseAnswer()), fixedNow);
    assert.equal(arbitrary.ok, true);
    if (arbitrary.ok) {
      assert.equal(arbitrary.checked, false);
      assert.deepEqual(readSingleV3Row(arbitrary.row).entries, [{ kind: "sha512", row: arbitrary.row, line: 1 }]);
    }

    // One-change wrong-receipt cases (without keys)
    const badAnswers: Array<[string, Record<string, unknown>]> = [
      ["entry-hash", { ...baseAnswer(), entry_hash: anchorEntryHashSha512(FIXED_128_B) }],
      ["receipt-missing", { pq_receipt_b64: validB64B, entry_hash: entryHash, leaf_index: 0, tree_size: 1 }],
      ["receipt-empty", { ...baseAnswer(), receipt_b64: "" }],
      ["receipt-non-canonical-bang", { ...baseAnswer(), receipt_b64: "YWJj!" }],
      ["receipt-non-canonical-bits", { ...baseAnswer(), receipt_b64: "AB==" }],
      ["receipt-over-64k", { ...baseAnswer(), receipt_b64: Buffer.alloc(65_537, 1).toString("base64") }],
      ["pq-missing", { receipt_b64: validB64A, entry_hash: entryHash, leaf_index: 0, tree_size: 1 }],
      ["pq-empty", { ...baseAnswer(), pq_receipt_b64: "" }],
      ["pq-non-canonical-bang", { ...baseAnswer(), pq_receipt_b64: "YWJj!" }],
      ["pq-non-canonical-bits", { ...baseAnswer(), pq_receipt_b64: "AB==" }],
      ["pq-over-64k", { ...baseAnswer(), pq_receipt_b64: Buffer.alloc(65_537, 2).toString("base64") }],
      ["leaf-eq-size", { ...baseAnswer(), leaf_index: 1, tree_size: 1 }],
      ["leaf-negative", { ...baseAnswer(), leaf_index: -1, tree_size: 1 }],
      ["leaf-float", { ...baseAnswer(), leaf_index: 0.5, tree_size: 2 }],
      ["tree-size-unsafe", { ...baseAnswer(), leaf_index: 0, tree_size: Number.MAX_SAFE_INTEGER + 1 }],
      // Two unsafe integers a double keeps apart: a leaf below the size is unsafe only when the size is.
      ["leaf-and-size-unsafe", { ...baseAnswer(), leaf_index: 2 ** 53, tree_size: 2 ** 53 + 2 }],
    ];
    for (const [label, ans] of badAnswers) {
      const got = await registerCheckpointSha512("https://ts.example", FIXED_128_A, null, fetchOf(ans), fixedNow);
      assert.equal(got.ok, false, `expected refusal for ${label}`);
      if (!got.ok) assert.equal(got.reason, "wrong-receipt", `wrong reason for ${label}`);
    }

    // Boundary sizes in each half without keys: 1 and 65,536 accepted; 65,537 refused
    const b1 = Buffer.alloc(1, 0xaa).toString("base64");
    const b64k = Buffer.alloc(65_536, 0xbb).toString("base64");
    const b64kPlus1 = Buffer.alloc(65_537, 0xcc).toString("base64");
    for (const field of ["receipt_b64", "pq_receipt_b64"] as const) {
      for (const okB64 of [b1, b64k]) {
        const res = await registerCheckpointSha512(
          "https://ts.example",
          FIXED_128_A,
          null,
          fetchOf({ ...baseAnswer(), [field]: okB64 }),
          fixedNow,
        );
        assert.equal(res.ok, true, `expected ${field} len=${Buffer.from(okB64, "base64").length} to pass`);
        if (res.ok) assert.equal(res.checked, false);
      }
      const over = await registerCheckpointSha512(
        "https://ts.example",
        FIXED_128_A,
        null,
        fetchOf({ ...baseAnswer(), [field]: b64kPlus1 }),
        fixedNow,
      );
      assert.equal(over.ok, false);
      if (!over.ok) assert.equal(over.reason, "wrong-receipt");
    }

    // Repeated member
    const dupText = `{"receipt_b64":"${validB64A}","receipt_b64":"${validB64A}","pq_receipt_b64":"${validB64B}","entry_hash":"${entryHash}","leaf_index":0,"tree_size":1}`;
    const dup = await registerCheckpointSha512("https://ts.example", FIXED_128_A, null, fetchOf(dupText), fixedNow);
    assert.deepEqual(dup, {
      ok: false,
      reason: "register-answer-repeated-member",
      message: "register-answer-repeated-member",
    });

    // Real HTTP redirect -> unreachable, and the target, which would answer well, is never asked
    let targetHits = 0;
    let redirectStatus = 302;
    const redirServer = createHttpServer((req, res) => {
      if (req.url === "/elsewhere") {
        targetHits += 1;
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(baseAnswer()));
        return;
      }
      res.writeHead(redirectStatus, { location: "/elsewhere" }).end();
    });
    await new Promise<void>((resolve) => redirServer.listen(0, "127.0.0.1", () => resolve()));
    try {
      const a = redirServer.address();
      assert.ok(a && typeof a !== "string");
      for (const status of [302, 307]) {
        redirectStatus = status;
        const redir = await registerCheckpointSha512(
          `http://127.0.0.1:${a.port}`,
          FIXED_128_A,
          null,
          fetch,
          fixedNow,
        );
        assert.equal(redir.ok, false);
        if (!redir.ok) assert.equal(redir.reason, "unreachable");
      }
      assert.equal(targetHits, 0);
    } finally {
      await new Promise<void>((resolve) => redirServer.close(() => resolve()));
    }
  });

  it("verifies both halves with keys and reports exact half/stage/reason and size/leaf mismatches", async (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq = genMlDsa87();
    const entryA = anchorEntryHashSha512(FIXED_128_A);
    const entryB = anchorEntryHashSha512(FIXED_128_B);
    const log = new MerkleLog("sha512");
    log.append({ entry: Buffer.from(entryA, "hex"), ownerId: "owner-a", atMs: 1 });
    log.append({ entry: Buffer.from(entryB, "hex"), ownerId: "owner-a", atMs: 2 });
    const pairA = issueReceiptPair(log, 0, {
      ed25519PrivateKeyPem: ed.privateKeyPem,
      mlDsa87PrivateKeyPem: pq.privateKeyPem,
    });
    const pairB = issueReceiptPair(log, 1, {
      ed25519PrivateKeyPem: ed.privateKeyPem,
      mlDsa87PrivateKeyPem: pq.privateKeyPem,
    });
    const pubKeys: ReceiptPairKeys = {
      ed25519PublicKeyPem: ed.publicKeyPem,
      mlDsa87PublicKeyPem: pq.publicKeyPem,
    };
    const fixedNow = () => 1700000030000;
    const fetchOf = (obj: Record<string, unknown>) =>
      (async () =>
        new Response(JSON.stringify(obj), { status: 200, headers: { "content-type": "application/json" } })) as typeof fetch;

    const goodAnswer = {
      receipt_b64: pairA.receipt.toString("base64"),
      pq_receipt_b64: pairA.pqReceipt.toString("base64"),
      entry_hash: entryA,
      leaf_index: 0,
      tree_size: 2,
    };
    const good = await registerCheckpointSha512("https://ts.example", FIXED_128_A, pubKeys, fetchOf(goodAnswer), fixedNow);
    assert.equal(good.ok, true);
    if (good.ok) assert.equal(good.checked, true);

    // Halves swapped
    const swapped = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, receipt_b64: pairA.pqReceipt.toString("base64"), pq_receipt_b64: pairA.receipt.toString("base64") }),
      fixedNow,
    );
    assert.deepEqual(swapped, {
      ok: false,
      reason: "receipt-unverified",
      message: "classic receipt-decode alg -50 is not expected here",
    });

    // Pair of another identity
    const otherId = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, receipt_b64: pairB.receipt.toString("base64"), pq_receipt_b64: pairB.pqReceipt.toString("base64"), leaf_index: 1 }),
      fixedNow,
    );
    assert.deepEqual(otherId, {
      ok: false,
      reason: "receipt-unverified",
      message: "classic receipt-sig signature does not verify over the rebuilt root",
    });

    // Only Ed25519 signature changed
    const badEd = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, receipt_b64: flipLastSignatureByte(pairA.receipt).toString("base64") }),
      fixedNow,
    );
    assert.deepEqual(badEd, {
      ok: false,
      reason: "receipt-unverified",
      message: "classic receipt-sig signature does not verify over the rebuilt root",
    });

    // Only ML-DSA-87 signature changed
    const badPq = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, pq_receipt_b64: flipLastSignatureByte(pairA.pqReceipt).toString("base64") }),
      fixedNow,
    );
    assert.deepEqual(badPq, {
      ok: false,
      reason: "receipt-unverified",
      message: "pq receipt-sig signature does not verify over the rebuilt root",
    });

    // Another tree_size
    const badSize = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, tree_size: 3 }),
      fixedNow,
    );
    assert.equal(badSize.ok, false);
    if (!badSize.ok) {
      assert.equal(badSize.reason, "receipt-unverified");
      assert.match(badSize.message, /tree_size/);
      assert.doesNotMatch(badSize.message, /leaf_index/);
    }

    // Another leaf_index
    const badLeaf = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, leaf_index: 1 }),
      fixedNow,
    );
    assert.equal(badLeaf.ok, false);
    if (!badLeaf.ok) {
      assert.equal(badLeaf.reason, "receipt-unverified");
      assert.match(badLeaf.message, /leaf_index/);
      assert.doesNotMatch(badLeaf.message, /tree_size/);
    }

    // Both tree_size and leaf_index differ at once -> tree_size named first
    const badBoth = await registerCheckpointSha512(
      "https://ts.example",
      FIXED_128_A,
      pubKeys,
      fetchOf({ ...goodAnswer, leaf_index: 1, tree_size: 3 }),
      fixedNow,
    );
    assert.equal(badBoth.ok, false);
    if (!badBoth.ok) {
      assert.equal(badBoth.reason, "receipt-unverified");
      assert.match(badBoth.message, /tree_size/);
    }
  });
});

describe("Client registerStatementSha512 and classic client pins", () => {
  it("sends, checks and keeps the same octets when the caller changes or transfers its buffer meanwhile", async () => {
    const svcKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const svcPubPem = svcKey.publicKey.export({ type: "spki", format: "pem" }).toString();
    const statement = Buffer.from(checkpointStatementSha512(FIXED_128_A, issuerChain, fixtureEd));
    const changes: Array<[string, (buffer: Uint8Array<ArrayBuffer>) => void]> = [
      ["zeroed", (buffer) => void buffer.fill(0)],
      ["transferred", (buffer) => void structuredClone(buffer.buffer, { transfer: [buffer.buffer] })],
    ];
    const moments = ["while the request is sent", "while the entry is polled", "when the clock is read"];
    for (const [change, apply] of changes) {
      for (const moment of moments) {
        const mine = Uint8Array.from(statement);
        const at = (now: string): void => {
          if (now === moment) apply(mine);
        };
        let posted = Buffer.alloc(0);
        let gets = 0;
        const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
          if (init?.method === "POST") {
            posted = Buffer.from(init.body as Uint8Array);
            at("while the request is sent");
            return new Response(null, { status: 303, headers: { location: "/entries/4.14" } });
          }
          gets += 1;
          if (gets === 1) return new Response(null, { status: 302 });
          return new Response(ccfReceiptFor(sha256(posted), svcKey.privateKey, -7), { status: 200 });
        }) as typeof fetch;
        const got = await registerStatementSha512(
          "https://ts.example",
          FIXED_128_A,
          mine,
          svcPubPem,
          fetchImpl,
          () => {
            at("when the clock is read");
            return 1700000050000;
          },
          async () => at("while the entry is polled"),
        );
        const label = `${change} ${moment}`;
        assert.notDeepEqual(Buffer.from(mine), statement, label);
        assert.deepEqual(posted, statement, label);
        assert.equal(got.ok, true, label);
        if (!got.ok) continue;
        assert.equal(got.checked, true, label);
        assert.equal(got.row.statementB64, statement.toString("base64"), label);
        assert.deepEqual(readSingleV3Row(got.row).entries, [{ kind: "sha512", row: got.row, line: 1 }], label);
      }
    }
  });

  it("posts -44 statement unchanged (direct and polled), verifies SHA-256 CCF receipt, and returns a v:3 statement row", async () => {
    const svcKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const svcPubPem = svcKey.publicKey.export({ type: "spki", format: "pem" }).toString();
    const otherSvcKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const otherSvcPubPem = otherSvcKey.publicKey.export({ type: "spki", format: "pem" }).toString();

    const statement = checkpointStatementSha512(FIXED_128_A, issuerChain, fixtureEd);
    const fixedNow = () => 1700000040000;

    // 1. Polled registration (303 -> 302 -> 200)
    const posted: Buffer[] = [];
    let getCount = 0;
    const pollFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") {
        posted.push(Buffer.from(init.body as Uint8Array));
        return new Response(null, { status: 303, headers: { location: "/entries/4.12" } });
      }
      getCount += 1;
      if (getCount === 1) return new Response(null, { status: 302 });
      return new Response(ccfReceiptFor(sha256(posted.at(-1)!), svcKey.privateKey, -7), { status: 200 });
    }) as typeof fetch;

    const polled = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      svcPubPem,
      pollFetch,
      fixedNow,
      async () => {},
    );
    assert.equal(getCount, 2);
    assert.equal(posted.length, 1);
    assert.deepEqual(posted[0], Buffer.from(statement));
    assert.equal(polled.ok, true);
    if (polled.ok) {
      assert.equal(polled.checked, true);
      assert.equal(polled.row.v, 3);
      assert.equal(polled.row.route, "entries");
      assert.equal(polled.row.checkpointHash, FIXED_128_A);
      assert.equal(polled.row.entryId, "4.12");
      assert.equal("entryHash" in polled.row, false);
      assert.equal("pqReceiptB64" in polled.row, false);
      assert.deepEqual(readSingleV3Row(polled.row).entries, [{ kind: "sha512", row: polled.row, line: 1 }]);
      const readStmt = readCheckpointStatementSha512(
        Buffer.from(polled.row.statementB64, "base64"),
        FIXED_128_A,
        fixtureEd.publicKeyPem,
      );
      assert.equal(readStmt.ok, true);
    }

    // 1b. Direct 201 response (no polling)
    const directFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      assert.equal(init?.method, "POST");
      const sent = Buffer.from(init?.body as Uint8Array);
      assert.deepEqual(sent, Buffer.from(statement));
      return new Response(ccfReceiptFor(sha256(sent), svcKey.privateKey, -7), {
        status: 201,
        headers: { location: "/entries/4.11" },
      });
    }) as typeof fetch;
    const direct = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      svcPubPem,
      directFetch,
      fixedNow,
      async () => {},
    );
    assert.equal(direct.ok, true);
    if (direct.ok) {
      assert.equal(direct.checked, true);
      assert.equal(direct.row.entryId, "4.11");
      assert.deepEqual(readSingleV3Row(direct.row).entries, [{ kind: "sha512", row: direct.row, line: 1 }]);
    }

    // 2. Unchecked (null key)
    const unchecked = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      null,
      pollFetch,
      fixedNow,
      async () => {},
    );
    assert.equal(unchecked.ok, true);
    if (unchecked.ok) assert.equal(unchecked.checked, false);

    // 3. Receipt for another statement -> wrong-receipt with today's message
    const wrongStmtFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") return new Response(null, { status: 303, headers: { location: "/entries/4.13" } });
      return new Response(ccfReceiptFor(sha256(Buffer.from("different-statement")), svcKey.privateKey, -7), { status: 200 });
    }) as typeof fetch;
    const wrongStmt = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      svcPubPem,
      wrongStmtFetch,
      fixedNow,
      async () => {},
    );
    assert.deepEqual(wrongStmt, {
      ok: false,
      reason: "wrong-receipt",
      message: "the service answered with a receipt for another statement",
    });

    // 4. Receipt under another key -> receipt-unverified with today's message
    const wrongKey = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      otherSvcPubPem,
      pollFetch,
      fixedNow,
      async () => {},
    );
    assert.deepEqual(wrongKey, {
      ok: false,
      reason: "receipt-unverified",
      message: "receipt does not verify under the service key",
    });
  });

  it("pins registerCheckpoint and registerStatement results to the measured base", async () => {
    const fixedNow = () => 1700000005000;
    const mockFetch = (status: number, bodyText: string) =>
      (async () => new Response(bodyText, { status, headers: { "content-type": "application/json" } })) as typeof fetch;

    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        null,
        mockFetch(
          200,
          JSON.stringify({
            receipt_b64: Buffer.from("abc").toString("base64"),
            entry_hash: BASE_REGISTER_ENTRY_HASH,
            leaf_index: 0,
            tree_size: 1,
          }),
        ),
        fixedNow,
      ),
      BASE_RC_VALID_UNCHECKED,
    );
    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        null,
        mockFetch(
          200,
          JSON.stringify({
            receipt_b64: "YWJj!",
            entry_hash: BASE_REGISTER_ENTRY_HASH,
            leaf_index: 0,
            tree_size: 1,
          }),
        ),
        fixedNow,
      ),
      BASE_RC_NON_CANONICAL_B64,
    );
    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        null,
        mockFetch(
          200,
          JSON.stringify({
            receipt_b64: Buffer.from("abc").toString("base64"),
            entry_hash: BASE_REGISTER_ENTRY_HASH,
            leaf_index: 1,
            tree_size: 1,
          }),
        ),
        fixedNow,
      ),
      BASE_RC_LEAF_EQ_SIZE,
    );
    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        null,
        mockFetch(
          200,
          JSON.stringify({
            receipt_b64: Buffer.from("abc").toString("base64"),
            entry_hash: "0".repeat(64),
            leaf_index: 0,
            tree_size: 1,
          }),
        ),
        fixedNow,
      ),
      BASE_RC_WRONG_RECEIPT,
    );
    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        fixtureEd.publicKeyPem,
        mockFetch(
          200,
          JSON.stringify({
            receipt_b64: Buffer.from("abc").toString("base64"),
            entry_hash: BASE_REGISTER_ENTRY_HASH,
            leaf_index: 0,
            tree_size: 1,
          }),
        ),
        fixedNow,
      ),
      BASE_RC_UNVERIFIED,
    );
    assert.deepEqual(
      await registerCheckpoint("https://ts.example", FIXED_64_A, null, mockFetch(404, '{"error":"not-found"}'), fixedNow),
      BASE_RC_404,
    );
    assert.deepEqual(
      await registerCheckpoint("https://ts.example", FIXED_64_A, null, mockFetch(401, '{"error":"unauthorized"}'), fixedNow),
      BASE_RC_401,
    );
    assert.deepEqual(
      await registerCheckpoint(
        "https://ts.example",
        FIXED_64_A,
        null,
        mockFetch(200, '{"receipt_b64":"YWJj","receipt_b64":"YWJj"}'),
        fixedNow,
      ),
      BASE_RC_DUP,
    );

    // Pin registerStatement
    const stmt = checkpointStatement(FIXED_64_A, issuerChain, fixtureEd);
    const receipt = ccfReceiptFor(sha256(stmt), fixtureEd.privateKeyPem, -8);
    const scrapiFetch = (async (_u: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") return new Response(null, { status: 303, headers: { location: "/entries/3.7" } });
      return new Response(receipt, { status: 200 });
    }) as typeof fetch;

    const expectedRow = {
      v: 2,
      checkpointHash: FIXED_64_A,
      service: "https://ts.example",
      route: "entries",
      entryId: "3.7",
      statementB64: BASE_RS_STATEMENT_B64,
      receiptB64: BASE_RS_RECEIPT_B64,
      atMs: 1700000005000,
    };
    assert.deepEqual(
      await registerStatement("https://ts.example", FIXED_64_A, stmt, fixtureEd.publicKeyPem, scrapiFetch, fixedNow, async () => {}),
      { ok: true, checked: true, row: expectedRow },
    );
    assert.deepEqual(
      await registerStatement("https://ts.example", FIXED_64_A, stmt, null, scrapiFetch, fixedNow, async () => {}),
      { ok: true, checked: false, row: expectedRow },
    );
  });
});

describe("Shared SHA-512 client input, key, clock, and export guards", () => {
  it("throws before any request on invalid identity, empty service name, or empty statement; never gives checked:true on empty key; throws on bad clock; not exported from @verax-ai/body", async () => {
    assert.equal("registerCheckpointSha512" in bodyEntry, false);
    assert.equal("registerStatementSha512" in bodyEntry, false);

    let fetchCalls = 0;
    const countingFetch = (async () => {
      fetchCalls += 1;
      throw new Error("should not be called");
    }) as typeof fetch;

    const statement = checkpointStatementSha512(FIXED_128_A, issuerChain, fixtureEd);
    const badIdentities: unknown[] = [
      FIXED_64_A,
      FIXED_128_A.toUpperCase(),
      [FIXED_128_A],
      new String(FIXED_128_A),
      undefined,
    ];
    for (const bad of badIdentities) {
      await assert.rejects(
        () => registerCheckpointSha512("https://ts.example", bad as string, null, countingFetch),
        /^Error: anchor-checkpoint-hash$/,
      );
      await assert.rejects(
        () => registerStatementSha512("https://ts.example", bad as string, statement, null, countingFetch),
        /^Error: anchor-checkpoint-hash$/,
      );
    }
    for (const emptySvc of ["", "   "]) {
      await assert.rejects(
        () => registerCheckpointSha512(emptySvc, FIXED_128_A, null, countingFetch),
        /^Error: anchor-service-name$/,
      );
      await assert.rejects(
        () => registerStatementSha512(emptySvc, FIXED_128_A, statement, null, countingFetch),
        /^Error: anchor-service-name$/,
      );
    }
    const detached = Uint8Array.from(statement);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    for (const empty of [new Uint8Array(0), detached, "statement", undefined]) {
      await assert.rejects(
        () => registerStatementSha512("https://ts.example", FIXED_128_A, empty as Uint8Array, null, countingFetch),
        /^Error: anchor-statement-empty$/,
      );
    }
    assert.equal(fetchCalls, 0);

    // Empty key string never gives checked: true
    const entryHash = anchorEntryHashSha512(FIXED_128_A);
    const regFetch = (async () =>
      new Response(
        JSON.stringify({
          receipt_b64: Buffer.from("a").toString("base64"),
          pq_receipt_b64: Buffer.from("b").toString("base64"),
          entry_hash: entryHash,
          leaf_index: 0,
          tree_size: 1,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      )) as typeof fetch;

    for (const badKey of [
      { ed25519PublicKeyPem: "", mlDsa87PublicKeyPem: "" },
      { ed25519PublicKeyPem: fixtureEd.publicKeyPem, mlDsa87PublicKeyPem: "" },
      "" as unknown as ReceiptPairKeys,
    ]) {
      const r = await registerCheckpointSha512("https://ts.example", FIXED_128_A, badKey, regFetch, () => 1);
      assert.equal(r.ok, false);
      if (!r.ok) assert.equal(r.reason, "receipt-unverified");
    }

    const ccf = ccfReceiptFor(sha256(statement), fixtureEd.privateKeyPem, -8);
    const stmtFetch = (async (_u: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") return new Response(null, { status: 303, headers: { location: "/entries/5.1" } });
      return new Response(ccf, { status: 200 });
    }) as typeof fetch;
    const emptyStmtKey = await registerStatementSha512(
      "https://ts.example",
      FIXED_128_A,
      statement,
      "",
      stmtFetch,
      () => 1,
      async () => {},
    );
    assert.equal(emptyStmtKey.ok, false);
    if (!emptyStmtKey.ok) assert.equal(emptyStmtKey.reason, "receipt-unverified");

    // Bad clocks throw instead of returning a row
    for (const badClock of [() => Number.NaN, () => -1, () => 1.5]) {
      await assert.rejects(
        () => registerCheckpointSha512("https://ts.example", FIXED_128_A, null, regFetch, badClock),
        /^Error: anchor-at-ms$/,
      );
      await assert.rejects(
        () =>
          registerStatementSha512("https://ts.example", FIXED_128_A, statement, null, stmtFetch, badClock, async () => {}),
        /^Error: anchor-at-ms$/,
      );
    }
  });
});

describe("Node 22 runtime without ML-DSA-87", () => {
  it("runs classic service, refuses ML-DSA-87 via CLI and startService with runtime sentence, no start-pair call, and leaves held store and lock unchanged", async (t) => {
    if (mlDsa87Supported()) {
      t.skip("runtime supports ML-DSA-87");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "verax-node22-"));
    try {
      const ed = genEd25519();
      const tokensFile = join(dir, "tokens.json");
      const edKeyFile = join(dir, "ed.pem");
      const notAKeyFile = join(dir, "not-a-key.txt");
      const cliStore = join(dir, "cli-store.jsonl");
      const heldStore = join(dir, "held-store.jsonl");
      writeSecret(tokensFile, JSON.stringify({ [TOKEN_HASH]: "owner-a" }));
      writeSecret(edKeyFile, ed.privateKeyPem);
      writeSecret(notAKeyFile, "definitely not a key at all\n");

      // 1. Instance without ML-DSA-87 variable starts and registers
      const running = await startService(makeConfig(heldStore, { ed }), { lockBeatMs: TEST_LOCK_BEAT_MS });
      try {
        const reg = await postJson(`${running.url}/register`, { capsule_id: FIXED_64_A });
        assert.equal(reg.status, 200);
        const check = verifyReceipt(
          Buffer.from(reg.json.receipt_b64 as string, "base64"),
          Buffer.from(anchorEntryHash(FIXED_64_A, "register"), "hex"),
          ed.publicKeyPem,
        );
        assert.equal(check.ok, true);

        // 2. loadConfig and CLI with VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87 pointing to a non-key file -> runtime sentence, exit 64, no store file
        const n22Env: NodeJS.ProcessEnv = {
          VERAX_ANCHOR_SVC_TOKENS: tokensFile,
          VERAX_ANCHOR_SVC_SIGNING_KEY: edKeyFile,
          VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87: notAKeyFile,
          VERAX_ANCHOR_SVC_STORE: cliStore,
          VERAX_ANCHOR_SVC_PORT: "0",
        };
        const runtimeOnly = new RegExp(`^Error: ${MLDSA87_RUNTIME_UNSUPPORTED}$`);
        assert.throws(() => loadConfig(n22Env), runtimeOnly);
        // The runtime is named before the token file or the Ed25519 key is looked at.
        assert.throws(() => loadConfig({ ...n22Env, VERAX_ANCHOR_SVC_SIGNING_KEY: notAKeyFile }), runtimeOnly);
        assert.throws(() => loadConfig({ ...n22Env, VERAX_ANCHOR_SVC_TOKENS: "" }), runtimeOnly);
        const cli = spawnSync(process.execPath, ["--experimental-strip-types", cliPath], {
          env: {
            ...process.env,
            ...n22Env,
          },
          encoding: "utf8",
        });
        assert.equal(cli.status, EX_USAGE);
        assert.equal(cli.stderr, `${MLDSA87_RUNTIME_UNSUPPORTED}\n`);
        assert.equal(existsSync(cliStore), false);
        assert.equal(existsSync(storeLockPath(cliStore)), false);

        // 3. startService with malformed PEM in both members and held store path -> runtime sentence, no issuer call, held store & lock unchanged
        const bytesBefore = readFileSync(heldStore);
        const holderBefore = readFileSync(join(storeLockPath(heldStore), "holder"));
        let startPairCalls = 0;
        await rejectsStartService(
          makeConfig(heldStore, {
            ed: { privateKeyPem: "malformed-ed-priv", publicKeyPem: "malformed-ed-pub" },
            mlDsa87Key: { privateKeyPem: "malformed-pq-priv", publicKeyPem: "malformed-pq-pub" },
          }),
          {
            lockBeatMs: TEST_LOCK_BEAT_MS,
            issueStartReceiptPair: (...args) => {
              startPairCalls += 1;
              return issueReceiptPair(...args);
            },
          },
          new RegExp(`^Error: ${MLDSA87_RUNTIME_UNSUPPORTED}$`),
        );
        assert.equal(startPairCalls, 0);
        assert.deepEqual(readFileSync(heldStore), bytesBefore);
        assert.deepEqual(readFileSync(join(storeLockPath(heldStore), "holder")), holderBefore);

        // Running classic instance keeps registering
        const reg2 = await postJson(`${running.url}/register`, { capsule_id: FIXED_64_B });
        assert.equal(reg2.status, 200);
      } finally {
        await running.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
