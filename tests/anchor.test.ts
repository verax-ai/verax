import { strict as assert } from "node:assert";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { copyFileSync, cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, checkpointHash, signCheckpoint, totalsFromDecisionRecords, type SignedCheckpoint } from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import { anchorEntryHash, appendAnchor, listPieceFiles, verifyLedger, verifyReceipt } from "@verax-ai/proxy";
import { MerkleLog } from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt } from "../packages/anchor-service/src/receipt.ts";
import {
  CborTag,
  decodeCborItem,
  decodeSign1,
  rootFromInclusion,
  sign1Structure,
} from "../packages/proxy/src/transparency-receipt.ts";

import { registerCheckpoint, runAnchor } from "../packages/body/src/anchor-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ledger = join(root, "test-vectors", "v1", "valid-full", "ledger");
const pins = join(root, "test-vectors", "v1", "valid-full", "pins");
// A receipt for valid-full's checkpoint, issued by action-state-group/capsule-anchor
// at 0444792 run on loopback with an ephemeral key; service-key.pem is that key.
const fixture = join(root, "tests", "fixtures", "anchor-capsule");
const serviceKey = readFileSync(join(fixture, "service-key.pem"), "utf8");

function copyLedger(withAnchors = true): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-anchor-"));
  for (const name of readdirSync(ledger)) copyFileSync(join(ledger, name), join(dir, name));
  if (withAnchors) copyFileSync(join(fixture, "checkpoint-anchors.jsonl"), join(dir, "checkpoint-anchors.jsonl"));
  return dir;
}

const pinned = () => ({
  publicKeyPem: readFileSync(join(pins, "record-key.pem"), "utf8"),
  witnessPublicKeyPem: readFileSync(join(pins, "witness-key.pem"), "utf8"),
  checkpointPublicKeyPem: readFileSync(join(pins, "witness-key.pem"), "utf8"),
});

type Row = { checkpointHash: string; entryHash: string; leafIndex: number; treeSize: number; receiptB64: string };

function editAnchor(dir: string, edit: (row: Row) => void): void {
  const path = join(dir, "checkpoint-anchors.jsonl");
  const row = JSON.parse(readFileSync(path, "utf8").trim()) as Row;
  edit(row);
  writeFileSync(path, `${JSON.stringify(row)}\n`, "utf8");
}

/** Enough CBOR to re-encode a receipt: uint, nint, bstr, tstr, array, map, null, tag. */
function cbor(value: unknown): Buffer {
  const head = (major: number, n: number): Buffer => {
    if (n < 24) return Buffer.of((major << 5) | n);
    if (n < 0x100) return Buffer.of((major << 5) | 24, n);
    if (n < 0x10000) return Buffer.of((major << 5) | 25, n >> 8, n & 0xff);
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  };
  if (value === null) return Buffer.of(0xf6);
  if (typeof value === "number") return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === "string") return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), value]);
  if (value instanceof CborTag) return Buffer.concat([head(6, value.tag), cbor(value.value)]);
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw new Error("cbor-test-encoder");
}

/** The fixture's receipt with its protected header replaced, signed again by a key this test holds. */
function resignedReceipt(protectedHeader: Map<unknown, unknown>): { receipt: Buffer; keyPem: string; entry: Buffer } {
  const row = JSON.parse(readFileSync(join(fixture, "checkpoint-anchors.jsonl"), "utf8").trim()) as Row;
  const original = decodeSign1(Buffer.from(row.receiptB64, "base64"));
  const entry = Buffer.from(row.entryHash, "hex");
  const proof = (original.unprotected.get(396) as Map<unknown, unknown[]>).get(-1)![0] as Uint8Array;
  const [treeSize, leafIndex, path] = decodeCborItem(proof) as [number, number, Uint8Array[]];
  const root = rootFromInclusion(entry, leafIndex, treeSize, path);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const protectedBytes = cbor(protectedHeader);
  const signature = sign(null, sign1Structure(protectedBytes, root), privateKey);
  const receipt = cbor(new CborTag(18, [protectedBytes, original.unprotected, null, new Uint8Array(signature)]));
  return { receipt, keyPem: publicKey.export({ type: "spki", format: "pem" }).toString(), entry };
}

function otherKey(): string {
  return generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString();
}

/**
 * A checkpoint registered with a Transparency Service someone else runs is
 * held by a second party. The receipt names no key, so it says nothing until
 * the reader checks it under the service key they hold.
 */
describe("anchors in verify", () => {
  it("a receipt from capsule-anchor verifies under its service key", async () => {
    const dir = copyLedger();
    try {
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, true, JSON.stringify(result.problems));
      assert.equal(result.anchors.verified, 1);
      assert.match(result.anchors.line, /verify under the key you supplied; the furthest anchored checkpoint covers 8 record/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const pemPair = (): { key: string; pub: string } => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    return { key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), pub: publicKey.export({ type: "spki", format: "pem" }).toString() };
  };
  /** Registers these checkpoints with a service of its own, in this order, and says how many records the furthest covers. */
  async function furthest(dir: string, order: readonly string[], checkpointPublicKeyPem?: string) {
    const { key, pub } = pemPair();
    const log = new MerkleLog();
    for (const hash of order) {
      const entryHash = anchorEntryHash(hash, "register");
      const leaf = log.append({ ownerId: "owner", entry: Buffer.from(entryHash, "hex"), atMs: 1 });
      const { receipt, treeSize, leafIndex } = issueReceipt(log, leaf, key);
      appendAnchor(dir, {
        v: 1, checkpointHash: hash, service: "https://anchor.example", route: "register", entryHash, leafIndex, treeSize,
        receiptB64: receipt.toString("base64"), atMs: 1,
      });
    }
    const { ok, anchors } = await verifyLedger(dir, { anchorPublicKeyPem: pub, ...(checkpointPublicKeyPem ? { checkpointPublicKeyPem } : {}) });
    assert.equal(anchors.verified, order.length, anchors.line);
    return { ok, covers: /; the furthest anchored checkpoint covers (\d+) record\(s\)$/.exec(anchors.line)?.[1] };
  }
  const kept = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints");

  it("names what the furthest anchored checkpoint covers, in whatever order the receipts came", async () => {
    const rows = readFileSync(join(kept, "checkpoints.jsonl"), "utf8").trim().split("\n");
    const [first, second] = rows.map((line) => checkpointHash(JSON.parse(line) as SignedCheckpoint));
    for (const [order, covers] of [[[first!], 1], [[first!, second!], 2], [[second!, first!], 2]] as const) {
      const dir = mkdtempSync(join(tmpdir(), "verax-anchor-two-"));
      try {
        cpSync(kept, dir, { recursive: true });
        assert.equal((await furthest(dir, order)).covers, `${covers}`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("does not count what only a checkpoint of another key names", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-anchor-foreign-"));
    try {
      cpSync(kept, dir, { recursive: true });
      const records = listPieceFiles(kept).flatMap(({ decisions }) => readFileSync(decisions, "utf8").split("\n")).filter((line) => line !== "").map((line) => JSON.parse(line) as SignedDecisionRecord);
      assert.equal(records.length, 2);
      const [witness, other] = [pemPair(), pemPair()];
      const signed = (epoch: number, of: SignedDecisionRecord[], prev: SignedCheckpoint | null, { key, pub } = witness): SignedCheckpoint =>
        signCheckpoint(
          buildCheckpointClaims(epoch, of, epoch, Math.max(...records.map(({ claims }) => claims.timestampMs)) + 1 + epoch, prev && checkpointHash(prev), totalsFromDecisionRecords, (row: SignedDecisionRecord) => decisionRecordHash(row)),
          key,
          pub,
        );
      const first = signed(0, records.slice(0, 1), null);
      const foreign = signed(1, records, first, other);
      // Of an empty window: it names no record, and covers what the ones before it do.
      const last = signed(2, [], foreign);
      writeFileSync(join(dir, "checkpoints.jsonl"), [first, foreign, last].map((row) => `${JSON.stringify(row)}\n`).join(""));
      assert.deepEqual(await furthest(dir, [first, last].map((row) => checkpointHash(row)), witness.pub), { ok: false, covers: "1" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a ledger that ends at an anchored checkpoint does not read as one that was never cut", async () => {
    // The same files are what is left when a longer ledger is set back to this checkpoint.
    const dir = copyLedger();
    try {
      const pin = (name: string) => join(pins, name);
      const last = async (...anchorKey: string[]): Promise<string> => {
        const lines: string[] = [];
        const code = await runVerify(
          [dir, "--key", pin("record-key.pem"), "--witness-key", pin("witness-key.pem"), "--checkpoint-key", pin("witness-key.pem"),
            "--operator-credentials", pin("operator-credentials.json"), ...anchorKey],
          (s) => lines.push(s),
        );
        assert.equal(code, 0, lines.join("\n"));
        return lines.join("\n").split("\n").at(-1) ?? "";
      };
      assert.match(await last("--anchor-key", join(fixture, "service-key.pem")), /^VERIFIED \(rollback not checked: the anchor service was not asked/);
      assert.match(await last(), /^VERIFIED \(rollback not checked: anchor receipts not checked/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("without the service key the receipt is counted and said to be unchecked", async () => {
    const dir = copyLedger();
    try {
      const result = await verifyLedger(dir, pinned());
      assert.equal(result.ok, true, JSON.stringify(result.problems));
      assert.equal(result.anchors.checked, false);
      assert.match(result.anchors.line, /not checked: pin the service key with --anchor-key/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a ledger with no anchors says so and still verifies", async () => {
    const dir = copyLedger(false);
    try {
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, true, JSON.stringify(result.problems));
      assert.match(result.anchors.line, /^anchors: none/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("another service key does not verify the receipt", async () => {
    const dir = copyLedger();
    try {
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: otherKey() });
      assert.equal(result.ok, false);
      assert.ok(result.problems.some((p) => p.startsWith("anchor receipt does not verify")), JSON.stringify(result.problems));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a flipped byte in the receipt's audit path fails at the signature over the rebuilt root", async () => {
    const dir = copyLedger();
    try {
      editAnchor(dir, (row) => {
        const bytes = Buffer.from(row.receiptB64, "base64");
        // The audit path sits in the unprotected header, before the 64-byte signature.
        bytes[bytes.length - 70] = bytes[bytes.length - 70]! ^ 0x01;
        row.receiptB64 = bytes.toString("base64");
      });
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, false);
      assert.ok(result.problems.some((p) => p.includes("(receipt-sig:")), JSON.stringify(result.problems));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("an entry hash that is not the checkpoint's is named before the receipt is read", async () => {
    const dir = copyLedger();
    try {
      editAnchor(dir, (row) => {
        row.entryHash = createHash("sha256").update("another entry").digest("hex");
      });
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, false);
      assert.ok(result.problems.some((p) => p.startsWith("anchor entry hash is not the checkpoint's")), JSON.stringify(result.problems));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a receipt whose protected vds is not RFC9162_SHA256 fails at the vds gate, though its signature is good", () => {
    const honest = resignedReceipt(new Map<unknown, unknown>([[1, -8], [395, 1]]));
    assert.equal(verifyReceipt(honest.receipt, honest.entry, honest.keyPem).ok, true);
    const other = resignedReceipt(new Map<unknown, unknown>([[1, -8], [395, 2]]));
    const check = verifyReceipt(other.receipt, other.entry, other.keyPem);
    assert.equal(check.ok, false);
    assert.equal(check.ok ? null : check.stage, "vds-gate");
  });

  it("a receipt without a CWT Claims header still verifies and reports no signing time", () => {
    const without = resignedReceipt(new Map<unknown, unknown>([[1, -8], [395, 1]]));
    const check = verifyReceipt(without.receipt, without.entry, without.keyPem);
    assert.equal(check.ok, true, check.ok ? "" : check.reason);
    if (!check.ok) return;
    assert.equal("issuedAtSec" in check, false);
  });

  it("a receipt that marks a header critical is refused unless this reader understands it", () => {
    const understood = resignedReceipt(new Map<unknown, unknown>([[1, -8], [395, 1], [2, [395]]]));
    assert.equal(verifyReceipt(understood.receipt, understood.entry, understood.keyPem).ok, true);
    for (const crit of [[999], [], "395"]) {
      const r = resignedReceipt(new Map<unknown, unknown>([[1, -8], [395, 1], [2, crit]]));
      const check = verifyReceipt(r.receipt, r.entry, r.keyPem);
      assert.equal(check.ok, false, `crit ${JSON.stringify(crit)} was accepted`);
      assert.equal(check.ok ? null : check.stage, "receipt-decode");
    }
  });

  it("a receipt for a checkpoint the ledger does not hold is named", async () => {
    const dir = copyLedger();
    try {
      editAnchor(dir, (row) => {
        row.checkpointHash = "00".repeat(32);
      });
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, false);
      assert.ok(result.problems.some((p) => p.startsWith("anchor names a checkpoint the ledger does not hold")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a row whose leaf position disagrees with its receipt is named", async () => {
    const dir = copyLedger();
    try {
      editAnchor(dir, (row) => {
        row.treeSize += 1;
      });
      const result = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(result.ok, false);
      assert.ok(result.problems.some((p) => p.startsWith("anchor row disagrees with its receipt")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("verax anchor", () => {
  const row = JSON.parse(readFileSync(join(fixture, "checkpoint-anchors.jsonl"), "utf8").trim()) as Row;
  const answer = {
    receipt_b64: row.receiptB64,
    entry_hash: row.entryHash,
    leaf_index: row.leafIndex,
    tree_size: row.treeSize,
  };

  function fakeService(body: unknown, seen: { url: string; body: string }[]): typeof fetch {
    return (async (url: string | URL | Request, init?: RequestInit) => {
      seen.push({ url: String(url), body: String(init?.body ?? "") });
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
  }

  it("sends only the checkpoint hash, keeps the receipt, and does not send it twice", async () => {
    const dir = copyLedger(false);
    const keyFile = join(dir, "service-key.pem");
    writeFileSync(keyFile, serviceKey, "utf8");
    try {
      const seen: { url: string; body: string }[] = [];
      const out: string[] = [];
      const code = await runAnchor(
        [dir, "--service", "https://witness.example", "--service-key", keyFile],
        (s) => out.push(s),
        fakeService(answer, seen),
        () => 1,
      );
      assert.equal(code, 0, out.join("\n"));
      assert.equal(seen.length, 1);
      assert.equal(seen[0]!.url, "https://witness.example/register");
      assert.deepEqual(JSON.parse(seen[0]!.body), { capsule_id: row.checkpointHash });
      const kept = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
      assert.equal(kept.anchors.verified, 1, JSON.stringify(kept.problems));
      const again = await runAnchor([dir, "--service", "https://witness.example"], (s) => out.push(s), fakeService(answer, seen));
      assert.equal(again, 0);
      assert.equal(seen.length, 1, "a checkpoint already anchored at that service was sent again");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses to keep a receipt that does not verify under --service-key", async () => {
    const dir = copyLedger(false);
    const keyFile = join(dir, "other.pem");
    writeFileSync(keyFile, otherKey(), "utf8");
    try {
      const out: string[] = [];
      const code = await runAnchor([dir, "--service", "https://witness.example", "--service-key", keyFile], (s) => out.push(s), fakeService(answer, []));
      assert.equal(code, 1);
      assert.match(out.join("\n"), /not kept/);
      const result = await verifyLedger(dir, pinned());
      assert.match(result.anchors.line, /^anchors: none/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a receipt for another entry", async () => {
    const dir = copyLedger(false);
    try {
      const out: string[] = [];
      const code = await runAnchor([dir, "--service", "https://witness.example"], (s) => out.push(s), fakeService({ ...answer, entry_hash: "11".repeat(32) }, []));
      assert.equal(code, 1);
      assert.match(out.join("\n"), /another entry/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("an empty --service-key file is a usage error, not a skipped check", async () => {
    const dir = copyLedger(false);
    const keyFile = join(dir, "empty.pem");
    writeFileSync(keyFile, "  \n", "utf8");
    try {
      const out: string[] = [];
      const code = await runAnchor([dir, "--service", "https://witness.example", "--service-key", keyFile], (s) => out.push(s), fakeService(answer, []));
      assert.equal(code, 64);
      assert.match((await verifyLedger(dir, pinned())).anchors.line, /^anchors: none/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses an answer larger than a receipt can be, without keeping it", async () => {
    const dir = copyLedger(false);
    try {
      const out: string[] = [];
      // Under the body cap, over what a receipt can be: refused by the receipt length.
      const long = { ...answer, receipt_b64: "A".repeat(100_000) };
      assert.equal(await runAnchor([dir, "--service", "https://witness.example"], (s) => out.push(s), fakeService(long, [])), 1);
      // Base64 the length cap allows that decodes past the 64 KiB the reader accepts.
      const over = { ...answer, receipt_b64: Buffer.alloc(65_537, 1).toString("base64") };
      assert.equal(await runAnchor([dir, "--service", "https://witness.example"], (s) => out.push(s), fakeService(over, [])), 1);
      // A short receipt in a body past the cap: refused before the body is parsed.
      const padded = { ...answer, padding: "A".repeat(300_000) };
      assert.equal(await runAnchor([dir, "--service", "https://witness.example"], (s) => out.push(s), fakeService(padded, [])), 1);
      assert.match((await verifyLedger(dir, pinned())).anchors.line, /^anchors: none/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses plain http except on loopback", async () => {
    const out: string[] = [];
    assert.equal(await runAnchor(["dir", "--service", "http://witness.example"], (s) => out.push(s), fakeService(answer, [])), 64);
    assert.equal(await runAnchor(["dir", "--service", "https://u:p@witness.example"], (s) => out.push(s), fakeService(answer, [])), 64);
  });

  it("the receipt verifier itself fails closed on a different leaf entry", () => {
    const check = verifyReceipt(Buffer.from(row.receiptB64, "base64"), Buffer.alloc(32, 7), serviceKey);
    assert.equal(check.ok, false);
  });

  it("sends Authorization from --token-file and never writes the token into the ledger directory", async () => {
    const dir = copyLedger(false);
    const keyFile = join(dir, "service-key.pem");
    const tokenFile = join(dir, "token.txt");
    const token = "client-token-value-20chars";
    writeFileSync(keyFile, serviceKey, "utf8");
    writeFileSync(tokenFile, `${token}\n`, "utf8");
    try {
      const seen: { url: string; body: string; authorization: string | null }[] = [];
      const out: string[] = [];
      const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
        const headers = new Headers(init?.headers);
        seen.push({ url: String(url), body: String(init?.body ?? ""), authorization: headers.get("authorization") });
        return new Response(JSON.stringify(answer), { status: 200, headers: { "content-type": "application/json" } });
      }) as typeof fetch;
      const code = await runAnchor(
        [dir, "--service", "https://witness.example", "--service-key", keyFile, "--token-file", tokenFile],
        (s) => out.push(s),
        fetchImpl,
        () => 1,
      );
      assert.equal(code, 0, out.join("\n"));
      assert.equal(seen[0]!.authorization, `Bearer ${token}`);
      assert.ok(!out.join("\n").includes(token));
      const anchors = readFileSync(join(dir, "checkpoint-anchors.jsonl"), "utf8");
      assert.ok(!anchors.includes(token));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a 401 from the service is unauthorized, not unreachable", async () => {
    const fetch401 = (async () => new Response("", { status: 401 })) as typeof fetch;
    const got = await registerCheckpoint("https://witness.example", row.checkpointHash, null, fetch401);
    assert.equal(got.ok, false);
    assert.equal(got.ok ? "" : got.reason, "unauthorized");
  });

  it("a short --token-file is a usage error", async () => {
    const dir = copyLedger(false);
    const tokenFile = join(dir, "short.txt");
    writeFileSync(tokenFile, "too-short\n", "utf8");
    try {
      const out: string[] = [];
      const code = await runAnchor(
        [dir, "--service", "https://witness.example", "--token-file", tokenFile],
        (s) => out.push(s),
        fakeService(answer, []),
      );
      assert.equal(code, 64);
      assert.match(out.join("\n"), /20 to 512 printable ASCII/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a --token-file with whitespace inside the token is a usage error", async () => {
    const dir = copyLedger(false);
    const tokenFile = join(dir, "spaced.txt");
    writeFileSync(tokenFile, "token with spaces inside!!\n", "utf8");
    try {
      const out: string[] = [];
      const code = await runAnchor(
        [dir, "--service", "https://witness.example", "--token-file", tokenFile],
        (s) => out.push(s),
        fakeService(answer, []),
      );
      assert.equal(code, 64);
      assert.match(out.join("\n"), /20 to 512 printable ASCII/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
