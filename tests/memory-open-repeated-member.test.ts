/**
 * The memory store's open, and the two memory commands, stop on a repeated
 * member name before they sign, write, or delete. Doctor names each such line.
 */
import { strict as assert } from "node:assert";
import {
  appendFileSync,
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, relative } from "node:path";
import { before, describe, it } from "node:test";

import type { SignedDecisionRecord } from "@cedulon/core";

import { runDoctor } from "../packages/body/src/doctor.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { runMemoryReattest } from "../packages/body/src/memory-reattest-cli.ts";
import { runMemoryRehead } from "../packages/body/src/memory-rehead-cli.ts";
import {
  MEMORY_COMMITS_FILE,
  memoryHeadPath,
  memorySigner,
  openMemoryStoreSync,
  recordSigner,
} from "../packages/body/src/memory-store.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { TEST_RECORD_INPUTS, appendTestRecord } from "../packages/proxy/tests/helpers.ts";
import { LEGACY_PIECE_ID, listPieceFiles } from "../packages/proxy/src/ledger-manifest.ts";

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];
type Command = "reattest" | "rehead";
const COMMANDS: readonly Command[] = ["reattest", "rehead"];

type Tree = { root: string; state: string; keys: string; head: string };
type Rotated = Tree & { effectsRel: string };

let plain: Tree;
let rotated: Rotated;
let loggedSnapshots = false;

function poisonLine(line: string, kind: Kind): string {
  assert.equal(line.startsWith("{"), true, line.slice(0, 40));
  const rest = line.slice(1);
  if (kind === "plain") return `{"ref":"a","ref":"b",${rest}`;
  if (kind === "escaped") return `{"ref":"a","\\u0072ef":"b",${rest}`;
  return `{"wrap":{"ref":"a","ref":"b"},${rest}`;
}

function poisonFile(path: string, kind: Kind): void {
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  const at = lines.findIndex((line) => line !== "");
  assert.ok(at >= 0, path);
  lines[at] = poisonLine(lines[at]!, kind);
  writeFileSync(path, lines.join("\n"));
}

function poisonDocument(path: string, kind: Kind): void {
  writeFileSync(path, poisonLine(readFileSync(path, "utf8"), kind));
}

function poisonTail(path: string, kind: Kind): void {
  let text = readFileSync(path, "utf8");
  assert.equal(text.endsWith("\n"), true, path);
  text = text.slice(0, -1);
  const lines = text.split("\n");
  lines[lines.length - 1] = poisonLine(lines[lines.length - 1]!, kind);
  writeFileSync(path, lines.join("\n"));
}

function recordClaims(i: number) {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: "00".repeat(32),
    policyHash: "11".repeat(32),
    inputsHash: "00".repeat(32),
    decision: "allow" as const,
    reasonCode: "allow",
    ref: `r-${i}`,
    effectClass: "memory.get",
    effectHash: "22".repeat(32),
    timestampMs: 1_700_000_000_000 + i,
    nonce: `n-${i}`,
  };
}

function snapshotDir(dir: string, prefix: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  if (!existsSync(dir)) return out;
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      const path = join(current, name);
      const rel = `${prefix}/${relative(dir, path).replaceAll("\\", "/")}`;
      if (rel === "state/ledger.lock") continue;
      if (statSync(path).isDirectory()) walk(path);
      else out.set(rel, readFileSync(path));
    }
  };
  walk(dir);
  return out;
}

function snapshotAll(tree: Tree): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  for (const [dir, prefix] of [
    [tree.state, "state"],
    [tree.keys, "keys"],
    [tree.head, "head"],
  ] as const) {
    for (const [name, bytes] of snapshotDir(dir, prefix)) out.set(name, bytes);
  }
  return out;
}

function sameSnapshot(before: Map<string, Buffer>, after: Map<string, Buffer>, label: string): void {
  if (!loggedSnapshots) {
    loggedSnapshots = true;
    console.log(`snapshot-files ${[...before.keys()].sort().join(",")}`);
  }
  assert.deepEqual([...after.keys()].sort(), [...before.keys()].sort(), label);
  for (const [name, bytes] of before) assert.ok(after.get(name)!.equals(bytes), `${label} ${name}`);
}

/** Node 22 `cpSync` without a filter creates POSIX directories with the umask default, so a 0700 ledger copy comes out 0755. */
function restoreCopiedModes(src: string, dest: string): void {
  if (process.platform === "win32") return;
  const st = statSync(src);
  chmodSync(dest, st.mode & 0o777);
  if (!st.isDirectory()) return;
  for (const name of readdirSync(src)) restoreCopiedModes(join(src, name), join(dest, name));
}

function copyTree(src: Tree): Tree {
  const root = mkdtempSync(join(tmpdir(), "verax-mem-case-"));
  cpSync(src.root, root, { recursive: true });
  restoreCopiedModes(src.root, root);
  if (process.platform !== "win32") {
    assert.equal(statSync(join(root, "state")).mode & 0o777, 0o700);
  }
  return { root, state: join(root, "state"), keys: join(root, "keys"), head: join(root, "head") };
}

async function withCounts<T>(fn: () => Promise<T>): Promise<{ record: number; memory: number; result: T }> {
  const recordSign = recordSigner.sign;
  const memorySign = memorySigner.sign;
  const counts = { record: 0, memory: 0 };
  recordSigner.sign = (payload, pem) => {
    counts.record += 1;
    return recordSign(payload, pem);
  };
  memorySigner.sign = (payload, pem) => {
    counts.memory += 1;
    return memorySign(payload, pem);
  };
  try {
    const result = await fn();
    return { record: counts.record, memory: counts.memory, result };
  } finally {
    recordSigner.sign = recordSign;
    memorySigner.sign = memorySign;
  }
}

function envOf(tree: Tree): NodeJS.ProcessEnv {
  return { ...process.env, VERAX_KEYS_DIR: tree.keys, VERAX_MEMORY_HEAD_DIR: tree.head };
}

async function runCmd(which: Command, tree: Tree): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const stdout = { write(s: string) { out += s; return true; } };
  const stderr = { write(s: string) { err += s; return true; } };
  const argv = [which, tree.state];
  const env = envOf(tree);
  const code = which === "reattest"
    ? await runMemoryReattest(argv, stdout, stderr, env)
    : await runMemoryRehead(argv, stdout, stderr, env);
  return { code, out, err };
}

async function expectCommandStop(which: Command, tree: Tree, message: string): Promise<void> {
  const before = snapshotAll(tree);
  const counted = await withCounts(() => runCmd(which, tree));
  assert.equal(counted.result.code, 1, `${message} ${counted.result.err}`);
  assert.equal(counted.result.err, `memory-${which}-failed:${message}\n`);
  assert.equal(counted.record, 0, message);
  assert.equal(counted.memory, 0, message);
  sameSnapshot(before, snapshotAll(tree), message);
  assert.equal(existsSync(join(tree.state, "ledger.lock")), false, message);
}

async function expectOpenStop(tree: Tree, message: string): Promise<void> {
  const signers = loadOrCreateSigners(tree.state, tree.keys);
  const before = snapshotAll(tree);
  const counted = await withCounts(async () => {
    try {
      openMemoryStoreSync({
        stateDir: tree.state,
        publicKeyPem: signers.recordSigner.publicKeyPem,
        privateKeyPem: signers.recordSigner.privateKeyPem,
        headDir: tree.head,
      });
    } catch (err) {
      const error = err as Error;
      assert.equal(error.name, "MemoryRepeatedMemberError", `${message} ${error.name} ${error.message}`);
      assert.equal(error.message, message);
      return;
    }
    assert.fail(`opened ${message}`);
  });
  assert.equal(counted.record, 0, message);
  assert.equal(counted.memory, 0, message);
  sameSnapshot(before, snapshotAll(tree), message);
}

function placeHead(tree: Tree, kind: Kind): string {
  const names = readdirSync(tree.head).filter((name) => name.endsWith(".json"));
  assert.equal(names.length, 1, names.join(","));
  const text = poisonLine(readFileSync(join(tree.head, names[0]!), "utf8"), kind);
  const dest = memoryHeadPath(tree.state, tree.head);
  writeFileSync(dest, text);
  const previous = join(tree.head, names[0]!);
  if (previous !== dest) unlinkSync(previous);
  return `head:${basename(dest)}`;
}

async function buildPlain(): Promise<Tree> {
  const root = mkdtempSync(join(tmpdir(), "verax-mem-plain-"));
  const state = join(root, "state");
  const keys = join(root, "keys");
  const head = join(root, "head");
  mkdirSync(head, { recursive: true, mode: 0o700 });
  const signers = loadOrCreateSigners(state, keys);
  const ledger = new FileLedger(state, { recordSigner: signers.recordSigner });
  ledger.effectSigner = signers.effectSigner;
  try {
    await appendTestRecord(ledger, recordClaims(0));
    await ledger.appendEffect(
      { ref: "r-0", effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 1 },
      "self",
      "33".repeat(32),
    );
  } finally {
    ledger.close();
  }
  const store = openMemoryStoreSync({
    stateDir: state,
    publicKeyPem: signers.recordSigner.publicKeyPem,
    privateKeyPem: signers.recordSigner.privateKeyPem,
    headDir: head,
  });
  const put = await store.put({
    tenantKey: "tenant-a",
    id: "fact-a",
    body: { fact: "alpha" },
    source: { uri: "file://fact-a", retrievedAtMs: 1 },
    validFromMs: 0,
    validUntilMs: 9_000_000_000_000,
    putRef: "test",
    quotaBytes: 1_000_000,
  });
  assert.equal(put.ok, true, JSON.stringify(put));
  return { root, state, keys, head };
}

async function buildRotated(): Promise<Rotated> {
  const root = mkdtempSync(join(tmpdir(), "verax-mem-rot-"));
  const state = join(root, "state");
  const keys = join(root, "keys");
  const head = join(root, "head");
  mkdirSync(head, { recursive: true, mode: 0o700 });
  const signers = loadOrCreateSigners(state, keys);
  const ledger = new FileLedger(state, { pieceMaxRows: 1, recordSigner: signers.recordSigner });
  ledger.effectSigner = signers.effectSigner;
  try {
    await appendTestRecord(ledger, recordClaims(0));
    await ledger.appendEffect(
      { ref: "r-0", effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 2 },
      "self",
      "33".repeat(32),
    );
    await appendTestRecord(ledger, recordClaims(1));
  } finally {
    ledger.close();
  }
  const stamped = new FileLedger(state, { pieceMaxRows: 1 });
  stamped.close();
  const stampPath = join(state, "index-format.json");
  const stamp = JSON.parse(readFileSync(stampPath, "utf8")) as { piece: string | null };
  stamp.piece = LEGACY_PIECE_ID;
  writeFileSync(stampPath, `${JSON.stringify(stamp)}\n`);
  const closed = listPieceFiles(state).filter((piece) => piece.closed && piece.id !== LEGACY_PIECE_ID);
  assert.equal(closed.length, 1, listPieceFiles(state).map((piece) => `${piece.id}:${piece.closed}`).join(","));
  const effectsRel = relative(state, closed[0]!.effects).replaceAll("\\", "/");
  return { root, state, keys, head, effectsRel };
}

function legacyBody(id: string): string {
  return JSON.stringify({
    id,
    body: { fact: id },
    source: { uri: `file://${id}`, retrievedAtMs: 1 },
    validUntilMs: 9_000_000_000_000,
  });
}

describe("memory open repeated member", { concurrency: 1 }, () => {
  before(async () => {
    plain = await buildPlain();
    rotated = await buildRotated();
    console.log(`snapshot-files plain ${[...snapshotAll(plain).keys()].sort().join(",")}`);
    console.log(`snapshot-files rotated ${[...snapshotAll(rotated).keys()].sort().join(",")}`);
  });

  for (const kind of KINDS) {
    it(`open stops on memory-commits.jsonl (${kind})`, async () => {
      const tree = copyTree(plain);
      poisonFile(join(tree.state, MEMORY_COMMITS_FILE), kind);
      await expectOpenStop(tree, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1`);
    });

    it(`open stops on the head file (${kind})`, async () => {
      const tree = copyTree(plain);
      const name = placeHead(tree, kind);
      await expectOpenStop(tree, `memory-file-repeated-member:${name}`);
    });

    for (const which of COMMANDS) {
      it(`${which} stops on decisions.jsonl (${kind})`, async () => {
        const tree = copyTree(plain);
        poisonFile(join(tree.state, "decisions.jsonl"), kind);
        await expectCommandStop(which, tree, "ledger-line-repeated-member:decisions.jsonl:1");
      });

      it(`${which} stops on effects.jsonl (${kind})`, async () => {
        const tree = copyTree(plain);
        poisonFile(join(tree.state, "effects.jsonl"), kind);
        await expectCommandStop(which, tree, "ledger-line-repeated-member:effects.jsonl:1");
      });

      it(`${which} stops on index.jsonl (${kind})`, async () => {
        const tree = copyTree(plain);
        poisonFile(join(tree.state, "index.jsonl"), kind);
        await expectCommandStop(which, tree, "ledger-line-repeated-member:index.jsonl:1");
      });

      it(`${which} stops on an index tail (${kind})`, async () => {
        const tree = copyTree(plain);
        const path = join(tree.state, "index.jsonl");
        poisonTail(path, kind);
        const line = readFileSync(path, "utf8").split("\n").length;
        await expectCommandStop(which, tree, `ledger-line-repeated-member:index.jsonl:${line}`);
      });

      it(`${which} stops on index-format.json (${kind})`, async () => {
        const tree = copyTree(plain);
        poisonDocument(join(tree.state, "index-format.json"), kind);
        await expectCommandStop(which, tree, "ledger-manifest-repeated-member:index-format.json");
      });

      it(`${which} stops on memory-commits.jsonl (${kind})`, async () => {
        const tree = copyTree(plain);
        poisonFile(join(tree.state, MEMORY_COMMITS_FILE), kind);
        await expectCommandStop(which, tree, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1`);
      });

      it(`${which} stops on the head file (${kind})`, async () => {
        const tree = copyTree(plain);
        const name = placeHead(tree, kind);
        await expectCommandStop(which, tree, `memory-file-repeated-member:${name}`);
      });

      it(`${which} stops on inputs.jsonl when the index is rebuilt (${kind})`, async () => {
        const tree = copyTree(plain);
        unlinkSync(join(tree.state, "index.jsonl"));
        unlinkSync(join(tree.state, "index-format.json"));
        appendFileSync(join(tree.state, "inputs.jsonl"), `${JSON.stringify({ ref: "r-0", inputs: { note: "kept" } })}\n`);
        poisonFile(join(tree.state, "inputs.jsonl"), kind);
        await expectCommandStop(which, tree, "ledger-line-repeated-member:inputs.jsonl:1");
      });

      it(`${which} stops on the manifest (${kind})`, async () => {
        const tree = copyTree(rotated);
        poisonDocument(join(tree.state, "ledger-manifest.json"), kind);
        await expectCommandStop(which, tree, "ledger-manifest-repeated-member:ledger-manifest.json");
      });

      it(`${which} stops on a closed piece the stamp still scans (${kind})`, async () => {
        const tree = copyTree(rotated);
        poisonFile(join(tree.state, rotated.effectsRel), kind);
        await expectCommandStop(which, tree, `ledger-line-repeated-member:${rotated.effectsRel}:1`);
      });
    }
  }

  for (const which of COMMANDS) {
    it(`${which} creates no key and no head when a memory line repeats a member`, async () => {
      const root = mkdtempSync(join(tmpdir(), "verax-mem-nokey-"));
      const tree: Tree = {
        root,
        state: join(root, "state"),
        keys: join(root, "keys"),
        head: join(root, "head"),
      };
      mkdirSync(tree.state, { recursive: true, mode: 0o700 });
      writeFileSync(join(tree.state, MEMORY_COMMITS_FILE), '{"ref":"a","ref":"b"}\n');
      const before = snapshotAll(tree);
      const counted = await withCounts(() => runCmd(which, tree));
      assert.equal(counted.result.code, 1, counted.result.err);
      assert.equal(counted.result.err, `memory-${which}-failed:memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1\n`);
      assert.equal(counted.record, 0);
      assert.equal(counted.memory, 0);
      assert.equal(existsSync(tree.keys), false);
      assert.equal(existsSync(tree.head), false);
      sameSnapshot(before, snapshotAll(tree), which);
      assert.equal(existsSync(join(tree.state, "ledger.lock")), false);
    });

    it(`${which} releases the lock, so the next open takes it at once`, async () => {
      const tree = copyTree(plain);
      poisonFile(join(tree.state, MEMORY_COMMITS_FILE), "plain");
      const first = await runCmd(which, tree);
      assert.equal(first.code, 1, first.err);
      assert.match(first.err, /memory-line-repeated-member:memory-commits\.jsonl:1/);
      assert.doesNotMatch(first.err, /ledger-locked/);
      const second = await runCmd(which, tree);
      assert.equal(second.code, 1, second.err);
      assert.match(second.err, /memory-line-repeated-member:memory-commits\.jsonl:1/);
      assert.doesNotMatch(second.err, /body-running/);
      const ledger = new FileLedger(tree.state);
      ledger.close();
      assert.equal(existsSync(join(tree.state, "ledger.lock")), false);
    });
  }

  it("reattest does not sign or delete the first legacy file when a later one repeats a member", async () => {
    const root = mkdtempSync(join(tmpdir(), "verax-mem-order-"));
    const tree: Tree = {
      root,
      state: join(root, "state"),
      keys: join(root, "keys"),
      head: join(root, "head"),
    };
    mkdirSync(tree.state, { recursive: true, mode: 0o700 });
    const mem = join(tree.state, "tenants", "tenant-a", "memory");
    mkdirSync(mem, { recursive: true, mode: 0o700 });
    const first = join(mem, "a.json");
    const second = join(mem, "b.json");
    writeFileSync(first, legacyBody("a"));
    writeFileSync(second, legacyBody("b"));
    poisonFile(second, "nested");
    const before = readFileSync(first);
    const counted = await withCounts(() => runCmd("reattest", tree));
    assert.equal(counted.result.code, 1, counted.result.err);
    assert.match(counted.result.err, /memory-file-repeated-member:tenants\/tenant-a\/memory\/b\.json/);
    assert.equal(existsSync(first), true);
    assert.ok(readFileSync(first).equals(before));
    assert.equal(existsSync(second), true);
    assert.equal(existsSync(tree.keys), false);
    assert.equal(existsSync(tree.head), false);
    assert.equal(counted.record, 0);
    assert.equal(counted.memory, 0);
    assert.equal(existsSync(join(tree.state, "ledger.lock")), false);
  });

  it("a legacy file that does not parse is still skipped", async () => {
    const tree = await buildPlain();
    const mem = join(tree.state, "tenants", "tenant-a", "memory");
    mkdirSync(mem, { recursive: true, mode: 0o700 });
    const path = join(mem, "nope.json");
    writeFileSync(path, "{");
    const result = await runCmd("reattest", tree);
    assert.equal(result.code, 0, result.err);
    assert.match(result.err, /^memory-reattest-skip:tenant-a\/nope\n$/);
    assert.equal(result.out, "");
    assert.equal(existsSync(path), true);
  });

  it("doctor names a ledger line, an inputs line, a memory line and the head", () => {
    const root = mkdtempSync(join(tmpdir(), "verax-mem-doc-"));
    const tree: Tree = {
      root,
      state: join(root, "state"),
      keys: join(root, "keys"),
      head: join(root, "head"),
    };
    mkdirSync(tree.state, { recursive: true, mode: 0o700 });
    mkdirSync(tree.keys, { recursive: true, mode: 0o700 });
    mkdirSync(tree.head, { recursive: true, mode: 0o700 });
    writeFileSync(join(tree.state, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
    writeFileSync(join(tree.state, "inputs.jsonl"), '{"ref":"a","\\u0072ef":"b"}\n');
    writeFileSync(join(tree.state, MEMORY_COMMITS_FILE), '{"wrap":{"ref":"a","ref":"b"}}\n');
    const headPath = memoryHeadPath(tree.state, tree.head);
    writeFileSync(headPath, '{"ref":"a","ref":"b"}\n');
    const before = snapshotAll(tree);
    const checks = runDoctor(
      { VERAX_STATE_DIR: tree.state, VERAX_KEYS_DIR: tree.keys, VERAX_MEMORY_HEAD_DIR: tree.head },
      [],
    );
    sameSnapshot(before, snapshotAll(tree), "doctor");
    const check = checks.find((item) => item.id === "ledger-lines");
    assert.ok(check, JSON.stringify(checks));
    assert.equal(check.level, "fail");
    assert.match(check.detail, /decisions\.jsonl:1/);
    assert.match(check.detail, /inputs\.jsonl:1/);
    assert.match(check.detail, /memory-commits\.jsonl:1/);
    assert.match(check.detail, new RegExp(`head:${basename(headPath).replace(".", "\\.")}:1`));
  });

  it("doctor prints 20 lines and says how many remain", () => {
    const state = mkdtempSync(join(tmpdir(), "verax-mem-doc21-"));
    const lines = Array.from({ length: 21 }, (_, i) => `{"n":${i},"n":${i}}`);
    writeFileSync(join(state, "decisions.jsonl"), `${lines.join("\n")}\n`);
    const check = runDoctor({ VERAX_STATE_DIR: state }, []).find((item) => item.id === "ledger-lines");
    assert.ok(check, "ledger-lines");
    const names = check.detail.match(/decisions\.jsonl:\d+/g) ?? [];
    assert.deepEqual(names, Array.from({ length: 20 }, (_, i) => `decisions.jsonl:${i + 1}`));
    assert.match(check.detail, /and 1 more/);
    assert.doesNotMatch(check.detail, /decisions\.jsonl:21/);
  });

  it("the same files without the line open and the commands finish", async () => {
    const tree = await buildPlain();
    const signers = loadOrCreateSigners(tree.state, tree.keys);
    const opened = openMemoryStoreSync({
      stateDir: tree.state,
      publicKeyPem: signers.recordSigner.publicKeyPem,
      privateKeyPem: signers.recordSigner.privateKeyPem,
      headDir: tree.head,
    });
    assert.equal(opened.historyUnavailable, false);
    assert.equal(opened.verifiedRead("tenant-a", "fact-a").kind, "ok");
    const mem = join(tree.state, "tenants", "tenant-a", "memory");
    mkdirSync(mem, { recursive: true, mode: 0o700 });
    writeFileSync(join(mem, "fact-b.json"), legacyBody("fact-b"));
    const reattest = await runCmd("reattest", tree);
    assert.equal(reattest.code, 0, reattest.err);
    assert.equal(reattest.out, "fact-b\n");
    assert.equal(existsSync(join(mem, "fact-b.json")), false);
    const rehead = await runCmd("rehead", tree);
    assert.equal(rehead.code, 0, rehead.err);
    assert.match(rehead.out, /^2 [0-9a-f]{16}\n$/);
  });

  it("a held ledger that was not loaded refuses appends and reads, and writes nothing", async () => {
    const tree = await buildPlain();
    const decisionsPath = join(tree.state, "decisions.jsonl");
    const before = readFileSync(decisionsPath);
    const held = FileLedger.hold(tree.state);
    try {
      let built = 0;
      const profile = held.signingProfile();
      const inputsHash = profile.digest(TEST_RECORD_INPUTS);
      await assert.rejects(
        () => held.appendDecisionChained(
          profile,
          { ref: "r-1", inputs: TEST_RECORD_INPUTS, inputsHash },
          () => {
            built += 1;
            return { ...recordClaims(1), inputsHash };
          },
        ),
        /ledger-not-loaded/,
      );
      assert.equal(built, 0);
      await assert.rejects(() => held.decisions(), /ledger-not-loaded/);
      await assert.rejects(() => held.lastDecisionHash(), /ledger-not-loaded/);
      assert.throws(() => held.lookupByRef("r-0"), /ledger-not-loaded/);
      assert.throws(() => held.counts(), /ledger-not-loaded/);
      assert.ok(readFileSync(decisionsPath).equals(before));
      held.load();
      assert.equal(held.lookupByRef("r-0")?.ref, "r-0");
    } finally {
      held.close();
    }
  });
});
