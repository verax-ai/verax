// The memory reader takes the hash schema from each signed commit, not from the module constant.
// A commit payload `v: 2` signs `hashSchema` (2 is SHA-256, 3 is SHA-512); a `v: 1` commit means
// schema 2. The schema chooses the version hash of the object the commit names and the hash by
// which the commit links to the previous payload, whichever schema that payload had. A memory head
// `v: 2` signs the same member and names its commit by the hash of its own schema.
//
// Commits of the current writer are made through `put`; `v: 2` commits are signed here with the
// same key, the way a later writer would sign them, and every expected hash is computed here.
import { strict as assert } from "node:assert";
import { createHash, createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import fs, { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { describe, it, mock } from "node:test";

import { canonical } from "@cedulon/core";

import {
  MEMORY_COMMITS_FILE,
  MemoryRepeatedMemberError,
  type MemoryStore,
  assertMemoryDocument,
  drainMemoryWrites,
  memoryHeadPath,
  memorySigner,
  memoryStateDirHash,
  memoryWritesPending,
  openMemoryStoreSync,
  recordSigner,
  reheadMemoryFromChain,
  relativeObjectPath,
  stopMemoryWrites,
} from "../packages/body/src/memory-store.ts";

type Schema = 2 | 3;
type Form = { v: 1 } | { v: 2; hashSchema: Schema };
type Payload = Record<string, unknown>;
type Fields = {
  tenantKey: string;
  id: string;
  revision: number;
  body: unknown;
  source: unknown;
  validFromMs: number;
  validUntilMs: number;
};
type Fixture = { state: string; headDir: string; publicKeyPem: string; privateKeyPem: string };

const TENANT = "tenant-a";
const UNTIL = Date.now() + 30 * 86_400_000;
const V1: Form = { v: 1 };
const V2S2: Form = { v: 2, hashSchema: 2 };
const V2S3: Form = { v: 2, hashSchema: 3 };
const ALGORITHM = { 2: "sha256", 3: "sha512" } as const;

function digest(value: unknown, schema: Schema): string {
  return createHash(ALGORITHM[schema]).update(canonical(value), "utf8").digest("hex");
}

function schemaOf(form: Form): Schema {
  return form.v === 1 ? 2 : form.hashSchema;
}

function fieldsFor(id: string, revision: number): Fields {
  return {
    tenantKey: TENANT,
    id,
    revision,
    body: { fact: `fact-${id}-${revision}` },
    source: { uri: `file://${id}`, retrievedAtMs: 1 },
    validFromMs: 1,
    validUntilMs: UNTIL,
  };
}

/** The version hash preimage of the store: `preimageSchema` is the member inside it, `schema` the hash over it. */
function versionHashOf(fields: Fields, schema: Schema, preimageSchema: Schema = schema): string {
  return digest({ purpose: "verax.memory.v2", hashSchema: preimageSchema, ...fields }, schema);
}

async function withFixture(run: (fx: Fixture) => Promise<void> | void): Promise<void> {
  const state = mkdtempSync(join(tmpdir(), "verax-memschema-"));
  const headDir = mkdtempSync(join(tmpdir(), "verax-memschema-head-"));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  try {
    await run({
      state,
      headDir,
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    });
  } finally {
    rmSync(state, { recursive: true, force: true });
    rmSync(headDir, { recursive: true, force: true });
  }
}

function open(fx: Fixture): MemoryStore {
  return openMemoryStoreSync({
    stateDir: fx.state,
    publicKeyPem: fx.publicKeyPem,
    privateKeyPem: fx.privateKeyPem,
    headDir: fx.headDir,
  });
}

function signed(fx: Fixture, payload: Payload): string {
  const line = { payload, sig: sign(null, Buffer.from(canonical(payload), "utf8"), createPrivateKey(fx.privateKeyPem)).toString("base64") };
  return `${JSON.stringify(line)}\n`;
}

function commitPayloads(fx: Fixture): Payload[] {
  let raw = "";
  try {
    raw = readFileSync(join(fx.state, MEMORY_COMMITS_FILE), "utf8");
  } catch {
    return [];
  }
  return raw
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => (JSON.parse(line) as { payload: Payload }).payload);
}

/** Puts one revision through the current writer, on a store opened for that write. */
async function writerPut(fx: Fixture, id: string, revision: number): Promise<void> {
  await putOn(open(fx), id, revision);
}

/** Puts one revision through the current writer, on the store given. */
async function putOn(store: MemoryStore, id: string, revision: number): Promise<void> {
  const fields = fieldsFor(id, revision);
  const written = await store.put({
    tenantKey: TENANT,
    id,
    body: fields.body,
    source: fields.source,
    validFromMs: fields.validFromMs,
    validUntilMs: fields.validUntilMs,
    putRef: `put-${id}-${revision}`,
    quotaBytes: Number.MAX_SAFE_INTEGER,
  });
  assert.equal(written.ok, true, JSON.stringify(written));
}

/**
 * Writes the object and appends a signed commit for it. The commit links to the previous payload
 * by the hash of `linkSchema`, which is the commit's own schema unless a test says otherwise.
 */
function signCommit(
  fx: Fixture,
  form: Form,
  fields: Fields,
  opts: { versionHash?: string; linkSchema?: Schema } = {},
): Payload {
  const schema = schemaOf(form);
  const versionHash = opts.versionHash ?? versionHashOf(fields, schema);
  const objectPath = relativeObjectPath(fields.tenantKey, fields.id, fields.revision);
  const abs = join(fx.state, ...objectPath.split("/"));
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, `${JSON.stringify({ ...fields, versionHash })}\n`);
  const previous = commitPayloads(fx);
  const last = previous.at(-1);
  const payload: Payload = {
    ...form,
    seq: previous.length + 1,
    tenantKey: fields.tenantKey,
    id: fields.id,
    revision: fields.revision,
    versionHash,
    objectPath,
    putRef: `put-${fields.id}-${fields.revision}`,
    prevCommitHash: last === undefined ? null : digest(last, opts.linkSchema ?? schema),
    ts: 1,
  };
  appendFileSync(join(fx.state, MEMORY_COMMITS_FILE), signed(fx, payload));
  return payload;
}

/** Writes a signed head at the chain tip. Its `lastHash` is the tip under the head's own schema unless given. */
function signHead(fx: Fixture, form: Form, lastHash?: string): void {
  const commits = commitPayloads(fx);
  const tip = commits.at(-1);
  assert.ok(tip, "a head over an empty chain is not used here");
  const payload: Payload = {
    ...form,
    stateDirHash: memoryStateDirHash(fx.state),
    seq: commits.length,
    lastHash: lastHash ?? digest(tip, schemaOf(form)),
    ts: 1,
  };
  writeFileSync(memoryHeadPath(fx.state, fx.headDir), signed(fx, payload));
}

function headPayload(fx: Fixture): Payload {
  return (JSON.parse(readFileSync(memoryHeadPath(fx.state, fx.headDir), "utf8")) as { payload: Payload }).payload;
}

/** `memoryHead()` is the signed head on disk, under the schema the head was signed with. */
function assertHeadIsSigned(fx: Fixture, store: MemoryStore, seq: number, schema: Schema, message?: string): void {
  const head = headPayload(fx);
  assert.equal(head.seq, seq, message);
  assert.equal(schemaOf(head as Form), schema, message);
  assert.match(String(head.lastHash), schema === 3 ? /^[0-9a-f]{128}$/ : /^[0-9a-f]{64}$/, message);
  assert.deepEqual(store.memoryHead(), { seq, lastHash: head.lastHash }, message);
}

type Read = { kind: string; reason?: string; versionHash?: string };

function readAll(store: MemoryStore, ids: string[]): Record<string, Read> {
  const out: Record<string, Read> = {};
  for (const id of ids) {
    const got = store.verifiedRead(TENANT, id);
    out[id] =
      got.kind === "ok"
        ? { kind: "ok", versionHash: got.versionHash }
        : got.kind === "integrity"
          ? { kind: "integrity", reason: got.reason }
          : { kind: got.kind };
  }
  return out;
}

const HEAD_V1_KEYS = ["lastHash", "seq", "stateDirHash", "ts", "v"] as const;

function withFailedFirstHeadRead<T>(headPath: string, run: () => T): { result: T; headReads: number } {
  const { result, reads } = withFailedFirstReads([headPath], run);
  return { result, headReads: reads[0]! };
}

/** The first read of each named file fails with EIO; `reads` counts the reads of each, in order. */
function withFailedFirstReads<T>(paths: string[], run: () => T, times = 1): { result: T; reads: number[] } {
  const targets = paths.map((path) => resolve(path));
  const origReadFileSync = fs.readFileSync;
  const reads = targets.map(() => 0);
  const readMock = mock.method(fs, "readFileSync", ((path: fs.PathOrFileDescriptor, ...args: unknown[]) => {
    const at = typeof path === "string" ? targets.indexOf(resolve(path)) : -1;
    if (at !== -1) {
      reads[at]! += 1;
      if (reads[at]! <= times) {
        const err = new Error("transient read error") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
    }
    return (origReadFileSync as (...values: unknown[]) => unknown)(path, ...args);
  }) as typeof fs.readFileSync);
  syncBuiltinESMExports();
  try {
    return { result: run(), reads };
  } finally {
    readMock.mock.restore();
    syncBuiltinESMExports();
  }
}

function captureStderr<T>(run: () => T): { result: T; stderr: string } {
  const origStderr = process.stderr.write.bind(process.stderr);
  let stderr = "";
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;
  try {
    return { result: run(), stderr };
  } finally {
    process.stderr.write = origStderr;
  }
}

function countSignCalls<T>(run: () => T): { result: T; recordCalls: number; memoryCalls: number } {
  const origRecord = recordSigner.sign;
  const origMemory = memorySigner.sign;
  let recordCalls = 0;
  let memoryCalls = 0;
  recordSigner.sign = (p, pem) => {
    recordCalls += 1;
    return origRecord(p, pem);
  };
  memorySigner.sign = (p, pem) => {
    memoryCalls += 1;
    return origMemory(p, pem);
  };
  try {
    return { result: run(), recordCalls, memoryCalls };
  } finally {
    recordSigner.sign = origRecord;
    memorySigner.sign = origMemory;
  }
}

const ok = (versionHash: string): Read => ({ kind: "ok", versionHash });
const mismatch: Read = { kind: "integrity", reason: "memory-integrity-mismatch" };
const historyUnavailableRead: Read = { kind: "integrity", reason: "memory-integrity-history-unavailable" };

describe("memory hash schema from the signed commit", () => {
  it("a v2 commit with hashSchema 3 verifies its object by SHA-512", async () => {
    await withFixture((fx) => {
      const fields = fieldsFor("n1", 1);
      signCommit(fx, V2S3, fields);
      signHead(fx, V2S3);
      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      const expected = versionHashOf(fields, 3);
      assert.match(expected, /^[0-9a-f]{128}$/);
      assert.deepEqual(readAll(store, ["n1"]), { n1: ok(expected) });
      assertHeadIsSigned(fx, store, 1, 3);
    });
  });

  it("a v2 commit with hashSchema 2 verifies its object by SHA-256", async () => {
    await withFixture((fx) => {
      const fields = fieldsFor("n1", 1);
      signCommit(fx, V2S2, fields);
      signHead(fx, V2S2);
      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      const expected = versionHashOf(fields, 2);
      assert.match(expected, /^[0-9a-f]{64}$/);
      assert.deepEqual(readAll(store, ["n1"]), { n1: ok(expected) });
      assertHeadIsSigned(fx, store, 1, 2);
    });
  });

  it("a commit whose signed schema and version hash disagree is memory-integrity-mismatch for its object only", async () => {
    await withFixture((fx) => {
      const good3 = fieldsFor("n1", 1);
      const sha256UnderSchema3 = fieldsFor("n2", 1);
      const schema2PreimageUnderSchema3 = fieldsFor("n3", 1);
      const sha512UnderSchema2 = fieldsFor("n4", 1);
      const good2 = fieldsFor("n5", 1);
      signCommit(fx, V2S3, good3);
      signCommit(fx, V2S3, sha256UnderSchema3, { versionHash: versionHashOf(sha256UnderSchema3, 2) });
      signCommit(fx, V2S3, schema2PreimageUnderSchema3, {
        versionHash: versionHashOf(schema2PreimageUnderSchema3, 3, 2),
      });
      signCommit(fx, V2S2, sha512UnderSchema2, { versionHash: versionHashOf(sha512UnderSchema2, 3) });
      signCommit(fx, V2S2, good2);
      signHead(fx, V2S2);
      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      assert.deepEqual(readAll(store, ["n1", "n2", "n3", "n4", "n5"]), {
        n1: ok(versionHashOf(good3, 3)),
        n2: mismatch,
        n3: mismatch,
        n4: mismatch,
        n5: ok(versionHashOf(good2, 2)),
      });
    });
  });

  // Compatibility pin: green on the base too. The history the current writer makes reads as before.
  it("v1 commits of the current writer read as before, and reopen to the same head", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      await writerPut(fx, "n2", 1);
      await writerPut(fx, "n1", 2);
      const commits = commitPayloads(fx);
      assert.deepEqual(
        commits.map((payload) => payload.v),
        [1, 1, 1],
      );
      const expected = { n1: ok(versionHashOf(fieldsFor("n1", 2), 2)), n2: ok(versionHashOf(fieldsFor("n2", 1), 2)) };
      const tip = { seq: 3, lastHash: digest(commits[2], 2) };
      for (let round = 0; round < 2; round += 1) {
        const store = open(fx);
        assert.equal(store.historyUnavailable, false);
        assert.deepEqual(readAll(store, ["n1", "n2"]), expected);
        assert.deepEqual(store.memoryHead(), tip);
        const head = headPayload(fx);
        assert.deepEqual({ seq: head.seq, lastHash: head.lastHash }, tip);
      }
    });
  });

  // Compatibility pin: green on the base too. Each negative input differs from a valid one in a single fault.
  it("a v1 commit that signs a hashSchema member or a 128-hex hash leaves the history unavailable", async () => {
    const cases: Array<{ name: string; form: Payload; versionHash?: (fields: Fields) => string }> = [
      { name: "hashSchema 2 member with valid 64-hex hashes", form: { v: 1, hashSchema: 2 } },
      { name: "hashSchema 3 member with valid 64-hex hashes", form: { v: 1, hashSchema: 3 } },
      { name: "128-hex version hash", form: { v: 1 }, versionHash: (fields) => versionHashOf(fields, 3) },
    ];
    for (const row of cases) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        const fields = fieldsFor("n2", 1);
        const commit = signCommit(
          fx,
          row.form as Form,
          fields,
          row.versionHash ? { versionHash: row.versionHash(fields) } : {},
        );
        if (!row.versionHash) {
          assert.match(String(commit.versionHash), /^[0-9a-f]{64}$/, row.name);
        }
        assert.match(String(commit.prevCommitHash), /^[0-9a-f]{64}$/, row.name);
        signHead(fx, V1);
        const store = open(fx);
        assert.equal(store.historyUnavailable, true, row.name);
        assert.equal(store.memoryHead(), undefined, row.name);
        assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead }, row.name);
      });
    }
  });

  // Compatibility pin: green on the base too. A v1 head with a valid 64-hex lastHash and hashSchema 2 added is refused.
  it("a v1 head with a valid 64-hex lastHash and hashSchema 2 added leaves the history unavailable", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      const [tip] = commitPayloads(fx);
      const validSha256 = digest(tip, 2);
      assert.match(validSha256, /^[0-9a-f]{64}$/);
      signHead(fx, { v: 1, hashSchema: 2 } as unknown as Form, validSha256);
      const store = open(fx);
      assert.equal(store.historyUnavailable, true);
      assert.equal(store.memoryHead(), undefined);
      assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead });
    });
  });

  // The refusals below pass on the base as well, which refuses every v2 commit or head. Each negative
  // input carries valid hashes of a known schema so only the schema value or version is at fault.
  it("a v2 commit or head with an unknown schema, or without one, leaves the history unavailable", async () => {
    // Unknown hashSchema 4 at seq 1 (prevCommitHash is null, valid schema-2 versionHash, valid v1 head).
    await withFixture((fx) => {
      const fields = fieldsFor("n1", 1);
      const validHash = versionHashOf(fields, 2);
      signCommit(fx, V2S2, fields, { versionHash: validHash });
      const [first] = commitPayloads(fx);
      const altered = { ...first!, hashSchema: 4 };
      writeFileSync(join(fx.state, MEMORY_COMMITS_FILE), signed(fx, altered));
      signHead(fx, V1, digest(altered, 2));
      const store = open(fx);
      assert.equal(store.historyUnavailable, true, "seq 1 hashSchema 4");
      assert.equal(store.memoryHead(), undefined, "seq 1 hashSchema 4");
      assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead }, "seq 1 hashSchema 4");
    });

    // Unknown hashSchema 4 at seq 2 with valid schema-2 hashes and with valid schema-3 hashes.
    for (const baseForm of [V2S2, V2S3] as const) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        signCommit(fx, baseForm, fieldsFor("n2", 1));
        const lines = readFileSync(join(fx.state, MEMORY_COMMITS_FILE), "utf8").split("\n").filter((line) => line !== "");
        const altered = { ...(JSON.parse(lines[1]!) as { payload: Payload }).payload, hashSchema: 4 };
        writeFileSync(join(fx.state, MEMORY_COMMITS_FILE), `${lines[0]}\n${signed(fx, altered)}`);
        signHead(fx, V1, digest(altered, 2));
        const store = open(fx);
        assert.equal(store.historyUnavailable, true, `seq 2 hashSchema 4 (base ${baseForm.hashSchema})`);
        assert.equal(store.memoryHead(), undefined);
        assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead });
      });
    }

    // Unknown hashSchema 4 on a v2 head with a valid schema-2 or schema-3 lastHash.
    for (const hashSchema of [2, 3] as const) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        const [tip] = commitPayloads(fx);
        signHead(fx, { v: 2, hashSchema: 4 } as unknown as Form, digest(tip, hashSchema));
        const store = open(fx);
        assert.equal(store.historyUnavailable, true, `head hashSchema 4 (digest ${hashSchema})`);
        assert.equal(store.memoryHead(), undefined);
        assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead });
      });
    }

    const forms: Payload[] = [{ v: 2 }, { v: 2, hashSchema: 1 }, { v: 2, hashSchema: "3" }, { v: 3, hashSchema: 3 }];
    for (const form of forms) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        signCommit(fx, V2S3, fieldsFor("n2", 1));
        const lines = readFileSync(join(fx.state, MEMORY_COMMITS_FILE), "utf8").split("\n").filter((line) => line !== "");
        const altered = { ...(JSON.parse(lines[1]!) as { payload: Payload }).payload };
        delete altered.hashSchema;
        const nextPayload = { ...altered, ...form };
        writeFileSync(join(fx.state, MEMORY_COMMITS_FILE), `${lines[0]}\n${signed(fx, nextPayload)}`);
        signHead(fx, V1, digest(nextPayload, 2));
        const store = open(fx);
        assert.equal(store.historyUnavailable, true, JSON.stringify(form));
        assert.equal(store.memoryHead(), undefined, JSON.stringify(form));
      });
    }
  });

  it("a mixed history links each schema-3 commit to the previous payload by SHA-512", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      const second = fieldsFor("n2", 1);
      const third = fieldsFor("n3", 1);
      const [v1Payload] = commitPayloads(fx);
      const n2Payload = signCommit(fx, V2S3, second);
      signCommit(fx, V2S3, third);
      assert.equal(n2Payload.prevCommitHash, digest(v1Payload, 3));
      signHead(fx, V2S3);
      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      assert.deepEqual(readAll(store, ["n1", "n2", "n3"]), {
        n1: ok(versionHashOf(fieldsFor("n1", 1), 2)),
        n2: ok(versionHashOf(second, 3)),
        n3: ok(versionHashOf(third, 3)),
      });
      assertHeadIsSigned(fx, store, 3, 3);
    });
  });

  it("a schema-3 commit linked to the previous payload by SHA-256 leaves the history unavailable", async () => {
    const cases: Array<{ name: string; build: (fx: Fixture) => Promise<void> }> = [
      {
        name: "after a v1 commit",
        build: async (fx) => {
          await writerPut(fx, "n1", 1);
          signCommit(fx, V2S3, fieldsFor("n2", 1), { linkSchema: 2 });
        },
      },
      {
        name: "after a schema-3 commit",
        build: async (fx) => {
          signCommit(fx, V2S3, fieldsFor("n1", 1));
          signCommit(fx, V2S3, fieldsFor("n2", 1), { linkSchema: 2 });
        },
      },
    ];
    for (const row of cases) {
      await withFixture(async (fx) => {
        await row.build(fx);
        signHead(fx, V2S3);
        assert.equal(open(fx).historyUnavailable, true, row.name);
      });
    }
  });

  it("the signed head names a schema-3 tip by the hash of its own schema", async () => {
    const heads: Array<{ name: string; form: Form; lastHash?: (tip: Payload, before: Payload) => string; opens: boolean }> = [
      { name: "v2 head, schema 3, SHA-512 of the tip", form: V2S3, opens: true },
      { name: "v2 head, schema 2, SHA-256 of the tip", form: V2S2, opens: true },
      { name: "v1 head, SHA-256 of the tip", form: V1, opens: true },
      { name: "v2 head, schema 3, SHA-256 of the tip", form: V2S3, lastHash: (tip) => digest(tip, 2), opens: false },
      { name: "v2 head, schema 3, SHA-512 of the commit before", form: V2S3, lastHash: (_tip, before) => digest(before, 3), opens: false },
      { name: "v2 head, schema 2, SHA-512 of the tip", form: V2S2, lastHash: (tip) => digest(tip, 3), opens: false },
      { name: "v1 head, SHA-512 of the tip", form: V1, lastHash: (tip) => digest(tip, 3), opens: false },
      { name: "v1 head with valid 64-hex lastHash and hashSchema 2 added", form: { v: 1, hashSchema: 2 } as unknown as Form, lastHash: (tip) => digest(tip, 2), opens: false },
    ];
    for (const row of heads) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        const fields = fieldsFor("n2", 1);
        signCommit(fx, V2S3, fields);
        const [before, tip] = commitPayloads(fx);
        signHead(fx, row.form, row.lastHash?.(tip!, before!));
        const store = open(fx);
        assert.equal(store.historyUnavailable, !row.opens, row.name);
        const expected = row.opens
          ? { n2: ok(versionHashOf(fields, 3)) }
          : { n2: { kind: "integrity", reason: "memory-integrity-history-unavailable" } };
        assert.deepEqual(readAll(store, ["n2"]), expected, row.name);
        if (row.opens) assertHeadIsSigned(fx, store, 2, schemaOf(row.form), row.name);
        else assert.equal(store.memoryHead(), undefined, row.name);
      });
    }
  });

  // The current writer links its v1 commit to a schema-3 tip by SHA-256, apart from the head it read.
  it("after a schema-3 head, the current writer links by SHA-256 and memoryHead() follows the head it writes", async () => {
    await withFixture(async (fx) => {
      const second = fieldsFor("n2", 1);
      signCommit(fx, V2S3, fieldsFor("n1", 1));
      signCommit(fx, V2S3, second);
      signHead(fx, V2S3);
      const writer = open(fx);
      assertHeadIsSigned(fx, writer, 2, 3);

      await putOn(writer, "n3", 1);
      const commits = commitPayloads(fx);
      assert.equal(commits.length, 3);
      assert.equal(commits[2]!.v, 1);
      assert.equal(commits[2]!.prevCommitHash, digest(commits[1], 2));
      const head = headPayload(fx);
      assert.deepEqual({ v: head.v, seq: head.seq, lastHash: head.lastHash }, { v: 1, seq: 3, lastHash: digest(commits[2], 2) });
      assertHeadIsSigned(fx, writer, 3, 2);

      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      assert.deepEqual(readAll(store, ["n1", "n2", "n3"]), {
        n1: ok(versionHashOf(fieldsFor("n1", 1), 3)),
        n2: ok(versionHashOf(second, 3)),
        n3: ok(versionHashOf(fieldsFor("n3", 1), 2)),
      });
      assertHeadIsSigned(fx, store, 3, 2);
    });
  });

  it("reopening a store over a mixed history, after it moves the head to the tip, reads the same", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      await writerPut(fx, "n2", 1);
      const third = fieldsFor("n3", 1);
      const fourth = fieldsFor("n2", 2);
      signCommit(fx, V2S3, third);
      signCommit(fx, V2S3, fourth);
      assert.equal(headPayload(fx).seq, 2, "the head is left behind the two schema-3 commits");
      const expected = {
        n1: ok(versionHashOf(fieldsFor("n1", 1), 2)),
        n2: ok(versionHashOf(fourth, 3)),
        n3: ok(versionHashOf(third, 3)),
      };

      const tip = commitPayloads(fx).at(-1)!;
      const expectedTipSha256 = digest(tip, 2);

      const first = open(fx);
      assert.equal(first.historyUnavailable, false);
      assert.deepEqual(readAll(first, ["n1", "n2", "n3"]), expected);
      const moved = headPayload(fx);
      assert.equal(moved.v, 1);
      assert.deepEqual(Object.keys(moved).sort(), [...HEAD_V1_KEYS]);
      assert.equal(moved.seq, 4);
      assert.equal(moved.lastHash, expectedTipSha256);
      assert.deepEqual(first.memoryHead(), { seq: 4, lastHash: expectedTipSha256 });

      const second = open(fx);
      assert.equal(second.historyUnavailable, false);
      assert.deepEqual(readAll(second, ["n1", "n2", "n3"]), expected);
      assert.deepEqual(second.memoryHead(), { seq: 4, lastHash: expectedTipSha256 });

      // With the head removed, only the rehead itself can put one there.
      rmSync(memoryHeadPath(fx.state, fx.headDir));
      const reheaded = reheadMemoryFromChain({
        stateDir: fx.state,
        publicKeyPem: fx.publicKeyPem,
        privateKeyPem: fx.privateKeyPem,
        headDir: fx.headDir,
      });
      assert.deepEqual(reheaded, { ok: true, seq: 4, lastHash: expectedTipSha256 });
      const reheadOnDisk = headPayload(fx);
      assert.equal(reheadOnDisk.v, 1);
      assert.deepEqual(Object.keys(reheadOnDisk).sort(), [...HEAD_V1_KEYS]);
      assert.equal(reheadOnDisk.seq, 4);
      assert.equal(reheadOnDisk.lastHash, expectedTipSha256);
      const afterRehead = open(fx);
      assert.equal(afterRehead.historyUnavailable, false);
      assert.deepEqual(readAll(afterRehead, ["n1", "n2", "n3"]), expected);
      assert.deepEqual(afterRehead.memoryHead(), { seq: 4, lastHash: expectedTipSha256 });
    });
  });

  // Compatibility pin: green on main too. Catch-up head and rehead write a v1 head with today's members and SHA-256.
  it("catch-up head and rehead over a v1 chain write v: 1 with today's members and self-computed SHA-256", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      const tip = signCommit(fx, V1, fieldsFor("n2", 1));
      assert.equal(headPayload(fx).seq, 1);
      const expectedSha256 = digest(tip, 2);

      const caughtUp = open(fx);
      assert.equal(caughtUp.historyUnavailable, false);
      const moved = headPayload(fx);
      assert.equal(moved.v, 1);
      assert.deepEqual(Object.keys(moved).sort(), [...HEAD_V1_KEYS]);
      assert.equal(moved.seq, 2);
      assert.equal(moved.lastHash, expectedSha256);
      assert.deepEqual(caughtUp.memoryHead(), { seq: 2, lastHash: expectedSha256 });

      // With the head removed, only the rehead itself can put one there.
      rmSync(memoryHeadPath(fx.state, fx.headDir));
      const reheaded = reheadMemoryFromChain({
        stateDir: fx.state,
        publicKeyPem: fx.publicKeyPem,
        privateKeyPem: fx.privateKeyPem,
        headDir: fx.headDir,
      });
      assert.deepEqual(reheaded, { ok: true, seq: 2, lastHash: expectedSha256 });
      const reheadOnDisk = headPayload(fx);
      assert.equal(reheadOnDisk.v, 1);
      assert.deepEqual(Object.keys(reheadOnDisk).sort(), [...HEAD_V1_KEYS]);
      assert.equal(reheadOnDisk.seq, 2);
      assert.equal(reheadOnDisk.lastHash, expectedSha256);
    });
  });

  // Read-order pin: green on main too. When both the head and a commit line repeat a member name,
  // open must still report the commit line error first, with no signing.
  it("when both the head and a commit line repeat a member name, open reports the commit line first", async () => {
    for (const targetLine of [1, 2]) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        if (targetLine === 2) await writerPut(fx, "n2", 1);
        const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
        const lines = readFileSync(commitsPath, "utf8").split("\n").filter((line) => line !== "");
        const idx = targetLine - 1;
        lines[idx] = `{"dup":1,"dup":2,${lines[idx]!.slice(1)}`;
        writeFileSync(commitsPath, `${lines.join("\n")}\n`);
        const headPath = memoryHeadPath(fx.state, fx.headDir);
        const headRaw = readFileSync(headPath, "utf8");
        writeFileSync(headPath, `{"dup":1,"dup":2,${headRaw.slice(1)}`);

        const origRecord = recordSigner.sign;
        const origMemory = memorySigner.sign;
        let recordCalls = 0;
        let memoryCalls = 0;
        recordSigner.sign = (p, pem) => {
          recordCalls += 1;
          return origRecord(p, pem);
        };
        memorySigner.sign = (p, pem) => {
          memoryCalls += 1;
          return origMemory(p, pem);
        };
        try {
          assert.throws(
            () => open(fx),
            (err: unknown) => {
              assert.ok(err instanceof MemoryRepeatedMemberError);
              assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:${targetLine}`);
              return true;
            },
          );
          // The same order when the first read of both files fails and the next one succeeds.
          assert.throws(
            () => withFailedFirstReads([commitsPath, headPath], () => open(fx)),
            (err: unknown) => {
              assert.ok(err instanceof MemoryRepeatedMemberError);
              assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:${targetLine}`);
              return true;
            },
          );
          assert.equal(recordCalls, 0);
          assert.equal(memoryCalls, 0);
        } finally {
          recordSigner.sign = origRecord;
          memorySigner.sign = origMemory;
        }
      });
    }
  });

  // The look at the whole file goes on without it when it cannot be read. The chain is read by its own handle later.
  it("a commit line that repeats a member name is refused by name when only the read of the chain succeeds", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      await writerPut(fx, "n2", 1);
      const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
      const lines = readFileSync(commitsPath, "utf8").split("\n").filter((line) => line !== "");
      const second = JSON.parse(lines[1]!) as { payload: Payload };
      // The last member of a name counts here, so the signature fits; a reader that takes the first sees another commit.
      const other = JSON.stringify({ ...second.payload, id: "n9" });
      writeFileSync(commitsPath, `${lines[0]}\n\n{"payload":${other},${lines[1]!.slice(1)}\n`);
      const { memoryCalls } = countSignCalls(() => {
        assert.throws(
          () => withFailedFirstReads([commitsPath], () => open(fx), Infinity),
          (err: unknown) => {
            assert.ok(err instanceof MemoryRepeatedMemberError);
            assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:3`);
            return true;
          },
        );
      });
      assert.equal(memoryCalls, 0);
    });
  });

  // Missing-head pin: green on main too. A valid non-empty chain with no head prints the exact warning and writes no head.
  it("with a valid non-empty chain and no head file, open prints the exact warning and writes no head", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      await writerPut(fx, "n2", 1);
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      unlinkSync(headPath);

      const expectedWarning = `memory-head-missing: the commit chain has 2 lines but no memory head; run "verax memory rehead ${resolve(fx.state)}" with the body stopped to trust the chain as it is now\n`;
      const { result: { result: store, stderr }, memoryCalls } = countSignCalls(() => captureStderr(() => open(fx)));
      assert.equal(store.historyUnavailable, true);
      assert.equal(store.memoryHead(), undefined);
      assert.deepEqual(readAll(store, ["n1", "n2"]), { n1: historyUnavailableRead, n2: historyUnavailableRead });
      assert.equal(stderr, expectedWarning);
      assert.equal(existsSync(headPath), false);
      assert.equal(memoryCalls, 0);
    });
  });

  // Refusal-name pins: green on main too. A last chain line cut in the middle, and a head whose seq is past the chain.
  it("a last chain line cut in the middle and a head whose seq is past the chain refuse by name", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      await writerPut(fx, "n2", 1);
      const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
      const lines = readFileSync(commitsPath, "utf8").split("\n").filter((line) => line !== "");
      assert.equal(lines.length, 2);
      const cut = lines[1]!.slice(0, Math.floor(lines[1]!.length / 2));
      writeFileSync(commitsPath, `${lines[0]}\n${cut}`);

      const store = open(fx);
      assert.equal(store.historyUnavailable, true);
      assert.equal(store.memoryHead(), undefined);
      assert.deepEqual(readAll(store, ["n1", "n2"]), { n1: historyUnavailableRead, n2: historyUnavailableRead });
      const putResult = await store.put({
        tenantKey: TENANT,
        id: "n3",
        body: fieldsFor("n3", 1).body,
        source: fieldsFor("n3", 1).source,
        validFromMs: 1,
        validUntilMs: UNTIL,
        putRef: "put-n3-1",
        quotaBytes: Number.MAX_SAFE_INTEGER,
      });
      assert.deepEqual(putResult, { ok: false, error: "memory-integrity-history-unavailable" });
      assert.deepEqual(
        reheadMemoryFromChain({
          stateDir: fx.state,
          publicKeyPem: fx.publicKeyPem,
          privateKeyPem: fx.privateKeyPem,
          headDir: fx.headDir,
        }),
        { ok: false },
      );

      // With the head removed too, a cut last line prints no missing-head warning and writes no head.
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      unlinkSync(headPath);
      const { result: { result: storeNoHead, stderr }, memoryCalls } = countSignCalls(() => captureStderr(() => open(fx)));
      assert.equal(storeNoHead.historyUnavailable, true);
      assert.equal(stderr, "");
      assert.equal(existsSync(headPath), false);
      assert.equal(memoryCalls, 0);
    });

    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      const [tip] = commitPayloads(fx);
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      const pastHead: Payload = {
        v: 1,
        stateDirHash: memoryStateDirHash(fx.state),
        seq: 2,
        lastHash: digest(tip, 2),
        ts: 1,
      };
      const headBytes = signed(fx, pastHead);
      writeFileSync(headPath, headBytes);

      const { result: store, memoryCalls } = countSignCalls(() => open(fx));
      assert.equal(store.historyUnavailable, true);
      assert.equal(store.memoryHead(), undefined);
      assert.deepEqual(readAll(store, ["n1"]), { n1: historyUnavailableRead });
      const putResult = await store.put({
        tenantKey: TENANT,
        id: "n2",
        body: fieldsFor("n2", 1).body,
        source: fieldsFor("n2", 1).source,
        validFromMs: 1,
        validUntilMs: UNTIL,
        putRef: "put-n2-1",
        quotaBytes: Number.MAX_SAFE_INTEGER,
      });
      assert.deepEqual(putResult, { ok: false, error: "memory-integrity-history-unavailable" });
      assert.equal(memoryCalls, 0);
      assert.equal(readFileSync(headPath, "utf8"), headBytes);
    });
  });

  // Head repeated-member check on the text readVerifiedHead parses: green on main for v1, red on round 1.
  it("a validly signed v1 head that repeats seq is refused with and without a failed first read", async () => {
    for (const failFirstRead of [false, true]) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        const headPath = memoryHeadPath(fx.state, fx.headDir);
        const raw = readFileSync(headPath, "utf8");
        const poisoned = raw.replace('"seq":1', '"seq":0,"seq":1');
        assert.notEqual(poisoned, raw);
        writeFileSync(headPath, poisoned);
        const expectedError = `memory-file-repeated-member:head:${basename(headPath)}`;

        const runOpen = (): void => {
          assert.throws(
            () => open(fx),
            (err: unknown) => {
              assert.ok(err instanceof MemoryRepeatedMemberError, String(err));
              assert.equal(err.message, expectedError);
              return true;
            },
          );
        };

        const counted = countSignCalls(() => {
          if (failFirstRead) {
            const { headReads } = withFailedFirstHeadRead(headPath, runOpen);
            assert.equal(headReads, 2);
          } else {
            runOpen();
          }
        });
        assert.equal(counted.recordCalls, 0);
        assert.equal(counted.memoryCalls, 0);
      });
    }
  });

  // v2 head with "hashSchema" twice, the last value the signed one, under a failed first read (red on round 1).
  it("a validly signed v2 head that repeats hashSchema is refused when the first read of the head fails", async () => {
    await withFixture((fx) => {
      signCommit(fx, V2S3, fieldsFor("n1", 1));
      signHead(fx, V2S3);
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      const raw = readFileSync(headPath, "utf8");
      const poisoned = raw.replace('"hashSchema":3', '"hashSchema":2,"hashSchema":3');
      assert.notEqual(poisoned, raw);
      writeFileSync(headPath, poisoned);
      const expectedError = `memory-file-repeated-member:head:${basename(headPath)}`;

      const counted = countSignCalls(() => {
        const { headReads } = withFailedFirstHeadRead(headPath, () => {
          assert.throws(
            () => open(fx),
            (err: unknown) => {
              assert.ok(err instanceof MemoryRepeatedMemberError, String(err));
              assert.equal(err.message, expectedError);
              return true;
            },
          );
        });
        assert.equal(headReads, 2);
      });
      assert.equal(counted.recordCalls, 0);
      assert.equal(counted.memoryCalls, 0);
    });
  });

  // Broken-chain pin: green on main too. When the chain is broken and the head is missing,
  // open prints no missing-head warning and writes no head.
  it("with a broken chain and no head, open prints no missing-head warning and writes no head", async () => {
    for (const kind of ["bad-sig", "corrupt-first"] as const) {
      await withFixture(async (fx) => {
        await writerPut(fx, "n1", 1);
        const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
        const headPath = memoryHeadPath(fx.state, fx.headDir);
        unlinkSync(headPath);
        if (kind === "bad-sig") {
          const parsed = JSON.parse(readFileSync(commitsPath, "utf8").trim()) as { payload: Payload; sig: string };
          parsed.sig = Buffer.alloc(64, 0).toString("base64");
          writeFileSync(commitsPath, `${JSON.stringify(parsed)}\n`);
        } else {
          writeFileSync(commitsPath, "{not-json\n");
        }

        const origStderr = process.stderr.write.bind(process.stderr);
        const origMemory = memorySigner.sign;
        let stderrText = "";
        let memoryCalls = 0;
        process.stderr.write = ((chunk: string | Uint8Array) => {
          stderrText += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
          return true;
        }) as typeof process.stderr.write;
        memorySigner.sign = (p, pem) => {
          memoryCalls += 1;
          return origMemory(p, pem);
        };
        try {
          const store = open(fx);
          assert.equal(store.historyUnavailable, true, kind);
          assert.equal(stderrText, "", kind);
          assert.equal(existsSync(headPath), false, kind);
          assert.equal(memoryCalls, 0, kind);
        } finally {
          process.stderr.write = origStderr;
          memorySigner.sign = origMemory;
        }
      });
    }
  });

  it("a v2 commit line or head that repeats hashSchema is refused by name before its schema is used", async () => {
    const injectDupHashSchema = (raw: string, escaped: boolean): string => {
      const replacement = escaped ? '"hashSchema":2,"hash\\u0053chema":3' : '"hashSchema":2,"hashSchema":3';
      const replaced = raw.replace('"hashSchema":3', replacement);
      assert.notEqual(replaced, raw, "expected hashSchema:3 in line");
      return replaced;
    };

    for (const escaped of [false, true]) {
      await withFixture((fx) => {
        signCommit(fx, V2S3, fieldsFor("n1", 1));
        signHead(fx, V2S3);
        const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
        writeFileSync(commitsPath, injectDupHashSchema(readFileSync(commitsPath, "utf8"), escaped));

        assert.throws(
          () => open(fx),
          (err: unknown) => {
            assert.ok(err instanceof MemoryRepeatedMemberError);
            assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1`);
            return true;
          },
        );
        assert.throws(
          () =>
            reheadMemoryFromChain({
              stateDir: fx.state,
              publicKeyPem: fx.publicKeyPem,
              privateKeyPem: fx.privateKeyPem,
              headDir: fx.headDir,
            }),
          (err: unknown) => {
            assert.ok(err instanceof MemoryRepeatedMemberError);
            assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1`);
            return true;
          },
        );
      });
    }

    await withFixture((fx) => {
      signCommit(fx, V2S3, fieldsFor("n1", 1));
      signHead(fx, V2S3);
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      writeFileSync(headPath, injectDupHashSchema(readFileSync(headPath, "utf8"), false));

      assert.throws(
        () => open(fx),
        (err: unknown) => {
          assert.ok(err instanceof MemoryRepeatedMemberError);
          assert.equal(err.message, `memory-file-repeated-member:head:${basename(headPath)}`);
          return true;
        },
      );
    });

    await withFixture((fx) => {
      signCommit(fx, V2S3, fieldsFor("n1", 1));
      signHead(fx, V2S3);
      const commitsPath = join(fx.state, MEMORY_COMMITS_FILE);
      const headPath = memoryHeadPath(fx.state, fx.headDir);
      writeFileSync(commitsPath, injectDupHashSchema(readFileSync(commitsPath, "utf8"), false));
      writeFileSync(headPath, injectDupHashSchema(readFileSync(headPath, "utf8"), false));

      assert.throws(
        () => open(fx),
        (err: unknown) => {
          assert.ok(err instanceof MemoryRepeatedMemberError);
          assert.equal(err.message, `memory-line-repeated-member:${MEMORY_COMMITS_FILE}:1`);
          return true;
        },
      );
    });
  });

  it("assertMemoryDocument still refuses a legacy memory document with a repeated member name", async () => {
    await withFixture((fx) => {
      const legacyDir = join(fx.state, "tenants", TENANT, "memory");
      mkdirSync(legacyDir, { recursive: true });
      const legacyPath = join(legacyDir, "legacy.json");
      writeFileSync(legacyPath, '{"id":"legacy","id":"other"}\n');
      assert.throws(
        () => assertMemoryDocument(fx.state, legacyPath),
        (err: unknown) => {
          assert.ok(err instanceof MemoryRepeatedMemberError);
          assert.equal(err.message, `memory-file-repeated-member:tenants/${TENANT}/memory/legacy.json`);
          return true;
        },
      );
    });
  });

  it("a sealed store over a mixed history still reads, refuses puts with ledger-closed, drains accepted puts, and reopens", async () => {
    await withFixture(async (fx) => {
      await writerPut(fx, "n1", 1);
      const second = fieldsFor("n2", 1);
      signCommit(fx, V2S3, second);
      signHead(fx, V2S3);

      const store = open(fx);
      assert.equal(store.historyUnavailable, false);
      assert.equal(store.writesAreClosed(), false);
      assertHeadIsSigned(fx, store, 2, 3);

      // Verify recordSigner and memorySigner stay separate on a put over a mixed history.
      const origRecord = recordSigner.sign;
      const origMemory = memorySigner.sign;
      let recordCalls = 0;
      let memoryCalls = 0;
      recordSigner.sign = (p, pem) => {
        recordCalls += 1;
        return origRecord(p, pem);
      };
      memorySigner.sign = (p, pem) => {
        memoryCalls += 1;
        return origMemory(p, pem);
      };
      try {
        await putOn(store, "n3", 1);
      } finally {
        recordSigner.sign = origRecord;
        memorySigner.sign = origMemory;
      }
      assert.equal(recordCalls, 1);
      assert.equal(memoryCalls, 1);

      // Hold the tenant lock so an accepted put stays pending when stopMemoryWrites seals the store.
      let releaseHold!: () => void;
      const heldEntered = new Promise<void>((resolveEnter) => {
        void store.withTenantLock(TENANT, async () => {
          resolveEnter();
          await new Promise<void>((resolveRelease) => {
            releaseHold = resolveRelease;
          });
        });
      });
      await heldEntered;

      const acceptedPut = store.put({
        tenantKey: TENANT,
        id: "n4",
        body: fieldsFor("n4", 1).body,
        source: fieldsFor("n4", 1).source,
        validFromMs: 1,
        validUntilMs: UNTIL,
        putRef: "put-n4-1",
        quotaBytes: Number.MAX_SAFE_INTEGER,
      });
      // Exactly two entries accepted in this directory's lock chain: the held tenant lock and the accepted put.
      assert.equal(memoryWritesPending(fx.state), 2);

      stopMemoryWrites(fx.state);
      assert.equal(store.writesAreClosed(), true);

      // A new put while closing is refused with ledger-closed and does not change the pending count.
      await assert.rejects(
        store.put({
          tenantKey: TENANT,
          id: "n5",
          body: fieldsFor("n5", 1).body,
          source: fieldsFor("n5", 1).source,
          validFromMs: 1,
          validUntilMs: UNTIL,
          putRef: "put-n5-1",
          quotaBytes: Number.MAX_SAFE_INTEGER,
        }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, "ledger-closed");
          return true;
        },
      );
      assert.equal(memoryWritesPending(fx.state), 2);

      // The sealed store still reads both v1 and v2 schema-3 records.
      assert.deepEqual(readAll(store, ["n1", "n2", "n3"]), {
        n1: ok(versionHashOf(fieldsFor("n1", 1), 2)),
        n2: ok(versionHashOf(second, 3)),
        n3: ok(versionHashOf(fieldsFor("n3", 1), 2)),
      });

      // Start draining while the tenant lock is still held; it must not settle across event loop turns.
      let drainSettled = false;
      let putSettled = false;
      const order: string[] = [];
      const trackedPut = acceptedPut.then((res) => {
        putSettled = true;
        order.push("put");
        return res;
      });
      const trackedDrain = drainMemoryWrites(fx.state).then(() => {
        drainSettled = true;
        order.push("drain");
      });
      for (let turn = 0; turn < 5; turn += 1) {
        await new Promise<void>((resolveTurn) => setImmediate(resolveTurn));
      }
      assert.equal(drainSettled, false);
      assert.equal(putSettled, false);
      assert.equal(memoryWritesPending(fx.state), 2);

      releaseHold();
      const [acceptedResult] = await Promise.all([trackedPut, trackedDrain]);
      assert.equal(acceptedResult.ok, true);
      assert.equal(putSettled, true);
      assert.equal(drainSettled, true);
      assert.deepEqual(order, ["put", "drain"]);
      assert.equal(memoryWritesPending(fx.state), 0);

      // The sealed instance still refuses puts after drain, while a reopened store reads and writes.
      await assert.rejects(putOn(store, "n5", 1), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "ledger-closed");
        return true;
      });

      const reopened = open(fx);
      assert.equal(reopened.historyUnavailable, false);
      assert.equal(reopened.writesAreClosed(), false);
      assert.deepEqual(readAll(reopened, ["n1", "n2", "n3", "n4"]), {
        n1: ok(versionHashOf(fieldsFor("n1", 1), 2)),
        n2: ok(versionHashOf(second, 3)),
        n3: ok(versionHashOf(fieldsFor("n3", 1), 2)),
        n4: ok(versionHashOf(fieldsFor("n4", 1), 2)),
      });
      await putOn(reopened, "n5", 1);
      assert.deepEqual(readAll(reopened, ["n5"]), { n5: ok(versionHashOf(fieldsFor("n5", 1), 2)) });
    });
  });
});
