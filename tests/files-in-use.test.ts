/**
 * On Windows a file that another program has open cannot be replaced, and a virus scanner, a backup or a
 * search index opens every file sooner or later. What the body keeps has to outlast that moment.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { listAlarmOutbox, writeAlarmOutbox } from "../packages/body/src/alarm-outbox.ts";
import { raiseMemoryIntegrityIncident } from "../packages/body/src/incidents.ts";
import { memoryHeadPath, openMemoryStoreSync, relativeObjectPath } from "../packages/body/src/memory-store.ts";
import { raiseModelIncident, readModelIncidents } from "../packages/body/src/model-incident.ts";
import { createModelGate, runModelPin } from "../packages/body/src/model-pin.ts";
import { RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";
import { privateTempDir } from "./private-temp.ts";

const home = privateTempDir("verax-files-in-use-");
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function stateDir(): string {
  const dir = join(home, String((made += 1)));
  mkdirSync(join(dir, "keys"), { recursive: true });
  return dir;
}

/**
 * While `run` runs, a file goes to its place only after `times` refusals, as Windows words them. With `read`
 * it is that file that cannot be read as often. "every other" refuses each second try from the first one on.
 */
async function whileHeld<T>(times: number | "every other", run: () => T | Promise<T>, read?: string, codes = ["EPERM", "EBUSY", "EACCES"]): Promise<T> {
  const real = { sync: fs.renameSync, later: fs.promises.rename, read: fs.readFileSync, open: fs.openSync };
  const tries = new Map<string, number>();
  const refuse = (path: fs.PathOrFileDescriptor): void => {
    const n = tries.get(String(path)) ?? 0;
    tries.set(String(path), n + 1);
    const code = codes[n % codes.length]!;
    if (times === "every other" ? n % 2 === 0 : n < times) throw Object.assign(new Error(`${code}: rename '${String(path)}'`), { code });
  };
  fs.readFileSync = ((path: fs.PathOrFileDescriptor, options?: null) => {
    if (path === read) refuse(path);
    return real.read(path, options);
  }) as typeof fs.readFileSync;
  fs.openSync = (path, ...how) => {
    if (path === read) refuse(path);
    return real.open(path, ...how);
  };
  fs.renameSync = (from, to) => {
    refuse(to);
    real.sync(from, to);
  };
  fs.promises.rename = async (from, to) => {
    refuse(to);
    await real.later(from, to);
  };
  syncBuiltinESMExports();
  try {
    return await run();
  } finally {
    fs.renameSync = real.sync;
    fs.promises.rename = real.later;
    fs.readFileSync = real.read;
    fs.openSync = real.open;
    syncBuiltinESMExports();
  }
}

const item = (id: string) => ({
  tenantKey: "a".repeat(64),
  id,
  body: { text: id },
  source: { uri: "note://a", retrievedAtMs: 1 },
  validFromMs: 0,
  validUntilMs: 9_999_999_999_999,
  putRef: `put-${id}`,
  quotaBytes: 1_000_000,
});
const memory = (dir: string) => openMemoryStoreSync({ stateDir: dir, headDir: join(dir, "keys"), ...RECORD_SIGNER });

describe("a file that another program has open for a moment", () => {
  it("does not close memory when an item is put", async () => {
    const dir = stateDir();
    const store = memory(dir);
    await store.put(item("before"));
    assert.equal((await whileHeld(3, () => store.put(item("n1")))).ok, true);
    assert.equal(store.historyUnavailable, false);
    assert.equal(memory(dir).lookup(item("n1").tenantKey, "n1")?.revision, 1);
  });

  it("does not keep a body from starting on a head that is behind", async () => {
    const dir = stateDir();
    const head = memoryHeadPath(dir, join(dir, "keys"));
    const store = memory(dir);
    await store.put(item("n1"));
    copyFileSync(head, `${head}.kept`);
    await store.put(item("n2"));
    copyFileSync(`${head}.kept`, head);
    assert.equal((await whileHeld(3, () => memory(dir))).memoryHead()?.seq, 2);
  });

  it("is no damage to an item, to the memory head or to the commits", async () => {
    const dir = stateDir();
    const { tenantKey } = item("n1");
    const store = memory(dir);
    await store.put(item("n1"));
    const path = join(dir, store.lookup(tenantKey, "n1")!.objectPath);
    assert.equal((await whileHeld(3, () => store.verifiedRead(tenantKey, "n1"), path)).kind, "ok");
    // One of the refusals meets the look for repeated names, which goes on without the file.
    for (const file of [memoryHeadPath(dir, join(dir, "keys")), join(dir, "memory-commits.jsonl")]) {
      const again = await whileHeld(4, () => memory(dir), file);
      assert.equal(again.verifiedRead(tenantKey, "n1").kind, "ok", file);
      // Each time the file is opened, and not at the first time alone.
      const often = await whileHeld("every other", () => memory(dir), file);
      assert.equal(often.verifiedRead(tenantKey, "n1").kind, "ok", file);
    }
  });

  it("does not lose an incident or its alarm", async () => {
    const dir = stateDir();
    const incident = { stateDir: dir, ...RECORD_SIGNER, alarmWebhookUrl: "https://alarm.example/hook" };
    const raised = await whileHeld(3, () => raiseMemoryIntegrityIncident({ ...incident, reason: "memory-integrity-mismatch" }));
    assert.notEqual(raised, null);
    assert.deepEqual(listAlarmOutbox(dir), [raised]);
    assert.deepEqual(readdirSync(join(dir, "incidents")), [`${String(raised!.payload.eventId)}.json`]);

    await whileHeld(3, () => raiseModelIncident({ ...incident, alarmWebhookUrl: undefined, brain: "b", code: "model-weights-changed:b", pinned: "p", measured: "m" }));
    assert.equal(readModelIncidents(dir).length, 1);
  });

  it("does not keep a body with a pinned model from starting", async () => {
    const dir = stateDir();
    const inventoryFile = join(dir, "roster.json");
    const model: { id: string; weights: string; pin?: string } = { id: "local-1", weights: "weights.bin" };
    const agents = [{ id: "b", label: "b", groupId: "g", kind: "worker", lastRunMs: 1, state: "live", model }];
    const roster = { takenAtMs: 1, source: "test", groups: [{ id: "g", label: "G" }], agents, orphans: [] };
    writeFileSync(join(dir, "weights.bin"), "weights");
    writeFileSync(inventoryFile, JSON.stringify(roster));
    const said: string[] = [];
    assert.equal(await runModelPin({ file: inventoryFile, brain: "b" }, { out: (line) => said.push(line), ask: async () => "yes" }), 0);
    model.pin = /"pin": "(sha256:[0-9a-f]{64})"/.exec(said.join(""))![1];
    writeFileSync(inventoryFile, JSON.stringify(roster));
    const gate = createModelGate({ inventoryFile, stateDir: join(dir, "state"), ...RECORD_SIGNER });
    await whileHeld(3, () => gate.assertStart());
    const kept = join(dir, "state", "model-pin-state");
    assert.deepEqual(readdirSync(kept), [`${createHash("sha256").update("b").digest("hex")}.json`]);
  });
});

describe("an object of the memory that cannot be read", () => {
  const { tenantKey } = item("n1");
  /** An item, and the two names its object can have. */
  async function kept() {
    const dir = stateDir();
    const store = memory(dir);
    await store.put(item("n1"));
    const path = join(dir, store.lookup(tenantKey, "n1")!.objectPath);
    return { store, path, get: () => store.verifiedRead(tenantKey, "n1") };
  }

  it("fails the call, and nothing says of the item that it was changed or is gone", async () => {
    const { path, get } = await kept();
    for (const code of ["EMFILE", "ENFILE", "EIO", "EACCES", "EPERM", "EBUSY", "UNKNOWN"]) {
      await assert.rejects(whileHeld(Infinity, get, path, [code]), { code });
      assert.equal(get().kind, "ok", code);
    }
  });

  it("does so also while the object waits for its name", async () => {
    const { path, get } = await kept();
    fs.renameSync(path, `${path}.tmp`);
    await assert.rejects(whileHeld(Infinity, get, `${path}.tmp`, ["EIO"]), { code: "EIO" });
    assert.equal(get().kind, "ok");
  });

  it("does not hide what was read and is not the object, nor what stands in its place", async () => {
    const { path, get } = await kept();
    for (const code of ["ERR_FS_FILE_TOO_LARGE", "ERR_STRING_TOO_LONG"]) {
      assert.deepEqual(await whileHeld(Infinity, get, path, [code]), { kind: "integrity", reason: "memory-integrity-mismatch" });
    }
    writeFileSync(path, "{}");
    // Nobody silences the alarm with a second file that cannot be read.
    assert.deepEqual(await whileHeld(Infinity, get, `${path}.tmp`, ["EACCES"]), { kind: "integrity", reason: "memory-integrity-mismatch" });
    assert.deepEqual(get(), { kind: "integrity", reason: "memory-integrity-mismatch" });
    rmSync(path);
    assert.deepEqual(get(), { kind: "integrity", reason: "memory-integrity-missing" });
    mkdirSync(path);
    assert.deepEqual(get(), { kind: "integrity", reason: "memory-integrity-mismatch" });
    rmSync(join(path, ".."), { recursive: true });
    writeFileSync(join(path, ".."), "");
    assert.equal(get().kind, "integrity");
  });
});

describe("a file that is never let go", () => {
  it("does not undo an item that is safe, and keeps it readable under the name its object waited with", async () => {
    const dir = stateDir();
    const store = memory(dir);
    const { tenantKey } = item("n1");
    const waiting = (): string[] => readdirSync(dir, { recursive: true }).map(String).filter((name) => name.endsWith(".tmp"));
    await store.put(item("n1"));
    const old = store.lookup(tenantKey, "n1")!.objectPath;
    assert.equal((await whileHeld(Infinity, () => store.put(item("n1")))).ok, true);
    const { objectPath, revision } = store.lookup(tenantKey, "n1")!;
    assert.equal(revision, 2);
    assert.deepEqual(waiting(), [join(`${objectPath}.tmp`)]);
    assert.ok(!existsSync(join(dir, old)));
    for (const reader of [store, memory(dir)]) assert.equal(reader.verifiedRead(tenantKey, "n1").kind, "ok");
    assert.equal((await store.put(item("n1"))).ok, true);
    assert.deepEqual(waiting(), []);
  });

  it("does not hide an item behind an object that an older body left without a commit", async () => {
    const dir = stateDir();
    const store = memory(dir);
    const { tenantKey } = item("n1");
    await store.put(item("n1"));
    const [first, second] = [1, 2].map((revision) => join(dir, relativeObjectPath(tenantKey, "n1", revision)));
    // 0.13.1 wrote the object under its own name first, and the commit after it.
    copyFileSync(first!, second!);
    assert.equal((await whileHeld(Infinity, () => store.put(item("n1")))).ok, true);
    for (const reader of [store, memory(dir)]) assert.equal(reader.verifiedRead(tenantKey, "n1").kind, "ok");
    assert.equal((await store.put(item("n1"))).ok, true);
    const objects = readdirSync(dir, { recursive: true }).map(String).filter((name) => /\.json(\.tmp)?$/.test(name) && name.includes("n1"));
    assert.deepEqual(objects, [join(relativeObjectPath(tenantKey, "n1", 3))]);
  });

  it("is found when it gets its own name while it is read", async () => {
    const { tenantKey } = item("n1");
    for (const looked of ["", ".tmp"]) {
      const dir = stateDir();
      const store = memory(dir);
      await whileHeld(Infinity, () => store.put(item("n1")));
      const path = join(dir, relativeObjectPath(tenantKey, "n1", 1));
      const real = { existsSync: fs.existsSync, readFileSync: fs.readFileSync };
      let moved = false;
      const lands = (at: unknown): void => {
        if (at !== path + looked || moved) return;
        moved = true;
        fs.renameSync(`${path}.tmp`, path);
      };
      fs.existsSync = (at) => {
        const there = real.existsSync(at);
        lands(at);
        return there;
      };
      fs.readFileSync = ((at: string, how?: null) => {
        if (looked === ".tmp") return real.readFileSync(at, how);
        try {
          return real.readFileSync(at, how);
        } finally {
          lands(at);
        }
      }) as typeof fs.readFileSync;
      syncBuiltinESMExports();
      try {
        assert.equal(store.verifiedRead(tenantKey, "n1").kind, "ok", `after a look at ${looked || "its own name"}`);
      } finally {
        Object.assign(fs, real);
        syncBuiltinESMExports();
      }
    }
  });

  it("holds an older revision, and the call that put the new one still answers that it is safe", async () => {
    const dir = stateDir();
    const store = memory(dir);
    await store.put(item("n1"));
    // What has files in it is not removed as a file, on any system.
    const old = join(dir, store.lookup(item("n1").tenantKey, "n1")!.objectPath);
    rmSync(old);
    mkdirSync(join(old, "x"), { recursive: true });
    const said: string[] = [];
    const write = process.stderr.write;
    process.stderr.write = ((text: string) => said.push(text) > 0) as typeof write;
    try {
      assert.deepEqual(await store.put(item("n1")).then(({ ok }) => ok), true);
    } finally {
      process.stderr.write = write;
    }
    assert.deepEqual(said, [`verax: ${old} holds an older revision of a memory item and could not be removed\n`]);
    assert.equal((await store.put(item("n1"))).ok, true);
    assert.equal(memory(dir).lookup(item("n1").tenantKey, "n1")?.revision, 3);
    assert.deepEqual(readdirSync(join(old, "..")).sort(), ["1.json", "3.json"]);
  });
});

describe("a path that is blocked for good", () => {
  it("holds the body up once and not at every retry, until it was free again", async () => {
    const dir = stateDir();
    const write = (to = dir) => writeAlarmOutbox(to, { payload: { eventId: "e1" }, sig: "s" });
    const blocked = async (): Promise<number> => {
      const from = performance.now();
      await assert.rejects(whileHeld(Infinity, () => write()), /^Error: E[A-Z]+: rename/);
      return performance.now() - from;
    };
    const first = await blocked();
    for (const again of [await blocked(), await blocked()]) assert.ok(again < first / 4, `${again} ms after ${first} ms`);
    // Another file is waited for all the same.
    await whileHeld(5, () => write(stateDir()));
    write();
    // Somebody who only reads it is waited for as before.
    await whileHeld(5, () => write());
    assert.deepEqual(listAlarmOutbox(dir).map((row) => row.payload.eventId), ["e1"]);
  });
});
