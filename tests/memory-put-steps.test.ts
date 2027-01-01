/**
 * An item goes into memory in several steps: its object, the signed commit, the signed head. A disk that fails at one
 * of them, or a process that ends there, must not look like somebody who tampers: `memory.get` halts the whole body
 * for that. Every step is made to fail here, once and for good.
 */
import assert from "node:assert/strict";
import fs, { existsSync, linkSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";
import { privateTempDir } from "./private-temp.ts";

const home = privateTempDir("verax-memory-steps-");
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function stateDir(): string {
  const dir = join(home, String((made += 1)));
  mkdirSync(join(dir, "keys"), { recursive: true });
  return dir;
}

/** Counts what goes to the disk. After `well` steps, `broken` steps fail. */
const disk = { counts: false, well: 0, broken: 0, met: "" };
function step(name: string): void {
  if (!disk.counts || (disk.well -= 1) >= 0 || (disk.broken -= 1) < 0) return;
  disk.met ||= name;
  throw Object.assign(new Error(`EIO: i/o error, ${name}`), { code: "EIO", syscall: name });
}
type Functions = Record<string, (...args: unknown[]) => unknown>;
function counted(on: object, names: string[], promised: boolean): void {
  for (const name of names) {
    const real = (on as Functions)[name]!;
    const call = function (this: unknown, ...args: unknown[]) {
      // A handle that says that its close failed is closed all the same.
      if (name !== "close") step(name);
      const got = Reflect.apply(real, this, args);
      return name === "close" ? (got as Promise<unknown>).then(() => step(name)) : got;
    };
    (on as Functions)[name] = promised ? async function (this: unknown, ...args: unknown[]) { return Reflect.apply(call, this, args); } : call;
  }
}
// Before the store is loaded: it keeps some of these functions from then on.
const probe = await fs.promises.open(join(home, "probe"), "w");
counted(Object.getPrototypeOf(probe) as object, ["write", "writeFile", "sync", "truncate", "close"], true);
await probe.close();
counted(fs, ["openSync", "writeSync", "writeFileSync", "fsyncSync", "ftruncateSync", "renameSync", "mkdirSync", "rmSync", "unlinkSync"], false);
counted(fs.promises, ["open", "rename", "mkdir", "rm", "unlink"], true);
syncBuiltinESMExports();
const { memoryHeadPath, openMemoryStoreSync } = await import("../packages/body/src/memory-store.ts");

const TENANT = "a".repeat(64);
const item = (text: string, id = "n1") => ({
  tenantKey: TENANT, id, body: { text }, source: { uri: "note://a" }, validFromMs: 0, validUntilMs: 9_999_999_999_999, putRef: `put-${text}`, quotaBytes: 1_000_000,
});
const open = (dir: string) => openMemoryStoreSync({ stateDir: dir, headDir: join(dir, "keys"), ...RECORD_SIGNER });
type Store = ReturnType<typeof open>;
/** What is in memory under `n1`: its text, or why there is none. */
const held = (store: Store): string => {
  const got = store.verifiedRead(TENANT, "n1");
  return got.kind === "ok" ? (got.object.body as { text: string }).text : got.kind === "integrity" ? got.reason : got.kind;
};
/** The put as its caller sees it: the revision, or the code of what stopped it. */
const put = async (store: Store, text: string): Promise<number | string> => {
  try {
    const got = await store.put(item(text));
    return got.ok ? got.revision : got.error;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code ?? (err as Error).message.split(":")[0]!;
  }
};

/** What standard error says while `run` runs comes back with it. */
async function heard<T>(run: () => T | Promise<T>): Promise<{ got: T; said: string }> {
  const real = process.stderr.write;
  let said = "";
  process.stderr.write = ((text: string) => {
    said += text;
    return true;
  }) as typeof process.stderr.write;
  try {
    return { got: await run(), said };
  } finally {
    process.stderr.write = real;
  }
}

const objects = (dir: string): string => join(dir, "tenants", TENANT, "memory", "n1");

type Fault = { step: string; dir: string; store: Store; before: string; answer: number | string; said: string };
/** A put for every step it takes, with a disk that fails at that step. */
async function* faults(broken: number, before: "nothing" | "an item"): AsyncGenerator<Fault> {
  for (let well = 0; ; well += 1) {
    const dir = stateDir();
    const store = open(dir);
    if (before === "an item") assert.equal(await put(store, "old"), 1);
    Object.assign(disk, { counts: true, well, broken, met: "" });
    const { got: answer, said } = await heard(() => put(store, "new"));
    disk.counts = false;
    if (disk.met === "") return assert.ok(well > 12, String(well));
    yield { step: `${disk.met} (${well})`, dir, store, before: before === "an item" ? "old" : "not-found", answer, said };
  }
}
const revision = { "not-found": 1, old: 2 } as Record<string, number>;

for (const before of ["nothing", "an item"] as const) {
  describe(`a put over ${before} on a disk that fails`, () => {
    it("at one step is made, or refused and not there", async () => {
      for await (const { step, dir, store, before: was, answer } of faults(1, before)) {
        const done = answer === revision[was];
        assert.ok(done || answer === "EIO", `${step}: ${answer}`);
        assert.equal(held(store), done ? "new" : was, step);
        // What was refused is not kept.
        const files = existsSync(objects(dir)) ? readdirSync(objects(dir)) : [];
        assert.ok(done || files.every((name) => name === "1.json" && was === "old"), `${step}: ${files.join()}`);
        assert.equal(await put(store, "next"), revision[was]! + (done ? 1 : 0), step);
        assert.equal(held(store), "next", step);
      }
    });

    it("from one step on leaves memory open, and what was there in it", async () => {
      for await (const { step, dir, store, before: was, answer } of faults(Infinity, before)) {
        const done = answer === revision[was];
        assert.ok(done || answer === "EIO", `${step}: ${answer}`);
        assert.equal(held(store), done ? "new" : was, step);
        // Where not even the line could be taken out again, nothing more is written behind it.
        const next = await put(store, "next");
        assert.ok(next === revision[was]! + (done ? 1 : 0) || (next === "ledger-unsettled" && !done), `${step}: ${next}`);
        // Nor is the object replaced that this line may name.
        const { got: later } = await heard(() => held(open(dir)));
        assert.ok(typeof next === "number" ? later === "next" : later === "new" || later === was, `${step}: ${later}`);
      }
    });

    it("leaves a body that starts later nothing to take for tampering", async () => {
      // With two or three faults the disk refuses the commit and will not have its line taken out, and then goes on.
      for (const broken of [1, 2, 3, Infinity]) {
        for await (const { step, dir, before: was, answer } of faults(broken, before)) {
          const { got: later } = await heard(() => open(dir));
          const there = held(later);
          assert.ok(there === "new" || (there === was && answer === "EIO"), `${step}: ${there}`);
          assert.equal(await put(later, "next"), revision[was]! + (there === "new" ? 1 : 0), step);
          assert.equal(held(later), "next", step);
        }
      }
    });
  });
}

describe("the memory head", () => {
  const seqOf = (dir: string): number => (JSON.parse(readFileSync(memoryHeadPath(dir, join(dir, "keys")), "utf8")) as { payload: { seq: number } }).payload.seq;

  it("is one commit behind at most: it is written before the next item is", async () => {
    const dir = stateDir();
    const store = open(dir);
    assert.equal(await put(store, "one"), 1);
    // A file in the place of its folder.
    const keys = join(dir, "keys");
    renameSync(keys, `${keys}.kept`);
    writeFileSync(keys, "");
    const { got, said } = await heard(() => put(store, "two"));
    assert.equal(got, 2);
    assert.match(said, /^verax-memory: the memory head could not be written \([A-Z]+\)[^\n]*\n$/);
    assert.ok(!said.includes(dir), said);
    assert.notEqual(await put(store, "three"), 3);
    assert.equal(held(store), "two");
    rmSync(keys);
    renameSync(`${keys}.kept`, keys);
    assert.equal(seqOf(dir), 1);
    assert.equal(await put(store, "three"), 3);
    assert.equal(seqOf(dir), 3);
  });
});

describe("an object that waits for its commit", () => {
  it("is read under its waiting name when the body ended right behind the commit, and goes with its revision", async () => {
    const dir = stateDir();
    assert.equal(await put(open(dir), "one"), 1);
    renameSync(join(objects(dir), "1.json"), join(objects(dir), "1.json.tmp"));
    const store = open(dir);
    assert.equal(held(store), "one");
    // It still counts: a tenant's room is what its items take.
    const size = readFileSync(join(objects(dir), "1.json.tmp")).length;
    assert.deepEqual(await store.put({ ...item("other", "n2"), quotaBytes: size + 10 }), { ok: false, error: "memory-quota" });
    assert.equal(await put(store, "two"), 2);
    assert.deepEqual(readdirSync(objects(dir)), ["2.json"]);
  });

  it("is not written into a file that somebody puts under its name in between", async () => {
    const dir = stateDir();
    const store = open(dir);
    const other = join(dir, "other.txt");
    writeFileSync(other, "theirs");
    const real = fs.promises.rm;
    fs.promises.rm = async (path, how) => {
      await real(path, how);
      if (!existsSync(String(path)) && readFileSync(other, "utf8") === "theirs") linkSync(other, String(path));
    };
    syncBuiltinESMExports();
    try {
      assert.equal(await put(store, "new"), "EEXIST");
    } finally {
      fs.promises.rm = real;
      syncBuiltinESMExports();
    }
    assert.equal(readFileSync(other, "utf8"), "theirs");
    assert.equal(held(store), "not-found");
  });

  it("is no way in: what stands there has to be what was signed", async () => {
    const dir = stateDir();
    assert.equal(await put(open(dir), "one"), 1);
    const file = join(objects(dir), "1.json");
    writeFileSync(`${file}.tmp`, readFileSync(file, "utf8").replace("one", "two"));
    assert.equal(held(open(dir)), "one");
    rmSync(file);
    assert.equal(held(open(dir)), "memory-integrity-mismatch");
    rmSync(`${file}.tmp`);
    assert.equal(held(open(dir)), "memory-integrity-missing");
    writeFileSync(join(objects(dir), "..", "n2.json"), "{}");
    assert.equal(open(dir).verifiedRead(TENANT, "n2").kind, "integrity");
  });
});
