// On Windows nobody can write to a file while a program reads it that shares it
// for reading only: `copy`, a zip of the state directory, .NET's
// File.ReadAllText. Such a program lets go again. A call that ran in that
// moment had no effect row then, and `verify` named its allow for good.
import assert from "node:assert/strict";
import fs, { appendFileSync, mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";

import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const real = { open: ledgerFs.open, openSync: fs.openSync };
type Handle = Awaited<ReturnType<typeof real.open>>;
const CODES = ["EBUSY", "EPERM", "EACCES"];

afterEach(() => {
  ledgerFs.open = real.open;
  fs.openSync = real.openSync;
  syncBuiltinESMExports();
});

/** The file at `path` is opened with `flags` only after `times` refusals, as Windows words them. */
function held(path: string, flags: string, times: number, opened?: (fh: Handle) => void): { met: number } {
  const seen = { met: 0 };
  ledgerFs.open = (async (file: string, how: string) => {
    if (file === path && how === flags && seen.met < times) {
      const code = CODES[seen.met % CODES.length]!;
      seen.met += 1;
      throw Object.assign(new Error(`${code}: open`), { code });
    }
    const fh = await real.open(file, how);
    if (file === path) opened?.(fh);
    return fh;
  }) as typeof real.open;
  return seen;
}

/** The same for a file that a start reads, mends or adds to. */
function heldAtStart(path: string, flags: "r" | "r+" | "a", times: number): { met: number } {
  const seen = { met: 0 };
  fs.openSync = ((file: string, how: string, mode?: number) => {
    if (file === path && how === flags && seen.met < times) {
      const code = CODES[seen.met % CODES.length]!;
      seen.met += 1;
      throw Object.assign(new Error(`${code}: open`), { code });
    }
    return real.openSync(file, how, mode);
  }) as typeof fs.openSync;
  syncBuiltinESMExports();
  return seen;
}

const POLICY = loadPolicy({
  version: 1,
  default: "deny",
  rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads are allowed." }],
});

function world(dir = mkdtempSync(join(tmpdir(), "verax-in-use-")), pieceMaxRows = 100) {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
  let at = 1_700_000_000_000;
  const ran: unknown[] = [];
  const proxy = createProxy({
    policy: POLICY,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: () => (at += 1),
    nonce: () => `n-${at}`,
    inner: async (call) => {
      ran.push(call.arguments.id);
      return { content: [{ type: "text", text: "done" }], isError: false };
    },
  });
  return {
    dir,
    ledger,
    ran,
    get: async (ref: string) => {
      const { content } = await proxy.call({ name: "memory.get", arguments: { id: ref, _ref: ref } }, { brain: "owner", scopes: new Set(["verax:read"]) });
      return content.map((part) => ("text" in part ? part.text : part.type)).join();
    },
    async sound(): Promise<void> {
      await ledger.close();
      const { ok, problems } = await verifyLedger(dir, { boundaryAllowanceMs: 0 });
      assert.deepEqual([ok, problems], [true, []]);
    },
  };
}

describe("a file of the ledger that another program has open for a moment", () => {
  for (const file of ["decisions.jsonl", "effects.jsonl", "inputs.jsonl", "index.jsonl", "evidence-copy/decisions.jsonl", "evidence-copy/effects.jsonl"]) {
    it(`does not fail a call: ${file}`, async () => {
      const w = world();
      assert.equal(await w.get("first"), "done");
      const seen = held(join(w.dir, file), "a", 3);
      assert.deepEqual([await w.get("second"), seen.met, w.ran], ["done", 3, ["first", "second"]]);
      await w.sound();
    });
  }

  it("does not keep half a line in the file", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    const path = join(w.dir, "decisions.jsonl");
    const before = readFileSync(path, "utf8");
    let halves = 1;
    const seen = held(path, "r+", 3, (fh) => {
      if (halves-- !== 1) return;
      const write = fh.write.bind(fh) as (text: string) => Promise<unknown>;
      fh.write = (async (line: string) => write(line.slice(0, line.length / 2))) as unknown as Handle["write"];
    });
    await assert.rejects(w.get("second"), /ledger-short-write|ledger-disk-low/);
    assert.deepEqual([seen.met, w.ledger.unsettled, readFileSync(path, "utf8")], [3, false, before]);
    assert.equal(await w.get("third"), "done");
    await w.sound();
  });

  it("does not keep a full piece open", async () => {
    const w = world(undefined, 1);
    const seen = held(join(w.dir, "effects.jsonl"), "r+", 3);
    appendFileSync(join(w.dir, "effects.jsonl"), "");
    assert.equal(await w.get("first"), "done");
    assert.deepEqual([seen.met, w.ledger.counts()!.pieces], [3, 2]);
    await w.sound();
  });

  it("does not keep a ledger from opening, nor its copy from being completed", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    await w.ledger.close();
    const copy = join(w.dir, "evidence-copy", "decisions.jsonl");
    const whole = readFileSync(copy, "utf8");
    for (const [path, flags, had] of [
      [join(w.dir, "decisions.jsonl"), "r+", ""],
      [copy, "r", ""],
      [copy, "r+", whole.slice(0, 40)],
      [copy, "a", ""],
    ] as const) {
      writeFileSync(copy, had);
      const seen = heldAtStart(path, flags, 3);
      const again = world(w.dir);
      assert.deepEqual([seen.met, readFileSync(copy, "utf8")], [3, whole], `${flags} ${path}`);
      await again.sound();
    }
  });
});

describe("a copy that was lost and is made again", () => {
  it("can be read by the same accounts as the ledger", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    await w.ledger.close();
    const lost = ["decisions.jsonl", "effects.jsonl"].map((name) => join(w.dir, "evidence-copy", name));
    for (const file of lost) rmSync(file);
    const modes = new Map<unknown, number>();
    fs.openSync = ((path: string, flags: string, mode?: number) => {
      if (flags.startsWith("a")) modes.set(path, mode ?? 0o666);
      return real.openSync(path, flags, mode);
    }) as typeof fs.openSync;
    syncBuiltinESMExports();
    let again: ReturnType<typeof world>;
    try {
      again = world(w.dir);
    } finally {
      fs.openSync = real.openSync;
      syncBuiltinESMExports();
    }
    assert.deepEqual(lost.map((file) => modes.get(file)), lost.map(() => 0o666));
    await again.sound();
  });
});

describe("a copy that another program closes to writers while its lines are added", () => {
  it("has each line once", async () => {
    const w = world();
    for (const ref of ["first", "second"]) assert.equal(await w.get(ref), "done");
    await w.ledger.close();
    const copy = join(w.dir, "evidence-copy", "decisions.jsonl");
    const whole = readFileSync(copy);
    truncateSync(copy, 0);
    const one = whole.indexOf("\n") + 1;
    const writeSync = fs.writeSync as (...args: unknown[]) => number;
    let met = 0;
    fs.writeSync = ((fd: number, what: Buffer, at: number, ...rest: unknown[]) => {
      const left = Buffer.isBuffer(what) ? what.subarray(at) : Buffer.alloc(0);
      if (left.equals(whole)) return writeSync(fd, what, at, one);
      if (left.equals(whole.subarray(one)) && (met += 1) <= 3) throw Object.assign(new Error("EBUSY: write"), { code: "EBUSY" });
      return writeSync(fd, what, at, ...rest);
    }) as typeof fs.writeSync;
    syncBuiltinESMExports();
    let again: ReturnType<typeof world>;
    try {
      again = world(w.dir);
    } finally {
      fs.writeSync = writeSync as typeof fs.writeSync;
      syncBuiltinESMExports();
    }
    assert.ok(met > 0);
    assert.equal(readFileSync(copy, "utf8"), whole.toString());
    await again.sound();
  });
});

describe("a file of the ledger that is never let go", () => {
  it("fails the call in the end, and the row of one that ran is written as soon as it can be", async () => {
    const w = world();
    held(join(w.dir, "effects.jsonl"), "a", Infinity);
    const from = performance.now();
    assert.equal(await w.get("first"), "effect-unrecorded:first");
    const waited = performance.now() - from;
    assert.ok(waited > 1_500 && waited < 20_000, `${waited} ms`);
    ledgerFs.open = real.open;
    assert.equal(await w.get("second"), "done");
    assert.deepEqual((await w.ledger.effects()).map((e) => e.row.ref), ["first", "second"]);
    await w.sound();
  });
});
