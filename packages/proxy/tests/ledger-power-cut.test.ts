// A caller is told of a row once it is synced. After a power cut that is worth
// something only when everything that a start needs to find the row is on the
// disk as well: the names of files, the manifest, the copy of a closed piece.
// Up to 0.13.1 a cut soon after a piece had closed could leave an empty
// manifest, and the ledger did not open again.
//
// So a ledger works here, each step that it takes on the disk is noted, and the
// power is cut after every one of them. A new ledger opens what a disk can have
// left by then.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, it } from "node:test";

import { copyRel, LEGACY_PIECE_ID, readLedgerManifest } from "../src/ledger-manifest.ts";
import { FileLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";
import { type Files, type Kind, LEFT, type Moment, moments } from "./power-cut.ts";

/** What the callers and the tool had seen by then. */
type Notes = { ran: string[]; answered: string[]; open: boolean; running: string };

const POLICY = loadPolicy({ version: 1, default: "deny", rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads are allowed." }] });

let clock = 1_700_000_000_000;
function world(dir: string, ran: string[] = []) {
  const now = () => (clock += 1);
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 2 });
  const { call } = createProxy({
    policy: POLICY,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now,
    nonce: () => `n-${clock}`,
    inner: async ({ arguments: { id } }) => {
      ran.push(String(id));
      return { content: [{ type: "text", text: "done" }], isError: false };
    },
  });
  const get = async (ref: string): Promise<string> => {
    const { content } = await call({ name: "memory.get", arguments: { id: ref, _ref: ref } }, { brain: "owner", scopes: new Set(["verax:read"]) });
    return content.map((part) => ("text" in part ? part.text : part.type)).join();
  };
  return { ledger, get };
}

/** To a start it does not matter of which row a pulse was, nor what a file is called until it takes its place. */
const looksLike = ([name, bytes]: [string, Buffer]): string =>
  `${name.replace(/\.\d+\.\w+\.tmp$/, ".tmp")} ${createHash("sha256").update(name.startsWith("heartbeat.json") ? bytes.subarray(0, 1) : bytes).digest("hex")}`;

/** What is wrong with the ledger that a start finds. */
async function faultsOf(files: Files, { open, ran, answered, running }: Notes): Promise<string[]> {
  const dir = mkdtempSync(join(tmpdir(), "verax-after-cut-"));
  const text = (name: string): string => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8") : "");
  for (const [name, bytes] of files) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), bytes);
  }
  const faults: string[] = [];
  // Whoever held the lock is gone, and `verax unlock` takes it when it says whose it was.
  if (open && files.has("ledger.lock") && !text("ledger.lock").includes(`"pid":${process.pid},`)) faults.push("the lock does not say whose it was");
  fs.rmSync(join(dir, "ledger.lock"), { force: true });
  const { ledger, get } = world(dir);
  const refs = (await ledger.effects()).map(({ row }) => row.ref);
  const decided = (await ledger.decisions()).length;
  if (decided < ran.length) faults.push(`${ran.length - decided} decision(s) lost`);
  faults.push(...answered.filter((ref) => !refs.includes(ref)).map((ref) => `the effect of ${ref} is lost`));
  assert.equal(await get("after"), "done");
  await ledger.close();
  const { problems } = await verifyLedger(dir, { boundaryAllowanceMs: 0 });
  // The call that ran when the power went has no effect row.
  faults.push(...problems.filter((problem) => problem !== `decision-without-effect ${running}`));
  const pieces = readLedgerManifest(dir)?.pieces ?? [{ id: LEGACY_PIECE_ID, decisions: "decisions.jsonl", effects: "effects.jsonl" }];
  for (const { id, decisions, effects } of pieces) {
    if (text(copyRel(id, "decisions.jsonl")) !== text(decisions)) faults.push(`the copy of the decisions of ${id} is not whole`);
    if (text(copyRel(id, "effects.jsonl")) !== text(effects)) faults.push(`the copy of the effects of ${id} is not whole`);
  }
  return faults;
}

describe("a power cut while a ledger is at work", { concurrency: true }, () => {
  let all: Moment<Notes>[] = [];
  /** What a start has been tried on. Many cuts leave the same. */
  const known = new Set<string>();
  const write = process.stderr.write;
  before(async () => {
    process.stderr.write = (() => true) as typeof process.stderr.write;
    const dir = mkdtempSync(join(tmpdir(), "verax-cut-"));
    all = await moments<Notes>(dir, { ran: [], answered: [], open: false, running: "" }, async (notes) => {
      for (const refs of [["one", "two", "three"], ["four", "five"]]) {
        const { ledger, get } = world(dir, notes.ran);
        notes.open = true;
        for (const ref of refs) {
          notes.running = ref;
          assert.equal(await get(ref), "done");
          notes.answered.push(ref);
        }
        await ledger.close();
        notes.open = false;
        // The next start finds copies that lack a line, as 0.13.1 could leave them.
        for (const { id } of readLedgerManifest(dir)!.pieces) {
          const copy = join(dir, copyRel(id, "decisions.jsonl"));
          const fd = fs.openSync(copy, "r+");
          fs.ftruncateSync(fd, readFileSync(copy, "utf8").trimEnd().lastIndexOf("\n") + 1);
          fs.fsyncSync(fd);
          fs.closeSync(fd);
        }
      }
    });
  });
  after(() => {
    process.stderr.write = write;
  });

  for (const [kind, what] of Object.entries(LEFT) as [Kind, string][]) {
    it(`loses no row that a caller was told of, and opens again, when ${what}`, async () => {
      assert.ok(all.length > 80, `${all.length} steps`);
      for (const [at, moment] of all.entries()) {
        const files = moment.left[kind];
        const key = JSON.stringify([moment.notes, [...files].map(looksLike).sort()]);
        if (known.has(key)) continue;
        known.add(key);
        const faults = await faultsOf(files, moment.notes).catch((err: Error) => [err.message]);
        assert.deepEqual(faults, [], `step ${at} of ${all.length}: ${moment.step}`);
      }
    });
  }
});

describe("a start after one that failed", () => {
  it("loses no row with directories that it found", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-found-"));
    const dir = join(parent, "new", "state");
    let ledger: FileLedger | undefined;
    const { left } = (
      await moments(parent, {}, async () => {
        // Made by hand, or by a body that ended right there.
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const at = world(dir);
        ledger = at.ledger;
        assert.equal(await at.get("one"), "done");
      })
    ).at(-1)!;
    await ledger?.close();
    for (const kind of Object.keys(LEFT) as Kind[]) assert.match(String(left[kind].get("new/state/decisions.jsonl")), /"ref":"one"/, kind);
  });

  it("does not go on with a manifest whose name is not safe", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-start-"));
    const first = world(dir);
    for (const ref of ["one", "two", "three"]) assert.equal(await first.get(ref), "done");
    await first.ledger.close();
    // Whoever wrote that manifest may have failed at this step, and told nobody.
    const named = process.platform === "win32" ? join(dir, "ledger-manifest.json") : dir;
    const { openSync, fsyncSync } = fs;
    const held = new Set<number>();
    Object.assign(fs, {
      openSync: (...args: Parameters<typeof openSync>) => {
        const fd = openSync(...args);
        if (args[0] === named && /^r\+?$/.test(String(args[1]))) held.add(fd);
        else held.delete(fd);
        return fd;
      },
      fsyncSync: (fd: number) => {
        if (held.has(fd)) throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
        fsyncSync(fd);
      },
    });
    syncBuiltinESMExports();
    try {
      assert.throws(() => world(dir), { code: "EIO" });
    } finally {
      Object.assign(fs, { openSync, fsyncSync });
      syncBuiltinESMExports();
    }
    // It leaves no lock behind.
    const { ledger, get } = world(dir);
    assert.equal(await get("four"), "done");
    await ledger.close();
  });
});
