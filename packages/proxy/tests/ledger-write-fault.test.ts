// A disk that fails while the ledger writes. A line that did not reach the
// disk leaves nothing behind: not in the file, not in the counts, not on a
// page. What the disk does is put in place of the file handle's own calls.
import assert from "node:assert/strict";
import fs, { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { syncBuiltinESMExports } from "node:module";
import { afterEach, describe, it } from "node:test";

import { decisionRecordHash } from "@cedulon/core";

import { approvalsLogFor, approvePending, type ApprovalRow } from "../src/approvals.ts";
import { writeFileAtomic } from "../src/atomic-write.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { loadDecisionRefsFromDir } from "../src/reconcile.ts";
import type { DecisionClaims } from "../src/signing-profile.ts";
import { appendTestRecord, EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const BASE = 1_700_000_000_000;
const realOpen = ledgerFs.open;
type Handle = Awaited<ReturnType<typeof realOpen>>;

const record = (ref: string, at: number) =>
  ({
    decider: "verax-proxy",
    subject: `tool.${ref}`,
    requestHash: "00".repeat(32),
    policyHash: "00".repeat(32),
    inputsHash: "00".repeat(32),
    decision: "allow",
    reasonCode: "allow",
    ref,
    effectClass: "memory.other",
    effectHash: "11".repeat(32),
    timestampMs: BASE + at,
    nonce: `n-${ref}`,
  }) as DecisionClaims;
const effect = (ref: string, at: number) => ({ ref, effectHash: "22".repeat(32), effectClass: "memory.other", timestampMs: BASE + at });
const open = (dir = mkdtempSync(join(tmpdir(), "verax-ledger-fault-")), pieceMaxRows = 100) => ({
  dir,
  ledger: new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows }),
});

const FAULTS: Record<string, (fh: Handle) => void> = {
  "half a line, and only the count says so": (fh) => {
    const write = fh.write.bind(fh) as (text: string) => Promise<{ bytesWritten: number }>;
    fh.write = (async (line: string) => write(line.slice(0, line.length / 2))) as unknown as Handle["write"];
  },
  "half a line, and then a fault": (fh) => {
    const write = fh.write.bind(fh) as (text: string) => Promise<unknown>;
    fh.write = (async (line: string) => {
      await write(line.slice(0, line.length / 2));
      throw Object.assign(new Error("no space left"), { code: "ENOSPC" });
    }) as unknown as Handle["write"];
  },
  "the whole line, and a sync that fails": (fh) => {
    fh.sync = async () => {
      throw Object.assign(new Error("input/output error"), { code: "EIO" });
    };
  },
};

/** The next append to `file` meets this fault, and cutting the line off again fails too when `stuck`. */
function failNext(file: string, fault: (fh: Handle) => void, stuck = false): void {
  let met = false;
  ledgerFs.open = (async (path: string, flags: string) => {
    if (basename(path) === file && flags === "r+" && met && stuck) throw Object.assign(new Error("input/output error"), { code: "EIO" });
    const fh = await realOpen(path, flags);
    if (basename(path) === file && flags === "a" && !met) {
      met = true;
      fault(fh);
    }
    return fh;
  }) as typeof realOpen;
}

afterEach(() => {
  ledgerFs.open = realOpen;
});

describe("a disk that fails under the ledger", () => {
  for (const [name, fault] of Object.entries(FAULTS)) {
    it(`leaves nothing of the line: ${name}`, async () => {
      const { dir, ledger } = open();
      const bytes = (file: string) => statSync(join(dir, file)).size;
      await appendTestRecord(ledger, record("r-0", 0));
      await ledger.appendEffect(effect("r-0", 1));
      await appendTestRecord(ledger, record("r-9", 2));
      const before = { counts: ledger.counts(), decisions: bytes("decisions.jsonl"), effects: bytes("effects.jsonl") };
      const place = (await ledger.page({ limit: 5 }))!.newer!;

      failNext("decisions.jsonl", fault);
      await assert.rejects(appendTestRecord(ledger, record("lost", 10)));
      failNext("effects.jsonl", fault);
      await assert.rejects(ledger.appendEffect(effect("r-9", 11)));
      assert.deepEqual({ counts: ledger.counts(), decisions: bytes("decisions.jsonl"), effects: bytes("effects.jsonl") }, before);
      assert.equal(ledger.unsettled, false);

      // The disk is well again. The call can be made anew, and its rows follow the last good ones. What an effect
      // tells has happened, so that row was owed and stands before them.
      ledgerFs.open = realOpen;
      await appendTestRecord(ledger, record("r-1", 20));
      await ledger.appendEffect(effect("r-1", 21));
      const since = (await ledger.page({ limit: 5, after: place }))!;
      assert.deepEqual([since.gap, since.decisions.map((d) => d.claims.ref), since.effects.map((e) => e.row.ref)], [undefined, ["r-1"], ["r-9", "r-1"]]);
      ledger.close();
      const again = open(dir).ledger;
      try {
        assert.deepEqual(again.counts(), { ...before.counts, decisions: 3, effects: 3, activeDecisions: 3, lastDecisionMs: BASE + 20 });
        const [first, second] = await again.decisions();
        assert.ok(second!.claims.prevRecordHash && second!.claims.prevRecordHash !== first!.claims.prevRecordHash);
        assert.equal((await again.effects()).length, 3);
      } finally {
        again.close();
      }
    });
  }

  it("writes nothing more after a line it could not take out, and shows none of it", async () => {
    const { dir, ledger } = open();
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      failNext("effects.jsonl", FAULTS["the whole line, and a sync that fails"]!, true);
      await assert.rejects(ledger.appendEffect(effect("r-0", 1)), /input\/output error/);
      ledgerFs.open = realOpen;
      assert.ok(readFileSync(join(dir, "effects.jsonl"), "utf8").includes("r-0"));
      assert.equal(ledger.unsettled, true);
      const inputs = statSync(join(dir, "inputs.jsonl")).size;
      assert.ok(inputs > 0);
      await assert.rejects(appendTestRecord(ledger, record("r-1", 2)), /^Error: ledger-unsettled:/);
      await assert.rejects(ledger.appendEffect(effect("r-0", 3)), /^Error: ledger-unsettled:/);
      assert.equal(statSync(join(dir, "inputs.jsonl")).size, inputs, "a refused record left its inputs behind");
      const page = (await ledger.page({ limit: 5 }))!;
      assert.deepEqual([page.decisions.length, page.effects.length], [1, 0]);
      assert.deepEqual(await ledger.effectsWindow(BASE, BASE + 100), []);
      assert.deepEqual(await ledger.effects(), []);
      assert.equal(ledger.counts()!.effects, 0);
    } finally {
      ledger.close();
    }
    // Opened anew, the ledger goes by what the file holds.
    const again = open(dir).ledger;
    try {
      assert.deepEqual([again.unsettled, again.counts()!.effects], [false, 1]);
    } finally {
      again.close();
    }
  });

  it("still meets a line that something else writes after it took its own out", async () => {
    const { dir, ledger } = open();
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      failNext("decisions.jsonl", FAULTS["half a line, and then a fault"]!);
      await assert.rejects(appendTestRecord(ledger, record("lost", 1)), /no space left/);
      ledgerFs.open = realOpen;
      appendFileSync(join(dir, "decisions.jsonl"), '{"claims":1,"claims":2}\n');
      const page = (await ledger.page({ limit: 5 }))!;
      assert.deepEqual([page.decisions.map((row) => row.claims.ref), page.unread], [["r-0"], 1]);
      assert.equal((await ledger.decisionsWindowUnread(BASE, BASE + 10)).unread, 1);
    } finally {
      ledger.close();
    }
  });

  it("reads up to a half line it could not take out, also when it looks for a time", async () => {
    const { ledger } = open();
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      await appendTestRecord(ledger, record("r-1", 100));
      failNext("decisions.jsonl", FAULTS["half a line, and then a fault"]!, true);
      await assert.rejects(appendTestRecord(ledger, record("r-2", 200)), /no space left/);
      ledgerFs.open = realOpen;
      const refs = async (from: number, to: number) => (await ledger.decisionsWindow(BASE + from, BASE + to)).rows.map((row) => row.claims.ref);
      assert.deepEqual([await refs(0, 1), await refs(0, 1_000)], [["r-0"], ["r-0", "r-1"]]);
      assert.deepEqual((await ledger.page({ limit: 5 }))!.decisions.map((row) => row.claims.ref), ["r-0", "r-1"]);
      assert.deepEqual((await ledger.decisions()).map((row) => row.claims.ref), ["r-0", "r-1"]);
    } finally {
      ledger.close();
    }
  });

  for (const [name, stop, refusal] of [
    ["the ledger can write nothing more", async (ledger: FileLedger) => {
      failNext("effects.jsonl", FAULTS["the whole line, and a sync that fails"]!, true);
      await assert.rejects(ledger.appendEffect(effect("other", 1)), /input\/output error/);
      ledgerFs.open = realOpen;
    }, /^Error: ledger-unsettled:/],
    ["the lock is another's", async (_ledger: FileLedger, dir: string) => {
      const lock = join(dir, "ledger.lock");
      writeFileSync(lock, JSON.stringify({ ...(JSON.parse(readFileSync(lock, "utf8")) as object), token: "another" }));
    }, /ledger-lost-lock/],
  ] as const) {
    it(`does not run a call that was approved before ${name}`, async () => {
      const { dir, ledger } = open();
      const lock = readFileSync(join(dir, "ledger.lock"), "utf8");
      let ran = 0;
      let nonce = 0;
      const policy = loadPolicy({
        version: 1,
        default: "deny",
        approvalTtlMs: 86_400_000,
        rules: [{ id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "Writes need approval." }],
      });
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => BASE,
        nonce: () => `n-${(nonce += 1)}`,
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      const call = () => proxy.call({ name: "memory.put", arguments: { id: "a", body: "b", _ref: "held" } }, { brain: "owner", scopes: new Set(["verax:memory"]) });
      try {
        assert.match(JSON.stringify(await call()), /deferred:approval-required:held/);
        const said = await approvePending({
          ledger,
          now: () => BASE,
          nonce: () => "allow-held",
          ref: "held",
          approverId: "op",
          via: "cli",
          policyHash: policy.hash,
          approvals: proxy.approvals,
          inputsLog: proxy.inputsLog,
        });
        assert.equal(said.ok, true, JSON.stringify(said));
        await stop(ledger, dir);
        await assert.rejects(call(), refusal);
        assert.equal(ran, 0);
      } finally {
        writeFileSync(join(dir, "ledger.lock"), lock);
        ledger.close();
      }
      // Nothing was started, so the approval still holds in a ledger that writes.
      const again = open(dir).ledger;
      try {
        const next = createProxy({
          policy,
          effectSigner: EFFECT_SIGNER,
          ledger: again,
          now: () => BASE,
          nonce: () => `m-${(nonce += 1)}`,
          inner: async () => {
            ran += 1;
            return { content: [{ type: "text", text: "ok" }], isError: false };
          },
        });
        const done = await next.call({ name: "memory.put", arguments: { id: "a", body: "b", _ref: "held" } }, { brain: "owner", scopes: new Set(["verax:memory"]) });
        assert.deepEqual([ran, done.isError], [1, false], JSON.stringify(done));
      } finally {
        again.close();
      }
    });
  }

  it("keeps a line that is safe when the file cannot be closed after it", async () => {
    const { ledger } = open();
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      failNext("effects.jsonl", (fh) => {
        const close = fh.close.bind(fh);
        fh.close = async () => {
          await close();
          throw new Error("input/output error");
        };
      });
      await ledger.appendEffect(effect("r-0", 1));
      assert.deepEqual([ledger.unsettled, (await ledger.effects()).length, ledger.counts()!.effects], [false, 1, 1]);
    } finally {
      ledger.close();
    }
  });

  it("reads the decisions past half a row at the end", async () => {
    const { dir, ledger } = open();
    try {
      await appendTestRecord(ledger, { ...record("r-0", 0), decision: "defer", effectHash: null });
      const path = join(dir, "decisions.jsonl");
      const whole = readFileSync(path, "utf8");
      const holds = async () => {
        const [row] = await ledger.decisions();
        return [row!.claims.ref, [...loadDecisionRefsFromDir(dir)]];
      };
      const before = await holds();
      assert.deepEqual(before, ["r-0", ["r-0"]]);
      // Half a row: what a full disk leaves when it cannot be taken out again.
      failNext("decisions.jsonl", FAULTS["half a line, and then a fault"]!, true);
      await assert.rejects(appendTestRecord(ledger, record("r-1", 1)), /no space left/);
      ledgerFs.open = realOpen;
      assert.ok(readFileSync(path, "utf8").length > whole.length);
      assert.deepEqual(await holds(), before);
      // A last row that is whole and has no line end yet is a row.
      writeFileSync(path, whole.trimEnd());
      assert.deepEqual(await holds(), before);
    } finally {
      ledger.close();
    }
  });

  for (const file of ["inputs.jsonl", "approvals.jsonl"]) {
    for (const stuck of [false, true]) {
      it(`${stuck ? "takes no new call behind" : "takes out"} half a line of ${file}${stuck ? " that it could not take out" : ""}`, async () => {
        const { dir, ledger } = open();
        const path = join(dir, file);
        const approvals = approvalsLogFor(ledger);
        const add = async (ref: string) => {
          await appendTestRecord(ledger, { ...record(ref, 0), decision: "defer", effectHash: null });
          await approvals.append({ ref, status: "pending", subject: "t", brain: "b" } as ApprovalRow);
        };
        await add("r-0");
        failNext(file, FAULTS["half a line, and only the count says so"]!, stuck);
        await assert.rejects(add("r-1"), { code: "ENOSPC", message: /^ledger-short-write:/ });
        ledgerFs.open = realOpen;
        const whole = () => readFileSync(path, "utf8").endsWith("\n");
        assert.deepEqual([ledger.unsettled, whole()], [stuck, !stuck]);
        if (stuck) await assert.rejects(add("r-2"), /^Error: ledger-unsettled:/);
        else await add("r-2");
        await ledger.close();
        const again = open(dir).ledger;
        try {
          assert.deepEqual([again.unsettled, whole()], [false, true]);
          await appendTestRecord(again, record("r-3", 3));
          for (const line of readFileSync(path, "utf8").trimEnd().split("\n")) JSON.parse(line);
          assert.ok(again.lookupByRef("r-0") && again.lookupByRef("r-3"));
          assert.equal(again.lookupByRef("r-1") !== null, file !== "inputs.jsonl");
        } finally {
          again.close();
        }
      });
    }
  }

  /** What the repair does at the end of a file, in order. The file handle's name is its path. */
  function watchRepair(met: { opened?: () => void; cut?: () => void; torn?: () => void; dir?: string } = {}): string[] {
    const real = { openSync: fs.openSync, fsyncSync: fs.fsyncSync, ftruncateSync: fs.ftruncateSync };
    const names = new Map<number, string>();
    const did: string[] = [];
    fs.openSync = ((...asked: Parameters<typeof real.openSync>) => {
      const fd = real.openSync(...asked);
      names.set(fd, basename(String(asked[0])));
      if (String(asked[0]).endsWith(".torn")) met.torn?.();
      if (basename(String(asked[0])) === "decisions.jsonl" && asked[1] === "r+") met.opened?.();
      return fd;
    }) as typeof fs.openSync;
    fs.fsyncSync = (fd) => {
      if (names.get(fd) === met.dir) did.push("sync the directory");
      if (/^decisions\.jsonl/.test(names.get(fd) ?? "")) did.push(`sync ${names.get(fd)}`);
      real.fsyncSync(fd);
    };
    fs.ftruncateSync = ((fd: number, len?: number) => {
      met.cut?.();
      did.push(`cut ${names.get(fd)}`);
      real.ftruncateSync(fd, len);
    }) as typeof fs.ftruncateSync;
    syncBuiltinESMExports();
    restore = () => {
      Object.assign(fs, real);
      syncBuiltinESMExports();
    };
    return did;
  }
  let restore = () => {};
  afterEach(() => {
    restore();
    restore = () => {};
  });

  /** A ledger with one row, and half a row behind it. */
  async function halved(): Promise<{ dir: string; path: string; text: string }> {
    const { dir, ledger } = open();
    await appendTestRecord(ledger, record("r-0", 0));
    ledger.close();
    const path = join(dir, "decisions.jsonl");
    appendFileSync(path, '{"claims":');
    return { dir, path, text: readFileSync(path, "utf8") };
  }

  it("has the unfinished line safe beside the file before it is cut off", async () => {
    const { dir, path, text } = await halved();
    const did = watchRepair({ dir: basename(dir) });
    const { ledger } = open(dir);
    restore();
    try {
      const inOrder = ["sync decisions.jsonl.torn", "sync the directory", "cut decisions.jsonl", "sync decisions.jsonl"];
      // The new file is synced once more there, under the name that it has now.
      if (process.platform === "win32") inOrder.splice(1, 0, "sync decisions.jsonl.torn");
      assert.deepEqual(did.slice(0, inOrder.length), inOrder);
      assert.equal(readFileSync(path, "utf8") + readFileSync(`${path}.torn`, "utf8"), `${text}\n`);
    } finally {
      ledger.close();
    }
  });

  it("cuts nothing off a file whose lock went to another while the end was read", async () => {
    const { dir, path, text } = await halved();
    const lock = join(dir, "ledger.lock");
    watchRepair({
      torn: () => writeFileSync(lock, JSON.stringify({ ...(JSON.parse(readFileSync(lock, "utf8")) as object), token: "another", nonce: "another", pid: 1 })),
    });
    assert.throws(() => open(dir), /ledger-l(ost-lock|ocked)/);
    restore();
    assert.equal(readFileSync(path, "utf8"), text);
  });

  it("keeps no copy beside a file whose lock went to another when it was opened for the repair", async () => {
    const { dir, path, text } = await halved();
    const lock = join(dir, "ledger.lock");
    let taken = 0;
    watchRepair({
      opened: () => {
        taken += 1;
        writeFileSync(lock, JSON.stringify({ ...(JSON.parse(readFileSync(lock, "utf8")) as object), token: "another", nonce: "another", pid: 1 }));
      },
    });
    assert.throws(() => open(dir), /ledger-l(ost-lock|ocked)/);
    restore();
    assert.equal(taken, 1);
    assert.equal(readFileSync(path, "utf8"), text);
    assert.equal(fs.existsSync(`${path}.torn`), false);
  });

  it("stays unsettled when the repair fails, and is settled by the next one", async () => {
    const { dir, ledger } = open();
    await appendTestRecord(ledger, record("r-0", 0));
    failNext("decisions.jsonl", FAULTS["half a line, and then a fault"]!, true);
    await assert.rejects(appendTestRecord(ledger, record("r-1", 1)), /no space left/);
    ledgerFs.open = realOpen;
    ledger.close();
    const text = readFileSync(join(dir, "decisions.jsonl"), "utf8");
    // Where the bytes would be kept there is a directory: nothing is cut.
    mkdirSync(join(dir, "decisions.jsonl.torn"));
    const next = FileLedger.hold(dir, { recordSigner: RECORD_SIGNER });
    assert.throws(() => next.load());
    assert.deepEqual([next.unsettled, readFileSync(join(dir, "decisions.jsonl"), "utf8")], [true, text]);
    rmdirSync(join(dir, "decisions.jsonl.torn"));
    const again = open(dir).ledger;
    try {
      assert.deepEqual([again.unsettled, (await again.decisions()).length], [false, 1]);
    } finally {
      again.close();
    }
  });

  it("does not open on a list of pieces with none open, and changes none of them", async () => {
    const { dir, ledger } = open(undefined, 1);
    for (const at of [0, 1, 2]) await appendTestRecord(ledger, record(`r-${at}`, at));
    ledger.close();
    const list = fs.readdirSync(dir).find((name) => /manifest.*\.json$/.test(name))!;
    const doc = JSON.parse(readFileSync(join(dir, list), "utf8")) as { pieces: { closed: unknown; decisions: string }[] };
    // The open piece is gone from the list: the last one it names is closed.
    doc.pieces = doc.pieces.filter((piece) => piece.closed);
    assert.ok(doc.pieces.length > 0);
    writeFileSync(join(dir, list), JSON.stringify(doc));
    const last = join(dir, doc.pieces.at(-1)!.decisions);
    appendFileSync(last, '{"claims":');
    const text = readFileSync(last, "utf8");
    assert.throws(() => open(dir), /ledger-manifest-invalid: no piece is open/);
    assert.equal(readFileSync(last, "utf8"), text);
    assert.deepEqual(fs.readdirSync(dir, { recursive: true }).filter((name) => String(name).endsWith(".torn")), []);
  });

  it("lands the effect of a call that was running when no decision can be written any more", async () => {
    const { ledger } = open();
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      failNext("decisions.jsonl", FAULTS["half a line, and then a fault"]!, true);
      await assert.rejects(appendTestRecord(ledger, record("r-1", 1)), /no space left/);
      ledgerFs.open = realOpen;
      await ledger.appendEffect(effect("r-0", 2));
      assert.deepEqual([ledger.unsettled, (await ledger.effects()).length], [true, 1]);
    } finally {
      ledger.close();
    }
  });

  const TAILS: Record<string, (line: string) => string> = {
    "half a line": (line) => line.slice(0, line.length / 2),
    "the zeros of a power cut": () => "\0".repeat(300),
  };
  for (const [name, tailOf] of Object.entries(TAILS)) {
    it(`opens behind ${name}, and keeps it beside the file`, async () => {
      const { dir, ledger } = open();
      await appendTestRecord(ledger, record("r-0", 0));
      await ledger.appendEffect(effect("r-0", 1));
      await approvalsLogFor(ledger).append({ ref: "r-0", status: "pending", subject: "t", brain: "b" } as ApprovalRow);
      ledger.close();
      const files = ["decisions.jsonl", "effects.jsonl", "inputs.jsonl", "approvals.jsonl"];
      const good = files.map((file) => readFileSync(join(dir, file), "utf8"));
      const tails = good.map((text) => tailOf(text.trimEnd().split("\n").at(-1)!));
      const copies = ["decisions.jsonl", "effects.jsonl"].map((file) => join(dir, "evidence-copy", file));
      files.forEach((file, i) => appendFileSync(join(dir, file), tails[i]!));
      copies.forEach((path, i) => appendFileSync(path, tails[i]!));

      const again = open(dir).ledger;
      try {
        assert.deepEqual(files.map((file) => readFileSync(join(dir, file), "utf8")), good);
        assert.deepEqual(files.map((file) => readFileSync(join(dir, `${file}.torn`), "utf8")), tails.map((tail) => `${tail}\n`));
        assert.deepEqual(copies.map((path) => readFileSync(path, "utf8")), good.slice(0, 2));
        assert.deepEqual(copies.map((path) => readFileSync(`${path}.torn`, "utf8")), tails.slice(0, 2).map((tail) => `${tail}\n`));
        assert.deepEqual([again.counts()!.decisions, again.counts()!.effects], [1, 1]);
        await appendTestRecord(again, record("r-1", 2));
        const [first, second] = await again.decisions();
        assert.equal(second!.claims.prevRecordHash, decisionRecordHash(first!));
        assert.equal((await approvalsLogFor(again).listPending()).length, 1);
      } finally {
        again.close();
      }
    });
  }

  it("gives a last line that is whole its newline, and moves nothing", async () => {
    const { dir, ledger } = open();
    await appendTestRecord(ledger, record("r-0", 0));
    await ledger.appendEffect(effect("r-0", 1));
    ledger.close();
    const files = ["decisions.jsonl", "effects.jsonl", "inputs.jsonl"].map((file) => join(dir, file));
    const good = files.map((path) => readFileSync(path, "utf8"));
    files.forEach((path, i) => writeFileSync(path, good[i]!.trimEnd()));
    open(dir).ledger.close();
    assert.deepEqual(files.map((path) => readFileSync(path, "utf8")), good);
    assert.deepEqual(fs.readdirSync(dir).filter((name) => name.endsWith(".torn")), []);
  });

  for (const file of ["decisions.jsonl", "inputs.jsonl", "approvals.jsonl"]) {
    it(`cuts nothing of ${file} when the lock changes hands while it is opened for the cut`, async () => {
      const { dir, ledger } = open();
      const approvals = approvalsLogFor(ledger);
      const add = async (ref: string) => {
        await approvals.append({ ref, status: "pending", subject: "t", brain: "b" } as ApprovalRow);
        await appendTestRecord(ledger, record(ref, 0));
      };
      await add("r-0");
      const lock = join(dir, "ledger.lock");
      const held = readFileSync(lock, "utf8");
      failNext(file, FAULTS["the whole line, and a sync that fails"]!);
      const next = ledgerFs.open;
      ledgerFs.open = (async (path: string, flags: string) => {
        const fh = await next(path, flags);
        if (flags === "r+") writeFileSync(lock, JSON.stringify({ ...(JSON.parse(held) as object), token: "another" }));
        return fh;
      }) as typeof realOpen;
      await assert.rejects(add("r-1"));
      ledgerFs.open = realOpen;
      assert.equal(readFileSync(join(dir, file), "utf8").trimEnd().split("\n").length, 2);
      assert.equal(ledger.unsettled, true);
      writeFileSync(lock, held);
      ledger.close();
    });
  }

  it("puts a file in place as the last step, so that a fault means the old file", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-atomic-fault-"));
    const path = join(dir, "x.json");
    writeFileAtomic(path, "old");
    const real = fs.chmodSync;
    const refuse = (which: (asked: string) => boolean): void => {
      fs.chmodSync = ((asked: string, mode: number) => {
        if (which(String(asked))) throw Object.assign(new Error("not permitted"), { code: "EIO" });
        real(asked, mode);
      }) as typeof real;
      syncBuiltinESMExports();
    };
    try {
      refuse((asked) => asked === path);
      writeFileAtomic(path, "new");
      assert.equal(readFileSync(path, "utf8"), "new");
      refuse(() => true);
      assert.throws(() => writeFileAtomic(path, "newer"), /not permitted/);
      assert.deepEqual([readFileSync(path, "utf8"), fs.readdirSync(dir)], ["new", ["x.json"]]);
    } finally {
      fs.chmodSync = real;
      syncBuiltinESMExports();
    }
    if (process.platform !== "win32") assert.equal(statSync(path).mode & 0o777, 0o600);
  });

  it("cuts nothing once the lock is another's", async () => {
    const { dir, ledger } = open();
    await appendTestRecord(ledger, record("r-0", 0));
    const lock = join(dir, "ledger.lock");
    const held = readFileSync(lock, "utf8");
    failNext("decisions.jsonl", (fh) => {
      fh.sync = async () => {
        writeFileSync(lock, JSON.stringify({ ...(JSON.parse(held) as object), token: "another" }));
        throw new Error("input/output error");
      };
    });
    await assert.rejects(appendTestRecord(ledger, record("r-1", 1)));
    ledgerFs.open = realOpen;
    assert.ok(readFileSync(join(dir, "decisions.jsonl"), "utf8").includes("tool.r-1"));
    assert.equal(ledger.unsettled, true);
    writeFileSync(lock, held);
    ledger.close();
  });

  it("does not cut what another owner of the ledger wrote", async () => {
    const { dir, ledger } = open();
    await appendTestRecord(ledger, record("r-0", 0));
    const text = readFileSync(join(dir, "decisions.jsonl"), "utf8");
    failNext("decisions.jsonl", (fh) => {
      fh.sync = async () => {
        // More stands there now than this ledger wrote.
        const other = await realOpen(join(dir, "decisions.jsonl"), "a");
        await other.write(text);
        await other.close();
        throw new Error("input/output error");
      };
    });
    await assert.rejects(appendTestRecord(ledger, record("r-1", 1)));
    ledgerFs.open = realOpen;
    assert.ok(readFileSync(join(dir, "decisions.jsonl"), "utf8").endsWith(text));
    assert.equal(ledger.unsettled, true);
    ledger.close();
  });

  it("stays in its piece when the manifest that closes it cannot be written", async () => {
    const { dir, ledger } = open(undefined, 2);
    const manifest = join(dir, "ledger-manifest.json");
    try {
      await appendTestRecord(ledger, record("r-0", 0));
      mkdirSync(manifest);
      // The row is safe. What fails is the close that comes after it, and no row goes into the full piece.
      await appendTestRecord(ledger, record("r-1", 1));
      const { newer } = (await ledger.page({ limit: 5 }))!;
      await assert.rejects(appendTestRecord(ledger, record("r-2", 2)));
      assert.deepEqual([ledger.counts()!.pieces, ledger.counts()!.decisions], [1, 2]);
      rmdirSync(manifest);
      await appendTestRecord(ledger, record("r-2", 2));
      await appendTestRecord(ledger, record("r-3", 3));
      const since = (await ledger.page({ limit: 5, after: newer! }))!;
      assert.deepEqual([since.gap, since.decisions.map((d) => d.claims.ref)], [undefined, ["r-2", "r-3"]]);
      assert.equal(ledger.counts()!.pieces, 3);
    } finally {
      ledger.close();
    }
    const again = open(dir, 2).ledger;
    try {
      assert.equal(again.counts()!.decisions, 4);
    } finally {
      again.close();
    }
  });
});
