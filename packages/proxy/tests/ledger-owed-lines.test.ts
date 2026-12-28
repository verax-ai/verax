// What the ledger writes after a row that is safe: the row's line in the copy,
// the heartbeat, its index line, the close of a full piece. A disk that refuses
// one of them does not unsay the row, so an append that fails for it would tell
// its caller that nothing was recorded. An allow stood without an effect then,
// and `verify` named it for good. The row of a call that ran is owed the same
// way: the tool cannot be made not to have run.
import assert from "node:assert/strict";
import fs, { appendFileSync, existsSync, mkdtempSync, readFileSync, renameSync, truncateSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";

import { approvePending } from "../src/approvals.ts";
import { copyRel, LEGACY_PIECE_ID, readLedgerManifest } from "../src/ledger-manifest.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { LedgerEffect } from "../src/types.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const realOpen = ledgerFs.open;
const realAtomic = ledgerFs.writeFileAtomic;
type Handle = Awaited<ReturnType<typeof realOpen>>;
const eio = () => Object.assign(new Error("EIO: i/o error"), { code: "EIO" });

/** Writes to a file whose path ends like this fail, `times` times: when it is opened, or as `spoil` says. */
function failing(path: RegExp, times = Infinity, spoil?: (fh: Handle) => void): { met: number } {
  const fault = { met: 0 };
  const meets = (file: string): boolean => {
    if (!path.test(file.replaceAll("\\", "/")) || fault.met >= times) return false;
    fault.met += 1;
    return true;
  };
  ledgerFs.open = (async (file: string, flags: string) => {
    const met = flags === "a" && meets(file);
    if (met && !spoil) throw eio();
    const fh = await realOpen(file, flags);
    if (met) spoil!(fh);
    return fh;
  }) as typeof realOpen;
  ledgerFs.writeFileAtomic = (file, text) => {
    if (meets(file)) throw eio();
    realAtomic(file, text);
  };
  return fault;
}

function healed(): void {
  ledgerFs.open = realOpen;
  ledgerFs.writeFileAtomic = realAtomic;
}
afterEach(healed);

const POLICY = loadPolicy({
  version: 1,
  default: "deny",
  rules: [
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads are allowed." },
    {
      id: "pay",
      tool: "spend",
      requires: ["verax:read"],
      mode: "approve",
      text: "A payment waits for the operator.",
      spend: { currency: "TRY", maxAmountMinor: 5_000, payees: ["shop"], dailyMaxMinor: 6_000 },
    },
  ],
});
const PAYMENT = { amountMinor: 1_000, currency: "TRY", payee: "shop", reference: "r", _ref: "pay" };

function world(pieceMaxRows = 100, inner?: () => unknown, pieceMaxBytes?: number, dir = mkdtempSync(join(tmpdir(), "verax-owed-"))) {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows, ...(pieceMaxBytes === undefined ? {} : { pieceMaxBytes }) });
  let at = 1_700_000_000_000;
  let nonce = 0;
  const ran: unknown[] = [];
  const now = () => (at += 1);
  const proxy = createProxy({
    policy: POLICY,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now,
    nonce: () => `n-${(nonce += 1)}`,
    inner: async (call) => {
      ran.push(call.arguments.id);
      await inner?.();
      return { content: [{ type: "text", text: "done" }], isError: false };
    },
  });
  const call = async (name: string, args: Record<string, unknown>): Promise<string> => {
    const { content } = await proxy.call({ name, arguments: args }, { brain: "owner", scopes: new Set(["verax:read"]) });
    return content.map((part) => ("text" in part ? part.text : part.type)).join();
  };
  const rows = (file: string) => readFileSync(join(dir, file), "utf8");
  return {
    dir,
    ledger,
    ran,
    rows,
    call,
    get: (ref: string) => call("memory.get", { id: ref, _ref: ref }),
    approve: (ref: string) =>
      approvePending({
        ledger,
        now,
        nonce: () => `allow-${ref}`,
        ref,
        approverId: "op",
        via: "cli",
        policyHash: POLICY.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      }),
    effectOf: async (ref: string) => (await ledger.effects()).filter((e: LedgerEffect) => e.row.ref === ref).map((e) => e.row.effectClass),
    /** Every allow has its row, and the copy says what the ledger says. */
    async sound(): Promise<void> {
      healed();
      await ledger.close();
      const { ok, problems } = await verifyLedger(dir, { boundaryAllowanceMs: 0 });
      assert.deepEqual([ok, problems], [true, []]);
      const pieces = readLedgerManifest(dir)?.pieces ?? [{ id: LEGACY_PIECE_ID, decisions: "decisions.jsonl", effects: "effects.jsonl" }];
      for (const piece of pieces) {
        assert.equal(rows(copyRel(piece.id, "decisions.jsonl")), rows(piece.decisions), `the copy of the decisions of ${piece.id}`);
        assert.equal(rows(copyRel(piece.id, "effects.jsonl")), rows(piece.effects), `the copy of the effects of ${piece.id}`);
      }
    },
  };
}

/** Right after the file is closed, another program does this to it. */
function thenBy(change: () => void): (fh: Handle) => void {
  return (fh) => {
    const close = fh.close.bind(fh);
    fh.close = async () => {
      await close();
      change();
    };
  };
}

/** What `run` says on stderr. */
async function said(run: () => Promise<void>): Promise<string[]> {
  const lines: string[] = [];
  const write = process.stderr.write;
  process.stderr.write = ((text: string) => lines.push(String(text)) > 0) as typeof process.stderr.write;
  try {
    await run();
  } finally {
    process.stderr.write = write;
  }
  return lines;
}

/** Half of the line reaches the file, and from then on nothing can be cut in it. */
function half(fh: Handle): void {
  const write = fh.write.bind(fh) as (text: string) => Promise<unknown>;
  fh.write = (async (line: string) => {
    await write(line.slice(0, line.length / 2));
    const open = ledgerFs.open;
    ledgerFs.open = (async (file: string, flags: string) => {
      if (flags === "r+") throw eio();
      return open(file, flags);
    }) as typeof realOpen;
    throw eio();
  }) as unknown as Handle["write"];
}

const EFFECTS = /\/verax-owed-[^/]+\/effects\.jsonl$/;

const AFTER_THE_ROW = {
  "its line in the copy": /\/evidence-copy\/decisions\.jsonl$/,
  "the heartbeat": /\/heartbeat\.json$/,
  "its index line": /\/index\.jsonl$/,
};

describe("a disk that refuses what follows a row", () => {
  for (const [what, path] of Object.entries(AFTER_THE_ROW)) {
    it(`runs the call when ${what} is taken at the second try`, async () => {
      const w = world();
      await w.get("first");
      const fault = failing(path, 1);
      assert.equal(await w.get("second"), "done");
      assert.equal(fault.met, 1);
      assert.deepEqual(w.ran, ["first", "second"]);
      await w.sound();
    });

    it(`runs no tool while ${what} is refused, and the allow says so`, async () => {
      const w = world();
      await w.get("first");
      const fault = failing(path);
      await assert.rejects(w.get("second"), /EIO/);
      assert.ok(fault.met > 0);
      assert.deepEqual(await w.effectOf("second"), ["memory.get:halted"]);
      // The next one is refused before anything of it is written.
      const before = [w.rows("decisions.jsonl"), w.rows("inputs.jsonl")];
      await assert.rejects(w.get("third"), /EIO/);
      assert.deepEqual([w.rows("decisions.jsonl"), w.rows("inputs.jsonl")], before);
      assert.deepEqual(w.ran, ["first"]);
      healed();
      assert.equal(await w.get("second"), "denied:not-run-halted:second");
      assert.equal(await w.get("third"), "done");
      await w.sound();
    });

    it(`keeps a halt and its end whole when ${what} is refused once`, async () => {
      const w = world();
      await w.get("first");
      const line = (action: string) => `${JSON.stringify({ action, atMs: 1_700_000_000_000, by: "op", via: "cli" })}\n`;
      writeFileSync(join(w.dir, "halt-history.jsonl"), line("halt") + line("resume"));
      const fault = failing(path, 1);
      assert.equal(await w.get("second"), "done");
      assert.equal(fault.met, 1);
      await w.sound();
    });

    it(`approves a payment once and for all when ${what} is refused`, async () => {
      const w = world();
      assert.equal(await w.call("spend", PAYMENT), "deferred:approval-required:pay");
      const fault = failing(path);
      assert.deepEqual(await w.approve("pay"), { ok: true, allowRef: "allow-pay" });
      assert.ok(fault.met > 0);
      healed();
      assert.equal(await w.call("spend", PAYMENT), "allowed:allow-pay");
      await w.sound();
    });
  }

  it("answers what the tool answered when the copy of its effect is refused", async () => {
    const w = world();
    const fault = failing(/\/evidence-copy\/effects\.jsonl$/);
    assert.equal(await w.get("first"), "done");
    assert.ok(fault.met > 0);
    await w.sound();
  });

  it("says that an effect repeats when the copy of the repeated line is refused, and copies it later", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    const [{ row }] = (await w.ledger.effects()) as [LedgerEffect];
    const fault = failing(/\/evidence-copy\/effects\.jsonl$/, 1);
    await assert.rejects(w.ledger.appendEffect(row), /duplicate-effect:first/);
    assert.equal(fault.met, 1);
    assert.equal(await w.get("second"), "done");
    assert.equal(w.rows("evidence-copy/effects.jsonl"), w.rows("effects.jsonl"));
    assert.equal(w.rows("effects.jsonl").split("\n").length, 4);
    await w.ledger.close();
  });

  for (const what of ["its line in the copy", "its index line"] as const) {
    const file = { "its line in the copy": "evidence-copy/decisions.jsonl", "its index line": "index.jsonl" }[what];
    /** The refs that whole lines of the file name. */
    const refs = (text: string): string[] =>
      text.trimEnd().split("\n").map((line) => JSON.parse(line) as { ref?: string; kind?: string; claims?: { ref: string } }).filter((row) => row.kind !== "effect").map((row) => row.claims?.ref ?? row.ref!);

    it(`adds the rest of ${what} when the disk took half of it, and has to cut nothing for that`, async () => {
      const w = world();
      await w.get("first");
      const fault = failing(AFTER_THE_ROW[what], 1, half);
      assert.equal(await w.get("second"), "done");
      assert.deepEqual([fault.met, w.ledger.unsettled, refs(w.rows(file))], [1, false, ["first", "second"]]);
      await w.sound();
    });

    it(`adds the rest of ${what} when only the count tells of a full disk`, async () => {
      const w = world();
      await w.get("first");
      const fault = failing(AFTER_THE_ROW[what], 1, (fh) => {
        const write = fh.write.bind(fh) as (part: Buffer) => Promise<unknown>;
        fh.write = (async (part: Buffer) => write(part.subarray(0, 10))) as unknown as Handle["write"];
      });
      assert.equal(await w.get("second"), "done");
      assert.deepEqual([fault.met, refs(w.rows(file))], [1, ["first", "second"]]);
      await w.sound();
    });

    it(`writes ${what} once when the disk took all of it and reported a fault`, async () => {
      const w = world();
      await w.get("first");
      const fault = failing(AFTER_THE_ROW[what], 1, (fh) => {
        const write = fh.write.bind(fh) as (line: Buffer) => Promise<unknown>;
        fh.write = (async (line: Buffer) => {
          await write(line);
          throw eio();
        }) as unknown as Handle["write"];
      });
      assert.equal(await w.get("second"), "done");
      assert.deepEqual([fault.met, refs(w.rows(file))], [1, ["first", "second"]]);
      await w.sound();
    });

    const line = (path: string) => readFileSync(path, "utf8").indexOf("\n") + 1;
    for (const [how, inTheLine, change] of [
      ["cut into the line before half of a new one", true, (path: string) => truncateSync(path, line(path) - 10)],
      ["took away with half of a line", true, unlinkSync],
      ["took away", false, unlinkSync],
      ["cut to an older state", false, (path: string) => truncateSync(path, line(path))],
      ["wrote a few bytes into", false, (path: string) => appendFileSync(path, "xx")],
    ] as const) {
      it(`adds nothing to the file of ${what} that another program ${how}, and the next start completes it`, async () => {
        const w = world();
        const path = join(w.dir, file);
        await w.get("first");
        if (inTheLine) {
          failing(AFTER_THE_ROW[what], 1, (fh) => {
            half(fh);
            thenBy(() => change(path))(fh);
          });
        }
        let left = "";
        const lines = await said(async () => {
          assert.equal(await w.get("second"), "done");
          if (!inTheLine) change(path);
          left = existsSync(path) ? w.rows(file) : "";
          assert.equal(await w.get("third"), "done");
          assert.equal(await w.get("fourth"), "done");
        });
        assert.equal(w.rows(file), left);
        assert.deepEqual(lines.map((text) => text.includes("is not as it was left") && text.includes(file.split("/").at(-1)!)), [true], lines.join(""));
        healed();
        await w.ledger.close();
        await new FileLedger(w.dir, { recordSigner: RECORD_SIGNER }).close();
        assert.deepEqual(refs(w.rows(file)), ["first", "second", "third", "fourth"]);
        await w.sound();
      });
    }

    it(`tells at once that another program changed the file of ${what} while a line was added`, async () => {
      for (const change of [(path: string) => truncateSync(path, 8), (path: string) => renameSync(path, `${path}.away`)]) {
        const w = world();
        const path = join(w.dir, file);
        await w.get("first");
        failing(AFTER_THE_ROW[what], 1, (fh) => {
          const write = fh.write.bind(fh) as (row: Buffer) => Promise<unknown>;
          fh.write = (async (row: Buffer) => {
            change(path);
            return write(row);
          }) as unknown as Handle["write"];
        });
        const lines = await said(async () => assert.equal(await w.get("second"), "done"));
        assert.deepEqual(lines.map((text) => text.includes("is not as it was left") && text.includes(file.split("/").at(-1)!)), [true], lines.join(""));
        const left = existsSync(path) ? w.rows(file) : "";
        assert.deepEqual(await said(async () => assert.equal(await w.get("third"), "done")), []);
        assert.equal(existsSync(path) ? w.rows(file) : "", left);
        await w.ledger.close();
      }
    });

    it(`goes on with the file of ${what} after a restart`, async () => {
      const before = world();
      await before.get("first");
      await before.ledger.close();
      const w = world(100, undefined, undefined, before.dir);
      assert.deepEqual(await said(async () => assert.equal(await w.get("second"), "done")), []);
      assert.deepEqual(refs(w.rows(file)), ["first", "second"]);
      await w.sound();
    });

    it(`does not write ${what} twice when another program put a longer file in its place`, async () => {
      const w = world();
      const path = join(w.dir, file);
      await w.get("first");
      failing(AFTER_THE_ROW[what], 1, (fh) => {
        const write = fh.write.bind(fh) as (row: Buffer) => Promise<unknown>;
        fh.write = (async (row: Buffer) => {
          await write(row);
          throw eio();
        }) as unknown as Handle["write"];
        thenBy(() => appendFileSync(path, '{"ref":"other"}\n'))(fh);
      });
      await said(async () => assert.equal(await w.get("second"), "done"));
      assert.deepEqual(refs(w.rows(file)), ["first", "second", "other"]);
      await w.ledger.close();
    });
  }

  for (const file of ["decisions.jsonl", "effects.jsonl"]) {
    const lines = (text: string): string[] => text.split("\n").slice(0, -1).map((line) => `${line}\n`);
    for (const [how, change, lacked, torn] of [
      ["lacks a line in its middle", (text: string) => lines(text).filter((_, at) => at !== 1).join(""), 1, ""],
      ["lacks its first line and its last", (text: string) => lines(text).slice(1, -1).join(""), 2, ""],
      // The next line went right behind what the disk took of the one before.
      ["has half of a line before the next one", (text: string) => text.replace(/(?<=\n.{40}).*\n/, ""), 2, "one"],
      ["has a line that is no row between two", (text: string) => text.replace("\n", "\n\0\0\0\n").replace(/[^\n]*\n$/, ""), 1, "\0\0\0"],
    ] as const) {
      it(`makes up what the copy of ${file} lacks at a start when it ${how}`, async () => {
        // The piece closes behind a decision, and the effect of that one goes into the next.
        const full = file === "effects.jsonl" ? 4 : 3;
        for (const max of [100, full]) {
          const before = world(max);
          for (const ref of ["first", "second", "third", "fourth"].slice(0, max === full ? full : 3)) await before.get(ref);
          await before.ledger.close();
          const copy = `evidence-copy/${file}`;
          const [whole, left] = [before.rows(copy), change(before.rows(copy))];
          assert.equal(lines(whole).length, 3);
          assert.ok(left.length < whole.length);
          writeFileSync(join(before.dir, copy), left);
          let w!: ReturnType<typeof world>;
          const told = await said(async () => {
            w = world(max, undefined, undefined, before.dir);
            assert.equal(await w.get("fifth"), "done");
          });
          assert.ok(told.at(-1)!.endsWith(`${file} lacked ${lacked} line(s) of ${file}; they were added\n`), told.join(""));
          assert.equal(told.length, torn === "" ? 1 : 2, told.join(""));
          assert.equal(existsSync(join(before.dir, `${copy}.torn`)), torn !== "");
          if (torn !== "") assert.equal(w.rows(`${copy}.torn`), `${torn === "one" ? lines(left)[1]!.trimEnd() : torn}\n`);
          assert.ok(w.rows(copy).startsWith(whole));
          await w.sound();
        }
      });
    }

    for (const [how, change] of [
      ["has a letter changed", (text: string) => text.replace("first", "First")],
      ["lacks a line and has a letter changed", (text: string) => lines(text).slice(1).join("").replace("third", "Third")],
      ["lacks a line and has another twice", (text: string) => lines(text).slice(1, 2).join("").repeat(2)],
      ["has a line more", (text: string) => `${text}{"ref":"more"}\n`],
      ["has its lines in another order", (text: string) => lines(text).reverse().join("")],
    ] as const) {
      it(`adds nothing to the copy of ${file} that ${how} at a start, and says so`, async () => {
        const before = world();
        for (const ref of ["first", "second", "third"]) await before.get(ref);
        await before.ledger.close();
        const copy = `evidence-copy/${file}`;
        const left = change(before.rows(copy));
        assert.notEqual(left, before.rows(copy));
        writeFileSync(join(before.dir, copy), left);
        let w!: ReturnType<typeof world>;
        const told = await said(async () => {
          w = world(100, undefined, undefined, before.dir);
          assert.equal(await w.get("fourth"), "done");
        });
        assert.equal(w.rows(copy), left);
        assert.deepEqual(told.map((text) => text.includes(`is not a copy of ${file}`) && text.includes("evidence-copy")), [true], told.join(""));
        assert.equal(lines(w.rows(file)).length, 4);
        await w.ledger.close();
        // Without that copy the next start makes it again.
        unlinkSync(join(before.dir, copy));
        await said(async () => {
          w = world(100, undefined, undefined, before.dir);
          assert.equal(await w.get("fifth"), "done");
        });
        await w.sound();
      });
    }
  }

  it("compares a long copy to its end", async () => {
    const before = world();
    let n = 0;
    do await before.get(`row-${(n += 1)}`);
    while (before.rows("decisions.jsonl").length < 70_000);
    await before.ledger.close();
    const copy = join(before.dir, "evidence-copy/decisions.jsonl");
    const whole = readFileSync(copy, "utf8");
    const at = whole.lastIndexOf("row-");
    assert.ok(at > 65_536, `${at}`);
    for (const [text, told] of [[whole, 0], [`${whole.slice(0, at)}R${whole.slice(at + 1)}`, 1]] as const) {
      writeFileSync(copy, text);
      const lines = await said(async () => world(1_000, undefined, undefined, before.dir).ledger.close());
      assert.equal(lines.filter((line) => line.includes("is not a copy of decisions.jsonl")).length, told, lines.join(""));
    }
  });

  /** While the ledger opens, `step` fails `times` times on the first piece's copy of the decisions. Tells how many files stay open. */
  function whileItsCopy(step: "statSync" | "openSync" | "readSync" | "renameSync", code: string, times: number, open: () => void): number {
    const real = { statSync: fs.statSync, openSync: fs.openSync, readSync: fs.readSync, closeSync: fs.closeSync, renameSync: fs.renameSync };
    const held = new Map<number, string>();
    const meets = (at: string, path = ""): void => {
      if (at !== step || !/evidence-copy.decisions\.jsonl$/.test(path) || times <= 0) return;
      times -= 1;
      throw Object.assign(new Error(`${code}: ${at}`), { code });
    };
    Object.assign(fs, {
      statSync: (path: string, how?: fs.StatSyncOptions) => {
        meets("statSync", path);
        return real.statSync(path, how);
      },
    });
    fs.renameSync = (from, to) => {
      meets("renameSync", String(to));
      real.renameSync(from, to);
    };
    fs.openSync = ((path: string, flags: string, mode?: number) => {
      if (flags !== "r") return real.openSync(path, flags, mode);
      meets("openSync", path);
      const fd = real.openSync(path, flags, mode);
      held.set(fd, path);
      return fd;
    }) as typeof fs.openSync;
    fs.readSync = ((fd: number, ...rest: [Buffer, number, number, number]) => {
      meets("readSync", held.get(fd));
      return real.readSync(fd, ...rest);
    }) as typeof fs.readSync;
    fs.closeSync = (fd) => {
      held.delete(fd);
      real.closeSync(fd);
    };
    syncBuiltinESMExports();
    try {
      open();
    } finally {
      Object.assign(fs, real);
      syncBuiltinESMExports();
    }
    return held.size;
  }

  for (const [step, code, times] of [["statSync", "EACCES", Infinity], ["openSync", "EIO", Infinity], ["readSync", "EIO", Infinity], ["openSync", "EBUSY", 3]] as const) {
    it(`opens when its copy answers ${step} with ${code} ${times === Infinity ? "for good, adds nothing to it and says so" : `${times} times, and waits for it`}`, async () => {
      const before = world();
      for (const ref of ["first", "second"]) await before.get(ref);
      await before.ledger.close();
      const copy = "evidence-copy/decisions.jsonl";
      const had = before.rows(copy);
      let w!: ReturnType<typeof world>;
      const lines = await said(async () => {
        assert.equal(whileItsCopy(step, code, times, () => (w = world(100, undefined, undefined, before.dir))), 0, "a file stays open");
        assert.equal(await w.get("third"), "done");
        await w.ledger.close();
      });
      const told = `decisions.jsonl could not be compared with decisions.jsonl (${code}); it gets no more lines until the next start\n`;
      assert.deepEqual(lines.map((line) => line.endsWith(told)), times === Infinity ? [true] : [], lines.join(""));
      assert.equal(w.rows(copy) === had, times === Infinity);
      await said(async () => {
        w = world(100, undefined, undefined, before.dir);
        assert.equal(await w.get("fourth"), "done");
      });
      await w.sound();
    });
  }

  it("opens when a copy that lacks a line cannot be read, and makes up what it lacks once it can", async () => {
    const before = world();
    for (const ref of ["first", "second"]) await before.get(ref);
    await before.ledger.close();
    const copy = "evidence-copy/decisions.jsonl";
    const left = before.rows(copy).slice(0, before.rows(copy).trimEnd().lastIndexOf("\n") + 1);
    writeFileSync(join(before.dir, copy), left);
    let w!: ReturnType<typeof world>;
    const lines = await said(async () => {
      assert.equal(whileItsCopy("readSync", "EIO", Infinity, () => (w = world(100, undefined, undefined, before.dir))), 0, "a file stays open");
      assert.equal(await w.get("third"), "done");
      await w.ledger.close();
    });
    assert.deepEqual(lines.map((line) => /decisions\.jsonl is not a copy of decisions\.jsonl; /.test(line)), [true], lines.join(""));
    assert.equal(w.rows(copy), left);
    await said(async () => {
      w = world(100, undefined, undefined, before.dir);
      assert.equal(await w.get("fourth"), "done");
    });
    await w.sound();
  });

  it("opens when the copy of a closed piece lacks a line and cannot be written, and makes it up once it can", async () => {
    const before = world(2);
    for (const ref of ["first", "second", "third"]) await before.get(ref);
    await before.ledger.close();
    const old = readLedgerManifest(before.dir)!.pieces.find((piece) => piece.closed)!;
    const copy = copyRel(old.id, "decisions.jsonl");
    const left = before.rows(copy).slice(0, before.rows(copy).indexOf("\n") + 1);
    writeFileSync(join(before.dir, copy), left);
    let w!: ReturnType<typeof world>;
    const lines = await said(async () => {
      assert.equal(whileItsCopy("renameSync", "EIO", Infinity, () => (w = world(2, undefined, undefined, before.dir))), 0, "a file stays open");
      assert.equal(await w.get("fourth"), "done");
      await w.ledger.close();
    });
    assert.deepEqual(lines.map((line) => /^verax-ledger: copy not completed .*evidence-copy.decisions\.jsonl: EIO\n$/.test(line)), [true], lines.join(""));
    assert.equal(w.rows(copy), left);
    await said(async () => {
      w = world(2, undefined, undefined, before.dir);
      assert.equal(await w.get("fifth"), "done");
    });
    await w.sound();
  });

  it("opens when the copy of a closed piece lacks a line and cannot be read, and names it", async () => {
    const before = world(2);
    for (const ref of ["first", "second", "third"]) await before.get(ref);
    await before.ledger.close();
    const copy = "evidence-copy/decisions.jsonl";
    const left = before.rows(copy).slice(0, before.rows(copy).indexOf("\n") + 1);
    writeFileSync(join(before.dir, copy), left);
    const lines = await said(async () => {
      assert.equal(whileItsCopy("readSync", "EIO", Infinity, () => void world(2, undefined, undefined, before.dir).ledger.close()), 0, "a file stays open");
    });
    assert.deepEqual(lines.map((line) => /^verax-ledger: copy not completed .*evidence-copy.decisions\.jsonl: EIO\n$/.test(line)), [true], lines.join(""));
    assert.equal(before.rows(copy), left);
  });

  for (const [when, max, at, how, garbage] of [
    ["an old copy is read", 2, /evidence-copy.decisions\.jsonl$/, "r", ""],
    ["an old copy cannot be written", 2, /evidence-copy.decisions\.jsonl\..+\.tmp$/, "w", ""],
    ["lines that are no rows are put aside", 100, /evidence-copy.decisions\.jsonl\.torn$/, "", "no row\n"],
  ] as const) {
    it(`does not open when the lock becomes another's while ${when}, and leaves the copy as it is`, async () => {
      const before = world(max);
      for (const ref of ["first", "second", "third"]) await before.get(ref);
      await before.ledger.close();
      const copy = "evidence-copy/decisions.jsonl";
      const left = before.rows(copy).slice(0, before.rows(copy).indexOf("\n") + 1) + garbage;
      writeFileSync(join(before.dir, copy), left);
      const lock = join(before.dir, "ledger.lock");
      const { openSync } = fs;
      fs.openSync = ((path: string, flags: string, mode?: number) => {
        if (at.test(path) && (how === "" || flags === how)) {
          writeFileSync(lock, JSON.stringify({ ...(JSON.parse(readFileSync(lock, "utf8")) as object), token: "another" }));
          if (how === "w") throw eio();
        }
        return openSync(path, flags, mode);
      }) as typeof fs.openSync;
      syncBuiltinESMExports();
      try {
        await said(async () => assert.throws(() => world(max, undefined, undefined, before.dir), /lock/));
      } finally {
        fs.openSync = openSync;
        syncBuiltinESMExports();
      }
      assert.match(readFileSync(lock, "utf8"), /"token":"another"/);
      assert.equal(before.rows(copy), left);
    });
  }

  it("adds nothing to the copy of decisions that could not be read at the start, and makes up what it lacks once they can", async () => {
    const before = world();
    for (const ref of ["first", "second", "third"]) await before.get(ref);
    await before.ledger.close();
    const [file, copy] = ["decisions.jsonl", "evidence-copy/decisions.jsonl"];
    const whole = before.rows(file);
    // The copy is a line behind, and a line of the file cannot be read.
    writeFileSync(join(before.dir, copy), whole.slice(0, whole.trimEnd().lastIndexOf("\n") + 1));
    writeFileSync(join(before.dir, file), whole.replace("{", "<"));
    const left = before.rows(copy);
    let w!: ReturnType<typeof world>;
    const told = await said(async () => {
      w = world(100, undefined, undefined, before.dir);
      await w.ledger.close();
    });
    assert.equal(w.rows(copy), left);
    assert.equal(told.filter((text) => text.includes(`is not a copy of ${file}`)).length, 1, told.join(""));
    writeFileSync(join(before.dir, file), whole);
    await said(async () => {
      w = world(100, undefined, undefined, before.dir);
      assert.equal(await w.get("fourth"), "done");
    });
    await w.sound();
  });

  it("keeps each row's copy in the piece the row is in when a full piece closes late", async () => {
    const w = world(2);
    assert.equal(await w.get("first"), "done");
    // The next row fills the piece. It is closed once its files are synced, and they are opened for that.
    ledgerFs.open = (async (file: string, flags: string) => {
      if (flags === "r+") throw eio();
      return realOpen(file, flags);
    }) as typeof realOpen;
    await assert.rejects(w.get("second"), /EIO/);
    assert.deepEqual(await w.effectOf("second"), ["memory.get:halted"]);
    assert.equal(w.ledger.counts()!.pieces, 1);
    healed();
    assert.equal(await w.get("third"), "done");
    assert.equal(w.ledger.counts()!.pieces, 2);
    await w.sound();
  });
});

describe("a full piece that closes late", () => {
  /** The next row fills the piece, and what a close needs is refused until `healed`. */
  async function full() {
    const w = world(2);
    assert.equal(await w.get("first"), "done");
    ledgerFs.open = (async (file: string, flags: string) => {
      if (flags === "r+") throw eio();
      return realOpen(file, flags);
    }) as typeof realOpen;
    return w;
  }

  it("gets the rest of a line that its copy has half of", async () => {
    const w = await full();
    const refused = ledgerFs.open;
    // The row of the call that was not let through lands in the full piece, and that one closes behind the copy of the row.
    ledgerFs.open = (async (file: string, flags: string) => {
      const fh = await refused(file, flags);
      if (flags === "a" && EFFECTS.test(file.replaceAll("\\", "/"))) {
        healed();
        failing(/\/evidence-copy\/effects\.jsonl$/, 1, half);
      }
      return fh;
    }) as typeof realOpen;
    await assert.rejects(w.get("second"), /EIO/);
    assert.equal(w.ledger.counts()!.pieces, 1);
    healed();
    assert.equal(await w.get("third"), "done");
    assert.equal(w.ledger.counts()!.pieces, 2);
    await w.sound();
  });

  it("closes, and the next calls run, when somebody takes the copies away while it does", async () => {
    const { dir, get, ledger } = world(2);
    let taken = 0;
    ledgerFs.open = (async (file: string, flags: string) => {
      // The last file that is synced before the copies are.
      if (flags === "r+" && file.endsWith("inputs.jsonl") && taken++ === 0) fs.rmSync(join(dir, "evidence-copy"), { recursive: true });
      return realOpen(file, flags);
    }) as typeof realOpen;
    for (const ref of ["one", "two", "three", "four", "five"]) assert.equal(await get(ref), "done", ref);
    healed();
    await ledger.close();
    assert.ok(taken > 0);
    assert.deepEqual((await verifyLedger(dir, { boundaryAllowanceMs: 0 })).problems, []);
    assert.equal(readLedgerManifest(dir)?.pieces.length, 3);
  });

  it("stays open while half a row stands in one of its files", async () => {
    const w = await full();
    const refused = ledgerFs.open;
    ledgerFs.open = (async (file: string, flags: string) => {
      const fh = await refused(file, flags);
      if (flags === "a" && EFFECTS.test(file.replaceAll("\\", "/"))) half(fh);
      return fh;
    }) as typeof realOpen;
    await assert.rejects(w.get("second"));
    assert.equal(w.ledger.unsettled, true);
    healed();
    await w.ledger.close();
    assert.equal(readLedgerManifest(w.dir), null);
    assert.ok(!w.rows("effects.jsonl").endsWith("\n"));
  });
});

describe("a full piece whose size cannot be read", () => {
  it("closes before the next decision, at whichever look the size is not told", async () => {
    /** Makes three calls. At the second, the `at`-th look at the open file of the decisions fails. */
    const pieces = async (at: number): Promise<[pieces: number, looks: number]> => {
      const w = world(100, undefined, 1);
      await w.get("first");
      const open = fs as { statSync: unknown };
      const real = fs.statSync;
      let looks = 0;
      open.statSync = (path: unknown, ...rest: unknown[]) => {
        if (String(path).endsWith("decisions.jsonl") && looks++ === at) throw Object.assign(new Error("EIO: i/o error, stat"), { code: "EIO" });
        return (real as (...args: unknown[]) => unknown)(path, ...rest);
      };
      syncBuiltinESMExports();
      try {
        await w.get("second").catch(() => undefined);
      } finally {
        open.statSync = real;
        syncBuiltinESMExports();
      }
      assert.equal(await w.get("third"), "done", `look ${at}`);
      const { decisions, pieces: count } = w.ledger.counts()!;
      await w.sound();
      return [count - decisions, looks];
    };
    const [whole, looks] = await pieces(-1);
    assert.ok(looks > 1, `${looks}`);
    for (let at = 0; at < looks; at += 1) assert.equal((await pieces(at))[0], whole, `look ${at}`);
  });
});

describe("a disk that refuses the name of a new manifest", () => {
  it("gets no row for the new piece until it has taken it", async () => {
    let end = (): void => undefined;
    const held = new Promise<void>((done) => (end = done));
    const w = world(2, () => (w.ran.length === 1 ? held : undefined));
    const first = w.get("first");
    while (w.ran.length === 0) await new Promise((go) => setImmediate(go));
    const { openSync } = fs;
    const refusing = (path: unknown, ...rest: unknown[]): unknown => {
      if (path === w.dir && existsSync(join(w.dir, "ledger-manifest.json"))) throw eio();
      return (openSync as (...args: unknown[]) => unknown)(path, ...rest);
    };
    Object.assign(fs, { openSync: refusing });
    syncBuiltinESMExports();
    try {
      // The row of the second decision fills the piece.
      await assert.rejects(w.get("second"), /EIO/);
      const { pieces } = readLedgerManifest(w.dir)!;
      assert.equal(pieces.length, 2);
      end();
      assert.equal(await first, "effect-unrecorded:first");
      assert.equal(w.rows(pieces[1]!.effects), "");
    } finally {
      Object.assign(fs, { openSync });
      syncBuiltinESMExports();
    }
    assert.equal(await w.get("third"), "done");
    assert.deepEqual([await w.effectOf("first"), await w.effectOf("second"), w.ran], [["memory.get"], ["memory.get:halted"], ["first", "third"]]);
    await w.sound();
  });

  it("is asked for it again by the next ledger, before that one takes a call", async () => {
    const { dir, ledger, get } = world(1);
    assert.equal(await get("first"), "done");
    await ledger.close();
    const { openSync } = fs;
    let synced = 0;
    Object.assign(fs, { openSync: (path: unknown, ...rest: unknown[]) => ((synced += Number(path === dir)), (openSync as (...args: unknown[]) => unknown)(path, ...rest)) });
    syncBuiltinESMExports();
    let next: ReturnType<typeof world>;
    try {
      next = world(1, undefined, undefined, dir);
    } finally {
      Object.assign(fs, { openSync });
      syncBuiltinESMExports();
    }
    assert.ok(synced > 0);
    assert.equal(await next.get("second"), "done");
    await next.sound();
  });
});

describe("a disk that refuses the row of a call that ran", () => {
  it("has the row before anything else is recorded, and runs no other tool until then", async () => {
    const w = world();
    await w.get("first");
    const fault = failing(EFFECTS);
    assert.equal(await w.get("second"), "effect-unrecorded:second");
    const before = [w.rows("decisions.jsonl"), w.rows("inputs.jsonl")];
    await assert.rejects(w.get("third"), /EIO/);
    assert.ok(fault.met > 1);
    assert.deepEqual([w.rows("decisions.jsonl"), w.rows("inputs.jsonl")], before);
    assert.deepEqual([w.ran, await w.effectOf("second")], [["first", "second"], []]);
    healed();
    assert.equal(await w.get("third"), "done");
    assert.deepEqual((await w.ledger.effects()).map((e) => e.row.ref), ["first", "second", "third"]);
    // It is on record by now, so the caller hears of it and the tool does not run again.
    assert.equal(await w.get("second"), "allowed:second");
    assert.deepEqual(w.ran, ["first", "second", "third"]);
    await w.sound();
  });

  it("names the calls whose row the ledger could not write to its end, and lets the lock go", async () => {
    const w = world();
    await w.get("first");
    failing(EFFECTS);
    assert.equal(await w.get("second"), "effect-unrecorded:second");
    const said: string[] = [];
    const write = process.stderr.write;
    process.stderr.write = ((text: string) => said.push(text) > 0) as typeof process.stderr.write;
    try {
      await w.ledger.close();
    } finally {
      process.stderr.write = write;
      healed();
    }
    assert.deepEqual(said, ["verax-ledger: closed without the effect row of 1 call(s), which could not be written (EIO): second\n"]);
    assert.equal(existsSync(join(w.dir, "ledger.lock")), false);
  });

  it("has the row when the ledger closes", async () => {
    const w = world();
    const fault = failing(EFFECTS);
    assert.equal(await w.get("first"), "effect-unrecorded:first");
    assert.equal(fault.met, 1, "a fault of the disk is no file in use, and is not waited for");
    await w.sound();
  });

  it("holds up no other answer with a row that is owed", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    failing(EFFECTS, 1);
    assert.equal(await w.get("second"), "effect-unrecorded:second");
    assert.equal(await w.get("second"), "allowed:second");
    failing(EFFECTS);
    assert.equal(await w.get("third"), "effect-unrecorded:third");
    assert.deepEqual([await w.get("first"), await w.get("second")], ["allowed:first", "allowed:second"]);
    await assert.rejects(w.get("third"), /EIO/);
    assert.deepEqual(w.ran, ["first", "second", "third"]);
    await w.sound();
  });

  it("takes half of the row out again, and has it whole later", async () => {
    const w = world();
    const fault = failing(EFFECTS, 1, (fh) => {
      const write = fh.write.bind(fh) as (text: string) => Promise<unknown>;
      fh.write = (async (line: string) => write(line.slice(0, line.length / 2))) as unknown as Handle["write"];
    });
    assert.equal(await w.get("first"), "effect-unrecorded:first");
    assert.deepEqual([fault.met, w.rows("effects.jsonl")], [1, ""]);
    assert.equal(await w.get("second"), "done");
    assert.deepEqual((await w.ledger.effects()).map((e) => e.row.ref), ["first", "second"]);
    await w.sound();
  });

  it("has the row of a call whose tool threw", async () => {
    const w = world(100, () => {
      throw new Error("the tool gave up");
    });
    failing(EFFECTS);
    await assert.rejects(w.get("first"), /EIO/);
    healed();
    await assert.rejects(w.get("second"), /the tool gave up/);
    assert.deepEqual([await w.effectOf("first"), await w.effectOf("second")], [["memory.get:threw"], ["memory.get:threw"]]);
    await w.sound();
  });

  it("has the row that says a call did not run", async () => {
    const w = world();
    await w.get("first");
    failing(/\/(evidence-copy\/decisions|effects)\.jsonl$/);
    await assert.rejects(w.get("second"), /EIO/);
    assert.deepEqual(await w.effectOf("second"), []);
    healed();
    assert.equal(await w.get("third"), "done");
    assert.deepEqual([w.ran, await w.effectOf("second")], [["first", "third"], ["memory.get:halted"]]);
    await w.sound();
  });

  it("has the row of a payment that was approved", async () => {
    const w = world();
    assert.equal(await w.call("spend", PAYMENT), "deferred:approval-required:pay");
    failing(EFFECTS);
    await assert.rejects(w.approve("pay"), /EIO/);
    healed();
    assert.equal(await w.call("spend", PAYMENT), "allowed:allow-pay");
    assert.deepEqual(await w.effectOf("allow-pay"), ["spend"]);
    await w.sound();
  });

  it("does not ask for an approved payment to be authorized again while its row is owed", async () => {
    const w = world();
    assert.equal(await w.call("spend", PAYMENT), "deferred:approval-required:pay");
    const fault = failing(EFFECTS, 2);
    await assert.rejects(w.approve("pay"), /EIO/);
    // Nothing else is wrong with the disk: the answer that the row is missing could be recorded.
    await assert.rejects(w.call("spend", PAYMENT), /EIO/);
    assert.equal(fault.met, 2);
    assert.equal(await w.call("spend", PAYMENT), "allowed:allow-pay");
    assert.deepEqual((await w.ledger.decisions()).map((d) => d.claims.reasonCode), ["approval-required", "approved-by-operator"]);
    await w.sound();
  });

  it("approves a payment once when the operator approves it again", async () => {
    const w = world();
    assert.equal(await w.call("spend", PAYMENT), "deferred:approval-required:pay");
    failing(EFFECTS);
    await assert.rejects(w.approve("pay"), /EIO/);
    assert.equal((await w.approve("pay")).ok, false);
    healed();
    assert.equal((await w.approve("pay")).ok, false);
    assert.equal(await w.call("spend", PAYMENT), "allowed:allow-pay");
    assert.deepEqual(await w.effectOf("allow-pay"), ["spend"]);
    await w.sound();
  });

  it("knows an effect that repeats while the first row is owed", async () => {
    const w = world();
    const effect = (ref: string) => ({ ref, effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 1_700_000_000_500 });
    const fault = failing(EFFECTS, 1);
    await assert.rejects(w.ledger.appendEffect(effect("a")), /EIO/);
    await assert.rejects(w.ledger.appendEffect(effect("a")), /^Error: duplicate-effect:a$/);
    assert.equal(fault.met, 1);
    assert.deepEqual((await w.effectOf("a")).sort(), ["duplicate-effect", "memory.get"]);
    // It is on record now, and repeats all the same.
    await assert.rejects(w.ledger.appendEffect(effect("a")), /^Error: duplicate-effect:a$/);
    assert.deepEqual((await w.effectOf("a")).sort(), ["duplicate-effect", "duplicate-effect", "memory.get"]);
    await w.ledger.close();
  });

  it("stands in the copy where it stands in the ledger, also when the row of another call overtakes it", async () => {
    for (const pieceMaxRows of [100, 2, 1]) {
      let running = 0;
      let both!: () => void;
      const all = new Promise<void>((resolve) => (both = resolve));
      const w = world(pieceMaxRows, () => ((running += 1) === 2 ? both() : all));
      // Of the open piece, whichever that is by then.
      const fault = failing(/\/verax-owed-[^/]+\/(pieces\/[^/]+\/)?effects\.jsonl$/, 1);
      const answers = await Promise.all([w.get("first"), w.get("second")]);
      assert.equal(fault.met, 1);
      assert.equal(answers.filter((answer) => answer === "done").length, 1);
      await w.sound();
    }
  });

  it("has the row of a halt", async () => {
    const w = world();
    await w.get("first");
    const line = (action: string) => `${JSON.stringify({ action, atMs: 1_700_000_000_000, by: "op", via: "cli" })}\n`;
    writeFileSync(join(w.dir, "halt-history.jsonl"), line("halt") + line("resume"));
    const fault = failing(EFFECTS, 1);
    await w.get("second").catch(() => undefined);
    assert.equal(fault.met, 1);
    assert.equal(await w.get("third"), "done");
    await w.sound();
  });

  it("has the row that says an effect repeats", async () => {
    const w = world();
    assert.equal(await w.get("first"), "done");
    const [{ row }] = (await w.ledger.effects()) as [LedgerEffect];
    failing(EFFECTS, 1);
    await assert.rejects(w.ledger.appendEffect(row), /EIO/);
    assert.equal(await w.get("second"), "done");
    assert.deepEqual((await w.ledger.effects()).map((e) => e.row.effectClass), ["memory.get", "duplicate-effect", "memory.get"]);
    await w.ledger.close();
  });

  it("has the row and its copy in the full piece that waits for them, and not in the next", async () => {
    const w = world(2);
    assert.equal(await w.get("first"), "done");
    failing(EFFECTS);
    const refused = ledgerFs.open;
    // A full piece is closed once its files are synced, and they are opened for that.
    ledgerFs.open = (async (file: string, flags: string) => {
      if (flags === "r+") throw eio();
      return refused(file, flags);
    }) as typeof realOpen;
    await assert.rejects(w.get("second"), /EIO/);
    assert.equal(w.ledger.counts()!.pieces, 1);
    healed();
    assert.equal(await w.get("third"), "done");
    assert.deepEqual(
      readLedgerManifest(w.dir)!.pieces.map((piece) => w.rows(piece.effects).trimEnd().split("\n").map((text) => (JSON.parse(text) as LedgerEffect).row.ref)),
      [["first", "second"], ["third"]],
    );
    await w.sound();
  });
});
