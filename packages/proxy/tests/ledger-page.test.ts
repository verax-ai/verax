// The ledger read by place and by stamp, against a full read of the same files.
//
// Stamps are the clock's and need not grow with the file: two calls that end
// together are written in either order, and a clock can be set back. A reader
// that goes from page to page, or asks for a stretch of time, has to come to
// the same rows as one that reads everything and filters.

import { strict as assert } from "node:assert";
import { appendFileSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, before, describe, it } from "node:test";

import { FileLedger, ledgerFs } from "../src/ledger.ts";
import type { LedgerPage } from "../src/ledger-page.ts";
import { readLedgerManifest } from "../src/ledger-manifest.ts";
import type { DecisionClaims } from "../src/signing-profile.ts";
import type { LedgerEffect } from "../src/types.ts";
import { RECORD_SIGNER, appendTestRecord } from "./helpers.ts";

const BASE = 1_700_000_000_000;
const DAY = 86_400_000;

function record(ref: string, timestampMs: number): DecisionClaims {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: "00".repeat(32),
    policyHash: "00".repeat(32),
    inputsHash: "00".repeat(32),
    decision: "allow",
    reasonCode: "allow",
    ref,
    effectClass: "memory.get",
    effectHash: "11".repeat(32),
    timestampMs,
    nonce: `n-${ref}`,
  };
}

const effect = (ref: string, timestampMs: number) => ({ ref, effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs });
const refs = (rows: { claims: { ref: string | null } }[]) => rows.map((r) => r.claims.ref);
const ends = (rows: LedgerEffect[]) => rows.map((e) => `${e.row.ref}/${e.row.effectClass}/${e.row.timestampMs}`);

function fresh(pieceMaxRows = 10_000): { dir: string; ledger: FileLedger } {
  const dir = mkdtempSync(join(tmpdir(), "verax-page-"));
  return { dir, ledger: new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows }) };
}

/** Every page from the newest to the first, newest page first. */
async function pages(ledger: FileLedger, limit: number): Promise<LedgerPage[]> {
  const out = [(await ledger.page({ limit }))!];
  for (let older = out[0]!.older; older; older = out.at(-1)!.older) out.push((await ledger.page({ limit, before: older }))!);
  return out;
}

/** The same numbers every run. */
function dice(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (state * 1_103_515_245 + 12_345) % 2_147_483_648;
    return Math.floor((state / 2_147_483_648) * below);
  };
}

// The rows are written without fsync: these tests are about reading.
const realOpen = ledgerFs.open;
before(() => {
  ledgerFs.open = (async (path: string, flags: string) => {
    const fh = await open(path, flags);
    if (flags === "a") fh.sync = async () => undefined;
    return fh;
  }) as unknown as typeof open;
});
after(() => {
  ledgerFs.open = realOpen;
});

describe("the ledger a page at a time", () => {
  it("meets two calls that were written out of order once each, wherever the page ends", async () => {
    const { ledger } = fresh();
    try {
      await appendTestRecord(ledger, record("later", BASE + 105));
      await appendTestRecord(ledger, record("sooner", BASE + 100));
      for (let i = 0; i < 4; i += 1) await appendTestRecord(ledger, record(`r-${i}`, BASE + 200 + i));
      for (const limit of [1, 2, 3, 5, 6]) {
        const read = await pages(ledger, limit);
        assert.deepEqual(read.reverse().flatMap((p) => refs(p.decisions)), ["later", "sooner", "r-0", "r-1", "r-2", "r-3"], `limit ${limit}`);
      }
    } finally {
      ledger.close();
    }
  });

  it("gives what was written after a place though the clock was set back, and an effect that came late", async () => {
    const { ledger } = fresh();
    try {
      await appendTestRecord(ledger, record("slow", BASE));
      await appendTestRecord(ledger, record("r-1", BASE + 1000));
      const first = (await ledger.page({ limit: 10 }))!;
      assert.deepEqual([refs(first.decisions), first.effects, first.older, first.gap], [["slow", "r-1"], [], null, undefined]);

      const none = (await ledger.page({ limit: 10, after: first.newer! }))!;
      assert.deepEqual([none.decisions, none.effects, none.newer, none.gap, "older" in none], [[], [], first.newer, undefined, false]);

      await appendTestRecord(ledger, record("back", BASE - 3 * 3_600_000));
      await ledger.appendEffect(effect("slow", BASE - 3 * 3_600_000 + 5));
      const next = (await ledger.page({ limit: 10, after: first.newer! }))!;
      assert.deepEqual([refs(next.decisions), next.effects.map((e) => e.row.ref), next.gap], [["back"], ["slow"], undefined]);
      const same = (await ledger.page({ limit: 10, after: next.newer! }))!;
      assert.deepEqual([same.decisions, same.effects], [[], []]);
    } finally {
      ledger.close();
    }
  });

  it("answers with the newest page and says so when the rows do not join on", async () => {
    const { ledger } = fresh(4);
    try {
      await appendTestRecord(ledger, record("r-0", BASE));
      const { newer } = (await ledger.page({ limit: 3 }))!;
      for (let i = 1; i < 4; i += 1) await appendTestRecord(ledger, record(`r-${i}`, BASE + i));
      const joined = (await ledger.page({ limit: 3, after: newer! }))!;
      assert.deepEqual([refs(joined.decisions), joined.gap], [["r-1", "r-2", "r-3"], undefined]);
      await appendTestRecord(ledger, record("r-4", BASE + 4));
      const page = (await ledger.page({ limit: 3, after: newer! }))!;
      assert.deepEqual([refs(page.decisions), page.gap], [["r-2", "r-3", "r-4"], true]);
      assert.deepEqual(refs((await ledger.page({ limit: 3, before: page.older! }))!.decisions), ["r-0", "r-1"]);
      // Places of another ledger, or of nothing.
      const half = statSync(join(ledger.dir, "decisions.jsonl")).size - 5;
      for (const wrong of ["other:0:0", "legacy:99999999:0", `legacy:${half}:0`, "legacy:0:7", "legacy:-1:0", "legacy", ""]) {
        const said = (await ledger.page({ limit: 3, after: wrong }))!;
        assert.deepEqual([refs(said.decisions), said.gap], [["r-2", "r-3", "r-4"], true], wrong);
        assert.equal(await ledger.page({ limit: 3, before: wrong }), null, wrong);
      }
    } finally {
      ledger.close();
    }
  });

  it("answers an empty ledger, a page of none, and the place before the first row", async () => {
    const { ledger } = fresh();
    try {
      const empty = (await ledger.page({ limit: 5 }))!;
      assert.deepEqual([empty.decisions, empty.effects, empty.older, empty.newer], [[], [], null, "legacy:0:0"]);
      await appendTestRecord(ledger, record("r-0", BASE));
      assert.deepEqual(refs((await ledger.page({ limit: 5, after: empty.newer! }))!.decisions), ["r-0"]);
      const zero = (await ledger.page({ limit: 0 }))!;
      assert.deepEqual([zero.decisions, refs((await ledger.page({ limit: 5, before: zero.older! }))!.decisions)], [[], ["r-0"]]);
      const top = (await ledger.page({ limit: 5, before: "legacy:0" }))!;
      assert.deepEqual([top.decisions, top.older], [[], null]);
    } finally {
      ledger.close();
    }
  });

  it("counts a line it leaves out, and does not end at a row that is being written", async () => {
    const { dir, ledger } = fresh();
    try {
      for (let i = 0; i < 4; i += 1) await appendTestRecord(ledger, record(`r-${i}`, BASE + i));
      const path = join(dir, "decisions.jsonl");
      const lines = readFileSync(path, "utf8").split("\n");
      lines[1] = lines[1]!.replace(/^\{/, '{"claims":1,');
      writeFileSync(path, lines.join("\n"));
      const read = await pages(ledger, 2);
      assert.deepEqual(read.map((p) => [refs(p.decisions), p.unread]), [[["r-2", "r-3"], 1], [["r-0"], 0]].map(([r, n], i) => (i === 0 ? [r, n] : [r, 1])));
      const { newer } = read[0]!;
      appendFileSync(path, '{"claims":{"ref":"half');
      const now = (await ledger.page({ limit: 2, after: newer! }))!;
      assert.deepEqual([now.decisions, now.newer], [[], newer]);
    } finally {
      ledger.close();
    }
  });

  it("gives a row when it is safe on the disk and not before", async () => {
    // The line is there, and the ledger has not heard yet that it is safe on the disk.
    const midWrite = async (file: string, write: () => Promise<unknown>, look: () => Promise<void>): Promise<void> => {
      const open_ = ledgerFs.open;
      let there = (): void => undefined;
      let goOn = (): void => undefined;
      const inFile = new Promise<void>((done) => (there = done));
      const held = new Promise<void>((done) => (goOn = done));
      ledgerFs.open = (async (path: string, flags: string) => {
        const fh = await open_(path, flags);
        if (flags !== "a" || basename(path) !== file) return fh;
        ledgerFs.open = open_;
        const sync = fh.sync.bind(fh);
        fh.sync = async () => (there(), await held, sync());
        return fh;
      }) as typeof open_;
      const writing = write();
      try {
        await inFile;
        await look();
      } finally {
        ledgerFs.open = open_;
        goOn();
        await writing;
      }
    };
    const { ledger } = fresh();
    try {
      for (const [i, at] of [100, 200].entries()) await appendTestRecord(ledger, record(`r-${i}`, BASE + at));
      let newer = "";
      await midWrite("effects.jsonl", () => ledger.appendEffect(effect("r-1", BASE + 201)), async () => {
        const page = (await ledger.page({ limit: 5 }))!;
        assert.deepEqual(page.effects, []);
        newer = page.newer!;
      });
      assert.deepEqual((await ledger.page({ limit: 5, after: newer }))!.effects.map((e) => e.row.ref), ["r-1"]);
      // Stamped before the row above it: a window that met it here would end its walk there.
      await midWrite("decisions.jsonl", () => appendTestRecord(ledger, record("r-2", BASE + 110)), async () => {
        assert.deepEqual(refs((await ledger.decisionsWindow(BASE + 150, BASE + 999)).rows), ["r-1"]);
        assert.deepEqual(refs((await ledger.decisionsWindow(BASE, BASE + 999)).rows), ["r-0", "r-1"]);
      });
      assert.deepEqual(refs((await ledger.decisionsWindow(BASE, BASE + 999)).rows), ["r-0", "r-1", "r-2"]);
      await midWrite("effects.jsonl", () => ledger.appendEffect(effect("r-0", BASE + 105)), async () => {
        assert.deepEqual((await ledger.effectsWindow(BASE + 150, BASE + 999)).map((e) => e.row.ref), ["r-1"]);
      });
    } finally {
      ledger.close();
    }
  });

  it("begins again when more effects were written since than one answer holds", async () => {
    const { dir, ledger } = fresh();
    try {
      await appendTestRecord(ledger, record("r-0", BASE));
      await ledger.appendEffect(effect("r-0", BASE + 1));
      const { newer } = (await ledger.page({ limit: 2 }))!;
      const path = join(dir, "effects.jsonl");
      const line = readFileSync(path, "utf8");
      appendFileSync(path, line.repeat(5000));
      const most = (await ledger.page({ limit: 2, after: newer! }))!;
      assert.deepEqual([most.effects.length, most.gap], [5000, undefined]);
      appendFileSync(path, line);
      const over = (await ledger.page({ limit: 2, after: newer! }))!;
      assert.deepEqual([refs(over.decisions), over.effects.length, over.gap], [["r-0"], 1, true]);
    } finally {
      ledger.close();
    }
  });

  it("stops at a line that did not parse when the ledger was opened, as a window does", async () => {
    // A half line with no newline is the end of a crash, and the open settles it. This one was finished, and is damaged.
    const { dir, ledger } = fresh();
    await appendTestRecord(ledger, record("r-0", BASE));
    ledger.close();
    appendFileSync(join(dir, "decisions.jsonl"), `{"claims":{"ref":"half\n`);
    const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      assert.equal(again.counts(), null);
      await assert.rejects(again.page({ limit: 5 }), SyntaxError);
      await assert.rejects(again.decisionsWindow(BASE + 1, BASE + 2), SyntaxError);
    } finally {
      again.close();
    }
  });

  it("misses no call and no effect that is written while it reads", async () => {
    // A call and its effect land right before the k-th file is opened, whichever it is, and close a piece on the way.
    for (const start of ["newest", "after", "gap"] as const) {
      for (let k = 1; k <= 14; k += 1) {
        const { ledger } = fresh(3);
        const written = ledgerFs.open;
        try {
          for (let i = 0; i < 4; i += 1) await appendTestRecord(ledger, record(`r-${i}`, BASE + i));
          await ledger.appendEffect(effect("r-3", BASE + 10));
          let held = (await ledger.page({ limit: 4 }))!;
          const seen = { decisions: refs(held.decisions), effects: ends(held.effects) };
          const take = (): void => {
            if (held.gap) {
              seen.decisions = [];
              seen.effects = [];
            }
            seen.decisions.push(...refs(held.decisions));
            seen.effects.push(...ends(held.effects));
          };
          if (start !== "newest") await appendTestRecord(ledger, record("r-4", BASE + 20));
          if (start === "gap") for (let i = 5; i < 10; i += 1) await appendTestRecord(ledger, record(`r-${i}`, BASE + 20 + i));
          let opened = 0;
          ledgerFs.open = (async (path: string, flags: string) => {
            opened += 1;
            if (flags === "r" && opened === k) {
              ledgerFs.open = written;
              for (const ref of ["mid-1", "mid-2"]) {
                await appendTestRecord(ledger, record(ref, BASE + 100));
                await ledger.appendEffect(effect(ref, BASE + 101));
              }
              await ledger.appendEffect(effect("r-2", BASE + 102));
            }
            return written(path, flags);
          }) as typeof written;
          held = (await ledger.page(start === "newest" ? { limit: 4 } : { limit: 4, after: held.newer! }))!;
          if (start === "newest") held.gap = true;
          take();
          ledgerFs.open = written;
          held = (await ledger.page({ limit: 4, after: held.newer! }))!;
          take();
          const all = refs(await ledger.decisions());
          assert.deepEqual(seen.decisions, all.slice(-seen.decisions.length), `${start} ${k}`);
          const here = new Set(seen.decisions);
          assert.deepEqual(ends(await ledger.effects()).filter((end) => here.has(end.split("/")[0]!) && !seen.effects.includes(end)), [], `${start} ${k}`);
          assert.equal(new Set(seen.effects).size, seen.effects.length, `${start} ${k}`);
        } finally {
          ledgerFs.open = written;
          ledger.close();
        }
      }
    }
  });

  it("costs a page near the end of the ledger, not the ledger", async () => {
    const { dir, ledger: one } = fresh();
    await appendTestRecord(one, record("r-0", BASE));
    await one.appendEffect(effect("r-0", BASE));
    one.close();
    // Signing three thousand rows is what would take the time here, and no read checks a signature.
    let size = 0;
    for (const file of ["decisions.jsonl", "effects.jsonl"]) {
      const line = readFileSync(join(dir, file), "utf8");
      writeFileSync(join(dir, file), Array.from({ length: 3000 }, (_, i) => line.replace('"r-0"', `"r-${i}"`)).join(""));
      size += statSync(join(dir, file)).size;
    }
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const open_ = ledgerFs.open;
    let bytes = 0;
    ledgerFs.open = (async (...args: Parameters<typeof open_>) => {
      const fh = await open_(...args);
      const read = fh.read.bind(fh) as (...a: unknown[]) => Promise<{ bytesRead: number }>;
      (fh as { read: unknown }).read = async (...a: unknown[]) => {
        const out = await read(...a);
        bytes += out.bytesRead;
        return out;
      };
      return fh;
    }) as typeof open_;
    try {
      const cost = async (ask: Parameters<FileLedger["page"]>[0]): Promise<[LedgerPage, number]> => {
        bytes = 0;
        return [(await ledger.page(ask))!, bytes];
      };
      const [newest, first] = await cost({ limit: 50 });
      const [above, second] = await cost({ limit: 50, before: newest.older! });
      const [, poll] = await cost({ limit: 50, after: newest.newer! });
      assert.deepEqual([newest.decisions.length, refs(newest.decisions)[0]], [50, "r-2950"]);
      for (const { decisions, effects } of [newest, above]) assert.deepEqual(effects.map((e) => e.row.ref), refs(decisions));
      for (const read of [first, second, poll]) assert.ok(read < size * 0.1, `${first}, ${second} and ${poll} bytes of ${size}`);
    } finally {
      ledgerFs.open = open_;
      ledger.close();
    }
  });
});

describe("the ledger read by any clock", () => {
  for (const [seed, pieceMaxRows] of [[1, 10_000], [2, 7], [3, 13], [4, 7]] as const) {
    it(`comes to the rows a full read comes to (${seed})`, async () => {
      const roll = dice(seed);
      const { dir, ledger } = fresh(pieceMaxRows);
      const open_: string[] = [];
      let clock = BASE;
      // A reader with a page on screen, that polls now and then.
      let held: LedgerPage = (await ledger.page({ limit: 5 }))!;
      const seen = { decisions: refs(held.decisions), effects: new Set(ends(held.effects)) };
      const poll = async (): Promise<void> => {
        held = (await ledger.page({ limit: 5, after: held.newer! }))!;
        if (held.gap) {
          seen.decisions = [];
          seen.effects.clear();
        }
        seen.decisions.push(...refs(held.decisions) as string[]);
        for (const end of ends(held.effects)) seen.effects.add(end);
      };
      for (let i = 0; i < 90; i += 1) {
        clock += roll(4) * 1000;
        if (roll(12) === 0) clock -= roll(3) === 0 ? 9 * DAY : roll(400) * 1000;
        if (roll(15) === 0) clock += roll(200) * 1000;
        await appendTestRecord(ledger, record(`r-${i}`, clock - roll(3)));
        open_.push(`r-${i}`);
        while (open_.length > 0 && roll(3) > 0) {
          const [ref] = open_.splice(roll(open_.length), 1);
          await ledger.appendEffect(effect(ref!, clock + roll(3)));
          if (roll(5) === 0) await assert.rejects(ledger.appendEffect(effect(ref!, clock + 4)), /duplicate-effect/);
        }
        if (roll(4) === 0) await poll();
      }
      await poll();

      const look = async (l: FileLedger): Promise<void> => {
        const all = await l.decisions();
        const done = await l.effects();
        for (const limit of [1, 5, 7, 40]) {
          const read = await pages(l, limit);
          assert.deepEqual([...read].reverse().flatMap((p) => refs(p.decisions)), refs(all));
          for (const page of read) {
            const here = new Set(refs(page.decisions));
            assert.deepEqual(ends(page.effects), ends(done.filter((e) => here.has(e.row.ref))));
          }
        }
        const stamps = [...all.map((d) => d.claims.timestampMs), ...done.map((e) => e.row.timestampMs)];
        for (let i = 0; i < 80; i += 1) {
          const from = stamps[roll(stamps.length)]! - roll(3) * 700;
          const to = roll(4) === 0 ? 9_999_999_999_999 : from + [1, 1000, 60_000, 400_000, DAY][roll(5)]!;
          const within = (ms: number): boolean => ms >= from && ms < to;
          const rows = all.filter((d) => within(d.claims.timestampMs));
          assert.deepEqual(refs((await l.decisionsWindow(from, to)).rows), refs(rows), `${from}..${to}`);
          assert.deepEqual(ends(await l.effectsWindow(from, to)), ends(done.filter((e) => within(e.row.timestampMs))), `${from}..${to}`);
          const cut = await l.decisionsWindow(from, to, 3);
          assert.deepEqual([refs(cut.rows), cut.more], [refs(rows.slice(-3)), rows.length > 3], `${from}..${to}`);
        }
      };
      try {
        const all = await ledger.decisions();
        const done = await ledger.effects();
        assert.deepEqual(seen.decisions, refs(all).slice(-seen.decisions.length));
        const here = new Set(seen.decisions);
        assert.deepEqual(ends(done.filter((e) => here.has(e.row.ref))).filter((end) => !seen.effects.has(end)), []);
        await look(ledger);
      } finally {
        ledger.close();
      }
      const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
      try {
        await look(again);
      } finally {
        again.close();
      }
    });
  }

  it("measures the open piece again when the ledger is opened", async () => {
    const { dir, ledger } = fresh();
    for (const [i, at] of [0, 700_000, 10_000, 800_000].entries()) {
      await appendTestRecord(ledger, record(`r-${i}`, BASE + at));
      await ledger.appendEffect(effect(`r-${i}`, BASE + at));
    }
    ledger.close();
    const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      await appendTestRecord(again, record("r-4", BASE + 900_000));
      assert.deepEqual(refs((await again.decisionsWindow(BASE + 600_000, BASE + 950_000)).rows), ["r-1", "r-3", "r-4"]);
      assert.deepEqual((await again.effectsWindow(BASE + 600_000, BASE + 950_000)).map((e) => e.row.ref), ["r-1", "r-3"]);
    } finally {
      again.close();
    }
  });

  it("finds a row of an older version's piece that is stamped past its ends by less than a minute", async () => {
    const { dir, ledger } = fresh(3);
    // The second row is later than the last; in the next piece it is earlier than the first.
    for (const [i, at] of [0, 20_000, 15_000, 110_000, 105_000, 112_000, 200_000].entries()) await appendTestRecord(ledger, record(`r-${i}`, BASE + at));
    ledger.close();
    const manifest = readLedgerManifest(dir)!;
    writeFileSync(join(dir, "ledger-manifest.json"), JSON.stringify({ ...manifest, pieces: manifest.pieces.map(({ decisionStamps: _d, ...piece }) => piece) }));
    const old = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 3 });
    try {
      assert.deepEqual(refs((await old.decisionsWindow(BASE + 18_000, BASE + 25_000)).rows), ["r-1"]);
      assert.deepEqual(refs((await old.decisionsWindow(BASE + 104_000, BASE + 106_000)).rows), ["r-4"]);
    } finally {
      old.close();
    }
  });

  it("reads pieces a version before 0.14.0 closed, whose manifest says only the first and the last stamp", async () => {
    const { dir, ledger } = fresh(4);
    for (const [i, at] of [600_000, 700_000, 10_000, 20_000, 30_000, 40_000, 35_000, 50_000, 60_000].entries()) {
      await appendTestRecord(ledger, record(`r-${i}`, BASE + at));
      // The seventh call ends late, and its end still stands in the second piece.
      await ledger.appendEffect(effect(`r-${i}`, BASE + (i === 6 ? 195_000 : at + 1)));
    }
    ledger.close();
    const path = join(dir, "ledger-manifest.json");
    const manifest = readLedgerManifest(dir)!;
    assert.deepEqual(manifest.pieces[0]!.decisionStamps, { minMs: BASE + 10_000, maxMs: BASE + 700_000, backMs: 690_000 });
    writeFileSync(path, JSON.stringify({ ...manifest, pieces: manifest.pieces.map(({ decisionStamps: _d, effectStamps: _e, ...piece }) => piece) }));
    const old = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 4 });
    try {
      assert.deepEqual(refs((await old.decisionsWindow(BASE, BASE + 35_000)).rows), ["r-2", "r-3", "r-4"]);
      assert.deepEqual(refs((await old.decisionsWindow(BASE + 38_000, BASE + 41_000)).rows), ["r-5"]);
      assert.deepEqual(refs((await old.decisionsWindow(BASE + 599_999, BASE + 999_999)).rows), ["r-0", "r-1"]);
      assert.deepEqual((await old.effectsWindow(BASE + 700_001, BASE + 700_002)).map((e) => e.row.ref), ["r-1"]);
      // More than a minute past the last decision of its piece, which is all that the manifest says.
      assert.ok(manifest.pieces[1]!.lastMs === BASE + 50_000 && manifest.pieces[1]!.effectStamps!.maxMs === BASE + 195_000);
      assert.deepEqual((await old.effectsWindow(BASE + 195_000, BASE + 195_001)).map((e) => e.row.ref), ["r-6"]);
      assert.deepEqual((await pages(old, 2)).reverse().flatMap((p) => refs(p.decisions)), Array.from({ length: 9 }, (_, i) => `r-${i}`));
    } finally {
      old.close();
    }
  });
});
