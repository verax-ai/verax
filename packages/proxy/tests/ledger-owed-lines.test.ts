// What the ledger writes after a row that is safe: the row's line in the copy,
// the heartbeat, its index line, the close of a full piece. A disk that refuses
// one of them does not unsay the row, so an append that fails for it would tell
// its caller that nothing was recorded. An allow stood without an effect then,
// and `verify` named it for good.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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

function world(pieceMaxRows = 100) {
  const dir = mkdtempSync(join(tmpdir(), "verax-owed-"));
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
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

  it("takes half a line out of the copy again", async () => {
    const w = world();
    const fault = failing(AFTER_THE_ROW["its line in the copy"], 1, (fh) => {
      const write = fh.write.bind(fh) as (text: string) => Promise<unknown>;
      fh.write = (async (line: string) => {
        await write(line.slice(0, line.length / 2));
        throw Object.assign(new Error("no space left"), { code: "ENOSPC" });
      }) as unknown as Handle["write"];
    });
    assert.equal(await w.get("first"), "done");
    assert.equal(fault.met, 1);
    await w.sound();
  });

  for (const what of ["its line in the copy", "its index line"] as const) {
    it(`takes no new call behind half of ${what} that it cannot take out, and the allow says it did not run`, async () => {
      const w = world();
      await w.get("first");
      failing(AFTER_THE_ROW[what], 1, (fh) => {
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
      });
      await assert.rejects(w.get("second"), /ledger-unsettled/);
      assert.deepEqual([w.ran, await w.effectOf("second"), w.ledger.unsettled], [["first"], ["memory.get:halted"], true]);
      const before = [w.rows("decisions.jsonl"), w.rows("inputs.jsonl")];
      await assert.rejects(w.get("third"), /ledger-unsettled/);
      assert.deepEqual([w.rows("decisions.jsonl"), w.rows("inputs.jsonl")], before);
      healed();
      await w.ledger.close();
      const again = new FileLedger(w.dir, { recordSigner: RECORD_SIGNER });
      assert.equal(again.unsettled, false);
      await again.close();
      const { ok, problems } = await verifyLedger(w.dir, { boundaryAllowanceMs: 0 });
      assert.deepEqual([ok, problems], [true, []]);
    });
  }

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
