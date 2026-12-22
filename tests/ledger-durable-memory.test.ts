/**
 * Once a ledger line is durable on disk, in-memory state mirrors it before
 * any later step (file close, evidence copy append, index append) can fail.
 * A failure before sync leaves memory unchanged.
 */
import { strict as assert } from "node:assert";
import fs, { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  decisionRecordHash,
  findDecisionRecordChainBreak,
  signDecisionRecord,
  type SignedDecisionRecord,
} from "@cedulon/core";

import type { EffectRow } from "@cedulon/effect-extract";

import {
  approvalsLogFor,
  lookupHoldResolution,
  withResolutionWrite,
  type ApprovalRow,
} from "../packages/proxy/src/approvals.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileInputsLog, inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, ledgerFs, lookupResolvedBy } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { DecisionInputs } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "../packages/proxy/tests/helpers.ts";

const POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 1_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
} as const;

const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999, _ref: "hold-1" },
};
const principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-durable-mem-${label}-`));
}

function pathKey(path: unknown): string {
  return String(path).replaceAll("\\", "/");
}

function countLines(path: string): number {
  if (!existsSync(path)) return 0;
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l !== "").length;
}

function signTestDecision(opts: {
  ref: string;
  decision: "allow" | "deny" | "defer";
  reasonCode: string;
  inputsHash: string;
  prevRecordHash: string | null;
  timestampMs: number;
}): SignedDecisionRecord {
  return signDecisionRecord(
    {
      decider: "verax-proxy",
      subject: "memory.put",
      requestHash: sha256Canonical({ ref: opts.ref }),
      policyHash: sha256Canonical(POLICY),
      inputsHash: opts.inputsHash,
      decision: opts.decision,
      reasonCode: opts.reasonCode,
      ref: opts.ref,
      effectHash: opts.decision === "allow" ? sha256Canonical({ effect: opts.ref }) : null,
      effectClass: "memory.put",
      timestampMs: opts.timestampMs,
      nonce: opts.ref,
      prevRecordHash: opts.prevRecordHash,
    },
    RECORD_SIGNER.privateKeyPem,
    RECORD_SIGNER.publicKeyPem,
  );
}

function sampleInputs(resolves?: string): DecisionInputs {
  return {
    principal: { brain: "brain-1", scopes: ["verax:memory"] },
    inputs: [],
    ...(resolves ? { approver: { id: "verax-proxy", via: "proxy", resolves } } : {}),
  };
}

function sampleEffect(ref: string, timestampMs: number): EffectRow {
  return {
    ref,
    effectHash: sha256Canonical({ effect: ref }),
    effectClass: "memory.put",
    timestampMs,
    actor: "verax-proxy",
  };
}

function failOpenOnce(match: (path: string, flags: string) => boolean, err: Error): () => void {
  const origOpen = ledgerFs.open.bind(ledgerFs);
  let armed = true;
  ledgerFs.open = (async (path: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
    const key = pathKey(path);
    const flags = String(rest[0] ?? "");
    if (armed && match(key, flags)) {
      armed = false;
      throw err;
    }
    return origOpen(path, ...(rest as []));
  }) as typeof ledgerFs.open;
  return () => {
    ledgerFs.open = origOpen;
  };
}

function failAppendFileSyncOnce(match: (path: string) => boolean, err: Error): () => void {
  const origAppend = fs.appendFileSync;
  let armed = true;
  fs.appendFileSync = ((path: Parameters<typeof origAppend>[0], ...rest: unknown[]) => {
    if (armed && match(pathKey(path))) {
      armed = false;
      throw err;
    }
    return (origAppend as (p: typeof path, ...a: unknown[]) => void)(path, ...rest);
  }) as typeof fs.appendFileSync;
  syncBuiltinESMExports();
  return () => {
    fs.appendFileSync = origAppend;
    syncBuiltinESMExports();
  };
}

function failCloseOnce(match: (path: string, flags: string) => boolean, err: Error): () => void {
  const origOpen = ledgerFs.open.bind(ledgerFs);
  let armed = true;
  ledgerFs.open = (async (path: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
    const fh = await origOpen(path, ...(rest as []));
    const key = pathKey(path);
    const flags = String(rest[0] ?? "");
    if (!armed || !match(key, flags)) return fh;
    armed = false;
    return {
      write: (...args: Parameters<typeof fh.write>) => fh.write(...args),
      sync: () => fh.sync(),
      close: async () => {
        await fh.close();
        throw err;
      },
    } as unknown as typeof fh;
  }) as typeof ledgerFs.open;
  return () => {
    ledgerFs.open = origOpen;
  };
}

function failSyncOnce(match: (path: string, flags: string) => boolean, err: Error): () => void {
  const origOpen = ledgerFs.open.bind(ledgerFs);
  let armed = true;
  ledgerFs.open = (async (path: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
    const fh = await origOpen(path, ...(rest as []));
    const key = pathKey(path);
    const flags = String(rest[0] ?? "");
    if (!armed || !match(key, flags)) return fh;
    armed = false;
    return {
      write: (...args: Parameters<typeof fh.write>) => fh.write(...args),
      sync: async () => {
        throw err;
      },
      close: () => fh.close(),
    } as unknown as typeof fh;
  }) as typeof ledgerFs.open;
  return () => {
    ledgerFs.open = origOpen;
  };
}

describe("memory follows durable ledger appends before later steps can fail", { concurrency: 1 }, () => {
  it("(a) failed index append on expired decision still records resolvedBy and prevents a second expired write", async () => {
    const dir = tempDir("index-fail");
    const ledger = new FileLedger(dir);
    let clock = 1_000;
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify(POLICY)),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => clock,
      nonce: queuedNonce(["exp-1", "exp-2"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    try {
      const held = await proxy.call(putCall, principal);
      assert.equal(held.content[0]?.type === "text" ? held.content[0].text : "", "deferred:approval-required:hold-1");

      clock = 3_000;
      const restore = failOpenOnce(
        (key, flags) => flags === "a" && key.endsWith("/index.jsonl"),
        new Error("index-open-fail"),
      );
      try {
        await assert.rejects(() => proxy.call(putCall, principal), /index-open-fail/);
      } finally {
        restore();
      }

      assert.deepEqual(lookupResolvedBy(ledger, "hold-1"), { kind: "expired", ref: "exp-1" });

      const decisionsBefore = countLines(join(dir, "decisions.jsonl"));
      const inputsBefore = countLines(join(dir, "inputs.jsonl"));
      const inputsLog = inputsLogFor(ledger);

      const seenInTurn = await withResolutionWrite(ledger, async () =>
        lookupHoldResolution(ledger, inputsLog, "hold-1"),
      );
      assert.deepEqual(seenInTurn, { kind: "expired", ref: "exp-1" });

      const retry = await proxy.call(putCall, principal);
      assert.equal(retry.content[0]?.type === "text" ? retry.content[0].text : "", "denied:expired:exp-1");
      assert.equal(countLines(join(dir, "decisions.jsonl")), decisionsBefore);
      assert.equal(countLines(join(dir, "inputs.jsonl")), inputsBefore);
    } finally {
      await ledger.close();
    }
  });

  it("(b) failed evidence copy append on decision keeps counts and hash chain intact across reopen", async () => {
    const dir = tempDir("copy-decision-fail");
    const ledger = new FileLedger(dir);
    let durableHash = "";
    try {
      const inp1 = sampleInputs();
      const hash1 = sha256Canonical(inp1);
      await ledger.appendDecisionChained(
        (prev) => signTestDecision({ ref: "d1", decision: "allow", reasonCode: "ok", inputsHash: hash1, prevRecordHash: prev, timestampMs: 1_000 }),
        inp1,
      );
      assert.equal(ledger.counts()?.decisions, 1);

      const inp2 = sampleInputs();
      const hash2 = sha256Canonical(inp2);
      const restore = failAppendFileSyncOnce(
        (key) => key.includes("/evidence-copy/") && key.endsWith("/decisions.jsonl"),
        new Error("copy-decisions-fail"),
      );
      try {
        await assert.rejects(
          () =>
            ledger.appendDecisionChained((prev) => {
              const rec = signTestDecision({
                ref: "d2",
                decision: "allow",
                reasonCode: "ok",
                inputsHash: hash2,
                prevRecordHash: prev,
                timestampMs: 2_000,
              });
              durableHash = decisionRecordHash(rec);
              return rec;
            }, inp2),
          /copy-decisions-fail/,
        );
      } finally {
        restore();
      }

      assert.equal(ledger.counts()?.decisions, 2);

      let seenPrev: string | null = null;
      const inp3 = sampleInputs();
      const hash3 = sha256Canonical(inp3);
      await ledger.appendDecisionChained((prev) => {
        seenPrev = prev;
        return signTestDecision({
          ref: "d3",
          decision: "allow",
          reasonCode: "ok",
          inputsHash: hash3,
          prevRecordHash: prev,
          timestampMs: 3_000,
        });
      }, inp3);

      assert.equal(seenPrev, durableHash);
      assert.equal(ledger.counts()?.decisions, 3);
    } finally {
      await ledger.close();
    }

    const reopened = new FileLedger(dir);
    try {
      const records = await reopened.decisions();
      assert.equal(records.length, 3);
      assert.equal(findDecisionRecordChainBreak(records, [RECORD_SIGNER.publicKeyPem]), null);
    } finally {
      await reopened.close();
    }
  });

  it("(c) failed evidence copy append on primary effect still marks hasPrimaryEffect and refuses a duplicate", async () => {
    const dir = tempDir("copy-effect-fail");
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    try {
      const inp = sampleInputs();
      await ledger.appendDecisionChained(
        (prev) =>
          signTestDecision({
            ref: "e1",
            decision: "allow",
            reasonCode: "ok",
            inputsHash: sha256Canonical(inp),
            prevRecordHash: prev,
            timestampMs: 1_000,
          }),
        inp,
      );

      const restore = failAppendFileSyncOnce(
        (key) => key.includes("/evidence-copy/") && key.endsWith("/effects.jsonl"),
        new Error("copy-effects-fail"),
      );
      try {
        await assert.rejects(() => ledger.appendEffect(sampleEffect("e1", 1_100)), /copy-effects-fail/);
      } finally {
        restore();
      }

      assert.equal(ledger.hasPrimaryEffect("e1"), true);
      assert.equal(ledger.counts()?.effects, 1);
      await assert.rejects(() => ledger.appendEffect(sampleEffect("e1", 1_200)), /duplicate-effect:e1/);
      assert.equal(ledger.counts()?.effects, 2);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on appendDecision: memory holds resolvedBy, counts, and tailHash", async () => {
    const dir = tempDir("close-append-decision");
    const ledger = new FileLedger(dir);
    const inputsLog = inputsLogFor(ledger);
    try {
      const inp = sampleInputs("hold-a");
      const inpHash = sha256Canonical(inp);
      await inputsLog.append("res-a", inp);

      const signed = signTestDecision({
        ref: "res-a",
        decision: "deny",
        reasonCode: "expired",
        inputsHash: inpHash,
        prevRecordHash: null,
        timestampMs: 1_000,
      });
      const durableHash = decisionRecordHash(signed);

      const restore = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/decisions.jsonl"),
        new Error("close-decision-fail"),
      );
      try {
        await assert.rejects(() => ledger.appendDecision(signed), /close-decision-fail/);
      } finally {
        restore();
      }

      assert.deepEqual(lookupResolvedBy(ledger, "hold-a"), { kind: "expired", ref: "res-a" });
      assert.equal(ledger.counts()?.decisions, 1);

      let nextPrev: string | null = null;
      const inp2 = sampleInputs();
      await ledger.appendDecisionChained((prev) => {
        nextPrev = prev;
        return signTestDecision({
          ref: "next-a",
          decision: "allow",
          reasonCode: "ok",
          inputsHash: sha256Canonical(inp2),
          prevRecordHash: prev,
          timestampMs: 2_000,
        });
      }, inp2);
      assert.equal(nextPrev, durableHash);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on appendDecisionChained: memory holds resolvedBy, counts, and tailHash", async () => {
    const dir = tempDir("close-append-chained");
    const ledger = new FileLedger(dir);
    try {
      const inp = sampleInputs("hold-b");
      const inpHash = sha256Canonical(inp);
      let durableHash = "";

      const restore = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/decisions.jsonl"),
        new Error("close-chained-fail"),
      );
      try {
        await assert.rejects(
          () =>
            ledger.appendDecisionChained((prev) => {
              const rec = signTestDecision({
                ref: "res-b",
                decision: "deny",
                reasonCode: "expired",
                inputsHash: inpHash,
                prevRecordHash: prev,
                timestampMs: 1_000,
              });
              durableHash = decisionRecordHash(rec);
              return rec;
            }, inp),
          /close-chained-fail/,
        );
      } finally {
        restore();
      }

      assert.deepEqual(lookupResolvedBy(ledger, "hold-b"), { kind: "expired", ref: "res-b" });
      assert.equal(ledger.counts()?.decisions, 1);

      let nextPrev: string | null = null;
      const inp2 = sampleInputs();
      await ledger.appendDecisionChained((prev) => {
        nextPrev = prev;
        return signTestDecision({
          ref: "next-b",
          decision: "allow",
          reasonCode: "ok",
          inputsHash: sha256Canonical(inp2),
          prevRecordHash: prev,
          timestampMs: 2_000,
        });
      }, inp2);
      assert.equal(nextPrev, durableHash);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on primary effect: memory holds effect counts and hasPrimaryEffect", async () => {
    const dir = tempDir("close-primary-effect");
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    try {
      const inp = sampleInputs();
      await ledger.appendDecisionChained(
        (prev) =>
          signTestDecision({
            ref: "ef-1",
            decision: "allow",
            reasonCode: "ok",
            inputsHash: sha256Canonical(inp),
            prevRecordHash: prev,
            timestampMs: 1_000,
          }),
        inp,
      );

      const restorePrimary = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/effects.jsonl"),
        new Error("close-primary-effect-fail"),
      );
      try {
        await assert.rejects(() => ledger.appendEffect(sampleEffect("ef-1", 1_100)), /close-primary-effect-fail/);
      } finally {
        restorePrimary();
      }

      assert.equal(ledger.hasPrimaryEffect("ef-1"), true);
      assert.equal(ledger.counts()?.effects, 1);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on duplicate-effect row: memory holds effect counts", async () => {
    const dir = tempDir("close-dup-effect");
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    try {
      const inp = sampleInputs();
      await ledger.appendDecisionChained(
        (prev) =>
          signTestDecision({
            ref: "ef-2",
            decision: "allow",
            reasonCode: "ok",
            inputsHash: sha256Canonical(inp),
            prevRecordHash: prev,
            timestampMs: 1_000,
          }),
        inp,
      );
      await ledger.appendEffect(sampleEffect("ef-2", 1_100));
      assert.equal(ledger.counts()?.effects, 1);

      const restoreDup = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/effects.jsonl"),
        new Error("close-dup-effect-fail"),
      );
      try {
        await assert.rejects(() => ledger.appendEffect(sampleEffect("ef-2", 1_200)), /close-dup-effect-fail/);
      } finally {
        restoreDup();
      }

      assert.equal(ledger.counts()?.effects, 2);
      assert.equal(ledger.hasPrimaryEffect("ef-2"), true);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on approvals file: get(ref) returns the row", async () => {
    const dir = tempDir("close-approvals");
    const ledger = new FileLedger(dir);
    const approvals = approvalsLogFor(ledger);
    try {
      const row: ApprovalRow = {
        ref: "ap-1",
        status: "pending",
        subject: "memory.put",
        args: { id: "n1" },
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        requestHash: sha256Canonical({ ref: "ap-1" }),
        createdAtMs: 1_000,
        expiresAtMs: 2_000,
        brain: "brain-1",
      };
      const restore = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/approvals.jsonl"),
        new Error("close-approvals-fail"),
      );
      try {
        await assert.rejects(() => approvals.append(row), /close-approvals-fail/);
      } finally {
        restore();
      }

      assert.deepEqual(await approvals.get("ap-1"), row);
    } finally {
      await ledger.close();
    }
  });

  it("(d) close fails after sync on inputs log: line is handed to the ledger as when close succeeds", async () => {
    const dir = tempDir("close-inputs");
    const ledger = new FileLedger(dir);
    const noted: Array<{ ref: string; inputs: DecisionInputs }> = [];
    const inputsLog = new FileInputsLog(dir, () => ledger.inputsPaths(), (ref, inputs) => {
      noted.push({ ref, inputs });
      ledger.noteInputs(ref, inputs);
    });
    try {
      const inp = sampleInputs("hold-in");
      const restore = failCloseOnce(
        (key, flags) => flags === "a" && key.endsWith("/inputs.jsonl"),
        new Error("close-inputs-fail"),
      );
      try {
        await assert.rejects(() => inputsLog.append("in-1", inp), /close-inputs-fail/);
      } finally {
        restore();
      }

      assert.equal(noted.length, 1);
      assert.equal(noted[0]?.ref, "in-1");

      // Confirm the ledger received the row in recentInputs and does not read inputs.jsonl back.
      let inputReads = 0;
      const origReadSync = ledgerFs.readFileSync.bind(ledgerFs);
      ledgerFs.readFileSync = ((path: Parameters<typeof origReadSync>[0], ...rest: unknown[]) => {
        if (pathKey(path).endsWith("/inputs.jsonl")) inputReads += 1;
        return origReadSync(path, ...(rest as []));
      }) as typeof ledgerFs.readFileSync;
      try {
        const inpHash = sha256Canonical(inp);
        await ledger.appendDecisionChained(
          (prev) =>
            signTestDecision({
              ref: "in-1",
              decision: "deny",
              reasonCode: "expired",
              inputsHash: inpHash,
              prevRecordHash: prev,
              timestampMs: 1_000,
            }),
          { ref: "in-1", inputsHash: inpHash },
        );
      } finally {
        ledgerFs.readFileSync = origReadSync;
      }

      assert.equal(inputReads, 0);
      assert.deepEqual(lookupResolvedBy(ledger, "hold-in"), { kind: "expired", ref: "in-1" });
    } finally {
      await ledger.close();
    }
  });

  it("guard: failure thrown by sync leaves memory unchanged", async () => {
    const dir = tempDir("sync-fail-guard");
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    const approvals = approvalsLogFor(ledger);
    const noted: string[] = [];
    const inputsLog = new FileInputsLog(dir, () => ledger.inputsPaths(), (ref, inputs) => {
      noted.push(ref);
      ledger.noteInputs(ref, inputs);
    });
    try {
      // Decision sync failure
      const inp = sampleInputs("hold-sync");
      const restoreDec = failSyncOnce(
        (key, flags) => flags === "a" && key.endsWith("/decisions.jsonl"),
        new Error("sync-decision-fail"),
      );
      try {
        await assert.rejects(
          () =>
            ledger.appendDecisionChained(
              (prev) =>
                signTestDecision({
                  ref: "sync-d1",
                  decision: "deny",
                  reasonCode: "expired",
                  inputsHash: sha256Canonical(inp),
                  prevRecordHash: prev,
                  timestampMs: 1_000,
                }),
              inp,
            ),
          /sync-decision-fail/,
        );
      } finally {
        restoreDec();
      }
      assert.equal(ledger.counts()?.decisions, 0);
      assert.equal(await ledger.lastDecisionHash(), null);
      assert.equal(lookupResolvedBy(ledger, "hold-sync"), null);

      // Effect sync failure
      const restoreEff = failSyncOnce(
        (key, flags) => flags === "a" && key.endsWith("/effects.jsonl"),
        new Error("sync-effect-fail"),
      );
      try {
        await assert.rejects(() => ledger.appendEffect(sampleEffect("sync-e1", 1_100)), /sync-effect-fail/);
      } finally {
        restoreEff();
      }
      assert.equal(ledger.counts()?.effects, 0);
      assert.equal(ledger.hasPrimaryEffect("sync-e1"), false);

      // Approvals sync failure
      const row: ApprovalRow = {
        ref: "sync-ap1",
        status: "pending",
        subject: "memory.put",
        args: { id: "n1" },
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        requestHash: sha256Canonical({ ref: "sync-ap1" }),
        createdAtMs: 1_000,
        expiresAtMs: 2_000,
        brain: "brain-1",
      };
      const restoreAp = failSyncOnce(
        (key, flags) => flags === "a" && key.endsWith("/approvals.jsonl"),
        new Error("sync-approvals-fail"),
      );
      try {
        await assert.rejects(() => approvals.append(row), /sync-approvals-fail/);
      } finally {
        restoreAp();
      }
      assert.equal(await approvals.get("sync-ap1"), null);

      // Inputs sync failure
      const restoreIn = failSyncOnce(
        (key, flags) => flags === "a" && key.endsWith("/inputs.jsonl"),
        new Error("sync-inputs-fail"),
      );
      try {
        await assert.rejects(() => inputsLog.append("sync-in1", inp), /sync-inputs-fail/);
      } finally {
        restoreIn();
      }
      assert.equal(noted.length, 0);
    } finally {
      await ledger.close();
    }
  });
});
