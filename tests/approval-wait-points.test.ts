/**
 * The disk binding yields, so the proxy, the clock, a halt and the ledger
 * lock can change while it runs. After the binding returns, approving
 * checks those states again. A file that grows during the read is still
 * the snapshot `readFile` returned.
 */
import { strict as assert } from "node:assert";
import { appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  approvalsLogFor,
  approvePending,
  drainApprovalCommands,
  enqueueApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger, noteResolution } from "../packages/proxy/src/ledger.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { approvalDiskBinding, reconcileFs } from "../packages/proxy/src/reconcile.ts";
import type { Ledger } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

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
  return mkdtempSync(join(tmpdir(), `verax-wait-${label}-`));
}

function jsonl(path: string): Array<Record<string, unknown>> {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function decisionClaims(dir: string): Array<{ decision?: string; reasonCode?: string; ref?: string }> {
  return jsonl(join(dir, "decisions.jsonl")).map((row) => {
    const claims = (row.claims ?? {}) as { decision?: string; reasonCode?: string; ref?: string };
    return claims;
  });
}

function expiredBoundTo(dir: string, hold: string): string[] {
  const inputs = jsonl(join(dir, "inputs.jsonl"));
  const refs: string[] = [];
  for (const claims of decisionClaims(dir)) {
    if (claims.reasonCode !== "expired" || typeof claims.ref !== "string") continue;
    const row = inputs.find((item) => item.ref === claims.ref);
    const approver = row && typeof row.inputs === "object" && row.inputs !== null
      ? (row.inputs as { approver?: { resolves?: unknown } }).approver
      : undefined;
    if (approver?.resolves === hold) refs.push(claims.ref);
  }
  return refs;
}

function deniedRef(result: { content: Array<{ type: string; text?: string }> }): string {
  const text = result.content[0]?.type === "text" ? result.content[0].text ?? "" : "";
  const match = /^denied:expired:(.+)$/.exec(text);
  assert.ok(match, text);
  return match[1]!;
}

/** A FileLedger stand-in with no `exclusive` method, so the write helper takes the fallback queue. */
class NoExclusive implements Ledger {
  effectSigner?: typeof EFFECT_SIGNER;
  private readonly inner: FileLedger;
  constructor(inner: FileLedger) {
    this.inner = inner;
  }
  get dir(): string {
    return this.inner.dir;
  }
  signingProfile: Ledger["signingProfile"] = () => this.inner.signingProfile();
  appendDecisionChained: Ledger["appendDecisionChained"] = (profile, entry, build) =>
    this.inner.appendDecisionChained(profile, entry, build);
  appendEffect: Ledger["appendEffect"] = (row, witnessClass, resultHash, externalReceipt) => {
    this.inner.effectSigner = this.effectSigner;
    return this.inner.appendEffect(row, witnessClass, resultHash, externalReceipt);
  };
  decisions: Ledger["decisions"] = () => this.inner.decisions();
  effects: Ledger["effects"] = () => this.inner.effects();
  lastDecisionHash: Ledger["lastDecisionHash"] = () => this.inner.lastDecisionHash();
  exportExtract: Ledger["exportExtract"] = (window, signer) => this.inner.exportExtract(window, signer);
}

async function withHook<T>(hook: (path: string) => Promise<void>, work: () => Promise<T>): Promise<T> {
  const orig = reconcileFs.readFile;
  let ran = false;
  reconcileFs.readFile = (async (path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
    const text = await (orig as (p: typeof path, ...a: unknown[]) => Promise<unknown>)(path, ...rest);
    if (!ran) {
      ran = true;
      await hook(String(path));
    }
    return text;
  }) as typeof orig;
  try {
    return await work();
  } finally {
    reconcileFs.readFile = orig;
  }
}

describe("approval wait points", { concurrency: 1 }, () => {
  it("a proxy resolve during the binding answers already-resolved and writes no second record", async () => {
    const dir = tempDir("resolved");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let nowMs = 10_000;
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => nowMs,
        nonce: () => `n-${nowMs}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const before = decisionClaims(dir).length;
      const result = await withHook(async () => {
        nowMs = 12_000;
        await proxy.call(putCall, principal);
      }, () =>
        approvePending({
          ledger,
          now: () => nowMs,
          nonce: () => "allow-late",
          ref: "hold-1",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        }),
      );
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.reason, "already-resolved");
      const claims = decisionClaims(dir);
      assert.equal(claims.filter((row) => row.decision === "allow").length, 0);
      assert.equal(claims.filter((row) => row.reasonCode === "expired").length, 1);
      assert.equal(claims.length, before + 1);
    } finally {
      await ledger.close();
    }
  });

  it("a row whose time passes during the binding writes exactly one deny/expired record", async () => {
    const dir = tempDir("ttl");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let nowMs = 10_000;
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => nowMs,
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const result = await withHook(async () => {
        nowMs = 12_000;
      }, () =>
        approvePending({
          ledger,
          now: () => nowMs,
          nonce: () => "expire-1",
          ref: "hold-1",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        }),
      );
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.reason, "expired");
      const expired = decisionClaims(dir).filter((row) => row.decision === "deny" && row.reasonCode === "expired");
      assert.equal(expired.length, 1);
      assert.equal(expired[0]?.ref, "expire-1");
      assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 0);
    } finally {
      await ledger.close();
    }
  });

  it("a body halted during the binding writes no allow", async () => {
    const dir = tempDir("halt");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const result = await withHook(async () => {
        writeFileSync(join(dir, "halted"), "");
      }, () =>
        approvePending({
          ledger,
          now: () => Date.now(),
          nonce: () => "allow-halt",
          ref: "hold-1",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        }),
      );
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.reason, "halted");
      assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 0);
    } finally {
      await ledger.close();
    }
  });

  it("a drain that loses the ledger lock during the binding writes nothing and leaves the command", async () => {
    const dir = tempDir("lock");
    const setup = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger: setup,
        now: () => Date.now(),
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
    } finally {
      await setup.close();
    }
    enqueueApprovalCommand(dir, { ref: "hold-1", approverId: "op", atMs: 1, via: "cli", id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" });
    const beforeInputs = readFileSync(join(dir, "inputs.jsonl"), "utf8");
    const beforeApprovals = readFileSync(join(dir, "approvals.jsonl"), "utf8");
    const beforeDecisions = readFileSync(join(dir, "decisions.jsonl"), "utf8");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => Date.now(),
      nonce: () => "allow-drain",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    try {
      await withHook(async () => {
        writeFileSync(
          join(dir, "ledger.lock"),
          `${JSON.stringify({ pid: process.pid, startedAt: Date.now(), token: "lost-during-binding" })}\n`,
        );
      }, () =>
        drainApprovalCommands(
          dir,
          async (cmd) => {
            const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
            if (!defer || defer.claims.decision !== "defer") return { ok: false as const, reason: "unknown-ref" };
            return await approvePending({
              ledger,
              now: () => Date.now(),
              nonce: () => "allow-drain",
              ref: cmd.ref,
              approverId: cmd.approverId,
              via: "cli",
              policyHash: defer.claims.policyHash,
              approvals: approvalsLogFor(ledger),
              inputsLog: proxy.inputsLog,
              ...("id" in cmd ? { commandId: cmd.id } : {}),
            });
          },
          ledger,
        ),
      );
      assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 0);
      assert.equal(existsSync(join(dir, "approval-commands.applied.jsonl")), false);
      const leftover = readdirSync(dir).filter(
        (name) => name.startsWith("approval-commands.") && !name.endsWith(".owner"),
      );
      const held = leftover.map((name) => readFileSync(join(dir, name), "utf8")).join("");
      assert.equal(held.includes("hold-1"), true, leftover.join(","));
      assert.equal(readFileSync(join(dir, "inputs.jsonl"), "utf8"), beforeInputs);
      assert.equal(readFileSync(join(dir, "approvals.jsonl"), "utf8"), beforeApprovals);
      assert.equal(readFileSync(join(dir, "decisions.jsonl"), "utf8"), beforeDecisions);
    } finally {
      await ledger.close();
      if (existsSync(join(dir, "ledger.lock"))) unlinkSync(join(dir, "ledger.lock"));
    }
    const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxyAgain = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger: again,
        now: () => Date.now(),
        nonce: () => "allow-later",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          const defer = (await again.decisions()).find((row) => row.claims.ref === cmd.ref);
          if (!defer || defer.claims.decision !== "defer") return { ok: false as const, reason: "unknown-ref" };
          return await approvePending({
            ledger: again,
            now: () => Date.now(),
            nonce: () => "allow-later",
            ref: cmd.ref,
            approverId: cmd.approverId,
            via: "cli",
            policyHash: defer.claims.policyHash,
            approvals: approvalsLogFor(again),
            inputsLog: proxyAgain.inputsLog,
            ...("id" in cmd ? { commandId: cmd.id } : {}),
          });
        },
        again,
      );
      assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 1);
    } finally {
      await again.close();
    }
  });

  it("a proxy resolution queued between the binding and the write leaves one resolution record", async () => {
    const dir = tempDir("queued-resolve");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let nowMs = 10_000;
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => nowMs,
        nonce: () => `n-${nowMs}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const inputsBefore = jsonl(join(dir, "inputs.jsonl")).length;
      const result = await approvePending({
        ledger,
        now: () => nowMs,
        nonce: () => "allow-late",
        ref: "hold-1",
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: approvalsLogFor(ledger),
        inputsLog: proxy.inputsLog,
        modelIdentity: async () => {
          nowMs = 12_000;
          await proxy.call(putCall, principal);
          return null;
        },
      });
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.reason, "already-resolved");
      const claims = decisionClaims(dir);
      const resolutions = claims.filter((row) => row.decision === "allow" || row.reasonCode === "expired");
      assert.equal(resolutions.length, 1);
      assert.equal(claims.filter((row) => row.decision === "allow").length, 0);
      assert.equal(jsonl(join(dir, "inputs.jsonl")).length, inputsBefore + 1);
    } finally {
      await ledger.close();
    }
  });

  it("an approval expired between the retry read and the proxy write leaves one expired record", async () => {
    const dir = tempDir("retry-write");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let nowMs = 10_000;
    let holdDone = false;
    let retryIdentity = 0;
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => nowMs,
        nonce: () => `n-${nowMs}-${retryIdentity}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        modelIdentity: async () => {
          if (!holdDone) return null;
          retryIdentity += 1;
          if (retryIdentity === 2) {
            const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
            assert.ok(defer);
            await approvePending({
              ledger,
              now: () => nowMs,
              nonce: () => "expire-op",
              ref: "hold-1",
              approverId: "op",
              via: "cli",
              policyHash: defer.claims.policyHash,
              approvals: approvalsLogFor(ledger),
              inputsLog: proxy.inputsLog,
            });
          }
          return null;
        },
      });
      await proxy.call(putCall, principal);
      holdDone = true;
      nowMs = 12_000;
      const inputsBefore = jsonl(join(dir, "inputs.jsonl")).length;
      const result = await proxy.call(putCall, principal);
      const bound = expiredBoundTo(dir, "hold-1");
      assert.equal(bound.length, 1);
      assert.equal(bound[0], "expire-op");
      assert.equal(jsonl(join(dir, "inputs.jsonl")).length, inputsBefore + 1);
      assert.equal(deniedRef(result), "expire-op");
    } finally {
      await ledger.close();
    }
  });

  it("a ledger with no exclusive still leaves one expired when both sides expire the same hold", async () => {
    const dir = tempDir("no-exclusive");
    const inner = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    inner.effectSigner = EFFECT_SIGNER;
    const ledger = new NoExclusive(inner);
    let nowMs = 10_000;
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        inputsLog: inputsLogFor(inner),
        now: () => nowMs,
        nonce: () => `n-${nowMs}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await inner.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      nowMs = 12_000;
      let release!: () => void;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let appends = 0;
      const orig = ledger.appendDecisionChained.bind(ledger);
      ledger.appendDecisionChained = async (profile, entry, build) => {
        appends += 1;
        if (appends === 1) await held;
        return orig(profile, entry, build);
      };
      const inputsBefore = jsonl(join(dir, "inputs.jsonl")).length;
      const retry = proxy.call(putCall, principal);
      const approve = approvePending({
        ledger,
        now: () => nowMs,
        nonce: () => "expire-op",
        ref: "hold-1",
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: approvalsLogFor(ledger),
        inputsLog: proxy.inputsLog,
      });
      const started = Date.now();
      while (appends < 1) {
        if (Date.now() - started > 5_000) throw new Error("append-did-not-start");
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      const overlap = Date.now();
      while (appends < 2 && Date.now() - overlap < 500) {
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      release();
      const [result] = await Promise.all([retry, approve]);
      const bound = expiredBoundTo(dir, "hold-1");
      assert.equal(bound.length, 1);
      assert.equal(jsonl(join(dir, "inputs.jsonl")).length, inputsBefore + 1);
      assert.equal(deniedRef(result), bound[0]);
    } finally {
      await inner.close();
    }
  });

  it("two approvals of the same ref at once write exactly one allow", async () => {
    const dir = tempDir("twice");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const approve = (nonce: string) =>
        approvePending({
          ledger,
          now: () => Date.now(),
          nonce: () => nonce,
          ref: "hold-1",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        });
      const [a, b] = await Promise.all([approve("allow-a"), approve("allow-b")]);
      const wins = [a, b].filter((row) => row.ok);
      assert.equal(wins.length, 1);
      assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 1);
    } finally {
      await ledger.close();
    }
  });

  it("the same queued command applied twice writes one record", async () => {
    const dir = tempDir("cmd-twice");
    const setup = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger: setup,
        now: () => Date.now(),
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
    } finally {
      await setup.close();
    }
    const cmd = {
      ref: "hold-1",
      approverId: "op",
      atMs: 1,
      via: "cli" as const,
      id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    enqueueApprovalCommand(dir, cmd);
    const applyOnce = async (ledger: FileLedger) => {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "allow-cmd",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await drainApprovalCommands(
        dir,
        async (queued) => {
          const defer = (await ledger.decisions()).find((row) => row.claims.ref === queued.ref);
          if (!defer || defer.claims.decision !== "defer") return { ok: false as const, reason: "unknown-ref" };
          return await approvePending({
            ledger,
            now: () => Date.now(),
            nonce: () => "allow-cmd",
            ref: queued.ref,
            approverId: queued.approverId,
            via: "cli",
            policyHash: defer.claims.policyHash,
            approvals: approvalsLogFor(ledger),
            inputsLog: proxy.inputsLog,
            commandId: queued.id,
          });
        },
        ledger,
      );
    };
    const first = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      await applyOnce(first);
    } finally {
      await first.close();
    }
    writeFileSync(join(dir, "approval-commands.jsonl"), `${JSON.stringify(cmd)}\n`);
    const second = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      await applyOnce(second);
    } finally {
      await second.close();
    }
    assert.equal(decisionClaims(dir).filter((row) => row.decision === "allow").length, 1);
  });

  it("a file that grows during the binding read is answered from the returned bytes", async () => {
    const dir = tempDir("grow");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify({ ...POLICY, approvalTtlMs: 86_400_000 })),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-1",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const row = (await approvalsLogFor(ledger).listPending())[0];
      assert.ok(row);
      const defer = (await ledger.decisions()).find((item) => item.claims.ref === "hold-1");
      assert.ok(defer);
      let appended = false;
      let finished = false;
      const orig = reconcileFs.readFile;
      reconcileFs.readFile = (async (path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
        const text = await (orig as (p: typeof path, ...a: unknown[]) => Promise<unknown>)(path, ...rest);
        if (!appended && String(path).replaceAll("\\", "/").endsWith("decisions.jsonl")) {
          appendFileSync(String(path), `{"claims":{"ref":"grown","ref":"dup"}}\n`);
          appended = true;
          assert.equal(finished, false);
        }
        return text;
      }) as typeof orig;
      try {
        const disk = await approvalDiskBinding(dir, row, {
          requestHash: defer.claims.requestHash,
          ...(typeof defer.claims.inputsHash === "string" ? { inputsHash: defer.claims.inputsHash } : {}),
        });
        finished = true;
        assert.equal(appended, true);
        assert.equal(disk.bound, true);
      } finally {
        reconcileFs.readFile = orig;
      }
      await assert.rejects(
        () =>
          approvalDiskBinding(dir, row, {
            requestHash: defer.claims.requestHash,
            ...(typeof defer.claims.inputsHash === "string" ? { inputsHash: defer.claims.inputsHash } : {}),
          }),
        /ledger-line-repeated-member:decisions\.jsonl:/,
      );
    } finally {
      await ledger.close();
    }
  });
});

describe("what was signed is told, also while approvals.jsonl cannot be written", { concurrency: 1 }, () => {
  /** A held call whose row nobody can change any more. */
  const held = async (run: (at: {
    approve: (nonce: string, more?: { commandId?: string; modelIdentity?: () => Promise<null> }) => ReturnType<typeof approvePending>;
    /** Approvals of one ref take turns, so one that comes in between is known by the note it leaves in the ledger. */
    note: () => void;
    expire: () => Promise<void>;
    later: () => void;
    signed: () => string[];
  }) => Promise<void>): Promise<void> => {
    const dir = tempDir("row-fault");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let nowMs = 10_000;
    const later = (): void => void (nowMs = 12_000);
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => nowMs,
        nonce: () => `n-${nowMs}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      const { policyHash } = (await ledger.decisions())[0]!.claims;
      const approvals = approvalsLogFor(ledger);
      approvals.updateStatus = async () => {
        throw new Error("EIO: i/o error, write");
      };
      await run({
        approve: (nonce, more = {}) =>
          approvePending({
            ledger,
            now: () => nowMs,
            nonce: () => nonce,
            ref: "hold-1",
            approverId: "op",
            via: "cli",
            policyHash,
            approvals,
            inputsLog: proxy.inputsLog,
            ...more,
          }),
        note: () => noteResolution(ledger, "hold-1", { ref: "theirs", kind: "allow" }),
        expire: async () => {
          later();
          await assert.rejects(proxy.call(putCall, principal), /EIO/);
        },
        later,
        signed: () => decisionClaims(dir).slice(1).map((row) => `${row.decision} ${row.reasonCode} ${row.ref}`),
      });
    } finally {
      await ledger.close();
    }
  };

  for (const when of ["before it is approved", "during the binding", "between the binding and the write"] as const) {
    for (const how of ["approved", "expired"] as const) {
      it(`${how} by somebody else ${when}`, () =>
        held(async ({ approve, note, expire, signed }) => {
          const between = when !== "before it is approved";
          const other = async (): Promise<void> => {
            if (how === "expired") return expire();
            if (between) return note();
            assert.deepEqual(await approve("theirs"), { ok: true, allowRef: "theirs" });
          };
          let answer: Awaited<ReturnType<typeof approve>>;
          if (!between) {
            await other();
            answer = await approve("ours");
          } else if (when === "during the binding") answer = await withHook(other, () => approve("ours"));
          else answer = await approve("ours", { modelIdentity: () => other().then(() => null) });
          assert.deepEqual(answer, { ok: false, reason: "already-resolved", ...(how === "approved" ? { allowRef: "theirs" } : {}) });
          assert.equal(signed().length, between && how === "approved" ? 0 : 1, signed().join());
        }));
    }
  }

  it("a command that came too late, as often as it comes", () =>
    held(async ({ approve, later, signed }) => {
      later();
      for (let time = 0; time < 2; time += 1) assert.deepEqual(await approve("ours", { commandId: "ab".repeat(16) }), { ok: false, reason: "expired" });
      assert.equal(signed().length, 1, signed().join());
    }));
});
