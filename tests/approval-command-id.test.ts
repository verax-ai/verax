/**
 * A queued approval command carries a durable id. A crash after apply and
 * before the rest-write does not write a second signed record for that
 * command. A line written before the id existed gets one before it is applied.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { runUnlock } from "../packages/body/src/unlock.ts";
import {
  approvalFs,
  approvalsLogFor,
  drainApprovalCommands,
  enqueueApprovalCommand,
  type ApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const approvalsUrl = pathToFileURL(join(root, "packages/proxy/src/approvals.ts")).href;
const ledgerUrl = pathToFileURL(join(root, "packages/proxy/src/ledger.ts")).href;
const proxyUrl = pathToFileURL(join(root, "packages/proxy/src/proxy.ts")).href;
const policyUrl = pathToFileURL(join(root, "packages/proxy/src/policy.ts")).href;
const helpersUrl = pathToFileURL(join(root, "packages/proxy/tests/helpers.ts")).href;

const APPROVE_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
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
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
};
const principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-cmdid-${label}-`));
}

function spawnModule(code: string, env: Record<string, string> = {}): ChildProcess {
  return spawn(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", code], {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function waitLine(child: ChildProcess, ms: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let out = "";
    let errText = "";
    const timer = setTimeout(() => reject(new Error(`no output in ${ms} ms: ${errText}`)), ms);
    child.stderr!.on("data", (c) => {
      errText += String(c);
    });
    child.stdout!.on("data", (c) => {
      out += String(c);
      const at = out.indexOf("\n");
      if (at !== -1) {
        clearTimeout(timer);
        resolve(out.slice(0, at));
      }
    });
    child.on("close", () => {
      clearTimeout(timer);
      if (!out.includes("\n")) reject(new Error(`child closed: ${errText}`));
    });
  });
}

function waitClose(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
      resolve();
      return;
    }
    child.on("close", () => resolve());
  });
}

function decisionsOf(dir: string): Array<{ decision: string; reasonCode: string; ref: string }> {
  if (!existsSync(join(dir, "decisions.jsonl"))) return [];
  return readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { claims: { decision: string; reasonCode: string; ref: string } })
    .map((row) => row.claims);
}

async function holdAndQueue(dir: string, ref: string, ttlMs = 86_400_000): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ ...APPROVE_POLICY, approvalTtlMs: ttlMs })),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => Date.now(),
      nonce: () => ref,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(putCall, principal);
    enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: Date.now(), via: "cli" });
  } finally {
    await ledger.close();
  }
}

const CHILD_DRAIN = `
const { FileLedger } = await import(${JSON.stringify(ledgerUrl)});
const { drainApprovalCommands, approvalsLogFor, approvePending } = await import(${JSON.stringify(approvalsUrl)});
const { loadPolicy } = await import(${JSON.stringify(policyUrl)});
const { createProxy } = await import(${JSON.stringify(proxyUrl)});
const { RECORD_SIGNER, EFFECT_SIGNER } = await import(${JSON.stringify(helpersUrl)});
const dir = process.env.DRAIN_DIR;
const crash = process.env.CRASH_AT;
const refuse = process.env.MODEL_REFUSE === "1";
const ttl = Number(process.env.TTL_MS ?? "86400000");
const nowMs = Number(process.env.NOW_MS ?? String(Date.now()));
const ledger = new FileLedger(dir);
const proxy = createProxy({
  policy: loadPolicy(JSON.stringify({
    version: 1,
    default: "deny",
    approvalTtlMs: ttl,
    rules: [{ id: "memory-put-approve", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "Writes need operator approval." }],
  })),
  recordSigner: RECORD_SIGNER,
  effectSigner: EFFECT_SIGNER,
  ledger,
  now: () => nowMs,
  nonce: () => "nonce-" + Math.random().toString(16).slice(2),
  inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
  ...(refuse ? { modelIdentity: async () => ({ id: "m", digest: null, source: "declared", refusal: "model-pin-invalid:m" }) } : {}),
});
if (crash === "before-decision") {
  const orig = ledger.appendDecisionChained.bind(ledger);
  ledger.appendDecisionChained = async (...args) => {
    process.stdout.write("crash-before-decision\\n");
    process.exit(1);
    return orig(...args);
  };
}
if (crash === "after-decision") {
  const orig = ledger.appendDecisionChained.bind(ledger);
  ledger.appendDecisionChained = async (...args) => {
    await orig(...args);
    process.stdout.write("crash-after-decision\\n");
    process.exit(1);
  };
}
await drainApprovalCommands(dir, async (cmd) => {
  const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
  if (!defer) return;
  await approvePending({
    ledger,
    recordSigner: RECORD_SIGNER,
    now: () => nowMs,
    nonce: () => "nonce-" + Math.random().toString(16).slice(2),
    ref: cmd.ref,
    approverId: cmd.approverId,
    via: "cli",
    policyHash: defer.claims.policyHash,
    approvals: approvalsLogFor(ledger),
    inputsLog: proxy.inputsLog,
    ...(cmd.id ? { commandId: cmd.id } : {}),
    ...(refuse ? { modelIdentity: async () => ({ id: "m", digest: null, source: "declared", refusal: "model-pin-invalid:m" }) } : {}),
  });
}, ledger);
`;

async function crashDrain(dir: string, crash: string, extra: Record<string, string> = {}): Promise<void> {
  const child = spawnModule(CHILD_DRAIN, { DRAIN_DIR: dir, CRASH_AT: crash, ...extra });
  try {
    await waitLine(child, 20_000);
    await waitClose(child);
  } catch (err) {
    child.kill();
    throw err;
  }
  assert.equal(runUnlock(dir, () => undefined), 0);
}

async function finishDrain(dir: string, extra: { refuse?: boolean; nowMs?: number; ttlMs?: number } = {}): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ ...APPROVE_POLICY, approvalTtlMs: extra.ttlMs ?? 86_400_000 })),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => extra.nowMs ?? Date.now(),
      nonce: () => `n-${Math.random().toString(16).slice(2)}`,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      ...(extra.refuse
        ? { modelIdentity: async () => ({ id: "m", digest: null, source: "declared" as const, refusal: "model-pin-invalid:m" }) }
        : {}),
    });
    await drainApprovalCommands(
      dir,
      async (cmd) => {
        const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
        if (!defer) return;
        await approvePendingSafe(ledger, proxy, cmd, defer.claims.policyHash, extra);
      },
      ledger,
    );
  } finally {
    await ledger.close();
  }
}

async function approvePendingSafe(
  ledger: FileLedger,
  proxy: ReturnType<typeof createProxy>,
  cmd: ApprovalCommand,
  policyHash: string,
  extra: { refuse?: boolean; nowMs?: number },
): Promise<void> {
  const { approvePending } = await import("../packages/proxy/src/approvals.ts");
  await approvePending({
    ledger,
    recordSigner: RECORD_SIGNER,
    now: () => extra.nowMs ?? Date.now(),
    nonce: () => `n-${Math.random().toString(16).slice(2)}`,
    ref: cmd.ref,
    approverId: cmd.approverId,
    via: "cli",
    policyHash,
    approvals: approvalsLogFor(ledger),
    inputsLog: proxy.inputsLog,
    ...(cmd.id ? { commandId: cmd.id } : {}),
    ...(extra.refuse
      ? { modelIdentity: async () => ({ id: "m", digest: null, source: "declared" as const, refusal: "model-pin-invalid:m" }) }
      : {}),
  });
}

describe("queued approval command ids", { concurrency: 1 }, () => {
  it("enqueue writes a durable id, and two identical lines without an id get distinct ids", async () => {
    const dir = tempDir("enqueue");
    const ledger = new FileLedger(dir);
    try {
      enqueueApprovalCommand(dir, { ref: "r1", approverId: "op", atMs: 1, via: "cli" });
      const queued = JSON.parse(readFileSync(join(dir, "approval-commands.jsonl"), "utf8").trim()) as ApprovalCommand;
      assert.equal(typeof queued.id, "string");
      assert.notEqual(queued.id, "");
      const twin = `{"ref":"same","approverId":"op","atMs":1}`;
      writeFileSync(join(dir, "approval-commands.jsonl"), `${twin}\n${twin}\n`);
      const seen: Array<string | undefined> = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.id);
        },
        ledger,
      );
      assert.equal(seen.length, 2);
      assert.equal(typeof seen[0], "string");
      assert.equal(typeof seen[1], "string");
      assert.notEqual(seen[0], seen[1]);
    } finally {
      await ledger.close();
    }
  });

  it("a line that cannot be parsed keeps its original bytes", async () => {
    const dir = tempDir("raw");
    const bad = `{"ref":"x","ref":"y"}`;
    writeFileSync(join(dir, "approval-commands.jsonl"), `${bad}\n`);
    const ledger = new FileLedger(dir);
    try {
      await drainApprovalCommands(dir, async () => undefined, ledger);
      const poison = JSON.parse(readFileSync(join(dir, "approval-commands.poison.jsonl"), "utf8").trim()) as { line: string };
      assert.equal(poison.line, bad);
    } finally {
      await ledger.close();
    }
  });

  it("a crash before the decision is written lets the next drain write it once", async () => {
    const dir = tempDir("before");
    await holdAndQueue(dir, "hold-before");
    await crashDrain(dir, "before-decision");
    const before = decisionsOf(dir).filter((row) => row.decision === "allow");
    assert.equal(before.length, 0);
    await finishDrain(dir);
    const allows = decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator");
    assert.equal(allows.length, 1);
  });

  it("a crash after an allow and before the rest-write writes no second allow", async () => {
    const dir = tempDir("allow");
    await holdAndQueue(dir, "hold-allow");
    await crashDrain(dir, "after-decision");
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
    await finishDrain(dir);
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
  });

  it("a crash after a model refusal and before the rest-write writes no second deny", async () => {
    const dir = tempDir("deny");
    await holdAndQueue(dir, "hold-deny");
    await crashDrain(dir, "after-decision", { MODEL_REFUSE: "1" });
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "model-pin-invalid:m").length, 1);
    await finishDrain(dir, { refuse: true });
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "model-pin-invalid:m").length, 1);
  });

  it("a crash after an expired deny and before the rest-write writes no second expired", async () => {
    const dir = tempDir("expired");
    const heldAt = Date.now();
    await holdAndQueue(dir, "hold-exp", 1);
    await crashDrain(dir, "after-decision", { NOW_MS: String(heldAt + 10_000), TTL_MS: "1" });
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "expired").length, 1);
    await finishDrain(dir, { nowMs: heldAt + 10_000, ttlMs: 1 });
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "expired").length, 1);
  });

  it("two queued commands for the same request are each handled as their own command", async () => {
    const dir = tempDir("two-cmd");
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-two",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      enqueueApprovalCommand(dir, { ref: "hold-two", approverId: "op", atMs: 1, via: "cli" });
      enqueueApprovalCommand(dir, { ref: "hold-two", approverId: "op", atMs: 2, via: "cli" });
      const seen: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.id ?? "");
          const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
          if (!defer) return;
          await approvePendingSafe(ledger, proxy, cmd, defer.claims.policyHash, {});
        },
        ledger,
      );
      assert.equal(seen.length, 2);
      assert.notEqual(seen[0], seen[1]);
      assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
    } finally {
      await ledger.close();
    }
  });

  it("a failed id-assignment write does not apply the command", async () => {
    const dir = tempDir("id-write");
    const line = `{"ref":"a","approverId":"op","atMs":1}`;
    writeFileSync(join(dir, "approval-commands.jsonl"), `${line}\n`);
    const ledger = new FileLedger(dir);
    const orig = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("id-assignment-write");
    };
    const applied: string[] = [];
    try {
      await assert.rejects(() =>
        drainApprovalCommands(
          dir,
          async (cmd) => {
            applied.push(cmd.ref);
          },
          ledger,
        ),
      );
    } finally {
      approvalFs.writeFileAtomic = orig;
      await ledger.close();
    }
    assert.deepEqual(applied, []);
  });

  it("a failed rest-write after apply does not write a second record on the next drain", async () => {
    const dir = tempDir("rest-write");
    await holdAndQueue(dir, "hold-rest");
    const ledger = new FileLedger(dir);
    const orig = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("rest-write");
    };
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "unused",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await assert.rejects(() =>
        drainApprovalCommands(
          dir,
          async (cmd) => {
            const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
            if (!defer) return;
            await approvePendingSafe(ledger, proxy, cmd, defer.claims.policyHash, {});
          },
          ledger,
        ),
      );
    } finally {
      approvalFs.writeFileAtomic = orig;
      await ledger.close();
    }
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
    await finishDrain(dir);
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
  });
});
