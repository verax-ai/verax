/**
 * A queued approval command carries a durable id. A crash after apply and
 * before the rest-write does not write a second signed record for that
 * command. A line written before the id existed gets one before it is applied.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { signDecisionRecord } from "@cedulon/core";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { runUnlock } from "../packages/body/src/unlock.ts";
import {
  approvalFs,
  approvalsLogFor,
  approvePending,
  drainApprovalCommands,
  enqueueApprovalCommand,
  type ApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const approvalsUrl = pathToFileURL(join(root, "packages/proxy/src/approvals.ts")).href;
const inputsUrl = pathToFileURL(join(root, "packages/proxy/src/inputs.ts")).href;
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

function inputsRows(dir: string): Array<{ ref: string; inputs: { approver?: { resolves?: string }; principal: { brain: string; scopes: string[] }; inputs: unknown[] } }> {
  if (!existsSync(join(dir, "inputs.jsonl"))) return [];
  return readFileSync(join(dir, "inputs.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { ref: string; inputs: { approver?: { resolves?: string }; principal: { brain: string; scopes: string[] }; inputs: unknown[] } });
}

function appliedRows(dir: string): Array<{ ref?: string; result?: string }> {
  if (!existsSync(join(dir, "approval-commands.applied.jsonl"))) return [];
  return readFileSync(join(dir, "approval-commands.applied.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { ref?: string; result?: string });
}

function lastApproval(dir: string, ref: string): { status?: string } | undefined {
  if (!existsSync(join(dir, "approvals.jsonl"))) return undefined;
  const rows = readFileSync(join(dir, "approvals.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { ref: string; status: string });
  return rows.filter((row) => row.ref === ref).at(-1);
}

function captureStderr(): { text: () => string; restore: () => void } {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  return {
    text: () => chunks.join(""),
    restore: () => {
      process.stderr.write = orig;
    },
  };
}

async function holdRef(dir: string, ref: string): Promise<void> {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => Date.now(),
      nonce: () => ref,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(putCall, principal);
  } finally {
    await ledger.close();
  }
}

async function drainQueuedLine(dir: string, line: string): Promise<void> {
  writeFileSync(join(dir, "approval-commands.jsonl"), `${line}\n`);
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => Date.now(),
      nonce: () => `n-${Math.random().toString(16).slice(2)}`,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await drainApprovalCommands(
      dir,
      async (queued) => {
        const defer = (await ledger.decisions()).find((row) => row.claims.ref === queued.ref);
        if (!defer) return { ok: false as const, reason: "unknown-ref" };
        return await approvePending({
          ledger,
          now: () => Date.now(),
          nonce: () => `n-${Math.random().toString(16).slice(2)}`,
          ref: queued.ref,
          approverId: queued.approverId,
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
          ...("id" in queued ? { commandId: queued.id } : {}),
        });
      },
      ledger,
    );
  } finally {
    await ledger.close();
  }
}

async function drainQueued(dir: string, cmd: ApprovalCommand): Promise<void> {
  await drainQueuedLine(dir, JSON.stringify(cmd));
}

async function plantCommandRecord(
  dir: string,
  row: { id: string; resolves: string; subject: string; requestHash: string; policyHash: string },
): Promise<void> {
  const inputs = {
    principal: { brain: "brain-1", scopes: ["verax:memory"] },
    inputs: [],
    approver: { id: "op", via: "cli" as const, resolves: row.resolves },
  };
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const profile = ledger.signingProfile();
    const inputsHash = profile.digest(inputs);
    await ledger.appendDecisionChained(
      profile,
      { ref: row.id, inputs, inputsHash },
      () => ({
        decider: "verax-operator",
        subject: row.subject,
        requestHash: row.requestHash,
        policyHash: row.policyHash,
        inputsHash,
        decision: "allow",
        reasonCode: "approved-by-operator",
        ref: row.id,
        effectHash: profile.digest({ tool: row.subject, arguments: {} }),
        effectClass: row.subject,
        timestampMs: Date.now(),
        nonce: row.id,
      }),
    );
  } finally {
    await ledger.close();
  }
}

async function deferOf(dir: string, ref: string): Promise<{ subject: string; requestHash: string; policyHash: string }> {
  const ledger = new FileLedger(dir);
  try {
    const row = (await ledger.decisions()).find((item) => item.claims.ref === ref);
    assert.ok(row);
    return { subject: row.claims.subject, requestHash: row.claims.requestHash, policyHash: row.claims.policyHash };
  } finally {
    await ledger.close();
  }
}

async function holdAndQueue(dir: string, ref: string, ttlMs = 86_400_000): Promise<void> {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ ...APPROVE_POLICY, approvalTtlMs: ttlMs })),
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
const { inputsLogFor } = await import(${JSON.stringify(inputsUrl)});
const { drainApprovalCommands, approvalsLogFor, approvePending } = await import(${JSON.stringify(approvalsUrl)});
const { loadPolicy } = await import(${JSON.stringify(policyUrl)});
const { createProxy } = await import(${JSON.stringify(proxyUrl)});
const { RECORD_SIGNER, EFFECT_SIGNER } = await import(${JSON.stringify(helpersUrl)});
const dir = process.env.DRAIN_DIR;
const crash = process.env.CRASH_AT;
const refuse = process.env.MODEL_REFUSE === "1";
const ttl = Number(process.env.TTL_MS ?? "86400000");
const nowMs = Number(process.env.NOW_MS ?? String(Date.now()));
const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
const proxy = createProxy({
  policy: loadPolicy(JSON.stringify({
    version: 1,
    default: "deny",
    approvalTtlMs: ttl,
    rules: [{ id: "memory-put-approve", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "Writes need operator approval." }],
  })),
  effectSigner: EFFECT_SIGNER,
  ledger,
  now: () => nowMs,
  nonce: () => "nonce-" + Math.random().toString(16).slice(2),
  inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
  ...(refuse ? { modelIdentity: async () => ({ id: "m", digest: null, source: "declared", refusal: "model-pin-invalid:m" }) } : {}),
});
if (crash === "after-inputs") {
  const log = inputsLogFor(ledger);
  const origAppend = log.append.bind(log);
  log.append = async (...args) => {
    await origAppend(...args);
    process.stdout.write("crash-after-inputs\\n");
    process.exit(1);
  };
}
if (crash === "before-decision" || crash === "after-decision") {
  const origExclusive = ledger.exclusive.bind(ledger);
  ledger.exclusive = async (fn) => origExclusive(async (writer) => {
    const origAppend = writer.appendDecisionChained.bind(writer);
    writer.appendDecisionChained = async (...args) => {
      if (crash === "before-decision") {
        process.stdout.write("crash-before-decision\\n");
        process.exit(1);
      }
      const res = await origAppend(...args);
      if (crash === "after-decision") {
        process.stdout.write("crash-after-decision\\n");
        process.exit(1);
      }
      return res;
    };
    return fn(writer);
  });
}
await drainApprovalCommands(dir, async (cmd) => {
  const defer = (await ledger.decisions()).find((row) => row.claims.ref === cmd.ref);
  if (!defer) return;
  await approvePending({
    ledger,
    now: () => nowMs,
    nonce: () => "nonce-" + Math.random().toString(16).slice(2),
    ref: cmd.ref,
    approverId: cmd.approverId,
    via: "cli",
    policyHash: defer.claims.policyHash,
    approvals: approvalsLogFor(ledger),
    inputsLog: proxy.inputsLog,
    ...("id" in cmd ? { commandId: cmd.id } : {}),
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
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ ...APPROVE_POLICY, approvalTtlMs: extra.ttlMs ?? 86_400_000 })),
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
    now: () => extra.nowMs ?? Date.now(),
    nonce: () => `n-${Math.random().toString(16).slice(2)}`,
    ref: cmd.ref,
    approverId: cmd.approverId,
    via: "cli",
    policyHash,
    approvals: approvalsLogFor(ledger),
    inputsLog: proxy.inputsLog,
    ...("id" in cmd ? { commandId: cmd.id } : {}),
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

  it("a crash between the inputs row and the decision lets the next drain write the decision once", async () => {
    const dir = tempDir("inputs");
    await holdAndQueue(dir, "hold-inputs");
    const rows = () => readFileSync(join(dir, "inputs.jsonl"), "utf8").trim().split("\n").length;
    const held = rows();
    await crashDrain(dir, "after-inputs");
    assert.equal(rows(), held + 1, "the inputs row of the allow is on disk");
    assert.equal(decisionsOf(dir).filter((row) => row.decision === "allow").length, 0);
    await finishDrain(dir);
    const allows = decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator");
    assert.equal(allows.length, 1);
    const ledger = new FileLedger(dir);
    try {
      const allow = (await ledger.decisions()).find((row) => row.claims.reasonCode === "approved-by-operator")!;
      const row = await inputsLogFor(ledger).get(allow.claims.ref!);
      assert.equal(sha256Canonical(row), allow.claims.inputsHash);
    } finally {
      await ledger.close();
    }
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
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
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
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const orig = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("rest-write");
    };
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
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

  it("a later inputs line for the derived ref does not make the command-id check pass", async () => {
    const dir = tempDir("later-inputs");
    const id = "0123456789abcdef0123456789abcdef";
    await holdRef(dir, "hold-later-q");
    await drainQueued(dir, { ref: "hold-later-q", approverId: "op", atMs: 1, via: "cli", id });
    const signed = inputsRows(dir).find((row) => row.ref === id);
    assert.ok(signed);
    const later = {
      ...signed.inputs,
      approver: { id: "op", via: "cli", resolves: "hold-later-p" },
    };
    appendFileSync(join(dir, "inputs.jsonl"), `${JSON.stringify({ ref: id, inputs: later })}\n`);
    await holdRef(dir, "hold-later-p");
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-later-p", approverId: "op", atMs: 2, via: "cli", id });
    } finally {
      cap.restore();
    }
    const allows = decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator");
    assert.equal(allows.length, 1);
    assert.equal(allows[0]?.ref, id);
    assert.equal(lastApproval(dir, "hold-later-p")?.status, "pending");
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-ref-conflict"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-later-p command-ref-conflict/);
  });

  it("a record whose signed inputs resolve another ref is not taken as this command's", async () => {
    const dir = tempDir("other-ref");
    const id = "fedcba9876543210fedcba9876543210";
    await holdRef(dir, "hold-other-q");
    await drainQueued(dir, { ref: "hold-other-q", approverId: "op", atMs: 1, via: "cli", id });
    await holdRef(dir, "hold-other-p");
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-other-p", approverId: "op", atMs: 2, via: "cli", id });
    } finally {
      cap.restore();
    }
    const withId = decisionsOf(dir).filter((row) => row.ref === id);
    assert.equal(withId.length, 1);
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-ref-conflict"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-other-p command-ref-conflict/);
  });

  it("a malformed command id is refused by name and does not fall back to a nonce", async () => {
    const dir = tempDir("bad-id");
    await holdRef(dir, "hold-bad-id");
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-bad-id", approverId: "op", atMs: 1, via: "cli", id: "not-hex-id" });
    } finally {
      cap.restore();
    }
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 0);
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-id-invalid"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-bad-id command-id-invalid/);
  });

  const invalidIds: Array<{ label: string; idJson: string }> = [
    { label: "empty", idJson: '""' },
    { label: "null", idJson: "null" },
    { label: "zero", idJson: "0" },
    { label: "object", idJson: "{}" },
    { label: "upper", idJson: '"0123456789ABCDEF0123456789ABCDEF"' },
    { label: "short", idJson: '"0123456789abcdef0123456789abcde"' },
  ];
  for (const sample of invalidIds) {
    it(`a present command id of ${sample.label} is refused with command-id-invalid and writes no record`, async () => {
      const dir = tempDir(`bad-${sample.label}`);
      const ref = `hold-bad-${sample.label}`;
      await holdRef(dir, ref);
      const cap = captureStderr();
      try {
        await drainQueuedLine(
          dir,
          `{"ref":${JSON.stringify(ref)},"approverId":"op","atMs":1,"via":"cli","id":${sample.idJson}}`,
        );
      } finally {
        cap.restore();
      }
      assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 0);
      assert.equal(lastApproval(dir, ref)?.status, "pending");
      const applied = appliedRows(dir);
      assert.equal(applied.some((row) => row.result === "command-id-invalid"), true, JSON.stringify(applied));
      assert.match(cap.text(), new RegExp(`verax-drain: ${ref} command-id-invalid`));
    });
  }

  it("a line without id still gets one and is applied once", async () => {
    const dir = tempDir("no-id");
    await holdRef(dir, "hold-no-id");
    await drainQueuedLine(dir, `{"ref":"hold-no-id","approverId":"op","atMs":1,"via":"cli"}`);
    const allows = decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator");
    assert.equal(allows.length, 1);
    assert.equal(typeof allows[0]?.ref, "string");
    assert.match(allows[0]!.ref, /^[0-9a-f]{32}$/);
    assert.equal(lastApproval(dir, "hold-no-id")?.status, "approved");
    await drainQueuedLine(dir, `{"ref":"hold-no-id","approverId":"op","atMs":1,"via":"cli"}`);
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator").length, 1);
  });

  it("a record with no inputs row for the signed hash stops with command-ref-conflict and writes no second record", async () => {
    const dir = tempDir("no-hash-row");
    const id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    await holdRef(dir, "hold-hash-q");
    await drainQueued(dir, { ref: "hold-hash-q", approverId: "op", atMs: 1, via: "cli", id });
    const kept = inputsRows(dir).filter((row) => row.ref !== id);
    writeFileSync(join(dir, "inputs.jsonl"), kept.map((row) => JSON.stringify(row)).join("\n") + (kept.length ? "\n" : ""));
    await holdRef(dir, "hold-hash-p");
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-hash-p", approverId: "op", atMs: 2, via: "cli", id });
    } finally {
      cap.restore();
    }
    assert.equal(decisionsOf(dir).filter((row) => row.ref === id).length, 1);
    assert.equal(lastApproval(dir, "hold-hash-p")?.status, "pending");
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-ref-conflict"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-hash-p command-ref-conflict/);
  });

  it("a record whose subject is not this request's stops with command-ref-conflict and writes no second record", async () => {
    const dir = tempDir("other-subject");
    const id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    await holdRef(dir, "hold-subject-p");
    const defer = await deferOf(dir, "hold-subject-p");
    await plantCommandRecord(dir, {
      id,
      resolves: "hold-subject-p",
      subject: "other.tool",
      requestHash: defer.requestHash,
      policyHash: defer.policyHash,
    });
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-subject-p", approverId: "op", atMs: 2, via: "cli", id });
    } finally {
      cap.restore();
    }
    assert.equal(decisionsOf(dir).filter((row) => row.ref === id).length, 1);
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator" && row.ref !== id).length, 0);
    assert.equal(lastApproval(dir, "hold-subject-p")?.status, "pending");
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-ref-conflict"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-subject-p command-ref-conflict/);
  });

  it("a record whose request is not this request's stops with command-ref-conflict and writes no second record", async () => {
    const dir = tempDir("other-request");
    const id = "cccccccccccccccccccccccccccccccc";
    await holdRef(dir, "hold-request-p");
    const defer = await deferOf(dir, "hold-request-p");
    await plantCommandRecord(dir, {
      id,
      resolves: "hold-request-p",
      subject: defer.subject,
      requestHash: "0".repeat(64),
      policyHash: defer.policyHash,
    });
    const cap = captureStderr();
    try {
      await drainQueued(dir, { ref: "hold-request-p", approverId: "op", atMs: 2, via: "cli", id });
    } finally {
      cap.restore();
    }
    assert.equal(decisionsOf(dir).filter((row) => row.ref === id).length, 1);
    assert.equal(decisionsOf(dir).filter((row) => row.reasonCode === "approved-by-operator" && row.ref !== id).length, 0);
    assert.equal(lastApproval(dir, "hold-request-p")?.status, "pending");
    const applied = appliedRows(dir);
    assert.equal(applied.some((row) => row.result === "command-ref-conflict"), true, JSON.stringify(applied));
    assert.match(cap.text(), /verax-drain: hold-request-p command-ref-conflict/);
  });
});
