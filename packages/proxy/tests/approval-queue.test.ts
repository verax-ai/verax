import { strict as assert } from "node:assert";
import fs, { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { decisionRecordHash } from "@cedulon/core";

import {
  approvalFs,
  approvePending,
  drainApprovalCommands,
  drainMetrics,
  enqueueApprovalCommand,
} from "../src/approvals.ts";
import { explain } from "../src/explain.ts";
import { effectDescriptor, sha256Canonical } from "../src/hash.ts";
import { FileLedger, MemoryLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./helpers.ts";

const APPROVE_POLICY = {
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

const principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "hello", source: { kind: "test" }, validUntilMs: 9_999 },
};

const MIXED_POLICY = {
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
    {
      id: "memory-get",
      tool: "memory.get",
      requires: ["verax:read"],
      text: "Reading memory needs the read scope.",
    },
  ],
} as const;

function proxyOf(opts: {
  ledger: MemoryLedger;
  now: () => number;
  nonce: () => string;
  policy?: unknown;
  inner?: () => Promise<{ content: { type: "text"; text: string }[]; isError: boolean }>;
}) {
  let innerCalls = 0;
  const proxy = createProxy({
    policy: loadPolicy(opts.policy ?? APPROVE_POLICY),
    effectSigner: EFFECT_SIGNER,
    ledger: opts.ledger,
    now: opts.now,
    nonce: opts.nonce,
    inner: async () => {
      innerCalls += 1;
      return opts.inner
        ? opts.inner()
        : { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
  return { proxy, innerCalls: () => innerCalls };
}

/** What it answers, and what is said on stderr meanwhile. */
async function heard<T>(run: () => Promise<T>): Promise<{ outcome: T; said: string }> {
  const { write } = process.stderr;
  let said = "";
  process.stderr.write = ((text: string) => Boolean((said += text))) as typeof write;
  try {
    const outcome = await run();
    return { outcome, said };
  } finally {
    process.stderr.write = write;
  }
}

describe("approval queue", () => {
  it("a: mode approve writes a signed chained defer and does not call inner", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy, innerCalls } = proxyOf({
      ledger,
      now: tickingNow(100, 10),
      nonce: queuedNonce(["d1"]),
    });
    const out = await proxy.call(putCall, principal);
    assert.equal(out.isError, true);
    assert.match(out.content[0]?.text ?? "", /deferred:approval-required:d1/);
    assert.equal(innerCalls(), 0);
    const rec = (await ledger.decisions())[0]!;
    assert.equal(rec.claims.decision, "defer");
    assert.equal(rec.claims.reasonCode, "approval-required");
    assert.equal(rec.claims.ref, "d1");
    assert.equal(rec.claims.effectHash, null);
    assert.equal(rec.claims.prevRecordHash, null);
    const q = await proxy.approvals.listPending();
    assert.equal(q.length, 1);
    assert.equal(q[0]!.ref, "d1");
    assert.equal(q[0]!.ruleText, "Writes need operator approval.");
    assert.equal(q[0]!.subject, "memory.put");
  });

  it("b: approve is a second signed allow bound by requestHash", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow(100, 10);
    const { proxy } = proxyOf({ ledger, now, nonce: queuedNonce(["d1", "a1"]) });
    await proxy.call(putCall, principal);
    const defer = (await ledger.decisions())[0]!;
    const result = await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a1"]),
      ref: "d1",
      approverId: "op-1",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(result.ok, true);
    const recs = await ledger.decisions();
    assert.equal(recs.length, 2);
    assert.equal(recs[1]!.claims.decision, "allow");
    assert.equal(recs[1]!.claims.reasonCode, "approved-by-operator");
    assert.equal(recs[1]!.claims.requestHash, defer.claims.requestHash);
    assert.equal(recs[1]!.claims.prevRecordHash, decisionRecordHash(defer));
    const dispatched = { id: "n1", body: "hello", source: { kind: "test" }, validUntilMs: 9_999 };
    assert.equal(
      recs[1]!.claims.effectHash,
      sha256Canonical(effectDescriptor("memory.put", dispatched)),
    );
    assert.notEqual(recs[1]!.claims.effectHash, recs[1]!.claims.requestHash);
    // The operator's allow names the class of effect it releases, and it is the
    // subject that was held, not a constant: this call is not a spend.
    assert.equal(recs[1]!.claims.effectClass, "memory.put");
    assert.equal(defer.claims.effectClass, "memory.put");
    const inputs = await proxy.inputsLog.get(recs[1]!.claims.ref!);
    assert.equal(inputs?.approver?.id, "op-1");
    assert.equal(inputs?.approver?.via, "cli");
    assert.equal(inputs?.approver?.resolves, "d1");
    const snap = await proxy.approvals.get("d1");
    assert.equal(snap?.status, "approved");
    assert.equal(snap?.allowRef, "a1");
  });

  it("c: different arguments are a new defer", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy } = proxyOf({ ledger, now: tickingNow(), nonce: queuedNonce(["d1", "d2"]) });
    await proxy.call(putCall, principal);
    await proxy.call(
      { ...putCall, arguments: { ...putCall.arguments, body: "other" } },
      principal,
    );
    const recs = await ledger.decisions();
    assert.equal(recs.length, 2);
    assert.equal(recs[0]!.claims.decision, "defer");
    assert.equal(recs[1]!.claims.decision, "defer");
    assert.notEqual(recs[0]!.claims.requestHash, recs[1]!.claims.requestHash);
  });

  it("d: after TTL, approve writes deny expired", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 100;
    const { proxy } = proxyOf({
      ledger,
      now: () => t,
      nonce: queuedNonce(["d1", "e1"]),
    });
    await proxy.call(putCall, principal);
    t = 100 + 1_000 + 1;
    const result = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["e1"]),
      ref: "d1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions())[0]!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(result.ok, false);
    if (result.ok === false) assert.equal(result.reason, "expired");
    const recs = await ledger.decisions();
    assert.equal(recs[1]!.claims.decision, "deny");
    assert.equal(recs[1]!.claims.reasonCode, "expired");
    // A refusal names what it refused.
    assert.equal(recs[1]!.claims.effectClass, recs[0]!.claims.subject);
  });

  it("e: same _ref + same requestHash runs once and is answered from the ledger after that", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy, innerCalls } = proxyOf({
      ledger,
      now,
      nonce: queuedNonce(["gen1"]),
    });
    const call = { ...putCall, arguments: { ...putCall.arguments, _ref: "idem-1" } };
    await proxy.call(call, principal);
    await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a1"]),
      ref: "idem-1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions())[0]!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    const again = await proxy.call(call, principal);
    assert.equal(again.isError, false);
    // The hold, the operator's allow, and that the approval was taken up.
    assert.equal((await ledger.decisions()).length, 3);
    assert.equal(innerCalls(), 1);
    const replay = await proxy.call(call, principal);
    assert.equal(replay.isError, false);
    assert.equal((await ledger.decisions()).length, 3);
    assert.equal(innerCalls(), 1);
  });

  it("f: same _ref + different args is deny ref-reuse under a new nonce", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy } = proxyOf({ ledger, now: tickingNow(), nonce: queuedNonce(["n-reuse"]) });
    await proxy.call({ ...putCall, arguments: { ...putCall.arguments, _ref: "same" } }, principal);
    const out = await proxy.call(
      { ...putCall, arguments: { ...putCall.arguments, body: "swap", _ref: "same" } },
      principal,
    );
    assert.match(out.content[0]?.text ?? "", /denied:ref-reuse:n-reuse/);
    const recs = await ledger.decisions();
    assert.equal(recs.length, 2);
    assert.equal(recs[1]!.claims.reasonCode, "ref-reuse");
    assert.equal(recs[1]!.claims.ref, "n-reuse");
    assert.notEqual(recs[1]!.claims.ref, "same");
  });

  it("g: invalid _ref is deny ref-invalid with a generated ref", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy } = proxyOf({ ledger, now: tickingNow(), nonce: queuedNonce(["n-bad"]) });
    const out = await proxy.call(
      { ...putCall, arguments: { ...putCall.arguments, _ref: "bad ref!" } },
      principal,
    );
    assert.match(out.content[0]?.text ?? "", /denied:ref-invalid:n-bad/);
    assert.equal((await ledger.decisions())[0]!.claims.ref, "n-bad");
  });

  it("h: explain pair shows defer and allow", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy } = proxyOf({ ledger, now, nonce: queuedNonce(["d1"]) });
    await proxy.call(putCall, principal);
    await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a1"]),
      ref: "d1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions())[0]!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    const fromDefer = await explain(ledger, "d1");
    assert.equal(fromDefer.pair?.defer?.claims.ref, "d1");
    assert.equal(fromDefer.pair?.resolution?.claims.ref, "a1");
    const fromAllow = await explain(ledger, "a1");
    assert.equal(fromAllow.pair?.defer?.claims.ref, "d1");
    assert.equal(fromAllow.pair?.resolution?.claims.decision, "allow");
  });

  it("i: an interleaved decision still pairs and a second approve is refused", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy } = proxyOf({
      ledger,
      now,
      nonce: queuedNonce(["d1", "g1", "a1", "a2"]),
      policy: MIXED_POLICY,
    });
    await proxy.call(putCall, principal);
    await proxy.call(
      { name: "memory.get", arguments: { id: "x" } },
      { brain: "brain-1", scopes: new Set(["verax:read"]) },
    );
    const defer = (await ledger.decisions())[0]!;
    const first = await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a1"]),
      ref: "d1",
      approverId: "op-1",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(first.ok, true);
    const second = await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a2"]),
      ref: "d1",
      approverId: "op-1",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(second.ok, false);
    if (second.ok === false) assert.equal(second.reason, "already-resolved");
    const recs = await ledger.decisions();
    assert.equal(recs.filter((d) => d.claims.reasonCode === "approved-by-operator").length, 1);
    const fromDefer = await explain(ledger, "d1");
    assert.equal(fromDefer.pair?.resolution?.claims.ref, "a1");
    const allowInputs = await proxy.inputsLog.get("a1");
    assert.equal(allowInputs?.approver?.resolves, "d1");
    const snap = await proxy.approvals.get("d1");
    assert.equal(snap?.status, "approved");
    assert.equal(snap?.allowRef, "a1");
  });

  it("j: a second _ref for the same command does not ride the first approval", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy, innerCalls } = proxyOf({
      ledger,
      now,
      nonce: queuedNonce(["gen"]),
    });
    const args = putCall.arguments;
    await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "s1" } }, principal);
    await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "s2" } }, principal);
    await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a1"]),
      ref: "s1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions())[0]!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    const out = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "s2" } }, principal);
    assert.match(out.content[0]?.text ?? "", /deferred:approval-required:s2/);
    assert.equal(innerCalls(), 0);
    const snap = await proxy.approvals.get("s2");
    assert.equal(snap?.status, "pending");
  });

  it("k: drain renames first so a later enqueue is not unlinked", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-drain-"));
    enqueueApprovalCommand(dir, { ref: "a", approverId: "op", atMs: 1 });
    const ledger = new FileLedger(dir);
    const seen: string[] = [];
    try {
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.ref);
          if (cmd.ref === "a") enqueueApprovalCommand(dir, { ref: "b", approverId: "op", atMs: 2 });
        },
        ledger,
      );
    } finally {
      await ledger.close();
    }
    assert.deepEqual(seen, ["a"]);
    assert.equal(existsSync(join(dir, "approval-commands.jsonl")), true);
    assert.match(readFileSync(join(dir, "approval-commands.jsonl"), "utf8"), /"ref":"b"/);
  });

  /** While `run` queues a command as on `platform`, `then` follows each time the queue is opened, or something is written, up to `times`. */
  function whileQueued(platform: string, step: "openSync" | "writeSync", times: number, then: () => void, run: () => void): void {
    const real = { openSync: fs.openSync, writeSync: fs.writeSync };
    const own = process.platform;
    const meets = (at: string): void => {
      if (at !== step || times <= 0) return;
      times -= 1;
      then();
    };
    fs.openSync = ((path: string, ...rest: [string, number]) => {
      const fd = real.openSync(path, ...rest);
      if (String(path).endsWith("approval-commands.jsonl")) meets("openSync");
      return fd;
    }) as typeof fs.openSync;
    fs.writeSync = ((fd: number, bytes: Buffer) => {
      const took = real.writeSync(fd, bytes);
      meets("writeSync");
      return took;
    }) as typeof fs.writeSync;
    syncBuiltinESMExports();
    Object.defineProperty(process, "platform", { value: platform });
    try {
      run();
    } finally {
      Object.defineProperty(process, "platform", { value: own });
      Object.assign(fs, real);
      syncBuiltinESMExports();
    }
  }
  const say = (dir: string, ref: string): void => enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });

  for (const platform of new Set([process.platform, "linux"])) {
    it(`k2: two commands that make the queue at the same moment both stand in it (${platform})`, () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-queue-new-"));
      whileQueued(platform, "openSync", 1, () => say(dir, "b"), () => say(dir, "a"));
      const lines = readFileSync(join(dir, "approval-commands.jsonl"), "utf8").trimEnd().split("\n");
      assert.deepEqual(lines.map((line) => (JSON.parse(line) as { ref: string }).ref), ["b", "a"]);
    });

    for (const step of ["openSync", "writeSync"] as const) {
      it(`k3: a command is applied also when the queue is taken after its ${step} (${platform})`, async () => {
        const dir = mkdtempSync(join(tmpdir(), "verax-queue-taken-"));
        const ledger = new FileLedger(dir);
        const applied: [id: string, ref: string][] = [];
        const take = (): Promise<void> => drainApprovalCommands(dir, async ({ id, ref }) => void applied.push([id!, ref]), ledger);
        try {
          say(dir, "a");
          let taking = Promise.resolve();
          whileQueued(platform, step, 1, () => void (taking = take()), () => say(dir, "b"));
          await taking;
          await take();
        } finally {
          await ledger.close();
        }
        // It can come twice. The body knows a command by its id, and gives the first answer again.
        assert.deepEqual([...new Map(applied).values()], ["a", "b"]);
      });
    }

    it(`k4: a command that finds the queue taken each time is refused, and not called queued (${platform})`, () => {
      // On Windows it is asked after the write alone whether the queue still has its name.
      const steps = { openSync: platform === "win32", writeSync: true } as const;
      for (const step of ["openSync", "writeSync"] as const) {
        const dir = mkdtempSync(join(tmpdir(), "verax-queue-gone-"));
        let n = 0;
        const take = (): void => fs.renameSync(join(dir, "approval-commands.jsonl"), join(dir, `taken-${(n += 1)}`));
        const said = `approval-commands\\.jsonl was taken each time it was opened${steps[step] ? "; the command may have been written, and be applied" : ""}$`;
        assert.throws(() => whileQueued(platform, step, Infinity, take, () => say(dir, "a")), new RegExp(said));
        assert.ok(n > 1 && n < 200, `${n}`);
      }
    });
  }

  it("k5: a file that had the name of the queue, and has only another by now, is not written", () => {
    for (const next of [undefined, ""]) {
      const dir = mkdtempSync(join(tmpdir(), "verax-queue-link-"));
      const queue = join(dir, "approval-commands.jsonl");
      const other = join(mkdtempSync(join(tmpdir(), "verax-queue-other-")), "other");
      writeFileSync(other, "not a command\n");
      fs.linkSync(other, queue);
      assert.throws(() => whileQueued("linux", "openSync", 0, () => undefined, () => say(dir, "a")), /is not a single-link file/);
      const change = (): void => {
        fs.unlinkSync(queue);
        if (next !== undefined) writeFileSync(queue, next);
      };
      whileQueued("linux", "openSync", 1, change, () => say(dir, "a"));
      assert.equal(readFileSync(other, "utf8"), "not a command\n");
      assert.equal((JSON.parse(readFileSync(queue, "utf8")) as { ref: string }).ref, "a");
    }
  });

  it("l: an approval that is signed stands, and a retry repairs its row", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy, innerCalls } = proxyOf({ ledger, now, nonce: queuedNonce(["unused"]) });
    const call = { ...putCall, arguments: { ...putCall.arguments, _ref: "r1" } };
    await proxy.call(call, principal);
    const policyHash = (await ledger.decisions())[0]!.claims.policyHash;
    const orig = proxy.approvals.updateStatus.bind(proxy.approvals);
    let armed = true;
    proxy.approvals.updateStatus = async (...args: Parameters<typeof orig>) => {
      if (armed) {
        armed = false;
        throw new Error("EIO: i/o error, write");
      }
      return orig(...args);
    };
    const { outcome, said } = await heard(() =>
      approvePending({
        ledger,
        now,
        nonce: queuedNonce(["a1"]),
        ref: "r1",
        approverId: "op-1",
        via: "cli",
        policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      }),
    );
    assert.deepEqual(outcome, { ok: true, allowRef: "a1" });
    assert.equal(said, "verax: r1 is approved, but approvals.jsonl does not say so yet: EIO: i/o error, write\n");
    assert.equal((await proxy.approvals.get("r1"))?.status, "pending");
    const retry = await proxy.call(call, principal);
    assert.equal(retry.isError, false);
    assert.equal(innerCalls(), 1);
    const second = await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["a2"]),
      ref: "r1",
      approverId: "op-1",
      via: "cli",
      policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(second.ok, false);
    if (second.ok === false) assert.equal(second.reason, "already-resolved");
    assert.equal((await proxy.approvals.listPending()).length, 0);
    const snap = await proxy.approvals.get("r1");
    assert.equal(snap?.status, "approved");
    assert.equal(snap?.allowRef, "a1");
  });

  it("a queued approval that is signed is not kept among the failed ones", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-signed-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const row = join(dir, "approvals.jsonl");
    const lines = (name: string): string[] => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8").split("\n").filter(Boolean) : []);
    let n = 0;
    const { proxy, innerCalls } = proxyOf({ ledger: ledger as unknown as MemoryLedger, now: tickingNow(), nonce: () => `n-${++n}` });
    const held = { ...putCall, arguments: { ...putCall.arguments, _ref: "r1" } };
    const other = { ...putCall, arguments: { ...putCall.arguments, id: "n2", _ref: "r2" } };
    const { open } = ledgerFs;
    try {
      await proxy.call(held, principal);
      enqueueApprovalCommand(dir, { ref: "r1", approverId: "op-1", atMs: 1 });
      ledgerFs.open = async (...args: Parameters<typeof open>) => {
        if (args[0] === row) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
        return open(...args);
      };
      // Another call takes the queue. It is held as well, and its own row cannot be written either.
      const { said } = await heard(() => proxy.call(other, principal).catch(() => undefined));
      ledgerFs.open = open;
      assert.match(said, /^verax: r1 is approved, but approvals\.jsonl does not say so yet: EIO: i\/o error, open\n/);
      assert.doesNotMatch(said, /verax-drain/);
      assert.deepEqual(lines("approval-commands.poison.jsonl"), []);
      assert.equal(lines("approval-commands.applied.jsonl").length, 1);
      assert.equal(lines("approvals.jsonl").length, 1);
      // Nothing is asked of the operator again, and what was approved runs once.
      assert.equal((await proxy.call(held, principal)).isError, false);
      assert.equal((await proxy.call(held, principal)).isError, false);
      assert.equal(innerCalls(), 1);
      assert.equal((await proxy.approvals.get("r1"))?.status, "approved");
      // The same command, sent again under another id, finds it approved.
      enqueueApprovalCommand(dir, { ref: "r1", approverId: "op-1", atMs: 2 });
      const again = await heard(() => proxy.call(held, principal));
      assert.equal(again.said, "verax-drain: r1 already-resolved\n");
    } finally {
      ledgerFs.open = open;
      await ledger.close();
    }
  });

  it("whoever finds it approved is told so, also while the row still cannot be written", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy } = proxyOf({ ledger, now, nonce: queuedNonce(["unused"]) });
    await proxy.call({ ...putCall, arguments: { ...putCall.arguments, _ref: "r1" } }, principal);
    const policyHash = (await ledger.decisions())[0]!.claims.policyHash;
    let why = "EIO: i/o error, write";
    proxy.approvals.updateStatus = async () => {
      throw new Error(why);
    };
    const commandId = "ab".repeat(16);
    const approve = (id?: string) =>
      approvePending({
        ledger,
        now,
        nonce: () => "unused",
        ref: "r1",
        approverId: "op-1",
        via: "cli",
        policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
        ...(id === undefined ? {} : { commandId: id }),
      });
    const first = await heard(() => approve(commandId));
    assert.equal(first.outcome.ok, true);
    const { outcome: same } = await heard(() => approve(commandId));
    assert.deepEqual(same, first.outcome);
    const { outcome: another } = await heard(() => approve());
    assert.equal(another.ok, false);
    if (!another.ok) assert.equal(another.reason, "already-resolved");
    // Without the lock nobody may go on, whatever was signed before.
    why = "ledger-lost-lock";
    await assert.rejects(approve(commandId), { message: "ledger-lost-lock" });
    await assert.rejects(approve(), { message: "ledger-lost-lock" });
  });

  it("m: expiry crash does not write a second expired record", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 100;
    const { proxy } = proxyOf({
      ledger,
      now: () => t,
      nonce: queuedNonce(["e1", "e2"]),
    });
    const call = { ...putCall, arguments: { ...putCall.arguments, _ref: "m1" } };
    await proxy.call(call, principal);
    const orig = proxy.approvals.updateStatus.bind(proxy.approvals);
    let armed = true;
    proxy.approvals.updateStatus = async (...args: Parameters<typeof orig>) => {
      if (armed) {
        armed = false;
        throw new Error("simulated crash after ledger append");
      }
      return orig(...args);
    };
    t = 100 + 1_000 + 1;
    await assert.rejects(() => proxy.call(call, principal), /simulated crash after ledger append/);
    const second = await proxy.call(call, principal);
    assert.match(second.content[0]?.text ?? "", /denied:expired:e1/);
    const expired = (await ledger.decisions()).filter((d) => d.claims.reasonCode === "expired");
    assert.equal(expired.length, 1);
    assert.equal(expired[0]!.claims.ref, "e1");
  });

  it("n: a truncated queue line is poisoned and drain stays usable", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-poison-"));
    writeFileSync(join(dir, "approval-commands.jsonl"), '{"ref":"a","approverId":"op","atMs":1}\n{"ref":"b"', "utf8");
    const ledger = new FileLedger(dir);
    const seen: string[] = [];
    try {
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(seen, ["a"]);
      const poisonPath = join(dir, "approval-commands.poison.jsonl");
      assert.equal(existsSync(poisonPath), true);
      const poison = readFileSync(poisonPath, "utf8")
        .trim()
        .split("\n")
        .filter((line) => line !== "");
      assert.equal(poison.length, 1);
      const leftover = readdirSync(dir).filter((n) => n.startsWith("approval-commands"));
      assert.equal(
        leftover.some((n) => n.startsWith("approval-commands.processing-")),
        false,
      );
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(seen, ["a"]);
    } finally {
      await ledger.close();
    }
  });

  it("o: lazy expiry written by the proxy claims via proxy", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 100;
    const { proxy } = proxyOf({
      ledger,
      now: () => t,
      nonce: queuedNonce(["e1"]),
    });
    const call = { ...putCall, arguments: { ...putCall.arguments, _ref: "x1" } };
    await proxy.call(call, principal);
    t = 100 + 1_000 + 1;
    const out = await proxy.call(call, principal);
    assert.match(out.content[0]?.text ?? "", /denied:expired:e1/);
    const inputs = await proxy.inputsLog.get("e1");
    assert.equal(inputs?.approver?.via, "proxy");
    assert.equal(inputs?.approver?.id, "verax-proxy");
    assert.equal(inputs?.approver?.resolves, "x1");
  });

  it("p: an approval queued while the ledger was locked still claims via cli", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-drain-via-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(APPROVE_POLICY),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(100, 1),
        nonce: queuedNonce(["d1", "a1", "d2"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      // What `verax approve` leaves behind when the body holds the lock.
      enqueueApprovalCommand(dir, { ref: "d1", approverId: "op", atMs: 150, via: "cli" });
      await proxy.call(putCall, principal);
      const allow = (await ledger.decisions()).find((row) => row.claims.reasonCode === "approved-by-operator");
      assert.ok(allow?.claims.ref);
      const inputs = await proxy.inputsLog.get(allow.claims.ref);
      assert.equal(inputs?.approver?.resolves, "d1");
      assert.equal(inputs?.approver?.via, "cli");
    } finally {
      ledger.close();
    }
  });

  it("p2: a queued command with no via is applied as cli-script", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-drain-via-old-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(APPROVE_POLICY),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(100, 1),
        nonce: queuedNonce(["d1", "a1", "d2"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, principal);
      enqueueApprovalCommand(dir, { ref: "d1", approverId: "op", atMs: 150 });
      await proxy.call(putCall, principal);
      const allow = (await ledger.decisions()).find((row) => row.claims.reasonCode === "approved-by-operator");
      assert.ok(allow?.claims.ref);
      const inputs = await proxy.inputsLog.get(allow.claims.ref);
      assert.equal(inputs?.approver?.resolves, "d1");
      assert.equal(inputs?.approver?.via, "cli-script");
    } finally {
      ledger.close();
    }
  });

  it("S2-8: a busy rename writes stderr and increments a counter", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-drain-busy-"));
    enqueueApprovalCommand(dir, { ref: "a", approverId: "op", atMs: 1 });
    const ledger = new FileLedger(dir);
    const orig = approvalFs.renameSync;
    const before = drainMetrics.renameBusy;
    const writes: string[] = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => {
      writes.push(String(chunk));
      return (origWrite as (c: string | Uint8Array, ...a: unknown[]) => boolean)(chunk, ...rest);
    }) as typeof process.stderr.write;
    approvalFs.renameSync = () => {
      const err = new Error("busy") as NodeJS.ErrnoException;
      err.code = "EBUSY";
      throw err;
    };
    try {
      const seen: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(seen, []);
      assert.equal(drainMetrics.renameBusy, before + 1);
      assert.ok(writes.some((w) => /verax-drain: rename-busy EBUSY count=/.test(w)));
    } finally {
      approvalFs.renameSync = orig;
      process.stderr.write = origWrite;
      await ledger.close();
    }
  });
});
