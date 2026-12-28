/**
 * A queued command whose apply answers hash-mismatch or unknown-ref is still
 * consumed. The applied log keeps that result, and stderr names the ref and
 * the result. An unreadable work file names the found, taken, and kept paths.
 */
import { strict as assert } from "node:assert";
import fs, { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  approvalsLogFor,
  drainApprovalCommands,
  enqueueApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const POLICY = {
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
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads need the read scope." },
  ],
} as const;

const putPrincipal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const readPrincipal = { brain: "brain-1", scopes: new Set(["verax:read"]) };

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-drain-applied-${label}-`));
}

function jsonl(path: string): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as unknown);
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

describe("drain applied results", { concurrency: 1 }, () => {
  it("a queued hash-mismatch is consumed, recorded with that result, and named on stderr", async () => {
    const dir = tempDir("mismatch");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const cap = captureStderr();
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-mismatch",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        { name: "memory.put", arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 } },
        putPrincipal,
      );
      const pending = (await proxy.approvals.listPending())[0];
      assert.ok(pending);
      const other = { id: "n1", body: "other", source: { kind: "t" }, validUntilMs: 9_999 };
      await proxy.approvals.append({
        ...pending,
        args: other,
        forwardedArgs: other,
      });
      enqueueApprovalCommand(dir, { ref: "hold-mismatch", approverId: "op", atMs: Date.now(), via: "cli" });
      await proxy.call({ name: "memory.get", arguments: { id: "missing" } }, readPrincipal);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.equal(applied.length, 1);
      assert.equal(applied[0]?.ref, "hold-mismatch");
      assert.equal(applied[0]?.result, "hash-mismatch");
      assert.match(cap.text(), /verax-drain: hold-mismatch hash-mismatch/);
      const still = await approvalsLogFor(ledger).get("hold-mismatch");
      assert.equal(still?.status, "pending");
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queued unknown-ref is consumed, recorded with that result, and named on stderr", async () => {
    const dir = tempDir("unknown");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const cap = captureStderr();
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "unused",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      enqueueApprovalCommand(dir, { ref: "no-such-hold", approverId: "op", atMs: Date.now(), via: "cli" });
      await proxy.call({ name: "memory.get", arguments: { id: "missing" } }, readPrincipal);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.equal(applied.length, 1);
      assert.equal(applied[0]?.ref, "no-such-hold");
      assert.equal(applied[0]?.result, "unknown-ref");
      assert.match(cap.text(), /verax-drain: no-such-hold unknown-ref/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queued command that is not approved is recorded with its result and named on stderr, whatever the reason", async () => {
    const dir = tempDir("refused");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      const reasons = ["budget-exceeded", "rule-missing", "snapshot-missing", "halted", "expired", "already-resolved", "model-roster-invalid:line 1\u001b[2J"];
      for (const ref of ["given", ...reasons]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      await drainApprovalCommands(dir, async ({ ref }) => (ref === "given" ? { ok: true, allowRef: "a" } : { ok: false, reason: ref }), ledger);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.deepEqual(applied.map(({ ref, result }) => [ref, result]), [["given", undefined], ...reasons.map((reason) => [reason, reason])]);
      const said = cap.text().split("\n");
      assert.deepEqual(said.slice(0, -2), reasons.slice(0, -1).map((reason) => `verax-drain: ${reason} ${reason}`));
      assert.match(said.at(-2)!, /^verax-drain: model-roster-invalid:line 1[^\u001b]+ model-roster-invalid:line 1[^\u001b]+$/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that fails is named on stderr with where it is kept, and the next one is applied", async () => {
    const dir = tempDir("failed");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      for (const ref of ["r-1", "r-2"]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      appendFileSync(join(dir, "approval-commands.jsonl"), '{"ref":"r-3"');
      const applied: string[] = [];
      await drainApprovalCommands(dir, async ({ ref }) => {
        if (ref === "r-1") throw new Error("EIO: i/o error, write");
        applied.push(ref);
      }, ledger);
      assert.deepEqual(applied, ["r-2"]);
      assert.equal(jsonl(join(dir, "approval-commands.poison.jsonl")).length, 2);
      const [first, last, ...rest] = cap.text().split("\n");
      assert.equal(first, "verax-drain: r-1 failed and is kept in approval-commands.poison.jsonl: EIO: i/o error, write");
      assert.match(last!, /^verax-drain: line 3 failed and is kept in approval-commands\.poison\.jsonl: ./);
      assert.deepEqual(rest, [""]);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that was applied is not kept as a failed one when its line cannot be written", async () => {
    const dir = tempDir("unnoted");
    const notes = join(dir, "approval-commands.applied.jsonl");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      for (const ref of ["r-1", "r-2"]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      const applied: string[] = [];
      const drain = () => drainApprovalCommands(dir, async ({ ref }) => void applied.push(ref), ledger);
      await withFs("openSync", (real, ...args) => {
        if (args[0] === notes) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
        return real(...args);
      }, async () => {
        await drain();
        await drain();
      });
      assert.deepEqual(applied, ["r-1", "r-2"]);
      assert.equal(existsSync(join(dir, "approval-commands.poison.jsonl")), false);
      assert.match(cap.text(), /^verax-drain: r-1 is done, but approval-commands\.applied\.jsonl could not be written: .+\nverax-drain: r-2 is done/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that comes twice has one answer, also when it was refused or failed, and after a restart", async () => {
    for (const first of ["refused", "failed"]) {
      const dir = tempDir("twice");
      const cap = captureStderr();
      const asked: string[] = [];
      const command = { ref: "r-1", approverId: "op", atMs: 1, id: "ab".repeat(16) };
      // What stopped the first is over when the second comes: a model list was repaired, a new day has a new budget.
      const apply = async ({ ref }: { ref: string }) => {
        asked.push(ref);
        if (asked.length > 1) return { ok: true, allowRef: "a" } as const;
        if (first === "failed") throw new Error("EIO: i/o error, write");
        return { ok: false, reason: "budget-exceeded" } as const;
      };
      try {
        for (const times of [2, 1]) {
          const ledger = new FileLedger(dir);
          try {
            for (let n = 0; n < times; n += 1) enqueueApprovalCommand(dir, command);
            await drainApprovalCommands(dir, apply, ledger);
          } finally {
            await ledger.close();
          }
        }
        assert.deepEqual(asked, ["r-1"], first);
        const notes = ["applied", "poison"].flatMap((name) => jsonl(join(dir, `approval-commands.${name}.jsonl`)));
        assert.equal(notes.length, 1, first);
        const said = cap.text().split("\n");
        assert.deepEqual(said.slice(1), [...Array<string>(2).fill("verax-drain: r-1 came again; its first answer stands"), ""], first);
        // The same id under another ref is not the same command.
        const ledger = new FileLedger(dir);
        try {
          enqueueApprovalCommand(dir, { ...command, ref: "r-2" });
          await drainApprovalCommands(dir, apply, ledger);
        } finally {
          await ledger.close();
        }
        assert.deepEqual(asked, ["r-1", "r-2"], first);
      } finally {
        cap.restore();
      }
    }
  });

  it("a command that comes again while the first is being answered gets no answer of its own", async () => {
    const dir = tempDir("meanwhile");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    const command = { ref: "r-1", approverId: "op", atMs: 1, id: "ab".repeat(16) };
    let asked = 0;
    let answer = (): void => undefined;
    const held = new Promise<void>((done) => (answer = done));
    const drain = (): Promise<void> =>
      drainApprovalCommands(dir, async () => {
        asked += 1;
        await held;
        return { ok: false, reason: "budget-exceeded" };
      }, ledger);
    try {
      enqueueApprovalCommand(dir, command);
      const first = drain();
      while (asked === 0) await new Promise((go) => setImmediate(go));
      enqueueApprovalCommand(dir, command);
      const second = drain();
      await new Promise((go) => setTimeout(go, 20));
      answer();
      await Promise.all([first, second]);
      assert.equal(asked, 1);
      assert.equal(jsonl(join(dir, "approval-commands.applied.jsonl")).length, 1);
      assert.match(cap.text(), /verax-drain: r-1 came again; its first answer stands/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queue waits while the answers that were given cannot be read", async () => {
    for (const file of ["applied", "poison"]) {
      const dir = tempDir("unread");
      const ledger = new FileLedger(dir);
      const cap = captureStderr();
      const asked: string[] = [];
      const command = { ref: "r-1", approverId: "op", atMs: 1, id: "ab".repeat(16) };
      const drain = (): Promise<void> =>
        drainApprovalCommands(dir, async ({ ref }) => {
          asked.push(ref);
          if (file === "poison") throw new Error("no luck");
          return { ok: false, reason: "budget-exceeded" };
        }, ledger);
      try {
        enqueueApprovalCommand(dir, command);
        await drain();
        enqueueApprovalCommand(dir, command);
        enqueueApprovalCommand(dir, { ...command, ref: "r-2" });
        const unread = (): Promise<void> =>
          withFs("readFileSync", (real, ...args) => {
            if (String(args[0]).endsWith(`${file}.jsonl`)) throw Object.assign(new Error("EIO: i/o error, read"), { code: "EIO" });
            return real(...args);
          }, drain);
        const told = (): number => cap.text().split("verax-drain: the queue waits, the answers given so far cannot be read: EIO: i/o error, read\n").length - 1;
        await unread();
        await unread();
        assert.deepEqual(asked, ["r-1"], file);
        assert.equal(told(), 1);
        await drain();
        assert.deepEqual(asked, ["r-1", "r-2"], file);
        // It went on, so another wait is told of again.
        enqueueApprovalCommand(dir, { ...command, ref: "r-3" });
        await unread();
        assert.equal(told(), 2);
      } finally {
        cap.restore();
        await ledger.close();
      }
    }
  });

  it("a command that failed, and that the disk did not take among the failed ones, is asked again", async () => {
    const dir = tempDir("asked-again");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    let asked = 0;
    const drain = (): Promise<void> =>
      drainApprovalCommands(dir, async () => {
        asked += 1;
        if (asked === 1) throw new Error("no luck");
      }, ledger);
    try {
      enqueueApprovalCommand(dir, { ref: "r-1", approverId: "op", atMs: 1 });
      const full = (real: (...args: unknown[]) => unknown, ...args: unknown[]): unknown => {
        if (String(args[0]).endsWith("poison.jsonl")) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
        return real(...args);
      };
      await assert.rejects(withFs("openSync", full, drain), /EIO/);
      await drain();
      assert.equal(asked, 2);
      assert.deepEqual(work(dir), []);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that failed is asked again once somebody takes it from there and queues it, and not before", async () => {
    for (const again of [false, true]) {
      const dir = tempDir("taken-out");
      const poison = join(dir, "approval-commands.poison.jsonl");
      const ledger = new FileLedger(dir);
      const cap = captureStderr();
      const command = { ref: "r-1", approverId: "op", atMs: 1, id: "ab".repeat(16) };
      let asked = 0;
      const drain = (): Promise<void> =>
        drainApprovalCommands(dir, async () => {
          asked += 1;
          if (asked === 1) throw new Error("no luck");
          if (asked > 2) return;
          // It comes once more while it is at work.
          enqueueApprovalCommand(dir, command);
          await drain();
        }, ledger);
      try {
        enqueueApprovalCommand(dir, command);
        await drain();
        if (again) {
          enqueueApprovalCommand(dir, command);
          await drain();
        }
        assert.equal(asked, 1);
        const [{ line }] = jsonl(poison) as [{ line: string }];
        writeFileSync(poison, "");
        appendFileSync(join(dir, "approval-commands.jsonl"), `${line}\n`);
        await drain();
        assert.equal(asked, 2, cap.text());
        // It has its answer now.
        enqueueApprovalCommand(dir, command);
        await drain();
        assert.equal(asked, 2);
        assert.deepEqual([jsonl(poison), jsonl(join(dir, "approval-commands.applied.jsonl")), work(dir)], [[], [command], []]);
      } finally {
        cap.restore();
        await ledger.close();
      }
    }
  });

  /** `fs` with this function in it while `run` runs. */
  async function withFs<T>(name: "readFileSync" | "openSync" | "closeSync" | "fsyncSync", fake: (real: (...args: unknown[]) => unknown, ...args: unknown[]) => unknown, run: () => T | Promise<T>): Promise<T> {
    const real = fs[name] as (...args: unknown[]) => unknown;
    (fs as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => fake(real, ...args);
    syncBuiltinESMExports();
    try {
      return await run();
    } finally {
      (fs as unknown as Record<string, unknown>)[name] = real;
      syncBuiltinESMExports();
    }
  }
  const work = (dir: string): string[] => readdirSync(dir).filter((name) => /^approval-commands\.(?:processing|drain|unreadable)-/.test(name));

  it("a queue that another program has open for a moment is read once it lets go", async () => {
    const dir = tempDir("in-use");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    let left = 3;
    const applied: string[] = [];
    try {
      enqueueApprovalCommand(dir, { ref: "r-1", approverId: "op", atMs: 1 });
      await withFs("readFileSync", (real, path, ...rest) => {
        if (/approval-commands\.drain-/.test(String(path)) && (left -= 1) >= 0) throw Object.assign(new Error("EBUSY: resource busy or locked, open"), { code: "EBUSY" });
        return real(path, ...rest);
      }, () => drainApprovalCommands(dir, async ({ ref }) => void applied.push(ref), ledger));
      assert.deepEqual([applied, cap.text(), work(dir)], [["r-1"], "", []]);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queue that could not be read is tried again by the next start, and once by each", async () => {
    const dir = tempDir("again");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    const applied: string[] = [];
    const drain = (): Promise<void> => drainApprovalCommands(dir, async ({ ref }) => void applied.push(ref), ledger);
    try {
      writeFileSync(join(dir, `approval-commands.unreadable-1-${"0".repeat(16)}`), '{"ref":"r-1","approverId":"op","atMs":1}\n');
      mkdirSync(join(dir, `approval-commands.unreadable-2-${"0".repeat(16)}`));
      writeFileSync(join(dir, "approval-commands.unreadable-mine"), "not a name the body writes\n");
      await drain();
      await drain();
      assert.deepEqual(applied, ["r-1"]);
      assert.equal(cap.text().split("\n").length, 2, cap.text());
      assert.equal(work(dir).length, 2);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that may not be on the disk is not called queued, and the answer says that it may be applied", async () => {
    const dir = tempDir("sync");
    const say = (): void => enqueueApprovalCommand(dir, { ref: "r-1", approverId: "op", atMs: 1 });
    const failing = (real: (...args: unknown[]) => unknown, ...args: unknown[]): never => {
      real(...args);
      throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
    };
    await assert.rejects(withFs("fsyncSync", failing, say), /^Error: EIO: i\/o error, fsync; the command may have been written, and be applied$/);
    assert.equal((jsonl(join(dir, "approval-commands.jsonl"))[0] as { ref: string }).ref, "r-1");
    // Once it is there, a handle that does not close says nothing about it.
    await withFs("closeSync", failing, say);
    assert.equal(jsonl(join(dir, "approval-commands.jsonl")).length, 2);
    // What was never opened holds no command.
    const shut = (): never => {
      throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
    };
    await assert.rejects(withFs("openSync", shut, say), /^Error: EIO: i\/o error, open$/);
  });

  it("an unreadable work file names the found name, the taken name, and the kept path", async () => {
    const dir = tempDir("unreadable");
    const found = "approval-commands.processing-1-1";
    mkdirSync(join(dir, found));
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      await drainApprovalCommands(dir, async () => undefined, ledger);
      const text = cap.text();
      assert.match(text, /verax-drain: unreadable found=/);
      assert.match(text, new RegExp(`found=${found}`));
      assert.match(text, /taken=.*approval-commands\.drain-/);
      assert.match(text, /kept=/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });
});
