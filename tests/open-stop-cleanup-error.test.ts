/**
 * An open or load that stops keeps its own error when cleanup throws or
 * rejects. The cleanup failure is named on stderr. A stop with no cleanup
 * failure writes nothing extra there.
 */
import { strict as assert } from "node:assert";
import { createServer, type Server } from "node:http";
import fs, {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { FileLedger } from "@verax-ai/proxy";
import { writeAlarmOutbox } from "../packages/body/src/alarm-outbox.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { FileLedger as SourceLedger } from "../packages/proxy/src/ledger.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const defaultPolicy = readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8");

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-cleanup-${label}-`));
}

function writePolicy(dir: string): string {
  const file = join(dir, "policy.json");
  writeFileSync(file, defaultPolicy.endsWith("\n") ? defaultPolicy : `${defaultPolicy}\n`);
  return file;
}

function lockPath(dir: string): string {
  return join(dir, "ledger.lock");
}

function dropLock(dir: string): void {
  try {
    unlinkSync(lockPath(dir));
  } catch {
    // The busy unlink left the file; a later start is not this test.
  }
}

function isNamed(err: unknown, expected: string): boolean {
  return err instanceof Error && err.message === expected;
}

function thrownMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

async function flushCleanup(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await Promise.resolve();
}

async function withStderr<T>(fn: () => T | Promise<T>): Promise<{ value?: T; error?: unknown; stderr: string }> {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    const value = await fn();
    await flushCleanup();
    return { value, stderr: chunks.join("") };
  } catch (error) {
    await flushCleanup();
    return { error, stderr: chunks.join("") };
  } finally {
    process.stderr.write = orig;
  }
}

function withBusyLock<T>(fn: () => T): T {
  const orig = fs.unlinkSync;
  fs.unlinkSync = ((path: fs.PathLike) => {
    if (String(path).replaceAll("\\", "/").endsWith("ledger.lock")) {
      const err = new Error("EBUSY: resource busy or locked, unlink") as NodeJS.ErrnoException;
      err.code = "EBUSY";
      throw err;
    }
    return orig(path);
  }) as typeof fs.unlinkSync;
  syncBuiltinESMExports();
  try {
    return fn();
  } finally {
    fs.unlinkSync = orig;
    syncBuiltinESMExports();
  }
}

async function receiver(): Promise<{
  url: string;
  attempts: () => number;
  close: () => Promise<void>;
}> {
  let attempts = 0;
  const server: Server = createServer((_req, res) => {
    attempts += 1;
    res.writeHead(500).end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}/alarm`,
    attempts: () => attempts,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function waitMs(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function poisonApprovals(dir: string): void {
  writeFileSync(join(dir, "approvals.jsonl"), '{"ref":"a","ref":"b"}\n');
}

function poisonMemory(dir: string): void {
  writeFileSync(join(dir, "memory-commits.jsonl"), '{"ref":"a","ref":"b"}\n');
}

function openBody(dir: string, file: string, alarmWebhookUrl?: string): void {
  const signers = loadOrCreateSigners(dir);
  createBodyServices({
    stateDir: dir,
    policyFile: file,
    recordSigner: signers.recordSigner,
    effectSigner: signers.effectSigner,
    ...(alarmWebhookUrl ? { alarmWebhookUrl, alarmRetryMs: 100 } : {}),
  });
}

describe("an open-time cleanup failure keeps the stop error", { concurrency: 1 }, () => {
  it("createProxy stop: lock removal EBUSY still yields the approvals name, stops alarms, and names the lock on stderr", async () => {
    const dir = tempDir("proxy-ebusy");
    const file = writePolicy(dir);
    loadOrCreateSigners(dir);
    poisonApprovals(dir);
    const hook = await receiver();
    writeAlarmOutbox(dir, {
      payload: { eventId: "11111111-1111-4111-8111-111111111111" },
      sig: "pending",
    });
    try {
      const seen = await withStderr(() => {
        withBusyLock(() => {
          openBody(dir, file, hook.url);
        });
      });
      assert.equal(isNamed(seen.error, "approvals-line-repeated-member:approvals.jsonl:1"), true, thrownMessage(seen.error));
      assert.match(seen.stderr, /EBUSY/);
      assert.equal(
        seen.stderr.includes(lockPath(dir)) || seen.stderr.includes(lockPath(dir).replaceAll("\\", "/")),
        true,
        seen.stderr,
      );
      await waitMs(80);
      const afterStop = hook.attempts();
      await waitMs(350);
      assert.equal(hook.attempts(), afterStop, "alarm delivery kept running after the refused open");
    } finally {
      dropLock(dir);
      await hook.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("createProxy stop: a rejected ledger.close still yields the approvals name, stops alarms, and names the close on stderr", async () => {
    const dir = tempDir("proxy-close-reject");
    const file = writePolicy(dir);
    loadOrCreateSigners(dir);
    poisonApprovals(dir);
    const hook = await receiver();
    writeAlarmOutbox(dir, {
      payload: { eventId: "22222222-2222-4222-8222-222222222222" },
      sig: "pending",
    });
    const orig = FileLedger.prototype.close;
    FileLedger.prototype.close = function closeRejected() {
      void orig.call(this);
      return Promise.reject(new Error("ledger-close-rejected"));
    };
    try {
      const seen = await withStderr(() => {
        openBody(dir, file, hook.url);
      });
      assert.equal(isNamed(seen.error, "approvals-line-repeated-member:approvals.jsonl:1"), true, thrownMessage(seen.error));
      assert.match(seen.stderr, /ledger-close-rejected/);
      await waitMs(80);
      const afterStop = hook.attempts();
      await waitMs(350);
      assert.equal(hook.attempts(), afterStop, "alarm delivery kept running after the refused open");
    } finally {
      FileLedger.prototype.close = orig;
      dropLock(dir);
      await hook.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("createProxy stop with no cleanup failure writes nothing extra to stderr", async () => {
    const dir = tempDir("proxy-clean-stop");
    const file = writePolicy(dir);
    loadOrCreateSigners(dir);
    poisonApprovals(dir);
    try {
      const seen = await withStderr(() => {
        openBody(dir, file);
      });
      assert.equal(isNamed(seen.error, "approvals-line-repeated-member:approvals.jsonl:1"), true, thrownMessage(seen.error));
      assert.equal(seen.stderr, "");
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      dropLock(dir);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finishLoad stop: lock removal EBUSY still yields ledger-line-repeated-member and names the lock on stderr", async () => {
    const dir = tempDir("load-ebusy");
    writeFileSync(join(dir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
    try {
      const seen = await withStderr(() => {
        withBusyLock(() => {
          new SourceLedger(dir);
        });
      });
      assert.equal(isNamed(seen.error, "ledger-line-repeated-member:decisions.jsonl:1"), true, thrownMessage(seen.error));
      assert.match(seen.stderr, /EBUSY/);
      assert.equal(
        seen.stderr.includes(lockPath(dir)) || seen.stderr.includes(lockPath(dir).replaceAll("\\", "/")),
        true,
        seen.stderr,
      );
    } finally {
      dropLock(dir);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("memory-integrity stop: lock removal EBUSY still yields the memory name and names the lock on stderr", async () => {
    const dir = tempDir("memory-ebusy");
    const file = writePolicy(dir);
    loadOrCreateSigners(dir);
    poisonMemory(dir);
    try {
      const seen = await withStderr(() => {
        withBusyLock(() => {
          openBody(dir, file);
        });
      });
      assert.equal(isNamed(seen.error, "memory-line-repeated-member:memory-commits.jsonl:1"), true, thrownMessage(seen.error));
      assert.match(seen.stderr, /EBUSY/);
      assert.equal(
        seen.stderr.includes(lockPath(dir)) || seen.stderr.includes(lockPath(dir).replaceAll("\\", "/")),
        true,
        seen.stderr,
      );
    } finally {
      dropLock(dir);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a stderr write that throws does not replace the open stop", async () => {
    const dir = tempDir("stderr-throws");
    const file = writePolicy(dir);
    loadOrCreateSigners(dir);
    poisonApprovals(dir);
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = (() => {
      throw new Error("stderr-unwritable");
    }) as typeof process.stderr.write;
    try {
      assert.throws(
        () =>
          withBusyLock(() => {
            openBody(dir, file);
          }),
        (err: unknown) => isNamed(err, "approvals-line-repeated-member:approvals.jsonl:1"),
      );
    } finally {
      process.stderr.write = orig;
      dropLock(dir);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
