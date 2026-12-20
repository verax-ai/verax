/**
 * A cleanup note whose stderr write fails after write() returns must not
 * end the process and must not replace the open or load error. Each case
 * runs in its own child so an unhandled stream error is an exit code.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import fs, {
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
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";

const self = fileURLToPath(import.meta.url);
const root = join(dirname(self), "..");
const defaultPolicy = readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8");
const childCase = process.env.VERAX_CLEANUP_STDERR_CHILD ?? "";

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-cleanup-later-${label}-`));
}

function writePolicy(dir: string): string {
  const file = join(dir, "policy.json");
  writeFileSync(file, defaultPolicy.endsWith("\n") ? defaultPolicy : `${defaultPolicy}\n`);
  return file;
}

function dropLock(dir: string): void {
  try {
    unlinkSync(join(dir, "ledger.lock"));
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

async function waitForStream(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await new Promise<void>((resolve) => setImmediate(resolve));
  await new Promise<void>((resolve) => setTimeout(resolve, 30));
}

/**
 * write() returns, then the callback gets ENOSPC, then the stream emits
 * that same error. emit is wrapped so the child can see the event without
 * becoming a listener, which would hide an unhandled 'error'.
 */
function installLaterStderr(): { errorFired: () => boolean; wrote: () => boolean } {
  let errorFired = false;
  let wrote = false;
  const stream = new Writable({
    write(_chunk, _encoding, callback) {
      wrote = true;
      const err = Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
      queueMicrotask(() => {
        callback(err);
      });
    },
  });
  const origEmit = stream.emit.bind(stream);
  stream.emit = ((event: string | symbol, ...args: unknown[]) => {
    if (event === "error") errorFired = true;
    return origEmit(event, ...args);
  }) as typeof stream.emit;
  Object.defineProperty(process, "stderr", { value: stream, configurable: true });
  return {
    errorFired: () => errorFired,
    wrote: () => wrote,
  };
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

type ChildReport = {
  named: boolean;
  message: string;
  errorFired: boolean;
  wrote: boolean;
  closed?: number;
};

async function runFinishLoadChild(): Promise<ChildReport> {
  const dir = tempDir("load");
  writeFileSync(join(dir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
  const stderr = installLaterStderr();
  const { FileLedger } = await import("../packages/proxy/src/ledger.ts");
  let caught: unknown;
  try {
    withBusyLock(() => {
      new FileLedger(dir);
    });
  } catch (err) {
    caught = err;
  }
  await waitForStream();
  dropLock(dir);
  rmSync(dir, { recursive: true, force: true });
  return {
    named: isNamed(caught, "ledger-line-repeated-member:decisions.jsonl:1"),
    message: thrownMessage(caught),
    errorFired: stderr.errorFired(),
    wrote: stderr.wrote(),
  };
}

async function runCreateProxyChild(): Promise<ChildReport> {
  const { registerHooks } = await import("node:module");
  const standIn = { calls: 0, closed: 0 };
  (globalThis as { __veraxStopAlarmsLater?: typeof standIn }).__veraxStopAlarmsLater = standIn;
  registerHooks({
    load(url, context, nextLoad) {
      if (String(url).includes("alarm-webhook")) {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            const standIn = globalThis.__veraxStopAlarmsLater;
            export function pokeAlarmDelivery() {}
            export function startAlarmDelivery() {
              return () => {
                standIn.calls += 1;
                return Promise.reject(new Error("stop-alarms-rejected"));
              };
            }
          `,
        };
      }
      return nextLoad(url, context);
    },
  });
  const dir = tempDir("proxy");
  const file = writePolicy(dir);
  writeFileSync(join(dir, "approvals.jsonl"), '{"ref":"a","ref":"b"}\n');
  const stderr = installLaterStderr();
  const { loadOrCreateSigners } = await import("../packages/body/src/keys.ts");
  const { createBodyServices } = await import("../packages/body/src/wiring.ts");
  const { FileLedger } = await import("@verax-ai/proxy");
  const origClose = FileLedger.prototype.close;
  FileLedger.prototype.close = function closeCounted() {
    standIn.closed += 1;
    return origClose.call(this);
  };
  const signers = loadOrCreateSigners(dir);
  let caught: unknown;
  try {
    createBodyServices({
      stateDir: dir,
      policyFile: file,
      recordSigner: signers.recordSigner,
      effectSigner: signers.effectSigner,
      alarmWebhookUrl: "http://127.0.0.1:9/alarm",
      alarmRetryMs: 100,
    });
  } catch (err) {
    caught = err;
  }
  await waitForStream();
  FileLedger.prototype.close = origClose;
  dropLock(dir);
  rmSync(dir, { recursive: true, force: true });
  return {
    named: isNamed(caught, "approvals-line-repeated-member:approvals.jsonl:1"),
    message: thrownMessage(caught),
    errorFired: stderr.errorFired(),
    wrote: stderr.wrote(),
    closed: standIn.closed,
  };
}

async function runChild(which: string): Promise<void> {
  const report = which === "finishLoad" ? await runFinishLoadChild() : await runCreateProxyChild();
  process.stdout.write(`${JSON.stringify(report)}\n`);
  if (!report.named || !report.errorFired || !report.wrote) process.exit(1);
  if (which === "createProxy" && report.closed !== 1) process.exit(1);
}

function spawnChild(which: string): { status: number | null; stdout: string; stderr: string } {
  const ran = spawnSync(process.execPath, ["--experimental-strip-types", self], {
    cwd: root,
    env: { ...process.env, VERAX_CLEANUP_STDERR_CHILD: which },
    encoding: "utf8",
    timeout: 30_000,
  });
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
}

function parseReport(stdout: string): ChildReport {
  const line = stdout.trim().split(/\r?\n/).filter((row) => row.startsWith("{")).at(-1);
  assert.ok(line, `child wrote no report: ${stdout}`);
  return JSON.parse(line) as ChildReport;
}

if (childCase === "finishLoad" || childCase === "createProxy") {
  await runChild(childCase);
} else {
  describe("a cleanup note survives a stderr error that arrives after write", { concurrency: 1 }, () => {
    it("finishLoad keeps ledger-line-repeated-member when lock removal fails and stderr fails later", () => {
      const ran = spawnChild("finishLoad");
      assert.equal(ran.status, 0, `child exit ${ran.status}\n${ran.stdout}\n${ran.stderr}`);
      const report = parseReport(ran.stdout);
      assert.equal(report.named, true, report.message);
      assert.equal(report.errorFired, true);
      assert.equal(report.wrote, true);
    });

    it("createProxy keeps the approvals name when stopAlarms rejects and stderr fails later", () => {
      const ran = spawnChild("createProxy");
      assert.equal(ran.status, 0, `child exit ${ran.status}\n${ran.stdout}\n${ran.stderr}`);
      const report = parseReport(ran.stdout);
      assert.equal(report.named, true, report.message);
      assert.equal(report.errorFired, true);
      assert.equal(report.wrote, true);
      assert.equal(report.closed, 1, "ledger.close did not run after stopAlarms failed");
    });

    it("a successful cleanup note leaves no extra stderr error listener", async () => {
      const dir = tempDir("listeners");
      writeFileSync(join(dir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
      const { FileLedger } = await import("../packages/proxy/src/ledger.ts");
      const before = process.stderr.listenerCount("error");
      try {
        assert.throws(
          () =>
            withBusyLock(() => {
              new FileLedger(dir);
            }),
          (err: unknown) => isNamed(err, "ledger-line-repeated-member:decisions.jsonl:1"),
        );
        await waitForStream();
        assert.equal(process.stderr.listenerCount("error"), before);
      } finally {
        dropLock(dir);
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
}
