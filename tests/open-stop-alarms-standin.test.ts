/**
 * The real alarm stop is async, so its errors arrive as a rejection. A
 * stand-in covers a throw at once and that rejection. Either cleanup
 * failure still lets ledger.close run, and the open keeps its own error.
 */
import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

type StandIn = { mode: "throw" | "reject"; calls: number; closed: number };

const standIn: StandIn = { mode: "throw", calls: 0, closed: 0 };
(globalThis as { __veraxStopAlarmsStandIn?: StandIn }).__veraxStopAlarmsStandIn = standIn;

registerHooks({
  load(url, context, nextLoad) {
    if (String(url).includes("alarm-webhook")) {
      return {
        format: "module",
        shortCircuit: true,
        source: `
          const standIn = globalThis.__veraxStopAlarmsStandIn;
          export function pokeAlarmDelivery() {}
          export function startAlarmDelivery() {
            return () => {
              standIn.calls += 1;
              if (standIn.mode === "throw") throw new Error("stop-alarms-threw");
              return Promise.reject(new Error("stop-alarms-rejected"));
            };
          }
        `,
      };
    }
    return nextLoad(url, context);
  },
});

const { createBodyServices } = await import("../packages/body/src/wiring.ts");
const { loadOrCreateSigners } = await import("../packages/body/src/keys.ts");
const { FileLedger } = await import("@verax-ai/proxy");

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const defaultPolicy = readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8");

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-standin-${label}-`));
}

function writePolicy(dir: string): string {
  const file = join(dir, "policy.json");
  writeFileSync(file, defaultPolicy.endsWith("\n") ? defaultPolicy : `${defaultPolicy}\n`);
  return file;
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

async function withStderr<T>(fn: () => T | Promise<T>): Promise<{ error?: unknown; stderr: string }> {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    await fn();
    await flushCleanup();
    return { stderr: chunks.join("") };
  } catch (error) {
    await flushCleanup();
    return { error, stderr: chunks.join("") };
  } finally {
    process.stderr.write = orig;
  }
}

function dropLock(dir: string): void {
  try {
    unlinkSync(join(dir, "ledger.lock"));
  } catch {
    // Already gone when close ran.
  }
}

describe("createProxy stop keeps its error when stopAlarms fails", { concurrency: 1 }, () => {
  for (const mode of ["throw", "reject"] as const) {
    it(`stopAlarms ${mode}: the approvals name comes out, close still runs, stderr names the stop`, async () => {
      const dir = tempDir(mode);
      const file = writePolicy(dir);
      const signers = loadOrCreateSigners(dir);
      writeFileSync(join(dir, "approvals.jsonl"), '{"ref":"a","ref":"b"}\n');
      standIn.mode = mode;
      standIn.calls = 0;
      standIn.closed = 0;
      const orig = FileLedger.prototype.close;
      FileLedger.prototype.close = function closeCounted() {
        standIn.closed += 1;
        return orig.call(this);
      };
      try {
        const seen = await withStderr(() => {
          createBodyServices({
            stateDir: dir,
            policyFile: file,
            recordSigner: signers.recordSigner,
            effectSigner: signers.effectSigner,
            alarmWebhookUrl: "http://127.0.0.1:9/alarm",
            alarmRetryMs: 100,
          });
        });
        assert.equal(isNamed(seen.error, "approvals-line-repeated-member:approvals.jsonl:1"), true, thrownMessage(seen.error));
        assert.equal(standIn.calls, 1);
        assert.equal(standIn.closed, 1, "ledger.close did not run after stopAlarms failed");
        assert.equal(existsLockGone(dir), true);
        assert.match(seen.stderr, mode === "throw" ? /stop-alarms-threw/ : /stop-alarms-rejected/);
      } finally {
        FileLedger.prototype.close = orig;
        dropLock(dir);
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});

function existsLockGone(dir: string): boolean {
  try {
    readFileSync(join(dir, "ledger.lock"));
    return false;
  } catch {
    return true;
  }
}
