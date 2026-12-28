/**
 * Starts `report-job` for the operator panel, one at a time. A report reads
 * and checks the whole ledger, which holds a thread for as long as it takes,
 * so it is not made in the process that answers the agents and the halt.
 *
 * This is the only file of the body's request paths that starts a process,
 * and it starts one: this package's own entry file, under the same Node, with
 * nothing of the caller's on the command line. What the caller asked for goes
 * in on stdin.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { terminalText } from "@verax-ai/proxy";

import type { ReportJob } from "./report-job.ts";

export const REPORT_TIME_MS = 10 * 60_000;
export const REPORT_MAX_BYTES = 32 * 1024 * 1024;
/**
 * What the report's process may keep on its heap, in MiB. A report over 20,000
 * decisions was made with 128 and not with 64, so what a small machine can
 * lose to one is bounded well past the size the time limit allows for.
 */
export const REPORT_HEAP_MIB = 1024;
const STDERR_KEPT_BYTES = 4096;

/** `failed` covers every way a process ends without a whole report; which one is in the body's own log. */
export type ReportAnswer = { ok: true; body: Buffer } | { ok: false; why: "busy" | "too-slow" | "failed" | "cancelled" | "closing" };

export type ReportRunner = {
  run: (job: Omit<ReportJob, "v">, signal: AbortSignal) => Promise<ReportAnswer>;
  /** Ends the report being made and starts no other. */
  stop: () => void;
};

const fromSource = import.meta.url.endsWith(".ts");
const ENTRY = fileURLToPath(new URL(fromSource ? "./report-job.ts" : "./report-job.js", import.meta.url));

/**
 * A list and not a copy: the body's own settings, `VERAX_*` among them, stay
 * with the body. Windows adds a few of its own, such as the path and the
 * user's name. Node hands `NODE_V8_COVERAGE` on by itself unless it is given,
 * and a child that gets it writes a file.
 */
function childEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { NODE_V8_COVERAGE: "" };
  for (const name of ["SystemRoot", "windir"]) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return env;
}

export function createReportRunner(
  /** Test hooks. The body passes none of them. */
  opts: { entry?: string; timeMs?: number; maxBytes?: number; heapMib?: number; started?: (child: ChildProcess) => void } = {},
): ReportRunner {
  const entry = opts.entry ?? ENTRY;
  const timeMs = opts.timeMs ?? REPORT_TIME_MS;
  const maxBytes = opts.maxBytes ?? REPORT_MAX_BYTES;
  let busy = false;
  let closing = false;
  let endRunning: (() => void) | null = null;

  const make = (job: Omit<ReportJob, "v">, signal: AbortSignal): Promise<ReportAnswer> =>
    new Promise((settle) => {
      let child: ChildProcess;
      try {
        child = spawn(
          process.execPath,
          [`--max-old-space-size=${opts.heapMib ?? REPORT_HEAP_MIB}`, ...(entry.endsWith(".ts") ? ["--experimental-strip-types"] : []), entry],
          { cwd: dirname(dirname(ENTRY)), env: childEnv(), shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] },
        );
      } catch (err) {
        process.stderr.write(`verax-report: not started: ${terminalText(err instanceof Error ? err.message : "fault")}\n`);
        settle({ ok: false, why: "failed" });
        return;
      }
      opts.started?.(child);
      /** Why this side ended it. Null while it is left to finish. */
      let ended: "too-slow" | "failed" | "cancelled" | "closing" | null = null;
      let note = "";
      const end = (why: NonNullable<typeof ended>, detail = ""): void => {
        if (ended !== null) return;
        ended = why;
        note = detail;
        child.kill("SIGKILL");
      };
      const cancelled = (): void => end("cancelled");
      const timer = setTimeout(() => end("too-slow", `not done in ${timeMs} ms`), timeMs);
      endRunning = () => end("closing");
      if (signal.aborted) cancelled();
      else signal.addEventListener("abort", cancelled, { once: true });

      const out: Buffer[] = [];
      let seen = 0;
      child.stdout!.on("data", (chunk: Buffer) => {
        seen += chunk.length;
        if (seen > maxBytes) {
          out.length = 0;
          end("failed", `more than ${maxBytes} bytes`);
          return;
        }
        out.push(chunk);
      });
      const said: Buffer[] = [];
      let kept = 0;
      child.stderr!.on("data", (chunk: Buffer) => {
        if (kept >= STDERR_KEPT_BYTES) return;
        said.push(chunk.subarray(0, STDERR_KEPT_BYTES - kept));
        kept += chunk.length;
      });
      // A child that is gone before it read its job: the exit code says so.
      child.stdin!.on("error", () => undefined);
      child.stdin!.end(JSON.stringify({ v: 1, ...job, stateDir: resolve(job.stateDir) } satisfies ReportJob));

      const finish = (code: number | null, killedBy: NodeJS.Signals | null): void => {
        clearTimeout(timer);
        signal.removeEventListener("abort", cancelled);
        endRunning = null;
        const body = ended === null && code === 0 ? wholeReport(Buffer.concat(out)) : null;
        if (body) {
          settle({ ok: true, body });
          return;
        }
        const why = ended ?? "failed";
        if (why === "failed" || why === "too-slow") {
          const how = note || (killedBy ? `ended by ${killedBy}` : code === 0 ? "its report is not whole" : `exit code ${String(code)}`);
          const last = Buffer.concat(said).toString("utf8").trim();
          process.stderr.write(`verax-report: ${terminalText(last === "" ? how : `${how}: ${last}`)}\n`);
        }
        settle({ ok: false, why });
      };
      // `close` comes when the process has ended and its pipes are empty. One
      // that never started may have none: `error` without a pid is its end.
      child.once("close", finish);
      child.on("error", (err) => {
        if (child.pid !== undefined) return;
        child.removeListener("close", finish);
        note = `not started: ${err.message}`;
        finish(null, null);
      });
    });

  return {
    run: async (job, signal) => {
      if (closing) return { ok: false, why: "closing" };
      if (busy) return { ok: false, why: "busy" };
      busy = true;
      try {
        return await make(job, signal);
      } finally {
        busy = false;
      }
    },
    stop: () => {
      closing = true;
      endRunning?.();
    },
  };
}

/** What follows the length line, or null when it is not that long. */
function wholeReport(bytes: Buffer): Buffer | null {
  const cut = bytes.indexOf(0x0a);
  if (cut < 1 || cut > 16) return null;
  const body = bytes.subarray(cut + 1);
  return String(body.length) === bytes.toString("latin1", 0, cut) ? body : null;
}
