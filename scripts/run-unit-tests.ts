#!/usr/bin/env node
// Discovers *.test.ts and hands each file to its own node --test process.
// A directory argument is treated as a module under --experimental-strip-types,
// so files are listed explicitly.
//
// Cost suites (*-perf.test.ts) run in a second pass, on their own. They
// saturate the CPU and the disk, and node --test runs files concurrently,
// so in one pass they compete with the browser suites: on a two-core
// Windows runner that pushed a panel `page.goto` past its 30 s budget
// while the same page loaded in 11.5 s without them. The contention also
// ran the other way, since a cost measured under load measures the runner.
// Every file still runs, and neither guard is relaxed; only the schedule
// changes.
//
// --test-timeout fails a test body that does not return. It does not end a
// process that stays up afterwards: a server left listening, or a hook that
// has already timed out and still holds a timer. The summary then never
// arrives and the run waits. --test-force-exit would end that process and
// still exit 0 when the tests themselves passed, so the open handle would
// not be a failure. Each file is force-exited only so the handles that were
// keeping it alive can be read. If any remain after the grace, the file
// fails and the line names the file and those handles. A file whose runner
// never reaches that point is killed after a silence longer than the
// longest test timeout in the tree (five minutes).

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { globSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const DEFAULT_TEST_TIMEOUT_MS = 120_000;
const DEFAULT_EXIT_GRACE_MS = 120_000;
const SILENCE_MS = 360_000;

const EXIT_GUARD = `
const graceMs = Number(process.env.VERAX_UNIT_EXIT_GRACE_MS || "120000");
const file = process.env.VERAX_UNIT_FILE || "unknown";
const ignore = new Set(["PipeWrap", "TTYWrap"]);
const orig = process.exit;
let armed = false;
process.exit = (code) => {
  if (armed) return;
  armed = true;
  const status = typeof code === "number" ? code : (process.exitCode ?? 0);
  process.exitCode = status;
  const started = Date.now();
  const open = () => process.getActiveResourcesInfo().filter((name) => !ignore.has(name));
  const look = () => {
    const leaked = open();
    if (leaked.length === 0) {
      orig(status);
      return;
    }
    if (Date.now() - started >= graceMs) {
      console.error("run-unit-tests: " + file + " did not exit; still open: " + leaked.join(", "));
      orig(1);
      return;
    }
    setTimeout(look, 200).unref();
  };
  look();
};
`;

function discover(): string[] {
  return [
    ...globSync("tests/**/*.test.ts"),
    ...globSync("packages/*/tests/**/*.test.ts"),
    ...globSync("apps/*/tests/**/*.test.ts"),
  ].sort();
}

function parseArgs(argv: string[]): { graceMs: number; testTimeoutMs: number; files: string[] } {
  let graceMs = DEFAULT_EXIT_GRACE_MS;
  let testTimeoutMs = DEFAULT_TEST_TIMEOUT_MS;
  const files: string[] = [];
  for (const arg of argv) {
    if (arg.startsWith("--exit-grace-ms=")) {
      graceMs = Number(arg.slice("--exit-grace-ms=".length));
    } else if (arg.startsWith("--test-timeout-ms=")) {
      testTimeoutMs = Number(arg.slice("--test-timeout-ms=".length));
    } else if (arg.startsWith("--")) {
      console.error(`run-unit-tests: unknown argument ${arg}`);
      process.exit(1);
    } else {
      files.push(arg);
    }
  }
  if (!Number.isFinite(graceMs) || graceMs < 0 || !Number.isFinite(testTimeoutMs) || testTimeoutMs < 0) {
    console.error("run-unit-tests: grace and test timeout must be non-negative numbers");
    process.exit(1);
  }
  return { graceMs, testTimeoutMs, files };
}

function guardPath(): string {
  const path = join(tmpdir(), "verax-run-unit-tests-exit-guard.mjs");
  writeFileSync(path, EXIT_GUARD, "utf8");
  return path;
}

function stopTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/F", "/T", "/PID", String(pid)], { windowsHide: true, stdio: "ignore" });
    return;
  }
  child.kill("SIGKILL");
}

function runFile(
  file: string,
  extra: string[],
  graceMs: number,
  testTimeoutMs: number,
  guard: string,
): Promise<number> {
  return new Promise((resolve) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    env.VERAX_UNIT_FILE = file;
    env.VERAX_UNIT_EXIT_GRACE_MS = String(graceMs);
    const child = spawn(
      process.execPath,
      [
        "--experimental-strip-types",
        "--import",
        pathToFileURL(guard).href,
        "--test",
        "--test-isolation=none",
        "--test-force-exit",
        `--test-timeout=${testTimeoutMs}`,
        ...extra,
        file,
      ],
      { env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
    );
    let settled = false;
    let last = Date.now();
    const finish = (code: number) => {
      if (settled) return;
      settled = true;
      clearInterval(watchdog);
      resolve(code);
    };
    const watchdog = setInterval(() => {
      if (Date.now() - last < SILENCE_MS) return;
      console.error(`run-unit-tests: ${file} did not exit within ${SILENCE_MS}ms`);
      stopTree(child);
      finish(1);
    }, 1_000);
    child.stdout.on("data", (chunk: Buffer) => {
      last = Date.now();
      process.stdout.write(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      last = Date.now();
      process.stderr.write(chunk);
    });
    child.on("error", () => finish(1));
    child.on("exit", (code) => finish(code === 0 ? 0 : 1));
  });
}

async function runBatch(
  batch: string[],
  label: string,
  extra: string[],
  concurrency: number,
  graceMs: number,
  testTimeoutMs: number,
  guard: string,
): Promise<number> {
  if (batch.length === 0) return 0;
  console.log(`run-unit-tests: ${label} (${batch.length} file(s))`);
  let status = 0;
  let cursor = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= batch.length) return;
      const file = batch[index];
      if (file === undefined) return;
      const code = await runFile(file, extra, graceMs, testTimeoutMs, guard);
      if (code !== 0) status = 1;
    }
  };
  const workers = Math.max(1, Math.min(concurrency, batch.length));
  await Promise.all(Array.from({ length: workers }, () => worker()));
  return status;
}

const { graceMs, testTimeoutMs, files: requested } = parseArgs(process.argv.slice(2));
const files = requested.length > 0 ? requested : discover();

if (files.length === 0) {
  console.error("run-unit-tests: no test files found");
  process.exit(1);
}

const isPerf = (file: string) => /-perf\.test\.ts$/.test(file);
const perf = files.filter(isPerf);
const rest = files.filter((file) => !isPerf(file));
const guard = guardPath();
const concurrency = Math.max(1, availableParallelism() - 1);

const restStatus = await runBatch(rest, "suites", [], concurrency, graceMs, testTimeoutMs, guard);
const perfStatus = await runBatch(
  perf,
  "cost suites, alone",
  ["--test-concurrency=1"],
  1,
  graceMs,
  testTimeoutMs,
  guard,
);

process.exit(restStatus || perfStatus);
