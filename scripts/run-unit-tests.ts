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
// --test-timeout fails a test body that does not return. On Node 24 it also
// ends a hook that does not settle. Node 22 leaves that hook pending unless
// the hook is given the same timeout; exit-guard.mjs copies the CLI value
// onto Node 22 before/after hooks. --test-timeout does not end a process
// that stays up afterwards: a server left listening, or a hook that has
// already timed out and still holds a timer. The summary then never
// arrives and the run waits. --test-force-exit would end that process and
// still exit 0 when the tests themselves passed, so the open handle would
// not be a failure. Each file is force-exited only so the handles that were
// keeping it alive can be read. If any remain after the grace, the file
// fails and the line names the file and those handles. A file whose runner
// never reaches that point is killed after a silence longer than the
// longest test timeout in the tree (ten minutes).
//
// Node 22 also holds a describe to --test-timeout, for all its tests together;
// Node 24 holds each test to it. A describe of many tests needs more time than
// one test does, so on Node 22 the limit is longer.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { globSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { ensureObserveMaps } from "../tests/signing-observe-maps.ts";

// Node 22 names the flag --experimental-test-isolation; Node 23 and later
// accept --test-isolation. CI runs the suite on both.
const nodeMajor = Number(process.versions.node.split(".")[0]);
const isolationNone = nodeMajor >= 23 ? "--test-isolation=none" : "--experimental-test-isolation=none";

const DEFAULT_TEST_TIMEOUT_MS = nodeMajor === 22 ? 600_000 : 120_000;
const DEFAULT_EXIT_GRACE_MS = 120_000;
const SILENCE_MS = 660_000;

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

/** The exit guard is a file in this tree, loaded by URL: nothing is written to a shared directory. */
function guardUrl(): string {
  return new URL("./exit-guard.mjs", import.meta.url).href;
}

function observePreloadUrl(): string {
  return new URL("../tests/signing-observe-preload.mjs", import.meta.url).href;
}

function withObserveEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const preload = observePreloadUrl();
  const extra = `--experimental-strip-types --enable-source-maps --import ${preload}`;
  const current = env.NODE_OPTIONS?.trim() ?? "";
  const dir = env.VERAX_SIGNING_OBSERVE_DIR ?? "";
  return {
    ...env,
    VERAX_SIGNING_OBSERVE_DIR: dir === "" ? dir : isAbsolute(dir) ? dir : resolve(dir),
    NODE_OPTIONS: current === "" ? extra : `${current} ${extra}`,
  };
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
  ports: string,
  extra: string[],
  graceMs: number,
  testTimeoutMs: number,
  guard: string,
): Promise<number> {
  return new Promise((resolve) => {
    const env = withObserveEnv({ ...process.env });
    delete env.NODE_TEST_CONTEXT;
    env.VERAX_UNIT_FILE = file;
    env.VERAX_TEST_PORTS = ports;
    env.VERAX_UNIT_EXIT_GRACE_MS = String(graceMs);
    const child = spawn(
      process.execPath,
      [
        "--experimental-strip-types",
        "--enable-source-maps",
        "--import",
        guard,
        "--import",
        observePreloadUrl(),
        "--test",
        isolationNone,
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
    child.on("error", (err) => {
      console.error(`run-unit-tests: ${file} did not start: ${err.message}`);
      finish(1);
    });
    child.on("exit", (code, signal) => {
      // A process can go down after its last test has passed. Nothing else in the output says which one it was.
      if (code !== 0 && !settled) console.error(`run-unit-tests: ${file} ended with ${signal ?? `code ${code}`}`);
      finish(code === 0 ? 0 : 1);
    });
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
  const workers = Math.max(1, Math.min(concurrency, batch.length));
  let status = 0;
  let cursor = 0;
  const worker = async (_: unknown, part: number): Promise<void> => {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= batch.length) return;
      const file = batch[index];
      if (file === undefined) return;
      const code = await runFile(file, `${part}/${workers}`, extra, graceMs, testTimeoutMs, guard);
      if (code !== 0) status = 1;
    }
  };
  await Promise.all(Array.from({ length: workers }, worker));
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
const guard = guardUrl();
const concurrency = Math.max(1, availableParallelism() - 1);

const nestedObserve = process.env.VERAX_SIGNING_OBSERVE_NESTED === "1";
const keepObserve = process.env.VERAX_SIGNING_OBSERVE_KEEP === "1";
const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
let observeDirOwned = false;
if (nestedObserve) {
  const inherited = process.env.VERAX_SIGNING_OBSERVE_DIR;
  if (inherited) {
    const dir = isAbsolute(inherited) ? inherited : resolve(inherited);
    mkdirSync(dir, { recursive: true });
    process.env.VERAX_SIGNING_OBSERVE_DIR = dir;
    if (!process.env.VERAX_SIGNING_OBSERVE_RUN_DIR) process.env.VERAX_SIGNING_OBSERVE_RUN_DIR = dir;
  }
} else {
  const dir = mkdtempSync(join(tmpdir(), "verax-signing-observe-"));
  process.env.VERAX_SIGNING_OBSERVE_DIR = dir;
  process.env.VERAX_SIGNING_OBSERVE_RUN_DIR = dir;
  observeDirOwned = true;
}
process.env.VERAX_SIGNING_OBSERVE_NESTED = "1";

let restStatus = 1;
let perfStatus = 1;
let observeStatus = 0;
try {
  ensureObserveMaps(repoRoot);

  restStatus = await runBatch(rest, "suites", [], concurrency, graceMs, testTimeoutMs, guard);
  perfStatus = await runBatch(
    perf,
    "cost suites, alone",
    ["--test-concurrency=1"],
    1,
    graceMs,
    testTimeoutMs,
    guard,
  );

  if (requested.length === 0) {
    const finalCheck = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "tests/signing-observe-final.ts"],
      { env: withObserveEnv({ ...process.env }), stdio: "inherit", windowsHide: true },
    );
    observeStatus = finalCheck.status === 0 ? 0 : 1;
  }
} finally {
  if (observeDirOwned && !keepObserve && process.env.VERAX_SIGNING_OBSERVE_DIR) {
    rmSync(process.env.VERAX_SIGNING_OBSERVE_DIR, { recursive: true, force: true });
  }
}

process.exit(restStatus || perfStatus || observeStatus);
