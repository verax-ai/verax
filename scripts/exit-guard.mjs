// Loaded with --import into each test file's process by scripts/run-unit-tests.ts.
// When the test runner calls process.exit, handles still open after the grace
// fail the file and are named; stdio pipes on a clean exit do not count.
// Kept in the tree so the runner never writes code to a shared directory.
//
// Node 22 TestHook does not inherit --test-timeout: a top-level after hook
// that never settles stays pending. Node 24 applies the CLI timeout to that
// hook. Isolation stays none so this guard sees the file's handles. On Node 22
// the same CLI timeout is copied onto before/after hooks that did not set one.
import { createRequire, syncBuiltinESMExports } from "node:module";

function cliTestTimeoutMs() {
  const args = [...process.execArgv, ...process.argv];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (typeof arg !== "string") continue;
    if (arg.startsWith("--test-timeout=")) return Number(arg.slice("--test-timeout=".length));
    if (arg === "--test-timeout") return Number(args[i + 1]);
  }
  return NaN;
}

const nodeMajor = Number(process.versions.node.split(".")[0]);
const cliTimeoutMs = cliTestTimeoutMs();
if (nodeMajor === 22 && Number.isFinite(cliTimeoutMs) && cliTimeoutMs > 0) {
  const require = createRequire(import.meta.url);
  const nodeTest = require("node:test");
  for (const name of ["before", "after", "beforeEach", "afterEach"]) {
    const original = nodeTest[name];
    nodeTest[name] = (fn, options) => {
      if (typeof fn !== "function") return original(fn, options);
      const opts = options !== undefined && options !== null && typeof options === "object" ? { ...options } : {};
      if (opts.timeout == null) opts.timeout = cliTimeoutMs;
      return original(fn, opts);
    };
  }
  syncBuiltinESMExports();
}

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
