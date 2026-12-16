// Loaded with --import into each test file's process by scripts/run-unit-tests.ts.
// When the test runner calls process.exit, handles still open after the grace
// fail the file and are named; stdio pipes on a clean exit do not count.
// Kept in the tree so the runner never writes code to a shared directory.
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
