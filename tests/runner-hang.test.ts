import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const runner = join(root, "scripts", "run-unit-tests.ts");
const listening = join(root, "tests", "fixtures", "listening-server.fixture.ts");
const afterNever = join(root, "tests", "fixtures", "after-never.fixture.ts");

function run(files: string[]) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(
    process.execPath,
    [
      "--experimental-strip-types",
      runner,
      "--exit-grace-ms=5000",
      "--test-timeout-ms=8000",
      ...files,
    ],
    { encoding: "utf8", env, timeout: 90_000, windowsHide: true },
  );
}

describe("a test file that does not exit", { timeout: 180_000 }, () => {
  it("fails the listening file by name and still runs the others, including the cost pass", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-runner-"));
    const clean = join(dir, "clean.fixture.ts");
    const cost = join(dir, "sample-perf.test.ts");
    const source = `import { it } from "node:test";\nit("runner-clean-file-passes", () => {});\n`;
    writeFileSync(clean, source, "utf8");
    writeFileSync(cost, source.replace("runner-clean-file-passes", "runner-cost-file-passes"), "utf8");
    const ran = run([clean, cost, listening]);
    const out = `${ran.stdout}${ran.stderr}`;
    assert.equal(ran.error, undefined, out.slice(-1500));
    assert.equal(ran.status, 1, out.slice(-1500));
    assert.match(out, /run-unit-tests: suites \(2 file\(s\)\)/);
    assert.match(out, /run-unit-tests: cost suites, alone \(1 file\(s\)\)/);
    assert.match(out, /runner-clean-file-passes/);
    assert.match(out, /runner-cost-file-passes/);
    const failure = out.split("\n").find((line) => line.includes("did not exit") && line.includes(listening));
    assert.ok(failure, out.slice(-2000));
    assert.match(failure ?? "", /TCPServerWrap/);
  });

  it("fails the file whose after hook never settles, and names the timer", () => {
    const ran = run([afterNever]);
    const out = `${ran.stdout}${ran.stderr}`;
    assert.equal(ran.error, undefined, out.slice(-1500));
    assert.equal(ran.status, 1, out.slice(-1500));
    const failure = out.split("\n").find((line) => line.includes("did not exit") && line.includes(afterNever));
    assert.ok(failure, out.slice(-2000));
    assert.match(failure ?? "", /Timeout/);
  });

  it("names the file whose tests passed and whose process did not end well", () => {
    const ends = join(mkdtempSync(join(tmpdir(), "verax-runner-")), "ends-badly.fixture.ts");
    writeFileSync(ends, `import { it } from "node:test";\nit("runner-passes-first", () => {});\nprocess.on("exit", () => { process.exitCode = 3; });\n`, "utf8");
    const ran = run([ends]);
    const out = `${ran.stdout}${ran.stderr}`;
    assert.equal(ran.status, 1, out.slice(-1500));
    assert.match(out, /^ok 1 - runner-passes-first|\u2714 runner-passes-first/m);
    assert.ok(out.includes(`run-unit-tests: ${ends} ended with code 3`), out.slice(-1500));
  });

  it("does not wipe an observe directory the parent run already owns", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-keep-"));
    mkdirSync(dir, { recursive: true });
    const marker = join(dir, "keep.jsonl");
    writeFileSync(marker, "{}\n");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      VERAX_SIGNING_OBSERVE_DIR: dir,
      VERAX_SIGNING_OBSERVE_NESTED: "1",
    };
    delete env.NODE_TEST_CONTEXT;
    const clean = join(dir, "clean.fixture.ts");
    writeFileSync(clean, `import { it } from "node:test";\nit("runner-clean-file-passes", () => {});\n`);
    const ran = spawnSync(
      process.execPath,
      ["--experimental-strip-types", runner, "--exit-grace-ms=5000", "--test-timeout-ms=8000", clean],
      { encoding: "utf8", env, timeout: 90_000, windowsHide: true },
    );
    const out = `${ran.stdout}${ran.stderr}`;
    assert.equal(ran.error, undefined, out.slice(-1500));
    assert.equal(existsSync(marker), true, out.slice(-1500));
  });
});
