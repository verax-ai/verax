import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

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

describe("test files that run side by side", { timeout: 180_000 }, () => {
  it("take their free ports from parts of their own", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-runner-"));
    const helper = pathToFileURL(join(root, "tests", "loopback-ports.ts")).href;
    const names = ["one", "two"];
    const files = names.map((name) => {
      const file = join(dir, `${name}.fixture.ts`);
      const source = `import { it } from "node:test";
import { freePorts } from ${JSON.stringify(helper)};
it("takes ports", async () => {
  const ports = await freePorts(12);
  console.log("ports of ${name}:", process.env.VERAX_TEST_PORTS, Math.min(...ports), Math.max(...ports));
});
`;
      writeFileSync(file, source, "utf8");
      return file;
    });
    const ran = run(files);
    const out = `${ran.stdout}${ran.stderr}`;
    assert.equal(ran.error, undefined, out.slice(-1500));
    assert.equal(ran.status, 0, out.slice(-1500));
    const parts = names.map((name) => {
      const said = new RegExp(`ports of ${name}: ([0-9]+)/([0-9]+) ([0-9]+) ([0-9]+)`).exec(out);
      assert.ok(said, out.slice(-1500));
      const [which, of, low, high] = said.slice(1).map(Number) as [number, number, number, number];
      return { which, of, low, high };
    });
    const [first, second] = parts.sort((a, b) => a.which - b.which) as [(typeof parts)[0], (typeof parts)[0]];
    // With two processors the runner has one worker, which runs one file after the other.
    if (first.of === 1) return;
    assert.notEqual(first.which, second.which);
    assert.ok(first.high < second.low, JSON.stringify(parts));
  });
});
