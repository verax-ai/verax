import { strict as assert } from "node:assert";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { keepSigningObserveEnv, stripVeraxEnvKeepingObserve } from "./signing-observe-env.ts";
import { readObservations } from "./signing-observe-io.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const preload = pathToFileURL(join(root, "tests", "signing-observe-preload.mjs")).href;

describe("signing observe directory", () => {
  it("stops a preload that has no VERAX_SIGNING_OBSERVE_DIR", () => {
    const env = { ...process.env };
    delete env.VERAX_SIGNING_OBSERVE_DIR;
    const ran = spawnSync(process.execPath, ["--import", preload, "-e", "process.exit(0)"], {
      encoding: "utf8",
      env,
      windowsHide: true,
    });
    assert.notEqual(ran.status, 0);
    assert.match(`${ran.stderr}${ran.stdout}`, /VERAX_SIGNING_OBSERVE_DIR/);
  });

  it("writes a child that had VERAX_* cleared into its own run directory", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-child-"));
    const startedDir = process.env.VERAX_SIGNING_OBSERVE_DIR;
    const startedRun = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;
    try {
      const from = {
        ...process.env,
        VERAX_SIGNING_OBSERVE_DIR: dir,
        VERAX_SIGNING_OBSERVE_RUN_DIR: dir,
      };
      const env = stripVeraxEnvKeepingObserve({ ...from, VERAX_NOT_OBSERVE: "drop-me" }, from);
      assert.equal(env.VERAX_SIGNING_OBSERVE_DIR, dir);
      assert.equal(env.VERAX_SIGNING_OBSERVE_RUN_DIR, dir);
      assert.equal(env.VERAX_NOT_OBSERVE, undefined);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_DIR, startedDir);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_RUN_DIR, startedRun);
      const ran = spawnSync(
        process.execPath,
        [
          "--import",
          preload,
          "-e",
          `const { generateKeyPairSync, sign } = require("node:crypto"); const { privateKey } = generateKeyPairSync("ed25519"); sign(null, Buffer.from("cleared-verax"), privateKey);`,
        ],
        { encoding: "utf8", env, windowsHide: true },
      );
      assert.equal(ran.status, 0, ran.stderr);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign"));
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_DIR, startedDir);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_RUN_DIR, startedRun);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps writing after the child clears VERAX_* from its own environment", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-cleared-"));
    try {
      const env = keepSigningObserveEnv({ ...process.env });
      env.VERAX_SIGNING_OBSERVE_DIR = dir;
      env.VERAX_SIGNING_OBSERVE_RUN_DIR = dir;
      const ran = spawnSync(
        process.execPath,
        [
          "--import",
          preload,
          "-e",
          `for (const key of Object.keys(process.env)) { if (key.toUpperCase().startsWith("VERAX_")) delete process.env[key]; } const { generateKeyPairSync, sign } = require("node:crypto"); const { privateKey } = generateKeyPairSync("ed25519"); sign(null, Buffer.from("cleared-after-start"), privateKey);`,
        ],
        { encoding: "utf8", env, windowsHide: true },
      );
      assert.equal(ran.status, 0, ran.stderr);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps two observed runs in one tree apart", async () => {
    const first = mkdtempSync(join(tmpdir(), "verax-observe-a-"));
    const second = mkdtempSync(join(tmpdir(), "verax-observe-b-"));
    const script = (label: string) =>
      `const { generateKeyPairSync, sign } = require("node:crypto"); const { privateKey } = generateKeyPairSync("ed25519"); sign(null, Buffer.from(${JSON.stringify(label)}), privateKey);`;
    const run = (dir: string, label: string) =>
      new Promise<void>((resolve, reject) => {
        const env = keepSigningObserveEnv({ ...process.env });
        env.VERAX_SIGNING_OBSERVE_DIR = dir;
        env.VERAX_SIGNING_OBSERVE_RUN_DIR = dir;
        const child = spawn(process.execPath, ["--import", preload, "-e", script(label)], {
          env,
          windowsHide: true,
        });
        child.on("error", reject);
        child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`exit ${code}`))));
      });
    try {
      await Promise.all([run(first, "run-a"), run(second, "run-b")]);
      const a = readObservations(first);
      const b = readObservations(second);
      assert.ok(a.some((row) => row.kind === "sign"));
      assert.ok(b.some((row) => row.kind === "sign"));
      const digest = (rows: typeof a) => rows.filter((row) => row.kind === "sign").map((row) => row.messageDigest);
      assert.equal(digest(a).some((item) => digest(b).includes(item)), false);
      const names = (dir: string) => readdirSync(dir).filter((name) => name.endsWith(".jsonl"));
      assert.ok(names(first).length > 0);
      assert.ok(names(second).length > 0);
      const textA = names(first).map((name) => readFileSync(join(first, name), "utf8")).join("");
      const textB = names(second).map((name) => readFileSync(join(second, name), "utf8")).join("");
      assert.equal(textA.includes(Buffer.from("run-b").toString("base64")), false);
      assert.equal(textB.includes(Buffer.from("run-a").toString("base64")), false);
    } finally {
      rmSync(first, { recursive: true, force: true });
      rmSync(second, { recursive: true, force: true });
    }
  });
});
