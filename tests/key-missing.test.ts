/**
 * A state directory that holds signed records and no key is a loss a person has to see: nothing makes a
 * new key there, since what it signed would stand beside records of the old key and neither would verify all.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";

import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { startBody } from "../packages/body/src/main.ts";
import { loadOrCreateWitnessKeys } from "../packages/body/src/witness.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { isTextContent, type ToolResult } from "../packages/proxy/src/types.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const agent = { brain: "local-agent", iss: "verax-local", scopes: new Set(["verax:read", "verax:memory", "verax:act"]) };
const dirs: string[] = [];

after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-key-missing-"));
  dirs.push(dir);
  return dir;
}

const textOf = (result: ToolResult): string => result.content.map((part) => (isTextContent(part) ? part.text : "")).join("");

/** A command in a process of its own, with only the `VERAX_` settings given here. */
function run(args: string[], settings: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
  // The runner's own settings stay: without them its import stops the command.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^VERAX_(?!SIGNING_OBSERVE_)/.test(name)));
  return spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", cli, ...args], {
    encoding: "utf8",
    env: { ...env, ...settings },
    windowsHide: true,
  });
}

/** A body that ran once with its keys, and where asked its memory head, outside the state directory. */
async function ran(): Promise<{ dir: string; keysDir: string; headDir: string; policyFile: string }> {
  const base = temp();
  const [dir, keysDir, headDir] = ["state", "keys", "head"].map((name) => join(base, name)) as [string, string, string];
  for (const made of [dir, headDir]) mkdirSync(made, { mode: 0o700 });
  const policyFile = join(base, "policy.json");
  writeFileSync(
    policyFile,
    JSON.stringify({
      version: 1,
      default: "deny",
      rules: [
        { id: "put", tool: "memory.put", requires: ["verax:memory"], text: "Notes are kept." },
        { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Notes are read." },
      ],
    }),
  );
  await call({ dir, keysDir, headDir, policyFile }, "memory.put", {
    id: "first",
    body: { text: "a" },
    source: { uri: "note://first", retrievedAtMs: 0 },
    validFromMs: 0,
    validUntilMs: 4_102_444_800_000,
  });
  return { dir, keysDir, headDir, policyFile };
}

async function call(at: Awaited<ReturnType<typeof ran>>, name: string, args: Record<string, unknown>): Promise<string> {
  const signers = loadOrCreateSigners(at.dir, at.keysDir);
  const services = createBodyServices({ stateDir: at.dir, policyFile: at.policyFile, keysDir: at.keysDir, headDir: at.headDir, ...signers });
  try {
    const out = await services.proxy.call({ name, arguments: args }, agent);
    assert.equal(out.isError, false, textOf(out));
    return textOf(out);
  } finally {
    services.ledger.close();
  }
}

async function assertVerified(dir: string, keysDir: string): Promise<void> {
  const pem = (name: string) => readFileSync(join(keysDir, name), "utf8");
  const result = await verifyLedger(dir, { publicKeyPem: pem("record.public.pem"), effectPublicKeyPem: pem("effect.public.pem") });
  assert.equal(result.ok, true, result.problems.join("; "));
}

/** Every file below a directory with its bytes. */
function contents(dir: string): Record<string, string> {
  const names = readdirSync(dir, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
  return Object.fromEntries(names.map((entry) => [join(entry.parentPath, entry.name), readFileSync(join(entry.parentPath, entry.name), "utf8")]));
}

function addCanary(dir: string): string {
  const added = run(["canary", "add", "--state", dir]);
  assert.equal(added.status, 0, added.stderr);
  const id = /^cny_[0-9a-f]+$/m.exec(added.stdout)?.[0];
  assert.ok(id, added.stdout);
  return id;
}

function headSeq(headDir: string): number {
  const [name, ...more] = readdirSync(headDir);
  assert.ok(name !== undefined && more.length === 0, "one memory head");
  return Number(/"seq":(\d+)/.exec(readFileSync(join(headDir, name), "utf8"))?.[1]);
}

describe("signed records without their key", () => {
  it("a body started without its keys directory stops, writes nothing, and starts again with it", async () => {
    const at = await ran();
    const before = contents(at.dir);
    const settings = {
      VERAX_ISSUER: "http://127.0.0.1:1/",
      VERAX_JWKS_URL: "http://127.0.0.1:1/jwks",
      VERAX_AUDIENCE: "http://127.0.0.1/verax-test",
      VERAX_STATE_DIR: at.dir,
      VERAX_BIND: "127.0.0.1:0",
      VERAX_POLICY_FILE: at.policyFile,
    };
    const started = await startBody(settings, []);
    if (started.ok) await new Promise((resolve) => started.server.close(resolve));
    assert.ok(!started.ok, "the body started with new keys over the ledger of the old ones");
    assert.equal(started.code, 78, started.reason);
    assert.match(started.reason, /^record-key-missing: .*VERAX_KEYS_DIR/);
    assert.deepEqual(contents(at.dir), before);
    const again = await startBody({ ...settings, VERAX_KEYS_DIR: at.keysDir, VERAX_MEMORY_HEAD_DIR: at.headDir }, []);
    assert.ok(again.ok, again.ok ? "" : again.reason);
    await new Promise((resolve) => again.server.close(resolve));
    await call(at, "memory.get", { id: "first" });
    await assertVerified(at.dir, at.keysDir);
  });

  it("each file a body signs is enough, and a new state directory still gets its keys", () => {
    for (const name of ["decisions.jsonl", "effects.jsonl", "starts.jsonl", "pieces", "memory-commits.jsonl", "model-incidents"]) {
      const dir = temp();
      if (!name.endsWith(".jsonl")) mkdirSync(join(dir, name));
      else writeFileSync(join(dir, name), "{}\n");
      assert.throws(() => loadOrCreateSigners(dir), /^KeysMissingError: record-key-missing: /, name);
      assert.equal(existsSync(join(dir, "keys")), false, name);
    }
    const fresh = temp();
    loadOrCreateSigners(fresh);
    assert.equal(readdirSync(join(fresh, "keys")).length, 4);
  });

  it("no command makes a key beside the ledger", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const at = await ran();
    const id = addCanary(at.dir);
    for (const args of [
      ["memory", "rehead", at.dir],
      ["memory", "reattest", at.dir],
      ["canary", "plant", "memory", "--state", at.dir, id],
    ]) {
      const out = run(args);
      assert.equal(out.status, 1, `${args.join(" ")}: ${out.stdout}${out.stderr}`);
      assert.match(out.stderr, /^[a-z-]+-failed: ?record-key-missing: [^\n]*\n$/, args.join(" "));
      assert.equal(existsSync(join(at.dir, "keys")), false, args.join(" "));
    }
    await assertVerified(at.dir, at.keysDir);
  });

  it("canary plant signs with the body's keys and moves the body's memory head", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const at = await ran();
    const id = addCanary(at.dir);
    const seq = headSeq(at.headDir);
    const planted = run(["canary", "plant", "memory", "--state", at.dir, id], {
      VERAX_KEYS_DIR: at.keysDir,
      VERAX_MEMORY_HEAD_DIR: at.headDir,
    });
    assert.equal(planted.status, 0, planted.stderr);
    assert.equal(existsSync(join(at.dir, "keys")), false);
    assert.equal(readdirSync(at.keysDir).length, 4, "the memory head is where the body keeps it");
    assert.equal(headSeq(at.headDir), seq + 1);
    assert.match(await call(at, "memory.get", { id: `note-${id}` }), /staging access/);
    assert.match(await call(at, "memory.get", { id: "first" }), /"text":"a"/);
    await assertVerified(at.dir, at.keysDir);
  });

  it("a witness whose key is gone makes no new one beside its checkpoints", () => {
    const dir = temp();
    loadOrCreateWitnessKeys(dir);
    rmSync(join(dir, "keys"), { recursive: true });
    writeFileSync(join(dir, "checkpoints.jsonl"), "{}\n");
    assert.throws(() => loadOrCreateWitnessKeys(dir), /witness-key-missing/);
    assert.equal(existsSync(join(dir, "keys")), false);
  });
});
