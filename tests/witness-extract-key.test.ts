/**
 * Decision profile -04, MUST-DP-9 (A.2): `verax witness` holds a checkpoint
 * key (`keys/witness.*.pem`) and a separate extract key
 * (`keys/witness-extract.*.pem`) that signs every `/sign` answer. Each test
 * starts a real witness process.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";

import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { readWitnessListen } from "../packages/body/src/witness.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

type Keys = { privateKeyPem: string; publicKeyPem: string };

function ed25519(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function sameKey(a: string, b: string): boolean {
  return createPublicKey(a)
    .export({ type: "spki", format: "der" })
    .equals(createPublicKey(b).export({ type: "spki", format: "der" }));
}

/** The environment of the test run, without a keys directory unless one is given. */
function witnessEnv(keysDir?: string): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env.VERAX_KEYS_DIR;
  return keysDir === undefined ? env : { ...env, VERAX_KEYS_DIR: keysDir };
}

function spawnWitness(dir: string, env: NodeJS.ProcessEnv): { child: ChildProcess; stderr: () => string } {
  const child = spawn(process.execPath, ["--experimental-strip-types", cli, "witness", dir], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    env,
  });
  let text = "";
  child.stderr?.on("data", (buf: Buffer) => {
    text += String(buf);
  });
  return { child, stderr: () => text };
}

async function stopWitness(child: ChildProcess | null): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise((resolve) => child.once("close", resolve));
}

/**
 * A running witness on `dir`, or null when it refuses to run elevated. A
 * process start, not a deadline: the bound is generous, and the listen file
 * must be this child's own (its pid), not one a stopped witness left behind.
 */
async function startWitness(dir: string, env = witnessEnv()): Promise<ChildProcess | null> {
  const { child, stderr } = spawnWitness(dir, env);
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (readWitnessListen(dir)?.pid === child.pid) return child;
    if (child.exitCode !== null) {
      if (refusedAsElevated(child.exitCode, stderr())) return null;
      throw new Error(`witness-exited:${child.exitCode}:${stderr()}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await stopWitness(child);
  throw new Error("listen-timeout");
}

/** A witness that must refuse to start: its exit code and what it wrote, or null when elevated. */
async function refusedStart(dir: string, env = witnessEnv()): Promise<{ code: number | null; stderr: string } | null> {
  const { child, stderr } = spawnWitness(dir, env);
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (readWitnessListen(dir)?.pid === child.pid) {
      await stopWitness(child);
      throw new Error("the witness started");
    }
    if (child.exitCode !== null) {
      if (refusedAsElevated(child.exitCode, stderr())) return null;
      return { code: child.exitCode, stderr: stderr() };
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await stopWitness(child);
  throw new Error("refusal-timeout");
}

function keysDirOf(dir: string): string {
  const keys = join(dir, "keys");
  mkdirSync(keys, { recursive: true });
  return keys;
}

/** `name.private.pem` and `name.public.pem` in `keysDir`, copied from `from` there. */
function copyPair(keysDir: string, from: string, to: string, fromDir = keysDir): void {
  copyFileSync(join(fromDir, `${from}.private.pem`), join(keysDir, `${to}.private.pem`));
  copyFileSync(join(fromDir, `${from}.public.pem`), join(keysDir, `${to}.public.pem`));
}

function assertRefused(got: { code: number | null; stderr: string } | null, code: string, dir: string): void {
  if (got === null) return;
  assert.equal(got.code, 1, got.stderr);
  assert.match(got.stderr, new RegExp(code));
  assert.equal(existsSync(join(dir, "witness.listen.json")), false);
}

describe("T-A7: the witness extract key", () => {
  it("a fresh start makes two distinct Ed25519 keys, names the extract key in the listen file and keeps it", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-extract-fresh-"));
    let witness = await startWitness(dir);
    if (!witness) return;
    let extractPem = "";
    try {
      const listen = readWitnessListen(dir);
      assert.ok(listen, "listen file");
      const keys = join(dir, "keys");
      const checkpointPem = readFileSync(join(keys, "witness.public.pem"), "utf8");
      extractPem = readFileSync(join(keys, "witness-extract.public.pem"), "utf8");
      assert.equal(listen.publicKeyPem, checkpointPem);
      assert.equal(listen.extractPublicKeyPem, extractPem);
      assert.equal(sameKey(checkpointPem, extractPem), false);
      for (const pem of [checkpointPem, extractPem]) assert.equal(createPublicKey(pem).asymmetricKeyType, "ed25519");
      if (process.platform !== "win32") {
        assert.equal(statSync(join(keys, "witness-extract.private.pem")).mode & 0o777, 0o600);
      }
    } finally {
      await stopWitness(witness);
    }
    witness = await startWitness(dir);
    try {
      if (witness) assert.equal(readWitnessListen(dir)?.extractPublicKeyPem, extractPem, "a restart keeps the extract key");
    } finally {
      await stopWitness(witness);
    }
  });

  it("T-A3: a row the witness signs has no extract-root-shares-decider-key and keeps extract-root-same-operator", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-extract-row-"));
    const body = ed25519();
    const witness = await startWitness(dir);
    if (!witness) return;
    try {
      const services = createBodyServices({
        stateDir: dir,
        policyFile,
        recordSigner: body,
        effectSigner: body,
        now: () => 1_700,
        nonce: () => "ext-1",
      });
      try {
        const allowed = await services.proxy.call(
          {
            name: "memory.put",
            arguments: { id: "note-1", body: { t: 1 }, source: { uri: "file://t", retrievedAtMs: 1 }, validUntilMs: 9_999 },
          },
          { brain: "brain-1", scopes: new Set(["verax:memory"]) },
        );
        assert.equal(allowed.isError, false);
        assert.equal((await services.ledger.effects()).find((e) => e.row.ref === "ext-1")?.witnessClass, "same-org");
      } finally {
        services.ledger.close();
      }
    } finally {
      await stopWitness(witness);
    }
    const checkpointPem = readFileSync(join(dir, "keys", "witness.public.pem"), "utf8");
    const extractPem = readFileSync(join(dir, "keys", "witness-extract.public.pem"), "utf8");
    const result = await verifyLedger(dir, {
      publicKeyPem: body.publicKeyPem,
      checkpointPublicKeyPem: checkpointPem,
      witnessPublicKeyPem: extractPem,
    });
    assert.equal(result.ok, true, result.problems.join("; "));
    const codes = result.conditions.map((c) => c.code);
    assert.ok(codes.includes("extract-root-same-operator"), codes.join(", "));
    assert.equal(codes.includes("extract-root-shares-decider-key"), false, codes.join(", "));
    assert.deepEqual(
      result.extractRoots.map((r) => [r.witnessClass, r.sharesDeciderKey]),
      [["same-org", null]],
    );
    const underCheckpointKey = await verifyLedger(dir, {
      publicKeyPem: body.publicKeyPem,
      checkpointPublicKeyPem: checkpointPem,
      witnessPublicKeyPem: checkpointPem,
    });
    assert.equal(underCheckpointKey.ok, false, "the checkpoint key does not verify the row");
  });

  it("one extract key file alone is witness-extract-keys-partial", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    for (const only of ["public", "private"] as const) {
      const dir = mkdtempSync(join(tmpdir(), `verax-extract-partial-${only}-`));
      const pair = ed25519();
      writeFileSync(
        join(keysDirOf(dir), `witness-extract.${only}.pem`),
        only === "public" ? pair.publicKeyPem : pair.privateKeyPem,
      );
      assertRefused(await refusedStart(dir), "witness-extract-keys-partial", dir);
    }
  });

  it("an extract key copied from the checkpoint key is witness-extract-key-not-separate", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-extract-copied-"));
    const keys = keysDirOf(dir);
    const pair = ed25519();
    writeFileSync(join(keys, "witness.private.pem"), pair.privateKeyPem);
    writeFileSync(join(keys, "witness.public.pem"), pair.publicKeyPem);
    copyPair(keys, "witness", "witness-extract");
    assertRefused(await refusedStart(dir), "witness-extract-key-not-separate", dir);
  });

  it("an extract key equal to a body key the witness can read is refused; one it cannot read is not compared", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    // Default layout: the body's keys are in <stateDir>/keys.
    const plain = mkdtempSync(join(tmpdir(), "verax-extract-record-"));
    loadOrCreateSigners(plain);
    copyPair(keysDirOf(plain), "record", "witness-extract");
    assertRefused(await refusedStart(plain), "witness-extract-key-not-separate", plain);
    // VERAX_KEYS_DIR set for the witness too: the effect key there is compared.
    const moved = mkdtempSync(join(tmpdir(), "verax-extract-effect-"));
    const bodyKeys = join(mkdtempSync(join(tmpdir(), "verax-extract-bodykeys-")), "keys");
    loadOrCreateSigners(moved, bodyKeys);
    copyPair(keysDirOf(moved), "effect", "witness-extract", bodyKeys);
    assertRefused(await refusedStart(moved, witnessEnv(bodyKeys)), "witness-extract-key-not-separate", moved);
    // The same directory without VERAX_KEYS_DIR: the witness cannot see the
    // body key, and a missing body key is not a refusal.
    const witness = await startWitness(moved);
    await stopWitness(witness);
  });
});
