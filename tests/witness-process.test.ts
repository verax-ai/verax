import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { coseFromHex, verifyCoseSign1 } from "@cedulon/cose";

import { createBodyServices } from "../packages/body/src/wiring.ts";
import { readWitnessListen, requestWitnessSign } from "../packages/body/src/witness.ts";
import { signEffectAttestation } from "../packages/proxy/src/ledger.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const keysSrc = join(root, "packages", "body", "src", "keys.ts");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

function testKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function lastStatus(dir: string): { result?: string; reason?: string } {
  const path = join(dir, "witness-status.jsonl");
  if (!existsSync(path)) return {};
  const lines = readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .filter((l) => l !== "");
  return JSON.parse(lines[lines.length - 1] ?? "{}") as { result?: string; reason?: string };
}

/**
 * Waits for the witness to announce its socket. The bound is generous because
 * this measures a process start, not a deadline: under a full test run the
 * witness strips types on a busy CPU and took over 5 s twice. A witness that
 * exits fails immediately, so a real failure is still caught at once. The
 * listen file must be this child's own, named by its pid.
 */
async function waitFile(path: string, child?: { exitCode: number | null; pid?: number }, ms = 30_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (existsSync(path) && (child === undefined || readWitnessListen(dirname(path))?.pid === child.pid)) return;
    if (child && child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`listen-timeout:${path}`);
}

function spawnWitness(dir: string) {
  return spawn(process.execPath, ["--experimental-strip-types", cli, "witness", dir], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
}

/**
 * A stand-in witness: a listen file naming this process and a port whose
 * `/sign` answers under `signer`, so the body's check of the answer against
 * the listen file is what is measured.
 */
async function standInWitness(
  dir: string,
  listen: Record<string, unknown>,
  signer: { privateKeyPem: string; publicKeyPem: string },
): Promise<{ close: () => Promise<void> }> {
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk: Buffer) => {
      raw += String(chunk);
    });
    req.on("end", () => {
      const body = JSON.parse(raw) as { row: Parameters<typeof signEffectAttestation>[0]; resultHash: string | null };
      const signed = signEffectAttestation(body.row, "same-org", body.resultHash ?? undefined, signer);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ witnessClass: "same-org", ...signed }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as AddressInfo).port;
  writeFileSync(
    join(dir, "witness.listen.json"),
    `${JSON.stringify({ pid: process.pid, port, token: "stand-in", startedAt: Date.now(), ...listen })}\n`,
  );
  return { close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

const signRow = { ref: "listen-1", effectHash: "a".repeat(64), effectClass: "memory.put", timestampMs: 1_000 };

describe("the listen file names the key a /sign answer is checked under", () => {
  it("a listen file without extractPublicKeyPem (an older witness) still accepts answers under publicKeyPem", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-listen-old-"));
    const checkpoint = testKeys();
    const witness = await standInWitness(dir, { publicKeyPem: checkpoint.publicKeyPem }, checkpoint);
    try {
      const signed = await requestWitnessSign(dir, signRow, undefined);
      assert.equal(signed?.witnessClass, "same-org");
      assert.equal(lastStatus(dir).result, "signed");
    } finally {
      await witness.close();
    }
  });

  it("with extractPublicKeyPem, an answer under the checkpoint key is witness-key-mismatch and one under the extract key is signed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-listen-new-"));
    const checkpoint = testKeys();
    const extract = testKeys();
    const listen = { publicKeyPem: checkpoint.publicKeyPem, extractPublicKeyPem: extract.publicKeyPem };
    const wrong = await standInWitness(dir, listen, checkpoint);
    try {
      assert.equal(await requestWitnessSign(dir, signRow, undefined), null);
      assert.deepEqual(
        { result: lastStatus(dir).result, reason: lastStatus(dir).reason },
        { result: "self-fallback", reason: "witness-key-mismatch" },
      );
    } finally {
      await wrong.close();
    }
    const right = await standInWitness(dir, listen, extract);
    try {
      assert.equal((await requestWitnessSign(dir, signRow, undefined))?.witnessClass, "same-org");
      assert.equal(lastStatus(dir).result, "signed");
    } finally {
      await right.close();
    }
  });

  it("an extractPublicKeyPem that is not a non-empty string makes the listen file unreadable, not a fallback to publicKeyPem", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-listen-bad-"));
    const checkpoint = testKeys();
    for (const bad of [42, ""]) {
      const witness = await standInWitness(dir, { publicKeyPem: checkpoint.publicKeyPem, extractPublicKeyPem: bad }, checkpoint);
      try {
        assert.equal(readWitnessListen(dir), null);
        assert.equal(await requestWitnessSign(dir, signRow, undefined), null);
        assert.equal(lastStatus(dir).reason, "unreachable");
      } finally {
        await witness.close();
      }
    }
  });
});

describe("independent witness process", () => {
  it("an effect signed by verax witness verifies with its extract key, not its checkpoint key or the body key", async (t) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-witness-ok-"));
    const body = testKeys();
    const child = spawnWitness(dir);
    let stderr = "";
    child.stderr?.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    const listenPath = join(dir, "witness.listen.json");
    try {
      try {
        await waitFile(listenPath, child);
      } catch (err) {
        if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
        throw err;
      }
      const listen = JSON.parse(readFileSync(listenPath, "utf8")) as {
        publicKeyPem?: string;
        extractPublicKeyPem?: string;
        pid?: number;
      };
      assert.equal(typeof listen.publicKeyPem, "string");
      assert.equal(typeof listen.extractPublicKeyPem, "string");
      assert.notEqual(listen.publicKeyPem, body.publicKeyPem);
      assert.notEqual(listen.extractPublicKeyPem, listen.publicKeyPem);
      assert.equal(existsSync(join(dir, "keys", "witness.private.pem")), true);
      assert.equal(existsSync(join(dir, "keys", "witness-extract.private.pem")), true);
      const services = createBodyServices({
        stateDir: dir,
        policyFile,
        recordSigner: body,
        effectSigner: body,
        now: () => 1_700,
        nonce: () => "wit-1",
      });
      try {
        const allowed = await services.proxy.call(
          {
            name: "memory.put",
            arguments: {
              id: "note-1",
              body: { t: 1 },
              source: { uri: "file://t", retrievedAtMs: 1 },
              validUntilMs: 9_999,
            },
          },
          { brain: "brain-1", scopes: new Set(["verax:memory"]) },
        );
        assert.equal(allowed.isError, false);
        const effects = await services.ledger.effects();
        const effect = effects.find((e) => e.row.ref === "wit-1");
        assert.ok(effect, "missing effect");
        assert.equal(effect.witnessClass, "same-org");
        const cose = coseFromHex(effect.attestation?.coseHex ?? "");
        assert.equal(
          verifyCoseSign1(cose, listen.extractPublicKeyPem!, "application/json"),
          true,
          "witness extract key must verify",
        );
        assert.equal(
          verifyCoseSign1(cose, listen.publicKeyPem!, "application/json"),
          false,
          "witness checkpoint key must not verify",
        );
        assert.equal(verifyCoseSign1(cose, body.publicKeyPem, "application/json"), false, "body key must not verify");
        assert.equal(effect.receipt?.publicKeyPem, listen.extractPublicKeyPem);
        assert.equal(lastStatus(dir).result, "signed");
      } finally {
        services.ledger.close();
      }
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGTERM");
        await new Promise((resolve) => child.once("close", resolve));
      }
    }
  });

  it("without a witness process the effect stays self and the fallback is recorded", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-witness-none-"));
    const body = testKeys();
    const services = createBodyServices({
      stateDir: dir,
      policyFile,
      recordSigner: body,
      effectSigner: body,
      now: () => 1_800,
      nonce: () => "self-1",
    });
    try {
      const allowed = await services.proxy.call(
        {
          name: "memory.put",
          arguments: {
            id: "note-2",
            body: { t: 2 },
            source: { uri: "file://t", retrievedAtMs: 1 },
            validUntilMs: 9_999,
          },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      assert.equal(allowed.isError, false);
      const effects = await services.ledger.effects();
      const effect = effects.find((e) => e.row.ref === "self-1");
      assert.ok(effect, "missing effect");
      assert.equal(effect.witnessClass, "self");
      const cose = coseFromHex(effect.attestation?.coseHex ?? "");
      assert.equal(verifyCoseSign1(cose, body.publicKeyPem, "application/json"), true);
      const status = lastStatus(dir);
      assert.equal(status.result, "self-fallback");
      assert.equal(status.reason, "unreachable");
    } finally {
      services.ledger.close();
    }
  });

  it("the body key loader never names the witness private file", () => {
    const src = readFileSync(keysSrc, "utf8");
    assert.equal(src.includes("witness.private.pem"), false);
    assert.equal(src.includes("witness-extract.private.pem"), false);
    assert.equal(src.includes("effect.private.pem"), true);
  });
});
