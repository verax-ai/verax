/**
 * Capture tests for signing observation.
 *
 * The unit runner sets both VERAX_SIGNING_OBSERVE_DIR and
 * VERAX_SIGNING_OBSERVE_RUN_DIR before this file loads. A run of this file
 * without the runner must set both observation variables from outside, for
 * example in PowerShell:
 *
 *   $dir = Join-Path $env:TEMP "verax-observe-capture"
 *   New-Item -ItemType Directory -Force -Path $dir | Out-Null
 *   $env:VERAX_SIGNING_OBSERVE_DIR = $dir
 *   $env:VERAX_SIGNING_OBSERVE_RUN_DIR = $dir
 *   node --experimental-strip-types --import ./tests/signing-observe-preload.mjs --test tests/signing-observe-capture.test.ts
 *
 * Capture tests in this file do not write or delete
 * VERAX_SIGNING_OBSERVE_RUN_DIR on the test process. The two watcher
 * regression tests do write or delete that variable on purpose and restore
 * it, including the original spelling of the name. Only the runner sets
 * that value. Capture tests may point VERAX_SIGNING_OBSERVE_DIR at a
 * directory of their own; product signatures still dual-write to the run
 * directory named by VERAX_SIGNING_OBSERVE_RUN_DIR.
 */
import { strict as assert } from "node:assert";
import { createHash, generateKeyPairSync, sign as signImportedBeforePatch, verify as verifyImportedBeforePatch } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { register } from "node:module";
import { tmpdir } from "node:os";
import path, { dirname, join } from "node:path";
import { after, afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { threadId } from "node:worker_threads";

import { signDecisionRecord, verifyDecisionRecord } from "@cedulon/core";
import { asArray, cborMap, decodeCbor, encodeCbor, isCborMap, mapGet, type CborVal } from "@cedulon/cose";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { SPAN_CLASSES } from "../packages/proxy/src/data-classes.ts";
import { classifySignedBytes } from "./signing-observe-classify.ts";
import { installSigningObserve } from "./signing-observe-capture.ts";
import { readObservations } from "./signing-observe-io.ts";
import { ensureObserveMaps } from "./signing-observe-maps.ts";
import { mapFrame, productFrames, resolveOwner } from "./signing-observe-site.ts";
import { MerkleLog } from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt } from "../packages/anchor-service/src/receipt.ts";
import { Readable } from "node:stream";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
register("./signing-observe-hooks.mjs", import.meta.url);

const RUN_DIR_KEY = "VERAX_SIGNING_OBSERVE_RUN_DIR";
if (!process.env.VERAX_SIGNING_OBSERVE_DIR) {
  throw new Error("VERAX_SIGNING_OBSERVE_DIR is required");
}
if (!process.env[RUN_DIR_KEY]) {
  throw new Error("VERAX_SIGNING_OBSERVE_RUN_DIR is required");
}

const runDirOps: Array<"set" | "delete" | "define"> = [];
const processEnvTarget = process.env;

function isRunDirKey(prop: string | symbol): boolean {
  if (typeof prop !== "string") return false;
  if (process.platform === "win32") return prop.toLowerCase() === RUN_DIR_KEY.toLowerCase();
  return prop === RUN_DIR_KEY;
}

process.env = new Proxy(processEnvTarget, {
  get(target, prop, receiver) {
    const value = Reflect.get(target, prop, receiver);
    return typeof value === "function" ? value.bind(target) : value;
  },
  set(target, prop, value) {
    if (isRunDirKey(prop)) runDirOps.push("set");
    return Reflect.set(target, prop, value);
  },
  deleteProperty(target, prop) {
    if (isRunDirKey(prop)) runDirOps.push("delete");
    return Reflect.deleteProperty(target, prop);
  },
  defineProperty(target, prop, descriptor) {
    if (isRunDirKey(prop)) runDirOps.push("define");
    return Reflect.defineProperty(target, prop, descriptor);
  },
}) as NodeJS.ProcessEnv;

const startedObserveDir = process.env.VERAX_SIGNING_OBSERVE_DIR;
const startedObserveRunDir = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;
const inventorySyntheticHash = createHash("sha256").update("verax-crypto-inventory-synthetic").digest("hex");

function restoreEnv(
  env: NodeJS.ProcessEnv,
  name: "VERAX_SIGNING_OBSERVE_DIR" | "VERAX_SIGNING_OBSERVE_RUN_DIR",
  value: string | undefined,
): void {
  if (env === process.env && name === RUN_DIR_KEY) return;
  if (value === undefined) delete env[name];
  else env[name] = value;
}

let heldObserveDir: string | undefined;
let heldObserveRunDir: string | undefined;
let holdingObserveEnv = false;
let heldObserveEnv: NodeJS.ProcessEnv = process.env;

function localObserveDir(env: NodeJS.ProcessEnv = process.env): string {
  if (!holdingObserveEnv) {
    heldObserveEnv = env;
    heldObserveDir = env.VERAX_SIGNING_OBSERVE_DIR;
    heldObserveRunDir = env.VERAX_SIGNING_OBSERVE_RUN_DIR;
    holdingObserveEnv = true;
  }
  const dir = mkdtempSync(join(tmpdir(), "verax-observe-"));
  env.VERAX_SIGNING_OBSERVE_DIR = dir;
  return dir;
}

function releaseLocalObserveDir(...dirs: string[]): void {
  restoreEnv(heldObserveEnv, "VERAX_SIGNING_OBSERVE_DIR", heldObserveDir);
  if (heldObserveEnv !== process.env) {
    restoreEnv(heldObserveEnv, "VERAX_SIGNING_OBSERVE_RUN_DIR", heldObserveRunDir);
  }
  holdingObserveEnv = false;
  heldObserveEnv = process.env;
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
}

afterEach(() => {
  assert.equal(process.env.VERAX_SIGNING_OBSERVE_DIR, startedObserveDir);
  assert.equal(process.env.VERAX_SIGNING_OBSERVE_RUN_DIR, startedObserveRunDir);
  assert.deepEqual(runDirOps, []);
  if (startedObserveRunDir) assert.equal(existsSync(startedObserveRunDir), true);
});

after(() => {
  assert.deepEqual(runDirOps, []);
});

describe("signing observe capture", () => {
  it("records node:crypto sign and verify, including an import made before the patch", () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const message = Buffer.from('verax-start-v2\n{"action":"start"}');
      const signature = signImportedBeforePatch(null, message, privateKey);
      assert.equal(verifyImportedBeforePatch(null, message, publicKey, signature), true);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign" && row.primitive === "crypto.sign" && row.algorithm === "Ed25519"));
      assert.ok(rows.some((row) => row.kind === "verify" && row.ok === true && row.primitive === "crypto.verify"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records Sign.prototype.sign", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { createSign } = await import("node:crypto");
      const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      const signer = createSign("SHA256");
      signer.update(Buffer.from("prototype-sign"));
      signer.sign(privateKey);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.primitive === "Sign.sign" && row.kind === "sign"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records Cedulon PEM Node sign path", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { pemSigner } = await import("@cedulon/cose");
      const pair = generateKeyPairSync("ed25519");
      const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
      pemSigner(privateKeyPem, publicKeyPem).sign(Buffer.from("cedulon-pem"));
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign" && row.primitive === "crypto.sign" && row.algorithm === "Ed25519"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records Cedulon KeyObject Node sign path", async (t) => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      let pair: ReturnType<typeof generateKeyPairSync>;
      try {
        pair = (generateKeyPairSync as (type: string) => ReturnType<typeof generateKeyPairSync>)("ml-dsa-87");
      } catch {
        t.skip("ml-dsa-87 key generation is unavailable; Node added it in 24.6");
        return;
      }
      const { pemPqSigner } = await import("@cedulon/cose");
      const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
      pemPqSigner(privateKeyPem, publicKeyPem).sign(Buffer.from("cedulon-keyobject"));
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign" && row.primitive === "crypto.sign" && row.algorithm === "ML-DSA-87"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records Verify.prototype.verify", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { createSign, createVerify } = await import("node:crypto");
      const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      const message = Buffer.from("prototype-verify");
      const signer = createSign("SHA256");
      signer.update(message);
      const signature = signer.sign(privateKey);
      const verifier = createVerify("SHA256");
      verifier.update(message);
      assert.equal(verifier.verify(publicKey, signature), true);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.primitive === "Verify.verify" && row.kind === "verify" && row.ok === true));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records crypto.subtle.sign on the jose path and keeps the caller after await", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { generateKeyPair, SignJWT } = await import("jose");
      const { privateKey } = await generateKeyPair("ES256");
      await new SignJWT({ scope: "verax:read verax:memory" })
        .setProtectedHeader({ alg: "ES256" })
        .setIssuer("verax-local")
        .setSubject("local-agent")
        .sign(privateKey);
      const rows = readObservations(dir);
      const signed = rows.find((row) => row.primitive === "subtle.sign" && row.kind === "sign");
      assert.ok(signed);
      assert.equal(signed.algorithm, "ES256");
      assert.equal(signed.recordType, "init-local-agent-jwt");
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records crypto.subtle.verify on the jose path", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { generateKeyPair, SignJWT, jwtVerify } = await import("jose");
      const { publicKey, privateKey } = await generateKeyPair("ES256");
      const token = await new SignJWT({ scope: "verax:read verax:memory" })
        .setProtectedHeader({ alg: "ES256" })
        .setIssuer("verax-local")
        .setSubject("local-agent")
        .sign(privateKey);
      await jwtVerify(token, publicKey);
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.primitive === "subtle.verify" && row.kind === "verify" && row.ok === true && row.algorithm === "ES256"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("keeps the product site across the @verax-ai/proxy dist hop", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { signEffectAttestation } = await import("@verax-ai/proxy");
      const pair = generateKeyPairSync("ed25519");
      signEffectAttestation(
        { ref: "r1", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 },
        "same-org",
        undefined,
        {
          privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
          publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
        },
      );
      const rows = readObservations(dir).filter((row) => row.kind === "sign");
      assert.ok(rows.length >= 2, JSON.stringify(rows, null, 2));
      assert.ok(rows.every((row) => row.frames.some((frame) => frame.path === "packages/proxy/src/ledger.ts")));
      assert.ok(rows.some((row) => row.recordType === "effect-extract-receipt"));
      assert.ok(rows.some((row) => row.recordType === "outcome-attestation"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("keeps the product site across the jose await in init-local", async () => {
    const dir = localObserveDir();
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-observe-"));
    try {
      installSigningObserve();
      const { runInitLocal } = await import("../packages/body/src/init-local.ts");
      const stdout = { write() { return true; } };
      const stderr = { write() { return true; } };
      await runInitLocal(["--local", stateDir], { stdout, stderr } as never);
      const signed = readObservations(dir).find((row) => row.primitive === "subtle.sign" && row.recordType === "init-local-agent-jwt");
      assert.ok(signed, "init-local jwt was not observed");
      assert.equal(signed.product, true);
      assert.equal(signed.owner?.path, "packages/body/src/init-local.ts");
      assert.equal(signed.owner?.line, 276);
      assert.equal(signed.owner?.column, 6);
      assert.ok(signed.frames.some((frame) => frame.path === "packages/body/src/init-local.ts"));
    } finally {
      releaseLocalObserveDir(dir);
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("maps a dist frame from @verax-ai/proxy back to packages/proxy/src", () => {
    ensureObserveMaps(root);
    const mapped = mapFrame(root, {
      function: "signedEffectFields",
      file: join(root, "packages/proxy/dist/ledger.js"),
      line: 291,
      column: 21,
    });
    assert.ok(mapped);
    assert.equal(mapped.path, "packages/proxy/src/ledger.ts");
    const frames = productFrames(
      root,
      `Error: probe\n    at signedEffectFields (file:///${join(root, "packages/proxy/dist/ledger.js").replace(/\\/g, "/")}:291:21)`,
    );
    assert.equal(frames[0]?.path, "packages/proxy/src/ledger.ts");
    const foreign = productFrames(
      root,
      `Error: probe\n    at signedEffectFields (C:\\Users\\emek.dogru\\.cursor\\worktrees\\verax\\verax-kapsam-d2\\packages\\proxy\\dist\\ledger.js:291:21)`,
    );
    assert.equal(foreign[0]?.path, "packages/proxy/src/ledger.ts");
  });

  it("parses Windows-style and POSIX-style stacks with path.win32 and path.posix", () => {
    const winStack =
      "Error: probe\n    at signedEffectFields (C:\\repo\\packages\\proxy\\src\\ledger.ts:389:19)";
    const posixStack = "Error: probe\n    at signedEffectFields (/repo/packages/proxy/src/ledger.ts:389:19)";
    for (const stack of [winStack, posixStack]) {
      const owner = resolveOwner(root, stack);
      assert.equal(owner.owner?.path, "packages/proxy/src/ledger.ts");
      assert.equal(owner.kind, "product");
    }
    const winJoined = path.win32.join("C:\\repo", "packages", "proxy", "src", "ledger.ts");
    const posixJoined = path.posix.join("/repo", "packages", "proxy", "src", "ledger.ts");
    assert.equal(resolveOwner(root, `Error: probe\n    at signedEffectFields (${winJoined}:389:19)`).owner?.path, "packages/proxy/src/ledger.ts");
    assert.equal(resolveOwner(root, `Error: probe\n    at signedEffectFields (${posixJoined}:389:19)`).owner?.path, "packages/proxy/src/ledger.ts");
  });

  it("classifies a result decision by reasonCode because resultOf is not signed", () => {
    const classified = classifySignedBytes(
      Buffer.from(JSON.stringify({ note: "decision records are COSE, this checks the helper path" })),
      { site: null, callers: [] },
    );
    assert.equal(classified.recordType, null);
    const start = classifySignedBytes(Buffer.from('verax-start-v2\n{"v":2,"action":"start"}'), { site: null, callers: [] });
    assert.equal(start.recordType, "start-row");
    const extract = classifySignedBytes(
      Buffer.from(
        JSON.stringify({
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: 10,
          windowEndMs: 11,
          effects: [{ ref: "r", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 }],
        }),
      ),
      { site: { path: "packages/proxy/src/ledger.ts", line: 389, column: 19, function: "signedEffectFields" }, callers: [] },
    );
    assert.equal(extract.recordType, "effect-extract-receipt");
    assert.equal(extract.how, "site-context");
    const window = classifySignedBytes(
      Buffer.from(
        JSON.stringify({
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: 10,
          windowEndMs: 11,
          effects: [{ ref: "r", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 }],
        }),
      ),
      { site: { path: "packages/proxy/src/ledger.ts", line: 2026, column: 10, function: "signWindow" }, callers: [] },
    );
    assert.equal(window.recordType, "window-extract");
    const longer = classifySignedBytes(
      Buffer.from(
        JSON.stringify({
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: 10,
          windowEndMs: 200,
          effects: [{ ref: "r", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 }],
        }),
      ),
      { site: { path: "packages/proxy/src/ledger.ts", line: 389, column: 19, function: "signedEffectFields" }, callers: [] },
    );
    assert.equal(longer.recordType, "window-extract");
    assert.equal(longer.how, "bytes");
  });

  it("classifies a result decision from the signed COSE bytes", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const pair = generateKeyPairSync("ed25519");
      signDecisionRecord(
        {
          decider: "verax-proxy",
          subject: "tool",
          requestHash: "a".repeat(64),
          policyHash: "b".repeat(64),
          inputsHash: "c".repeat(64),
          decision: "allow",
          reasonCode: "result-classes",
          ref: "r1",
          effectHash: "a".repeat(64),
          effectClass: "tool",
          timestampMs: 1,
          nonce: "r1",
          prevRecordHash: "e".repeat(64),
        },
        pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      );
      const signed = readObservations(dir).find((row) => row.kind === "sign");
      assert.ok(signed);
      assert.equal(signed.recordType, "result-decision");
      assert.equal(signed.classifyReason, "resultOf-not-in-signed-claims");
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("classifies an anchor receipt by vds before a SCITT statement", () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const pair = generateKeyPairSync("ed25519");
      const log = new MerkleLog();
      const index = log.append({ entry: Buffer.alloc(32, 9), ownerId: "observe", atMs: 0 });
      issueReceipt(log, index, pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString());
      const signed = readObservations(dir).find((row) => row.kind === "sign" && row.frames.some((frame) => frame.path === "packages/anchor-service/src/receipt.ts"));
      assert.ok(signed, JSON.stringify(readObservations(dir), null, 2));
      assert.equal(signed.recordType, "anchor-receipt");
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("keeps mintToken across the nested jose await in demo", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { runDemo } = await import("../packages/body/src/demo.ts");
      const io = {
        stdout: { write() { return true; } },
        stderr: { write() { return true; } },
        stdin: new Readable({ read() { this.push(null); } }),
        isTTY: false,
      };
      await runDemo([], process.env, io as never);
      const signed = readObservations(dir).find((row) => row.kind === "sign" && row.recordType === "demo-agent-jwt");
      assert.ok(signed, "demo jwt was not observed");
      assert.equal(signed.owner?.path, "packages/body/src/demo.ts");
      assert.equal(signed.owner?.line, 187);
      assert.equal(signed.owner?.column, 6);
      assert.ok(signed.frames.some((frame) => frame.path === "packages/body/src/demo.ts" && frame.function === "mintToken"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("does not name FileLedger.decisions as the verifier of a record read from the ledger", async () => {
    const dir = localObserveDir();
    const ledgerDir = mkdtempSync(join(tmpdir(), "verax-ledger-observe-"));
    const pair = generateKeyPairSync("ed25519");
    const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
    const ledger = new FileLedger(ledgerDir, { recordSigner: { privateKeyPem, publicKeyPem } });
    try {
      installSigningObserve();
      const profile = ledger.signingProfile();
      const inputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
      const inputsHash = profile.digest(inputs);
      await ledger.appendDecisionChained(
        profile,
        { ref: "r1", inputs, inputsHash },
        () => ({
          decider: "verax-proxy",
          subject: "tool",
          requestHash: "a".repeat(64),
          policyHash: "b".repeat(64),
          inputsHash,
          decision: "allow",
          reasonCode: "allowed",
          ref: "r1",
          effectHash: "d".repeat(64),
          effectClass: "tool",
          timestampMs: 1,
          nonce: "r1",
        }),
      );
      const rows = await ledger.decisions();
      assert.equal(rows.length, 1);
      assert.equal(verifyDecisionRecord(rows[0]!, publicKeyPem), true);
      const verified = readObservations(dir).filter((row) => row.kind === "verify" && row.ok === true && row.recordType === "tool-decision");
      assert.ok(verified.length > 0, JSON.stringify(readObservations(dir), null, 2));
      assert.equal(
        verified.some((row) => row.site?.function === "FileLedger.decisions" || row.frames.some((frame) => frame.function === "FileLedger.decisions")),
        false,
        JSON.stringify(verified, null, 2),
      );
    } finally {
      ledger.close();
      releaseLocalObserveDir(dir);
      rmSync(ledgerDir, { recursive: true, force: true });
    }
  });

  it("does not skip a file in another folder whose name ends like an observation helper", () => {
    const foreign = join(root, "packages", "proxy", "tests", "signing-observe-preload.mjs");
    const owner = resolveOwner(root, `Error: probe\n    at sign (${foreign}:1:1)`);
    assert.equal(owner.owner?.path, "packages/proxy/tests/signing-observe-preload.mjs");
    assert.equal(owner.kind, "fixture");
  });

  it("does not attribute a later fixture signature to an earlier product call", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { signEffectAttestation } = await import("@verax-ai/proxy");
      const pair = generateKeyPairSync("ed25519");
      signEffectAttestation(
        { ref: "r1", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 },
        "same-org",
        undefined,
        {
          privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
          publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
        },
      );
      const { sign } = await import("node:crypto");
      sign(null, Buffer.from("fixture-after-product"), pair.privateKey);
      const fixture = readObservations(dir).find((row) => row.kind === "sign" && row.classifyReason === "format-unknown");
      const leaked = readObservations(dir).filter((row) => row.kind === "sign" && row.owner?.path.includes("ledger.ts") && row.recordType === null);
      assert.equal(leaked.length, 0, JSON.stringify(leaked, null, 2));
      assert.ok(fixture, "fixture signature was not observed");
      assert.equal(fixture.ownerKind, "fixture");
      assert.equal(fixture.owner?.path, "tests/signing-observe-capture.test.ts");
      assert.equal(fixture.product, false);
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records crypto.sign callback results with the caller frames", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { sign } = await import("node:crypto");
      const { privateKey } = generateKeyPairSync("ed25519");
      await new Promise<void>((resolve, reject) => {
        sign(null, Buffer.from("callback-sign"), privateKey, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
      const rows = readObservations(dir);
      assert.ok(rows.some((row) => row.kind === "sign" && row.primitive === "crypto.sign" && row.algorithm === "Ed25519"));
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records Sign.prototype.sign base64 output as decoded bytes", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { createSign, createVerify } = await import("node:crypto");
      const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      const message = Buffer.from("encoded-sign");
      const signer = createSign("SHA256");
      signer.update(message);
      const encoded = signer.sign(privateKey, "base64");
      const verifier = createVerify("SHA256");
      verifier.update(message);
      assert.equal(verifier.verify(publicKey, encoded, "base64"), true);
      const rows = readObservations(dir);
      const signed = rows.find((row) => row.primitive === "Sign.sign");
      const verified = rows.find((row) => row.primitive === "Verify.verify" && row.ok === true);
      assert.ok(signed);
      assert.ok(verified);
      assert.equal(signed.signatureDigest, verified.signatureDigest);
    } finally {
      releaseLocalObserveDir(dir);
    }
  });

  it("records a worker thread signature in a file named with the thread id", async () => {
    const dir = localObserveDir();
    const workerDir = mkdtempSync(join(root, "tests", ".signing-cov-"));
    try {
      installSigningObserve();
      const { Worker } = await import("node:worker_threads");
      const workerFile = join(workerDir, "sign-worker.mjs");
      const { writeFileSync, readdirSync } = await import("node:fs");
      writeFileSync(
        workerFile,
        `import { generateKeyPairSync, sign } from "node:crypto";\nconst { privateKey } = generateKeyPairSync("ed25519");\nsign(null, Buffer.from("worker-sign"), privateKey);\n`,
      );
      await new Promise<void>((resolve, reject) => {
        const worker = new Worker(workerFile, { execArgv: process.execArgv });
        worker.on("error", reject);
        worker.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`worker exit ${code}`))));
      });
      const names = readdirSync(dir).filter((name) => name.endsWith(".jsonl"));
      assert.ok(names.some((name) => /^\d+\.\d+\.jsonl$/.test(name)), names.join(","));
      const workerSign = readObservations(dir).find((row) => row.kind === "sign" && row.owner?.path.includes("sign-worker.mjs"));
      assert.ok(workerSign, JSON.stringify(readObservations(dir), null, 2));
      assert.equal(workerSign.ownerKind, "fixture");
    } finally {
      releaseLocalObserveDir(dir);
      rmSync(workerDir, { recursive: true, force: true });
    }
  });
});

describe("signing observe classifier limits", () => {
  async function signedBytes(claims: Record<string, unknown>): Promise<Buffer> {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const pair = generateKeyPairSync("ed25519");
      signDecisionRecord(
        claims as never,
        pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      );
      const row = readObservations(dir).find((item) => item.kind === "sign");
      assert.ok(row);
      const raw = (await import("node:fs")).readFileSync(join(dir, (await import("node:fs")).readdirSync(dir).find((name) => name.endsWith(".jsonl"))!), "utf8");
      const parsed = JSON.parse(raw.trim().split("\n")[0]!) as { bytesBase64: string };
      return Buffer.from(parsed.bytesBase64, "base64");
    } finally {
      releaseLocalObserveDir(dir);
    }
  }

  const baseClaims = {
    subject: "tool",
    requestHash: "a".repeat(64),
    policyHash: "b".repeat(64),
    inputsHash: "c".repeat(64),
    ref: "r1",
    effectHash: null,
    effectClass: "tool",
    timestampMs: 1,
    nonce: "r1",
    prevRecordHash: "e".repeat(64),
  };

  it("leaves an unknown operator refusal unclassified", async () => {
    const bytes = await signedBytes({
      ...baseClaims,
      decider: "verax-operator",
      decision: "deny",
      reasonCode: "not-a-known-operator-reason",
    });
    const classified = classifySignedBytes(bytes, { site: null, callers: [] });
    assert.equal(classified.recordType, null);
    assert.equal(classified.reason, "operator-refusal-unknown");
  });

  it("classifies verax-operator deny model-unknown as approval-model-refusal by exact byte fields", async () => {
    const ok = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-operator",
        decision: "deny",
        reasonCode: "model-unknown",
      }),
      { site: null, callers: [] },
    );
    assert.equal(ok.recordType, "approval-model-refusal");
    assert.equal(ok.how, "bytes");
    for (const bad of [
      { decider: "verax-operator", decision: "deny", reasonCode: "model-unknown:extra" },
      { decider: "verax-operator", decision: "allow", reasonCode: "model-unknown", effectHash: "d".repeat(64) },
      { decider: "verax-operator", decision: "deny", reasonCode: "model-unknown", nonce: "other" },
      { decider: "verax-operator", subject: "verax.halt", effectClass: "verax.control", decision: "allow", reasonCode: "halted", effectHash: "d".repeat(64) },
    ]) {
      const res = classifySignedBytes(await signedBytes({ ...baseClaims, ...bad }), { site: null, callers: [] });
      assert.equal(res.recordType, null, JSON.stringify(bad));
      assert.equal(res.reason, "operator-refusal-unknown");
    }
  });

  it("leaves a decision record that is not a known kind unclassified", async () => {
    const bytes = await signedBytes({
      ...baseClaims,
      decider: "someone-else",
      decision: "deny",
      reasonCode: "custom-kind",
    });
    const classified = classifySignedBytes(bytes, { site: null, callers: [] });
    assert.equal(classified.recordType, null);
  });

  it("leaves raw 32-byte COSE unclassified when it is not from the anchor path", async () => {
    const { cborMap, encodeCbor } = await import("@cedulon/cose");
    const pair = generateKeyPairSync("ed25519");
    const payload = Buffer.alloc(32, 7);
    const protectedHeader = encodeCbor(cborMap([[1, -8]]));
    const toBeSigned = Buffer.from(encodeCbor(["Signature1", protectedHeader, new Uint8Array(0), payload]));
    const { sign } = await import("node:crypto");
    const signature = sign(null, toBeSigned, pair.privateKey);
    const cose = encodeCbor([protectedHeader, cborMap([]), payload, new Uint8Array(signature)]);
    assert.equal(Buffer.from(cose).length > 32, true);
    const classified = classifySignedBytes(toBeSigned, {
      site: { path: "packages/proxy/src/proxy.ts", line: 1, column: 1, function: "x" },
      callers: [],
    });
    assert.equal(classified.recordType, null);
    assert.equal(classified.reason, "raw-32-byte-cose-not-anchor");
  });

  it("leaves a JWT matched on one claim unclassified", () => {
    const header = Buffer.from(JSON.stringify({ alg: "ES256" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "local-agent" })).toString("base64url");
    const classified = classifySignedBytes(Buffer.from(`${header}.${payload}`), { site: null, callers: [] });
    assert.equal(classified.recordType, null);
    assert.equal(classified.reason, "jwt-claim-incomplete");
  });

  it("classifies inventory, result and control families by the signed field combination", async () => {
    const inventory = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        subject: "crypto.inventory",
        decision: "deny",
        reasonCode: "inventory",
        effectClass: null,
        ref: null,
        nonce: "crypto-inventory",
        timestampMs: 0,
        prevRecordHash: null,
        inputsHash: null,
        requestHash: inventorySyntheticHash,
        policyHash: inventorySyntheticHash,
        effectHash: null,
      }),
      { site: null, callers: [] },
    );
    assert.equal(inventory.recordType, "inventory-synthetic-decision");
    const result = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        decision: "allow",
        reasonCode: "result-classes",
        effectHash: baseClaims.requestHash,
      }),
      { site: null, callers: [] },
    );
    assert.equal(result.recordType, "result-decision");
    const halt = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        subject: "verax.halt",
        decision: "allow",
        reasonCode: "operator-halt",
        effectClass: "verax.control",
        effectHash: baseClaims.requestHash,
      }),
      { site: null, callers: [] },
    );
    assert.equal(halt.recordType, "halt-resume-control");
    const taint = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        subject: "verax.taint-clear",
        decision: "allow",
        reasonCode: "taint-cleared",
        effectClass: "verax.control",
        effectHash: baseClaims.requestHash,
      }),
      { site: null, callers: [] },
    );
    assert.equal(taint.recordType, "taint-clear-decision");
    const revoke = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        subject: "verax.revoke",
        decision: "deny",
        reasonCode: "token-revoked",
        effectClass: "verax.control",
      }),
      { site: null, callers: [] },
    );
    assert.equal(revoke.recordType, "revoke-control");
    const removal = classifySignedBytes(
      await signedBytes({
        ...baseClaims,
        decider: "verax-proxy",
        subject: "verax.operator",
        decision: "deny",
        reasonCode: "passkey-removed",
        effectClass: "verax.control",
      }),
      { site: null, callers: [] },
    );
    assert.equal(removal.recordType, "operator-removal-decision");
  });

  it("leaves a new verax-proxy control-shaped decision unclassified", async () => {
    const bytes = await signedBytes({
      ...baseClaims,
      decider: "verax-proxy",
      subject: "verax.something-new",
      decision: "deny",
      reasonCode: "not-a-known-reason",
      effectClass: "verax.control",
    });
    const classified = classifySignedBytes(bytes, { site: null, callers: [] });
    assert.equal(classified.recordType, null);
    assert.equal(classified.reason, "decision-kind-unknown");
  });

  async function decisionTbs(claims: Array<[number, CborVal]>): Promise<Buffer> {
    const payload = Buffer.from(encodeCbor(cborMap(claims)));
    const protectedHeader = encodeCbor(cborMap([[1, -8], [3, "application/cedulon-decision-record+cbor"]]));
    return Buffer.from(encodeCbor(["Signature1", protectedHeader, new Uint8Array(0), payload]));
  }

  function proxyClaims(overrides: Record<string, CborVal> = {}): Array<[number, CborVal]> {
    const claims: Record<string, CborVal> = {
      decider: "verax-proxy",
      subject: "tool",
      requestHash: "a".repeat(64),
      policyHash: "b".repeat(64),
      inputsHash: "c".repeat(64),
      decision: "deny",
      reasonCode: "no-rule",
      ref: "r1",
      effectHash: null,
      timestampMs: 1,
      nonce: "r1",
      prevRecordHash: "e".repeat(64),
      effectClass: "tool",
      ...overrides,
    };
    const labels: Array<[string, number]> = [
      ["decider", -70501],
      ["subject", -70502],
      ["requestHash", -70503],
      ["policyHash", -70504],
      ["inputsHash", -70505],
      ["decision", -70506],
      ["reasonCode", -70507],
      ["ref", -70508],
      ["effectHash", -70509],
      ["timestampMs", -70510],
      ["nonce", -70511],
      ["prevRecordHash", -70512],
      ["effectClass", -70513],
    ];
    return labels.filter(([name]) => Object.prototype.hasOwnProperty.call(claims, name)).map(([name, label]) => [label, claims[name]]);
  }

  it("leaves result combinations the writer does not produce unclassified", async () => {
    const cases = [
      { decision: "allow", reasonCode: "result-class-error", effectHash: "a".repeat(64) },
      { decision: "deny", reasonCode: "result-classes", effectHash: null },
      { decision: "deny", reasonCode: "result-class-block:not-a-span", effectHash: null },
      { decision: "allow", reasonCode: "result-classes", effectHash: "d".repeat(64) },
    ];
    for (const item of cases) {
      const classified = classifySignedBytes(await decisionTbs(proxyClaims(item)), { site: null, callers: [] });
      assert.equal(classified.recordType, null, JSON.stringify(item));
    }
    const allowed = classifySignedBytes(
      await decisionTbs(proxyClaims({ decision: "deny", reasonCode: `result-class-block:${SPAN_CLASSES[0]}`, effectHash: null })),
      { site: null, callers: [] },
    );
    assert.equal(allowed.recordType, "result-decision");
  });

  it("leaves a result reason that fails the result family unclassified, not a tool decision", async () => {
    const classified = classifySignedBytes(
      await decisionTbs(proxyClaims({ decision: "allow", reasonCode: "result-class-error", effectHash: "a".repeat(64) })),
      { site: null, callers: [] },
    );
    assert.equal(classified.recordType, null);
    const halt = classifySignedBytes(
      await decisionTbs(
        proxyClaims({
          subject: "tool",
          effectClass: "tool",
          decision: "deny",
          reasonCode: "halt-history-mismatch",
          effectHash: null,
        }),
      ),
      { site: null, callers: [] },
    );
    assert.equal(halt.recordType, null);
  });

  it("leaves an inventory record unclassified when any one fixed field changes", async () => {
    const inventory = {
      subject: "crypto.inventory",
      decision: "deny",
      reasonCode: "inventory",
      effectClass: null,
      ref: null,
      nonce: "crypto-inventory",
      timestampMs: 0,
      prevRecordHash: null,
      inputsHash: null,
      requestHash: inventorySyntheticHash,
      policyHash: inventorySyntheticHash,
      effectHash: null,
    };
    const changes: Array<Record<string, CborVal>> = [
      { inputsHash: "c".repeat(64) },
      { ref: "r1" },
      { effectHash: "d".repeat(64) },
      { prevRecordHash: "e".repeat(64) },
      { timestampMs: 1 },
      { nonce: "other" },
      { requestHash: "a".repeat(64) },
      { policyHash: "b".repeat(64) },
    ];
    for (const change of changes) {
      const classified = classifySignedBytes(await decisionTbs(proxyClaims({ ...inventory, ...change })), { site: null, callers: [] });
      assert.equal(classified.recordType, null, JSON.stringify(change));
    }
  });

  it("leaves a number or a missing effectClass unclassified and still classifies inventory null", async () => {
    const inventory = {
      subject: "crypto.inventory",
      decision: "deny",
      reasonCode: "inventory",
      effectClass: null,
      ref: null,
      nonce: "crypto-inventory",
      timestampMs: 0,
      prevRecordHash: null,
      inputsHash: null,
      requestHash: inventorySyntheticHash,
      policyHash: inventorySyntheticHash,
      effectHash: null,
    };
    const numbered = classifySignedBytes(await decisionTbs(proxyClaims({ ...inventory, effectClass: 1 })), { site: null, callers: [] });
    assert.equal(numbered.recordType, null);
    const withoutClass = proxyClaims(inventory).filter(([label]) => label !== -70513);
    const missing = classifySignedBytes(await decisionTbs(withoutClass), { site: null, callers: [] });
    assert.equal(missing.recordType, null);
    const classified = classifySignedBytes(await decisionTbs(proxyClaims(inventory)), { site: null, callers: [] });
    assert.equal(classified.recordType, "inventory-synthetic-decision");
  });

  it("leaves a result or halt-history reason with a line break unclassified, not a tool decision", async () => {
    const reasons = [
      "result-class-block:abc\nxyz",
      "result-classes\n",
      "result-class-error\r\n",
      `result-class-block:x\u2028y`,
      "halt-history-mismatch\n",
    ];
    for (const reasonCode of reasons) {
      const classified = classifySignedBytes(
        await decisionTbs(proxyClaims({ decision: "deny", reasonCode, effectHash: null })),
        { site: null, callers: [] },
      );
      assert.equal(classified.recordType, null, JSON.stringify(reasonCode));
    }
  });

  it("matches the inventory synthetic digest with a record from the product inventory code", async () => {
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { collectCryptoInventory } = await import("../packages/body/src/crypto-inventory.ts");
      collectCryptoInventory({ env: {}, stateDir: null, cwd: root });
      const row = readObservations(dir).find((item) => item.kind === "sign" && item.recordType === "inventory-synthetic-decision");
      assert.ok(row, JSON.stringify(readObservations(dir).map((item) => item.recordType)));
      const raw = readFileSync(join(dir, `${process.pid}.${threadId}.jsonl`), "utf8");
      const signed = raw
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { kind: string; bytesBase64: string; messageDigest: string })
        .find((item) => item.kind === "sign" && item.messageDigest === row.messageDigest);
      assert.ok(signed);
      const classified = classifySignedBytes(Buffer.from(signed.bytesBase64, "base64"), { site: null, callers: [] });
      assert.equal(classified.recordType, "inventory-synthetic-decision");
      const signature1 = asArray(decodeCbor(Buffer.from(signed.bytesBase64, "base64")));
      const payloadBytes = signature1[3];
      assert.ok(payloadBytes instanceof Uint8Array);
      const payload = decodeCbor(payloadBytes);
      assert.equal(isCborMap(payload), true);
      const requestHash = isCborMap(payload) ? mapGet(payload, -70503) : undefined;
      const policyHash = isCborMap(payload) ? mapGet(payload, -70504) : undefined;
      const { INVENTORY_SYNTHETIC_HASH } = await import("./signing-observe-classify.ts");
      assert.equal(requestHash, INVENTORY_SYNTHETIC_HASH);
      assert.equal(policyHash, INVENTORY_SYNTHETIC_HASH);
      assert.equal(INVENTORY_SYNTHETIC_HASH, inventorySyntheticHash);
    } finally {
      releaseLocalObserveDir(dir);
    }
  });
});

describe("signing observe classifier tool names", () => {
  it("classifies proxy tool calls named verax.halt, verax.control and crypto.inventory as tool decisions", async () => {
    const { createProxy } = await import("../packages/proxy/src/proxy.ts");
    const { loadPolicy } = await import("../packages/proxy/src/policy.ts");
    const { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } = await import("../packages/proxy/tests/helpers.ts");
    const dir = localObserveDir();
    const ledgerDir = mkdtempSync(join(tmpdir(), "verax-tool-observe-"));
    const ledger = new FileLedger(ledgerDir, { recordSigner: RECORD_SIGNER });
    try {
      installSigningObserve();
      const proxy = createProxy({
        policy: loadPolicy({ version: 1, default: "deny", rules: [] }),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["halt-tool", "control-tool", "inventory-tool"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const principal = { brain: "brain-1", scopes: new Set<string>() };
      for (const name of ["verax.halt", "verax.control", "crypto.inventory"]) {
        await proxy.call({ name, arguments: {} }, principal);
      }
      const decisions = (await ledger.decisions()).map((row) => row.claims);
      assert.equal(decisions.length, 3);
      for (const claims of decisions) {
        assert.equal(claims.effectClass, claims.subject);
      }
      const observed = readObservations(dir).filter((row) => row.kind === "sign" && row.recordType === "tool-decision");
      assert.equal(observed.length >= 3, true, JSON.stringify(readObservations(dir).map((row) => row.recordType)));
    } finally {
      ledger.close();
      releaseLocalObserveDir(dir);
      rmSync(ledgerDir, { recursive: true, force: true });
    }
  });
});

describe("signing observe run directory", () => {
  it("does not write or delete VERAX_SIGNING_OBSERVE_RUN_DIR on the test process", () => {
    const before = runDirOps.length;
    const dir = localObserveDir();
    releaseLocalObserveDir(dir);
    assert.equal(runDirOps.length, before);
    assert.deepEqual(runDirOps, []);
    const fakeDir = mkdtempSync(join(tmpdir(), "verax-observe-watch-dir-"));
    const fakeRun = mkdtempSync(join(tmpdir(), "verax-observe-watch-run-"));
    const env: NodeJS.ProcessEnv = {
      VERAX_SIGNING_OBSERVE_DIR: fakeDir,
      VERAX_SIGNING_OBSERVE_RUN_DIR: fakeRun,
    };
    try {
      const local = localObserveDir(env);
      releaseLocalObserveDir(local);
      assert.equal(env.VERAX_SIGNING_OBSERVE_DIR, fakeDir);
      assert.equal(env.VERAX_SIGNING_OBSERVE_RUN_DIR, fakeRun);
      assert.deepEqual(runDirOps, []);
    } finally {
      rmSync(fakeDir, { recursive: true, force: true });
      rmSync(fakeRun, { recursive: true, force: true });
    }
  });

  it("reports a delete and restore of the run directory through a lowercase spelling", (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows environment variables ignore letter case; other platforms keep the name exact");
      return;
    }
    const started = process.env[RUN_DIR_KEY];
    assert.ok(started, "VERAX_SIGNING_OBSERVE_RUN_DIR is required");
    const originalName =
      Object.keys({ ...process.env }).find((name) => name.toLowerCase() === RUN_DIR_KEY.toLowerCase()) ?? RUN_DIR_KEY;
    const lower = RUN_DIR_KEY.toLowerCase();
    try {
      delete process.env[lower];
      assert.equal(process.env[RUN_DIR_KEY], undefined);
      process.env[lower] = started;
      assert.equal(process.env[RUN_DIR_KEY], started);
      assert.equal(runDirOps.includes("delete"), true, JSON.stringify(runDirOps));
      assert.equal(runDirOps.includes("set"), true, JSON.stringify(runDirOps));
    } finally {
      for (const name of Object.keys(process.env)) {
        if (name !== originalName && name.toLowerCase() === originalName.toLowerCase()) {
          delete process.env[name];
        }
      }
      process.env[originalName] = started;
      runDirOps.length = 0;
    }
    const restored = { ...process.env };
    assert.equal(restored[originalName], started);
    assert.equal(Object.keys(restored).includes(originalName), true);
    if (originalName !== lower) assert.equal(Object.keys(restored).includes(lower), false);
  });

  it("reports a change and restore of the run directory through Object.defineProperty", () => {
    const started = process.env[RUN_DIR_KEY];
    assert.ok(started, "VERAX_SIGNING_OBSERVE_RUN_DIR is required");
    const changed = `${started}-changed`;
    try {
      Object.defineProperty(process.env, RUN_DIR_KEY, {
        value: changed,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      assert.equal(process.env[RUN_DIR_KEY], changed);
      Object.defineProperty(process.env, RUN_DIR_KEY, {
        value: started,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      assert.equal(process.env[RUN_DIR_KEY], started);
      assert.equal(runDirOps.includes("define"), true, JSON.stringify(runDirOps));
    } finally {
      if (process.env[RUN_DIR_KEY] !== started) {
        Object.defineProperty(process.env, RUN_DIR_KEY, {
          value: started,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
      runDirOps.length = 0;
    }
  });

  it("restores differing observe directory variables after a capture directory", () => {
    const startedDir = process.env.VERAX_SIGNING_OBSERVE_DIR;
    const startedRun = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;
    const fakeDir = mkdtempSync(join(tmpdir(), "verax-observe-start-dir-"));
    const fakeRun = mkdtempSync(join(tmpdir(), "verax-observe-start-run-"));
    const env: NodeJS.ProcessEnv = {
      VERAX_SIGNING_OBSERVE_DIR: fakeDir,
      VERAX_SIGNING_OBSERVE_RUN_DIR: fakeRun,
    };
    try {
      const local = localObserveDir(env);
      releaseLocalObserveDir(local);
      assert.equal(env.VERAX_SIGNING_OBSERVE_DIR, fakeDir);
      assert.equal(env.VERAX_SIGNING_OBSERVE_RUN_DIR, fakeRun);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_DIR, startedDir);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_RUN_DIR, startedRun);
    } finally {
      rmSync(fakeDir, { recursive: true, force: true });
      rmSync(fakeRun, { recursive: true, force: true });
    }
  });

  it("copies a capture-test product signature into the unit run directory", async () => {
    const runDir = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;
    assert.ok(runDir, "VERAX_SIGNING_OBSERVE_RUN_DIR is required");
    const dir = localObserveDir();
    try {
      installSigningObserve();
      const { signEffectAttestation } = await import("@verax-ai/proxy");
      const pair = generateKeyPairSync("ed25519");
      signEffectAttestation(
        { ref: "r1", effectHash: "a".repeat(64), effectClass: "tool", timestampMs: 10 },
        "same-org",
        undefined,
        {
          privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
          publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
        },
      );
      const local = readObservations(dir).filter((row) => row.kind === "sign" && row.product);
      const extract = local.find((row) => row.recordType === "effect-extract-receipt");
      const attestation = local.find((row) => row.recordType === "outcome-attestation");
      assert.ok(extract, JSON.stringify(local, null, 2));
      assert.ok(attestation, JSON.stringify(local, null, 2));
      const ownFile = join(runDir, `${process.pid}.${threadId}.jsonl`);
      assert.equal(existsSync(ownFile), true, ownFile);
      const runRows = readFileSync(ownFile, "utf8")
        .split(/\r?\n/)
        .filter((line) => line.trim() !== "")
        .map((line) => JSON.parse(line) as { kind?: string; messageDigest?: string; signatureDigest?: string | null });
      for (const product of [extract, attestation]) {
        assert.ok(
          runRows.some(
            (row) =>
              row.kind === "sign" &&
              row.messageDigest === product.messageDigest &&
              row.signatureDigest === product.signatureDigest,
          ),
          `${product.recordType} missing from ${ownFile}`,
        );
      }
    } finally {
      releaseLocalObserveDir(dir);
    }
  });
});
