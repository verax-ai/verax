/**
 * Thin preload for every unit-test process and child. It patches the signing
 * primitives and writes the raw call. Site mapping and record classification
 * happen when the observation files are read, so a short-lived child such as
 * the fake transcriber does not load the TypeScript classifier.
 */
import { threadId } from "node:worker_threads";
import crypto, { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import fs from "node:fs";
import * as nodeModule from "node:module";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { currentJoseStack } from "./signing-observe-als.mjs";
import {
  currentDecisionAnswer,
  installDecisionRuntime,
  setBuildOutsideSealHandler,
} from "./signing-observe-decision.mjs";
import { applyProxyDecisionInsertions } from "./signing-observe-insert.mjs";

// Taken before a test can put others in their place: what a test does to the disk is not done to this log.
const { mkdirSync, openSync, writeSync } = fs;
const { registerHooks, syncBuiltinESMExports } = nodeModule;
// `module.register` runs its hooks in another thread and does not see a module
// loaded with `require`, so a writer could be missed without a word.
if (typeof registerHooks !== "function") {
  console.error(`signing-observe: Node ${process.versions.node} has no module.registerHooks; the unit run needs Node 22.15 or newer`);
  process.exit(1);
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PLACES_PATH = join(ROOT, "tests", ".signing-maps", "proxy-decision-places.json");
const PATCHED = Symbol.for("verax.signing.observe.patched");
const CHUNKS = Symbol.for("verax.signing.observe.chunks");
const HOOKS = Symbol.for("verax.signing.observe.hooks");
const LOADS = Symbol.for("verax.signing.observe.loads");

const observeFds = new Map();
/** How many of `loadedModules` each meta file holds. An open file says nothing about that. */
const loadsWritten = new Map();
const loadedModules = (globalThis[LOADS] ??= []);

function requireObserveDir() {
  const dir = process.env.VERAX_SIGNING_OBSERVE_DIR;
  if (!dir) {
    console.error("signing-observe: VERAX_SIGNING_OBSERVE_DIR is required");
    process.exit(1);
  }
  return dir;
}

// Product `serve --env-file` calls clearVeraxEnv after this preload has
// started. Keep the directory the process was given so later signatures
// still land in the run. A capture test that points DIR elsewhere is
// honoured while that variable is still set.
const startedDir = requireObserveDir();
const startedRun = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR || startedDir;

function observeDir() {
  return process.env.VERAX_SIGNING_OBSERVE_DIR || startedDir;
}

function observeDirs() {
  const dirs = [observeDir()];
  const run = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR || startedRun;
  if (run && run !== dirs[0]) dirs.push(run);
  return dirs;
}

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function asBuffer(value) {
  if (value == null) return null;
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (typeof value === "string") return Buffer.from(value);
  return null;
}

function decodeMaybe(value, encoding) {
  if (typeof value === "string" && typeof encoding === "string" && encoding !== "" && encoding !== "buffer") {
    try {
      return Buffer.from(value, encoding);
    } catch {
      return Buffer.from(value);
    }
  }
  return asBuffer(value);
}

function algorithmFromKey(key, named) {
  if (typeof named === "string" && named !== "") {
    const lower = named.toLowerCase();
    if (lower === "ed25519" || lower === "eddsa") return "Ed25519";
    if (lower.includes("ml-dsa-87") || lower.includes("ml-dsa87")) return "ML-DSA-87";
    return named;
  }
  try {
    let keyObject = null;
    if (key && typeof key === "object" && "asymmetricKeyType" in key) {
      keyObject = key;
    } else if (typeof key === "string" || Buffer.isBuffer(key)) {
      keyObject = createPrivateKey(key);
    } else if (key && typeof key === "object" && "key" in key) {
      const inner = key.key;
      if (typeof inner === "string" || Buffer.isBuffer(inner)) keyObject = createPrivateKey(inner);
    }
    const type = keyObject?.asymmetricKeyType ?? null;
    if (type === "ed25519") return "Ed25519";
    if (type === "ml-dsa-87") return "ML-DSA-87";
    if (type === "ec") {
      const curve = keyObject?.asymmetricKeyDetails?.namedCurve;
      if (curve === "prime256v1") return "ES256";
      if (curve === "secp384r1") return "ES384";
    }
    if (type === "rsa") return "RS256";
    if (type) return type;
  } catch {
    try {
      const pub = typeof key === "string" || Buffer.isBuffer(key) ? createPublicKey(key) : null;
      if (pub?.asymmetricKeyType === "ed25519") return "Ed25519";
      if (pub?.asymmetricKeyType === "ml-dsa-87") return "ML-DSA-87";
    } catch {
      // The caller passed a value this helper cannot read as a key.
    }
  }
  return "unknown";
}

function algorithmFromSubtle(algorithm) {
  if (typeof algorithm === "string") {
    if (algorithm === "Ed25519" || algorithm === "EdDSA") return "Ed25519";
    return algorithm;
  }
  if (algorithm && typeof algorithm === "object" && "name" in algorithm) {
    const name = String(algorithm.name);
    const hash = algorithm.hash;
    const hashName = typeof hash === "string" ? hash : hash?.name;
    if (name === "ECDSA" && hashName === "SHA-256") return "ES256";
    if (name === "ECDSA" && hashName === "SHA-384") return "ES384";
    if (name === "RSASSA-PKCS1-v1_5" && hashName === "SHA-256") return "RS256";
    if (name === "Ed25519") return "Ed25519";
    return hashName ? `${name}-${hashName}` : name;
  }
  return "unknown";
}

function observationFile(dir = observeDir()) {
  return join(dir, `${process.pid}.${threadId}.jsonl`);
}

function metaFile(dir = observeDir()) {
  return join(dir, `${process.pid}.${threadId}.meta.ndjson`);
}

function openFd(file) {
  let fd = observeFds.get(file);
  if (fd === undefined) {
    mkdirSync(dirname(file), { recursive: true });
    fd = openSync(file, "a");
    observeFds.set(file, fd);
  }
  return fd;
}

/** Brings a directory's meta file up to every module load so far. The directory may be chosen, or left and used again, during the run. */
function writeMissingLoads(dir) {
  const file = metaFile(dir);
  for (let i = loadsWritten.get(file) ?? 0; i < loadedModules.length; i += 1) {
    writeSync(openFd(file), `${JSON.stringify(loadedModules[i])}\n`);
    loadsWritten.set(file, i + 1);
  }
}

function record(row) {
  const line = `${JSON.stringify(row)}\n`;
  for (const dir of observeDirs()) {
    writeMissingLoads(dir);
    const fd = openFd(observationFile(dir));
    writeSync(fd, line);
  }
}

function recordMeta(row) {
  const line = `${JSON.stringify(row)}\n`;
  for (const dir of observeDirs()) {
    writeSync(openFd(metaFile(dir)), line);
  }
}

function recordModuleLoad(applied) {
  const row = {
    kind: "module-load",
    pid: process.pid,
    threadId,
    file: applied.file,
    canonicalRel: applied.canonicalRel,
    prepared: applied.prepared,
    expectedPlaces: applied.expectedPlaces,
    actualPlaces: applied.actualPlaces,
    reason: applied.reason,
    node: process.version,
  };
  loadedModules.push(row);
  for (const dir of observeDirs()) writeMissingLoads(dir);
}

function splitCallback(args, minArity) {
  if (args.length >= minArity && typeof args[args.length - 1] === "function") {
    return { args: args.slice(0, -1), callback: args[args.length - 1] };
  }
  return { args, callback: null };
}

function rawRow(partial) {
  const bytes = partial.bytes ?? Buffer.alloc(0);
  const asyncStack = partial.primitive.startsWith("subtle.") ? currentJoseStack() : "";
  return {
    kind: partial.kind,
    primitive: partial.primitive,
    algorithm: partial.algorithm,
    messageDigest: digest(bytes),
    signatureDigest: partial.signatureDigest,
    ok: partial.ok,
    stack: partial.stack ?? "",
    asyncStack,
    bytesBase64: bytes.toString("base64"),
    decisionWriter: partial.decisionWriter ?? null,
    pid: process.pid,
    node: process.version,
    threadId,
  };
}

function joseResolve(specifier, context, nextResolve) {
  const parent = String(context.parentURL ?? "");
  if (specifier === "jose" && !parent.includes("signing-observe-jose")) {
    return { url: pathToFileURL(join(ROOT, "tests", "signing-observe-jose.mjs")).href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}

function proxyLoad(url, context, nextLoad) {
  const res = nextLoad(url, context);
  if (res.source == null || !url.startsWith("file:")) return res;
  const filePath = fileURLToPath(url);
  const text = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");
  const applied = applyProxyDecisionInsertions(filePath, text, PLACES_PATH);
  if (!applied.matched) return res;
  recordModuleLoad(applied);
  if (!applied.prepared) return res;
  return { ...res, source: applied.source };
}

installDecisionRuntime();

// A second evaluation of this file (another URL of it) starts with its own
// directory. All that is written comes from the first, so that a signature and
// what is said about it go to the same directories.
if (!globalThis[HOOKS]) {
  globalThis[HOOKS] = true;
  setBuildOutsideSealHandler((writer, declared) => {
    recordMeta({
      kind: "decision-build-outside-seal",
      writer,
      declared,
      pid: process.pid,
      threadId,
      node: process.version,
    });
  });
  registerHooks({
    resolve: joseResolve,
    load: proxyLoad,
  });
}

if (!crypto[PATCHED]) {
  crypto[PATCHED] = true;

  const originalSign = crypto.sign.bind(crypto);
  const originalVerify = crypto.verify.bind(crypto);
  crypto.sign = (...args) => {
    const { args: callArgs, callback } = splitCallback(args, 4);
    const bytes = asBuffer(callArgs[1]) ?? Buffer.alloc(0);
    const stack = new Error("signing-observe").stack;
    const decisionWriter = currentDecisionAnswer();
    if (callback) {
      return originalSign(...callArgs, (err, signature) => {
        const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
        record(
          rawRow({
            kind: "sign",
            primitive: "crypto.sign",
            algorithm: algorithmFromKey(callArgs[2], callArgs[0]),
            signatureDigest: digest(sigBuf),
            ok: !err,
            bytes,
            stack,
            decisionWriter,
          }),
        );
        callback(err, signature);
      });
    }
    const signature = originalSign(...callArgs);
    const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
    record(
      rawRow({
        kind: "sign",
        primitive: "crypto.sign",
        algorithm: algorithmFromKey(callArgs[2], callArgs[0]),
        signatureDigest: digest(sigBuf),
        ok: true,
        bytes,
        stack,
        decisionWriter,
      }),
    );
    return signature;
  };
  crypto.verify = (...args) => {
    const { args: callArgs, callback } = splitCallback(args, 5);
    const bytes = asBuffer(callArgs[1]) ?? Buffer.alloc(0);
    const sigBuf = asBuffer(callArgs[3]) ?? Buffer.alloc(0);
    const stack = new Error("signing-observe").stack;
    if (callback) {
      return originalVerify(...callArgs, (err, ok) => {
        record(
          rawRow({
            kind: "verify",
            primitive: "crypto.verify",
            algorithm: algorithmFromKey(callArgs[2], callArgs[0]),
            signatureDigest: digest(sigBuf),
            ok: !err && ok === true,
            bytes,
            stack,
          }),
        );
        callback(err, ok);
      });
    }
    let ok = false;
    try {
      ok = originalVerify(...callArgs) === true;
    } catch (err) {
      record(
        rawRow({
          kind: "verify",
          primitive: "crypto.verify",
          algorithm: algorithmFromKey(callArgs[2], callArgs[0]),
          signatureDigest: digest(sigBuf),
          ok: false,
          bytes,
          stack,
        }),
      );
      throw err;
    }
    record(
      rawRow({
        kind: "verify",
        primitive: "crypto.verify",
        algorithm: algorithmFromKey(callArgs[2], callArgs[0]),
        signatureDigest: digest(sigBuf),
        ok,
        bytes,
        stack,
      }),
    );
    return ok;
  };

  const signProto = crypto.Sign?.prototype;
  if (signProto?.update && signProto.sign) {
    const originalUpdate = signProto.update;
    const originalProtoSign = signProto.sign;
    signProto.update = function patchedUpdate(chunk, ...rest) {
      const buf = asBuffer(chunk);
      if (buf) this[CHUNKS] = [...(this[CHUNKS] ?? []), buf];
      return originalUpdate.call(this, chunk, ...rest);
    };
    signProto.sign = function patchedProtoSign(key, ...rest) {
      const bytes = Buffer.concat(this[CHUNKS] ?? []);
      const stack = new Error("signing-observe").stack;
      const decisionWriter = currentDecisionAnswer();
      const signature = originalProtoSign.call(this, key, ...rest);
      const encoding = typeof rest[0] === "string" ? rest[0] : typeof key === "object" && key && "outputEncoding" in key ? null : rest[0];
      const outputEncoding = typeof rest[0] === "string" ? rest[0] : null;
      const sigBuf = decodeMaybe(signature, outputEncoding) ?? Buffer.alloc(0);
      void encoding;
      record(
        rawRow({
          kind: "sign",
          primitive: "Sign.sign",
          algorithm: algorithmFromKey(key, null),
          signatureDigest: digest(sigBuf),
          ok: true,
          bytes,
          stack,
          decisionWriter,
        }),
      );
      return signature;
    };
  }

  const verifyProto = crypto.Verify?.prototype;
  if (verifyProto?.update && verifyProto.verify) {
    const originalUpdate = verifyProto.update;
    const originalProtoVerify = verifyProto.verify;
    verifyProto.update = function patchedVerifyUpdate(chunk, ...rest) {
      const buf = asBuffer(chunk);
      if (buf) this[CHUNKS] = [...(this[CHUNKS] ?? []), buf];
      return originalUpdate.call(this, chunk, ...rest);
    };
    verifyProto.verify = function patchedProtoVerify(key, signature, ...rest) {
      const bytes = Buffer.concat(this[CHUNKS] ?? []);
      const encoding = typeof rest[0] === "string" ? rest[0] : null;
      const sigBuf = decodeMaybe(signature, encoding) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const ok = originalProtoVerify.call(this, key, signature, ...rest) === true;
      record(
        rawRow({
          kind: "verify",
          primitive: "Verify.verify",
          algorithm: algorithmFromKey(key, null),
          signatureDigest: digest(sigBuf),
          ok,
          bytes,
          stack,
        }),
      );
      return ok;
    };
  }

  syncBuiltinESMExports();

  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const originalSubtleSign = subtle.sign.bind(subtle);
    const originalSubtleVerify = subtle.verify.bind(subtle);
    subtle.sign = async (algorithm, key, data) => {
      const bytes = asBuffer(data) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const decisionWriter = currentDecisionAnswer();
      const signature = await originalSubtleSign(algorithm, key, data);
      const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
      record(
        rawRow({
          kind: "sign",
          primitive: "subtle.sign",
          algorithm: algorithmFromSubtle(algorithm),
          signatureDigest: digest(sigBuf),
          ok: true,
          bytes,
          stack,
          decisionWriter,
        }),
      );
      return signature;
    };
    subtle.verify = async (algorithm, key, signature, data) => {
      const bytes = asBuffer(data) ?? Buffer.alloc(0);
      const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const ok = await originalSubtleVerify(algorithm, key, signature, data);
      record(
        rawRow({
          kind: "verify",
          primitive: "subtle.verify",
          algorithm: algorithmFromSubtle(algorithm),
          signatureDigest: digest(sigBuf),
          ok,
          bytes,
          stack,
        }),
      );
      return ok;
    };
  }
}

void isAbsolute;
