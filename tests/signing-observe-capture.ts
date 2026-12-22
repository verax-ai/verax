/**
 * Wraps the signing and verifying primitives and records every call:
 * algorithm, digests of the bytes and the signature, and the stacks used
 * later to name the owner frame.
 */
import { threadId } from "node:worker_threads";
import { createHash, createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { mkdirSync, openSync, writeSync } from "node:fs";
import { createRequire, register, syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { currentJoseStack } from "./signing-observe-als.mjs";
import type { ClassifyResult } from "./signing-observe-classify.ts";
import {
  asDecisionFixture,
  currentDecisionAnswer,
  installDecisionRuntime,
  setBuildOutsideSealHandler,
  type DecisionWriterAnswer,
} from "./signing-observe-decision.mjs";
import type { DistMapFailure, ObservedSite, OwnerKind } from "./signing-observe-site.ts";

export { asDecisionFixture, type DecisionWriterAnswer };

export type Observation = {
  kind: "sign" | "verify";
  primitive: string;
  algorithm: string;
  messageDigest: string;
  signatureDigest: string | null;
  ok: boolean | null;
  site: ObservedSite | null;
  owner: ObservedSite | null;
  ownerKind: OwnerKind;
  callers: ObservedSite[];
  frames: ObservedSite[];
  product: boolean;
  recordType: string | null;
  /** Type classified from this observation's own bytes and context. Never copied from a matching signature. */
  bytesRecordType: string | null;
  classifyHow: ClassifyResult["how"];
  classifyReason: string | null;
  distUnmapped: DistMapFailure | null;
  decisionWriter?: DecisionWriterAnswer | null;
  pid?: number;
  threadId?: number;
  node: string;
};

const PATCHED = Symbol.for("verax.signing.observe.patched");
const CHUNKS = Symbol.for("verax.signing.observe.chunks");
const HOOKS = Symbol.for("verax.signing.observe.hooks");

const observeFds = new Map<string, number>();

let startedDir: string | null = null;
let startedRun: string | null = null;

function rememberObserveDirs(): void {
  const dir = process.env.VERAX_SIGNING_OBSERVE_DIR;
  if (!dir && !startedDir) {
    throw new Error("VERAX_SIGNING_OBSERVE_DIR is required");
  }
  if (!startedDir && dir) {
    startedDir = dir;
    startedRun = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR || dir;
  }
}

function observeDir(): string {
  rememberObserveDirs();
  const dir = process.env.VERAX_SIGNING_OBSERVE_DIR || startedDir;
  if (!dir) {
    throw new Error("VERAX_SIGNING_OBSERVE_DIR is required");
  }
  return dir;
}

function observeDirs(): string[] {
  const dirs = [observeDir()];
  const run = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR || startedRun;
  if (run && run !== dirs[0]) dirs.push(run);
  return dirs;
}

function digest(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function asBuffer(value: unknown): Buffer | null {
  if (value == null) return null;
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (typeof value === "string") return Buffer.from(value);
  return null;
}

function decodeMaybe(value: unknown, encoding: unknown): Buffer | null {
  if (typeof value === "string" && typeof encoding === "string" && encoding !== "" && encoding !== "buffer") {
    try {
      return Buffer.from(value, encoding as BufferEncoding);
    } catch {
      return Buffer.from(value);
    }
  }
  return asBuffer(value);
}

function algorithmFromKey(key: unknown, named: unknown): string {
  if (typeof named === "string" && named !== "") {
    const lower = named.toLowerCase();
    if (lower === "ed25519" || lower === "eddsa") return "Ed25519";
    if (lower.includes("ml-dsa-87") || lower.includes("ml-dsa87")) return "ML-DSA-87";
    return named;
  }
  try {
    let keyObject: KeyObject | null = null;
    if (key && typeof key === "object" && "asymmetricKeyType" in (key as KeyObject)) {
      keyObject = key as KeyObject;
    } else if (typeof key === "string" || Buffer.isBuffer(key)) {
      keyObject = createPrivateKey(key as string | Buffer);
    } else if (key && typeof key === "object" && "key" in (key as { key?: unknown })) {
      const inner = (key as { key: unknown }).key;
      if (typeof inner === "string" || Buffer.isBuffer(inner)) keyObject = createPrivateKey(inner as string | Buffer);
    }
    const type = keyObject?.asymmetricKeyType ?? null;
    if (type === "ed25519") return "Ed25519";
    if ((type as string | null) === "ml-dsa-87") return "ML-DSA-87";
    if (type === "ec") {
      const curve = keyObject?.asymmetricKeyDetails?.namedCurve;
      if (curve === "prime256v1") return "ES256";
      if (curve === "secp384r1") return "ES384";
    }
    if (type === "rsa") return "RS256";
    if (type) return type;
  } catch {
    try {
      const pub = typeof key === "string" || Buffer.isBuffer(key) ? createPublicKey(key as string | Buffer) : null;
      if (pub?.asymmetricKeyType === "ed25519") return "Ed25519";
      if ((pub?.asymmetricKeyType as string | undefined) === "ml-dsa-87") return "ML-DSA-87";
    } catch {
      // The caller passed a value this helper cannot read as a key.
    }
  }
  return "unknown";
}

function algorithmFromSubtle(algorithm: unknown): string {
  if (typeof algorithm === "string") {
    if (algorithm === "Ed25519" || algorithm === "EdDSA") return "Ed25519";
    return algorithm;
  }
  if (algorithm && typeof algorithm === "object" && "name" in algorithm) {
    const name = String((algorithm as { name: unknown }).name);
    const hash = (algorithm as { hash?: { name?: string } | string }).hash;
    const hashName = typeof hash === "string" ? hash : hash?.name;
    if (name === "ECDSA" && hashName === "SHA-256") return "ES256";
    if (name === "ECDSA" && hashName === "SHA-384") return "ES384";
    if (name === "RSASSA-PKCS1-v1_5" && hashName === "SHA-256") return "RS256";
    if (name === "Ed25519") return "Ed25519";
    return hashName ? `${name}-${hashName}` : name;
  }
  return "unknown";
}

function observationFile(dir = observeDir()): string {
  return join(dir, `${process.pid}.${threadId}.jsonl`);
}

function metaFile(dir = observeDir()): string {
  return join(dir, `${process.pid}.${threadId}.meta.ndjson`);
}

function recordRaw(row: Record<string, unknown>): void {
  const line = `${JSON.stringify(row)}\n`;
  for (const dir of observeDirs()) {
    const file = observationFile(dir);
    let fd = observeFds.get(file);
    if (fd === undefined) {
      mkdirSync(dir, { recursive: true });
      fd = openSync(file, "a");
      observeFds.set(file, fd);
    }
    writeSync(fd, line);
  }
}

function recordMetaRaw(row: Record<string, unknown>): void {
  const line = `${JSON.stringify(row)}\n`;
  for (const dir of observeDirs()) {
    const file = metaFile(dir);
    let fd = observeFds.get(file);
    if (fd === undefined) {
      mkdirSync(dir, { recursive: true });
      fd = openSync(file, "a");
      observeFds.set(file, fd);
    }
    writeSync(fd, line);
  }
}

function splitCallback(args: unknown[], minArity: number): { args: unknown[]; callback: ((...cb: unknown[]) => void) | null } {
  if (args.length >= minArity && typeof args[args.length - 1] === "function") {
    return { args: args.slice(0, -1), callback: args[args.length - 1] as (...cb: unknown[]) => void };
  }
  return { args, callback: null };
}

function rawRow(partial: {
  kind: "sign" | "verify";
  primitive: string;
  algorithm: string;
  signatureDigest: string;
  ok: boolean;
  bytes: Buffer;
  stack?: string;
  decisionWriter?: DecisionWriterAnswer | null;
}): Record<string, unknown> {
  const bytes = partial.bytes;
  return {
    kind: partial.kind,
    primitive: partial.primitive,
    algorithm: partial.algorithm,
    messageDigest: digest(bytes),
    signatureDigest: partial.signatureDigest,
    ok: partial.ok,
    stack: partial.stack ?? "",
    asyncStack: partial.primitive.startsWith("subtle.") ? currentJoseStack() : "",
    bytesBase64: bytes.toString("base64"),
    decisionWriter: partial.decisionWriter ?? null,
    pid: process.pid,
    node: process.version,
    threadId,
  };
}

function installJoseHook(): void {
  const globalFlags = globalThis as typeof globalThis & { [HOOKS]?: boolean };
  if (globalFlags[HOOKS]) return;
  globalFlags[HOOKS] = true;
  try {
    register("./signing-observe-hooks.mjs", import.meta.url);
  } catch {
    // The preload may already have registered the same hooks.
  }
  void pathToFileURL;
}

export function installSigningObserve(): void {
  installDecisionRuntime();
  installJoseHook();
  const require = createRequire(import.meta.url);
  const crypto = require("node:crypto") as typeof import("node:crypto") & { [PATCHED]?: boolean };
  if (crypto[PATCHED]) return;
  crypto[PATCHED] = true;
  setBuildOutsideSealHandler((writer, declared) => {
    recordMetaRaw({
      kind: "decision-build-outside-seal",
      writer,
      declared,
      pid: process.pid,
      threadId,
      node: process.version,
    });
  });

  const originalSign = crypto.sign.bind(crypto);
  const originalVerify = crypto.verify.bind(crypto);
  crypto.sign = ((...args: unknown[]) => {
    const split = splitCallback(args, 4);
    const bytes = asBuffer(split.args[1]) ?? Buffer.alloc(0);
    const stack = new Error("signing-observe").stack;
    const decisionWriter = currentDecisionAnswer();
    if (split.callback) {
      return (originalSign as (...inner: unknown[]) => unknown)(...split.args, ((err: Error | null, signature: Buffer) => {
        const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
        recordRaw(
          rawRow({
            kind: "sign",
            primitive: "crypto.sign",
            algorithm: algorithmFromKey(split.args[2], split.args[0]),
            signatureDigest: digest(sigBuf),
            ok: !err,
            bytes,
            stack,
            decisionWriter,
          }),
        );
        split.callback?.(err, signature);
      }));
    }
    const signature = originalSign(...(split.args as Parameters<typeof crypto.sign>));
    const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
    recordRaw(
      rawRow({
        kind: "sign",
        primitive: "crypto.sign",
        algorithm: algorithmFromKey(split.args[2], split.args[0]),
        signatureDigest: digest(sigBuf),
        ok: true,
        bytes,
        stack,
        decisionWriter,
      }),
    );
    return signature;
  }) as typeof crypto.sign;

  crypto.verify = ((...args: unknown[]) => {
    const split = splitCallback(args, 5);
    const bytes = asBuffer(split.args[1]) ?? Buffer.alloc(0);
    const sigBuf = asBuffer(split.args[3]) ?? Buffer.alloc(0);
    const stack = new Error("signing-observe").stack;
    if (split.callback) {
      return (originalVerify as (...inner: unknown[]) => unknown)(...split.args, ((err: Error | null, ok: boolean) => {
        recordRaw(
          rawRow({
            kind: "verify",
            primitive: "crypto.verify",
            algorithm: algorithmFromKey(split.args[2], split.args[0]),
            signatureDigest: digest(sigBuf),
            ok: !err && ok === true,
            bytes,
            stack,
          }),
        );
        split.callback?.(err, ok);
      }));
    }
    let ok = false;
    try {
      const verified: unknown = originalVerify(...(split.args as Parameters<typeof crypto.verify>));
      ok = verified === true;
    } catch (err) {
      recordRaw(
        rawRow({
          kind: "verify",
          primitive: "crypto.verify",
          algorithm: algorithmFromKey(split.args[2], split.args[0]),
          signatureDigest: digest(sigBuf),
          ok: false,
          bytes,
          stack,
        }),
      );
      throw err;
    }
    recordRaw(
      rawRow({
        kind: "verify",
        primitive: "crypto.verify",
        algorithm: algorithmFromKey(split.args[2], split.args[0]),
        signatureDigest: digest(sigBuf),
        ok,
        bytes,
        stack,
      }),
    );
    return ok;
  }) as typeof crypto.verify;

  const signProto = crypto.Sign?.prototype as { update?: Function; sign?: Function; [CHUNKS]?: Buffer[] } | undefined;
  if (signProto?.update && signProto.sign) {
    const originalUpdate = signProto.update;
    const originalProtoSign = signProto.sign;
    signProto.update = function patchedUpdate(this: { [CHUNKS]?: Buffer[] }, chunk: unknown, ...rest: unknown[]) {
      const buf = asBuffer(chunk);
      if (buf) this[CHUNKS] = [...(this[CHUNKS] ?? []), buf];
      return originalUpdate.call(this, chunk, ...rest);
    };
    signProto.sign = function patchedProtoSign(this: { [CHUNKS]?: Buffer[] }, key: unknown, ...rest: unknown[]) {
      const bytes = Buffer.concat(this[CHUNKS] ?? []);
      const stack = new Error("signing-observe").stack;
      const decisionWriter = currentDecisionAnswer();
      const signature = originalProtoSign.call(this, key, ...rest);
      const encoding = typeof rest[0] === "string" ? rest[0] : null;
      const sigBuf = decodeMaybe(signature, encoding) ?? Buffer.alloc(0);
      recordRaw(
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

  const verifyProto = crypto.Verify?.prototype as {
    update?: (chunk: unknown, ...rest: unknown[]) => unknown;
    verify?: (key: unknown, signature: unknown, ...rest: unknown[]) => boolean;
    [CHUNKS]?: Buffer[];
  } | undefined;
  if (verifyProto?.update && verifyProto.verify) {
    const originalUpdate = verifyProto.update;
    const originalProtoVerify = verifyProto.verify;
    verifyProto.update = function patchedVerifyUpdate(this: { [CHUNKS]?: Buffer[] }, chunk: unknown, ...rest: unknown[]) {
      const buf = asBuffer(chunk);
      if (buf) this[CHUNKS] = [...(this[CHUNKS] ?? []), buf];
      return originalUpdate.call(this, chunk, ...rest);
    };
    verifyProto.verify = function patchedProtoVerify(this: { [CHUNKS]?: Buffer[] }, key: unknown, signature: unknown, ...rest: unknown[]) {
      const bytes = Buffer.concat(this[CHUNKS] ?? []);
      const encoding = typeof rest[0] === "string" ? rest[0] : null;
      const sigBuf = decodeMaybe(signature, encoding) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const ok = originalProtoVerify.call(this, key, signature, ...rest) === true;
      recordRaw(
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
    subtle.sign = (async (algorithm: unknown, key: unknown, data: unknown) => {
      const bytes = asBuffer(data) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const decisionWriter = currentDecisionAnswer();
      const signature = await originalSubtleSign(algorithm as AlgorithmIdentifier, key as CryptoKey, data as BufferSource);
      const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
      recordRaw(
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
    }) as typeof subtle.sign;
    subtle.verify = (async (algorithm: unknown, key: unknown, signature: unknown, data: unknown) => {
      const bytes = asBuffer(data) ?? Buffer.alloc(0);
      const sigBuf = asBuffer(signature) ?? Buffer.alloc(0);
      const stack = new Error("signing-observe").stack;
      const ok = await originalSubtleVerify(
        algorithm as AlgorithmIdentifier,
        key as CryptoKey,
        signature as BufferSource,
        data as BufferSource,
      );
      recordRaw(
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
    }) as typeof subtle.verify;
  }
}

export function observationsPathForPid(pid = process.pid): string {
  return join(observeDir(), `${pid}.${threadId}.jsonl`);
}
