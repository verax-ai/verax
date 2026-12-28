import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { linkSync, readFileSync, realpathSync, rmSync, existsSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { makeDirs, syncName, whenLetGo, writeSynced } from "@verax-ai/proxy";
import { onceLetGo } from "./atomic-write.ts";
import { EX_CONFIG } from "./config.ts";

export type KeyPair = { privateKeyPem: string; publicKeyPem: string };

export class KeysPartialError extends Error {
  readonly code = EX_CONFIG;
  constructor() {
    super("keys-partial");
    this.name = "KeysPartialError";
  }
}

/** Records are there and the key that signed them is not: a new key would sign a ledger nobody can verify. */
export class KeysMissingError extends Error {
  readonly code = EX_CONFIG;
  constructor(dir: string) {
    super(
      `record-key-missing: ${dir} holds no record key, and the state directory holds signed records. If the keys are in another directory, set VERAX_KEYS_DIR to it; otherwise put them back from a copy.`,
    );
    this.name = "KeysMissingError";
  }
}

export class KeyAlgorithmError extends Error {
  readonly code = EX_CONFIG;
  constructor(which: string) {
    super(`${which} public key is not ed25519`);
    this.name = "KeyAlgorithmError";
  }
}

export class KeyPairError extends Error {
  readonly code = EX_CONFIG;
  constructor(which: string) {
    super(`${which}-public-key-mismatch`);
    this.name = "KeyPairError";
  }
}

/** What is signed with one key and read with another is a record nobody can verify: that stops the start. */
export function assertKeyPair(keys: KeyPair, which: string): void {
  try {
    if (publicKeyDer(keys.publicKeyPem).equals(publicKeyDerFromPrivate(keys.privateKeyPem))) return;
  } catch {
    // A file that is no key does not belong to the other one either.
  }
  throw new KeyPairError(which);
}

/** A public key this process will verify with. Anything but Ed25519 stops start. */
export function assertEd25519PublicKey(pem: string, which: string): void {
  let type: string | undefined;
  try {
    type = createPublicKey(pem).asymmetricKeyType;
  } catch {
    throw new KeyAlgorithmError(which);
  }
  if (type !== "ed25519") throw new KeyAlgorithmError(which);
}

/** Key type `loadOrCreateSigners` generates for the record and effect signers. */
export const RECORD_KEY_TYPE = "ed25519";

function pair(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync(RECORD_KEY_TYPE);
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

/**
 * Makes the files of a new set of keys. All of them are written under other names before the first one gets
 * its own, so a full disk leaves none. A name that is taken stays as it is: false then, and the set is that
 * of the start that was faster. A file that has its name is never taken away or written over here, since
 * another start may be using it by then. The files and their names are on the disk when this returns: rows
 * are signed next, and those outlive a power cut.
 */
export function writeNewKeys(files: readonly (readonly [path: string, pem: string])[]): boolean {
  const aside = files.map(([path]) => `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`);
  try {
    files.forEach(([, pem], at) => writeSynced(aside[at]!, pem, { mode: 0o600, flag: "wx" }));
    if (!files.every(([path], at) => giveName(aside[at]!, path))) return false;
  } finally {
    for (const tmp of aside) {
      if (!onceLetGo(() => rmSync(tmp, { force: true }))) process.stderr.write(`verax: ${tmp} could not be removed; it holds a key, take it away\n`);
    }
  }
  // Behind that, so that a power cut does not bring the other names back.
  nameKeys(files.map(([path]) => path));
  return true;
}

/** What stands at `paths` keeps its names in a power cut. Whoever finds a set asks for it too: who made it may have failed at this step. */
export function nameKeys(paths: readonly string[]): void {
  for (const path of paths) for (const name of [path, dirname(path)]) syncName(name);
}

/** Puts a finished file at `path` in one step. False when something is there already. */
function giveName(from: string, path: string): boolean {
  const taken = (err: unknown): boolean => (err as NodeJS.ErrnoException).code === "EEXIST";
  try {
    whenLetGo(`name ${path}`, () => {
      try {
        linkSync(from, path);
      } catch (err) {
        if (taken(err)) throw err;
        // Some file systems have no links. `copyFileSync` would take the file away again when it fails.
        writeSynced(path, readFileSync(from), { mode: 0o600, flag: "wx" });
      }
    });
    return true;
  } catch (err) {
    if (taken(err)) return false;
    throw err;
  }
}

/** How long a start waits for the keys another start is writing. It writes four small files. */
const KEYS_WAIT_MS = 3_000;

/** What a body writes only after it has its keys. */
const SIGNED = ["decisions.jsonl", "effects.jsonl", "starts.jsonl", "pieces", "memory-commits.jsonl", "model-incidents"];

const signedBefore = (stateDir: string): boolean => SIGNED.some((name) => existsSync(join(stateDir, name)));

function readsAsPrivateKey(path: string): boolean {
  try {
    return createPrivateKey(readFileSync(path, "utf8")).asymmetricKeyType === RECORD_KEY_TYPE;
  } catch {
    return false;
  }
}

const publicOf = (path: string): string =>
  createPublicKey(readFileSync(path, "utf8")).export({ type: "spki", format: "pem" }).toString();

/**
 * A first start that was ended while it wrote its keys leaves the first one, two or three of the four.
 * Nothing was signed with them while the directory holds no ledger, so the set is finished: a key that
 * is there stays, a public key is read from its private one. Any other partial set is a loss that a
 * person has to see, and stays refused.
 */
function finishFirstKeys(stateDir: string, [recPriv, recPub, effPriv, effPub]: readonly [string, string, string, string]): void {
  if (signedBefore(stateDir)) return;
  const there = [recPriv, recPub, effPriv, effPub].map((path) => existsSync(path));
  if (!there[0] || there.some((is, at) => is && !there[at === 0 ? 0 : at - 1])) return;
  if (!readsAsPrivateKey(recPriv)) return;
  if (!there[1]) writeNewKeys([[recPub, publicOf(recPriv)]]);
  if (!there[2]) writeNewKeys([[effPriv, pair().privateKeyPem]]);
  if (!readsAsPrivateKey(effPriv)) return;
  writeNewKeys([[effPub, publicOf(effPriv)]]);
}

/** Keys live here. Default is `<stateDir>/keys`; `listen` / `createBodyServices` may pass `keysDir`. */
export function resolveKeysDir(stateDir: string, keysDir?: string | null): string {
  const explicit = keysDir?.trim();
  if (explicit) return explicit;
  return join(stateDir, "keys");
}

/** Memory head lives here. `VERAX_MEMORY_HEAD_DIR` wins; otherwise the keys directory. */
export function resolveHeadDir(stateDir: string, keysDir?: string | null, headDir?: string | null): string {
  const explicit = headDir?.trim();
  if (explicit) return explicit;
  return resolveKeysDir(stateDir, keysDir);
}

/** Physical path for custody and head identity: junctions resolved, win32 case-folded. */
export function canonicalizeDirPath(dir: string): string {
  const abs = resolve(dir);
  let real = abs;
  try {
    real = realpathSync.native(abs);
  } catch {
    // Missing leaf: realpath the nearest existing ancestor, then reattach the rest.
    const missing: string[] = [];
    let cursor = abs;
    for (;;) {
      const parent = dirname(cursor);
      if (parent === cursor) break;
      missing.unshift(basename(cursor));
      try {
        real = join(realpathSync.native(parent), ...missing);
        break;
      } catch {
        cursor = parent;
      }
    }
  }
  return process.platform === "win32" ? real.toLowerCase() : real;
}

/** True when `inner` is `root` or a path under it. */
export function pathIsInsideDir(root: string, inner: string): boolean {
  const rootAbs = canonicalizeDirPath(root);
  const innerAbs = canonicalizeDirPath(inner);
  if (innerAbs === rootAbs) return true;
  const rel = relative(rootAbs, innerAbs);
  if (rel === "") return true;
  if (isAbsolute(rel)) return false;
  return rel !== ".." && !rel.startsWith(`..${sep}`);
}

export function loadOrCreateSigners(stateDir: string, keysDir?: string | null): {
  recordSigner: KeyPair;
  effectSigner: KeyPair;
} {
  const dir = resolveKeysDir(stateDir, keysDir);
  const recPriv = join(dir, "record.private.pem");
  const recPub = join(dir, "record.public.pem");
  const effPriv = join(dir, "effect.private.pem");
  const effPub = join(dir, "effect.public.pem");
  const paths = [recPriv, recPub, effPriv, effPub];
  const present = () => paths.filter((p) => existsSync(p)).length;
  // Asked in this order: another first start makes its keys before it signs, so keys behind what is signed are seen.
  if (signedBefore(stateDir) && present() === 0) throw new KeysMissingError(dir);
  makeDirs(dir);
  // The keys are made before the ledger is locked, so two bodies can be here at once. One of them
  // makes the first file, and the keys are that one's: the other waits for the rest of them.
  const made =
    present() === 0
      ? (() => {
          const record = pair();
          const effect = pair();
          return writeNewKeys([
            [recPriv, record.privateKeyPem],
            [recPub, record.publicKeyPem],
            [effPriv, effect.privateKeyPem],
            [effPub, effect.publicKeyPem],
          ])
            ? { recordSigner: record, effectSigner: effect }
            : null;
        })()
      : null;
  const until = performance.now() + KEYS_WAIT_MS;
  while (made === null && present() !== 4) {
    if (performance.now() >= until) {
      if (resolve(dir) === resolve(stateDir, "keys")) finishFirstKeys(stateDir, [recPriv, recPub, effPriv, effPub]);
      if (present() !== 4) throw new KeysPartialError();
      break;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
  if (made === null) nameKeys(paths);
  const loaded = made ?? {
    recordSigner: {
      privateKeyPem: readFileSync(recPriv, "utf8"),
      publicKeyPem: readFileSync(recPub, "utf8"),
    },
    effectSigner: {
      privateKeyPem: readFileSync(effPriv, "utf8"),
      publicKeyPem: readFileSync(effPub, "utf8"),
    },
  };
  assertEd25519PublicKey(loaded.recordSigner.publicKeyPem, "record");
  assertEd25519PublicKey(loaded.effectSigner.publicKeyPem, "effect");
  // The record keys are compared where the ledger is opened.
  assertKeyPair(loaded.effectSigner, "effect");
  return loaded;
}

function publicKeyDer(pem: string): Buffer {
  return createPublicKey(pem).export({ type: "spki", format: "der" }) as Buffer;
}

function publicKeyDerFromPrivate(pem: string): Buffer {
  return createPublicKey(createPrivateKey(pem)).export({ type: "spki", format: "der" }) as Buffer;
}

function assertSignerMatchesPublicKey(publicKeyPem: string, privateKeyPem: string): void {
  if (!publicKeyDer(publicKeyPem).equals(publicKeyDerFromPrivate(privateKeyPem))) {
    throw new Error("record-public-key-mismatch");
  }
}

function resolveTrustPublicKey(opts: {
  stateDir: string;
  keysDir?: string;
  recordSigner: KeyPair;
}): string {
  const explicit = opts.keysDir?.trim();
  if (!explicit) {
    assertSignerMatchesPublicKey(opts.recordSigner.publicKeyPem, opts.recordSigner.privateKeyPem);
    return opts.recordSigner.publicKeyPem;
  }
  const trustPub = join(resolveKeysDir(opts.stateDir, explicit), "record.public.pem");
  if (!existsSync(trustPub)) {
    throw new Error(`record-public-key-missing:${trustPub}`);
  }
  const publicKeyPem = readFileSync(trustPub, "utf8");
  assertEd25519PublicKey(publicKeyPem, "record");
  assertSignerMatchesPublicKey(publicKeyPem, opts.recordSigner.privateKeyPem);
  return publicKeyPem;
}

function assertRecordPubkeyPin(publicKeyPem: string): void {
  const pin = process.env.VERAX_RECORD_PUBKEY_PIN?.trim() ?? "";
  if (pin === "") return;
  let pinnedDer: Buffer;
  try {
    pinnedDer = publicKeyDer(pin);
  } catch {
    throw new Error("record-pubkey-pin-mismatch");
  }
  if (!pinnedDer.equals(publicKeyDer(publicKeyPem))) {
    throw new Error("record-pubkey-pin-mismatch");
  }
}

/**
 * Record public/private match plus `VERAX_RECORD_PUBKEY_PIN` (PEM).
 * Body open, rehead, and reattest call this before any head write.
 */
export function assertRecordKeyTrust(opts: {
  stateDir: string;
  keysDir?: string;
  recordSigner: KeyPair;
}): string {
  const publicKeyPem = resolveTrustPublicKey(opts);
  assertRecordPubkeyPin(publicKeyPem);
  return publicKeyPem;
}
