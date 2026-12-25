import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, realpathSync, rmSync, statSync, unlinkSync, writeFileSync, existsSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { onceLetGo, renameWhenLetGo, writeFileAtomic } from "./atomic-write.ts";
import { EX_CONFIG } from "./config.ts";

export type KeyPair = { privateKeyPem: string; publicKeyPem: string };

export class KeysPartialError extends Error {
  readonly code = EX_CONFIG;
  constructor() {
    super("keys-partial");
    this.name = "KeysPartialError";
  }
}

export class KeyAlgorithmError extends Error {
  readonly code = EX_CONFIG;
  constructor(which: string) {
    super(`${which} public key is not ed25519`);
    this.name = "KeyAlgorithmError";
  }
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

function writePemAtomic(path: string, pem: string): void {
  writeFileAtomic(path, pem);
}

/**
 * Makes a new set of keys. All but its first file are written under other names before one of the set is
 * there, so a full disk leaves none. The first file says whose set it is: false when another start made
 * it, or finished it since. What stands under its own name is never taken away again here: another start
 * may be using it by then.
 */
export function writeNewKeys([first, ...rest]: readonly [KeyFile, ...KeyFile[]]): boolean {
  const aside = rest.map(([path]) => `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`);
  try {
    rest.forEach(([, pem], at) => writeFileSync(aside[at]!, pem, { encoding: "utf8", mode: 0o600, flag: "wx" }));
    if (!writePemFirst(...first)) return false;
    for (const [at, [path]] of rest.entries()) {
      if (existsSync(path)) return false;
      renameWhenLetGo(aside[at]!, path);
    }
    return true;
  } finally {
    for (const tmp of aside) onceLetGo(() => rmSync(tmp, { force: true }));
  }
}

type KeyFile = readonly [path: string, pem: string];

/** False when the file is there already. Of two processes that make it at once, one is told true. */
function writePemFirst(path: string, pem: string): boolean {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw err;
  }
  let mine = false;
  try {
    writeFileSync(fd, pem, { encoding: "utf8" });
    return true;
  } catch (err) {
    // Half a key on a full disk would have to be taken away by hand. A start that waited for it may have put its own there.
    mine = fstatSync(fd, { bigint: true }).ino === statSync(path, { bigint: true, throwIfNoEntry: false })?.ino;
    throw err;
  } finally {
    closeSync(fd);
    if (mine) onceLetGo(() => unlinkSync(path));
  }
}

/** How long a start waits for the keys another start is writing. It writes four small files. */
const KEYS_WAIT_MS = 3_000;

/** What a body writes only after it has its keys. */
const SIGNED = ["decisions.jsonl", "effects.jsonl", "starts.jsonl", "pieces"];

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
  if (SIGNED.some((name) => existsSync(join(stateDir, name)))) return;
  const there = [recPriv, recPub, effPriv, effPub].map((path) => existsSync(path));
  if (!there[0] || there.some((is, at) => is && !there[at === 0 ? 0 : at - 1])) return;
  if (!readsAsPrivateKey(recPriv)) {
    // The first file is made and then filled. One that was never filled is no key.
    if (there[1] || statSync(recPriv).size > 0) return;
    unlinkSync(recPriv);
    writePemFirst(recPriv, pair().privateKeyPem);
  }
  if (!there[1]) writePemAtomic(recPub, publicOf(recPriv));
  if (!there[2]) writePemFirst(effPriv, pair().privateKeyPem);
  if (!readsAsPrivateKey(effPriv)) return;
  writePemAtomic(effPub, publicOf(effPriv));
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
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const recPriv = join(dir, "record.private.pem");
  const recPub = join(dir, "record.public.pem");
  const effPriv = join(dir, "effect.private.pem");
  const effPub = join(dir, "effect.public.pem");
  const paths = [recPriv, recPub, effPriv, effPub];
  const present = () => paths.filter((p) => existsSync(p)).length;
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
