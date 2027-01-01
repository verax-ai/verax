import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { makeDirs, OPERATOR_REMOVED_DIR, operatorRemovalMark, syncName, whenLetGo, writeSynced, type LedgerMoment } from "@verax-ai/proxy";

import { writeFileAtomic } from "./atomic-write.ts";
import { isFor, type Audience } from "./operator-audience.ts";

export const CREDENTIALS_FILE = "operator-credentials.json";
export const DEFAULT_OPERATOR_SUB = "operator-1";

export type StoredCredential = {
  id: string;
  publicKey: string;
  counter: number;
  sub: string;
  /** Set on a passkey enrolled at the panel. See `operator-audience.ts`. */
  for?: Audience;
};

export type CredentialStore = {
  credentials: StoredCredential[];
};

export function credentialsPath(stateDir: string): string {
  return join(stateDir, CREDENTIALS_FILE);
}

const readText = (path: string): string => whenLetGo(`read ${path}`, () => readFileSync(path, "utf8"));

/** For a reader who asks whom to let in: a file that cannot be read has no rows. */
export function readCredentialsAt(path: string, cut?: LedgerMoment): StoredCredential[] {
  if (cut && !cut.exists(path)) return [];
  try {
    return rowsIn(cut ? cut.text(path) : readText(path));
  } catch {
    return [];
  }
}

function rowsIn(text: string): StoredCredential[] {
  try {
    const row = JSON.parse(text) as Partial<CredentialStore>;
    if (!Array.isArray(row.credentials)) return [];
    return row.credentials.filter(
      (c): c is StoredCredential =>
        typeof c?.id === "string" &&
        typeof c.publicKey === "string" &&
        typeof c.counter === "number" &&
        typeof c.sub === "string",
    );
  } catch {
    return [];
  }
}

export function removedPath(stateDir: string): string {
  return join(stateDir, OPERATOR_REMOVED_DIR);
}

export type Removed = { has: (id: string) => boolean };

/**
 * The passkeys an administrator has taken away. A removed passkey keeps its
 * row in the credentials file: the approvals it signed are in the ledger, and
 * `verax verify` reads them back under that key. What stops it being used
 * again is a mark in this directory, one file per passkey.
 *
 * A removal creates a file and changes none. Nothing here is read, altered
 * and written back, so two removals at once cannot undo each other, and a
 * counter the body writes a moment later is to another file altogether.
 *
 * Null when something is at the path and cannot be listed. That is not "none
 * removed": see `readCredentials`.
 */
export function readRemoved(stateDir: string): Removed | null {
  let marks: Set<string>;
  try {
    marks = new Set(readdirSync(removedPath(stateDir)));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") return null;
    marks = new Set();
  }
  return { has: (id) => marks.has(operatorRemovalMark(id)) };
}

/**
 * Every row in the file, the removed among them: for rewriting the file, and
 * for asking whether an id was ever enrolled. Throws when the file is there
 * and cannot be read. Taken for an empty one it would be written over, and
 * with it would go the keys that approvals in the ledger were signed by.
 */
function everyCredential(stateDir: string): StoredCredential[] {
  let text: string;
  try {
    text = readText(credentialsPath(stateDir));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  return rowsIn(text);
}

/**
 * The passkeys that can be used: those in the file, less the removed, and of
 * them the panel's or, when no audience is named, the ones that are not the
 * panel's. When the list of the removed cannot be read there are none, since
 * any of them might be on it.
 */
export function readCredentials(stateDir: string, audience?: Audience): StoredCredential[] {
  const removed = readRemoved(stateDir);
  if (!removed) return [];
  return readCredentialsAt(credentialsPath(stateDir)).filter((c) => !removed.has(c.id) && isFor(c, audience));
}

/** Passkeys are enrolled here, and none of them, removed ones counted, was enrolled at this listener. */
export function enrolledElsewhereOnly(stateDir: string, audience?: Audience): boolean {
  const rows = readCredentialsAt(credentialsPath(stateDir));
  return rows.length > 0 && !rows.some((c) => isFor(c, audience));
}

/** Whether this id was ever enrolled here, removed since or not. */
export function everEnrolled(stateDir: string, id: string): boolean {
  return everyCredential(stateDir).some((c) => c.id === id);
}

/**
 * The file is written only when an operator enrolls, so its presence is the
 * answer. Asking whether it parses would read a truncated or mistyped file as
 * "no operator" and reopen the passkey-less flow; the issuer stays closed
 * instead, and a fresh enrollment replaces the file. So it does when the disk
 * cannot say whether the file is there.
 */
export function hasRegisteredOperator(stateDir: string): boolean {
  try {
    return statSync(credentialsPath(stateDir), { throwIfNoEntry: false }) !== undefined;
  } catch {
    return true;
  }
}

export function findCredential(stateDir: string, id: string, audience?: Audience): StoredCredential | null {
  return readCredentials(stateDir, audience).find((c) => c.id === id) ?? null;
}

/**
 * Adds a passkey. An id the file already holds keeps the row it has, removed
 * or not: approvals in the ledger were signed under that key, and a second
 * enrolment must not put another in its place. False when nothing was written.
 */
export function saveCredential(stateDir: string, credential: StoredCredential): boolean {
  const credentials = everyCredential(stateDir);
  if (credentials.some((c) => c.id === credential.id)) return false;
  credentials.push(credential);
  writeFileAtomic(credentialsPath(stateDir), `${JSON.stringify({ credentials })}\n`);
  return true;
}

/**
 * Whether the credentials file can be listed from. `readCredentialsAt` gives
 * no rows for a file that does not parse, which is what a caller deciding
 * whom to let in wants, and not what someone reading a list wants to be told.
 */
export function credentialsReadable(stateDir: string): boolean {
  try {
    return Array.isArray((JSON.parse(readText(credentialsPath(stateDir))) as Partial<CredentialStore>).credentials);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  }
}

export function updateCounter(stateDir: string, id: string, counter: number): boolean {
  const credentials = everyCredential(stateDir);
  const row = credentials.find((c) => c.id === id);
  if (!row) return false;
  if (counter < row.counter) return false;
  if (counter === row.counter && counter > 0) return false;
  row.counter = counter;
  writeFileAtomic(credentialsPath(stateDir), `${JSON.stringify({ credentials })}\n`);
  return true;
}

export type Removal = "removed" | "already-removed" | "unknown" | "unreadable";

/** Takes a passkey out of use. Its row, and so its public key, stays where it was. */
export function removeCredential(stateDir: string, id: string): Removal {
  const removed = readRemoved(stateDir);
  if (!removed) return "unreadable";
  if (!everEnrolled(stateDir, id)) return "unknown";
  makeDirs(removedPath(stateDir));
  // The name is the mark. The id inside is for whoever reads the directory.
  const mark = join(removedPath(stateDir), operatorRemovalMark(id));
  let did: Removal = "already-removed";
  try {
    if (!removed.has(id)) {
      writeSynced(mark, `${id}\n`, { flag: "wx", mode: 0o600 });
      did = "removed";
    }
  } catch (err) {
    // Another removal of the same passkey got there between the look and the write.
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }
  // A power cut must not let the passkey back in, also when the mark is of a removal that failed at this step.
  for (const name of [mark, removedPath(stateDir)]) syncName(name);
  return did;
}
