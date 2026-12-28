/**
 * What is in the directory of a setup in a person's own account. This file
 * only reads: `verax install` and `verax panel` decide by its answer whether
 * they may write anything at all, so whatever is not plainly whole is named
 * and left as it is.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { lockState } from "@verax-ai/proxy";

import { loadConfig } from "./config.ts";
import { loadEnvFile } from "./init-local.ts";
import { canonicalizeDirPath } from "./keys.ts";
import { credentialsPath, readCredentialsAt } from "./operator-credentials.ts";
import { readLockFile } from "./unlock.ts";

export type LocalSetup = { dir: string; envFile: string; tokenFile: string; port: number; panelPort: number };

export type LocalState =
  | { at: "none" }
  /** Something is there and it is not a whole setup. `what` names the first thing that is wrong. */
  | { at: "unfinished"; what: string }
  /** `leftLock` is the text of a lock whose holder is gone. */
  | { at: "stopped"; setup: LocalSetup; leftLock: string | null }
  /** Someone holds the lock. No ports: that body is starting, or closing. */
  | { at: "running"; setup: LocalSetup; pid: number; port?: number; panelPort?: number }
  /** The lock does not move and its process number is in use: a frozen body, or a dead one's number. */
  | { at: "still"; setup: LocalSetup; pid: number; lock: string };

/** `agent.token` one level up is the protected install's, so a setup in this account has a directory of its own. */
export function localDir(home: string = homedir()): string {
  return join(home, ".verax", "local");
}

/** Why `path` is not a plain file or directory of this account, or null when it is one. */
function notPlain(path: string, kind: "file" | "directory"): string | null {
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(path);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? `${path} is missing` : `${path} cannot be looked at`;
  }
  if (stat.isSymbolicLink()) return `${path} is a symbolic link`;
  if (kind === "file" ? !stat.isFile() : !stat.isDirectory()) return `${path} is not a ${kind}`;
  if (process.getuid && stat.uid !== process.getuid()) return `${path} belongs to another account`;
  return null;
}

/** The public half of the issuer's key is the one key the body will check tokens with. */
function issuerKeysMatch(keyFile: string, jwksFile: string): boolean {
  try {
    const own = createPublicKey(createPrivateKey(readFileSync(keyFile, "utf8"))).export({ format: "jwk" });
    const { keys } = JSON.parse(readFileSync(jwksFile, "utf8")) as { keys: { x?: unknown; y?: unknown }[] };
    return keys.length === 1 && own.x !== undefined && keys[0]!.x === own.x && keys[0]!.y === own.y;
  } catch {
    return false;
  }
}

/** A row the reader leaves out would be gone for good at the next enrolment, which writes the file anew. */
function passkeysWhole(dir: string): boolean {
  const path = credentialsPath(dir);
  if (!existsSync(path)) return true;
  try {
    const { credentials } = JSON.parse(readFileSync(path, "utf8")) as { credentials?: unknown };
    return Array.isArray(credentials) && credentials.length === readCredentialsAt(path).length;
  } catch {
    return false;
  }
}

/** The setup in `dir`, or what keeps it from being one. */
export function wholeSetup(dir: string): LocalSetup | string {
  const issuer = join(dir, "local-issuer");
  const envFile = join(dir, "verax.env");
  const policyFile = join(dir, "policy.json");
  const [keyFile, jwksFile, tokenFile] = [join(issuer, "key.pem"), join(issuer, "jwks.json"), join(issuer, "agent.token")];
  for (const [path, kind] of [[dir, "directory"], [issuer, "directory"], [keyFile, "file"], [jwksFile, "file"], [tokenFile, "file"], [policyFile, "file"], [envFile, "file"]] as const) {
    const wrong = notPlain(path, kind);
    if (wrong !== null) return wrong;
  }
  const env: NodeJS.ProcessEnv = {};
  const read = loadEnvFile(envFile, env);
  if (!read.ok) return `${envFile}: ${read.reason}`;
  // The body passes over such a line. Here it is a setting that someone believes to be set.
  const lines = readFileSync(envFile, "utf8").split(/\r?\n/).map((line) => line.trim());
  const odd = lines.findIndex((line) => line !== "" && !line.startsWith("#") && line.indexOf("=") <= 0);
  if (odd >= 0) return `${envFile}: line ${odd + 1} is not a setting`;
  if (env.VERAX_OPERATOR_PANEL_PORT === undefined) {
    return `${envFile} names no port for the panel; add a line VERAX_OPERATOR_PANEL_PORT=8790 to it`;
  }
  const config = loadConfig(env);
  if (!config.ok) return `${envFile}: ${config.reason}`;
  const { stateDir, jwksFile: jwksNamed, bindPort, audience, local, operatorPanel } = config.value;
  if (!local || !operatorPanel) return `${envFile} is not one of a setup in your own account`;
  for (const [name, named, own] of [["VERAX_STATE_DIR", stateDir, dir], ["VERAX_JWKS_FILE", jwksNamed ?? "", jwksFile], ["VERAX_POLICY_FILE", config.value.policyFile, policyFile]] as const) {
    if (canonicalizeDirPath(named) !== canonicalizeDirPath(own)) return `${envFile}: ${name} points at another place, ${named}`;
  }
  // Compared as written: a port left out or misspelt is read as 8787.
  if (bindPort < 1024 || bindPort > 65535 || env.VERAX_BIND !== `127.0.0.1:${bindPort}` || audience !== `http://${env.VERAX_BIND}`) {
    return `${envFile}: VERAX_BIND and VERAX_AUDIENCE are not the same address on 127.0.0.1`;
  }
  try {
    JSON.parse(readFileSync(policyFile, "utf8"));
  } catch (err) {
    return `${policyFile} cannot be read: ${err instanceof Error ? err.message : String(err)}`;
  }
  if (!issuerKeysMatch(keyFile, jwksFile)) return `${keyFile} and ${jwksFile} are not one key`;
  if (!passkeysWhole(dir)) return `${credentialsPath(dir)} has a passkey that cannot be read`;
  return { dir, envFile, tokenFile, port: bindPort, panelPort: operatorPanel.bindPort };
}

/** Watches a held lock for up to ten seconds, so ask it only when the answer is needed. */
export function readLocalState(dir: string): LocalState {
  try {
    lstatSync(dir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { at: "none" };
  }
  const setup = wholeSetup(dir);
  if (typeof setup === "string") return { at: "unfinished", what: setup };
  const path = join(dir, "ledger.lock");
  for (;;) {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { at: "stopped", setup, leftLock: null };
      return { at: "unfinished", what: `${path} cannot be read` };
    }
    const lock = readLockFile(path);
    if (lock === null) {
      if (!existsSync(path)) continue;
      return { at: "unfinished", what: `${path} cannot be understood` };
    }
    const state = lockState(path, lock);
    if (state === "stale") return { at: "stopped", setup, leftLock: text };
    if (state === "quiet") return { at: "still", setup, pid: lock.pid, lock: text };
    if (state === "gone") continue;
    // A lock is seen to be held by its file changing, and what changed can be the ports: they are taken out before a close.
    const now = readLockFile(path);
    if (now === null || now.token !== lock.token || now.pid !== lock.pid || now.startedAt !== lock.startedAt) continue;
    return { at: "running", setup, pid: now.pid, ...(now.port ? { port: now.port } : {}), ...(now.panelPort ? { panelPort: now.panelPort } : {}) };
  }
}
