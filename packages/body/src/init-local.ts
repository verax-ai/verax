import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, lstatSync, readFileSync, rmdirSync, rmSync, unlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { terminalText, whenLetGo } from "@verax-ai/proxy";
import { asBefore, onceLetGo, writeFileAtomic, type Before } from "./atomic-write.ts";
import { parseEnvLines } from "./env-upgrade.ts";
import { beginWinOwnerRun, endWinOwnerRun, ensureTokenParent, mkdirLeaf, restrictToOwnerWin32, SystemToolError } from "./install.ts";
import {
  calculateJwkThumbprint,
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  importPKCS8,
  SignJWT,
} from "jose";
import { connectText, shQuoted } from "./connect-text.ts";
import { EX_CONFIG, readOperatorDoor, readOperatorPanel, type OperatorDoorConfig } from "./config.ts";
import { shippedPolicyPath } from "./shipped-policy.ts";

/** Who the token of a local setup is from, whom it is for, and what it may ask. */
export const LOCAL_AGENT = { issuer: "verax-local", subject: "local-agent", scope: "verax:read verax:memory" } as const;

/** JOSE `alg` passed to this issuer's keygen, PKCS8 import, and token header. */
export const INIT_LOCAL_JOSE_ALG = "ES256";
const DEFAULT_DAYS = 30;
const MAX_DAYS = 90;
const DEFAULT_PORT = 8787;
const MIN_PORT = 1024;
const MAX_PORT = 65535;

export type InitIo = {
  stdout: { write(s: string): unknown };
  stderr: { write(s: string): unknown };
};

export function loadEnvText(text: string, env: NodeJS.ProcessEnv = process.env): { ok: true } | { ok: false; reason: string } {
  const parsed = parseEnvLines(text);
  if (!parsed.ok) return parsed;
  clearVeraxEnv(env);
  for (const [key, value] of parsed.values) env[key] = value;
  return { ok: true };
}

/** `serve` and `doctor` read the whole file. `verax crypto` uses a bounded read, then this parser. */
export function loadEnvFile(path: string, env: NodeJS.ProcessEnv = process.env): { ok: true } | { ok: false; reason: string } {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return { ok: false, reason: "env file is missing or unreadable" };
  }
  return loadEnvText(text, env);
}

/**
 * Drop every `VERAX_*` name before an env file is applied. Comparison is
 * case-insensitive because Windows environment names are.
 */
export function clearVeraxEnv(env: NodeJS.ProcessEnv): void {
  for (const key of Object.keys(env)) {
    if (key.toUpperCase().startsWith("VERAX_")) delete env[key];
  }
}

/** `serve --env-file` refuses a file that names neither JWKS source. */
export function envFileJwksMissing(env: NodeJS.ProcessEnv): string | null {
  const file = env.VERAX_JWKS_FILE?.trim() ?? "";
  const url = env.VERAX_JWKS_URL?.trim() ?? "";
  if (file === "" && url === "") return "env file sets neither VERAX_JWKS_FILE nor VERAX_JWKS_URL";
  return null;
}


/** POSIX keeps owner-only mode. Windows grants the current user only outside install mode. */
function ownerOnly(path: string, grantOwner: boolean): void {
  if (process.platform === "win32") {
    if (grantOwner) restrictToOwnerWin32(path);
    return;
  }
  try {
    chmodSync(path, 0o600);
  } catch {
    // The platform does not honour the mode bit.
  }
}

function slashPath(path: string): string {
  return path.replaceAll("\\", "/");
}

export function parseInitArgs(
  argv: readonly string[],
): { stateDir: string; force: boolean; days: number; port: number; panelPort?: number; operatorDoor?: OperatorDoorConfig } | { error: string } {
  let stateDir = "";
  let force = false;
  let days = DEFAULT_DAYS;
  let port = DEFAULT_PORT;
  let sawDays = false;
  let sawPort = false;
  let operatorDoor: OperatorDoorConfig | undefined;
  let panelRaw: string | undefined;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === "--panel-port") {
      panelRaw = argv[i + 1] ?? "";
      i += 1;
      continue;
    }
    if (a === "--operator-door") {
      const door = parseOperatorDoorFlag(argv[i + 1]);
      i += 1;
      if ("error" in door) return door;
      operatorDoor = door.value;
      continue;
    }
    if (a === "--local") {
      stateDir = argv[i + 1] ?? "";
      i += 1;
      continue;
    }
    if (a === "--force") {
      force = true;
      continue;
    }
    if (a === "--days") {
      sawDays = true;
      const raw = argv[i + 1] ?? "";
      i += 1;
      if (!/^[0-9]+$/.test(raw)) return { error: "--days wants an integer from 1 to 90" };
      days = Number(raw);
      continue;
    }
    if (a === "--port") {
      sawPort = true;
      const raw = argv[i + 1] ?? "";
      i += 1;
      if (!/^[0-9]+$/.test(raw)) return { error: "--port wants an integer from 1024 to 65535" };
      port = Number(raw);
      continue;
    }
    return { error: `flag-unknown:${a}` };
  }
  if (stateDir === "" || stateDir.startsWith("-")) {
    return { error: "verax init --local <stateDir> [--force] [--days N] [--port N] [--panel-port N] [--operator-door <origin>]" };
  }
  if (sawDays && (!Number.isInteger(days) || days < 1 || days > MAX_DAYS)) {
    return { error: "--days wants an integer from 1 to 90" };
  }
  if (sawPort && (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT)) {
    return { error: "--port wants an integer from 1024 to 65535" };
  }
  if (operatorDoor && operatorDoor.bindPort === port) {
    return { error: `--operator-door listens on ${operatorDoor.bindPort}, which --port has taken` };
  }
  const panel = panelRaw === undefined ? null : parsePanelPortFlag(panelRaw, port, operatorDoor);
  if (panel !== null && "error" in panel) return panel;
  return {
    stateDir: resolve(stateDir),
    force,
    days,
    port,
    ...(panel === null ? {} : { panelPort: panel.value }),
    ...(operatorDoor ? { operatorDoor } : {}),
  };
}

/**
 * The origin after `--operator-door`, held to what the body will accept when
 * it reads `VERAX_OPERATOR_DOOR`, so a door the service would refuse to open
 * is refused here, before anything is written.
 */
export function parseOperatorDoorFlag(raw: string | undefined): { value: OperatorDoorConfig } | { error: string } {
  if (raw === undefined || raw === "" || raw.startsWith("-")) {
    return { error: "--operator-door needs an origin, such as https://approve.example.com" };
  }
  const door = readOperatorDoor({ VERAX_OPERATOR_DOOR: raw });
  if (!door.ok) return { error: door.reason.replace("VERAX_OPERATOR_DOOR", "--operator-door") };
  if (!door.value) return { error: "--operator-door needs an origin, such as https://approve.example.com" };
  return { value: door.value };
}

/** The port after `--panel-port`, held to what the body will accept as `VERAX_OPERATOR_PANEL_PORT`. */
export function parsePanelPortFlag(raw: string, port: number, door?: OperatorDoorConfig): { value: number } | { error: string } {
  const panel = readOperatorPanel({ VERAX_OPERATOR_PANEL_PORT: raw }, { mainPort: port, door: door ?? null });
  if (panel.ok && panel.value) return { value: panel.value.bindPort };
  if (panel.ok) return { error: "--panel-port wants an integer from 1024 to 65535" };
  const flags = { VERAX_OPERATOR_PANEL_PORT: "--panel-port", VERAX_BIND: "--port", VERAX_OPERATOR_DOOR: "--operator-door" };
  return { error: Object.entries(flags).reduce((said, [name, flag]) => said.replaceAll(name, flag), panel.reason) };
}

export type InitLocalOpts = {
  /** Write the agent token here and leave no copy under the state directory. */
  tokenPath?: string;
  /** Installed body prints its own summary. Skip this command's user-facing text. */
  quiet?: boolean;
  /**
   * Install mode. State files inherit the state directory ACL (svc, Administrators, SYSTEM).
   * Do not grant the invoking user and do not call `restrictToOwnerWin32`.
   * Elevated install does not pass a token path under the invoking user's home.
   * `tokenPath` remains for a non-elevated `verax init --local`.
   */
  noOwnerGrant?: boolean;
  /** Install mode. Defaults to process.env. SUDO_USER names the POSIX owner. */
  env?: NodeJS.ProcessEnv;
  /**
   * Install path. Writes `VERAX_INSTALLED=1` into verax.env so the credential
   * check refuses. `verax init --local` writes `VERAX_LOCAL=1` and only warns.
   */
  installed?: boolean;
  /**
   * Install path. Where the agent's user will find the token once it has been
   * moved there; empty when that is not known. Only named in verax.env, for
   * the panel to show. Without it the place the token is written to is named.
   */
  displayTokenPath?: string;
  /** Test hook. A throw here runs the rollback after the issuer directory exists and before any file is written. */
  beforeWrite?: () => void;
  /** Called before anything is written, and again ahead of every try to put the settings in place. What it throws ends the setup. */
  beforeSettings?: () => void;
  /** Install path. Written as `verax.env` after the other files. Init does not rebuild it. */
  envText?: string;
  /** Install path. The port the service answers on. */
  port?: number;
  /** Install path. The audience the service checks, when it is not the address itself. */
  audience?: string;
};

/** The token of a local setup's one agent, signed by the setup's own key. Setup and renewal both make it here. */
export async function signLocalAgentToken(key: CryptoKey, kid: string, audience: string, fromS: number, lastsS: number): Promise<string> {
  return await new SignJWT({ scope: LOCAL_AGENT.scope })
    .setProtectedHeader({ alg: INIT_LOCAL_JOSE_ALG, kid })
    .setIssuer(LOCAL_AGENT.issuer)
    .setAudience(audience)
    .setSubject(LOCAL_AGENT.subject)
    .setJti(randomUUID())
    .setIssuedAt(fromS)
    .setExpirationTime(fromS + lastsS)
    .sign(key);
}

/**
 * Whether something stands at `target`, a link to nothing included. Throws when the disk cannot say:
 * what may be there is not written over, and not taken away as this run's own.
 */
function pathExists(target: string): boolean {
  return lstatSync(target, { throwIfNoEntry: false }) !== undefined;
}

export async function runInitLocal(
  argv: readonly string[],
  io: InitIo = { stdout: process.stdout, stderr: process.stderr },
  opts: InitLocalOpts = {},
): Promise<number> {
  beginWinOwnerRun();
  try {
  return await runInitLocalBody(argv, io, opts);
  } finally {
    endWinOwnerRun();
  }
}

async function runInitLocalBody(
  argv: readonly string[],
  io: InitIo,
  opts: InitLocalOpts,
): Promise<number> {
  const parsed = parseInitArgs(argv);
  if ("error" in parsed) {
    io.stderr.write(`${parsed.error}\n`);
    return EX_CONFIG;
  }
  const stateDir = parsed.stateDir;
  const issuerDir = join(stateDir, "local-issuer");
  if (existsSync(issuerDir) && !parsed.force) {
    io.stderr.write(`refusing: ${issuerDir} already exists\n`);
    return EX_CONFIG;
  }
  const policyDest = join(stateDir, "policy.json");
  const policySrc = pathExists(policyDest) ? null : shippedPolicyPath();
  if (!pathExists(policyDest) && !policySrc) {
    io.stderr.write("shipped policy file not found\n");
    return EX_CONFIG;
  }

  const { privateKey, publicKey } = await generateKeyPair(INIT_LOCAL_JOSE_ALG, { extractable: true });
  const pem = await exportPKCS8(privateKey);
  const jwk = await exportJWK(publicKey);
  const thumb = await calculateJwkThumbprint(jwk, "sha256");
  const hex = Buffer.from(thumb, "base64url").toString("hex").slice(0, 8);
  const kid = `verax-local-${hex}`;
  const publicJwk = { ...jwk, alg: INIT_LOCAL_JOSE_ALG, use: "sig", kid };
  const key = await importPKCS8(pem, INIT_LOCAL_JOSE_ALG);
  const now = Math.floor(Date.now() / 1000);
  const port = opts.port ?? parsed.port;
  const origin = `http://127.0.0.1:${port}`;
  const token = await signLocalAgentToken(key, kid, opts.audience ?? origin, now, parsed.days * 24 * 60 * 60);

  const wrote: string[] = [];
  /** What this run wrote or took away, as it was before. */
  const before = new Map<string, Before>();
  const createdDirs: string[] = [];
  /**
   * What this run made goes, and what was there before comes back. Another setup of the same directory
   * can run beside it, so a directory goes only when it is empty.
   */
  const rollback = (): void => {
    for (const [p, was] of [...before].reverse()) {
      const prepare = process.platform === "win32" ? (tmp: string) => ownerOnly(tmp, grantOwner) : undefined;
      const back = onceLetGo(() => (was === null ? rmSync(p, { force: true }) : writeFileAtomic(p, was.bytes, prepare, was.mode)));
      if (!back) io.stderr.write(`${terminalText(p)} is not as it was before\n`);
    }
    for (const dir of [...createdDirs].reverse()) onceLetGo(() => rmdirSync(dir));
  };
  const makeDir = (dir: string, existingOk: boolean): void => {
    if (mkdirLeaf(dir, 0o700, { existingOk })) createdDirs.push(dir);
  };
  const grantOwner = opts.noOwnerGrant !== true;
  const writeNew = (target: string, contents: string, mode = 0o600, ask?: () => void): void => {
    const was = asBefore(target);
    writeFileAtomic(
      target,
      contents,
      (tmp) => {
        ownerOnly(tmp, grantOwner);
      },
      mode,
      ask,
    );
    // Not before it is written: a file that somebody else put there meanwhile is not this run's to take back.
    if (!before.has(target)) before.set(target, was);
    wrote.push(target);
  };
  try {
  if (!pathExists(stateDir)) makeDir(stateDir, false);
  if (process.platform === "win32" && grantOwner) restrictToOwnerWin32(stateDir);
  // --force keeps the existing issuer directory and rewrites what is in it.
  makeDir(issuerDir, parsed.force === true);
  opts.beforeWrite?.();
  if (opts.beforeSettings) whenLetGo(`settings in ${stateDir}`, opts.beforeSettings);
  const keyPath = join(issuerDir, "key.pem");
  const jwksPath = join(issuerDir, "jwks.json");
  const insideToken = join(issuerDir, "agent.token");
  const external = opts.tokenPath !== undefined && resolve(opts.tokenPath) !== resolve(insideToken);
  const tokenPath = external ? resolve(opts.tokenPath!) : insideToken;
  if (external) ensureTokenParent(dirname(tokenPath), opts.env ?? process.env);
  const envPath = join(stateDir, "verax.env");
  writeNew(keyPath, pem, 0o600);
  writeNew(jwksPath, `${JSON.stringify({ keys: [publicJwk] })}\n`, 0o600);
  writeNew(tokenPath, token, 0o600);
  const inside = external ? asBefore(insideToken) : null;
  if (inside) {
    unlinkSync(insideToken);
    before.set(insideToken, inside);
  }

  if (!pathExists(policyDest) && policySrc) {
    writeNew(policyDest, readFileSync(policySrc, "utf8"));
  }
  const shownToken = opts.displayTokenPath ?? tokenPath;
  const envBody =
    opts.envText ??
    [
      `VERAX_ISSUER=${LOCAL_AGENT.issuer}`,
      `VERAX_JWKS_FILE=${jwksPath}`,
      `VERAX_AUDIENCE=${origin}`,
      `VERAX_STATE_DIR=${stateDir}`,
      `VERAX_POLICY_FILE=${policyDest}`,
      `VERAX_BIND=127.0.0.1:${port}`,
      opts.installed ? "VERAX_INSTALLED=1" : "VERAX_LOCAL=1",
      ...(shownToken === "" ? [] : [`VERAX_AGENT_TOKEN_FILE=${shownToken}`]),
      ...(parsed.operatorDoor ? [`VERAX_OPERATOR_DOOR=${parsed.operatorDoor.origin}`] : []),
      ...(parsed.panelPort === undefined ? [] : [`VERAX_OPERATOR_PANEL_PORT=${parsed.panelPort}`]),
      "",
    ].join("\n");
  writeNew(envPath, envBody, 0o600, opts.beforeSettings);

  const connect = connectText(`${origin}/mcp`, slashPath(tokenPath));
  const lines = [
    ...wrote.map((p) => `wrote ${p}`),
    "",
    "A shell as the same user can read this directory and approve its own calls, so for anything that matters run the body as another OS user or in a container, or keep the agent in a sandbox that cannot read the state directory.",
    "",
    "Start the body:",
    `verax serve --env-file ${shQuoted(slashPath(envPath))}`,
    "",
    "Claude Code (sh):",
    connect.sh,
    "",
    "Claude Code (PowerShell):",
    connect.powershell,
    "",
    "Cursor / generic mcp.json:",
    connect.json,
    `The token is the content of ${tokenPath}.`,
    "",
    "A held call is approved on this machine with: verax approve",
    ...(parsed.panelPort === undefined
      ? []
      : [
          `or in the panel, at http://localhost:${parsed.panelPort} while the body runs. The code for its first passkey:`,
          `verax operator enroll --state ${shQuoted(slashPath(stateDir))} --panel`,
        ]),
    "",
  ];
  if (!opts.quiet) io.stdout.write(lines.join("\n"));
  return 0;
  } catch (err) {
    rollback();
    const detail = err instanceof Error ? err.message : "owner-only failed";
    io.stderr.write(`${detail}\n`);
    return err instanceof SystemToolError ? EX_CONFIG : 1;
  }
}
