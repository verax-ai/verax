import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, lstatSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { beginWinOwnerRun, endWinOwnerRun, ensureTokenParent, mkdirLeaf, restrictToOwnerWin32, SystemToolError } from "./install.ts";
import {
  calculateJwkThumbprint,
  exportJWK,
  exportPKCS8,
  generateKeyPair,
  importPKCS8,
  SignJWT,
} from "jose";
import { EX_CONFIG, readOperatorDoor, type OperatorDoorConfig } from "./config.ts";
import { shippedPolicyPath } from "./shipped-policy.ts";

const ISSUER = "verax-local";

/** JOSE `alg` passed to this issuer's keygen, PKCS8 import, and token header. */
export const INIT_LOCAL_JOSE_ALG = "ES256";
const SUBJECT = "local-agent";
const SCOPE = "verax:read verax:memory";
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
  const parsed: Array<[string, string]> = [];
  for (const line of text.split(/\r?\n/)) {
    let trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("export ")) trimmed = trimmed.slice("export ".length).trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || !key.startsWith("VERAX_")) {
      return { ok: false, reason: `env file refuses ${key}` };
    }
    let value = trimmed.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    parsed.push([key, value]);
  }
  clearVeraxEnv(env);
  for (const [key, value] of parsed) env[key] = value;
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

function shQuote(path: string): string {
  return `'${slashPath(path).replaceAll("'", "'\\''")}'`;
}

function psQuote(path: string): string {
  return `'${slashPath(path).replaceAll("'", "''")}'`;
}

function parseInitArgs(
  argv: readonly string[],
): { stateDir: string; force: boolean; days: number; port: number; operatorDoor?: OperatorDoorConfig } | { error: string } {
  let stateDir = "";
  let force = false;
  let days = DEFAULT_DAYS;
  let port = DEFAULT_PORT;
  let sawDays = false;
  let sawPort = false;
  let operatorDoor: OperatorDoorConfig | undefined;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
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
    return { error: "verax init --local <stateDir> [--force] [--days N] [--port N] [--operator-door <origin>]" };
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
  return { stateDir: resolve(stateDir), force, days, port, ...(operatorDoor ? { operatorDoor } : {}) };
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
   * check refuses. `verax init --local` leaves the line unset and only warns.
   */
  installed?: boolean;
  /** Test hook. A throw here runs the rollback after the issuer directory exists and before any file is written. */
  beforeWrite?: () => void;
};

function pathExists(target: string): boolean {
  try {
    lstatSync(target);
    return true;
  } catch {
    return false;
  }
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
  const policySrc = existsSync(policyDest) ? null : shippedPolicyPath();
  if (!existsSync(policyDest) && !policySrc) {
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
  const origin = `http://127.0.0.1:${parsed.port}`;
  const token = await new SignJWT({ scope: SCOPE })
    .setProtectedHeader({ alg: INIT_LOCAL_JOSE_ALG, kid })
    .setIssuer(ISSUER)
    .setAudience(origin)
    .setSubject(SUBJECT)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(now + parsed.days * 24 * 60 * 60)
    .sign(key);

  const createdState = !pathExists(stateDir);
  const issuerExisted = pathExists(issuerDir);
  const wrote: string[] = [];
  const createdFiles = new Set<string>();
  const rollback = (): void => {
    if (createdState) {
      rmSync(stateDir, { recursive: true, force: true });
      return;
    }
    for (const p of [...createdFiles].reverse()) rmSync(p, { force: true });
    if (!issuerExisted) rmSync(issuerDir, { recursive: true, force: true });
  };
  const writeNew = (target: string, contents: string, mode?: number): void => {
    if (!pathExists(target)) createdFiles.add(target);
    writeFileSync(target, contents, mode === undefined ? { encoding: "utf8" } : { encoding: "utf8", mode });
    wrote.push(target);
  };
  const grantOwner = opts.noOwnerGrant !== true;
  try {
  if (createdState) mkdirLeaf(stateDir, 0o700);
  if (process.platform === "win32" && grantOwner) restrictToOwnerWin32(stateDir);
  // --force keeps the existing issuer directory and rewrites what is in it.
  mkdirLeaf(issuerDir, 0o700, { existingOk: parsed.force === true });
  opts.beforeWrite?.();
  const keyPath = join(issuerDir, "key.pem");
  const jwksPath = join(issuerDir, "jwks.json");
  const insideToken = join(issuerDir, "agent.token");
  const external = opts.tokenPath !== undefined && resolve(opts.tokenPath) !== resolve(insideToken);
  const tokenPath = external ? resolve(opts.tokenPath!) : insideToken;
  if (external) ensureTokenParent(dirname(tokenPath), opts.env ?? process.env);
  const envPath = join(stateDir, "verax.env");
  writeNew(keyPath, pem, 0o600);
  ownerOnly(keyPath, grantOwner);
  writeNew(jwksPath, `${JSON.stringify({ keys: [publicJwk] })}\n`, 0o600);
  ownerOnly(jwksPath, grantOwner);
  writeNew(tokenPath, token, 0o600);
  ownerOnly(tokenPath, grantOwner);
  if (external && existsSync(insideToken)) unlinkSync(insideToken);

  if (!existsSync(policyDest) && policySrc) {
    writeNew(policyDest, readFileSync(policySrc, "utf8"));
    ownerOnly(policyDest, grantOwner);
  }
  const envBody = [
    `VERAX_ISSUER=${ISSUER}`,
    `VERAX_JWKS_FILE=${jwksPath}`,
    `VERAX_AUDIENCE=${origin}`,
    `VERAX_STATE_DIR=${stateDir}`,
    `VERAX_POLICY_FILE=${policyDest}`,
    `VERAX_BIND=127.0.0.1:${parsed.port}`,
    ...(opts.installed ? ["VERAX_INSTALLED=1"] : []),
    ...(parsed.operatorDoor ? [`VERAX_OPERATOR_DOOR=${parsed.operatorDoor.origin}`] : []),
    "",
  ].join("\n");
  writeNew(envPath, envBody);
  ownerOnly(envPath, grantOwner);

  const lines = [
    ...wrote.map((p) => `wrote ${p}`),
    "",
    "A shell as the same user can read this directory and approve its own calls, so for anything that matters run the body as another OS user or in a container, or keep the agent in a sandbox that cannot read the state directory.",
    "",
    "Start the body:",
    `verax serve --env-file ${shQuote(envPath)}`,
    "",
    "Claude Code (sh):",
    `claude mcp add --transport http verax ${origin}/mcp --header "Authorization: Bearer $(cat ${shQuote(tokenPath)})"`,
    "",
    "Claude Code (PowerShell):",
    `claude mcp add --transport http verax ${origin}/mcp --header "Authorization: Bearer $(Get-Content -Raw ${psQuote(tokenPath)})"`,
    "",
    "Cursor / generic mcp.json:",
    `{
  "mcpServers": {
    "verax": {
      "url": "${origin}/mcp",
      "headers": { "Authorization": "Bearer <token from your issuer>" }
    }
  }
}`,
    `The token is the content of ${tokenPath}.`,
    "",
    "A held call is approved on this machine with: verax approve",
    "",
  ];
  if (!opts.quiet) io.stdout.write(lines.join("\n"));
  return 0;
  } catch (err) {
    const externalToken = wrote.find((p) => !p.startsWith(stateDir));
    rollback();
    if (externalToken && createdFiles.has(externalToken)) rmSync(externalToken, { force: true });
    const detail = err instanceof Error ? err.message : "owner-only failed";
    io.stderr.write(`${detail}\n`);
    return err instanceof SystemToolError ? EX_CONFIG : 1;
  }
}
