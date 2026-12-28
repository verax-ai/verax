import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readSync, realpathSync, statSync, type Stats } from "node:fs";
import path, { resolve } from "node:path";

import { terminalLines } from "@verax-ai/proxy";

import { loadConfig, readOperatorDoor, type OperatorDoorConfig } from "./config.ts";

const ENV_LIMIT = 64 * 1024;
const LOCAL_ISSUER = "verax-local";
const DEFAULT_PORT = 8787;

export type EnvWanted = {
  stateDir: string;
  policyFile: string;
  localJwksFile: string;
  tokenFile: string;
  defaultPort?: number;
  port?: number;
  operatorDoor?: OperatorDoorConfig;
  /** A port opens the panel there, null shuts it. Absent leaves the file as it is. */
  panelPort?: number | null;
};

export type MergeEnvResult = { text: string; replaced: string[]; added: string[] } | { error: string };

type ParsedLine = { raw: string; ending: string; key?: string; value?: string };

/** Same line rules as `loadEnvText`: last assignment wins, a non-VERAX_ name refuses the file. */
export function parseEnvLines(text: string): { ok: true; lines: ParsedLine[]; values: Map<string, string> } | { ok: false; reason: string } {
  const lines: ParsedLine[] = [];
  const values = new Map<string, string>();
  const parts = text.split(/(\r?\n)/);
  for (let i = 0; i < parts.length; i += 2) {
    const raw = parts[i] ?? "";
    const ending = parts[i + 1] ?? "";
    if (raw === "" && ending === "" && i > 0) continue;
    let trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      lines.push({ raw, ending });
      continue;
    }
    if (trimmed.startsWith("export ")) trimmed = trimmed.slice("export ".length).trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      lines.push({ raw, ending });
      continue;
    }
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
    values.set(key, value);
    lines.push({ raw, ending, key, value });
  }
  return { ok: true, lines, values };
}

function newlineOf(text: string): string {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

function bindPort(bind: string | undefined, fallback: number): number {
  const text = bind?.trim() ?? "";
  const idx = text.lastIndexOf(":");
  if (idx <= 0) return fallback;
  const port = Number(text.slice(idx + 1));
  return Number.isInteger(port) ? port : fallback;
}

function defaultAudience(port: number): string {
  return `http://127.0.0.1:${port}`;
}

function setting(values: Map<string, string>, key: string): string {
  return (values.get(key) ?? "").trim();
}

function issuerSettingsPresent(values: Map<string, string>): boolean {
  return ["VERAX_ISSUER", "VERAX_JWKS_FILE", "VERAX_JWKS_URL", "VERAX_AUDIENCE"].some((key) => setting(values, key) !== "");
}

function localIssuer(values: Map<string, string>): boolean {
  return ["", LOCAL_ISSUER].includes(setting(values, "VERAX_ISSUER"));
}

/** One listener: its port, and which loopback addresses it takes. `named`: the one that `localhost` leads to on this host. */
export type Listener = { port: number; v4: boolean; v6: boolean; named?: true };

export function mainListener(port: number): Listener {
  return { port, v4: true, v6: false };
}

export function doorListener(door: OperatorDoorConfig): Listener {
  if (door.bothLoopbacks) return { port: door.bindPort, v4: true, v6: true };
  return listenerAt(`${door.bindHost}:${door.bindPort}`, door.bindPort);
}

function listenerAt(bind: string, fallback: number): Listener {
  const six = /^(\[::1\]|::1):/.test(bind);
  return { port: bindPort(bind, fallback), v4: !six, v6: six, ...(/^localhost(:|$)/.test(bind) ? { named: true } : {}) };
}

/**
 * What a service started from this file listens on, also when this version would refuse a line of it.
 * Releases before 0.14.0 (`old`) have no panel, read the door's port from VERAX_OPERATOR_BIND alone, and
 * listen on one address.
 */
function listenersOf(values: Map<string, string>, old: boolean): Listener[] {
  const door = setting(values, "VERAX_OPERATOR_DOOR");
  const own = old ? null : /^http:\/\/localhost:([0-9]+)$/.exec(door);
  const panel = old ? "" : setting(values, "VERAX_OPERATOR_PANEL_PORT");
  return [
    listenerAt(setting(values, "VERAX_BIND"), DEFAULT_PORT),
    ...(door === "" ? [] : [own ? { port: Number(own[1]), v4: true, v6: true } : listenerAt(setting(values, "VERAX_OPERATOR_BIND"), 8788)]),
    ...(panel === "" ? [] : [{ port: Number(panel), v4: true, v6: true }]),
  ];
}

/** Read from the origin alone: this version refuses some doors at localhost, and the panel takes their place too. */
function doorAtLocalhost(values: Map<string, string>): boolean {
  try {
    return new URL(setting(values, "VERAX_OPERATOR_DOOR")).hostname === "localhost";
  } catch {
    return false;
  }
}

/** The panel is at localhost, where no door stands beside it. One that a flag names is not taken away. */
const panelTakesDoor = (values: Map<string, string>, wanted: Pick<EnvWanted, "panelPort" | "operatorDoor">): boolean =>
  typeof wanted.panelPort === "number" && !wanted.operatorDoor && doorAtLocalhost(values);

export function mergeEnvText(oldText: string, wanted: EnvWanted): MergeEnvResult {
  const parsed = parseEnvLines(oldText);
  if (!parsed.ok) return { error: parsed.reason };
  const nl = newlineOf(oldText === "" ? "\n" : oldText);
  const drop = new Set<string>();
  const replaced: string[] = [];
  const added: string[] = [];
  const oldPort = bindPort(parsed.values.get("VERAX_BIND"), wanted.defaultPort ?? DEFAULT_PORT);
  const newPort = wanted.port !== undefined && setting(parsed.values, "VERAX_BIND") !== `127.0.0.1:${wanted.port}` ? wanted.port : undefined;
  const door = wanted.operatorDoor;
  const newDoor = door && (setting(parsed.values, "VERAX_OPERATOR_DOOR") !== door.origin || parsed.values.has("VERAX_OPERATOR_BIND")) ? door : undefined;
  if (newPort !== undefined) {
    drop.add("VERAX_BIND");
    replaced.push("VERAX_BIND");
    if (newPort !== oldPort && setting(parsed.values, "VERAX_AUDIENCE") === defaultAudience(oldPort)) {
      drop.add("VERAX_AUDIENCE");
      replaced.push("VERAX_AUDIENCE");
    }
  }
  if (newDoor || panelTakesDoor(parsed.values, wanted)) {
    drop.add("VERAX_OPERATOR_DOOR");
    drop.add("VERAX_OPERATOR_BIND");
    replaced.push("VERAX_OPERATOR_DOOR");
    if (parsed.values.has("VERAX_OPERATOR_BIND")) replaced.push("VERAX_OPERATOR_BIND");
  }
  const newPanel = wanted.panelPort !== undefined && setting(parsed.values, "VERAX_OPERATOR_PANEL_PORT") !== String(wanted.panelPort ?? "");
  if (newPanel && parsed.values.has("VERAX_OPERATOR_PANEL_PORT")) {
    drop.add("VERAX_OPERATOR_PANEL_PORT");
    replaced.push("VERAX_OPERATOR_PANEL_PORT");
  }
  // The install makes the local issuer's keys and token anew, each at one path.
  const made = localIssuer(parsed.values)
    ? ([["VERAX_AGENT_TOKEN_FILE", wanted.tokenFile], ["VERAX_JWKS_FILE", wanted.localJwksFile]] as const).filter(([key, value]) => {
        return value !== "" && parsed.values.has(key) && setting(parsed.values, key) !== value;
      })
    : [];
  for (const [key] of made) {
    drop.add(key);
    replaced.push(key);
  }
  const kept: string[] = [];
  for (const line of parsed.lines) {
    if (line.key && drop.has(line.key)) continue;
    kept.push(`${line.raw}${line.ending}`);
  }
  let text = kept.join("");
  const have = parseEnvLines(text);
  if (!have.ok) return { error: have.reason };
  const append = (key: string, value: string, asAdded: boolean): void => {
    if (text !== "" && !text.endsWith("\n")) text += nl;
    text += `${key}=${value}${nl}`;
    have.values.set(key, value);
    if (asAdded) added.push(key);
  };
  const port = wanted.port ?? bindPort(have.values.get("VERAX_BIND"), wanted.defaultPort ?? DEFAULT_PORT);
  // Asked before anything is appended: a port alone is no setting of an issuer.
  const noIssuer = !issuerSettingsPresent(parsed.values);
  if (newPort !== undefined) {
    append("VERAX_BIND", `127.0.0.1:${newPort}`, false);
    if (drop.has("VERAX_AUDIENCE")) append("VERAX_AUDIENCE", defaultAudience(newPort), false);
  }
  if (newDoor) append("VERAX_OPERATOR_DOOR", newDoor.origin, false);
  if (newPanel && wanted.panelPort !== null) {
    append("VERAX_OPERATOR_PANEL_PORT", String(wanted.panelPort), !parsed.values.has("VERAX_OPERATOR_PANEL_PORT"));
  }
  for (const [key, value] of made) append(key, value, false);
  if (!have.values.has("VERAX_INSTALLED")) append("VERAX_INSTALLED", "1", true);
  if (!have.values.has("VERAX_STATE_DIR")) append("VERAX_STATE_DIR", wanted.stateDir, true);
  if (!have.values.has("VERAX_POLICY_FILE")) append("VERAX_POLICY_FILE", wanted.policyFile, true);
  if (!have.values.has("VERAX_BIND")) append("VERAX_BIND", `127.0.0.1:${port}`, true);
  if (noIssuer) {
    for (const [key, value] of [["VERAX_ISSUER", LOCAL_ISSUER], ["VERAX_JWKS_FILE", wanted.localJwksFile], ["VERAX_AUDIENCE", defaultAudience(port)]] as const) {
      if (setting(have.values, key) === "") append(key, value, true);
    }
  }
  const after = parseEnvLines(text);
  if (!after.ok) return { error: after.reason };
  if (localIssuer(after.values) && wanted.tokenFile !== "" && !after.values.has("VERAX_AGENT_TOKEN_FILE")) {
    append("VERAX_AGENT_TOKEN_FILE", wanted.tokenFile, true);
  }
  return { text, replaced, added };
}

function freshEnvText(wanted: EnvWanted, port: number): string {
  const lines = [
    `VERAX_ISSUER=${LOCAL_ISSUER}`,
    `VERAX_JWKS_FILE=${wanted.localJwksFile}`,
    `VERAX_AUDIENCE=${defaultAudience(port)}`,
    `VERAX_STATE_DIR=${wanted.stateDir}`,
    `VERAX_POLICY_FILE=${wanted.policyFile}`,
    `VERAX_BIND=127.0.0.1:${port}`,
    "VERAX_INSTALLED=1",
    ...(wanted.tokenFile === "" ? [] : [`VERAX_AGENT_TOKEN_FILE=${wanted.tokenFile}`]),
    ...(wanted.operatorDoor ? [`VERAX_OPERATOR_DOOR=${wanted.operatorDoor.origin}`] : []),
    ...(typeof wanted.panelPort === "number" ? [`VERAX_OPERATOR_PANEL_PORT=${wanted.panelPort}`] : []),
    "",
  ];
  return lines.join("\n");
}

/** What to do about a file that could not be read. */
export const READ_AGAIN = "Run the same command again, and if that does not help, move it away first";

/** `held`: it was not opened, so nothing is known of what is in it. */
export function readEnvFile(path: string): { ok: true; text: string } | { ok: false; reason: string; held?: true } {
  const no = (why: string): { ok: false; reason: string } => ({ ok: false, reason: `refusing: ${path} ${why}` });
  const refused = (st: Stats): string | null => {
    if (!st.isFile()) return "is not a regular file";
    if (st.nlink !== 1) return "has a second name (a hard link)";
    if (st.size > ENV_LIMIT) return "is larger than 64 KiB";
    return null;
  };
  let listed: Stats;
  try {
    listed = lstatSync(path);
  } catch {
    return { ...no("could not be read"), held: true };
  }
  const first = refused(listed);
  if (first) return no(first);
  // What takes its place after that look is neither followed nor waited for.
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  let fd: number;
  try {
    fd = openSync(path, flags);
  } catch {
    return { ...no("could not be read"), held: true };
  }
  try {
    const opened = fstatSync(fd);
    const second = refused(opened);
    if (second) return no(second);
    const buf = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    const slice = buf.subarray(0, offset);
    const text = slice.toString("utf8");
    if (slice.includes(0) || Buffer.from(text, "utf8").compare(slice) !== 0) return no("is not UTF-8 text");
    return { ok: true, text };
  } finally {
    closeSync(fd);
  }
}

function sameFile(left: string, right: string): boolean {
  try {
    const a = realpathSync(left);
    const b = realpathSync(right);
    if (resolve(a) === resolve(b)) return true;
  } catch {
    if (resolve(left) === resolve(right)) return true;
  }
  try {
    const sa = statSync(left);
    const sb = statSync(right);
    return sa.dev === sb.dev && sa.ino === sb.ino && sa.ino !== 0;
  } catch {
    return false;
  }
}

/**
 * The service account can write this file, and an administrator runs the install:
 * a path in it is not opened on a network share, a device or a pipe.
 */
function openedPathRefusal(values: Map<string, string>, policyFile: string, codeRoot: string): string | null {
  const win = process.platform === "win32";
  const removed = statSync(codeRoot, { throwIfNoEntry: false }) ? realpathSync(codeRoot) : null;
  for (const key of ["VERAX_POLICY_FILE", "VERAX_DOWNSTREAM", "VERAX_JWKS_FILE"]) {
    const value = (values.get(key) ?? "").trim();
    if (value === "") continue;
    // Read as it is written: `..` or a doubled separator would lead elsewhere than the parts looked at here.
    const plain = win ? path.win32.normalize(value) === value.replaceAll("/", "\\") : path.posix.normalize(value) === value;
    if (!plain || !(win ? /^[A-Za-z]:[\\/]/ : /^\/(?!\/)/).test(value)) return `${key} needs the full path of a file on this computer`;
    try {
      // A link on the way can lead to a share, so on Windows each part is looked at before the next.
      const parts = win ? value.split(/[\\/]/) : [];
      for (let n = 2; n < parts.length; n += 1) {
        if (lstatSync(parts.slice(0, n).join("\\")).isSymbolicLink()) return `${key} goes through a link: give the path it leads to`;
      }
      if (!(win ? lstatSync : statSync)(value).isFile()) return `${key} is not a regular file`;
      const from = removed === null ? ".." : path.relative(removed, realpathSync(value));
      if (!from.startsWith("..") && !path.isAbsolute(from)) {
        return `${key} names a file under ${codeRoot}, which an uninstall removes whole: copy it to another directory and write its new path`;
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") return `${key} could not be looked at`;
      // The install makes the policy at its own path; what a missing key set means, its reader says.
      if (key === "VERAX_DOWNSTREAM" || (key === "VERAX_POLICY_FILE" && !sameFile(value, policyFile))) {
        return `${key} names a file that is not there, and the service does not start without it`;
      }
    }
  }
  return null;
}

/** An administrator pastes this line into an elevated shell, and the service account can write the file: only a port goes in. */
function doorFix(reason: string, values: Map<string, string>): string {
  const bind = values.get("VERAX_OPERATOR_BIND") ?? "";
  const bindPortText = bind.includes(":") ? bind.slice(bind.lastIndexOf(":") + 1) : "8788";
  const local = /^http:\/\/localhost(?::([^/?#@]*))?$/.exec(values.get("VERAX_OPERATOR_DOOR") ?? "");
  if (!local) return reason;
  const originPort = local[1] ?? "";
  if (originPort !== "" && (bind === "" || originPort === bindPortText)) return reason;
  const port = [originPort, bindPortText].find((text) => /^[1-9][0-9]{3,4}$/.test(text) && Number(text) >= 1024 && Number(text) <= 65535);
  return `${reason}\nadd --operator-door http://localhost:${port ?? "8788"} to the install command`;
}

export type PrepareSettingsOk = {
  ok: true;
  text: string;
  /** The kept file as it was read, or null for new settings. What puts it back must not open the path again. */
  was: string | null;
  port: number;
  bind: string;
  door: OperatorDoorConfig | null;
  issuerKind: "local" | "organisation";
  issuer: string;
  audience: string;
  /** The panel's port, or null when the panel stays shut. */
  panelPort: number | null;
  /** The port is this version's own choice: another free one serves as well. */
  panelByDefault: boolean;
  /** The panel takes the place of the door at localhost that the file has. */
  doorGoes: boolean;
  /** What the service will listen on, and what the one that runs from the file as it was holds. */
  listens: Listener[];
  held: Listener[];
};

type PrepareOpts = {
  envPath: string;
  stateDir: string;
  policyFile: string;
  /** What an uninstall removes whole. */
  codeRoot: string;
  localJwksFile: string;
  tokenFile: string;
  /** The version that is installed, where it is known. */
  installed?: string;
  /** False when nothing is kept: the file is then written anew. */
  force: boolean;
  flags: { port?: number; operatorDoor?: OperatorDoorConfig; panelPort?: number | null };
};

export const DEFAULT_PANEL_PORT = 8790;

/** What stands in the way is printed, and may quote the file. */
export function prepareSettings(opts: PrepareOpts): PrepareSettingsOk | { ok: false; error: string } {
  const done = prepare(opts);
  return done.ok ? done : { ok: false, error: terminalLines(done.error) };
}

/** Only a file that is not there is written anew. One that cannot be looked at holds settings. */
export function settingsThere(envPath: string): boolean {
  try {
    lstatSync(envPath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

/** The settings that are there, as the install would leave them. */
function keptSettings(opts: PrepareOpts, wanted: EnvWanted): { ok: true; text: string; was: string; values: Map<string, string>; old: Map<string, string> } | { ok: false; error: string } {
  const read = readEnvFile(opts.envPath);
  if (!read.ok) return { ok: false, error: `${read.reason}. ${read.held ? READ_AGAIN : "Put the settings there as one plain text file, or move it away, then run the same command"}` };
  const old = parseEnvLines(read.text);
  if (!old.ok) return { ok: false, error: old.reason };
  const merged = mergeEnvText(read.text, wanted);
  if ("error" in merged) return { ok: false, error: merged.error };
  if (Buffer.byteLength(merged.text, "utf8") > ENV_LIMIT) return { ok: false, error: `refusing: ${opts.envPath} would grow past 64 KiB` };
  const parsed = parseEnvLines(merged.text);
  if (!parsed.ok) return { ok: false, error: parsed.reason };
  const path = openedPathRefusal(parsed.values, opts.policyFile, opts.codeRoot);
  return path ? { ok: false, error: path } : { ok: true, text: merged.text, was: read.text, values: parsed.values, old: old.values };
}

const wantedOf = (opts: PrepareOpts): EnvWanted => ({
  stateDir: opts.stateDir,
  policyFile: opts.policyFile,
  localJwksFile: opts.localJwksFile,
  tokenFile: opts.tokenFile,
  defaultPort: DEFAULT_PORT,
  ...(opts.flags.port !== undefined ? { port: opts.flags.port } : {}),
  ...(opts.flags.operatorDoor ? { operatorDoor: opts.flags.operatorDoor } : {}),
  ...(opts.flags.panelPort !== undefined ? { panelPort: opts.flags.panelPort } : {}),
});

/** A new install has the panel open. A door at localhost is there in its place. */
function panelOfNewInstall(flags: PrepareOpts["flags"]): number | null {
  if (flags.operatorDoor?.rpID === "localhost") return null;
  const others = [flags.port ?? DEFAULT_PORT, flags.operatorDoor?.bindPort];
  let port = DEFAULT_PANEL_PORT;
  while (others.includes(port)) port += 1;
  return port;
}

/** For an uninstall that keeps the settings: why the install after it would not take them, whatever its flags. */
export function keptSettingsRefusal(opts: Omit<PrepareOpts, "force" | "flags">): string | null {
  if (!settingsThere(opts.envPath)) return null;
  const read = readEnvFile(opts.envPath);
  const text = read.ok ? read.text : "";
  // As they are first. Then what the flags can replace: the port, by one that nothing in the file has, the panel's,
  // by none, and a door. Those two alone first: a new door listens where doors do, and that may be another's here.
  const port = Array.from({ length: 200 }, (_, n) => 8789 + n).find((one) => !text.includes(String(one)));
  const door = /^\s*(export\s+)?VERAX_OPERATOR_DOOR\s*=/m.test(text) ? readOperatorDoor({ VERAX_OPERATOR_DOOR: "https://door.example" }) : null;
  let why = "";
  for (const flags of [{}, { port, panelPort: null }, ...(door?.ok && door.value ? [{ port, panelPort: null, operatorDoor: door.value }] : [])]) {
    const tried = prepare({ ...opts, force: true, flags });
    if (tried.ok) return null;
    why = tried.error;
  }
  return terminalLines(why);
}

function prepare(opts: PrepareOpts): PrepareSettingsOk | { ok: false; error: string } {
  const upgrading = opts.force && settingsThere(opts.envPath);
  const wanted = wantedOf(opts);
  const byDefault = !upgrading && wanted.panelPort === undefined;
  if (byDefault) wanted.panelPort = panelOfNewInstall(opts.flags);
  let text = freshEnvText(wanted, opts.flags.port ?? DEFAULT_PORT);
  let held: Listener[] = [];
  let doorGoes = false;
  let values: Map<string, string>;
  let was: string | null = null;
  if (upgrading) {
    const kept = keptSettings(opts, wanted);
    if (!kept.ok) return kept;
    ({ text, values, was } = kept);
    doorGoes = panelTakesDoor(kept.old, wanted);
    held = listenersOf(kept.old, /^0\.([0-9]|1[0-3])\./.test(opts.installed ?? ""));
  } else {
    const parsed = parseEnvLines(text);
    if (!parsed.ok) return { ok: false, error: parsed.reason };
    values = parsed.values;
  }
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of values) env[key] = value;
  const issuer = setting(values, "VERAX_ISSUER");
  const issuerKind = localIssuer(values) ? "local" : "organisation";
  const jwksFile = setting(values, "VERAX_JWKS_FILE");
  if (issuerKind === "organisation" && jwksFile !== "" && sameFile(jwksFile, opts.localJwksFile)) {
    return { ok: false, error: `move the JWKS file and set VERAX_JWKS_FILE to that path; ${opts.localJwksFile} is rewritten at install` };
  }
  const loaded = loadConfig(env, { jwksMadeLater: issuerKind === "local" && jwksFile === opts.localJwksFile });
  if (!loaded.ok) return { ok: false, error: doorFix(loaded.reason, values) };
  const bind = (env.VERAX_BIND ?? `127.0.0.1:${opts.flags.port ?? DEFAULT_PORT}`).trim();
  const idx = bind.lastIndexOf(":");
  const host = idx <= 0 ? bind : bind.slice(0, idx);
  const port = idx <= 0 ? DEFAULT_PORT : Number(bind.slice(idx + 1));
  if (host !== "127.0.0.1") return { ok: false, error: "VERAX_BIND needs 127.0.0.1" };
  if (!Number.isInteger(port) || port < 1024 || port > 65535) return { ok: false, error: "--port wants an integer from 1024 to 65535" };
  const doorRead = readOperatorDoor(env);
  if (!doorRead.ok) return { ok: false, error: doorFix(doorRead.reason, values) };
  const door = doorRead.value;
  if (door && door.bindPort === port) return { ok: false, error: `--operator-door listens on ${door.bindPort}, which --port has taken` };
  if (door && (door.bindPort < 1024 || door.bindPort > 65535)) return { ok: false, error: "the operator door wants a port from 1024 to 65535" };
  if (resolve(env.VERAX_STATE_DIR ?? "") !== resolve(opts.stateDir)) {
    return { ok: false, error: `VERAX_STATE_DIR in ${opts.envPath} must be ${opts.stateDir}: the install checks the service there` };
  }
  const panel = loaded.value.operatorPanel ?? null;
  return {
    ok: true,
    text,
    was,
    port,
    bind: `127.0.0.1:${port}`,
    door,
    issuerKind,
    issuer,
    audience: (env.VERAX_AUDIENCE ?? defaultAudience(port)).trim(),
    panelPort: panel ? panel.bindPort : null,
    panelByDefault: byDefault && panel !== null,
    doorGoes,
    listens: [mainListener(port), ...(door ? [doorListener(door)] : []), ...(panel ? [doorListener(panel)] : [])],
    held,
  };
}
