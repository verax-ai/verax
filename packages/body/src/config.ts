import { closeSync, openSync, readFileSync, statSync } from "node:fs";

export const EX_CONFIG = 78;

/** A start error whose message begins with this is one stderr line and exit 78. */
export const POLICY_FILE_ERROR_PREFIX = "VERAX_POLICY_FILE ";

export type BodyConfig = {
  issuer: string;
  jwksUrl: string;
  audience: string;
  stateDir: string;
  bindHost: string;
  bindPort: number;
  policyFile: string;
  tlsTerminated: boolean;
  /**
   * Path to a JWKS file read once at start. Set instead of `jwksUrl`.
   * Loopback binds only.
   */
  jwksFile?: string | null;
  /**
   * `verax install` writes `VERAX_INSTALLED=1` into verax.env. The HTTP
   * credential check then refuses. Absent, a JWKS file is local mode and that
   * check only warns.
   */
  installed?: boolean;
  /** `verax init --local` writes `VERAX_LOCAL=1`: the body runs in the account of whoever set it up. Only shown. */
  local?: boolean;
  /** Where the agent's user finds the agent's token, as the setup command named it. Only shown; the body does not open it. */
  agentTokenFile?: string | null;
  /**
   * JWKS captured once at desktop start. Verification uses this set and does
   * not refetch `jwksUrl`. Null when the body should use the remote set.
   * Not a substitute for `jwksFile` (that mode refuses operator scopes).
   */
  jwksPin?: { keys: Record<string, unknown>[] } | null;
  /** Path to an inventory JSON file. Missing file is absence, not a fault. */
  inventoryFile?: string | null;
  /**
   * Path to the `VERAX_DOWNSTREAM` document. A path, not the JSON itself: the
   * document may name a key in `env`, and a secret does not belong in the
   * process environment of every child the operator later starts. Unset means
   * no downstream; a named file that cannot be attached stops the body.
   */
  downstreamFile?: string | null;
  /** Origins allowed to call this HTTP server. Empty means no browser origin. */
  allowedOrigins?: readonly string[];
  /**
   * Bytes one tenant may keep under `memory/`, summed across stored versions.
   * Default is 1 MiB. `VERAX_MEMORY_QUOTA_BYTES` overrides it.
   */
  memoryQuotaBytes?: number;
  /**
   * Bytes one tenant may append to `outbox.jsonl`.
   * Default is 1 MiB. `VERAX_MESSAGE_QUOTA_BYTES` overrides it.
   */
  messageQuotaBytes?: number;
  /** The operator door, a second listener. Null leaves it shut. */
  operatorDoor?: OperatorDoorConfig | null;
  /** The panel's own listener, always at `http://localhost`. */
  operatorPanel?: OperatorDoorConfig | null;
  /**
   * Directory holding record/effect signer PEMs. Default is `<stateDir>/keys`.
   * `VERAX_KEYS_DIR` sets this when the keys must sit outside the state directory.
   */
  keysDir?: string;
  /**
   * Directory holding the signed memory head. Default is the keys directory.
   * `VERAX_MEMORY_HEAD_DIR` sets this when the head must sit outside both.
   */
  headDir?: string;
  /**
   * HTTPS webhook that receives a signed integrity incident. `http` is
   * accepted only for 127.0.0.1, [::1], and localhost. `VERAX_ALARM_WEBHOOK_URL`
   * sets this the same way `VERAX_KEYS_DIR` sets `keysDir`.
   */
  alarmWebhookUrl?: string;
  /**
   * How often the body retries an undelivered alarm, in milliseconds.
   * Default 30000; floor 100. `VERAX_ALARM_RETRY_MS` sets this.
   */
  alarmRetryMs?: number;
};

export type OperatorDoorConfig = {
  /** The one origin the door answers for. It is the passkey relying party. */
  origin: string;
  rpID: string;
  bindHost: string;
  bindPort: number;
  /** The door is reached as `http://localhost`: it holds `[::1]` on the same port as well. */
  bothLoopbacks?: true;
};

/** Per-tenant `memory.put` cap. The HTTP body cap does not reset this total. */
export const DEFAULT_MEMORY_QUOTA_BYTES = 1024 * 1024;

/** Per-tenant `message.send` cap. The HTTP body cap does not reset this total. */
export const DEFAULT_MESSAGE_QUOTA_BYTES = 1024 * 1024;

function positiveIntQuota(raw: string | undefined, fallback: number): number {
  const text = raw?.trim() ?? "";
  if (text === "") return fallback;
  const n = Number(text);
  if (!Number.isInteger(n) || n <= 0) return fallback;
  return n;
}

export function memoryQuotaBytes(env: NodeJS.ProcessEnv = process.env): number {
  return positiveIntQuota(env.VERAX_MEMORY_QUOTA_BYTES, DEFAULT_MEMORY_QUOTA_BYTES);
}

export function messageQuotaBytes(env: NodeJS.ProcessEnv = process.env): number {
  return positiveIntQuota(env.VERAX_MESSAGE_QUOTA_BYTES, DEFAULT_MESSAGE_QUOTA_BYTES);
}

export type ConfigResult =
  | { ok: true; value: BodyConfig }
  | { ok: false; reason: string; code: typeof EX_CONFIG };

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

function parseBind(raw: string | undefined): { host: string; port: number } {
  const text = raw && raw.trim() !== "" ? raw.trim() : "127.0.0.1:8787";
  const idx = text.lastIndexOf(":");
  if (idx <= 0) {
    return { host: text, port: 8787 };
  }
  const host = text.slice(0, idx);
  const port = Number(text.slice(idx + 1));
  return { host, port: Number.isInteger(port) ? port : 8787 };
}

export function isLoopbackHost(host: string): boolean {
  const stripped = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  return LOOPBACK.has(stripped);
}

export const DEFAULT_ALARM_RETRY_MS = 30_000;
export const MIN_ALARM_RETRY_MS = 100;

/** An https URL, or http on 127.0.0.1 / [::1] / localhost. Anything else is refused at start. */
export function isAllowedAlarmWebhookUrl(raw: string): boolean {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && isLoopbackHost(url.hostname);
}

export const ALARM_WEBHOOK_URL_ERROR =
  "alarm webhook URL needs https (or http on 127.0.0.1, [::1], or localhost)";

export function alarmRetryMs(raw?: string | number): number {
  if (raw === undefined || raw === "") return DEFAULT_ALARM_RETRY_MS;
  const n = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_ALARM_RETRY_MS;
  return Math.max(MIN_ALARM_RETRY_MS, Math.floor(n));
}

export function parseJwksPin(raw: string): { keys: Record<string, unknown>[] } | null {
  try {
    const parsed = JSON.parse(raw) as { keys?: unknown };
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.keys) || parsed.keys.length === 0) return null;
    if (!parsed.keys.every((key) => key !== null && typeof key === "object" && !Array.isArray(key))) return null;
    return { keys: parsed.keys as Record<string, unknown>[] };
  } catch {
    return null;
  }
}

/** A directory or an unreadable file. A path that is not there is left to the read. */
export function policyFileRefusal(path: string, { checkReadable = true } = {}): string | null {
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(path);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    return `${POLICY_FILE_ERROR_PREFIX}is missing or unreadable: ${path}`;
  }
  if (st.isDirectory()) return `${POLICY_FILE_ERROR_PREFIX}is a directory: ${path}`;
  if (!st.isFile()) return `${POLICY_FILE_ERROR_PREFIX}is missing or unreadable: ${path}`;
  if (!checkReadable) return null;
  try {
    closeSync(openSync(path, "r"));
  } catch {
    return `${POLICY_FILE_ERROR_PREFIX}is missing or unreadable: ${path}`;
  }
  return null;
}

function jwksFileParses(path: string): boolean {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as { keys?: unknown };
    return Array.isArray(parsed.keys) && parsed.keys.length > 0;
  } catch {
    return false;
  }
}

const DEFAULT_DOOR_BIND = "127.0.0.1:8788";
const DOOR_BIND_NOT_LOOPBACK = "VERAX_OPERATOR_BIND needs a loopback address";
const MIN_DOOR_PORT = 1024;
const MAX_DOOR_PORT = 65535;

/**
 * `http://localhost:<port>` is the address a browser on this machine opens,
 * with nothing in front of the door, so the door listens on that port. A
 * `VERAX_OPERATOR_BIND` that says another one is refused: the page would be
 * where nobody is sent.
 */
function readLocalhostDoor(
  origin: string,
  portText: string,
  bindRaw: string,
): { ok: true; value: OperatorDoorConfig } | { ok: false; reason: string } {
  const port = Number(portText);
  if (!Number.isInteger(port) || String(port) !== portText || port < MIN_DOOR_PORT || port > MAX_DOOR_PORT) {
    return {
      ok: false,
      reason: "VERAX_OPERATOR_DOOR on http://localhost needs a port from 1024 to 65535, such as http://localhost:8788",
    };
  }
  if (bindRaw !== "") {
    const bound = /^(.+):([0-9]+)$/.exec(bindRaw);
    if (bound && !isLoopbackHost(bound[1]!)) return { ok: false, reason: DOOR_BIND_NOT_LOOPBACK };
    if (!bound || Number(bound[2]) !== port) {
      return {
        ok: false,
        reason: `VERAX_OPERATOR_BIND does not name port ${port}, where ${origin} is opened; remove it, or write 127.0.0.1:${port}`,
      };
    }
  }
  return { ok: true, value: { origin, rpID: "localhost", bindHost: "127.0.0.1", bindPort: port, bothLoopbacks: true } };
}

/**
 * `VERAX_OPERATOR_DOOR` names the origin an operator reaches the door at. It
 * is HTTPS, or `http://localhost` for a trial on the machine itself, and it
 * is a name: WebAuthn does not take an IP address as a relying party. The
 * door itself listens on loopback (`VERAX_OPERATOR_BIND`); what stands in
 * front of it with a certificate is the operator's. On `http://localhost`
 * nothing stands in front, and the door listens on the origin's own port.
 */
export function readOperatorDoor(
  env: NodeJS.ProcessEnv,
): { ok: true; value: OperatorDoorConfig | null } | { ok: false; reason: string } {
  const raw = env.VERAX_OPERATOR_DOOR?.trim() ?? "";
  if (raw === "") return { ok: true, value: null };
  const bindRaw = env.VERAX_OPERATOR_BIND?.trim() ?? "";
  const local = /^http:\/\/localhost(?::([^/?#@]*))?$/.exec(raw);
  if (local) return readLocalhostDoor(raw, local[1] ?? "", bindRaw);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "VERAX_OPERATOR_DOOR is not an origin" };
  }
  if (url.origin !== raw) {
    return { ok: false, reason: "VERAX_OPERATOR_DOOR is an origin only: scheme, host and port" };
  }
  const host = url.hostname;
  if (/^[0-9.]+$/.test(host) || host.startsWith("[")) {
    return { ok: false, reason: "VERAX_OPERATOR_DOOR needs a name, not an IP address" };
  }
  if (url.protocol !== "https:") {
    return { ok: false, reason: "VERAX_OPERATOR_DOOR needs https" };
  }
  const bind = parseBind(bindRaw === "" ? DEFAULT_DOOR_BIND : bindRaw);
  if (!isLoopbackHost(bind.host)) {
    return { ok: false, reason: DOOR_BIND_NOT_LOOPBACK };
  }
  return { ok: true, value: { origin: url.origin, rpID: host, bindHost: bind.host, bindPort: bind.port } };
}

/**
 * `VERAX_OPERATOR_PANEL_PORT` opens the panel's listener, at
 * `http://localhost:<port>` and nowhere else. The door cannot be at
 * `localhost` beside it, on any port or scheme: a passkey answers to the name
 * alone, and the browser would offer one listener's passkeys to the other.
 */
export function readOperatorPanel(
  env: NodeJS.ProcessEnv,
  taken: { mainPort: number; door: OperatorDoorConfig | null },
): { ok: true; value: OperatorDoorConfig | null } | { ok: false; reason: string } {
  const raw = env.VERAX_OPERATOR_PANEL_PORT?.trim() ?? "";
  if (raw === "") return { ok: true, value: null };
  const panel = readLocalhostDoor(`http://localhost:${raw}`, raw, "");
  if (!panel.ok) {
    return { ok: false, reason: "VERAX_OPERATOR_PANEL_PORT needs a port from 1024 to 65535, such as 8790" };
  }
  const port = panel.value.bindPort;
  if (port === taken.mainPort) {
    return { ok: false, reason: `VERAX_OPERATOR_PANEL_PORT is ${port}, which VERAX_BIND has taken; give the panel a port of its own` };
  }
  if (taken.door?.rpID === "localhost") {
    return {
      ok: false,
      reason:
        "VERAX_OPERATOR_PANEL_PORT puts the panel at localhost, so VERAX_OPERATOR_DOOR needs another name: the https origin another device opens; for this machine alone, remove it",
    };
  }
  if (port === taken.door?.bindPort) {
    return { ok: false, reason: `VERAX_OPERATOR_PANEL_PORT is ${port}, where the operator door listens; give the panel a port of its own` };
  }
  return panel;
}

/** `jwksMadeLater`: the install writes the key set after this check, so only whether it is there is not asked. */
export function loadConfig(env: NodeJS.ProcessEnv, opts: { jwksMadeLater?: boolean } = {}): ConfigResult {
  const issuer = env.VERAX_ISSUER?.trim() ?? "";
  const jwksUrl = env.VERAX_JWKS_URL?.trim() ?? "";
  const jwksFile = env.VERAX_JWKS_FILE?.trim() ?? "";
  const jwksPinRaw = env.VERAX_JWKS_PIN?.trim() ?? "";
  const audience = env.VERAX_AUDIENCE?.trim() ?? "";
  let jwksPin: { keys: Record<string, unknown>[] } | null = null;
  if (jwksPinRaw !== "") {
    jwksPin = parseJwksPin(jwksPinRaw);
    if (!jwksPin) {
      return { ok: false, code: EX_CONFIG, reason: "VERAX_JWKS_PIN is unparsable" };
    }
  }
  if (jwksUrl !== "" && jwksFile !== "") {
    return {
      ok: false,
      code: EX_CONFIG,
      reason: "both VERAX_JWKS_URL and VERAX_JWKS_FILE",
    };
  }
  if (issuer === "" || audience === "" || (jwksUrl === "" && jwksFile === "")) {
    return {
      ok: false,
      code: EX_CONFIG,
      reason: "missing VERAX_ISSUER, VERAX_JWKS_URL, or VERAX_AUDIENCE",
    };
  }
  const bind = parseBind(env.VERAX_BIND);
  const tlsTerminated = env.VERAX_TLS_TERMINATED === "1";
  if (jwksFile !== "" && !isLoopbackHost(bind.host)) {
    return {
      ok: false,
      code: EX_CONFIG,
      reason: "VERAX_JWKS_FILE needs a loopback bind",
    };
  }
  if (!isLoopbackHost(bind.host) && !tlsTerminated) {
    return {
      ok: false,
      code: EX_CONFIG,
      reason: "non-loopback bind without VERAX_TLS_TERMINATED=1",
    };
  }
  if (jwksFile !== "" && !opts.jwksMadeLater && !jwksFileParses(jwksFile)) {
    return {
      ok: false,
      code: EX_CONFIG,
      reason: "VERAX_JWKS_FILE is missing or unparsable",
    };
  }
  const stateDir = env.VERAX_STATE_DIR?.trim() ?? "";
  if (stateDir === "") {
    return { ok: false, code: EX_CONFIG, reason: "missing VERAX_STATE_DIR" };
  }
  const policyFile = env.VERAX_POLICY_FILE?.trim() ?? "";
  if (policyFile === "") {
    return { ok: false, code: EX_CONFIG, reason: "missing VERAX_POLICY_FILE" };
  }
  const policyRefusal = policyFileRefusal(policyFile);
  if (policyRefusal) {
    return { ok: false, code: EX_CONFIG, reason: policyRefusal };
  }
  const door = readOperatorDoor(env);
  if (!door.ok) {
    return { ok: false, code: EX_CONFIG, reason: door.reason };
  }
  const panel = readOperatorPanel(env, { mainPort: bind.port, door: door.value });
  if (!panel.ok) {
    return { ok: false, code: EX_CONFIG, reason: panel.reason };
  }
  const inventoryRaw = env.VERAX_INVENTORY_FILE?.trim() ?? "";
  const downstreamRaw = env.VERAX_DOWNSTREAM?.trim() ?? "";
  const keysDirRaw = env.VERAX_KEYS_DIR?.trim() ?? "";
  const headDirRaw = env.VERAX_MEMORY_HEAD_DIR?.trim() ?? "";
  const alarmWebhookRaw = env.VERAX_ALARM_WEBHOOK_URL?.trim() ?? "";
  if (alarmWebhookRaw !== "" && !isAllowedAlarmWebhookUrl(alarmWebhookRaw)) {
    return { ok: false, code: EX_CONFIG, reason: ALARM_WEBHOOK_URL_ERROR };
  }
  const alarmRetryRaw = env.VERAX_ALARM_RETRY_MS?.trim() ?? "";
  return {
    ok: true,
    value: {
      issuer,
      jwksUrl,
      jwksFile: jwksFile === "" ? null : jwksFile,
      installed: env.VERAX_INSTALLED?.trim() === "1",
      local: env.VERAX_LOCAL?.trim() === "1",
      agentTokenFile: env.VERAX_AGENT_TOKEN_FILE?.trim() || null,
      jwksPin,
      audience,
      stateDir,
      bindHost: bind.host,
      bindPort: bind.port,
      policyFile,
      tlsTerminated,
      inventoryFile: inventoryRaw === "" ? null : inventoryRaw,
      downstreamFile: downstreamRaw === "" ? null : downstreamRaw,
      ...(keysDirRaw !== "" ? { keysDir: keysDirRaw } : {}),
      ...(headDirRaw !== "" ? { headDir: headDirRaw } : {}),
      ...(alarmWebhookRaw !== "" ? { alarmWebhookUrl: alarmWebhookRaw } : {}),
      ...(alarmRetryRaw !== "" ? { alarmRetryMs: alarmRetryMs(alarmRetryRaw) } : {}),
      allowedOrigins: (env.VERAX_ALLOWED_ORIGINS ?? "")
        .split(",")
        .map((item) => item.trim())
        .filter((item) => item !== ""),
      memoryQuotaBytes: memoryQuotaBytes(env),
      messageQuotaBytes: messageQuotaBytes(env),
      operatorDoor: door.value,
      operatorPanel: panel.value,
    },
  };
}

/** `--inventory <file>` wins over VERAX_INVENTORY_FILE. */
export function overlayInventoryArg(env: NodeJS.ProcessEnv, argv: readonly string[]): NodeJS.ProcessEnv | { error: string } {
  const i = argv.indexOf("--inventory");
  if (i === -1) return env;
  const path = argv[i + 1];
  if (!path || path.startsWith("-")) {
    return { error: "missing --inventory path" };
  }
  return { ...env, VERAX_INVENTORY_FILE: path };
}
