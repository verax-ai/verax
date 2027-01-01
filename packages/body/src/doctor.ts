import { createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import { defaultElevated, defaultExec, readWindowsMachineRoots, SystemToolError, windowsAgentTokenPath, windowsFileOwner, type ToolExec, type WindowsMachineRoots } from "./install.ts";
import { readLogTail } from "./body-log.ts";
import {
  anchorsPath,
  checkpointsPath,
  indexCoverage,
  ledgerLineVerdict,
  listPieceFiles,
  loadPolicy,
  unlabelledDownstreamNames,
} from "@verax-ai/proxy";
import { loadConfig, isLoopbackHost } from "./config.ts";
import { resourceMetadataUrl } from "./auth.ts";
import { httpCredentialFinding, httpCredentialIsLocal, parseDownstreamDocument, probeHttpDownstream, type DownstreamSpec } from "./downstream.ts";
import { lockHolderAlive, lockState } from "@verax-ai/proxy";
import { readLockFile } from "./unlock.ts";
import { pendingAnchors } from "./anchor-cli.ts";
import { readWitnessListen } from "./witness.ts";
import { pathIsInsideDir, resolveHeadDir, resolveKeysDir } from "./keys.ts";
import { MEMORY_COMMITS_FILE, memoryHeadPath } from "./memory-store.ts";
import { escapeOperatorLine } from "./downstream-pin.ts";
import { readModelIncidents } from "./model-incident.ts";
import { SECRET_VALUE_RE } from "./secret-pattern.ts";

export type DoctorLevel = "ok" | "warn" | "fail";

export type DoctorCheck = {
  id: string;
  level: DoctorLevel;
  detail: string;
};

const SECRET_NAME = /^(VERAX_DEV_TOKEN|.*_(TOKEN|SECRET|KEY))$/;
/**
 * Variables whose name ends like a secret's and whose value is a path to a
 * file holding a public key. The value is still held to SECRET_VALUE_RE, so key
 * text written there instead of a path is named.
 */
const PUBLIC_KEY_PATH_NAMES = new Set(["VERAX_ANCHOR_SERVICE_KEY"]);

export type DoctorOptions = {
  /** Whether this process is elevated. Asked only when the record key is readable. */
  elevated?: () => boolean;
  /** Whether this user owns the record key. Asked only when the key cannot be opened. */
  keyOwner?: (path: string) => "self" | "other" | "unknown";
  /** Machine ProgramData and Program Files. When omitted, doctor reads HKLM. */
  windowsMachineRoots?: WindowsMachineRoots;
  /** Recorded HKLM read failure for this doctor run. Later checks reuse it and do not read again. */
  windowsMachineReadError?: string;
  /** System-tool runner for an HKLM read. Used only when roots and a recorded failure are both absent. */
  exec?: ToolExec;
};

export function runDoctor(env: NodeJS.ProcessEnv, argv: readonly string[], opts: DoctorOptions = {}): DoctorCheck[] {
  const checks: DoctorCheck[] = [];
  const issuer = Boolean(env.VERAX_ISSUER?.trim());
  const jwksUrl = Boolean(env.VERAX_JWKS_URL?.trim());
  const jwksFileSet = Boolean(env.VERAX_JWKS_FILE?.trim());
  const jwks = jwksUrl || jwksFileSet;
  const audience = Boolean(env.VERAX_AUDIENCE?.trim());
  const tripleReady = issuer && jwks && audience;
  checks.push({
    id: "issuer-jwks-audience",
    level: tripleReady ? "ok" : "fail",
    detail: tripleReady
      ? jwksFileSet && !jwksUrl
        ? "VERAX_ISSUER, VERAX_JWKS_FILE, and VERAX_AUDIENCE are set"
        : "VERAX_ISSUER, VERAX_JWKS_URL, and VERAX_AUDIENCE are set"
      : "one of VERAX_ISSUER, VERAX_JWKS_URL, VERAX_AUDIENCE is missing",
  });
  const audienceValue = env.VERAX_AUDIENCE?.trim() ?? "";
  if (audienceValue !== "") {
    const audienceIsUrl = resourceMetadataUrl(audienceValue) !== null;
    checks.push({
      id: "audience-url",
      level: audienceIsUrl ? "ok" : "warn",
      detail: audienceIsUrl
        ? "VERAX_AUDIENCE is an http(s) URL"
        : "VERAX_AUDIENCE is not an http(s) URL: a 401 names no resource metadata, so an MCP client cannot discover the issuer",
    });
  }

  const loaded = loadConfig({
    ...env,
    VERAX_STATE_DIR: env.VERAX_STATE_DIR || "placeholder",
    VERAX_POLICY_FILE: env.VERAX_POLICY_FILE || "placeholder",
  });
  if (loaded.ok) {
    const loop = isLoopbackHost(loaded.value.bindHost);
    if (loop) {
      checks.push({ id: "bind", level: "ok", detail: `bind ${loaded.value.bindHost} is loopback` });
    } else if (loaded.value.tlsTerminated) {
      checks.push({
        id: "bind",
        level: "ok",
        detail: "non-loopback bind with VERAX_TLS_TERMINATED=1",
      });
    } else {
      checks.push({
        id: "bind",
        level: "fail",
        detail: "non-loopback bind without VERAX_TLS_TERMINATED=1",
      });
    }
  } else if (
    loaded.reason.includes("non-loopback") ||
    loaded.reason.includes("loopback bind") ||
    loaded.reason.startsWith("VERAX_OPERATOR_")
  ) {
    checks.push({ id: "bind", level: "fail", detail: loaded.reason });
  } else {
    checks.push({ id: "bind", level: "warn", detail: "bind not judged; issuer triple incomplete" });
  }

  const stateDir = env.VERAX_STATE_DIR?.trim() ?? "";
  if (stateDir === "" || !existsSync(stateDir)) {
    checks.push({
      id: "state-dir",
      level: stateDir === "" ? "fail" : "warn",
      detail: stateDir === "" ? "VERAX_STATE_DIR is missing" : "VERAX_STATE_DIR does not exist yet",
    });
  } else if (process.platform === "win32") {
    checks.push({
      id: "state-dir",
      level: "warn",
      detail: "not checked on this platform",
    });
  } else {
    const mode = statSync(stateDir).mode & 0o777;
    checks.push({
      id: "state-dir",
      level: (mode & 0o077) === 0 ? "ok" : "fail",
      detail:
        (mode & 0o077) === 0
          ? "VERAX_STATE_DIR is owner-only"
          : `VERAX_STATE_DIR mode ${mode.toString(8)} is not 0700`,
    });
  }

  if (stateDir !== "" && existsSync(stateDir)) {
    if (existsSync(join(stateDir, "memory"))) {
      checks.push({
        id: "legacy-memory",
        level: "warn",
        detail: "legacy memory/ is present; reads do not merge it. Move records under tenants/<tenantKey>/memory/",
      });
    }
    const lockPath = join(stateDir, "ledger.lock");
    let atWork = false;
    const existing = lockThere(lockPath);
    // Watched once: a still lock takes five beats to read.
    const state = existing ? lockState(lockPath, existing) : null;
    if (existing !== undefined && state !== "gone") {
      if (!existing) {
        checks.push({ id: "ledger-lock", level: "fail", detail: "ledger.lock is unreadable" });
      } else if (state === "quiet") {
        atWork = true;
        checks.push({
          id: "ledger-lock",
          level: "warn",
          detail: `ledger.lock names live pid ${existing.pid} but has not moved; if no body is running: verax unlock --force "${stateDir}"`,
        });
      } else if (state !== "stale") {
        const own = existing.pid === process.pid;
        atWork = !own;
        checks.push(
          own
            ? { id: "ledger-lock", level: "ok", detail: `ledger.lock is this process (${existing.pid})` }
            : { id: "ledger-lock", level: "warn", detail: `ledger.lock is held by live pid ${existing.pid}` },
        );
      } else {
        checks.push({
          id: "ledger-lock",
          level: "fail",
          detail: `ledger.lock is held by dead pid ${existing.pid}; run: verax unlock "${stateDir}"`,
        });
      }
    }
    // Every ledger line doctor left out, once each however often it was read.
    const leftOut: LeftOut = new Map();
    let found: DoctorCheck[] = [];
    let moved = false;
    const look = (): void => {
      const before = movedOf(stateDir);
      found = evidenceChecks(stateDir, env, leftOut);
      moved = movedOf(stateDir) !== before;
    };
    look();
    // What a body at work has half done is done at another look. What is wrong stays wrong. It may have started since the
    // lock was looked at, and then the lock is its own, or have come and gone while the files were read.
    const until = Date.now() + LOOK_AGAIN_MS;
    const lockOfOther = (): boolean => existsSync(lockPath) && readLockFile(lockPath)?.pid !== process.pid;
    while ((atWork || moved || lockOfOther()) && found.some(({ level }) => level === "fail") && Date.now() < until) {
      nap();
      look();
    }
    checks.push(...found);
    checks.push(...modelIncidentChecks(stateDir, env.VERAX_KEYS_DIR));
    checks.push(...anchorChecks(stateDir, env, leftOut));
    const headPath = memoryHeadPath(
      stateDir,
      resolveHeadDir(stateDir, env.VERAX_KEYS_DIR, env.VERAX_MEMORY_HEAD_DIR),
    );
    noteMemoryOpenFiles(stateDir, headPath, leftOut);
    checks.push(...leftOutChecks(stateDir, headPath, leftOut));
    const custody = keyCustodyCheck(
      stateDir,
      env,
      opts.elevated ?? (() => defaultElevated()),
      opts.keyOwner ?? defaultKeyOwner,
    );
    if (custody) checks.push(custody);
    const keysDir = resolveKeysDir(stateDir, env.VERAX_KEYS_DIR);
    if (pathIsInsideDir(stateDir, keysDir)) {
      checks.push({
        id: "record-key-location",
        level: "warn",
        detail:
          "record key is inside the state directory; a state-directory writer also holds the key. Set VERAX_KEYS_DIR to a directory outside the state directory.",
      });
    }
  }

  const secretNames = Object.entries(env)
    .filter(
      ([k, v]) => Boolean(v) && ((SECRET_NAME.test(k) && !PUBLIC_KEY_PATH_NAMES.has(k)) || SECRET_VALUE_RE.test(String(v))),
    )
    .map(([k]) => k);
  const secretInArgv = argv.some((a) => SECRET_VALUE_RE.test(a));
  if (secretInArgv) {
    checks.push({
      id: "secrets-on-argv",
      level: "fail",
      detail: "process.argv matches sk-, PEM begin, Bearer, or JWT",
    });
  } else if (secretNames.length > 0) {
    checks.push({
      id: "secrets-in-env",
      level: "fail",
      detail: `named env keys look secret: ${secretNames.join(", ")}`,
    });
  } else {
    checks.push({
      id: "secrets-on-argv",
      level: "ok",
      detail: "no sk-, PEM, Bearer, or JWT pattern on argv or env",
    });
  }

  const panelPort = panelPortOf(env);
  const portSource = env.VERAX_PANEL_PORT?.trim() ? "VERAX_PANEL_PORT" : "the 5173 default, VERAX_PANEL_PORT unset";
  const redirectUris = redirectAllowList(env);
  const panelRedirect = `http://127.0.0.1:${panelPort}/`;
  // Nothing here opens a port: the number comes from the environment, so both
  // lines name where it came from and an ok cannot be read as a live check.
  if (redirectUris.some((u) => sameRedirect(u, panelRedirect))) {
    checks.push({
      id: "panel-redirect-uri",
      level: "ok",
      detail: `panel port ${panelPort} (${portSource}) is on the issuer redirect allow-list`,
    });
  } else {
    checks.push({
      id: "panel-redirect-uri",
      level: "warn",
      detail: `panel port ${panelPort} (${portSource}) is not on the issuer redirect allow-list; set VERAX_DEV_REDIRECT_URIS=${panelRedirect} or run verax desktop so it passes the panel port`,
    });
  }

  const configuredIssuer = stripSlash(env.VERAX_ISSUER?.trim() ?? "");
  const panelIssuer = stripSlash(env.VITE_VERAX_ISSUER?.trim() || "http://127.0.0.1:8790");
  if (configuredIssuer !== "" && configuredIssuer === panelIssuer) {
    checks.push({
      id: "panel-issuer",
      level: "ok",
      detail: "panel last-resort issuer matches VERAX_ISSUER",
    });
  } else if (configuredIssuer !== "") {
    checks.push({
      id: "panel-issuer",
      level: "warn",
      detail: `panel last-resort issuer ${panelIssuer} differs from VERAX_ISSUER ${configuredIssuer}; the session reads authorization_servers from resource metadata; if that document is unreachable the panel will not start`,
    });
  }

  const tokenScope = scopeFromDevToken(env.VERAX_DEV_TOKEN);
  const mintScope = env.VERAX_DEV_SCOPE?.trim() ?? "";
  // VERAX_DEV_SCOPE cannot put verax:audit on the agent file or on a session
  // that has not passed a passkey. The panel reads the ledger with that session.
  if (tokenScope !== null) {
    const parts = tokenScope.split(" ");
    if (parts.includes("verax:audit")) {
      checks.push({
        id: "dev-token-audit",
        level: "warn",
        detail:
          "development token carries verax:audit; that scope belongs on the passkey session, not the agent token. The panel reads /api/ledger only after a passkey sign-in",
      });
    } else {
      checks.push({
        id: "dev-token-audit",
        level: "ok",
        detail: "development token does not carry verax:audit",
      });
    }
  } else if (mintScope !== "") {
    checks.push({
      id: "dev-token-audit",
      level: "ok",
      detail:
        "VERAX_DEV_SCOPE does not mint verax:audit onto the agent token or a session without a passkey; the panel reads /api/ledger with the passkey session",
    });
  }

  const downstreamPath = env.VERAX_DOWNSTREAM?.trim() ?? "";
  if (downstreamPath !== "") {
    try {
      const specs = parseDownstreamDocument(readFileSync(downstreamPath, "utf8"));
      const stdio = specs.filter((s) => s.command !== undefined);
      const http = specs.filter((s) => s.url !== undefined);
      checks.push({
        id: "downstream-document",
        level: "ok",
        detail: `${specs.length} child(ren): ${stdio.length} stdio, ${http.length} http`,
      });
      for (const spec of stdio) {
        checks.push({
          id: `downstream-stdio:${spec.prefix}`,
          level: "warn",
          detail: `stdio child ${spec.prefix} runs as the same user as the body and can read the body's signing keys (keys/*.pem). An untrusted child should be reached over HTTP, ideally on a separate machine or under a separate operating-system user.`,
        });
      }
      for (const spec of specs) {
        if (spec.pins === undefined) {
          checks.push({
            id: `downstream-unpinned:${spec.prefix}`,
            level: "warn",
            detail: `child ${spec.prefix} has no pins; tool definitions are not compared at start`,
          });
        }
        if (spec.command !== undefined && fetchesUnversionedPackage(spec.command, spec.args ?? [])) {
          checks.push({
            id: `downstream-unversioned:${spec.prefix}`,
            level: "warn",
            detail: `child ${spec.prefix} fetches a package with no version. A version is a name for the code, not proof of its integrity.`,
          });
        }
      }
      let policyLabels: Readonly<Record<string, readonly ("reads-untrusted" | "egress")[]>> = {};
      let unlabelledMode: "both" | "neither" = "both";
      const policyPath = env.VERAX_POLICY_FILE?.trim() ?? "";
      if (policyPath !== "") {
        try {
          const policy = loadPolicy(JSON.parse(readFileSync(policyPath, "utf8")));
          policyLabels = policy.toolLabels ?? {};
          unlabelledMode = policy.unlabelledDownstream ?? "both";
        } catch {
          // A policy this process cannot read is already a failed start. Doctor
          // does not invent labels for it.
        }
      }
      for (const name of unlabelledDownstreamNames(specs, policyLabels)) {
        const prefixOnly = !name.includes(".");
        const detail =
          unlabelledMode === "neither"
            ? prefixOnly
              ? `${name} has no tool list, so a tool it does not label is unlabelled. The policy says an unlabelled downstream tool is neither reads-untrusted nor egress.`
              : `${name} has no reads-untrusted or egress label in the downstream document or the policy`
            : prefixOnly
              ? `${name} has no tool list, so a tool it does not label is unlabelled and is treated as reads-untrusted and egress`
              : `${name} has no label in the downstream document or the policy, so it is treated as reads-untrusted and egress`;
        checks.push({ id: `downstream-unlabelled:${name}`, level: "warn", detail });
      }
    } catch (err) {
      checks.push({
        id: "downstream-document",
        level: "fail",
        detail: err instanceof Error ? err.message : "downstream-document-unreadable",
      });
    }
  }

  checks.push(...jwksFileChecks(env, stateDir, opts.windowsMachineRoots, opts.windowsMachineReadError, opts.exec));

  return checks;
}

/**
 * One initialize per HTTP child, with none of its headers. `verax doctor`
 * appends these to `runDoctor`. An acknowledged child is a warning. A child
 * with no credential, or one the probe saw answer, fails
 * `downstream-http-credential-required`. Any other outcome except 401 and
 * 403 fails `downstream-http-credential-undecided`. Local mode, a JWKS file
 * without `VERAX_INSTALLED=1`, only warns. A body with no JWKS file is not
 * local mode. A child that refuses the probe (401 or 403) and carries a
 * header adds nothing. Header values are not written here.
 */
export async function downstreamCredentialChecks(env: NodeJS.ProcessEnv): Promise<DoctorCheck[]> {
  const downstreamPath = env.VERAX_DOWNSTREAM?.trim() ?? "";
  if (downstreamPath === "") return [];
  let specs: DownstreamSpec[];
  try {
    specs = parseDownstreamDocument(readFileSync(downstreamPath, "utf8"));
  } catch {
    return [];
  }
  const local = httpCredentialIsLocal({
    jwksFile: env.VERAX_JWKS_FILE,
    installed: env.VERAX_INSTALLED?.trim() === "1",
  });
  const checks: DoctorCheck[] = [];
  for (const spec of specs) {
    if (spec.url === undefined) continue;
    const outcome = await probeHttpDownstream(spec);
    if (spec.unauthenticated === "acknowledged") {
      checks.push({
        id: `downstream-http-unauthenticated:${spec.prefix}`,
        level: "warn",
        detail: `child ${spec.prefix} is acknowledged as unauthenticated. An agent that can reach it can call it with no decision record.`,
      });
      continue;
    }
    const finding = httpCredentialFinding(spec, outcome);
    if (!finding) continue;
    checks.push({
      id: finding.id,
      level: local ? "warn" : "fail",
      detail: finding.detail,
    });
  }
  return checks;
}

function commandBase(command: string): string {
  const slash = Math.max(command.lastIndexOf("/"), command.lastIndexOf("\\"));
  const base = (slash === -1 ? command : command.slice(slash + 1)).toLowerCase();
  return base.replace(/\.(cmd|exe|bat)$/, "");
}

/** The package named by `--package` / `--from`, when that flag is present. */
function flaggedSpec(args: readonly string[], flag: string): { present: boolean; value?: string } {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag) return { present: true, value: args[i + 1] };
    if (arg.startsWith(`${flag}=`)) return { present: true, value: arg.slice(flag.length + 1) };
  }
  return { present: false };
}

/** First argument that is not a flag. `-y` and `--yes` are flags and are skipped. */
function positionalSpec(args: readonly string[]): string | undefined {
  for (const arg of args) {
    if (arg === "-y" || arg === "--yes" || arg.startsWith("-")) continue;
    return arg;
  }
  return undefined;
}

/** major.minor.patch, with an optional prerelease or build. A dist-tag or a range is not this. */
const FULL_VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

/** `name@1.2.3`. A scoped name's leading `@` is not a version. */
function npxVersioned(spec: string): boolean {
  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  return at > 0 && FULL_VERSION.test(spec.slice(at + 1));
}

/** `name==1.2.3`. `>=`, `~=` and `*` leave the package unversioned. */
function uvxVersioned(spec: string): boolean {
  const at = spec.indexOf("==");
  if (at <= 0) return false;
  const version = spec.slice(at + 2);
  return FULL_VERSION.test(version);
}

/**
 * True when `npx` or `uvx` fetches a package that carries no version.
 * `npx name@1.2.3`, `npx --package name@1.2.3`, `uvx name==1.2.3` and
 * `uvx --from name==1.2.3` are versioned. Any other command is not this check.
 */
function fetchesUnversionedPackage(command: string, args: readonly string[]): boolean {
  const base = commandBase(command);
  if (base !== "npx" && base !== "uvx") return false;
  const flag = base === "npx" ? "--package" : "--from";
  const named = flaggedSpec(args, flag);
  const spec = named.present ? named.value : positionalSpec(args);
  if (spec === undefined || spec === "" || spec.startsWith("-")) return true;
  return base === "npx" ? !npxVersioned(spec) : !uvxVersioned(spec);
}

function jwksFileChecks(
  env: NodeJS.ProcessEnv,
  stateDir: string,
  machine?: WindowsMachineRoots,
  machineReadError?: string,
  exec: ToolExec = defaultExec,
): DoctorCheck[] {
  const file = env.VERAX_JWKS_FILE?.trim() ?? "";
  if (file === "") return [];
  const out: DoctorCheck[] = [];
  let kid = "";
  let parses = false;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as { keys?: Array<{ kid?: unknown }> };
    const first = parsed.keys?.[0];
    if (first && typeof first.kid === "string" && first.kid !== "") {
      parses = true;
      kid = first.kid;
    }
  } catch {
    parses = false;
  }
  out.push({
    id: "jwks-file",
    level: parses ? "ok" : "fail",
    detail: parses ? `VERAX_JWKS_FILE ${file} parses kid ${kid}` : `VERAX_JWKS_FILE ${file} does not parse`,
  });
  if (stateDir === "") return out;
  const candidates = [agentTokenOnDisk(env, machine, machineReadError, exec), join(stateDir, "local-issuer", "agent.token")].filter(
    (file): file is string => file !== null,
  );
  const tokenPath = candidates.find((file) => existsSync(file));
  if (!tokenPath) return out;
  const exp = expFromToken(readFileSync(tokenPath, "utf8"));
  const weekSec = 7 * 24 * 60 * 60;
  if (exp !== null && exp <= Math.floor(Date.now() / 1000) + weekSec) {
    out.push({
      id: "local-agent-token",
      level: "warn",
      detail: `${tokenPath} expires within 7 days`,
    });
  }
  return out;
}

/** Install token: ProgramData on Windows, `~/.verax/agent.token` on Linux and macOS. */
function agentTokenOnDisk(
  env: NodeJS.ProcessEnv,
  machine?: WindowsMachineRoots,
  machineReadError?: string,
  exec: ToolExec = defaultExec,
): string | null {
  if (process.platform === "win32") {
    const sid = env.VERAX_USER_SID?.trim().replace(/^\*/, "") ?? "";
    if (!/^S-1-[0-9-]+$/i.test(sid)) return null;
    try {
      if (machineReadError) return null;
      return windowsAgentTokenPath(env, sid, machine ?? readWindowsMachineRoots(exec));
    } catch (err) {
      if (err instanceof SystemToolError) return null;
      throw err;
    }
  }
  const home = env.HOME?.trim() || env.USERPROFILE?.trim() || homedir();
  if (home === "") return null;
  return join(home, ".verax", "agent.token");
}

function expFromToken(raw: string): number | null {
  const parts = raw.trim().split(".");
  if (parts.length < 2) return null;
  try {
    const json = Buffer.from(parts[1]!, "base64url").toString("utf8");
    const payload = JSON.parse(json) as { exp?: unknown };
    return typeof payload.exp === "number" ? payload.exp : null;
  } catch {
    return null;
  }
}

const DEFAULT_REDIRECTS = ["http://127.0.0.1:5173/", "http://127.0.0.1:4173/"];

function stripSlash(s: string): string {
  return s.replace(/\/$/, "");
}

function panelPortOf(env: NodeJS.ProcessEnv): number {
  const raw = env.VERAX_PANEL_PORT?.trim() ?? "";
  const n = Number(raw);
  if (Number.isInteger(n) && n > 0 && n < 65536) return n;
  return 5173;
}

function redirectAllowList(env: NodeJS.ProcessEnv): string[] {
  const raw = env.VERAX_DEV_REDIRECT_URIS ?? "";
  const listed = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");
  return listed.length > 0 ? listed : DEFAULT_REDIRECTS;
}

function sameRedirect(a: string, b: string): boolean {
  try {
    const na = new URL(a);
    const nb = new URL(b);
    const pa = na.pathname === "" ? "/" : na.pathname;
    const pb = nb.pathname === "" ? "/" : nb.pathname;
    return `${na.origin}${pa}` === `${nb.origin}${pb}`;
  } catch {
    return false;
  }
}

function scopeFromDevToken(raw: string | undefined): string | null {
  if (!raw || raw.trim() === "") return null;
  const parts = raw.trim().split(".");
  if (parts.length < 2) return null;
  try {
    const json = Buffer.from(parts[1]!, "base64url").toString("utf8");
    const payload = JSON.parse(json) as { scope?: unknown };
    return typeof payload.scope === "string" ? payload.scope : null;
  } catch {
    return null;
  }
}

/** Last 20 lines of `<stateDir>/body.log`, or a missing-file sentence. */
export function doctorBodyLog(stateDir: string): string {
  const file = join(stateDir, "body.log");
  const tail = readLogTail(file, 20);
  if (tail === null) return `body.log missing: ${file}\n`;
  return tail;
}

/**
 * The record key signs every decision. If the user running doctor can open
 * it, an agent running as that user can too, and can sign records the body
 * never made. Opening the file is the test, because on Windows only an open
 * reads the ACL. An elevated session is outside the model either way.
 */
export type KeyOwner = "self" | "other" | "unknown";

/** Whether the user running doctor owns the key file. */
function defaultKeyOwner(path: string): KeyOwner {
  if (process.platform === "win32") return windowsFileOwner(path);
  try {
    // The effective uid is the one the refused open ran under, and the one a chmod would.
    const uid = process.geteuid?.();
    if (uid === undefined) return "unknown";
    return statSync(path).uid === uid ? "self" : "other";
  } catch {
    return "unknown";
  }
}

function keyCustodyCheck(
  stateDir: string,
  env: NodeJS.ProcessEnv,
  elevated: () => boolean,
  keyOwner: (path: string) => KeyOwner,
): DoctorCheck | null {
  const path = join(stateDir, "keys", "record.private.pem");
  if (!existsSync(path)) return null;
  try {
    closeSync(openSync(path, "r"));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EACCES" || code === "EPERM") {
      // An owner that has shut itself out rewrites the mode or the ACL with one command.
      const owner = keyOwner(path);
      if (owner === "self") {
        return {
          id: "key-custody",
          level: "fail",
          detail:
            "this user cannot read keys/record.private.pem now but owns it, so an agent running as this user can give itself read again and sign records as the body. " +
            "verax install runs the body under its own account.",
        };
      }
      if (owner === "unknown") {
        return {
          id: "key-custody",
          level: "warn",
          detail: "this user cannot read the body's record key; who owns the file could not be read",
        };
      }
      return { id: "key-custody", level: "ok", detail: "this user cannot read the body's record key" };
    }
    return { id: "key-custody", level: "warn", detail: `record key could not be checked: ${code ?? "error"}` };
  }
  let isElevated: boolean;
  try {
    isElevated = elevated();
  } catch (err) {
    if (!(err instanceof SystemToolError)) throw err;
    return { id: "key-custody", level: "warn", detail: `record key could not be checked: ${err.message}` };
  }
  if (isElevated) {
    return {
      id: "key-custody",
      level: "warn",
      detail: "this elevated session can read the body's record key; an administrator is outside the model",
    };
  }
  const local = Boolean(env.VERAX_JWKS_FILE?.trim());
  return {
    id: "key-custody",
    level: "fail",
    detail:
      `${local ? "local mode: " : ""}this user can read keys/record.private.pem, so an agent running as this user can sign records as the body. ` +
      "That is a way to try Verax, not a boundary; verax install runs the body under its own account.",
  };
}

export function doctorExit(checks: readonly DoctorCheck[]): number {
  return checks.some((c) => c.level === "fail") ? 1 : 0;
}

/** Ledger lines left out for a repeated member name, by file and line number. */
type LeftOut = Map<string, Set<number>>;

function noteLeftOut(leftOut: LeftOut, path: string, n: number): void {
  const seen = leftOut.get(path) ?? new Set<number>();
  seen.add(n);
  leftOut.set(path, seen);
}

function displayLeftOut(stateDir: string, headPath: string, path: string): string {
  if (resolve(path) === resolve(headPath)) return `head:${basename(path)}`;
  const rel = relative(stateDir, path);
  if (rel !== "" && !rel.startsWith("..") && !isAbsolute(rel)) return rel.replaceAll("\\", "/");
  return basename(path);
}

function noteMemoryOpenFiles(stateDir: string, headPath: string, leftOut: LeftOut): void {
  try {
    for (const piece of listPieceFiles(stateDir)) countJsonl(piece.inputs, leftOut);
  } catch {
    // A manifest that cannot be read is already its own check.
  }
  countJsonl(join(stateDir, MEMORY_COMMITS_FILE), leftOut);
  countJsonl(headPath, leftOut);
}

function leftOutChecks(stateDir: string, headPath: string, leftOut: LeftOut): DoctorCheck[] {
  const rows: { file: string; line: number }[] = [];
  for (const [path, lines] of leftOut) {
    const file = displayLeftOut(stateDir, headPath, path);
    for (const line of lines) rows.push({ file, line });
  }
  rows.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  if (rows.length === 0) return [];
  const shown = rows.slice(0, 20);
  const rest = rows.length - shown.length;
  const list = shown.map((row) => `${row.file}:${row.line}`).join(", ");
  const more = rest > 0 ? ` and ${rest} more` : "";
  return [
    {
      id: "ledger-lines",
      level: "fail",
      detail:
        `${rows.length} ledger line(s) left out: ${list}${more}; each repeats a member name, which verify names json-duplicate-key; checks above did not read them`,
    },
  ];
}

/** `unread`: the file could not be read, and how many lines it has is not known. */
type Counted = { lines: number; fault: string; digest: string; unread?: true };

const unreadFault = (err: unknown): string => `could not be read (${(err as NodeJS.ErrnoException).code ?? "error"})`;

/**
 * Non-empty lines, and what keeps the file from being compared. A line with a
 * repeated member name is still a line of the file, so the counts that compare
 * files keep it, but it is not parsed: it goes into `leftOut`. The digest is
 * that of the first `upTo` lines.
 */
function countJsonl(path: string, leftOut: LeftOut, upTo = Infinity): Counted {
  let text = "";
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") return { lines: 0, fault: unreadFault(err), digest: "", unread: true };
  }
  const digest = createHash("sha256");
  let lines = 0;
  let fault = "";
  const all = text.split("\n");
  for (let i = 0; i < all.length; i += 1) {
    const line = all[i]!;
    if (line === "") continue;
    lines += 1;
    if (lines <= upTo) digest.update(`${line}\n`);
    if (ledgerLineVerdict(line) === "leave-out") {
      noteLeftOut(leftOut, path, i + 1);
      continue;
    }
    try {
      JSON.parse(line);
    } catch {
      fault = "is corrupt";
    }
  }
  return { lines, fault, digest: digest.digest("hex") };
}

function heartbeatMaxMs(env: NodeJS.ProcessEnv): number {
  const n = Number(env.VERAX_HEARTBEAT_MAX_MS ?? "30000");
  return Number.isFinite(n) && n > 0 ? n : 30_000;
}

/** A pulse this far ahead of the clock is still treated as now. */
const HEARTBEAT_FUTURE_SKEW_MS = 60_000;

/**
 * What the running witness was started with, read from its listen file rather
 * than from this shell's environment, which can differ. Checkpoints held only
 * on this host can be removed with the ledger; that is what anchoring is for.
 */
function noteWitnessRecordFiles(stateDir: string, leftOut: LeftOut): void {
  countJsonl(checkpointsPath(stateDir), leftOut);
  countJsonl(anchorsPath(stateDir), leftOut);
  countJsonl(join(stateDir, "witness-status.jsonl"), leftOut);
}

function anchorChecks(stateDir: string, env: NodeJS.ProcessEnv, leftOut: LeftOut): DoctorCheck[] {
  // Named whether or not a witness is running and whether or not anything is
  // waiting to be anchored. This read does not write.
  noteWitnessRecordFiles(stateDir, leftOut);
  const listen = readWitnessListen(stateDir);
  const running = listen !== null && lockHolderAlive({ pid: listen.pid, startedAt: listen.startedAt });
  const service = running ? listen.anchorService : undefined;
  if (!running) {
    if (env.VERAX_ANCHOR_SERVICE?.trim()) {
      return [
        {
          id: "anchor",
          level: "warn",
          detail: "VERAX_ANCHOR_SERVICE is set here but no witness is running; only verax witness anchors checkpoints",
        },
      ];
    }
    return [];
  }
  if (!service) {
    return [
      {
        id: "anchor",
        level: "warn",
        detail:
          "the witness runs without VERAX_ANCHOR_SERVICE; checkpoints stay on this host and can be removed with the ledger",
      },
    ];
  }
  // verify's name for the same line, when a witness is running and the anchor
  // check reads the files. The lines themselves are already in `leftOut`.
  const { pending, problems } = pendingAnchors(stateDir, service, { checkLines: true });
  if (problems.length > 0) {
    return [{ id: "anchor", level: "fail", detail: `anchors at ${service} cannot be read: ${problems[0]}` }];
  }
  if (pending.length > 0) {
    return [
      {
        id: "anchor",
        level: "warn",
        detail: `${pending.length} checkpoint(s) not yet anchored at ${service}${lastAnchorFailure(stateDir, leftOut)}`,
      },
    ];
  }
  return [{ id: "anchor", level: "ok", detail: `the witness anchors each checkpoint at ${service}` }];
}

function lastAnchorFailure(stateDir: string, leftOut: LeftOut): string {
  try {
    const path = join(stateDir, "witness-status.jsonl");
    const lines = readFileSync(path, "utf8").split("\n");
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      if (lines[i]!.trim() === "") continue;
      // A line left out names nothing either; the line before it is read.
      if (ledgerLineVerdict(lines[i]!) === "leave-out") {
        noteLeftOut(leftOut, path, i + 1);
        continue;
      }
      try {
        const row = JSON.parse(lines[i]!) as { result?: unknown; reason?: unknown };
        if (row.result === "anchored") return "";
        if (row.result === "anchor-failed") return `; last attempt failed: ${String(row.reason ?? "unknown")}`;
      } catch {
        // A torn line names nothing.
      }
    }
  } catch {
    // No status file: no attempt yet.
  }
  return "";
}

function modelIncidentChecks(stateDir: string, keysDir: string | undefined): DoctorCheck[] {
  let rows;
  try {
    rows = readModelIncidents(stateDir, keysDir);
  } catch {
    return [{ id: "model-incident", level: "fail", detail: "model-incidents could not be read" }];
  }
  return rows.map((row) => {
    if (row.signature === "verifies" && row.payload) {
      return {
        id: `model-incident:${row.payload.eventId}`,
        level: "warn",
        detail: escapeOperatorLine(
          `model-incident ${row.payload.triggerCode} brain ${row.payload.brain} signature verifies`,
        ),
      };
    }
    const detail = row.payload
      ? `model-incident ${row.eventId} signature does not verify`
      : `model-incident ${row.eventId} could not be read`;
    return { id: `model-incident:${row.eventId}`, level: "fail", detail: escapeOperatorLine(detail) };
  });
}

/** How long doctor looks again at files that a body at work is writing. */
const LOOK_AGAIN_MS = 2_000;

const nap = (): unknown => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);

/** The lock, once it says whose it is: whoever starts makes the file first. Null when it does not, undefined without one. */
function lockThere(lockPath: string): ReturnType<typeof readLockFile> | undefined {
  for (let tries = 0; existsSync(lockPath); tries += 1) {
    const lock = readLockFile(lockPath);
    if (lock) return lock;
    if (tries === 100) return null;
    nap();
  }
  return undefined;
}

/** Another text when a body has started, ended, written a pulse or a decision, or closed a piece. */
function movedOf(stateDir: string): string {
  return ["ledger-manifest.json", "index.jsonl", "heartbeat.json"]
    .map((name) => {
      try {
        const { ino, size, mtimeNs } = statSync(join(stateDir, name), { bigint: true });
        return `${ino} ${size} ${mtimeNs}`;
      } catch (err) {
        return (err as NodeJS.ErrnoException).code;
      }
    })
    .join();
}

/**
 * What the files of the ledger say of each other. A body adds a row to its
 * piece first, and then to the copy and to the index. So the pieces are read
 * before those two and again after them: a copy or an index is short when it
 * has less than its piece had before, and says too much when it has more than
 * its piece has after. A piece that could not be read at one of the two looks
 * is told as that: nothing is compared with it.
 */
function evidenceChecks(stateDir: string, env: NodeJS.ProcessEnv, leftOut: LeftOut): DoctorCheck[] {
  const checks: DoctorCheck[] = [];
  let pieces: ReturnType<typeof listPieceFiles>;
  try {
    pieces = listPieceFiles(stateDir);
  } catch (err) {
    checks.push({ id: "ledger-manifest", level: "fail", detail: (err as Error).message });
    return checks;
  }
  const count = (path: string, upTo?: number): Counted => countJsonl(path, leftOut, upTo);
  const before = pieces.map((piece) => ({ decisions: count(piece.decisions), effects: count(piece.effects) }));
  let cov: ReturnType<typeof indexCoverage> = null;
  let indexFault = "";
  try {
    cov = indexCoverage(stateDir);
  } catch (err) {
    indexFault = unreadFault(err);
  }
  const copies = pieces.map((piece) => ({ decisions: count(piece.copyDecisions), effects: count(piece.copyEffects) }));
  const again = (at: number, kind: "decisions" | "effects"): Counted =>
    before[at]![kind].unread ? before[at]![kind] : count(pieces[at]![kind], copies[at]![kind].lines);
  const after = pieces.map((_, at) => ({ decisions: again(at, "decisions"), effects: again(at, "effects") }));
  const least = pieces.reduce((sum, piece, at) => sum + (piece.closed ? piece.n : before[at]!.decisions.lines), 0);
  const most = pieces.reduce((sum, piece, at) => sum + (piece.closed ? piece.n : after[at]!.decisions.lines), 0);
  const index = (detail: string, level: DoctorCheck["level"] = "fail"): unknown => checks.push({ id: "ledger-index", level, detail });
  const unread = after.findIndex(({ decisions }) => decisions.unread);
  const off = pieces.flatMap(({ id, closed, n, effectN }, at) =>
    ([["decision", after[at]!.decisions, n], ["effect", after[at]!.effects, effectN]] as const)
      .filter(([, { lines, unread }, said]) => closed && !unread && lines !== said)
      .map(([kind, { lines }, said]) => ({ kind, says: `piece ${id} has ${lines} ${kind} line(s), the manifest says ${said}` })),
  );
  if (unread !== -1) index(`source decisions.jsonl on piece ${pieces[unread]!.id} ${after[unread]!.decisions.fault}`);
  else if (off[0] !== undefined) index(off[0].says);
  // What is wrong with the index itself is told whatever the pieces are like. Without a file it names none.
  const refs = cov?.refs ?? 0;
  const known = new Set(pieces.map((p) => p.id));
  const ghost = [...(cov?.pieces ?? [])].find((id) => !known.has(id));
  for (const n of cov?.unreadAt ?? []) noteLeftOut(leftOut, join(stateDir, "index.jsonl"), n);
  if (indexFault !== "") index(`index.jsonl ${indexFault}`);
  else if (ghost !== undefined) index(`index names piece ${ghost} that the manifest does not`);
  // A piece with a line that is no JSON is told below, and how many decisions it holds is not known. Nor is it when the
  // manifest says another number of them.
  else if (unread === -1 && off.every(({ kind }) => kind !== "decision") && after.every(({ decisions }) => decisions.fault === "") && (most > 0 || refs > 0)) {
    if (refs < least) index(`index names ${refs} of ${least} decisions; the next open rebuilds it, a running body holds them in memory`);
    else if (refs > most) index(`index names ${refs} of ${most} decisions; the next open does not rebuild an index that names more than the pieces hold`);
    else index(`index names ${refs} of ${refs} decisions`, "ok");
  }
  const hbPath = join(stateDir, "heartbeat.json");
  let hb: { atMs?: unknown; lastDecisionN?: unknown } | null = null;
  if (existsSync(hbPath)) {
    try {
      hb = JSON.parse(readFileSync(hbPath, "utf8")) as { atMs?: unknown; lastDecisionN?: unknown };
    } catch {
      hb = null;
    }
  }
  if (after.some(({ decisions }) => decisions.lines > 0) || hb || existsSync(hbPath)) {
    if (!hb || typeof hb.atMs !== "number") {
      checks.push({
        id: "heartbeat",
        level: "fail",
        detail: "no readable heartbeat; the body looks stopped or its pulse cannot be written",
      });
    } else if (!Number.isFinite(hb.atMs) || hb.atMs > Date.now() + HEARTBEAT_FUTURE_SKEW_MS) {
      checks.push({
        id: "heartbeat",
        level: "fail",
        detail: "heartbeat time is in the future",
      });
    } else if (Date.now() - hb.atMs > heartbeatMaxMs(env)) {
      checks.push({
        id: "heartbeat",
        level: "fail",
        detail: `heartbeat is silent; body stopped or pulse unavailable; last pulse ${hb.atMs} lastDecisionN ${String(hb.lastDecisionN ?? "?")}`,
      });
    } else {
      checks.push({
        id: "heartbeat",
        level: "ok",
        detail: `heartbeat live; lastDecisionN ${String(hb.lastDecisionN ?? "?")}`,
      });
    }
  }
  // Each piece is mirrored on its own, so a short copy on one piece is a fail
  // even when another piece's copy still matches.
  let anything = false;
  let fail: DoctorCheck | null = null;
  let decisionLines = 0;
  let effectLines = 0;
  for (const [at, piece] of pieces.entries()) {
    const copy = copies[at]!;
    const src = after[at]!;
    decisionLines += copy.decisions.lines;
    effectLines += copy.effects.lines;
    const pieceAnything = [src.decisions, src.effects, copy.decisions, copy.effects].some(({ lines, fault }) => lines > 0 || fault !== "");
    if (!pieceAnything) continue;
    anything = true;
    if (fail) continue;
    const faulty = (
      [
        [src.decisions, `source decisions.jsonl on piece ${piece.id}`],
        [src.effects, `source effects.jsonl on piece ${piece.id}`],
        [copy.decisions, `evidence-copy piece ${piece.id} decisions.jsonl`],
        [copy.effects, `evidence-copy piece ${piece.id} effects.jsonl`],
      ] as const
    ).find(([{ fault }]) => fault !== "");
    let detail = "";
    if (faulty) {
      detail = `${faulty[1]} ${faulty[0].fault}`;
    } else if (copy.decisions.lines < before[at]!.decisions.lines) {
      detail = `evidence copy is stale on piece ${piece.id}: it has ${copy.decisions.lines} of ${before[at]!.decisions.lines} decision line(s)`;
    } else if (copy.effects.lines < before[at]!.effects.lines) {
      detail = `evidence copy is stale on piece ${piece.id}: it has ${copy.effects.lines} of ${before[at]!.effects.lines} effect line(s)`;
    } else if (copy.decisions.lines > src.decisions.lines || copy.effects.lines > src.effects.lines) {
      detail = `source is shorter than its evidence copy on piece ${piece.id}`;
    } else if (copy.decisions.digest !== src.decisions.digest || copy.effects.digest !== src.effects.digest) {
      const kind = copy.decisions.digest !== src.decisions.digest ? "decision" : "effect";
      detail = `evidence copy on piece ${piece.id} has as many ${kind} lines as its source, and they do not say the same`;
    }
    if (detail !== "") fail = { id: "evidence-copy", level: "fail", detail };
  }
  if (anything) {
    checks.push(
      fail ?? {
        id: "evidence-copy",
        level: "ok",
        detail: `evidence copy has ${decisionLines} decision line(s) and ${effectLines} effect line(s)`,
      },
    );
  }
  return checks;
}
