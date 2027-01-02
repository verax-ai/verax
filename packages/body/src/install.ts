import { spawnSync, type SpawnSyncReturns, type StdioOptions } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  existsSync,
  fchmodSync,
  fchownSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  type Dirent,
  type Stats,
} from "node:fs";
import { lookup } from "node:dns/promises";
import { get } from "node:http";
import { createServer as createNetServer } from "node:net";
import { userInfo as osUserInfo } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { makeDir, makeDirs, syncName, terminalLines, terminalText, whenLetGo, writeSynced } from "@verax-ai/proxy";
import { asBefore, type Changed, lookAt, onceLetGo, putBackAtomic, putBackChanged, renameWhenLetGo, replaceFile, replaceNoted, stands, writeFileAtomic } from "./atomic-write.ts";
import { EX_CONFIG, type OperatorDoorConfig } from "./config.ts";
import { connectText, psQuoted, shQuoted } from "./connect-text.ts";
import { DEFAULT_PANEL_PORT, doorListener, keptSettingsRefusal, type Listener, mainListener, prepareSettings, READ_AGAIN, readEnvFile, settingsThere } from "./env-upgrade.ts";
import { removeSettingsCopy, settingsCopiesIn, settingsCopiesLine, writeSettingsCopy } from "./settings-copy.ts";
import { credentialsPath, removedPath } from "./operator-credentials.ts";
import { pairingPath } from "./operator-pairing.ts";
import {
  askPanelIdentity,
  makePanelIdentity,
  PANEL_IDENTITY_FILE,
  PANEL_RECORD_FILE,
  panelRecordText,
  panelRecordOf,
  type PanelRecord,
} from "./panel-identity.ts";
import { INSTALL_HEALTH_NONCE } from "./health-extras.ts";
import { parseOperatorDoorFlag, runInitLocal } from "./init-local.ts";
import { ipv6LoopbackPortFree } from "./loopback.ts";
import { NPM_REGISTRY } from "./npm-registry.ts";
import { psModuleImports, type PsModule } from "./ps-module-imports.ts";
import {
  accountEnableBody, accountOffBody, accountOffNewBody, accountUnreadText, enableAccount, foreignAccountText, lockText, markerUnreadText, NOTHING_REMOVED,
  onlyTaskUnread, openCommandLock, partsUnreadText, plainText, recordStaysText, removeRecord, restartText, stepFailedText, stepOne, STOP_KEY_SHOWN, STOPPED_SINCE, stopQuestion,
  stopQuestionBody, stopRecordRemoveBody, stopRecordWriteBody, taskUnreadText, type LockFs, type StepOne, type StopAnswer, type StopRun,
} from "./windows-service-stop.ts";

export const EX_ELEVATION = 77;

export const ELEVATION_LINE = "verax install needs an elevated shell (Administrator / root)";

const POSIX_CLI = "/opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js";

/** The tarball Node under `/opt/verax-node`, and the distribution `/usr/bin/node`. Neither is `env node`. */
function posixRootOwnedNodes(platform: "linux" | "darwin"): string[] {
  return [`/opt/verax-node/node-v${process.versions.node}-${platform}-${process.arch}/bin/node`, "/usr/bin/node"];
}

export function posixRootOwnedCommand(platform: "linux" | "darwin", command: string): string {
  return posixRootOwnedNodes(platform)
    .map((node) => `sudo ${node} ${POSIX_CLI} ${command}`)
    .join(" or ");
}

/** The Node that runs this, when only root can change it and every directory above it. */
export function closedNode(
  platform: "linux" | "darwin",
  node = process.execPath,
  stat: (path: string) => { uid: number; mode: number } = statSync,
): string | null {
  try {
    const above = trustTargets(node, platform).map((entry) => ({ path: entry.path, at: stat(entry.path) }));
    return above.every(({ at }) => at.uid === 0 && (at.mode & 0o022) === 0) ? (above[0]?.path ?? null) : null;
  } catch {
    return null;
  }
}

/** One line to copy, with a Node this machine has. Both usual places, when it has none that is known to be root's. */
export function posixRootOwnedLine(
  platform: "linux" | "darwin",
  command: string,
  has: (path: string) => boolean = existsSync,
  running: string | null = closedNode(platform),
): string {
  const node = running ?? posixRootOwnedNodes(platform).find((path) => has(path));
  return node ? `sudo ${/^[\w./@+-]+$/.test(node) ? node : shQuoted(node)} ${POSIX_CLI} ${command}` : posixRootOwnedCommand(platform, command);
}

/** Names the administrator-owned copy. A same-user elevated shell is not that copy. */
export function unreadableSentence(dir: string, command = "verax"): string {
  if (process.platform === "win32" && command === "approve") {
    return `cannot read ${dir}: approve held calls with a passkey through the operator door when the install named an origin with --operator-door; without it, an elevated CLI approve from a separate administrator account, not this account elevated: & "$env:ProgramFiles\\verax-cli\\verax.cmd" approve`;
  }
  const copy =
    process.platform === "win32"
      ? `& "$env:ProgramFiles\\verax-cli\\verax.cmd" ${command}`
      : posixRootOwnedCommand(process.platform === "darwin" ? "darwin" : "linux", command);
  return `cannot read ${dir}: run ${copy}`;
}

const DEFAULT_DAYS = 30;
const MAX_DAYS = 90;
const DEFAULT_PORT = 8787;
const MIN_PORT = 1024;
const MAX_PORT = 65535;
const HEALTH_WAIT_MS = 60_000;

const VERAX_SVC = "verax-svc";
const ADMINISTRATORS_SID = "*S-1-5-32-544";
const SYSTEM_SID = "*S-1-5-18";
/** Folder owners an unelevated agent cannot become or replace. */
const TRUSTED_FOLDER_OWNER_SIDS = new Set(["S-1-5-32-544", "S-1-5-18"]);
const TASK_NAME = "Verax Body";
const DARWIN_USER = "_verax";
const DARWIN_LABEL = "com.verax-ai.body";
const DARWIN_ROOT = "/Library/Verax";
const DARWIN_CODE = "/Library/Verax/code";
const DARWIN_STATE_PARENT = "/Library/Application Support/Verax";
const DARWIN_STATE = "/Library/Application Support/Verax/state";
const DARWIN_MARKER = "/Library/Verax/install.json";
const DARWIN_PLIST = "/Library/LaunchDaemons/com.verax-ai.body.plist";

const WIN32_TOOLS = ["whoami", "icacls", "schtasks", "net", "fsutil", "powershell", "netstat", "reg"] as const;
const LINUX_TOOLS = ["useradd", "userdel", "groupdel", "chown", "chmod", "id", "getent", "stat", "find", "systemctl", "journalctl", "getenforce", "ps", "ausearch"] as const;
const DARWIN_TOOLS = ["dscl", "launchctl", "chown", "chmod", "id", "stat", "find", "plutil", "lsof"] as const;
const LINUX_TOOL_DIRS = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] as const;
/** Fixed paths. A plan must name these even when the binary is absent on the machine that built the plan. */
const DARWIN_TOOL_PATHS: Record<(typeof DARWIN_TOOLS)[number], string> = {
  dscl: "/usr/bin/dscl",
  launchctl: "/bin/launchctl",
  chown: "/usr/sbin/chown",
  chmod: "/bin/chmod",
  id: "/usr/bin/id",
  stat: "/usr/bin/stat",
  find: "/usr/bin/find",
  plutil: "/usr/bin/plutil",
  lsof: "/usr/sbin/lsof",
};
const SYSTEM_TOOL_NAMES = new Set<string>([...WIN32_TOOLS, ...LINUX_TOOLS, ...DARWIN_TOOLS]);

export class SystemToolError extends Error {
  readonly code = EX_CONFIG;
  constructor(message: string) {
    super(message);
  }
}

/** Basename of a planned or resolved tool, without a Windows `.exe`. */
export function systemToolName(argv0: string): string {
  const base = argv0.split(/[/\\]/).pop() ?? argv0;
  return base.toLowerCase().replace(/\.exe$/, "");
}

function pathHasDotDot(value: string): boolean {
  return value.split(/[\\/]/).some((part) => part === "..");
}

/** `X:\Windows` after a `..`-free normalisation. Anything else is refused before a tool runs. */
function requireWindowsDir(value: string): string {
  const raw = value.trim();
  if (pathHasDotDot(raw)) throw new SystemToolError(`refusing: SystemRoot ${raw} contains ..`);
  const norm = path.win32.normalize(raw).replace(/[\\/]+$/, "");
  // Only C:\Windows. Any other drive letter could be a data drive where a user can create `\Windows\System32`,
  // and the trust check itself runs PowerShell from this directory, so it cannot vouch for it.
  if (pathHasDotDot(norm) || !/^C:\\Windows$/i.test(norm)) {
    throw new SystemToolError(
      `refusing: SystemRoot ${raw} is not C:\\Windows; this installer runs system tools only from C:\\Windows\\System32`,
    );
  }
  return "C:\\Windows";
}

/**
 * Windows directory for system tools. An env value is accepted only when it is
 * `X:\\Windows` and contains no `..`. A value that points elsewhere is refused
 * before any process is started. `exec`, when passed, then applies the same
 * administrator-only DACL check used for node.exe to System32 and each tool,
 * ancestors included.
 */
export function windowsSystemRoot(env: NodeJS.ProcessEnv = process.env, exec?: ToolExec): string {
  const hinted = [env.SystemRoot, env.windir].filter((value): value is string => typeof value === "string" && value.trim() !== "");
  const root = hinted.length === 0 ? "C:\\Windows" : requireWindowsDir(hinted[0]!);
  for (const value of hinted.slice(1)) {
    const next = requireWindowsDir(value);
    if (next.toLowerCase() !== root.toLowerCase()) {
      throw new SystemToolError(`refusing: SystemRoot ${hinted[0]} is not the Windows directory`);
    }
  }
  if (exec) assertAdminWritableTree(root, exec);
  return root;
}

/** One install root, normalised. `..` is refused. The machine comparison is separate. */
export function windowsInstallRoot(raw: string | undefined, fallback: string, label: string): string {
  const text = raw === undefined || raw.trim() === "" ? fallback : raw.trim();
  if (pathHasDotDot(text)) throw new SystemToolError(`refusing: ${label} ${text} contains ..`);
  const norm = path.win32.normalize(text).replace(/[\\/]+$/, "");
  // On Windows the root must carry a drive letter. A Windows plan built on another host (tests) only needs an
  // absolute path; the trust check applies to it either way.
  const absolute = process.platform === "win32" ? /^[A-Za-z]:\\/.test(norm) : path.win32.isAbsolute(norm);
  if (pathHasDotDot(norm) || !absolute) {
    throw new SystemToolError(`refusing: ${label} ${text} is not an absolute path`);
  }
  return norm;
}

/** ProgramData and Program Files as the machine records them, not as the shell sets them. */
export type WindowsMachineRoots = { programData: string; programFiles: string };

export const WINDOWS_CANONICAL_ROOTS: WindowsMachineRoots = {
  programData: "C:\\ProgramData",
  programFiles: "C:\\Program Files",
};

function windowsPathKey(value: string): string {
  return path.win32.normalize(value.trim()).replace(/[\\/]+$/, "").toLowerCase();
}

function stripWinExtended(value: string): string {
  if (value.startsWith("\\\\?\\UNC\\")) return `\\\\${value.slice("\\\\?\\UNC\\".length)}`;
  if (value.startsWith("\\\\?\\")) return value.slice("\\\\?\\".length);
  return value;
}

/** A junction or symlink. A missing path is not one. Intermediate links are not followed: the named path is lstat'd. */
function windowsReparsePoint(file: string): boolean {
  try {
    return lstatSync(file).isSymbolicLink();
  } catch {
    return false;
  }
}

function refuseWindowsRootShape(root: string, label: string): void {
  for (const entry of ancestry(root, "win32")) {
    if (windowsReparsePoint(entry)) throw new SystemToolError(`refusing: ${entry} is a reparse point`);
  }
  let real: string;
  try {
    real = stripWinExtended(realpathSync.native(root));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw new SystemToolError(`refusing: ${label} ${root} could not be read`);
  }
  if (windowsPathKey(real) !== windowsPathKey(root)) {
    throw new SystemToolError(`refusing: ${label} ${root} is not the path on disk ${real}`);
  }
}

/**
 * Use the machine roots. A shell value that differs is named and refused.
 * An unset shell variable is not a redirect. The root and each ancestor must
 * be a real directory, and the path on disk must be the path as given.
 */
export function adoptWindowsInstallRoots(
  env: NodeJS.ProcessEnv,
  machine: WindowsMachineRoots = WINDOWS_CANONICAL_ROOTS,
): WindowsMachineRoots {
  const rows: { label: "ProgramData" | "ProgramFiles"; fromEnv: string | undefined; fromMachine: string; fallback: string }[] = [
    { label: "ProgramData", fromEnv: env.ProgramData, fromMachine: machine.programData, fallback: WINDOWS_CANONICAL_ROOTS.programData },
    { label: "ProgramFiles", fromEnv: env.ProgramFiles, fromMachine: machine.programFiles, fallback: WINDOWS_CANONICAL_ROOTS.programFiles },
  ];
  const resolved: { label: "ProgramData" | "ProgramFiles"; machinePath: string }[] = [];
  for (const row of rows) {
    const machinePath = windowsInstallRoot(row.fromMachine, row.fromMachine, row.label);
    if (row.fromEnv !== undefined && row.fromEnv.trim() !== "") {
      const envPath = windowsInstallRoot(row.fromEnv, row.fallback, row.label);
      if (windowsPathKey(envPath) !== windowsPathKey(machinePath)) {
        throw new SystemToolError(
          `refusing: ${row.label} in this shell is ${row.fromEnv.trim()}, the machine says ${machinePath}`,
        );
      }
    }
    resolved.push({ label: row.label, machinePath });
  }
  const out: WindowsMachineRoots = { programData: "", programFiles: "" };
  for (const row of resolved) {
    refuseWindowsRootShape(row.machinePath, row.label);
    if (row.label === "ProgramData") out.programData = row.machinePath;
    else out.programFiles = row.machinePath;
  }
  return out;
}

function expandMachineRoot(raw: string, drive: string, label: string): string {
  if (!raw.includes("%")) return raw;
  if (!/^[A-Za-z]:$/.test(drive)) {
    throw new SystemToolError(`refusing: ${label} ${raw} needs SystemDrive and the machine says ${drive || "(empty)"}`);
  }
  const expanded = raw.replace(/%SystemDrive%/gi, drive);
  if (/%[^%]+%/.test(expanded)) throw new SystemToolError(`refusing: ${label} ${raw} has an unexpanded variable`);
  return expanded;
}

const MACHINE_ROOT_QUERIES = [
  { key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", name: "ProgramFilesDir" },
  { key: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", name: "ProgramData" },
  { key: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name: "SystemRoot" },
] as const;

/** `reg query` prints the value name, type, and unexpanded data. */
function parseRegQuerySz(stdout: string, name: string): string {
  const line = stdout
    .split(/\r?\n/)
    .map((item) => item.trim())
    .find((item) => item.startsWith(`${name} `) || item.startsWith(`${name}\t`));
  if (line === undefined) return "";
  const match = line.match(new RegExp(`^${name}\\s+REG_(?:EXPAND_)?SZ\\s+(.*)$`, "i"));
  return match?.[1]?.trim() ?? "";
}

function readHklmSz(exec: ToolExec, key: string, name: string): string {
  const view = process.arch === "ia32" ? [] : ["/reg:64"];
  const ran = exec(toolArgv("reg", ["query", key, "/v", name, ...view], "win32"));
  if ((ran.status ?? 1) !== 0) {
    throw new SystemToolError("refusing: the machine ProgramData and ProgramFiles could not be read");
  }
  return parseRegQuerySz(`${ran.stdout ?? ""}`, name);
}

/** HKLM ProgramFilesDir and ProfileList ProgramData, read without expansion. The drive is the drive of SystemRoot. */
export function readWindowsMachineRoots(exec: ToolExec = defaultExec): WindowsMachineRoots {
  const files = readHklmSz(exec, MACHINE_ROOT_QUERIES[0].key, MACHINE_ROOT_QUERIES[0].name);
  const data = readHklmSz(exec, MACHINE_ROOT_QUERIES[1].key, MACHINE_ROOT_QUERIES[1].name);
  const root = readHklmSz(exec, MACHINE_ROOT_QUERIES[2].key, MACHINE_ROOT_QUERIES[2].name);
  if (files === "") throw new SystemToolError("refusing: the machine ProgramFilesDir is empty");
  if (data === "") throw new SystemToolError("refusing: the machine ProgramData is empty");
  if (root === "") throw new SystemToolError("refusing: the machine SystemDrive is empty");
  if (!/^[A-Za-z]:\\/.test(root)) throw new SystemToolError(`refusing: the machine SystemDrive is ${root}`);
  const drive = root.slice(0, 2);
  if (!/^[A-Za-z]:$/.test(drive)) throw new SystemToolError(`refusing: the machine SystemDrive is ${drive}`);
  return {
    programFiles: expandMachineRoot(files, drive, "ProgramFiles"),
    programData: expandMachineRoot(data, drive, "ProgramData"),
  };
}

function winToolUnder(root: string, name: string): string {
  if (name === "powershell") return path.win32.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  return path.win32.join(root, "System32", `${name}.exe`);
}

/** System32 and every Windows install tool, each with its ancestors. */
function assertAdminWritableTree(root: string, exec: ToolExec): void {
  const targets = [
    path.win32.join(root, "System32"),
    ...WIN32_TOOLS.map((name) => winToolUnder(root, name)),
  ];
  for (const file of targets) {
    for (const entry of trustTargets(file, "win32")) {
      const ran = exec(windowsSddlArgv(entry.path));
      const text = `${ran.stdout ?? ""}`;
      if ((ran.status ?? 1) !== 0 || windowsUserCanWrite(text, { path: entry.path, ancestor: entry.ancestor })) {
        throw new SystemToolError(refuseAcl(text, `refusing: ${entry.path} can be changed by a non-administrator`).trimEnd());
      }
    }
  }
}

/**
 * Absolute path for a system tool. Windows uses System32 under SystemRoot.
 * Linux walks fixed directories and never consults PATH.
 * macOS uses the fixed table (dscl, launchctl, chown, chmod, id, stat, plutil, lsof).
 * `ls` is the POSIX ACL reader at `/bin/ls`, not an install-plan tool, so it is not in that table.
 * A missing Linux binary falls back to the first candidate so a plan can name
 * the path; spawning still refuses when that file is absent.
 */
export function systemToolPath(tool: string, platform: NodeJS.Platform = process.platform, there: (file: string) => boolean = existsSync): string {
  const name = systemToolName(tool);
  if (platform === "win32") {
    const root = windowsSystemRoot();
    if (name === "powershell") {
      return path.win32.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    }
    return path.win32.join(root, "System32", `${name}.exe`);
  }
  if (platform === "darwin") {
    if (name === "ls") return "/bin/ls";
    const fixed = DARWIN_TOOL_PATHS[name as (typeof DARWIN_TOOLS)[number]];
    if (!fixed) throw new SystemToolError(`refusing: ${name} is not a macOS install tool`);
    return fixed;
  }
  for (const dir of LINUX_TOOL_DIRS) {
    const candidate = `${dir}/${name}`;
    if (there(candidate)) return candidate;
  }
  return `${LINUX_TOOL_DIRS[0]}/${name}`;
}

/** Absolute paths for every system tool on `platform`. */
export function systemToolTable(platform: NodeJS.Platform = process.platform): Record<string, string> {
  const names = platform === "win32" ? WIN32_TOOLS : platform === "darwin" ? DARWIN_TOOLS : LINUX_TOOLS;
  const table: Record<string, string> = {};
  for (const name of names) table[name] = systemToolPath(name, platform);
  return table;
}

/** Whether a tool is there, also through a link. Throws when the disk cannot say. */
const toolThere = (file: string): boolean => statSync(file, { throwIfNoEntry: false }) !== undefined;

export function requireSystemTool(tool: string, platform: NodeJS.Platform = process.platform): string {
  const resolved = systemToolPath(tool, platform, toolThere);
  if (!toolThere(resolved)) {
    throw new SystemToolError(`refusing: ${resolved} does not exist`);
  }
  return resolved;
}

/** Windows default. Without `.EXE`, PowerShell treats a native binary as a document and a pipeline exits 0. */
const WIN32_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

/** Stderr lines from a generated PowerShell script. A line with this prefix is a failed step even when the process exits 0. */
export const PS_ERROR_MARK = "verax-ps-error:";

/**
 * Env for system-tool spawns. The caller's PATH is not copied.
 * TEMP/TMP are set only to `tempDir`. The caller's TEMP is a user-writable
 * AppData directory and must not receive install files.
 * On Windows, PSModulePath is only the System32 Windows PowerShell 5.1 module
 * directory. Without it, PowerShell 5.1 puts Documents\WindowsPowerShell\Modules
 * first, and -NoProfile does not change that list. PowerShell 5.1 still inserts
 * Program Files\WindowsPowerShell\Modules in front of the pinned value (measured
 * on 5.1.26100); the install trust-checks that directory as an object.
 */
export function systemToolEnv(platform: NodeJS.Platform = process.platform, tempDir?: string): NodeJS.ProcessEnv {
  if (platform === "win32") {
    const root = windowsSystemRoot();
    const drive = path.win32.parse(root).root.replace(/[\\/]+$/, "") || "C:";
    const env: NodeJS.ProcessEnv = {
      SystemRoot: root,
      windir: root,
      PATHEXT: WIN32_PATHEXT,
      ComSpec: path.win32.join(root, "System32", "cmd.exe"),
      SystemDrive: drive,
      PSModulePath: path.win32.join(root, "System32", "WindowsPowerShell", "v1.0", "Modules"),
    };
    if (tempDir) {
      env.TEMP = tempDir;
      env.TMP = tempDir;
    }
    return env;
  }
  const env: NodeJS.ProcessEnv = { PATH: "/usr/sbin:/usr/bin:/sbin:/bin" };
  if (tempDir) env.TMPDIR = tempDir;
  return env;
}

export function toolArgv(tool: string, args: readonly string[], platform: NodeJS.Platform = process.platform): string[] {
  return [systemToolPath(tool, platform), ...args];
}

type ToolSpawnOpts = { encoding: "utf8"; windowsHide: true; shell: false; env: NodeJS.ProcessEnv; timeout?: number; stdio?: "ignore" };
type ToolSpawn = (
  file: string,
  args: readonly string[],
  opts: ToolSpawnOpts,
) => Pick<SpawnSyncReturns<string>, "status" | "stdout" | "stderr"> & { error?: Error };

const defaultToolSpawn: ToolSpawn = (file, args, opts) => spawnSync(file, args, opts);

/** Allow-list. A write ACE for any other SID is a non-admin writer. */
const SID_ADMINISTRATORS = "S-1-5-32-544";
const SID_SYSTEM = "S-1-5-18";
const SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const TRUSTED_WRITER_SIDS = new Set([SID_ADMINISTRATORS, SID_SYSTEM, SID_TRUSTED_INSTALLER]);

/**
 * SDDL SID strings from the Windows "SID strings" table.
 * A fixed well-known SID is mapped to that SID. A domain-relative alias
 * (DA, DU, …) maps to a marker that is not a trusted writer.
 * An alias absent from this table is not a parse failure: the ACE keeps the
 * raw token as an untrusted SID and the rights decide.
 */
const SDDL_SID: Record<string, string> = {
  AA: "S-1-5-32-579",
  AC: "S-1-15-2-1",
  AN: "S-1-5-7",
  AO: "S-1-5-32-548",
  AP: "untrusted:AP",
  AS: "S-1-18-1",
  AU: "S-1-5-11",
  BA: SID_ADMINISTRATORS,
  BG: "S-1-5-32-546",
  BO: "S-1-5-32-551",
  BU: "S-1-5-32-545",
  CA: "untrusted:CA",
  CD: "S-1-5-32-574",
  CG: "S-1-3-1",
  CN: "untrusted:CN",
  CO: "S-1-3-0",
  CY: "S-1-5-32-569",
  DA: "untrusted:DA",
  DC: "untrusted:DC",
  DD: "untrusted:DD",
  DG: "untrusted:DG",
  DU: "untrusted:DU",
  EA: "untrusted:EA",
  ED: "S-1-5-9",
  EK: "untrusted:EK",
  ER: "S-1-5-32-573",
  ES: "S-1-5-32-576",
  HA: "S-1-5-32-578",
  HI: "S-1-16-12288",
  IS: "S-1-5-32-568",
  IU: "S-1-5-4",
  KA: "untrusted:KA",
  LA: "untrusted:LA",
  LG: "untrusted:LG",
  LS: "S-1-5-19",
  LU: "S-1-5-32-559",
  LW: "S-1-16-4096",
  ME: "S-1-16-8192",
  MP: "S-1-16-8448",
  MS: "S-1-5-32-577",
  MU: "S-1-5-32-558",
  NO: "S-1-5-32-556",
  NS: "S-1-5-20",
  NU: "S-1-5-2",
  OW: "S-1-3-4",
  PA: "untrusted:PA",
  PO: "S-1-5-32-550",
  PS: "S-1-5-10",
  PU: "S-1-5-32-547",
  RA: "S-1-5-32-575",
  RC: "S-1-5-12",
  RD: "S-1-5-32-555",
  RE: "S-1-5-32-552",
  RM: "untrusted:RM",
  RO: "untrusted:RO",
  RS: "S-1-5-32-553",
  RU: "S-1-5-32-554",
  SA: "untrusted:SA",
  SI: "S-1-16-16384",
  SO: "S-1-5-32-549",
  SS: "S-1-18-2",
  SU: "S-1-5-6",
  SY: SID_SYSTEM,
  UD: "S-1-5-84-0-0-0-0-0",
  WD: "S-1-1-0",
  WR: "S-1-5-33",
};

/** Object write/modify. Ancestor checks use a narrower set. FA and FW expand into these bits. */
const OBJECT_WRITE_MASK = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;
/** Replace or re-point a child. Add-file (0x2) and add-subdirectory (0x4) on an ancestor do not. FA includes these bits; the full FA mask is not ORed in. The directory that holds an executable is not an ancestor: Windows loads a DLL from that directory first, so it uses the object mask. */
const ANCESTOR_REPLACE_MASK = 0x0040 | 0x10000 | 0x40000 | 0x80000 | 0x10000000;

/** SDDL access rights, two letters each. Not the icacls abbreviation list. */
const SDDL_RIGHTS: Record<string, number> = {
  GA: 0x10000000,
  GR: 0x80000000,
  GW: 0x40000000,
  GX: 0x20000000,
  RC: 0x20000,
  SD: 0x10000,
  WD: 0x40000,
  WO: 0x80000,
  RP: 0x10,
  WP: 0x20,
  CC: 0x1,
  DC: 0x2,
  LC: 0x4,
  SW: 0x8,
  LO: 0x80,
  DT: 0x40,
  CR: 0x100,
  FA: 0x1f01ff,
  FR: 0x120089,
  FW: 0x120116,
  FX: 0x1200a0,
  // Registry aliases. On a file these masks include write bits (KA includes FILE_WRITE_DATA).
  KA: 0xf003f,
  KR: 0x20019,
  KW: 0x20006,
  KX: 0x20019,
};

/**
 * One place on both systems. Intel Homebrew gives `/usr/local` to the user, so a Node under it can be
 * swapped; `/opt` is root-owned on both Mac architectures (Apple Silicon Homebrew owns `/opt/homebrew`).
 * On SELinux hosts `/opt` is labelled `usr_t`, which systemd may start, while `/usr/local/lib` is `lib_t`.
 */
function officialNodeRoot(_platform: "linux" | "darwin"): string {
  return "/opt/verax-node";
}

function officialNodeRemedy(platform: "linux" | "darwin"): string {
  const ver = process.versions.node;
  const arch = process.arch;
  const os = platform === "darwin" ? "darwin" : "linux";
  const name = `node-v${ver}-${os}-${arch}.tar.gz`;
  const base = `https://nodejs.org/dist/v${ver}`;
  const dest = officialNodeRoot(platform);
  const owner = platform === "darwin" ? "root:wheel" : "root:root";
  const check =
    platform === "darwin"
      ? `grep ' ${name}$' SHASUMS256.txt | shasum -a 256 -c -`
      : `grep ' ${name}$' SHASUMS256.txt | sha256sum -c -`;
  const node = `${dest}/node-v${ver}-${os}-${arch}/bin/node`;
  return [
    `curl -fsSL -o ${name} ${base}/${name}`,
    `curl -fsSL -o SHASUMS256.txt ${base}/SHASUMS256.txt`,
    check,
    `sudo mkdir -p ${dest}`,
    `sudo tar -C ${dest} -xzf ${name}`,
    `sudo chown -R ${owner} ${dest}`,
    `sudo chmod -R go-w ${dest}`,
    // The CLI goes into a root-owned prefix too: an elevated command refuses code the user can change.
    `sudo ${node} ${dest}/node-v${ver}-${os}-${arch}/bin/npm install -g --prefix /opt/verax-cli @verax-ai/body`,
    `sudo ${node} /opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js install`,
  ].join("\n");
}

export function nodeTrustMessage(nodePath: string): string {
  return `Node at ${nodePath} can be changed by your user account; install Node for all users (nodejs.org installer) and run verax install from that Node`;
}

/** A directory Node or PowerShell searches for code to load, judged apart from Node itself. */
function isModuleSearchDir(file: string): boolean {
  const trimmed = file.replace(/[\\/]+$/, "");
  return /(^|[\\/])node_modules$/i.test(trimmed) || /[\\/]WindowsPowerShell[\\/]Modules$/i.test(trimmed);
}

/**
 * The remedy for a module directory is that directory, not a different Node:
 * a user-writable /usr/local/lib/node_modules refuses every Node under /usr/local/lib.
 */
function moduleDirTrustMessage(dir: string, platform: InstallPlatform): string {
  const head = `Module directory ${dir} can be changed by your user account. An elevated install loads code from it, so the install refuses it`;
  if (platform === "win32") {
    return `${head}. Remove it, or leave it writable only by Administrators and SYSTEM, then run verax install again`;
  }
  const owner = platform === "darwin" ? "root:wheel" : "root:root";
  return `${head}. Remove it, or make it ${owner} and not group- or other-writable (sudo chown -R ${owner} ${dir}; sudo chmod -R go-w ${dir}), then run verax install again`;
}

function nodeTrustMessageFor(nodePath: string, platform: InstallPlatform): string {
  const head = `Node at ${nodePath} can be changed by your user account`;
  if (platform === "win32") return nodeTrustMessage(nodePath);
  const owner = platform === "darwin" ? "root:wheel" : "root:root";
  const dest = officialNodeRoot(platform);
  return `${head}. An elevated install must not run a Node your account can swap. Download the official tarball and SHASUMS256.txt, check the sha256, and extract as root into ${dest} (${owner}, go-w), then run verax install from that Node:\n${officialNodeRemedy(platform)}`;
}

/** Account name printed when elevated code is writable by the invoking user. */
export function codeTrustAccount(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string {
  if (platform === "win32") {
    const name = env.USERNAME?.trim() ?? "";
    const domain = env.USERDOMAIN?.trim() ?? "";
    if (name !== "") return domain !== "" ? `${domain}\\${name}` : name;
    return "the invoking user";
  }
  const sudo = env.SUDO_USER?.trim() ?? "";
  return sudo !== "" ? sudo : "the invoking user";
}

export function elevatedCodeMessage(dir: string, account: string, platform: InstallPlatform, detail?: string): string {
  const head = `refusing: the verax code at ${dir} can be changed by ${account}${detail ? ` (${detail})` : ""}; run elevated commands from a copy only administrators can write`;
  if (platform === "win32") {
    return [
      head,
      'In an Administrator PowerShell: npm install -g --prefix "$env:ProgramFiles\\verax-cli" @verax-ai/body',
      'then: & "$env:ProgramFiles\\verax-cli\\verax.cmd" install',
    ].join("\n");
  }
  return `${head}\n${officialNodeRemedy(platform)}`;
}

function packageRootOf(start: string): string | null {
  let cur = start;
  for (let i = 0; i < 8; i += 1) {
    const pkg = path.join(cur, "package.json");
    if (existsSync(pkg)) {
      try {
        const parsed = JSON.parse(readFileSync(pkg, "utf8")) as { name?: unknown };
        if (typeof parsed.name === "string" && parsed.name.startsWith("@verax-ai/")) return cur;
      } catch {
        // A package.json that does not parse is not this package. Keep walking.
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

/** Package directory of the running CLI, each `@verax-ai/*` it loads, and their `node_modules`. */
export function veraxCodeDirectories(entryUrl: string = import.meta.url): string[] {
  const start = path.dirname(fileURLToPath(entryUrl));
  const body = packageRootOf(start);
  const dirs = new Set<string>();
  // A directory that is not on disk loads no code. Its parent is on the list and is judged.
  const add = (dir: string): void => {
    try {
      dirs.add(realpathSync(dir));
    } catch {
      // not on disk
    }
  };
  if (!body) return [];
  add(body);
  add(path.join(body, "node_modules"));
  // Node also searches every ancestor's node_modules, up to the drive root.
  const hostFlavor: InstallPlatform = process.platform === "win32" ? "win32" : "linux";
  for (const dir of moduleSearchDirs(body, hostFlavor)) add(dir);
  let deps: string[] = [];
  try {
    const parsed = JSON.parse(readFileSync(path.join(body, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    deps = Object.keys(parsed.dependencies ?? {}).filter((name) => name.startsWith("@verax-ai/"));
  } catch {
    deps = [];
  }
  for (const name of deps) {
    // Resolve the entry Node itself would load (an exports map may not expose
    // package.json), then walk up to that package's root.
    let dir: string | null = null;
    try {
      dir = packageRootOf(path.dirname(fileURLToPath(import.meta.resolve(name))));
    } catch {
      dir = null;
    }
    if (dir === null) return [];
    add(dir);
    add(path.join(dir, "node_modules"));
  }
  return [...dirs];
}

/**
 * `probe` returns true when that directory can be changed by the invoking user.
 * Without a probe the caller supplies `userWritable` from the same ACL or mode
 * check used for node.exe, ancestors included.
 */
export function elevatedCodeRefusal(
  platform: InstallPlatform,
  dirs: readonly string[],
  opts: { account: string; probe?: (dir: string) => boolean; userWritable?: (dir: string) => boolean | string },
): string | null {
  // No directory found is not a directory that passed.
  if (dirs.length === 0) return "refusing: the verax code directory could not be found, so its owner cannot be checked";
  for (const dir of dirs) {
    // A string names the entry that failed, so the operator can see which path to fix.
    const writable = opts.probe ? opts.probe(dir) : (opts.userWritable?.(dir) ?? false);
    if (writable !== false) return elevatedCodeMessage(dir, opts.account, platform, typeof writable === "string" ? writable : undefined);
  }
  return null;
}

/**
 * The child that writes `~/.verax/agent.token`. It runs as the invoking uid.
 * The token arrives on stdin. The directory and file paths arrive in the environment.
 * What it wrote is on the disk when it ends, and so are the names, as far as this account and the disk let it.
 */
export const USER_TOKEN_WRITER = [
  'import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";',
  'import { dirname } from "node:path";',
  "const dir = process.env.VERAX_TOKEN_DIR ?? \"\";",
  "const file = process.env.VERAX_TOKEN_PATH ?? \"\";",
  "const token = readFileSync(0, \"utf8\");",
  "if (dir === \"\" || file === \"\") process.exit(78);",
  "process.on(\"uncaughtException\", (err) => { console.error(err.message); process.exit(1); });",
  "let st;",
  "try { st = lstatSync(dir); } catch (err) {",
  "  if (err && err.code !== \"ENOENT\") { console.error(err.message); process.exit(78); }",
  "  mkdirSync(dir, { mode: 0o700 });",
  "  st = lstatSync(dir);",
  "}",
  "if (st.isSymbolicLink()) { console.error(\"refusing: \" + dir + \" is a symbolic link\"); process.exit(78); }",
  "if (!st.isDirectory()) { console.error(\"refusing: \" + dir + \" is not a directory\"); process.exit(78); }",
  "if (typeof process.getuid === \"function\" && st.uid !== process.getuid()) { console.error(\"refusing: \" + dir + \" is not owned by the invoking user\"); process.exit(78); }",
  "try { lstatSync(file); unlinkSync(file); } catch (err) {",
  "  if (!err || err.code !== \"ENOENT\") { console.error(err && err.message ? err.message : \"token file\"); process.exit(78); }",
  "}",
  "const fd = openSync(file, \"wx\", 0o600);",
  "writeFileSync(fd, Buffer.from(token));",
  "fsyncSync(fd);",
  "closeSync(fd);",
  "for (const at of [dir, dirname(dir)]) {",
  "  try { const held = openSync(at, \"r\"); fsyncSync(held); closeSync(held); } catch (err) {",
  "    if (![\"EACCES\", \"EBADF\", \"EINVAL\", \"EISDIR\", \"ENOSYS\", \"ENOTSUP\", \"EPERM\"].includes(err.code)) throw err;",
  "  }",
  "}",
].join("\n");

export type UserTokenSpawn = {
  uid: number;
  gid: number;
  tokenDir: string;
  tokenPath: string;
  token: string;
};

/** Same checks as the uid child. Tests call this in place of spawn. */
export function writeAgentTokenFile(tokenDir: string, tokenPath: string, token: string): { ok: true } | { ok: false; error: string } {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(tokenDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      return { ok: false, error: err instanceof Error ? err.message : "token directory unreadable" };
    }
    try {
      makeDir(tokenDir);
      st = lstatSync(tokenDir);
    } catch (mk) {
      return { ok: false, error: mk instanceof Error ? mk.message : "token directory was not created" };
    }
  }
  if (st.isSymbolicLink()) return { ok: false, error: `refusing: ${tokenDir} is a symbolic link` };
  if (!st.isDirectory()) return { ok: false, error: `refusing: ${tokenDir} is not a directory` };
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    return { ok: false, error: `refusing: ${tokenDir} is not owned by the invoking user` };
  }
  try {
    lstatSync(tokenPath);
    unlinkSync(tokenPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      return { ok: false, error: err instanceof Error ? err.message : "token file was not replaced" };
    }
  }
  try {
    writeSynced(tokenPath, token, { mode: 0o600, flag: "wx" });
    syncName(tokenPath);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "token file was not created" };
  }
  return { ok: true };
}

/** Copy the state-directory token into an administrator-owned file. Does not follow a link at the file. */
function placeInstalledToken(
  stateDir: string,
  tokenPath: string,
  platform: NodeJS.Platform,
): { ok: true } | { ok: false; error: string } {
  const stateToken = (platform === "win32" ? path.win32 : path.posix).join(stateDir, "local-issuer", "agent.token");
  let token = "";
  try {
    token = readFileSync(stateToken, "utf8");
  } catch {
    return { ok: false, error: "agent token was not created in the state directory" };
  }
  const dir = path.dirname(tokenPath);
  let parent: ReturnType<typeof lstatSync>;
  try {
    parent = lstatSync(dir);
  } catch {
    return { ok: false, error: `refusing: ${dir} is not a directory` };
  }
  if (parent.isSymbolicLink() || !parent.isDirectory()) return { ok: false, error: `refusing: ${dir} is a reparse point` };
  try {
    const cur = lstatSync(tokenPath);
    if (!cur.isSymbolicLink() && !cur.isFile()) return { ok: false, error: `refusing: ${tokenPath} is not a file` };
    unlinkSync(tokenPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      return { ok: false, error: `refusing: ${tokenPath} was not replaced` };
    }
  }
  try {
    writeSynced(tokenPath, token, { mode: 0o600, flag: "wx" });
    syncName(tokenPath);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "token file was not created" };
  }
  return { ok: true };
}

export type InstallPlatform = "win32" | "linux" | "darwin";

export type PlanOpts = {
  port?: number;
  days?: number;
  force?: boolean;
  /** The operator door to open with the service. Off when absent. */
  operatorDoor?: OperatorDoorConfig;
  /** The panel's port. Null shuts it. Absent leaves the plan as it was. */
  panelPort?: number | null;
  panelRecord?: PanelRecord;
  panelKeyPem?: string;
  /**
   * Test-only. Prefixes the fixed POSIX install roots. Not read from CLI argv.
   * Win32 ignores it.
   */
  posixRoot?: string;
  /**
   * Machine ProgramData and Program Files. When omitted, the canonical paths
   * are the machine values. A shell value that differs is refused.
   */
  windowsMachineRoots?: WindowsMachineRoots;
  /** Trusted Node used to run npm and the service. It is not copied. */
  execPath: string;
  bodyVersion: string;
  npmCli: string;
  stateExists: boolean;
  /** `%ProgramData%\\Verax` (or the Linux code/state parents) already exists. */
  veraxRootExists?: boolean;
  /** `install.json` written by a previous verax install. */
  markerExists?: boolean;
  /** Older markers recorded `createdTask`. Registration ignores it and never passes `-Force`. */
  scheduledTaskOwned?: boolean;
  /** Junction, symlink, or other reparse point. Named in the refusal. */
  reparsePath?: string;
  /** Injected `icacls` text for the Node tree. A user write ACE refuses. */
  nodeIcacls?: string;
  userSid?: string;
  /** Linux: uid and mode of the Node file and each parent. Non-root or group/other-writable refuses. */
  nodeModes?: { uid: number; mode: number }[];
  /**
   * uid and mode of each ancestor of the Linux and macOS install roots.
   * When set, the plan does not lstat those directories. `null` means unreadable.
   */
  ancestorStat?: (dir: string) => { uid: number; mode: number; symlink?: boolean } | null;
  /** Release-test install from `npm pack` tarballs. Skips the registry and signature audit. */
  fromTarballs?: string;
  tarballFiles?: string[];
  /** Injected icacls text for the tarball directory. A user write ACE refuses. */
  tarballIcacls?: string;
  /**
   * One SDDL per path. A newline-joined blob is not one descriptor.
   * `ancestor` is true only for the tarball directory.
   */
  tarballSddl?: { path: string; sddl: string; ancestor: boolean }[];
  /** Linux uid/mode of the tarball directory and each tarball. */
  tarballModes?: { uid: number; mode: number }[];
  /** sha256 of each tarball at trust-check time. npm installs the private-temp copies. */
  tarballDigests?: { file: string; sha256: string }[];
  linuxState?: { exists: boolean; symlink: boolean; owner: string };
  linuxCode?: { exists: boolean; symlink: boolean; owner: string };
  /** Windows `verax-svc`. Absent means the account is not there yet. */
  winAccount?: { exists: boolean; createdByUs: boolean };
  /** Linux login `verax`. Absent means the account is not there yet. `createdGroup` is the marker's claim that this install's useradd made the group. */
  linuxAccount?: { exists: boolean; createdByUs: boolean; createdGroup?: boolean; uid?: number; gid?: number };
  /** Owner name of an existing `%ProgramData%\\Verax`. */
  winRootOwner?: string;
  /** icacls text of an existing `%ProgramData%\\Verax`. */
  winRootAcl?: string;
  /** `ProfileImagePath` for the invoking SID. A different `USERPROFILE` is refused. */
  profileImagePath?: string;
  /** Home from `getent` or `dscl`. `VERAX_INVOKING_HOME` must match it. */
  invokingHome?: string;
  /** macOS `_verax` uid/gid chosen from the free 200–400 range. */
  darwinAccount?: { uid: number; gid: number; createUser: boolean; createGroup: boolean; recordUser: boolean; recordGroup: boolean };
  darwinState?: { exists: boolean; symlink: boolean; ownerUid?: number };
  /** `/Library/Application Support/Verax` before this install. */
  darwinParent?: { exists: boolean; symlink: boolean; ownerUid?: number; mode?: number };
  /** `/Library/Verax` before this install. */
  darwinRoot?: { exists: boolean; symlink: boolean; ownerUid?: number };
  /** Linux and macOS: something stands where the service file goes. */
  serviceFileThere?: boolean;
  /** uid and gid of SUDO_USER, already checked against `id` and SUDO_UID/SUDO_GID. */
  invokingIds?: { uid: number; gid: number };
  /**
   * Missing Windows parent `node_modules` directories to create empty and lock.
   * Absent on the default plan, so a plan that does not pass it is unchanged.
   */
  parentModuleLocks?: readonly string[];
  /** Local issuer writes and places a token. An organisation issuer leaves the agent token alone. */
  issuerKind?: "local" | "organisation";
  issuer?: string;
  /** Prepared `verax.env` text. Init writes this instead of rebuilding the file. */
  envText?: string;
  /** The kept `verax.env` as it was read before anything changed. */
  envWas?: string;
  /** The audience the service will check. The new local token is made for it. */
  audience?: string;
};

export type PlanOp =
  | { op: "manifest"; dir: string }
  | { op: "mkdir"; path: string; mode?: number; existingOk?: boolean }
  | { op: "argv"; argv: string[]; optional?: boolean; rollbackDir?: string; stdin?: string; env?: NodeJS.ProcessEnv; cwd?: string; registersTask?: true }
  | { op: "write"; path: string; contents: string; mode?: number; exclusive?: boolean }
  | { op: "lock-root"; path: string; create: boolean }
  | { op: "lock-parent-modules"; paths: string[] }
  | { op: "init"; stateDir: string; port: number; days: number; force: boolean; noOwnerGrant: boolean; operatorDoor?: string; envText?: string; envWas?: string; audience?: string }
  /** `accountUid`: "any" is for a directory that goes: whoever has it or one in it, and whatever other name a file has. */
  | { op: "take-state"; path: string; mode: number; accountUid?: number | "any"; tree?: boolean }
  | { op: "user-token"; tokenDir: string; tokenPath: string; uid: number; gid: number }
  | { op: "place-token"; path: string }
  /** `file`: a directory that has its name stays, and ends the install. */
  | { op: "remove"; path: string; file?: true }
  | { op: "wait-healthz"; port: number; timeoutMs: number; nonce: string }
  | { op: "wait-panel"; record: PanelRecord; timeoutMs: number }
  | { op: "print"; text: string }
  | { op: "remove-record" }
  | { op: "enable-account" }
  | { op: "stage-tarballs"; files: { source: string; sha256: string; dest: string }[] }
  | {
      op: "private-temp";
      path: string;
      /** Win32 DACL after inheritance is removed. POSIX omits this. */
      acl?: readonly string[];
      inheritance?: "removed";
      /** Win32 owner SID, starred for icacls (`*S-1-5-32-544`). */
      owner?: string;
      /** POSIX directory mode. Root creates it. */
      mode?: number;
    };

export type InstallPlan =
  | { ok: false; code: number; message: string }
  | { ok: true; ops: PlanOp[]; codeDir: string; stateDir: string; tokenPath: string };

export type ExecResult = { status: number | null; stdout?: string; stderr?: string };

export type ToolExec = (argv: string[], stdin?: string, env?: NodeJS.ProcessEnv, cwd?: string) => ExecResult;

export type InstallIo = {
  stdout: { write(s: string): unknown };
  stderr: { write(s: string): unknown };
};

/** The streams of a command. Any line can hold what a tool or a file said, so nothing that a terminal acts on leaves as it is. */
const plainStreams = (io: InstallIo = { stdout: process.stdout, stderr: process.stderr }): InstallIo => {
  const shown = (s: string): string => plainText(s.replace(/\r\n/g, "\n"));
  return { stdout: { write: (s) => io.stdout.write(shown(s)) }, stderr: { write: (s) => io.stderr.write(shown(s)) } };
};

/** For the end of a failed install: a screen that takes no line does not keep the service on. */
const heldStreams = (io: InstallIo): InstallIo => {
  const held = (write: (s: string) => unknown) => (s: string): void => {
    try {
      write(s);
    } catch {
      // Nobody can be told.
    }
  };
  return { stdout: { write: held((s) => io.stdout.write(s)) }, stderr: { write: held((s) => io.stderr.write(s)) } };
};

export type InstallHooks = {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  elevated?: () => boolean;
  exec?: ToolExec;
  stateExists?: (dir: string) => boolean;
  /** Whether a `node_modules` directory on a module search path exists. Defaults to `existsSync`. */
  moduleDirExists?: (dir: string) => boolean;
  layout?: { execPath: string; bodyVersion: string; npmCli: string };
  io?: InstallIo;
  /**
   * Test-only. Relocates `/opt/verax`, `/var/lib/verax`, `/etc/systemd/system`,
   * `/Library/Verax`, `/Library/Application Support/Verax`, and
   * `/Library/LaunchDaemons` under this directory. CLI argv cannot set it.
   */
  posixRoot?: string;
  /** Test-only. Replaces `copyFileSync` while staging `--from-tarballs` copies. */
  copyFile?: (source: string, dest: string) => void;
  /** Test-only. Caps the post-start /healthz wait. CLI argv cannot set it. */
  healthTimeoutMs?: number;
  /**
   * True when that code directory can be changed by the invoking user.
   * Absent means the install reads the real ACL or mode.
   */
  codeProbe?: (dir: string) => boolean;
  /**
   * True when that path (the running Node, or an ancestor) can be changed by the invoking user.
   * Absent, together with `codeProbe`, means a test is stubbing the code check and the Node
   * binary is not lstat'd. Absent with no `codeProbe` means the real ACL or mode check.
   */
  execPathProbe?: (file: string) => boolean;
  /** Defaults to `process.execArgv`. An elevated command refuses a preload flag here. */
  execArgv?: readonly string[];
  /**
   * uid and mode for ancestors of the Linux and macOS install roots.
   * When set, the plan does not lstat them. Absent means lstat.
   */
  ancestorStat?: (dir: string) => { uid: number; mode: number; symlink?: boolean } | null;
  /** Test-only stand-in for the uid/gid child that writes the POSIX agent token. */
  spawnUserToken?: (spec: UserTokenSpawn) => ExecResult;
  /** Test-only stand-in for taking the kept state directory, which only root can do. */
  takeState?: TakeState;
  /**
   * Machine ProgramData and Program Files. When omitted, install and uninstall
   * read them from HKLM. A shell value that differs is refused.
   */
  windowsMachineRoots?: WindowsMachineRoots;
  /**
   * Test-only. Whether that port is free, in place of a bind. CLI argv cannot set it.
   * The default panel port and the next free one are chosen with this when it is set.
   */
  portFree?: PortFree;
  /** Test-only. Whether the output is a terminal. CLI argv cannot set it. */
  terminal?: boolean;
};

type Paths = { codeDir: string; stateDir: string; tokenPath: string };

function fail(code: number, message: string): InstallPlan {
  return { ok: false, code, message: message.endsWith("\n") ? message : `${message}\n` };
}

const POSIX_INSTALL_ROOTS = [
  "/Library/Application Support/Verax",
  "/Library/LaunchDaemons",
  "/etc/systemd/system",
  "/Library/Verax",
  "/var/lib/verax-install.json",
  "/var/lib/verax",
  "/opt/verax",
] as const;

/** Prefix a fixed POSIX install path. Longest root wins. Unset root returns `fixed`. */
export function relocatePosixPath(fixed: string, posixRoot?: string): string {
  const base = posixRoot?.trim().replace(/\/+$/, "") ?? "";
  if (base === "") return fixed;
  const hit = POSIX_INSTALL_ROOTS.find((root) => fixed === root || fixed.startsWith(`${root}/`));
  return hit ? `${base}${fixed}` : fixed;
}

/** The unit file of the service. */
const LINUX_UNIT = "/etc/systemd/system/verax.service";

function fixedPosix(posixRoot?: string) {
  const at = (fixed: string): string => relocatePosixPath(fixed, posixRoot);
  return {
    linuxCode: at("/opt/verax"),
    linuxState: at("/var/lib/verax"),
    linuxKeptMarker: at("/var/lib/verax-install.json"),
    systemdUnit: at(LINUX_UNIT),
    darwinRoot: at(DARWIN_ROOT),
    darwinCode: at(DARWIN_CODE),
    darwinStateParent: at(DARWIN_STATE_PARENT),
    darwinState: at(DARWIN_STATE),
    darwinMarker: at(DARWIN_MARKER),
    darwinKeptMarker: at(`${DARWIN_STATE_PARENT}/install-kept.json`),
    darwinPlist: at(DARWIN_PLIST),
  };
}

export function stateDirFor(
  platform: NodeJS.Platform | InstallPlatform,
  env: NodeJS.ProcessEnv = process.env,
  posixRoot?: string,
  machine?: WindowsMachineRoots,
): string {
  if (platform === "win32") {
    const data = adoptWindowsInstallRoots(env, machine).programData;
    return path.win32.join(data, "Verax", "state");
  }
  if (platform === "darwin") return fixedPosix(posixRoot).darwinState;
  return fixedPosix(posixRoot).linuxState;
}

export function codeDirFor(
  platform: NodeJS.Platform | InstallPlatform,
  env: NodeJS.ProcessEnv = process.env,
  posixRoot?: string,
  machine?: WindowsMachineRoots,
): string {
  if (platform === "win32") {
    const files = adoptWindowsInstallRoots(env, machine).programFiles;
    return path.win32.join(files, "Verax");
  }
  if (platform === "darwin") return fixedPosix(posixRoot).darwinCode;
  return fixedPosix(posixRoot).linuxCode;
}

function linuxHome(env: NodeJS.ProcessEnv, resolved?: string): { home: string } | { error: string } {
  const user = env.SUDO_USER?.trim() ?? "";
  if (user === "") return { error: "verax install needs SUDO_USER to find the invoking user's home" };
  const passwd = resolved?.trim() || (user === "root" ? "/root" : `/home/${user}`);
  const given = env.VERAX_INVOKING_HOME?.trim() ?? "";
  if (given !== "" && given !== passwd) {
    return { error: `refusing: VERAX_INVOKING_HOME ${given} is not the home ${passwd}` };
  }
  return { home: passwd };
}

function darwinHome(env: NodeJS.ProcessEnv, resolved?: string): { home: string } | { error: string } {
  const user = env.SUDO_USER?.trim() ?? "";
  if (user === "") return { error: "verax install needs SUDO_USER to find the invoking user's home" };
  const given = env.VERAX_INVOKING_HOME?.trim() ?? "";
  const passwd = resolved?.trim() ?? "";
  if (passwd !== "") {
    if (given !== "" && given !== passwd) {
      return { error: `refusing: VERAX_INVOKING_HOME ${given} is not the home ${passwd}` };
    }
    return { home: passwd };
  }
  if (given !== "") return { home: given };
  if (user === "root") return { home: "/var/root" };
  return { error: "verax install needs the invoking user's home from dscl" };
}

export function windowsAgentTokenPath(env: NodeJS.ProcessEnv, userSid: string, machine?: WindowsMachineRoots): string {
  const data = adoptWindowsInstallRoots(env, machine).programData;
  const sid = userSid.trim().replace(/^\*/, "");
  return path.win32.join(data, "Verax", "agent-token", sid, "agent.token");
}

function pathsFor(
  platform: InstallPlatform,
  env: NodeJS.ProcessEnv,
  posixRoot?: string,
  invokingHome?: string,
  userSid?: string,
  machine?: WindowsMachineRoots,
): { ok: true; paths: Paths; home: string } | { ok: false; code: number; message: string } {
  if (platform === "darwin") {
    const home = darwinHome(env, invokingHome);
    if ("error" in home) return { ok: false, code: EX_CONFIG, message: `${home.error}\n` };
    const fixed = fixedPosix(posixRoot);
    const paths = {
      codeDir: fixed.darwinCode,
      stateDir: fixed.darwinState,
      tokenPath: path.posix.join(home.home, ".verax", "agent.token"),
    };
    return { ok: true, paths, home: home.home };
  }
  if (platform === "win32") {
    const profile = env.USERPROFILE?.trim() ?? "";
    if (profile === "") return { ok: false, code: EX_CONFIG, message: "verax install needs USERPROFILE\n" };
    const sid = userSid?.trim().replace(/^\*/, "") ?? "";
    try {
      const paths = {
        codeDir: codeDirFor("win32", env, undefined, machine),
        stateDir: stateDirFor("win32", env, undefined, machine),
        tokenPath: sid !== "" ? windowsAgentTokenPath(env, sid, machine) : "",
      };
      return { ok: true, paths, home: profile };
    } catch (err) {
      if (err instanceof SystemToolError) {
        return { ok: false, code: EX_CONFIG, message: err.message.endsWith("\n") ? err.message : `${err.message}\n` };
      }
      throw err;
    }
  }
  if (platform !== "linux") {
    return { ok: false, code: EX_CONFIG, message: "verax install does not run on this operating system\n" };
  }
  const home = linuxHome(env, invokingHome);
  if ("error" in home) return { ok: false, code: EX_CONFIG, message: `${home.error}\n` };
  const fixed = fixedPosix(posixRoot);
  const paths = {
    codeDir: fixed.linuxCode,
    stateDir: fixed.linuxState,
    tokenPath: path.posix.join(home.home, ".verax", "agent.token"),
  };
  return { ok: true, paths, home: home.home };
}

function cliBinFor(codeDir: string, platform: InstallPlatform): string {
  const p = platform === "win32" ? path.win32 : path.posix;
  return p.join(codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js");
}

export function npmCliPath(execPath: string, platform: InstallPlatform): string {
  if (platform === "win32") {
    return path.win32.join(path.win32.dirname(execPath), "node_modules", "npm", "bin", "npm-cli.js");
  }
  const prefix = path.posix.dirname(path.posix.dirname(execPath));
  return path.posix.join(prefix, "lib", "node_modules", "npm", "bin", "npm-cli.js");
}

export function ancestry(file: string, platform: InstallPlatform): string[] {
  const p = platform === "win32" ? path.win32 : path.posix;
  const out: string[] = [];
  let cur = file;
  for (let i = 0; i < 64; i += 1) {
    out.push(cur);
    const parent = p.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return out;
}

export type SddlAce = {
  /** `A` includes object and callback allows (`OA`, `XA`, `ZA`). `D` includes `OD` and `XD`. */
  type: "A" | "D";
  flags: Set<string>;
  rights: string;
  sid: string;
  inheritOnly: boolean;
};

/** `icacls` account names are language-specific. Security reads use this SDDL string. */
export function windowsSddlArgv(target: string): string[] {
  return toolArgv("powershell", [
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    psPrefixed(["Microsoft.PowerShell.Security"], `(Get-Acl -LiteralPath ${psQuoted(target)}).Sddl`),
  ], "win32");
}

function uniquePaths(paths: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const file of paths) {
    if (seen.has(file)) continue;
    seen.add(file);
    out.push(file);
  }
  return out;
}

/**
 * UTF-8 JSON array for the batch reader's stdin. The command line never carries it:
 * a real install tree is far past CreateProcess's 32,767 characters.
 */
export function windowsSddlBatchStdin(paths: readonly string[]): string {
  return JSON.stringify(uniquePaths(paths));
}

/**
 * One PowerShell process reads every path. `paths` is not placed on this argv;
 * the caller passes `windowsSddlBatchStdin(paths)` as stdin. Stdout is one JSON
 * object: `{ "<path>": "<sddl>" | { "error": "<msg>" } }`.
 * PowerShell 5.1 unwraps a one-element JSON array, so the script re-wraps with
 * `| ForEach-Object { $_ }`.
 * JSON cmdlets are loaded with psModuleImports before first use. #119, measured
 * on windows-full 5a75875: autoload of ConvertFrom-Json took 23 to 30 s on a
 * GitHub Windows runner, and 0.27 s once the module was loaded from System32 first.
 */
export function windowsSddlBatchArgv(paths: readonly string[]): string[] {
  // Intentionally unused. Interpolating `paths` here is the overflow F17b closes.
  void paths;
  const script = `$ErrorActionPreference = 'Stop'
${psModuleImports(["Microsoft.PowerShell.Utility"])}
$utf8 = New-Object System.Text.UTF8Encoding $false
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$raw = [Console]::In.ReadToEnd()
$paths = @($raw | ConvertFrom-Json | ForEach-Object { $_ })
$result = @{}
foreach ($p in $paths) {
  $key = [string]$p
  try {
    if ([System.IO.Directory]::Exists($key)) {
      $sec = [System.IO.Directory]::GetAccessControl($key)
    } else {
      $sec = [System.IO.File]::GetAccessControl($key)
    }
    $result[$key] = [string]$sec.GetSecurityDescriptorSddlForm('All')
  } catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    $err = @{ error = [string]$e.Message }
    $result[$key] = $err
  }
}
$result | ConvertTo-Json -Compress -Depth 4`;
  return toolArgv("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], "win32");
}

export type SddlHit = { status: number; text: string };

function sddlHit(value: unknown): SddlHit {
  if (typeof value === "string") return { status: 0, text: `${value}\n` };
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const error = (value as { error?: unknown }).error;
    if (typeof error === "string") return { status: 1, text: `${error}\n` };
  }
  return { status: 1, text: "" };
}

/** Null when stdout is not the batch object. A missing or failed path is fail-closed inside the map. */
function parseSddlBatch(stdout: string, paths: readonly string[]): Map<string, SddlHit> | null {
  const start = stdout.indexOf("{");
  const end = stdout.lastIndexOf("}");
  if (start < 0 || end < start) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout.slice(start, end + 1));
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  const map = new Map<string, SddlHit>();
  for (const file of paths) map.set(file, sddlHit(obj[file]));
  return map;
}

function sddlOrMiss(map: Map<string, SddlHit>, file: string): SddlHit {
  return map.get(file) ?? { status: 1, text: "" };
}

/** One process for every path. A failed process fails every path closed, with the tool text kept for the refusal. */
export function readSddlBatch(exec: ToolExec, paths: readonly string[]): Map<string, SddlHit> {
  const wanted = uniquePaths(paths);
  const map = new Map<string, SddlHit>();
  if (wanted.length === 0) return map;
  const ran = exec(windowsSddlBatchArgv(wanted), windowsSddlBatchStdin(wanted));
  const combined = `${ran.stdout ?? ""}\n${ran.stderr ?? ""}`;
  if ((ran.status ?? 1) !== 0) {
    for (const file of wanted) map.set(file, { status: 1, text: combined });
    return map;
  }
  const parsed = parseSddlBatch(ran.stdout ?? "", wanted);
  if (parsed === null) {
    for (const file of wanted) map.set(file, { status: 1, text: combined });
    return map;
  }
  return parsed;
}

export function canonicalSid(token: string): string | null {
  const raw = token.trim().replace(/^\*/, "");
  if (raw === "") return null;
  if (/^S-1-[0-9-]+$/i.test(raw)) return raw.toUpperCase();
  const alias = SDDL_SID[raw.toUpperCase()];
  return alias ?? null;
}

/** Owner SID from an SDDL `O:` field. Null when the text is not SDDL. */
export function sddlOwner(text: string): string | null {
  const match = /O:((?:S-1-[0-9-]+)|[A-Z]{2})/i.exec(text.replace(/\s+/g, ""));
  if (!match?.[1]) return null;
  return canonicalSid(match[1]);
}

function daclBody(text: string): string | null {
  const flat = text.replace(/\s+/g, "");
  const at = flat.search(/D:/i);
  if (at < 0) return null;
  const rest = flat.slice(at + 2);
  const stop = rest.search(/S:/i);
  return stop < 0 ? rest : rest.slice(0, stop);
}

/** Allow ACEs. A conditional expression is not evaluated; it may be true. */
const ALLOW_ACE_TYPES = new Set(["A", "OA", "XA", "ZA"]);
/** Deny ACEs. They grant nothing, so the writer check skips them. */
const DENY_ACE_TYPES = new Set(["D", "OD", "XD"]);
/** SACL ACE types. In a DACL they are not permissions and are ignored. */
const SACL_ACE_TYPES = new Set(["AU", "AL", "OU", "OL", "ML", "SP", "RA"]);

/**
 * ACE bodies, including a conditional tail with nested parentheses.
 * Null when a `(` is unclosed or any character sits outside an ACE.
 * Control flags are removed before this runs.
 */
function aceInners(body: string): string[] | null {
  const inners: string[] = [];
  let i = 0;
  while (i < body.length) {
    if (body[i] !== "(") return null;
    let depth = 0;
    let closed = false;
    for (let j = i; j < body.length; j += 1) {
      const ch = body[j];
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          inners.push(body.slice(i + 1, j));
          i = j + 1;
          closed = true;
          break;
        }
      }
    }
    if (!closed) return null;
  }
  return inners;
}

/** DACL control flags. `NO_ACCESS_CONTROL` is a NULL DACL: everyone has full control. */
function splitDaclFlags(body: string): { nullDacl: boolean; aces: string } | null {
  let rest = body;
  let nullDacl = false;
  while (rest.length > 0 && rest[0] !== "(") {
    const match = /^(?:NO_ACCESS_CONTROL|AR|AI|P)/i.exec(rest);
    if (!match?.[0]) return null;
    if (match[0].toUpperCase() === "NO_ACCESS_CONTROL") nullDacl = true;
    rest = rest.slice(match[0].length);
  }
  return { nullDacl, aces: rest };
}

/** Split one ACE on `;` that sit outside parentheses, so a condition stays one field. */
function aceFields(inner: string): string[] {
  const fields: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === "(") depth += 1;
    else if (ch === ")" && depth > 0) depth -= 1;
    else if (ch === ";" && depth === 0) {
      fields.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  fields.push(inner.slice(start));
  return fields;
}

function aceFromFields(type: "A" | "D", fields: string[]): SddlAce {
  const flags = new Set((fields[1] ?? "").toUpperCase().match(/[A-Z]{2}/g) ?? []);
  const rawSid = (fields[5] ?? "").trim().replace(/^\*/, "");
  const sid = canonicalSid(rawSid) ?? `untrusted:${rawSid.toUpperCase()}`;
  return {
    type,
    flags,
    rights: (fields[2] ?? "").toUpperCase(),
    sid,
    inheritOnly: flags.has("IO"),
  };
}

/**
 * Parsed DACL, or `null` when the text has no `D:` section.
 * `nullDacl` is `NO_ACCESS_CONTROL` (with or without `P` / `AI` / `AR`): everyone has full control.
 * An empty body (`D:` or `D:P` and no ACEs) is a present DACL that denies everyone.
 * `unknownType === ""` means the body did not parse (unclosed `(`, leftover text, unknown flag).
 * A non-empty value names an ACE type this checker does not understand.
 */
function readDacl(text: string): { aces: SddlAce[]; unknownType: string | null; nullDacl: boolean } | null {
  const body = daclBody(text);
  if (body === null) return null;
  const split = splitDaclFlags(body);
  if (split === null) return { aces: [], unknownType: "", nullDacl: false };
  if (split.nullDacl) return { aces: [], unknownType: null, nullDacl: true };
  const inners = aceInners(split.aces);
  if (inners === null) return { aces: [], unknownType: "", nullDacl: false };
  const aces: SddlAce[] = [];
  for (const inner of inners) {
    const fields = aceFields(inner);
    const type = (fields[0] ?? "").toUpperCase();
    if (SACL_ACE_TYPES.has(type)) continue;
    if (DENY_ACE_TYPES.has(type)) {
      aces.push(aceFromFields("D", fields));
      continue;
    }
    if (ALLOW_ACE_TYPES.has(type)) {
      aces.push(aceFromFields("A", fields));
      continue;
    }
    return { aces: [], unknownType: type, nullDacl: false };
  }
  return { aces, unknownType: null, nullDacl: false };
}

/**
 * DACL ACEs. Inherit-only `(IO)` is flagged and does not apply to the object.
 * `OA` / `XA` / `ZA` are stored as allow; `OD` / `XD` as deny. SACL types are dropped.
 * Any other type fails closed (`null`); the refusal names it.
 */
export function parseSddlAces(text: string): SddlAce[] | null {
  const read = readDacl(text);
  if (read === null || read.unknownType !== null || read.nullDacl) return null;
  return read.aces;
}

/**
 * One ACE rights field as a 32-bit mask. Hex is taken as written.
 * Letter rights are SDDL codes, two characters at a time (`DC` is FILE_WRITE_DATA, not icacls delete-child).
 * An unknown code fails closed and is named.
 */
export function sddlRightsMask(rights: string): { mask: number } | { unknown: string } {
  const text = rights.toUpperCase().replace(/\s+/g, "");
  let mask = 0;
  for (const part of text.match(/0X[0-9A-F]+/g) ?? []) mask |= Number.parseInt(part.slice(2), 16);
  const words = text.replace(/0X[0-9A-F]+/g, "");
  if (words.length % 2 !== 0) return { unknown: words };
  for (let i = 0; i < words.length; i += 2) {
    const token = words.slice(i, i + 2);
    const bit = SDDL_RIGHTS[token];
    // An unknown two-letter alias is not zero rights. Callers treat `unknown` as write.
    if (bit === undefined) return { unknown: token };
    mask |= bit;
  }
  return { mask: mask >>> 0 };
}

/** First unknown SDDL right in a parsed DACL. Null when every rights field is known, the text is not SDDL, or an ACE type is unknown. */
export function sddlUnknownRight(text: string): string | null {
  const aces = parseSddlAces(text);
  if (aces === null) return null;
  for (const ace of aces) {
    if (aceSkipped(ace)) continue;
    const parsed = sddlRightsMask(ace.rights);
    if ("unknown" in parsed) return parsed.unknown;
  }
  return null;
}

/** First ACE type in the DACL that is not allow, deny, or an ignored SACL type. */
function sddlUnknownAceType(text: string): string | null {
  const read = readDacl(text);
  if (read === null || read.unknownType === null || read.unknownType === "") return null;
  return read.unknownType;
}

/** Inherit-only and deny ACEs do not apply. They are skipped before SID or rights are read. */
function aceSkipped(ace: SddlAce): boolean {
  return ace.inheritOnly || ace.type === "D";
}

function refuseAcl(text: string, message: string): string {
  const base = message.endsWith("\n") ? message.slice(0, -1) : message;
  const aceType = sddlUnknownAceType(text);
  if (aceType) return `${base} untrusted ACL, unknown SDDL ACE type ${aceType}`;
  const token = sddlUnknownRight(text);
  if (!token) return message;
  return `${base} unknown SDDL right ${token}`;
}

function aceWrites(ace: SddlAce, ancestor: boolean): boolean {
  if (aceSkipped(ace) || ace.type !== "A") return false;
  const parsed = sddlRightsMask(ace.rights);
  if ("unknown" in parsed) return true;
  return (parsed.mask & (ancestor ? ANCESTOR_REPLACE_MASK : OBJECT_WRITE_MASK)) !== 0;
}

/** OWNER RIGHTS. A non-inherit-only allow ACE replaces the owner's implicit WRITE_DAC. */
const SID_OWNER_RIGHTS = "S-1-3-4";

/**
 * Without an OWNER RIGHTS ACE the owner holds WRITE_DAC even when the DACL
 * does not name them. Administrators, SYSTEM, TrustedInstaller, and `svcSid`
 * (only when this check already trusts that SID) are not that owner.
 * An inherit-only OWNER RIGHTS ACE does not apply to the object.
 */
function untrustedOwnerCanWrite(text: string, aces: readonly SddlAce[], ancestor: boolean, svcSid: string): boolean {
  const owner = sddlOwner(text);
  // An owner we cannot read is an owner we cannot trust.
  if (owner === null) return true;
  if (TRUSTED_WRITER_SIDS.has(owner)) return false;
  if (svcSid !== "" && owner === svcSid) return false;
  const limits = aces.filter((ace) => ace.type === "A" && ace.sid === SID_OWNER_RIGHTS && !ace.inheritOnly);
  if (limits.length === 0) return true;
  return limits.some((ace) => aceWrites(ace, ancestor));
}

/**
 * True when SDDL lets a principal other than Administrators, SYSTEM, or
 * TrustedInstaller change this object. Text that is not SDDL is untrusted.
 * `NO_ACCESS_CONTROL` is a NULL DACL and grants everyone full control.
 * An empty DACL (`D:` or `D:P` with no ACEs) denies everyone.
 * A DACL body that does not fully parse is untrusted.
 * An ACE type outside allow, deny, and ignored SACL types is an untrusted ACL.
 * The owner keeps implicit WRITE_DAC unless an OWNER RIGHTS ACE limits them.
 * `ancestor: true` counts only replace / re-point rights. `(IO)` does not apply.
 * `svcSid`, when set, is trusted the same way verifyServiceAcl trusts it.
 */
export function windowsUserCanWrite(
  text: string,
  opts?: { path?: string; userSid?: string; ancestor?: boolean; svcSid?: string },
): boolean {
  const read = readDacl(text);
  if (read === null || read.unknownType !== null || read.nullDacl) return true;
  const aces = read.aces;
  const ancestor = opts?.ancestor === true;
  const svc = opts?.svcSid?.trim().replace(/^\*/, "").toUpperCase() ?? "";
  for (const ace of aces) {
    if (!aceWrites(ace, ancestor)) continue;
    if (TRUSTED_WRITER_SIDS.has(ace.sid)) continue;
    if (svc !== "" && ace.sid === svc) continue;
    return true;
  }
  return untrustedOwnerCanWrite(text, aces, ancestor, svc);
}

/** Symlink or junction resolved. A missing path stays as given so a later ACL or stat check can refuse it. */
export function resolveTrustPath(file: string, platform: InstallPlatform): string {
  try {
    return platform === "win32" ? realpathSync.native(file) : realpathSync(file);
  } catch {
    return file;
  }
}

/** Windows loads a DLL from the directory that holds the executable, before the system directories. */
function executableParentIsObject(file: string, platform: InstallPlatform): boolean {
  return platform === "win32" && /\.exe$/i.test(file);
}

/**
 * The target, then each parent. The target itself is judged as the object.
 * When the target is a Windows executable (`node.exe`, a System32 tool, `process.execPath`),
 * its immediate parent is also judged as the object: add-file and add-subdirectory count.
 * Parents above that stay ancestors. A directory target is unchanged: only that
 * directory is the object, and every parent stays an ancestor.
 */
export function trustTargets(file: string, platform: InstallPlatform): { path: string; ancestor: boolean }[] {
  const resolved = resolveTrustPath(file, platform);
  const parentIsObject = executableParentIsObject(resolved, platform);
  return ancestry(resolved, platform).map((entry, index) => ({
    path: entry,
    ancestor: parentIsObject ? index > 1 : index > 0,
  }));
}

/**
 * The `node_modules` directories Node searches for a bare specifier that code
 * under `start` imports: `<dir>/node_modules` for `start` and every parent, up
 * to the root, skipping a directory that is itself named `node_modules`.
 * Stock Windows lets any authenticated user create a folder under `C:\`, so
 * `C:\node_modules` can be planted beside an elevated or service Node. Each
 * one that exists is judged as an object (add-file counts). A missing one is
 * not listed: the loader skips it, and refusing every machine for a folder
 * that is not there would refuse them all.
 */
export function moduleSearchDirs(
  start: string,
  platform: InstallPlatform,
  exists: (dir: string) => boolean = existsSync,
): string[] {
  const p = platform === "win32" ? path.win32 : path.posix;
  const out: string[] = [];
  let cur = p.normalize(start);
  for (;;) {
    if (p.basename(cur).toLowerCase() !== "node_modules") {
      const candidate = p.join(cur, "node_modules");
      if (exists(candidate)) out.push(candidate);
    }
    const parent = p.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return out;
}

function pathKey(dir: string, platform: InstallPlatform): string {
  const p = platform === "win32" ? path.win32 : path.posix;
  return p.normalize(dir).replace(/[\\/]+$/, "").toLowerCase();
}

function isUnderOrEqual(dir: string, root: string, platform: InstallPlatform): boolean {
  const left = pathKey(dir, platform);
  const right = pathKey(root, platform);
  if (left === right) return true;
  const sep = platform === "win32" ? "\\" : "/";
  return left.startsWith(`${right}${sep}`);
}

/**
 * Install tree of a published body entry, or null when this process is not that layout.
 * `C:\Program Files\Verax\node_modules\@verax-ai\body\dist\cli.js` yields `C:\Program Files\Verax`.
 * A checkout or a test runner does not contain that segment, so service start leaves it alone.
 */
export function installTreeRoot(entry: string): string | null {
  const slash = entry.includes("\\") ? "\\" : "/";
  const marker = `${slash}node_modules${slash}@verax-ai${slash}body`;
  const at = entry.toLowerCase().lastIndexOf(marker.toLowerCase());
  if (at < 0) return null;
  const rest = entry.slice(at + marker.length);
  if (rest !== "" && !rest.startsWith(slash)) return null;
  return entry.slice(0, at);
}

/**
 * `node_modules` directories Node would search above `codeRoot`.
 * The install's own `codeRoot\node_modules` is not one of them.
 */
export function parentModuleDirsOutside(
  codeRoot: string,
  platform: InstallPlatform,
  exists: (dir: string) => boolean,
): string[] {
  const p = platform === "win32" ? path.win32 : path.posix;
  return moduleSearchDirs(p.dirname(codeRoot), platform, exists);
}

/** Parent `node_modules` directories on the Windows resolution path, existing or not. */
export function windowsParentModuleLockPaths(codeDir: string): string[] {
  return parentModuleDirsOutside(codeDir, "win32", () => true);
}

/**
 * A parent `node_modules` the service must not load from.
 * Owner is judged before write, so a standard-user owner is named as such.
 * Null text means the ACL could not be read.
 */
export function parentModuleAclRefusal(dir: string, sddlText: string | null): string | null {
  if (sddlText === null || sddlText.trim() === "") {
    return `refusing: parent module directory ${dir} is outside the install tree and its ACL could not be read`;
  }
  if (!adminOrSystem(sddlOwner(sddlText) ?? "")) {
    return `refusing: parent module directory ${dir} is outside the install tree and is not administrator-owned`;
  }
  if (windowsUserCanWrite(sddlText, { ancestor: false })) {
    return `refusing: parent module directory ${dir} is outside the install tree and can be changed by a non-administrator`;
  }
  // An inheritable allow, including inherit-only, is not a write on this folder.
  // It is a write on every child Node would load. windowsUserCanWrite skips inherit-only.
  if (inheritableParentWrite(sddlText)) {
    return `refusing: parent module directory ${dir} is outside the install tree and can be changed by a non-administrator`;
  }
  return null;
}

/** OI or CI allow for anyone but Administrators, SYSTEM, and TrustedInstaller. Inherit-only counts. */
function inheritableParentWrite(text: string): boolean {
  const aces = parseSddlAces(text);
  if (aces === null) return false;
  for (const ace of aces) {
    if (ace.type !== "A" || TRUSTED_WRITER_SIDS.has(ace.sid)) continue;
    if (!ace.flags.has("OI") && !ace.flags.has("CI")) continue;
    const parsed = sddlRightsMask(ace.rights);
    if ("unknown" in parsed) return true;
    if ((parsed.mask & OBJECT_WRITE_MASK) !== 0) return true;
  }
  return false;
}

type ServiceCodeDirs = { dirs: string[]; unverified: string | null };

/**
 * Code directories whose parent `node_modules` the service start check owns.
 * `unverified` is set when the machine roots cannot be read. The canonical
 * Program Files tree is still listed. Another published tree is refused only
 * in `installedServiceModuleRefusal`, and only for the service account.
 */
function installedServiceCodeDirs(exec: ToolExec, listed?: readonly string[]): ServiceCodeDirs {
  if (listed) return { dirs: listed.map((dir) => path.win32.normalize(dir)), unverified: null };
  let roots: WindowsMachineRoots;
  try {
    roots = adoptWindowsInstallRoots({}, readWindowsMachineRoots(exec));
  } catch (err) {
    const detail = err instanceof Error && err.message.trim() !== ""
      ? err.message.trim()
      : "refusing: the machine ProgramData and ProgramFiles could not be read";
    return {
      dirs: [path.win32.join(WINDOWS_CANONICAL_ROOTS.programFiles, "Verax")],
      unverified: detail,
    };
  }
  const dirs = [path.win32.join(roots.programFiles, "Verax")];
  try {
    const marker = path.win32.join(roots.programData, "Verax", "install.json");
    const parsed = JSON.parse(readFileSync(marker, "utf8")) as { codeDir?: unknown };
    if (typeof parsed.codeDir === "string" && parsed.codeDir.trim() !== "") dirs.push(path.win32.normalize(parsed.codeDir));
  } catch {
    // No marker. The registered Program Files root is still a code directory.
  }
  return { dirs, unverified: null };
}

type WindowsAccount = { kind: "named"; name: string } | { kind: "unknown" };

function windowsAccountLeaf(raw: string): string {
  const line = raw.split(/\r?\n/).map((item) => item.trim()).find((item) => item !== "") ?? "";
  return line.split(/[\\/]/).pop()?.toLowerCase() ?? "";
}

/**
 * Account name without starting a program. `whoami` runs only when that read throws.
 * A blank name is not an identity. A failed `whoami` is not an identity either.
 */
function windowsProcessAccount(exec: ToolExec, readUser: () => string): WindowsAccount {
  try {
    const name = windowsAccountLeaf(readUser());
    if (name !== "") return { kind: "named", name };
    return { kind: "unknown" };
  } catch {
    let ran: ExecResult;
    try {
      ran = exec(toolArgv("whoami", [], "win32"));
    } catch {
      return { kind: "unknown" };
    }
    if ((ran.status ?? 1) !== 0) return { kind: "unknown" };
    const name = windowsAccountLeaf(`${ran.stdout ?? ""}`);
    if (name === "") return { kind: "unknown" };
    return { kind: "named", name };
  }
}

/**
 * Layouts a developer runs that are not the installed service.
 * User-level npm is `%APPDATA%\npm\node_modules\@verax-ai\body`.
 * A project install is that package under a `\Users\<name>\` directory.
 */
function documentedDeveloperLayout(entry: string): boolean {
  const norm = path.win32.normalize(entry).replace(/[\\/]+$/, "").toLowerCase();
  const marker = "\\node_modules\\@verax-ai\\body";
  const at = norm.lastIndexOf(marker);
  if (at < 0) return false;
  const rest = norm.slice(at + marker.length);
  if (rest !== "" && !rest.startsWith("\\")) return false;
  const root = norm.slice(0, at);
  if (root.endsWith("\\appdata\\roaming\\npm")) return true;
  const parts = root.split("\\").filter((part) => part !== "");
  const usersAt = parts.findIndex((part) => part === "users");
  return usersAt >= 0 && parts.length >= usersAt + 3;
}

/**
 * Installed Windows service only. A user-level npm install, a project install,
 * a dev path, and a missing directory return null and do not read an ACL when
 * the account is not `verax-svc`, even when the machine-root query fails.
 * The account name is read inside the process. `whoami` runs only when that
 * read throws. It does not use the root query. When the roots cannot be read,
 * `verax-svc` refuses any tree outside the canonical Program Files install.
 * An unreadable name refuses those trees too, except the user-level npm prefix
 * and a project install under a user profile, which still start.
 * The check runs for an entry under a known code directory. A parent
 * `node_modules` that is a reparse point, is not empty, or is not
 * administrator-owned refuses start.
 */
export function installedServiceModuleRefusal(
  entry: string,
  platform: NodeJS.Platform,
  opts?: {
    exec?: ToolExec;
    /** Process user name. Default is `os.userInfo().username`. Throw to use `whoami`. */
    userName?: () => string;
    exists?: (dir: string) => boolean;
    sddl?: (dir: string) => SddlHit;
    reparse?: (dir: string) => boolean;
    empty?: (dir: string) => boolean;
    serviceCodeDirs?: readonly string[];
  },
): string | null {
  if (platform !== "win32") return null;
  const normalized = path.win32.normalize(entry);
  const root = installTreeRoot(normalized);
  if (root === null) return null;
  const exec = opts?.exec ?? defaultExec;
  const found = installedServiceCodeDirs(exec, opts?.serviceCodeDirs);
  const underKnown = found.dirs.some((dir) => isUnderOrEqual(normalized, dir, "win32"));
  if (!underKnown) {
    if (found.unverified !== null && opts?.serviceCodeDirs === undefined) {
      const account = windowsProcessAccount(exec, opts?.userName ?? (() => osUserInfo().username));
      const service = account.kind === "named" && account.name === VERAX_SVC;
      const unknownCustom = account.kind === "unknown" && !documentedDeveloperLayout(normalized);
      if (service || unknownCustom) {
        const detail = found.unverified.replace(/\s+/g, " ").trim().replace(/\.$/, "");
        return `${detail}; the service will not start`;
      }
    }
    return null;
  }
  const exists = opts?.exists ?? existsSync;
  const sddl = opts?.sddl ?? ((dir: string) => readSddlBatch(exec, [dir]).get(dir) ?? { status: 1, text: "" });
  const reparse = opts?.reparse ?? windowsReparsePoint;
  const empty = opts?.empty ?? directoryIsEmpty;
  for (const dir of parentModuleDirsOutside(root, "win32", exists)) {
    const hit = sddl(dir);
    const text = hit.status === 0 && hit.text.trim() !== "" ? hit.text : null;
    const reason = parentModuleAclRefusal(dir, text);
    if (reason) return `${reason}; the service will not start`;
    if (reparse(dir)) {
      return `refusing: parent module directory ${dir} is outside the install tree and is a reparse point; the service will not start`;
    }
    if (!empty(dir)) {
      return `refusing: parent module directory ${dir} is outside the install tree and is not empty; the service will not start`;
    }
  }
  return null;
}

/** `stat -c %U|%a|%n` line. Null when the line is not that shape. */
export function linuxStatOwnerMode(statLine: string): { owner: string; mode: number } | null {
  const text = statLine.trim();
  const first = text.indexOf("|");
  const second = first < 0 ? -1 : text.indexOf("|", first + 1);
  if (first < 0 || second < 0) return null;
  const raw = text.slice(first + 1, second);
  if (!/^[0-7]+$/.test(raw)) return null;
  return { owner: text.slice(0, first), mode: Number.parseInt(raw, 8) };
}

/** Pass when the code tree is owned by root and is not group- or other-writable. */
export function linuxCodeTreeRefusal(dir: string, statLine: string): string | null {
  const parsed = linuxStatOwnerMode(statLine);
  if (parsed && parsed.owner === "root" && (parsed.mode & 0o022) === 0) return null;
  return `refusing: ${dir} is not owned by root or is group- or other-writable after install`;
}

function linuxCodeTreeFind(argv: readonly string[], codeDir: string): boolean {
  return systemToolName(argv[0] ?? "") === "find"
    && argv.includes(codeDir)
    && argv.includes("/022")
    && argv.includes("-print")
    && argv.includes("-quit");
}

const PARENT_MODULE_CREATED = "VERAX_PARENT_MODULE_CREATED:";
const PARENT_MODULE_EXISTED = "VERAX_PARENT_MODULE_EXISTED:";

export function windowsPowerShellArgv(body: string): string[] {
  return toolArgv("powershell", [
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    powerShellScript(body),
  ], "win32");
}

/**
 * Prepare a sibling with a protected DACL, then move it into place without replacement.
 * Directory.CreateDirectory on the final path cannot distinguish success from an existing folder.
 */
function parentModuleCreateBody(dirs: readonly string[], sid: string): string {
  const list = dirs.map((dir) => psQuoted(dir)).join(", ");
  const sidLiteral = psQuoted(sid);
  return [
    psModuleImports(["Microsoft.PowerShell.Utility"]),
    `$sid = ${sidLiteral}`,
    "$sec = New-Object System.Security.AccessControl.DirectorySecurity",
    "$sec.SetAccessRuleProtection($true, $false)",
    "$admin = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'",
    "$system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'",
    "$svc = New-Object System.Security.Principal.SecurityIdentifier $sid",
    "$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'",
    "$prop = [System.Security.AccessControl.PropagationFlags]::None",
    "$allow = [System.Security.AccessControl.AccessControlType]::Allow",
    "$full = [System.Security.AccessControl.FileSystemRights]::FullControl",
    "$rx = [System.Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize'",
    "$sec.SetOwner($admin)",
    "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admin, $full, $inherit, $prop, $allow)))",
    "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, $full, $inherit, $prop, $allow)))",
    "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svc, $rx, $inherit, $prop, $allow)))",
    `foreach ($p in @(${list})) {`,
    "if ([IO.Directory]::Exists($p) -or [IO.File]::Exists($p)) {",
    `[Console]::Out.WriteLine(('${PARENT_MODULE_EXISTED}' + $p))`,
    "continue",
    "}",
    "$staged = $p + '.verax-' + [Guid]::NewGuid().ToString('N')",
    "[void][IO.Directory]::CreateDirectory($staged, $sec)",
    "try {",
    "[IO.Directory]::Move($staged, $p)",
    "$staged = $null",
    "} catch {",
    "if (-not ([IO.Directory]::Exists($p) -or [IO.File]::Exists($p))) { throw }",
    "} finally {",
    "if ($null -ne $staged) { [IO.Directory]::Delete($staged, $false) }",
    "}",
    "if ($null -eq $staged) {",
    `[Console]::Out.WriteLine(('${PARENT_MODULE_CREATED}' + $p))`,
    "} else {",
    `[Console]::Out.WriteLine(('${PARENT_MODULE_EXISTED}' + $p))`,
    "}",
    "}",
  ].join("\n");
}

/** Reparse point or a file inside the folder. Both refuse; the folder is not deleted here. */
function parentModuleConfirmBody(dirs: readonly string[]): string {
  const list = dirs.map((dir) => psQuoted(dir)).join(", ");
  return [
    `foreach ($p in @(${list})) {`,
    "$attr = [IO.File]::GetAttributes($p)",
    "if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw ('refusing: parent module directory ' + $p + ' is outside the install tree and is a reparse point') }",
    "if ([IO.Directory]::GetFileSystemEntries($p).Length -ne 0) { throw ('refusing: parent module directory ' + $p + ' is outside the install tree and is not empty') }",
    "}",
  ].join("\n");
}

function createdParentModules(stdout: string, planned: readonly string[]): string[] {
  const wanted = new Set(planned.map((dir) => dir.toLowerCase()));
  const out: string[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.startsWith(PARENT_MODULE_CREATED)) continue;
    const dir = line.slice(PARENT_MODULE_CREATED.length);
    if (wanted.has(dir.toLowerCase())) out.push(dir);
  }
  return out;
}

function removeCreatedParentModules(dirs: readonly string[]): void {
  for (const dir of dirs) discardCreatedParentModule(dir);
}

/** Remove a directory this run created only while it is empty. */
function discardCreatedParentModule(dir: string): void {
  try {
    if (lstatSync(dir).isDirectory()) rmdirSync(dir);
  } catch {
    // The refusal already names the directory.
  }
}

/**
 * Give every parent `node_modules` to Administrators and grant the service read-execute,
 * whether the folder already existed or this run creates it. Every folder this run did
 * not create must pass the shape and ACL checks before any ACL write. Read back the ACL
 * and confirm every folder's shape afterwards.
 */
function applyParentModuleLocks(
  paths: readonly string[],
  call: ToolExec,
  sid: string,
): { error: string } | { ok: true; created: string[] } {
  if (paths.length === 0) return { ok: true, created: [] };
  if (sid === "") return { error: "verax-svc has no SID\n" };
  const ran = call(windowsPowerShellArgv(parentModuleCreateBody(paths, sid)));
  const created = createdParentModules(ran.stdout ?? "", paths);
  const fail = (error: string): { error: string } => {
    removeCreatedParentModules(created);
    return { error };
  };
  if (parentModuleScriptFailed(ran)) {
    return fail(parentModuleScriptError(ran));
  }
  const createdKeys = new Set(created.map((dir) => dir.toLowerCase()));
  const existing = paths.filter((dir) => !createdKeys.has(dir.toLowerCase()));
  if (existing.length > 0) {
    const pre = call(windowsPowerShellArgv(parentModuleConfirmBody(existing)));
    if (parentModuleScriptFailed(pre)) return fail(parentModuleScriptError(pre));
    for (const dir of existing) {
      const reason = parentModuleSddlRefusal(dir, call);
      if (reason) return fail(`${reason}\n`);
    }
  }
  for (const dir of paths) {
    const owner = call(toolArgv("icacls", [dir, "/setowner", ADMINISTRATORS_SID], "win32"));
    const grant = call(toolArgv("icacls", windowsDirGrantArgs(dir, `*${sid}`, "RX"), "win32"));
    if ((owner.status ?? 1) !== 0 || (grant.status ?? 1) !== 0) {
      const detail = (owner.stderr || owner.stdout || grant.stderr || grant.stdout || "icacls failed").trim();
      return fail(`icacls failed: ${detail}\n`);
    }
    const reason = parentModuleSddlRefusal(dir, call);
    if (reason) return fail(`${reason}\n`);
  }
  const post = call(windowsPowerShellArgv(parentModuleConfirmBody(paths)));
  if (parentModuleScriptFailed(post)) return fail(parentModuleScriptError(post));
  return { ok: true, created };
}

/** Read the SDDL and judge it before `/setowner`, so a standard user's folder is not taken. */
function parentModuleSddlRefusal(dir: string, call: ToolExec): string | null {
  const read = call(windowsSddlArgv(dir));
  const blob = `${read.stdout ?? ""}\n${read.stderr ?? ""}`;
  const text = (read.status ?? 1) === 0 && blob.trim() !== "" ? blob : null;
  return parentModuleAclRefusal(dir, text);
}

function parentModuleScriptFailed(ran: ExecResult): boolean {
  return (ran.status ?? 1) !== 0 || stderrHasErrorMark(ran.stderr ?? "");
}

function parentModuleScriptError(ran: ExecResult): string {
  const detail = (ran.stderr || ran.stdout || "parent module directory was not confirmed").trim();
  return detail.endsWith("\n") ? detail : `${detail}\n`;
}

/**
 * Another user can rename or replace this entry.
 * An ancestor with the sticky bit is kept: only its owner can rename a child (mode 1777, the way `/tmp` works).
 * The entry itself stays refused when it is group- or other-writable, sticky bit or not.
 * A symbolic link is refused either way.
 */
export function posixOthersCanReplace(st: { uid: number; mode: number; symlink?: boolean }, ancestor: boolean): boolean {
  if (st.symlink) return true;
  if (st.uid !== 0) return true;
  if ((st.mode & 0o022) === 0) return false;
  return !(ancestor && (st.mode & 0o1000) !== 0);
}

/** macOS ACL rights that let someone replace or rewrite an entry. Deny entries are not rights. */
const DARWIN_ACL_WRITE = new Set([
  "write",
  "append",
  "add_file",
  "add_subdirectory",
  "delete",
  "delete_child",
  "writeattr",
  "writeextattr",
  "writesecurity",
  "chown",
]);

/**
 * Text for a POSIX ACL refusal, or null when the extended ACL adds no writer.
 * `"unreadable"` is fail-closed: Linux showed `+` and `getfacl` did not return the entries.
 * The phrase is what the operator sees: install acl or remove the ACL.
 */
export function posixAclWriterDetail(found: readonly string[] | "unreadable" | undefined): string | null {
  if (found === undefined) return null;
  if (found === "unreadable") return "install acl or remove the ACL";
  if (found.length === 0) return null;
  return found.join(", ");
}

function aclMap(paths: readonly string[], value: string[] | "unreadable"): Map<string, string[] | "unreadable"> {
  const map = new Map<string, string[] | "unreadable">();
  for (const file of paths) map.set(file, value);
  return map;
}

/** Longest requested path that is the final field of an `ls` line. */
function pathOnLsLine(line: string, paths: readonly string[]): string | null {
  let best: string | null = null;
  for (const file of paths) {
    if (file.length === 0 || !line.endsWith(file)) continue;
    const at = line.length - file.length;
    if (at > 0 && line[at - 1] !== " ") continue;
    if (!best || file.length > best.length) best = file;
  }
  return best;
}

function darwinAclSkipped(principal: string, owner: string): boolean {
  const colon = principal.indexOf(":");
  const tag = colon < 0 ? principal : principal.slice(0, colon);
  const name = colon < 0 ? "" : principal.slice(colon + 1);
  if (tag === "owner") return true;
  if (tag === "user" && (name === "root" || (owner !== "" && name === owner))) return true;
  if (tag === "group" && name === "admin") return true;
  return false;
}

function darwinRightsAllowWrite(rights: string): boolean {
  for (const token of rights.split(/[,\s]+/)) {
    if (DARWIN_ACL_WRITE.has(token)) return true;
  }
  return false;
}

/** One `ls -lde` listing. A failed process is unreadable. A clean listing with no allow-write is empty. */
function parseDarwinAcl(stdout: string, paths: readonly string[]): Map<string, string[] | "unreadable"> {
  const map = new Map<string, string[] | "unreadable">();
  const owners = new Map<string, string>();
  for (const file of paths) map.set(file, []);
  let current: string | null = null;
  for (const raw of stdout.split(/\r?\n/)) {
    const ace = /^\s*\d+:\s+(\S+)\s+(?:inherited\s+)?(allow|deny)\s+(\S.*)$/.exec(raw);
    if (ace) {
      if (!current || ace[2] !== "allow") continue;
      const list = map.get(current);
      if (!list || list === "unreadable") continue;
      if (darwinAclSkipped(ace[1]!, owners.get(current) ?? "")) continue;
      if (!darwinRightsAllowWrite(ace[3]!)) continue;
      if (!list.includes(ace[1]!)) list.push(ace[1]!);
      continue;
    }
    // A listing starts with the mode. ACE lines are indented, so they do not.
    if (!/^[bcdlps-][r-][w-][sStTx-][r-][w-][sStTx-][r-][w-][tTx-][@+]?[\s]/.test(raw)) continue;
    const hit = pathOnLsLine(raw.trimEnd(), paths);
    if (!hit) continue;
    current = hit;
    const fields = raw.trim().split(/\s+/);
    owners.set(hit, fields[2] ?? "");
    if (!map.has(hit)) map.set(hit, []);
  }
  return map;
}

function writersInGetfaclBlock(block: string): string[] {
  let mask: string | null = null;
  const named: { who: string; perm: string }[] = [];
  for (const raw of block.split(/\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith("default:")) continue;
    const maskLine = /^mask::([r-][w-][x-])/.exec(line);
    if (maskLine) {
      mask = maskLine[1] ?? null;
      continue;
    }
    const entry = /^(user|group):([^:]+):([r-][w-][x-])/.exec(line);
    if (!entry) continue;
    named.push({ who: `${entry[1]}:${entry[2]}`, perm: entry[3] ?? "" });
  }
  const writers: string[] = [];
  for (const entry of named) {
    if (entry.perm[1] !== "w") continue;
    if (mask !== null && mask[1] !== "w") continue;
    writers.push(entry.who);
  }
  return writers;
}

/** `getfacl -cp` blocks, in argument order, or `# file:` groups when a header is still present. */
function parseGetfacl(stdout: string, paths: readonly string[]): Map<string, string[] | "unreadable"> {
  const text = stdout.replace(/\r\n/g, "\n");
  if (/^# file:/m.test(text)) {
    const map = new Map<string, string[] | "unreadable">();
    for (const part of text.split(/^# file:\s*/m).slice(1)) {
      const nl = part.indexOf("\n");
      const header = (nl < 0 ? part : part.slice(0, nl)).trim();
      const body = nl < 0 ? "" : part.slice(nl + 1);
      const file = paths.find((candidate) => candidate === header) ?? pathOnLsLine(header, paths);
      if (!file) continue;
      map.set(file, writersInGetfaclBlock(body));
    }
    for (const file of paths) if (!map.has(file)) map.set(file, "unreadable");
    return map;
  }
  const blocks = text.split(/\n[ \t]*\n/).map((block) => block.trim()).filter((block) => block !== "");
  if (blocks.length !== paths.length) return aclMap(paths, "unreadable");
  const map = new Map<string, string[] | "unreadable">();
  for (let i = 0; i < paths.length; i += 1) map.set(paths[i]!, writersInGetfaclBlock(blocks[i]!));
  return map;
}

function linuxPlusPaths(stdout: string, paths: readonly string[]): string[] {
  const plus: string[] = [];
  const seen = new Set<string>();
  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "") continue;
    const mode = line.split(/\s+/)[0] ?? "";
    if (!/^[bcdlps-]/.test(mode)) continue;
    const hit = pathOnLsLine(line, paths);
    if (!hit || seen.has(hit)) continue;
    seen.add(hit);
    if (mode.endsWith("+") || mode.includes("+")) plus.push(hit);
  }
  return plus;
}

/**
 * Extended ACL writers for every path, from one `ls` (and on Linux one `getfacl` for the `+` paths).
 * macOS: `allow` entries with a write right, except the file owner, `user:root`, and `group:admin`.
 * `deny` is ignored. `inherited` still counts.
 * Linux: a named `user:` or `group:` with `w` that the `mask` also allows.
 * `getfacl` missing while `ls` shows `+` is `"unreadable"` (fail closed).
 * A non-zero `ls` is `"unreadable"` too: the `+` could not be seen.
 * Exit 0 with no `+` is an empty list.
 */
export function posixAclWriters(
  paths: readonly string[],
  platform: NodeJS.Platform,
  exec: ToolExec,
): Map<string, string[] | "unreadable"> {
  const wanted = uniquePaths(paths);
  if (wanted.length === 0) return new Map();
  if (platform !== "darwin" && platform !== "linux") return aclMap(wanted, []);
  if (platform === "darwin") {
    let argv: string[];
    try {
      argv = toolArgv("ls", ["-lde", "--", ...wanted], "darwin");
    } catch {
      return aclMap(wanted, "unreadable");
    }
    const ran = exec(argv);
    if ((ran.status ?? 1) !== 0) return aclMap(wanted, "unreadable");
    return parseDarwinAcl(ran.stdout ?? "", wanted);
  }
  let lsArgv: string[];
  try {
    lsArgv = toolArgv("ls", ["-ld", "--", ...wanted], "linux");
  } catch {
    return aclMap(wanted, "unreadable");
  }
  const listed = exec(lsArgv);
  if ((listed.status ?? 1) !== 0) return aclMap(wanted, "unreadable");
  const plus = linuxPlusPaths(listed.stdout ?? "", wanted);
  const map = aclMap(wanted, []);
  if (plus.length === 0) return map;
  let getfaclArgv: string[];
  try {
    getfaclArgv = toolArgv("getfacl", ["-cp", "--", ...plus], "linux");
  } catch {
    for (const file of plus) map.set(file, "unreadable");
    return map;
  }
  const read = exec(getfaclArgv);
  if ((read.status ?? 1) !== 0) {
    for (const file of plus) map.set(file, "unreadable");
    return map;
  }
  const parsed = parseGetfacl(read.stdout ?? "", plus);
  for (const file of plus) map.set(file, parsed.get(file) ?? "unreadable");
  return map;
}

/**
 * POSIX half of the elevated code check. `read` supplies uid and mode so a test does not lstat the machine.
 * `acls` is the one `posixAclWriters` map for this trust list. When mode says the entry is safe, a writer
 * or `"unreadable"` is still a refusal. Omit `acls` only when the caller is injecting modes and not ACLs.
 */
export function posixCodeDirectoryDetail(
  dir: string,
  platform: InstallPlatform,
  read: (file: string) => { uid: number; mode: number; symlink?: boolean } | null,
  acls?: ReadonlyMap<string, string[] | "unreadable">,
): string | false {
  for (const file of trustTargets(dir, platform)) {
    const st = read(file.path);
    if (st !== null && !posixOthersCanReplace({ uid: st.uid, mode: st.mode, symlink: st.symlink === true }, file.ancestor)) {
      if (acls) {
        const found = acls.has(file.path) ? acls.get(file.path) : "unreadable";
        const detail = posixAclWriterDetail(found);
        if (detail) {
          return found === "unreadable"
            ? `${file.path} ACL could not be read (${detail})`
            : `${file.path} ACL ${detail}`;
        }
      }
      continue;
    }
    if (st === null) return `${file.path} could not be read`;
    if (st.symlink) return `${file.path} is a symbolic link`;
    return `${file.path} owner uid ${st.uid}, mode ${(st.mode & 0o7777).toString(8)}`;
  }
  return false;
}

function linuxNodeUntrusted(modes: { uid: number; mode: number }[]): boolean {
  return modes.some((st) => st.uid !== 0 || (st.mode & 0o022) !== 0);
}

function setOwner(dir: string): PlanOp {
  return { op: "argv", argv: toolArgv("icacls", [dir, "/setowner", ADMINISTRATORS_SID, "/T", "/C"], "win32") };
}

/**
 * Directory grant only. `(OI)(CI)` on a directory propagates to children.
 * Never combine this with `/T`: `/inheritance:r /T` strips every child, and `(OI)(CI)`
 * does not apply to a file, so each file is left with an empty DACL.
 * `principal` is `verax-svc` in the plan; execute rewrites it to `*S-1-...`.
 */
export function windowsDirGrantArgs(dir: string, principal: string, rights: "F" | "RX"): string[] {
  return [
    dir,
    "/inheritance:r",
    "/grant:r",
    `${principal}:(OI)(CI)${rights}`,
    "/grant:r",
    `${ADMINISTRATORS_SID}:(OI)(CI)F`,
    "/grant:r",
    `${SYSTEM_SID}:(OI)(CI)F`,
  ];
}

/** Children inherit the directory DACL. `/reset` carries no `(OI)` or `(CI)` grant. */
export function windowsResetInheritArgs(dir: string): string[] {
  return [`${dir}\\*`, "/reset", "/T", "/C"];
}

function grantService(dir: string, rights: "F" | "RX"): PlanOp {
  return { op: "argv", argv: toolArgv("icacls", windowsDirGrantArgs(dir, VERAX_SVC, rights), "win32") };
}

/** Takes every entry off a directory that was there before: `/grant:r` leaves the one of an account that is gone. */
function resetDir(dir: string): PlanOp {
  return { op: "argv", argv: toolArgv("icacls", [dir, "/reset"], "win32") };
}

function resetInherit(dir: string): PlanOp {
  return { op: "argv", argv: toolArgv("icacls", windowsResetInheritArgs(dir), "win32") };
}

/** A file ACE has no `(OI)` or `(CI)`. Those flags are only legal on a directory. */
function adminOnlyDirGrant(dir: string): PlanOp {
  return {
    op: "argv",
    argv: toolArgv("icacls", [
      dir,
      "/inheritance:r",
      "/grant:r",
      `${ADMINISTRATORS_SID}:(OI)(CI)F`,
      "/grant:r",
      `${SYSTEM_SID}:(OI)(CI)F`,
    ], "win32"),
  };
}

function tokenUserDirGrant(dir: string, principal: string): PlanOp {
  return {
    op: "argv",
    argv: toolArgv("icacls", [
      dir,
      "/inheritance:r",
      "/grant:r",
      `${principal}:(OI)(CI)RX`,
      "/grant:r",
      `${ADMINISTRATORS_SID}:(OI)(CI)F`,
      "/grant:r",
      `${SYSTEM_SID}:(OI)(CI)F`,
    ], "win32"),
  };
}

function grantFile(file: string, principal: string, rights: "F" | "R"): PlanOp {
  const ace = rights === "R" ? `${principal}:(R)` : `${principal}:${rights}`;
  return {
    op: "argv",
    argv: toolArgv("icacls", [
      file,
      "/inheritance:r",
      "/grant:r",
      ace,
      "/grant:r",
      `${ADMINISTRATORS_SID}:F`,
      "/grant:r",
      `${SYSTEM_SID}:F`,
    ], "win32"),
  };
}

/** 32 characters drawn from 32 random bytes. Mixed case and a digit, no shell metacharacters. */
export function windowsServicePassword(): string {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digit = "23456789";
  const all = lower + upper + digit;
  const bytes = randomBytes(32);
  return [...bytes]
    .map((b, i) => {
      if (i === 0) return upper[b % upper.length]!;
      if (i === 1) return lower[b % lower.length]!;
      if (i === 2) return digit[b % digit.length]!;
      return all[b % all.length]!;
    })
    .join("");
}

/** Script text has no secret. The password is the first stdin line, read by the script. */
function powershellStdin(body: string, password: string, tempDir: string): Extract<PlanOp, { op: "argv" }> {
  return {
    op: "argv",
    argv: windowsPowerShellArgv(body),
    stdin: `${password}\n`,
    env: systemToolEnv("win32", tempDir),
  };
}

/**
 * One PowerShell snippet for the install script and the win32 test.
 * Normalises holder tokens to sorted unique strings and compares with
 * Compare-Object. Functions emit strings; they do not return collections,
 * so a one-item result is not unrolled into a bare string.
 * `$prev`, `$want`, and `$got` are the raw token lists. Sets `$prevSet`,
 * `$wantSet`, and `$gotSet`. A mismatch prints previous/expected/after/added/missing
 * and throws; added/missing are also printed when the sets match.
 */
export const LOGON_HOLDER_COMPARE = [
  "function Normalize-LogonHolders([string]$csv) { foreach ($raw in ($csv -split ',')) { $n = $raw.Trim(); if ($n.Length -eq 0) { continue }; if ($n.StartsWith('*')) { $n = $n.Substring(1).Trim() }; if ($n.Length -eq 0) { continue }; if ($n -notmatch '^(?i)S-1-') { try { $n = (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $n.ToUpperInvariant() } }",
  "$prevSet = [string[]]@((Normalize-LogonHolders (($prev -join ','))) | Sort-Object -Unique)",
  "$wantSet = [string[]]@((Normalize-LogonHolders (($want -join ','))) | Sort-Object -Unique)",
  "$gotSet = [string[]]@((Normalize-LogonHolders (($got -join ','))) | Sort-Object -Unique)",
  "$added = [string[]]@(); $missing = [string[]]@(); $holderEqual = $false",
  "if ($wantSet.Count -gt 0 -and $gotSet.Count -gt 0) { $cmp = @(Compare-Object -ReferenceObject $wantSet -DifferenceObject $gotSet -SyncWindow 0); $holderEqual = $cmp.Count -eq 0; $added = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject }); $missing = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject }) } elseif ($wantSet.Count -eq 0 -and $gotSet.Count -eq 0) { $holderEqual = $true } else { if ($gotSet.Count -gt 0) { $added = $gotSet }; if ($wantSet.Count -gt 0) { $missing = $wantSet } }",
  "[Console]::Error.WriteLine(('added: ' + ($added -join ','))); [Console]::Error.WriteLine(('missing: ' + ($missing -join ',')))",
  "if (-not $holderEqual) { [Console]::Error.WriteLine(('previous: ' + ($prevSet -join ','))); [Console]::Error.WriteLine(('expected: ' + ($wantSet -join ','))); [Console]::Error.WriteLine(('after: ' + ($gotSet -join ','))); throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }",
].join("; ");

/**
 * Secedit holder list as a set of upper-case SIDs.
 * Split on commas, trim, drop one leading `*`, map a name through `nameToSid`,
 * keep an unmapped name upper-cased, de-duplicate. A token that already matches
 * `S-1-` is a SID and is not looked up. The install script's
 * `Normalize-LogonHolders` is this function with NTAccount.Translate as the map.
 */
export function normalizeLogonHolders(csv: string, nameToSid: Readonly<Record<string, string>>): string[] {
  const lookup = new Map<string, string>();
  for (const [name, sid] of Object.entries(nameToSid)) lookup.set(name.toUpperCase(), sid);
  const set = new Set<string>();
  for (const raw of csv.split(",")) {
    let n = raw.trim();
    if (n.length === 0) continue;
    if (n.startsWith("*")) n = n.slice(1).trim();
    if (n.length === 0) continue;
    if (!/^S-1-/i.test(n)) {
      const sid = lookup.get(n.toUpperCase());
      if (sid !== undefined) n = sid;
    }
    set.add(n.toUpperCase());
  }
  return [...set].sort();
}

/** Five stderr lines for a holder-set mismatch. `added` is after − expected. */
export function logonHolderMismatchLines(
  previous: readonly string[],
  expected: readonly string[],
  after: readonly string[],
): string[] {
  const expectedSet = new Set(expected);
  const afterSet = new Set(after);
  const added = after.filter((sid) => !expectedSet.has(sid));
  const missing = expected.filter((sid) => !afterSet.has(sid));
  return [
    `previous: ${previous.join(",")}`,
    `expected: ${expected.join(",")}`,
    `after: ${after.join(",")}`,
    `added: ${added.join(",")}`,
    `missing: ${missing.join(",")}`,
  ];
}

/** Terminating errors exit 1. The catch prints FullyQualifiedErrorId, where 0x800700b7 appears; Exception.HResult does not. No braces inside the catch. Native calls still need an explicit `$LASTEXITCODE` check. */
export function powerShellScript(body: string): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    "Set-StrictMode -Version 3",
    `try { ${body} } catch { [Console]::Error.WriteLine("${PS_ERROR_MARK} $($_.Exception.Message)"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }`,
  ].join("; ");
}

function psNative(command: string, tool: string): string {
  return `${command}; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine("${PS_ERROR_MARK} ${tool} exited $LASTEXITCODE"); exit $LASTEXITCODE }`;
}

function windowsAccountBody(create: boolean, tempDir: string): string {
  const user = create
    ? "$sid = (New-LocalUser -Name 'verax-svc' -Password $sec -Disabled -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'Verax body service account').SID.Value"
    : "Set-LocalUser -Name 'verax-svc' -Password $sec -Description 'Verax body service account'; $sid = (Get-LocalUser -Name 'verax-svc').SID.Value";
  const cfg = psQuoted(path.win32.join(tempDir, "verax-rights.cfg"));
  const db = psQuoted(path.win32.join(tempDir, "verax-rights.sdb"));
  const after = psQuoted(path.win32.join(tempDir, "verax-rights-after.cfg"));
  return [
    psModuleImports([
      "Microsoft.PowerShell.Security",
      "Microsoft.PowerShell.LocalAccounts",
      "Microsoft.PowerShell.Management",
      "Microsoft.PowerShell.Utility",
    ]),
    "$plain = [Console]::In.ReadLine()",
    "if ([string]::IsNullOrEmpty($plain)) { exit 1 }",
    "$sec = ConvertTo-SecureString -String $plain -AsPlainText -Force",
    "$secedit = Join-Path $env:SystemRoot 'System32\\secedit.exe'",
    `$cfg = ${cfg}`,
    `$db = ${db}`,
    `$after = ${after}`,
    psNative("& $secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null", "secedit"),
    "$raw = [IO.File]::ReadAllText($cfg)",
    "$flat = [regex]::Replace($raw, '\\\\[ \\t]*\\r?\\n', '')",
    "$prev = @()",
    "if ($flat -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $prev = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }",
    // secedit drops a holder it cannot resolve from the right it is applying, and some Windows
    // display languages export names they cannot read back. Refuse before the account, its
    // password or any right has changed: the scheduled task still holds the old password here.
    "foreach ($h in $prev) { $n = $h.TrimStart('*').Trim(); if ($n -notmatch '^(?i)S-1-') { try { [void](New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { throw ('SeBatchLogonRight holder ' + $n + ' cannot be resolved; nothing was changed') } } }",
    user,
    "[Console]::Out.WriteLine(('VERAX_SVC_SID:' + $sid))",
    "Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue",
    "$star = '*' + $sid",
    "$want = [System.Collections.Generic.List[string]]::new()",
    "foreach ($h in $prev) { $want.Add($h) }",
    "if (-not ($want -contains $star)) { $want.Add($star) }",
    "$line = 'SeBatchLogonRight = ' + ($want -join ',')",
    // The template names this right alone, so secedit cannot change any other right.
    "$edited = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', '[Privilege Rights]', $line, '') -join \"`r`n\"",
    "[IO.File]::WriteAllText($cfg, $edited, [Text.Encoding]::Unicode)",
    psNative("& $secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null", "secedit"),
    psNative("& $secedit /export /cfg $after /areas USER_RIGHTS | Out-Null", "secedit"),
    "$gotText = [regex]::Replace([IO.File]::ReadAllText($after), '\\\\[ \\t]*\\r?\\n', '')",
    "$got = @()",
    "if ($gotText -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $got = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }",
    LOGON_HOLDER_COMPARE,
    "$beforeOther = @([regex]::Matches($flat, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object)",
    "$afterOther = @([regex]::Matches($gotText, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object)",
    "if ($beforeOther.Count -ne $afterOther.Count) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }",
    "for ($i = 0; $i -lt $beforeOther.Count; $i++) { if ($beforeOther[$i] -ne $afterOther[$i]) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' } }",
    "[Console]::Out.WriteLine(('SeBatchLogonRight: ' + $gotSet.Count + ' holders, service account added'))",
    "Remove-Item $cfg,$db,$after -ErrorAction SilentlyContinue",
  ].join("; ");
}

function windowsAccountOps(password: string, create: boolean, tempDir: string): PlanOp[] {
  return [powershellStdin(windowsAccountBody(create, tempDir), password, tempDir)];
}

function windowsTaskRegisterBody(nodeBin: string, cliBin: string, envFile: string, logFile: string): string {
  const argument = `"${cliBin}" serve --env-file "${envFile}" --log-file "${logFile}" --clear-stale-lock`;
  const register =
    "Register-ScheduledTask -TaskName 'Verax Body' -Action $action -Trigger @($trigger, $watch) -User $sid -Password $plain -RunLevel Limited -Settings $settings";
  return [
    psModuleImports([
      "ScheduledTasks",
      "Microsoft.PowerShell.Utility",
      "Microsoft.PowerShell.LocalAccounts",
    ]),
    "$plain = [Console]::In.ReadLine()",
    "if ([string]::IsNullOrEmpty($plain)) { exit 1 }",
    `$action = New-ScheduledTaskAction -Execute ${psQuoted(nodeBin)} -Argument ${psQuoted(argument)}`,
    "$trigger = New-ScheduledTaskTrigger -AtStartup",
    // -RestartCount does not cover a running process that dies. A start while one runs is ignored.
    "$watch = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)",
    // Without these the task is stopped after three days and on battery, and does not start on battery.
    "$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries",
    "$sid = (Get-LocalUser -Name 'verax-svc').SID.Value",
    register,
  ].join("; ");
}

function windowsTaskRegisterOp(password: string, nodeBin: string, cliBin: string, envFile: string, logFile: string, tempDir: string): PlanOp {
  return { ...powershellStdin(windowsTaskRegisterBody(nodeBin, cliBin, envFile, logFile), password, tempDir), registersTask: true };
}

const WINDOWS_TASK_START = `${psModuleImports(["ScheduledTasks"])}; Start-ScheduledTask -TaskName 'Verax Body'`;

/** Module import lines, then `command` unchanged. */
function psPrefixed(modules: readonly PsModule[], command: string): string {
  return `${psModuleImports(modules)}\n${command}`;
}

function aclOwnerCommand(dir: string): string {
  return psPrefixed(["Microsoft.PowerShell.Security"], `(Get-Acl -LiteralPath ${psQuoted(dir)}).Owner`);
}

function directoryOwnerSidCommand(dir: string): string {
  return psPrefixed(
    ["Microsoft.PowerShell.Security"],
    `(Get-Acl -LiteralPath ${psQuoted(dir)}).GetOwner([System.Security.Principal.SecurityIdentifier]).Value`,
  );
}

/**
 * Prints `present`; `stopped` when it is disabled and no instance of it runs; and `missing` only for ERROR_FILE_NOT_FOUND
 * (0x80070002). Access denied is 0x80070005 and stays an error.
 */
const WINDOWS_TASK_LOOKUP_COMMAND = psPrefixed(
  ["Microsoft.PowerShell.Utility"],
  `$c = New-Object -ComObject Schedule.Service; $c.Connect(); try { $t = $c.GetFolder('\\').GetTask('${TASK_NAME}'); if ($t.Enabled -or $t.GetInstances(0).Count -gt 0) { [Console]::Out.Write('present') } else { [Console]::Out.Write('stopped') } } catch { if ($_.Exception.HResult -eq -2147024894) { [Console]::Out.Write('missing') } else { throw } }`,
);

const WINDOWS_SERVICE_SID_COMMAND = psPrefixed(
  ["Microsoft.PowerShell.LocalAccounts"],
  "(Get-LocalUser -Name 'verax-svc').SID.Value",
);

/** As the one above, but an account that is not there is an answer and not a failure. */
const WINDOWS_SERVICE_SID_OR_NONE_COMMAND = psPrefixed(
  ["Microsoft.PowerShell.LocalAccounts"],
  "$ErrorActionPreference = 'Stop'; $sid = 'none'; foreach ($user in Get-LocalUser) { if ($user.Name -eq 'verax-svc') { $sid = $user.SID.Value } }; $sid",
);

function profileImagePathCommand(sid: string): string {
  return psPrefixed(
    ["Microsoft.PowerShell.Management"],
    `(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\${sid}').ProfileImagePath`,
  );
}

export type WindowsPowerShellScript = { id: string; script: string };

/**
 * Every PowerShell -Command install.ts runs, with sample paths.
 * Call sites: windowsSddlArgv, windowsSddlBatchArgv,
 * windowsPowerShellArgv (accounts, task registration and start, parent module create and confirm), ownerModeLine,
 * the service SID lookup in execute, directoryOwnerSid, the ProfileImagePath lookup,
 * and windowsServiceSid. desktop.ts local account SIDs are a separate command.
 */
export function windowsPowerShellScripts(): WindowsPowerShellScript[] {
  const temp = "C:\\ProgramData\\Verax\\install-tmp";
  return [
    { id: "sddl", script: windowsSddlArgv("C:\\ProgramData\\Verax").at(-1) ?? "" },
    { id: "sddl-batch", script: windowsSddlBatchArgv(["C:\\ProgramData\\Verax"]).at(-1) ?? "" },
    { id: "acl-owner", script: aclOwnerCommand("C:\\ProgramData\\Verax") },
    { id: "directory-owner-sid", script: directoryOwnerSidCommand("C:\\ProgramData\\Verax") },
    { id: "file-owner", script: fileOwnerSidCommand("C:\\ProgramData\\Verax\\state\\keys\\record.private.pem") },
    { id: "service-sid", script: WINDOWS_SERVICE_SID_COMMAND },
    { id: "service-sid-or-none", script: WINDOWS_SERVICE_SID_OR_NONE_COMMAND },
    { id: "task-lookup", script: WINDOWS_TASK_LOOKUP_COMMAND },
    { id: "profile-image-path", script: profileImagePathCommand("S-1-5-21-1001") },
    { id: "account-create", script: powerShellScript(windowsAccountBody(true, temp)) },
    { id: "account-update", script: powerShellScript(windowsAccountBody(false, temp)) },
    {
      id: "scheduled-task",
      script: powerShellScript(windowsTaskRegisterBody(
        "C:\\Program Files\\nodejs\\node.exe",
        "C:\\Program Files\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js",
        "C:\\ProgramData\\Verax\\state\\body.env",
        "C:\\ProgramData\\Verax\\state\\body.log",
      )),
    },
    {
      id: "scheduled-task-owned",
      script: powerShellScript(windowsTaskRegisterBody(
        "C:\\Program Files\\nodejs\\node.exe",
        "C:\\Program Files\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js",
        "C:\\ProgramData\\Verax\\state\\body.env",
        "C:\\ProgramData\\Verax\\state\\body.log",
      )),
    },
    { id: "scheduled-task-start", script: powerShellScript(WINDOWS_TASK_START) },
    {
      id: "parent-module-lock",
      script: powerShellScript(parentModuleCreateBody([
        "C:\\node_modules",
        "C:\\Program Files\\node_modules",
      ], "S-1-5-21-1")),
    },
    {
      id: "parent-module-confirm",
      script: powerShellScript(parentModuleConfirmBody([
        "C:\\node_modules",
        "C:\\Program Files\\node_modules",
      ])),
    },
    { id: "stop-question", script: powerShellScript(stopQuestionBody()) },
    { id: "stop-record-remove", script: powerShellScript(stopRecordRemoveBody()) },
    { id: "account-off", script: powerShellScript(accountOffBody()) },
    { id: "account-off-new", script: powerShellScript(accountOffNewBody()) },
    { id: "stop-record-write", script: powerShellScript(stopRecordWriteBody({ sid: "S-1-5-21-1001" })) },
    { id: "account-enable", script: powerShellScript(accountEnableBody()) },
  ];
}

function xmlEscape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}
const xmlPlain = (value: string): string => value.replaceAll("&gt;", ">").replaceAll("&lt;", "<").replaceAll("&amp;", "&");

function plistText(nodeBin: string, cliBin: string, envFile: string, errFile: string, logFile: string): string {
  const args = [nodeBin, cliBin, "serve", "--env-file", envFile, "--log-file", logFile, "--clear-stale-lock"].map((part) => `    <string>${xmlEscape(part)}</string>`);
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    "  <key>Label</key>",
    `  <string>${DARWIN_LABEL}</string>`,
    "  <key>UserName</key>",
    `  <string>${DARWIN_USER}</string>`,
    "  <key>GroupName</key>",
    `  <string>${DARWIN_USER}</string>`,
    "  <key>ProgramArguments</key>",
    "  <array>",
    ...args,
    "  </array>",
    "  <key>RunAtLoad</key>",
    "  <true/>",
    "  <key>KeepAlive</key>",
    "  <true/>",
    "  <key>StandardErrorPath</key>",
    `  <string>${xmlEscape(errFile)}</string>`,
    "</dict>",
    "</plist>",
    "",
  ].join("\n");
}

/** What an install writes for the service manager. Releases from 0.8.1 on wrote the same words. */
function serviceFileText(platform: NodeJS.Platform, node: string, codeDir: string, stateDir: string): string {
  const at = (name: string): string => path.posix.join(stateDir, name);
  const cli = cliBinFor(codeDir, "linux");
  return platform === "darwin"
    ? plistText(node, cli, at("verax.env"), at("body.err"), at("body.log"))
    : unitText(node, cli, at("verax.env"), stateDir, at("body.log"));
}

/** Throws when the file is not as an install wrote it. A record of 0.14.0 or later has its digest. For the others the words decide, around whatever path of Node. */
function ownServiceFile(file: string, digest: string | undefined, platform: NodeJS.Platform, plan: { codeDir: string; stateDir: string }): void {
  const text = textOf(file);
  const words = (node: string): string => serviceFileText(platform, node, plan.codeDir, plan.stateDir);
  const [before = "", after = ""] = words("\0").split("\0");
  const written = text.slice(before.length, -after.length);
  const node = platform === "darwin" ? xmlPlain(written) : written;
  // In a unit, what follows a space is an argument.
  const oneFile = platform === "darwin" ? /^\/[^\n]*$/ : /^\/\S*$/;
  if (digest !== undefined ? hashBytes(text) !== digest : text !== words(node) || !oneFile.test(node)) throw new Error("it is not as verax install wrote it");
}

function dscl(args: readonly string[]): PlanOp {
  return { op: "argv", argv: toolArgv("dscl", [".", ...args], "darwin") };
}

export function successText(
  platform: InstallPlatform,
  info: {
    codeDir: string;
    stateDir: string;
    tokenPath: string;
    port: number;
    operatorDoor?: OperatorDoorConfig;
    issuerKind?: "local" | "organisation";
    issuer?: string;
    panelPort?: number;
  },
): string {
  const origin = `http://127.0.0.1:${info.port}`;
  const connect = connectText(`${origin}/mcp`, info.tokenPath);
  const organisation = info.issuerKind === "organisation";
  const approve =
    platform === "win32"
      ? info.operatorDoor
        ? 'Approve held calls with a passkey through the operator door (below); at the machine, an elevated CLI approve from a separate administrator account, not this account elevated, because that shell inherits environment variables and the PowerShell profile: & "$env:ProgramFiles\\verax-cli\\verax.cmd" approve'
        : 'Approve held calls with an elevated CLI approve from a separate administrator account, not this account elevated, because that shell inherits environment variables and the PowerShell profile: & "$env:ProgramFiles\\verax-cli\\verax.cmd" approve'
      : `Approve held calls from the root-owned Node: ${posixRootOwnedCommand(platform, "approve")}`;
  const uninstall =
    platform === "win32"
      ? 'Uninstall from that copy: & "$env:ProgramFiles\\verax-cli\\verax.cmd" uninstall'
      : `Uninstall from the root-owned Node: ${posixRootOwnedCommand(platform, "uninstall")}`;
  const enroll =
    platform === "win32"
      ? `& "$env:ProgramFiles\\verax-cli\\verax.cmd" operator enroll --state ${psQuoted(info.stateDir)}`
      : posixRootOwnedCommand(platform, `operator enroll --state ${shQuoted(info.stateDir)}`);
  const door = info.operatorDoor
    ? [
        `operator door ${info.operatorDoor.bindHost}:${info.operatorDoor.bindPort} for ${info.operatorDoor.origin}`,
        `A pairing code for a new passkey, good for five minutes: ${enroll}`,
        `Type the code at ${info.operatorDoor.origin}/ on the device whose passkey it is for. The same page signs in and approves.`,
      ]
    : [];
  const panel =
    info.panelPort !== undefined
      ? [`panel http://localhost:${info.panelPort}`, "In a normal window, type verax panel"]
      : [];
  return [
    `code ${info.codeDir}`,
    `state ${info.stateDir}`,
    "service is running",
    organisation
      ? `agents take their tokens from ${terminalText(info.issuer ?? "the issuer")}, unchanged`
      : `agent token ${info.tokenPath}`,
    ...door,
    ...panel,
    "",
    ...(organisation
      ? []
      : [
          "Claude Code:",
          platform === "win32" ? connect.powershell : connect.sh,
          "",
          "Cursor / generic mcp.json:",
          connect.json,
          "",
        ]),
    approve,
    uninstall,
    "",
  ].join("\n");
}

function bounds(opts: PlanOpts): { port: number; days: number } | { error: string } {
  const port = opts.port ?? DEFAULT_PORT;
  const days = opts.days ?? DEFAULT_DAYS;
  if (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT) {
    return { error: "--port wants an integer from 1024 to 65535" };
  }
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
    return { error: "--days wants an integer from 1 to 90" };
  }
  return { port, days };
}

/** Well-known groups. `whoami` must not hand the token ACE to one of these. */
const GROUP_TOKEN_SIDS = new Set(["S-1-1-0", "S-1-5-11", "S-1-5-32-545"]);

function invokingIdsOf(env: NodeJS.ProcessEnv, opts: PlanOpts): { uid: number; gid: number } | { error: string } {
  const uidText = opts.invokingIds ? String(opts.invokingIds.uid) : (env.SUDO_UID?.trim() ?? "");
  const gidText = opts.invokingIds ? String(opts.invokingIds.gid) : (env.SUDO_GID?.trim() ?? "");
  if (!/^\d+$/.test(uidText) || !/^\d+$/.test(gidText)) {
    return { error: "verax install needs SUDO_UID and SUDO_GID for the invoking user" };
  }
  const uid = Number(uidText);
  const gid = Number(gidText);
  if (uid === 0) return { error: "refusing: the invoking uid is 0" };
  return { uid, gid };
}

function tokenPrincipalFor(userSid: string | undefined): { principal: string } | { error: string } | null {
  const sid = userSid?.trim().replace(/^\*/, "").toUpperCase() ?? "";
  if (sid === "") return null;
  if (GROUP_TOKEN_SIDS.has(sid)) {
    return { error: `refusing token principal ${sid}: a well-known group is not the invoking user` };
  }
  if (!/^S-1-[0-9-]+$/.test(sid)) return { error: `refusing token principal ${sid}` };
  return { principal: `*${sid}` };
}

function unitText(nodeBin: string, cliBin: string, envFile: string, stateDir: string, logFile: string): string {
  return [
    "[Unit]",
    "Description=Verax body",
    "After=network.target",
    "",
    "[Service]",
    "Type=simple",
    "User=verax",
    `ExecStart=${nodeBin} ${cliBin} serve --env-file ${envFile} --log-file ${logFile} --clear-stale-lock`,
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    `ReadWritePaths=${stateDir}`,
    "ProtectHome=yes",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

const UPGRADE_NOTES = "https://github.com/verax-ai/verax/blob/main/docs/STATUS.md#upgrading-an-installed-service";
/** The state directory an older `uninstall --keep-state` left. macOS gives a number only, so both systems get one sentence. */
function keptStateHint(owner: string | undefined): string {
  if (owner === undefined || owner === "" || owner === "0") return "";
  return `. If this directory is from a previous Verax, another account may have had its user number since. Read ${UPGRADE_NOTES} before you change its owner or install`;
}

function darwinRefuses(
  fact: { exists: boolean; symlink: boolean; ownerUid?: number } | undefined,
  dir: string,
  markerExists: boolean,
  force = false,
): InstallPlan | null {
  if (!fact) return null;
  if (fact.symlink) return fail(EX_CONFIG, `refusing: ${dir} is a symlink`);
  if (fact.exists && !markerExists) {
    const ofRoot = fact.ownerUid === 0;
    if (force && ofRoot) return null;
    const next = ofRoot ? "\nrun the same command with --force to keep what is in it" : keptStateHint(fact.ownerUid?.toString());
    return fail(EX_CONFIG, `refusing: ${dir} was not created by verax install${next}`);
  }
  return null;
}

function linuxOwnedByUs(fact: { exists: boolean; symlink: boolean; owner: string } | undefined, dir: string): InstallPlan | null {
  if (!fact) return null;
  if (fact.symlink) return fail(EX_CONFIG, `refusing: ${dir} is a symlink`);
  if (fact.exists && fact.owner === "") return fail(EX_CONFIG, `refusing: the owner of ${dir} could not be read. Run the same command again`);
  if (fact.exists && fact.owner !== "root" && fact.owner !== "verax") {
    return fail(EX_CONFIG, `refusing: ${dir} is not owned by root or verax${keptStateHint(fact.owner)}`);
  }
  return null;
}

/** One SDDL per line. Joined descriptors are not judged as a single ACL. */
function sddlDescriptorLines(text: string): string[] {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line !== "");
  return lines.length > 0 ? lines : [text];
}

/** Ancestors only. The code root and the state root are created by this install and are not in the list. */
function posixInstallAncestorDirs(platform: "linux" | "darwin", codeDir: string, stateDir: string, unitOrPlist: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const root of [codeDir, stateDir, unitOrPlist]) {
    for (const dir of ancestry(root, platform).slice(1)) {
      if (seen.has(dir)) continue;
      seen.add(dir);
      out.push(dir);
    }
  }
  return out;
}

function readInstallAncestor(
  dir: string,
  read: PlanOpts["ancestorStat"],
): { uid: number; mode: number; symlink: boolean } | "missing" | "unreadable" {
  if (read) {
    const st = read(dir);
    if (st === null) return "unreadable";
    return { uid: st.uid, mode: st.mode, symlink: st.symlink === true };
  }
  try {
    const st = lstatSync(dir);
    return { uid: st.uid, mode: st.mode, symlink: st.isSymbolicLink() };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "missing";
    return "unreadable";
  }
}

function installAncestorPlanRefusal(
  platform: "linux" | "darwin",
  codeDir: string,
  stateDir: string,
  unitOrPlist: string,
  read: PlanOpts["ancestorStat"],
): InstallPlan | null {
  const safe: string[] = [];
  for (const dir of posixInstallAncestorDirs(platform, codeDir, stateDir, unitOrPlist)) {
    const st = readInstallAncestor(dir, read);
    if (st === "missing") continue;
    if (st === "unreadable") {
      return fail(
        EX_CONFIG,
        `refusing: ${dir} can be changed by other users (owner uid unknown, mode unknown); the service code under it could be replaced`,
      );
    }
    if (posixOthersCanReplace(st, true)) {
      const mode = (st.mode & 0o7777).toString(8);
      return fail(
        EX_CONFIG,
        `refusing: ${dir} can be changed by other users (owner uid ${st.uid}, mode ${mode}); the service code under it could be replaced`,
      );
    }
    safe.push(dir);
  }
  // Injected ancestor stats stand in for the live tree, including its ACLs.
  // Production lstats, then reads every mode-safe ancestor in one posixAclWriters call.
  if (read || safe.length === 0) return null;
  const acls = posixAclWriters(safe, platform, defaultExec);
  for (const dir of safe) {
    const found = acls.has(dir) ? acls.get(dir) : "unreadable";
    const detail = posixAclWriterDetail(found);
    if (!detail) continue;
    return fail(
      EX_CONFIG,
      `refusing: ${dir} can be changed by other users (${detail}); the service code under it could be replaced`,
    );
  }
  return null;
}

function tarballAclRows(opts: PlanOpts): { path: string; sddl: string; ancestor: boolean }[] {
  if (opts.tarballSddl !== undefined) return opts.tarballSddl;
  if (opts.tarballIcacls === undefined || opts.fromTarballs === undefined) return [];
  const lines = sddlDescriptorLines(opts.tarballIcacls);
  const paths = [opts.fromTarballs, ...(opts.tarballFiles ?? [])];
  if (lines.length === paths.length) {
    return lines.map((sddl, index) => ({ path: paths[index]!, sddl, ancestor: index === 0 }));
  }
  return lines.map((sddl) => ({ path: opts.fromTarballs!, sddl, ancestor: true }));
}

/**
 * An install writes over none: whose it is could not be told, and nobody could put it back once the install ends early. This is said
 * before anything of a left account: while its service runs an account cannot be deleted, and an uninstall is what ends that.
 */
const standsAlready = (what: string, yours = "move it away"): string =>
  `refusing: ${what} is there already. If it is from an earlier Verax, run verax uninstall --keep-state; if it is yours, ${yours}. Then run the same command`;

/** What is said of our own service that is known still although its code is gone: somebody deleted its files from under it. */
const serviceStands = (platform: NodeJS.Platform): string =>
  // Windows: not `schtasks /Delete`, for what the task started goes on without it, and holds the port.
  platform === "win32" ? standsAlready(`scheduled task ${TASK_NAME}`, "delete it") : standsAlready(`the service ${platform === "darwin" ? DARWIN_LABEL : "verax"}`, "stop it");

/** What is said of a port that is taken. Our own service can have it. */
function portTaken(port: number, platform: NodeJS.Platform, exec: ToolExec): string {
  const { state } = serviceState(platform, exec);
  return state === "on" || (platform === "win32" && state === "off") ? serviceStands(platform) : `port-busy:${port}`;
}

export function planInstall(platform: InstallPlatform, env: NodeJS.ProcessEnv, opts: PlanOpts): InstallPlan {
  const posixRoot = platform === "win32" ? undefined : opts.posixRoot;
  const fixed = fixedPosix(posixRoot);
  let machine: WindowsMachineRoots | undefined;
  if (platform === "win32") {
    try {
      machine = adoptWindowsInstallRoots(env, opts.windowsMachineRoots);
    } catch (err) {
      if (err instanceof SystemToolError) return fail(EX_CONFIG, err.message);
      throw err;
    }
  }
  const located = pathsFor(platform, env, posixRoot, opts.invokingHome, opts.userSid, machine);
  if (!located.ok) return fail(located.code, located.message);
  if (platform === "win32") {
    try {
      systemToolPath("whoami", "win32");
    } catch (err) {
      if (err instanceof SystemToolError) return fail(EX_CONFIG, err.message);
      throw err;
    }
  }
  if (platform !== "win32" && platform !== "linux" && platform !== "darwin") {
    return fail(EX_CONFIG, "verax install does not run on this operating system");
  }
  const limited = bounds(opts);
  if ("error" in limited) return fail(EX_CONFIG, limited.error);
  if (opts.nodeIcacls !== undefined) {
    for (const line of sddlDescriptorLines(opts.nodeIcacls)) {
      if (windowsUserCanWrite(line, { userSid: opts.userSid })) {
        return fail(EX_CONFIG, refuseAcl(line, nodeTrustMessageFor(opts.execPath, platform)));
      }
    }
  }
  if (opts.nodeModes !== undefined && linuxNodeUntrusted(opts.nodeModes)) {
    return fail(EX_CONFIG, nodeTrustMessageFor(opts.execPath, platform));
  }
  if (opts.fromTarballs) {
    for (const row of tarballAclRows(opts)) {
      if (windowsUserCanWrite(row.sddl, { path: row.path, userSid: opts.userSid, ancestor: row.ancestor })) {
        return fail(EX_CONFIG, refuseAcl(row.sddl, tarballTrustMessage(row.path)));
      }
    }
    if (opts.tarballModes !== undefined && linuxNodeUntrusted(opts.tarballModes)) {
      return fail(EX_CONFIG, tarballTrustMessage(opts.fromTarballs));
    }
    if (!opts.tarballFiles || opts.tarballFiles.length === 0) {
      return fail(EX_CONFIG, `--from-tarballs ${opts.fromTarballs} has no tarballs`);
    }
  }
  const { paths } = located;
  if (opts.reparsePath) return fail(EX_CONFIG, `refusing: ${opts.reparsePath} is a reparse point`);
  if (platform === "win32") {
    const profile = env.USERPROFILE?.trim() ?? "";
    const fromSid = opts.profileImagePath?.trim() ?? "";
    if (fromSid !== "" && profile !== fromSid) {
      return fail(EX_CONFIG, `refusing: USERPROFILE ${profile} is not ProfileImagePath ${fromSid}`);
    }
    const root = path.win32.dirname(paths.stateDir);
    const ownerBad = opts.winRootOwner !== undefined && !adminOrSystem(opts.winRootOwner);
    const aclBad = opts.winRootAcl !== undefined && rootDaclRejected(opts.winRootAcl);
    if (opts.veraxRootExists && (!opts.markerExists || ownerBad || aclBad)) {
      const why = `refusing: ${root} was not created by verax install. If nothing in it is yours, remove it, then run the same command`;
      return fail(EX_CONFIG, opts.winRootAcl ? refuseAcl(opts.winRootAcl, why) : why);
    }
    if (opts.stateExists && !opts.markerExists) {
      return fail(EX_CONFIG, `refusing: ${paths.stateDir} was not created by verax install`);
    }
    if (opts.winAccount?.exists && !opts.winAccount.createdByUs) {
      return fail(EX_CONFIG, strayAccount(platform, "user", null));
    }
  } else if (platform === "linux") {
    // Before the account: what is said of that one hands this directory to root.
    const stateOwn = linuxOwnedByUs(opts.linuxState, paths.stateDir);
    if (stateOwn) return stateOwn;
    if (opts.linuxAccount?.exists && !opts.linuxAccount.createdByUs) {
      return fail(EX_CONFIG, strayAccount(platform, "user", opts.linuxState?.exists ? paths.stateDir : null));
    }
    if (opts.linuxAccount?.exists === false && opts.linuxAccount.gid !== undefined) {
      const how = typedLine(platform, deleteAccountArgv(platform, "group"));
      return fail(EX_CONFIG, `refusing: group verax already exists without the account verax, and useradd makes only both. If it is left from an install, run ${how}, then the same command`);
    }
    const codeOwn = linuxOwnedByUs(opts.linuxCode, paths.codeDir);
    if (codeOwn) return codeOwn;
  } else {
    const stateFact = darwinRefuses(opts.darwinState, paths.stateDir, Boolean(opts.markerExists), Boolean(opts.force));
    if (stateFact) return stateFact;
    const rootFact = darwinRefuses(opts.darwinRoot, fixed.darwinRoot, Boolean(opts.markerExists), Boolean(opts.force));
    if (rootFact) return rootFact;
    const parent = opts.darwinParent;
    if (parent?.exists && (parent.symlink || (parent.ownerUid ?? 0) !== 0 || ((parent.mode ?? 0) & 0o022) !== 0)) {
      return fail(EX_CONFIG, `refusing: ${fixed.darwinStateParent} is not a directory that only root can change`);
    }
  }
  if (platform === "linux" || platform === "darwin") {
    const service = platform === "linux" ? fixed.systemdUnit : fixed.darwinPlist;
    const held = installAncestorPlanRefusal(platform, paths.codeDir, paths.stateDir, service, opts.ancestorStat);
    if (held) return held;
    if (opts.serviceFileThere) return fail(EX_CONFIG, standsAlready(service));
  }
  if (opts.stateExists && !opts.force) {
    return fail(
      EX_CONFIG,
      `refusing: ${paths.stateDir} already exists\nrun the same command with --force to keep the records`,
    );
  }
  const cliBin = cliBinFor(paths.codeDir, platform);
  const envFile = (platform === "win32" ? path.win32 : path.posix).join(paths.stateDir, "verax.env");
  const logFile = (platform === "win32" ? path.win32 : path.posix).join(paths.stateDir, "body.log");
  const winPassword = platform === "win32" ? windowsServicePassword() : "";
  const winCreate = platform === "win32" && !opts.winAccount?.exists;
  const tempDir = privateTempPath(platform, env, posixRoot, machine);
  const pathFor = platform === "win32" ? path.win32 : path.posix;
  const digestOf = new Map((opts.tarballDigests ?? []).map((row) => [row.file, row.sha256]));
  const stagedTarballs =
    opts.fromTarballs && opts.tarballFiles && opts.tarballFiles.length > 0
      ? opts.tarballFiles.map((source) => ({
          source,
          sha256: digestOf.get(source) ?? "",
          dest: pathFor.join(tempDir, pathFor.basename(source)),
        }))
      : [];
  const spec = stagedTarballs.length > 0 ? stagedTarballs.map((row) => row.dest) : [`@verax-ai/body@${opts.bodyVersion}`];
  const npmFiles = npmConfigPaths(tempDir, platform);
  const npmEnv = npmSpawnEnv(platform, opts.execPath, tempDir);
  const npmInstall: PlanOp = {
    op: "argv",
    rollbackDir: paths.codeDir,
    cwd: tempDir,
    env: npmEnv,
    argv: [
      opts.execPath,
      opts.npmCli,
      "install",
      "--prefix",
      paths.codeDir,
      "--omit=dev",
      ...npmFlags(tempDir, platform),
      ...(env.VERAX_INSTALL_DEBUG === "1" ? ["--loglevel", "verbose"] : []),
      ...spec,
    ],
  };
  const npmAudit: PlanOp = {
    op: "argv",
    rollbackDir: paths.codeDir,
    cwd: tempDir,
    env: npmEnv,
    argv: [opts.execPath, opts.npmCli, "audit", "signatures", "--prefix", paths.codeDir, ...npmFlags(tempDir, platform)],
  };
  const tokenWho = platform === "win32" ? tokenPrincipalFor(opts.userSid) : null;
  if (tokenWho && "error" in tokenWho) return fail(EX_CONFIG, tokenWho.error);
  const serviceFile = platform === "win32" ? "" : serviceFileText(platform, opts.execPath, paths.codeDir, paths.stateDir);
  const ops: PlanOp[] = [];
  if (platform === "win32") {
    const root = path.win32.dirname(paths.stateDir);
    // The packages take minutes. An install that is stopped meanwhile leaves the root and the account, and without
    // this file neither the next install nor an uninstall would know them for its own. It names the account only
    // when this run has made it: before that, one of that name is somebody else's.
    const started = (extra: { createdAccount?: boolean }): PlanOp => ({
      op: "write",
      path: path.win32.join(root, "install.json"),
      contents: installMarkerText(opts, paths, extra),
      mode: 0o644,
    });
    ops.push(
      { op: "lock-root", path: root, create: !opts.veraxRootExists },
      ...(opts.markerExists ? [] : [started({})]),
      privateTempPlan(platform, tempDir),
      ...windowsAccountOps(winPassword, winCreate, tempDir),
      ...(winCreate ? [started({ createdAccount: true })] : []),
    );
  } else {
    ops.push(privateTempPlan(platform, tempDir));
  }
  ops.push({ op: "mkdir", path: paths.codeDir, mode: 0o755 });
  if (platform === "win32") {
    ops.push(setOwner(paths.codeDir), grantService(paths.codeDir, "RX"), resetInherit(paths.codeDir));
    const locks = opts.parentModuleLocks ?? [];
    if (locks.length > 0) ops.push({ op: "lock-parent-modules", paths: [...locks] });
  }
  ops.push(
    { op: "write", path: npmFiles.userconfig, contents: "", mode: 0o600, exclusive: true },
    { op: "write", path: npmFiles.globalconfig, contents: "", mode: 0o600, exclusive: true },
    ...(stagedTarballs.length > 0 ? [{ op: "stage-tarballs" as const, files: stagedTarballs }] : []),
    npmInstall,
  );
  if (!opts.fromTarballs) ops.push(npmAudit);
  if (platform === "win32") ops.push(setOwner(paths.codeDir), grantService(paths.codeDir, "RX"), resetInherit(paths.codeDir));
  if (platform === "darwin") {
    ops.push(
      { op: "argv", argv: toolArgv("chown", ["root:wheel", fixed.darwinRoot], "darwin") },
      { op: "argv", argv: toolArgv("chown", ["-R", "root:wheel", paths.codeDir], "darwin") },
      { op: "argv", argv: toolArgv("chmod", ["-R", "go-w", paths.codeDir], "darwin") },
      { op: "argv", argv: toolArgv("chmod", ["0755", fixed.darwinRoot, paths.codeDir], "darwin") },
    );
  }
  if (platform === "linux") {
    ops.push(
      { op: "argv", argv: toolArgv("chown", ["-R", "root:root", paths.codeDir], "linux") },
      { op: "argv", argv: toolArgv("chmod", ["-R", "u=rwX,go=rX", paths.codeDir], "linux") },
      {
        op: "argv",
        argv: toolArgv("find", [
          paths.codeDir,
          "(",
          "!",
          "-user",
          "root",
          "-o",
          "(",
          "!",
          "-type",
          "l",
          "-perm",
          "/022",
          ")",
          ")",
          "-print",
          "-quit",
        ], "linux"),
      },
    );
  }
  ops.push({ op: "manifest", dir: paths.codeDir });
  if (platform !== "win32" && typeof opts.panelPort === "number" && opts.panelRecord) {
    ops.push({
      op: "write",
      path: path.posix.join(paths.codeDir, PANEL_RECORD_FILE),
      contents: panelRecordText(opts.panelRecord),
      mode: 0o644,
    });
  }
  if (platform === "darwin") {
    const parentExists = opts.darwinParent?.exists === true || opts.darwinState?.exists === true;
    if (parentExists) {
      ops.push({ op: "take-state", path: fixed.darwinStateParent, mode: 0o755 });
    } else {
      ops.push(
        { op: "mkdir", path: fixed.darwinStateParent, mode: 0o755 },
        { op: "argv", argv: toolArgv("chown", ["root:wheel", fixed.darwinStateParent], "darwin") },
        { op: "argv", argv: toolArgv("chmod", ["0755", fixed.darwinStateParent], "darwin") },
      );
    }
  }
  if ((platform === "linux" || platform === "darwin") && opts.force && opts.stateExists) {
    const accountUid = platform === "linux" ? opts.linuxAccount?.uid : opts.darwinAccount?.uid;
    ops.push(
      { op: "take-state", path: paths.stateDir, mode: 0o700, tree: true, ...(accountUid !== undefined ? { accountUid } : {}) },
      {
        op: "take-state",
        path: path.posix.join(paths.stateDir, "local-issuer"),
        mode: 0o700,
        ...(accountUid !== undefined ? { accountUid } : {}),
      },
    );
  }
  ops.push({ op: "mkdir", path: paths.stateDir, mode: 0o700, ...(opts.force && opts.stateExists ? { existingOk: true } : {}) });
  if (platform === "win32") {
    const markerPath = path.win32.join(path.win32.dirname(paths.stateDir), "install.json");
    const marker = installMarkerText(opts, paths, { createdAccount: true });
    ops.push(
      setOwner(paths.stateDir),
      ...(opts.stateExists ? [resetDir(paths.stateDir)] : []),
      grantService(paths.stateDir, "F"),
      resetInherit(paths.stateDir),
      { op: "write", path: markerPath, contents: marker, mode: 0o644 },
      setOwner(markerPath),
      grantFile(markerPath, VERAX_SVC, "R"),
    );
  } else if (platform === "linux") {
    const createAccount = !opts.linuxAccount?.exists;
    // The marker claims the login only after useradd has succeeded. -d / is the home uninstall re-checks.
    if (createAccount) {
      ops.push({
        op: "argv",
        argv: toolArgv("useradd", ["--system", "-U", "--no-create-home", "-d", "/", "--shell", "/usr/sbin/nologin", "verax"], "linux"),
      });
    }
    ops.push({
      op: "write",
      path: path.posix.join(paths.codeDir, "install.json"),
      contents: installMarkerText(opts, paths, {
        createdUser: createAccount || Boolean(opts.linuxAccount?.createdByUs),
        // -U creates the group in this install. Uninstall removes it only when the marker's gid matches.
        createdGroup: createAccount || Boolean(opts.linuxAccount?.createdGroup),
        ...(opts.linuxAccount?.uid !== undefined ? { accountUid: opts.linuxAccount.uid } : {}),
        ...(opts.linuxAccount?.gid !== undefined ? { accountGid: opts.linuxAccount.gid } : {}),
        serviceFile: hashBytes(serviceFile),
      }),
      mode: 0o644,
    });
  } else {
    const account = opts.darwinAccount ?? { uid: 280, gid: 280, createUser: true, createGroup: true, recordUser: true, recordGroup: true };
    if (account.createGroup) {
      ops.push(
        dscl(["-create", `/Groups/${DARWIN_USER}`]),
        dscl(["-create", `/Groups/${DARWIN_USER}`, "PrimaryGroupID", String(account.gid)]),
      );
    }
    if (account.createUser) {
      ops.push(
        dscl(["-create", `/Users/${DARWIN_USER}`]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "UniqueID", String(account.uid)]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "PrimaryGroupID", String(account.gid)]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "UserShell", "/usr/bin/false"]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "NFSHomeDirectory", "/var/empty"]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "IsHidden", "1"]),
        dscl(["-create", `/Users/${DARWIN_USER}`, "RealName", "Verax body"]),
      );
    }
    ops.push({
      op: "write",
      path: fixed.darwinMarker,
      contents: installMarkerText(opts, paths, {
        createdUser: account.recordUser,
        createdGroup: account.recordGroup,
        accountUid: account.uid,
        accountGid: account.gid,
        serviceFile: hashBytes(serviceFile),
      }),
      mode: 0o644,
    });
    ops.push(
      { op: "argv", argv: toolArgv("chown", ["root:wheel", fixed.darwinMarker], "darwin") },
      { op: "argv", argv: toolArgv("chmod", ["0644", fixed.darwinMarker], "darwin") },
    );
  }
  const healthNonce = randomBytes(32).toString("hex");
  const noncePath = (platform === "win32" ? path.win32 : path.posix).join(paths.stateDir, INSTALL_HEALTH_NONCE);
  let posixIds: { uid: number; gid: number } | null = null;
  if (platform === "win32") {
    if (!tokenWho || !("principal" in tokenWho) || paths.tokenPath === "") {
      return fail(EX_CONFIG, "verax install needs the invoking user's SID for the agent token");
    }
    const tokenDir = path.win32.dirname(paths.tokenPath);
    const tokenRoot = path.win32.dirname(tokenDir);
    // Both sit under the locked Verax root and are locked again here. Uninstall leaves the root.
    ops.push(
      { op: "mkdir", path: tokenRoot, mode: 0o755, existingOk: true },
      setOwner(tokenRoot),
      adminOnlyDirGrant(tokenRoot),
      resetInherit(tokenRoot),
      { op: "mkdir", path: tokenDir, mode: 0o755, existingOk: true },
      setOwner(tokenDir),
      tokenUserDirGrant(tokenDir, tokenWho.principal),
      resetInherit(tokenDir),
    );
  } else {
    const ids = invokingIdsOf(env, opts);
    if ("error" in ids) return fail(EX_CONFIG, ids.error);
    posixIds = ids;
  }
  ops.push({
    op: "init",
    stateDir: paths.stateDir,
    port: limited.port,
    days: limited.days,
    force: Boolean(opts.force),
    noOwnerGrant: true,
    ...(opts.operatorDoor ? { operatorDoor: opts.operatorDoor.origin } : {}),
    ...(opts.envText ? { envText: opts.envText } : {}),
    ...(opts.envWas !== undefined ? { envWas: opts.envWas } : {}),
    ...(opts.audience ? { audience: opts.audience } : {}),
  });
  // Before the service starts, so /healthz can echo a value only this install wrote.
  ops.push({ op: "write", path: noncePath, contents: `${healthNonce}\n`, mode: 0o600 });
  const panelKeyPath = (platform === "win32" ? path.win32 : path.posix).join(paths.stateDir, PANEL_IDENTITY_FILE);
  const panelRecordPath =
    platform === "win32" ? path.win32.join(path.win32.dirname(paths.tokenPath), PANEL_RECORD_FILE) : path.posix.join(paths.codeDir, PANEL_RECORD_FILE);
  if (typeof opts.panelPort === "number" && opts.panelKeyPem) {
    ops.push({ op: "write", path: panelKeyPath, contents: opts.panelKeyPem, mode: 0o600 });
  } else if (opts.panelPort === null) {
    ops.push({ op: "remove", path: panelKeyPath, file: true }, { op: "remove", path: panelRecordPath, file: true });
  }
  const placeLocalToken = opts.issuerKind !== "organisation";
  if (platform === "win32" && tokenWho && "principal" in tokenWho) {
    ops.push(resetInherit(paths.stateDir), setOwner(paths.stateDir));
    if (placeLocalToken) {
      ops.push({ op: "place-token", path: paths.tokenPath }, grantFile(paths.tokenPath, tokenWho.principal, "R"));
    }
    if (typeof opts.panelPort === "number" && opts.panelRecord) {
      ops.push(
        { op: "write", path: panelRecordPath, contents: panelRecordText(opts.panelRecord), mode: 0o644 },
        grantFile(panelRecordPath, tokenWho.principal, "R"),
      );
    }
    ops.push(
      { op: "remove-record" },
      { op: "enable-account" },
      windowsTaskRegisterOp(winPassword, opts.execPath, cliBin, envFile, logFile, tempDir),
      { op: "argv", argv: windowsPowerShellArgv(WINDOWS_TASK_START) },
    );
  } else if (platform === "linux" && posixIds) {
    const tokenDir = path.posix.dirname(paths.tokenPath);
    ops.push(
      { op: "argv", argv: toolArgv("chown", ["-R", "verax:verax", paths.stateDir], "linux") },
      { op: "argv", argv: toolArgv("chmod", ["0700", paths.stateDir], "linux") },
    );
    if (placeLocalToken) {
      ops.push({ op: "user-token", tokenDir, tokenPath: paths.tokenPath, uid: posixIds.uid, gid: posixIds.gid });
    }
    ops.push(
      { op: "write", path: fixed.systemdUnit, contents: serviceFile, mode: 0o644 },
      { op: "argv", argv: toolArgv("systemctl", ["daemon-reload"], "linux") },
      { op: "argv", argv: toolArgv("systemctl", ["enable", "--now", "verax"], "linux") },
    );
  } else if (posixIds) {
    const tokenDir = path.posix.dirname(paths.tokenPath);
    ops.push(
      { op: "argv", argv: toolArgv("chown", ["-R", `${DARWIN_USER}:${DARWIN_USER}`, paths.stateDir], "darwin") },
      { op: "argv", argv: toolArgv("chmod", ["0700", paths.stateDir], "darwin") },
    );
    if (placeLocalToken) {
      ops.push({ op: "user-token", tokenDir, tokenPath: paths.tokenPath, uid: posixIds.uid, gid: posixIds.gid });
    }
    ops.push(
      { op: "write", path: fixed.darwinPlist, contents: serviceFile, mode: 0o644 },
      { op: "argv", argv: toolArgv("chown", ["root:wheel", fixed.darwinPlist], "darwin") },
      { op: "argv", argv: toolArgv("chmod", ["0644", fixed.darwinPlist], "darwin") },
      { op: "argv", argv: toolArgv("plutil", ["-lint", fixed.darwinPlist], "darwin") },
      { op: "argv", argv: toolArgv("launchctl", ["bootstrap", "system", fixed.darwinPlist], "darwin") },
      { op: "argv", argv: toolArgv("launchctl", ["enable", `system/${DARWIN_LABEL}`], "darwin") },
    );
  }
  ops.push({ op: "wait-healthz", port: limited.port, timeoutMs: HEALTH_WAIT_MS, nonce: healthNonce });
  if (typeof opts.panelPort === "number" && opts.panelRecord) {
    ops.push({ op: "wait-panel", record: opts.panelRecord, timeoutMs: HEALTH_WAIT_MS });
  }
  ops.push({
    op: "print",
    text: successText(platform, {
      ...paths,
      port: limited.port,
      ...(opts.operatorDoor ? { operatorDoor: opts.operatorDoor } : {}),
      ...(opts.issuerKind ? { issuerKind: opts.issuerKind } : {}),
      ...(opts.issuer ? { issuer: opts.issuer } : {}),
      ...(typeof opts.panelPort === "number" ? { panelPort: opts.panelPort } : {}),
    }),
  });
  if (platform === "win32") tagWinTemp(ops, tempDir);
  const bare = bareSidAccount(ops);
  if (bare) return fail(EX_CONFIG, `refusing icacls account ${bare}: a SID needs a leading *`);
  return { ok: true, ops, ...paths };
}

const PRIVATE_TEMP_ACL = [ADMINISTRATORS_SID, SYSTEM_SID] as const;

/** Admin-only install scratch. Never the caller's TEMP. */
function privateTempPath(
  platform: InstallPlatform,
  env: NodeJS.ProcessEnv,
  posixRoot?: string,
  machine?: WindowsMachineRoots,
): string {
  const id = randomBytes(16).toString("hex");
  if (platform === "win32") {
    const data = (machine ?? adoptWindowsInstallRoots(env)).programData;
    return path.win32.join(data, "Verax", `install-tmp-${id}`);
  }
  const prefix = posixRoot?.trim().replace(/\/+$/, "") ?? "";
  if (platform === "darwin") {
    const root = prefix ? `${prefix}${DARWIN_ROOT}` : DARWIN_ROOT;
    return `${root}/.install-tmp-${id}`;
  }
  const parent = prefix ? `${prefix}/var/tmp` : "/var/tmp";
  return `${parent}/verax-install-tmp-${id}`;
}

function npmConfigPaths(tempDir: string, platform: InstallPlatform): { userconfig: string; globalconfig: string; cache: string } {
  const p = platform === "win32" ? path.win32 : path.posix;
  return {
    userconfig: p.join(tempDir, "empty-npmrc"),
    globalconfig: p.join(tempDir, "empty-globalrc"),
    cache: p.join(tempDir, "cache"),
  };
}

/** Flags on every npm invocation. userconfig and globalconfig are empty files in the private temp. */
function npmFlags(tempDir: string, platform: InstallPlatform): string[] {
  const files = npmConfigPaths(tempDir, platform);
  return [
    "--userconfig",
    files.userconfig,
    "--globalconfig",
    files.globalconfig,
    "--registry",
    NPM_REGISTRY,
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--no-update-notifier",
  ];
}

/**
 * Fresh env for npm. Nothing is copied from the caller: no HOME, no npm_config_*, no NPM_CONFIG_*.
 * HOME and the Windows profile dirs are the private temp, so ~/.npmrc is never read.
 */
export function npmSpawnEnv(platform: InstallPlatform, execPath: string, tempDir: string): NodeJS.ProcessEnv {
  const p = platform === "win32" ? path.win32 : path.posix;
  const nodeDir = p.dirname(execPath);
  const cache = npmConfigPaths(tempDir, platform).cache;
  if (platform === "win32") {
    const base = systemToolEnv("win32", tempDir);
    const root = base.SystemRoot || "C:\\Windows";
    return {
      SystemRoot: base.SystemRoot,
      windir: base.windir,
      PATHEXT: base.PATHEXT,
      ComSpec: base.ComSpec,
      SystemDrive: base.SystemDrive,
      PATH: [nodeDir, path.win32.join(root, "System32"), root].join(";"),
      HOME: tempDir,
      USERPROFILE: tempDir,
      APPDATA: tempDir,
      LOCALAPPDATA: tempDir,
      TEMP: tempDir,
      TMP: tempDir,
      npm_config_cache: cache,
    };
  }
  return {
    PATH: [nodeDir, "/usr/sbin", "/usr/bin", "/sbin", "/bin"].join(":"),
    HOME: tempDir,
    USERPROFILE: tempDir,
    APPDATA: tempDir,
    LOCALAPPDATA: tempDir,
    TEMP: tempDir,
    TMP: tempDir,
    TMPDIR: tempDir,
    npm_config_cache: cache,
  };
}

/** `resolved` tarball URLs that are not the public npm registry. */
export function registryLockProblems(lockText: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(lockText);
  } catch {
    return ["package-lock.json is not JSON"];
  }
  const bad: string[] = [];
  const walk = (value: unknown): void => {
    if (!value || typeof value !== "object") return;
    if (Array.isArray(value)) {
      for (const item of value) walk(item);
      return;
    }
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (key === "resolved" && typeof child === "string") {
        if (!child.startsWith(NPM_REGISTRY)) bad.push(child);
      } else {
        walk(child);
      }
    }
  };
  walk(parsed);
  if (bad.length === 0 && !lockText.includes(`"resolved"`)) return ["package-lock.json has no resolved tarball URL"];
  return bad;
}

function registryBodyVersion(argv: readonly string[]): string | null {
  const spec = argv.find((arg) => arg.startsWith("@verax-ai/body@"));
  if (!spec) return null;
  const version = spec.slice("@verax-ai/body@".length).trim();
  return version === "" ? null : version;
}

function verifyRegistryInstall(codeDir: string, bodyVersion: string): string | null {
  const pkgPath = path.join(codeDir, "node_modules", "@verax-ai", "body", "package.json");
  const lockPath = path.join(codeDir, "package-lock.json");
  let version = "";
  let lockText = "";
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: unknown };
    version = typeof pkg.version === "string" ? pkg.version : "";
    lockText = readFileSync(lockPath, "utf8");
  } catch {
    return `installed body at ${pkgPath} cannot be read`;
  }
  if (version !== bodyVersion) return `installed @verax-ai/body version ${version || "missing"} is not ${bodyVersion}`;
  const bad = registryLockProblems(lockText);
  if (bad.length > 0) return `package-lock.json resolved URL is not ${NPM_REGISTRY}: ${bad[0]}`;
  return null;
}

function isNpmArgv(argv: readonly string[]): boolean {
  if (argv.some((arg) => arg.replace(/\\/g, "/").endsWith("/npm-cli.js"))) return true;
  // POSIX tests stand in a root-owned binary for npm-cli.js. The planned flags still name npm.
  return argv.includes("--userconfig") && (argv.includes("install") || argv.includes("audit"));
}

function privateTempPlan(platform: InstallPlatform, dir: string): PlanOp {
  if (platform === "win32") {
    return {
      op: "private-temp",
      path: dir,
      acl: PRIVATE_TEMP_ACL,
      inheritance: "removed",
      owner: ADMINISTRATORS_SID,
    };
  }
  return { op: "private-temp", path: dir, mode: 0o700 };
}

/** Every Windows tool argv during install uses the private temp, not the caller's TEMP. */
function tagWinTemp(ops: PlanOp[], tempDir: string): void {
  for (const op of ops) {
    if (op.op !== "argv") continue;
    const name = systemToolName(op.argv[0] ?? "");
    const temp = { TEMP: tempDir, TMP: tempDir };
    if (SYSTEM_TOOL_NAMES.has(name)) op.env = { ...systemToolEnv("win32", tempDir), ...op.env, ...temp };
    else op.env = { ...op.env, ...temp };
  }
}

/** icacls treats a bare `S-1-...` as an account name. A SID is `*S-1-...` or a name. */
function bareSidAccount(ops: PlanOp[]): string | null {
  for (const op of ops) {
    if (op.op !== "argv" || systemToolName(op.argv[0] ?? "") !== "icacls") continue;
    for (let i = 0; i < op.argv.length; i += 1) {
      const flag = op.argv[i];
      if (flag !== "/grant" && flag !== "/grant:r" && flag !== "/setowner") continue;
      for (let j = i + 1; j < op.argv.length && !op.argv[j]!.startsWith("/"); j += 1) {
        const account = op.argv[j]!.split(":")[0] ?? "";
        if (account.startsWith("S-1-")) return op.argv[j]!;
      }
    }
  }
  return null;
}

export function planUninstall(
  platform: InstallPlatform,
  env: NodeJS.ProcessEnv,
  opts: {
    keepState: boolean;
    removeWinAccount?: boolean;
    removeDarwinUser?: boolean;
    removeDarwinGroup?: boolean;
    /** Linux `verax` login. Set only when the marker says `createdUser`. */
    removeLinuxUser?: boolean;
    /** Linux `verax` group. Set only when the marker says `createdGroup`. */
    removeLinuxGroup?: boolean;
    posixRoot?: string;
    /** Invoking user SID. Windows removes `%ProgramData%\\Verax\\agent-token\\<sid>`. */
    userSid?: string;
    /** The invoking user's home as the machine gives it. Without it the usual place is taken. */
    invokingHome?: string;
    windowsMachineRoots?: WindowsMachineRoots;
  },
): InstallPlan {
  let machine: WindowsMachineRoots | undefined;
  if (platform === "win32") {
    try {
      machine = adoptWindowsInstallRoots(env, opts.windowsMachineRoots);
    } catch (err) {
      if (err instanceof SystemToolError) return fail(EX_CONFIG, err.message);
      throw err;
    }
  }
  const located = pathsFor(platform, env, opts.posixRoot, opts.invokingHome, opts.userSid, machine);
  if (!located.ok) return fail(located.code, located.message);
  if (platform === "win32") {
    try {
      systemToolPath("schtasks", "win32");
    } catch (err) {
      if (err instanceof SystemToolError) return fail(EX_CONFIG, err.message);
      throw err;
    }
  }
  const { paths } = located;
  const fixed = fixedPosix(platform === "win32" ? undefined : opts.posixRoot);
  const ops: PlanOp[] = [];
  if (platform === "win32") {
    ops.push(
      { op: "argv", argv: toolArgv("schtasks", ["/Change", "/TN", TASK_NAME, "/DISABLE"], "win32"), optional: true },
      { op: "argv", argv: toolArgv("schtasks", ["/End", "/TN", TASK_NAME], "win32"), optional: true },
      { op: "argv", argv: toolArgv("schtasks", ["/Delete", "/TN", TASK_NAME, "/F"], "win32"), optional: true },
    );
  } else if (platform === "linux") {
    ops.push(
      { op: "argv", argv: toolArgv("systemctl", ["stop", "verax"], "linux"), optional: true },
      { op: "argv", argv: toolArgv("systemctl", ["disable", "verax"], "linux"), optional: true },
      { op: "remove", path: fixed.systemdUnit },
      { op: "argv", argv: toolArgv("systemctl", ["daemon-reload"], "linux"), optional: true },
    );
  } else {
    ops.push(
      { op: "argv", argv: toolArgv("launchctl", ["bootout", `system/${DARWIN_LABEL}`], "darwin"), optional: true },
      { op: "remove", path: fixed.darwinPlist },
    );
  }
  if (platform === "win32" && paths.tokenPath !== "") {
    ops.push({ op: "remove", path: path.win32.dirname(paths.tokenPath) });
  }
  ops.push({ op: "remove", path: paths.codeDir });
  if (platform === "darwin") ops.push({ op: "remove", path: fixed.darwinMarker });
  if (!opts.keepState) ops.push({ op: "remove", path: paths.stateDir });
  if (platform === "win32" && opts.removeWinAccount) {
    ops.push({ op: "argv", argv: toolArgv("net", ["user", VERAX_SVC, "/delete"], "win32"), optional: true });
  }
  if (platform === "linux" && opts.removeLinuxUser && !opts.keepState) {
    ops.push({ op: "argv", argv: toolArgv("userdel", ["verax"], "linux"), optional: true });
  }
  if (platform === "linux" && opts.removeLinuxGroup && !opts.keepState) {
    ops.push({ op: "argv", argv: toolArgv("groupdel", ["verax"], "linux"), optional: true });
  }
  if (platform === "darwin" && opts.removeDarwinUser && !opts.keepState) {
    ops.push(dscl(["-delete", `/Users/${DARWIN_USER}`]));
  }
  if (platform === "darwin" && opts.removeDarwinGroup && !opts.keepState) {
    ops.push(dscl(["-delete", `/Groups/${DARWIN_USER}`]));
  }
  // Last: it says which account is the install's own.
  if (!opts.keepState && platform === "linux") ops.push({ op: "remove", path: fixed.linuxKeptMarker });
  if (!opts.keepState && platform === "darwin") ops.push({ op: "remove", path: fixed.darwinKeptMarker });
  return { ok: true, ops, ...paths };
}

function aceRightsKind(rights: string): "F" | "RX" | "other" {
  const parsed = sddlRightsMask(rights);
  if ("unknown" in parsed) return "other";
  const mask = parsed.mask;
  const full = (mask & 0x1f01ff) === 0x1f01ff || (mask & 0x10000000) !== 0;
  if (full) return "F";
  if ((mask & OBJECT_WRITE_MASK) !== 0) return "other";
  const readExec = /FR|FX|GR|GX|RX/.test(rights) || (mask & 0x1200a9) === 0x1200a9;
  if (readExec && mask !== 0) return "RX";
  if (rights === "RX") return "RX";
  return "other";
}

export function foreignAclPrincipals(text: string, svcSid?: string): string[] {
  const aces = parseSddlAces(text);
  if (aces === null) return ["unparsed"];
  const sid = svcSid?.trim().replace(/^\*/, "").toUpperCase() ?? "";
  const found: string[] = [];
  for (const ace of aces) {
    if (ace.inheritOnly || ace.type !== "A") continue;
    if (TRUSTED_WRITER_SIDS.has(ace.sid)) continue;
    if (sid !== "" && ace.sid === sid) continue;
    found.push(ace.sid);
  }
  return found;
}

export type ParsedAce = { principal: string; rights: "F" | "RX" | "other"; inheritOnly: boolean };

/** One SDDL allow/deny ACE. `(IO)` does not apply to the object. */
export function parseIcaclsAce(line: string): ParsedAce | null {
  const aces = parseSddlAces(line);
  const ace = aces?.[0];
  if (!ace) return null;
  return { principal: `*${ace.sid}`, rights: aceRightsKind(ace.rights), inheritOnly: ace.inheritOnly };
}

export function parseIcaclsAces(text: string): ParsedAce[] {
  const aces = parseSddlAces(text);
  if (aces === null) return [];
  return aces.filter((ace) => !ace.inheritOnly).map((ace) => ({
    principal: `*${ace.sid}`,
    rights: aceRightsKind(ace.rights),
    inheritOnly: false,
  }));
}

function aclRole(principal: string, svcSid?: string): "svc" | "admin" | "system" | "other" {
  const key = canonicalSid(principal) ?? principal.trim().replace(/^\*/, "").toUpperCase();
  const sid = svcSid?.trim().replace(/^\*/, "").toUpperCase() ?? "";
  if (sid !== "" && key === sid) return "svc";
  if (key === SID_ADMINISTRATORS) return "admin";
  if (key === SID_SYSTEM) return "system";
  if (key === SID_TRUSTED_INSTALLER) return "other";
  return "other";
}

/**
 * Code dir: service RX, Administrators F, SYSTEM F, nothing else.
 * State dir: service F, Administrators F, SYSTEM F, nothing else.
 */
export function verifyServiceAcl(
  text: string,
  kind: "code" | "state",
  opts?: { dir?: string; svcSid?: string; file?: string },
): { ok: true; aces: ParsedAce[] } | { ok: false; aces: ParsedAce[]; detail: string } {
  const aces = parseIcaclsAces(text);
  const expectedSvc = kind === "code" ? "RX" : "F";
  const label = opts?.file ?? (kind === "code" ? "code" : "state");
  const parsed = aces.map((ace) => `${ace.principal} ${ace.rights}`).join("\n");
  const fail = (why: string): { ok: false; aces: ParsedAce[]; detail: string } => ({
    ok: false,
    aces,
    detail: `${label} ACL mismatch: ${why}\n${parsed}`,
  });
  const ownerAces = parseSddlAces(text);
  const svcSidKey = opts?.svcSid?.trim().replace(/^\*/, "").toUpperCase() ?? "";
  if (ownerAces !== null && untrustedOwnerCanWrite(text, ownerAces, false, svcSidKey)) {
    return fail("owner can change the object");
  }
  if (aces.length === 0) return fail(opts?.file ? `empty ACL on ${opts.file}` : "empty ACL");
  const roles = aces.map((ace) => ({ ace, role: aclRole(ace.principal, opts?.svcSid) }));
  if (roles.some((row) => row.role === "other")) return fail("unexpected principal");
  const svc = roles.filter((row) => row.role === "svc");
  const admin = roles.filter((row) => row.role === "admin");
  const system = roles.filter((row) => row.role === "system");
  if (svc.length !== 1 || admin.length !== 1 || system.length !== 1) return fail("expected svc, Administrators, and SYSTEM");
  if (svc[0]!.ace.rights !== expectedSvc) return fail(`svc rights are ${svc[0]!.ace.rights}, expected ${expectedSvc}`);
  if (admin[0]!.ace.rights !== "F" || system[0]!.ace.rights !== "F") return fail("Administrators and SYSTEM must be F");
  return { ok: true, aces };
}

export function manifestMismatches(manifest: string, hashOf: (rel: string) => string | null): string[] {
  const bad: string[] = [];
  for (const raw of manifest.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const sp = line.indexOf("  ");
    if (sp < 0) continue;
    const hex = line.slice(0, sp).trim();
    const rel = line.slice(sp + 2).trim();
    const got = hashOf(rel);
    if (got === null || got.toLowerCase() !== hex.toLowerCase()) bad.push(rel);
  }
  return bad;
}

export type BoundaryCheck = { id: string; level: "ok" | "fail"; detail: string };

function adminOrSystem(owner: string): boolean {
  const sid = canonicalSid(owner);
  if (sid === SID_ADMINISTRATORS || sid === SID_SYSTEM || sid === SID_TRUSTED_INSTALLER) return true;
  const n = owner.trim().toLowerCase();
  return n === "builtin\\administrators" || n === "nt authority\\system" || n === "administrators" || n === "system";
}

/** True when the root SDDL is missing or grants a write to a SID outside Administrators and SYSTEM. */
function rootDaclRejected(text: string): boolean {
  return windowsUserCanWrite(text);
}

export function installedBoundaryChecks(input: {
  codeDir: string;
  stateDir: string;
  manifest: string | null;
  hashOf: (rel: string) => string | null;
  aclText?: string;
  /** Windows icacls of the code directory. Same verifier as the state ACL, with svc RX. */
  codeAclText?: string;
  /** icacls of files inside the state or code tree. Inherited ACEs count. An empty DACL fails, naming the file. */
  fileAcls?: { path: string; text: string; kind: "code" | "state" }[];
  /** Service SID, so a read-back ACE named `*S-1-...` matches verax-svc. */
  svcSid?: string;
  mode?: number;
  owner?: string;
  /** Group name of the state directory. macOS expects `_verax`. */
  ownerGroup?: string;
  codeOwner?: string;
  codeMode?: number;
  /** Windows owner names for the state and code directories. */
  winOwners?: { state?: string; code?: string };
  /** icacls of `%ProgramData%\\Verax`. A Users or CREATOR OWNER write ACE fails. */
  rootAclText?: string;
  rootDir?: string;
  markerPresent?: boolean;
  /** `install.json` `source`. `tarballs` is release testing, not the registry. */
  installSource?: string;
  autostart: boolean;
}): BoundaryCheck[] {
  const checks: BoundaryCheck[] = [
    { id: "install-code", level: "ok", detail: `code ${input.codeDir}` },
  ];
  if (input.manifest === null) {
    checks.push({ id: "install-manifest", level: "fail", detail: `MANIFEST.sha256 is missing under ${input.codeDir}` });
  } else {
    const bad = manifestMismatches(input.manifest, input.hashOf);
    if (bad.length === 0) {
      checks.push({ id: "install-manifest", level: "ok", detail: "every file matches MANIFEST.sha256" });
    } else {
      for (const rel of bad) {
        checks.push({ id: "install-manifest", level: "fail", detail: `manifest mismatch ${rel}` });
      }
    }
  }
  if (input.aclText !== undefined) {
    const verdict = verifyServiceAcl(input.aclText, "state", { dir: input.stateDir, svcSid: input.svcSid });
    if (verdict.ok) {
      checks.push({ id: "install-acl", level: "ok", detail: "state ACL names only verax-svc, Administrators, and SYSTEM" });
    } else {
      checks.push({ id: "install-acl", level: "fail", detail: verdict.detail });
      for (const ace of verdict.aces) {
        if (aclRole(ace.principal, input.svcSid) === "other") {
          checks.push({ id: "install-acl", level: "fail", detail: `state ACL names ${ace.principal}` });
        }
      }
    }
  }
  if (input.codeAclText !== undefined) {
    const verdict = verifyServiceAcl(input.codeAclText, "code", { dir: input.codeDir, svcSid: input.svcSid });
    checks.push(
      verdict.ok
        ? { id: "install-code-acl", level: "ok", detail: "code ACL is verax-svc RX, Administrators F, and SYSTEM F" }
        : { id: "install-code-acl", level: "fail", detail: verdict.detail },
    );
  }
  for (const file of input.fileAcls ?? []) {
    const verdict = verifyServiceAcl(file.text, file.kind, { dir: file.path, svcSid: input.svcSid, file: file.path });
    const id = file.kind === "code" ? "install-code-acl" : "install-acl";
    checks.push(
      verdict.ok
        ? { id, level: "ok", detail: `${file.path} ACL names only verax-svc, Administrators, and SYSTEM` }
        : { id, level: "fail", detail: verdict.detail },
    );
  }
  if (input.mode !== undefined) {
    const bits = input.mode & 0o777;
    const ownerOk = input.owner === undefined || input.owner === "verax" || input.owner === "_verax";
    const groupOk = input.ownerGroup === undefined || input.ownerGroup === "verax" || input.ownerGroup === "_verax";
    if (bits !== 0o700) {
      checks.push({ id: "install-mode", level: "fail", detail: `state mode ${bits.toString(8)} is not 0700` });
    } else if (!ownerOk) {
      checks.push({ id: "install-mode", level: "fail", detail: `state owner ${input.owner} is not verax` });
    } else if (!groupOk) {
      checks.push({ id: "install-mode", level: "fail", detail: `state group ${input.ownerGroup} is not _verax` });
    } else {
      const who = input.owner === undefined ? "" : ` owner ${input.owner}`;
      checks.push({ id: "install-mode", level: "ok", detail: `state mode 0700${who}` });
    }
  } else if (input.owner !== undefined && input.owner !== "verax" && input.owner !== "_verax") {
    checks.push({ id: "install-mode", level: "fail", detail: `state owner ${input.owner} is not verax` });
  }
  if (input.codeMode !== undefined || input.codeOwner !== undefined) {
    const bits = input.codeMode === undefined ? undefined : input.codeMode & 0o777;
    if (bits !== undefined && (bits & 0o022) !== 0) {
      checks.push({ id: "install-code-mode", level: "fail", detail: `code mode ${bits.toString(8)} is group or other writable` });
    } else if (input.codeOwner !== undefined && input.codeOwner !== "root") {
      checks.push({ id: "install-code-mode", level: "fail", detail: `code owner ${input.codeOwner} is not root` });
    } else {
      checks.push({
        id: "install-code-mode",
        level: "ok",
        detail: input.codeOwner === undefined ? "code directory is not group or other writable" : `code owner ${input.codeOwner}`,
      });
    }
  }
  if (input.winOwners !== undefined) {
    const named: [string, string | undefined][] = [
      ["state", input.winOwners.state],
      ["code", input.winOwners.code],
    ];
    for (const [label, owner] of named) {
      if (owner === undefined || owner === "") {
        checks.push({ id: "install-owner", level: "fail", detail: `${label} owner is not Administrators or SYSTEM` });
        continue;
      }
      if (!adminOrSystem(owner)) {
        checks.push({ id: "install-owner", level: "fail", detail: `${label} owner ${owner} is not Administrators or SYSTEM` });
      } else {
        checks.push({ id: "install-owner", level: "ok", detail: `${label} owner ${owner}` });
      }
    }
  }
  if (input.rootAclText !== undefined) {
    const bad = rootDaclRejected(input.rootAclText);
    checks.push(
      bad
        ? { id: "install-root-acl", level: "fail", detail: refuseAcl(input.rootAclText, `root ACL grants write to a non-administrator on ${input.rootDir ?? "the Verax root"}`) }
        : { id: "install-root-acl", level: "ok", detail: "root ACL names only Administrators and SYSTEM" },
    );
  }
  if (input.markerPresent === false) {
    checks.push({ id: "install-marker", level: "fail", detail: "install.json is missing" });
  } else if (input.markerPresent === true) {
    checks.push({ id: "install-marker", level: "ok", detail: "install.json is present" });
  }
  if (input.installSource === "tarballs") {
    checks.push({
      id: "install-source",
      level: "fail",
      detail: "code was not installed from the registry (release testing only)",
    });
  }
  checks.push({
    id: "install-autostart",
    level: input.autostart ? "ok" : "fail",
    detail: input.autostart ? "autostart entry exists" : "autostart entry is missing",
  });
  return checks;
}

export function directoryAccess(dir: string): "ok" | "missing" | "unreadable" {
  try {
    accessSync(dir, constants.R_OK);
    return "ok";
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return "missing";
    return "unreadable";
  }
}

/** How long each of the two tools below may take. An idle machine needs a tenth of a second. */
const ELEVATION_ANSWER_MS = 30_000;

/** Every command asks this before it says a word, so a tool that hangs must not keep it silent for good. */
export function defaultElevated(platform: NodeJS.Platform = process.platform, spawn: ToolSpawn = defaultToolSpawn): boolean {
  if (platform !== "win32") return typeof process.getuid === "function" && process.getuid() === 0;
  const opts: ToolSpawnOpts = { encoding: "utf8", windowsHide: true, shell: false, env: systemToolEnv("win32"), timeout: ELEVATION_ANSWER_MS };
  if (spawn(requireSystemTool("net", "win32"), ["session"], { ...opts, stdio: "ignore" }).status === 0) return true;
  const whoami = requireSystemTool("whoami", "win32");
  const groups = spawn(whoami, ["/groups"], opts);
  if ((groups.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
    throw new SystemToolError(`refusing: ${whoami} did not say within ${ELEVATION_ANSWER_MS / 1000} s whether this process is elevated`);
  }
  return `${groups.stdout ?? ""}`.includes("S-1-16-12288");
}

/** System tools take the planned env whole. Other commands keep the process env, with the caller's TEMP removed. */
function spawnEnvFor(name: string, planned?: NodeJS.ProcessEnv): NodeJS.ProcessEnv | undefined {
  if (!planned) return undefined;
  if (SYSTEM_TOOL_NAMES.has(name)) return planned;
  const merged: NodeJS.ProcessEnv = { ...process.env };
  delete merged.TEMP;
  delete merged.TMP;
  delete merged.TMPDIR;
  return { ...merged, ...planned };
}

export function defaultExec(argv: string[], stdin?: string, env?: NodeJS.ProcessEnv, cwd?: string): ExecResult {
  const head = argv[0] ?? "";
  const name = systemToolName(head);
  const input = stdin === undefined ? {} : { input: stdin };
  const place = cwd ? { cwd } : {};
  const spawnEnv = isNpmArgv(argv) ? (env ?? {}) : spawnEnvFor(name, env);
  if (!SYSTEM_TOOL_NAMES.has(name)) {
    const ran = spawnSync(head, argv.slice(1), {
      encoding: "utf8",
      windowsHide: true,
      shell: false,
      ...(spawnEnv ? { env: spawnEnv } : {}),
      ...place,
      ...input,
    });
    return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
  }
  let file: string;
  try {
    file = requireSystemTool(name);
  } catch (err) {
    const message = err instanceof Error ? err.message : "system tool missing";
    // That number says that the tool is not there. One that could not be looked at may be.
    return { status: err instanceof SystemToolError ? EX_CONFIG : 1, stderr: `${message}\n` };
  }
  // ausearch reads stdin when it is not a tty and is not given --input-logs, and then it hangs.
  // Close stdin. Callers still pass --input-logs and never pass an input string.
  const stdinClosed: { stdio?: StdioOptions } = name === "ausearch" && stdin === undefined ? { stdio: ["ignore", "pipe", "pipe"] } : {};
  const ran = spawnSync(file, argv.slice(1), {
    encoding: "utf8",
    windowsHide: true,
    shell: false,
    env: spawnEnv ?? systemToolEnv(),
    ...place,
    ...input,
    ...stdinClosed,
  });
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
}

function packageRootFrom(start: string, name: string): string | null {
  let dir = start;
  for (let i = 0; i < 8; i += 1) {
    const pkg = path.join(dir, "package.json");
    if (existsSync(pkg)) {
      try {
        const parsed = JSON.parse(readFileSync(pkg, "utf8")) as { name?: string };
        if (parsed.name === name) return dir;
      } catch {
        // keep walking
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function runningBodyVersion(): string | null {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const root = packageRootFrom(here, "@verax-ai/body") ?? path.join(here, "..");
  try {
    const parsed = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as { version?: string };
    const version = parsed.version?.trim() ?? "";
    return version === "" ? null : version;
  } catch {
    return null;
  }
}

export function discoverLayout(
  execPath = process.execPath,
  platform: NodeJS.Platform = process.platform,
): { execPath: string; bodyVersion: string; npmCli: string } | { error: string } {
  const bodyVersion = runningBodyVersion();
  if (!bodyVersion) return { error: "verax install cannot read the running body version" };
  const plat: InstallPlatform = platform === "win32" ? "win32" : platform === "darwin" ? "darwin" : "linux";
  return { execPath, bodyVersion, npmCli: npmCliPath(execPath, plat) };
}

/** The words of `verax uninstall`, as the command reads them. */
export function parseUninstallArgs(argv: readonly string[]): { error?: string; force: boolean; keepState: boolean } {
  const body = argv[0] === "uninstall" ? argv.slice(1) : argv;
  const parsed = parseFlag(body, "--unused");
  if (parsed.error) return { error: parsed.error, force: parsed.force, keepState: parsed.keepState };
  if (parsed.rest.length > 0) return { error: "verax uninstall [--keep-state]", force: parsed.force, keepState: parsed.keepState };
  return { force: parsed.force, keepState: parsed.keepState };
}

function parseFlag(argv: readonly string[], name: string): { value?: string; error?: string; force: boolean; keepState: boolean; rest: string[] } {
  let force = false;
  let keepState = false;
  let value: string | undefined;
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === "--force") {
      force = true;
      continue;
    }
    if (a === "--keep-state") {
      keepState = true;
      continue;
    }
    if (a === name) {
      const raw = argv[i + 1] ?? "";
      i += 1;
      if (raw === "" || raw.startsWith("-")) return { error: `${name} needs a value`, force, keepState, rest };
      value = raw;
      continue;
    }
    if (a.startsWith("-")) return { error: `flag-unknown:${a}`, force, keepState, rest };
    rest.push(a);
  }
  return { value, force, keepState, rest };
}

export function parseInstallArgs(
  argv: readonly string[],
): {
  port?: number;
  days: number;
  force: boolean;
  fromTarballs?: string;
  operatorDoor?: OperatorDoorConfig;
  /** Null with --no-panel. */
  panelPort?: number | null;
} | { error: string } {
  const body = argv[0] === "install" ? argv.slice(1) : argv;
  let port: number | undefined;
  let days = DEFAULT_DAYS;
  let force = false;
  let fromTarballs: string | undefined;
  let operatorDoor: OperatorDoorConfig | undefined;
  let panelPort: number | undefined;
  let noPanel = false;
  for (let i = 0; i < body.length; i += 1) {
    const a = body[i]!;
    if (a === "--operator-door") {
      const door = parseOperatorDoorFlag(body[i + 1]);
      i += 1;
      if ("error" in door) return door;
      operatorDoor = door.value;
      continue;
    }
    if (a === "--force") {
      force = true;
      continue;
    }
    if (a === "--no-panel") {
      noPanel = true;
      continue;
    }
    if (a === "--from-tarballs") {
      const raw = body[i + 1] ?? "";
      i += 1;
      if (raw === "" || raw.startsWith("-")) return { error: "--from-tarballs needs a directory" };
      fromTarballs = raw;
      continue;
    }
    if (a === "--port" || a === "--days" || a === "--panel-port") {
      const raw = body[i + 1] ?? "";
      i += 1;
      if (!/^[0-9]+$/.test(raw)) {
        return {
          error:
            a === "--days"
              ? "--days wants an integer from 1 to 90"
              : a === "--panel-port"
                ? "--panel-port wants an integer from 1024 to 65535"
                : "--port wants an integer from 1024 to 65535",
        };
      }
      if (a === "--port") port = Number(raw);
      else if (a === "--panel-port") panelPort = Number(raw);
      else days = Number(raw);
      continue;
    }
    return { error: `flag-unknown:${a}` };
  }
  if (port !== undefined && (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT)) {
    return { error: "--port wants an integer from 1024 to 65535" };
  }
  if (panelPort !== undefined && (!Number.isInteger(panelPort) || panelPort < MIN_PORT || panelPort > MAX_PORT)) {
    return { error: "--panel-port wants an integer from 1024 to 65535" };
  }
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
    return { error: "--days wants an integer from 1 to 90" };
  }
  if (operatorDoor && port !== undefined && operatorDoor.bindPort === port) {
    return { error: `--operator-door listens on ${operatorDoor.bindPort}, which --port has taken` };
  }
  if (panelPort !== undefined && noPanel) return { error: "--panel-port and --no-panel cannot be used together" };
  if (panelPort !== undefined && port !== undefined && panelPort === port) {
    return { error: `--panel-port listens on ${panelPort}, which --port has taken` };
  }
  if (panelPort !== undefined && operatorDoor && operatorDoor.bindPort === panelPort) {
    return { error: `--panel-port listens on ${panelPort}, which --operator-door has taken` };
  }
  if (panelPort !== undefined && operatorDoor?.rpID === "localhost") {
    return { error: "--panel-port opens the panel at localhost, where no operator door stands beside it: leave one of the two flags out, or name in --operator-door the https origin another device opens" };
  }
  return {
    port,
    days,
    force,
    ...(fromTarballs ? { fromTarballs } : {}),
    ...(operatorDoor ? { operatorDoor } : {}),
    ...(noPanel ? { panelPort: null } : panelPort !== undefined ? { panelPort } : {}),
  };
}

/** Hash name of each file line in `MANIFEST.sha256`. */
export const INSTALL_MANIFEST_HASH = "sha256";

const hashBytes = (bytes: string | Buffer): string => createHash(INSTALL_MANIFEST_HASH).update(bytes).digest("hex");
const hashFile = (file: string): string => hashBytes(readFileSync(file));

/** A line for each file under `dir`. */
function manifestLines(dir: string): string[] {
  const files: string[] = [];
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      const full = path.join(current, name);
      if (name === "MANIFEST.sha256" && current === dir) continue;
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) files.push(path.relative(dir, full).split(path.sep).join("/"));
    }
  };
  walk(dir);
  files.sort();
  return files.map((rel) => `${hashFile(path.join(dir, ...rel.split("/")))}  ${rel}`);
}

function writeManifest(dir: string): void {
  let lines: string[] | null = null;
  for (let attempt = 0; lines === null; attempt += 1) {
    try {
      lines = manifestLines(dir);
    } catch (err) {
      // A scanner puts files of its own there and takes them away. One that went between its name and its content is looked for again.
      if (attempt >= 20 || (err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }
  // Whole or not there: what it does not name is taken for the administrator's own.
  writeFileAtomic(path.join(dir, "MANIFEST.sha256"), `${lines.join("\n")}\n`, undefined, 0o644);
}

/**
 * Written after the list, or left by an install that was stopped: each name only where an install of that platform puts
 * it. On macOS the marker is one level up; on Windows it and the panel's record are elsewhere.
 */
const OWN_LEFTOVER: Record<InstallPlatform, RegExp> = {
  win32: /^MANIFEST\.sha256(\.[0-9]+\.[0-9a-f]{16}\.tmp)?$/,
  linux: /^(install\.json|MANIFEST\.sha256|panel\.json)(\.[0-9]+\.[0-9a-f]{16}\.tmp)?$/,
  darwin: /^(MANIFEST\.sha256|panel\.json)(\.[0-9]+\.[0-9a-f]{16}\.tmp)?$/,
};

/** On macOS, what an install that was stopped leaves beside the code: its working directory, or a marker. An administrator can have files of their own there. */
function leftBesideCode(file: string): boolean {
  const name = path.posix.basename(file);
  return /^\.install-tmp-[0-9a-f]{32}$/.test(name)
    ? lookAt(file)?.isDirectory() === true
    : /^install\.json\.[0-9]+\.[0-9a-f]{16}\.tmp$/.test(name) && lookAt(file)?.isFile() === true;
}

/**
 * What the install's list says of each file. Null without a whole one: it is gone, or an older release was stopped in writing
 * it. The list goes by name, and its last one is the `package.json` that npm puts beside the packages.
 */
function codeList(codeDir: string): Map<string, string> | null {
  const file = path.join(codeDir, "MANIFEST.sha256");
  if (!stands(file)) return null;
  const lines = readFileSync(file, "utf8").split("\n");
  if (lines.pop() !== "" || !lines.every((line) => /^[0-9a-f]{64} {2}./.test(line))) return null;
  const list = new Map(lines.map((line) => [line.slice(66), line.slice(0, 64)]));
  return list.has("package.json") ? list : null;
}

/** Whether the file is gone within half a second. A scanner puts copies of its own beside the files it looks at, and takes them away. */
function goesAway(file: string): boolean {
  for (let waited = 0; stands(file); waited += 50) {
    if (waited >= 500) return false;
    waitMs(50);
  }
  return true;
}

/**
 * The refusal for the first file in the code directory that is not as the install left it. An uninstall takes the
 * directory away whole, and rules of the administrator's own would go with it, in a file of their own or in one
 * that came with a package. Null also without a whole list: then nothing can be told, and an uninstall that keeps the
 * state keeps the directory too, beside its place.
 */
export function foreignFileRefusal(codeDir: string, platform: NodeJS.Platform = process.platform): string | null {
  const leftover = OWN_LEFTOVER[platform === "win32" || platform === "darwin" ? platform : "linux"];
  let at = path.join(codeDir, "MANIFEST.sha256");
  let known: Map<string, string> | null = null;
  // A record is ours when it reads as ours. Releases up to 0.13.1 wrote no panel.json, and one can be somebody's.
  const own = (rel: string, full: string): boolean =>
    !leftover.test(rel) ? known?.has(rel) === true && known.get(rel) === hashFile(full)
    : (rel !== "install.json" && rel !== PANEL_RECORD_FILE) || isRecord(full);
  const walk = (dir: string): string | null => {
    at = dir;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      at = path.join(dir, entry.name);
      const rel = path.relative(codeDir, at).split(path.sep).join("/");
      const found = entry.isDirectory() ? walk(at) : own(rel, at) ? null : at;
      if (found) return found;
    }
    return null;
  };
  try {
    known = codeList(codeDir);
    if (known === null) return null;
    let found = walk(codeDir);
    // One that is gone again can stand there under another name, so the whole directory is looked at anew.
    for (let again = 0; found !== null && again < 5 && goesAway(found); again += 1) found = walk(codeDir);
    return found && `refusing: ${terminalText(found)} is not of the install, or was changed after it, and an uninstall removes the whole directory. Move it; if verax.env names it, write its new path there`;
  } catch (err) {
    // The directory itself has the list in it, which says what is of the install: nobody is told to move that one.
    if (at === codeDir) return `refusing: ${terminalText(at)} could not be read (${(err as NodeJS.ErrnoException).code}). Run the same command again`;
    return `refusing: ${terminalText(at)} could not be read. ${READ_AGAIN}`;
  }
}

function applyLeafMode(target: string, mode: number): void {
  if (process.platform === "win32") return;
  try {
    chmodSync(target, mode);
  } catch {
    // The platform does not honour the mode bit.
  }
}

/**
 * Ancestors created along the way are 0755. Only `target` receives `mode`.
 * An existing real directory is kept and receives `mode`. A symlink or a file is EEXIST:
 * this run must not follow a link into a directory it did not create.
 */
/**
 * Create one directory. By default an existing target is EEXIST: the installer relies on that to
 * refuse a directory someone planted between its check and this call. `existingOk` (init --force)
 * keeps an existing real directory that this process's user owns. True when this call made it.
 */
export function mkdirLeaf(target: string, mode: number, opts: { existingOk?: boolean } = {}, made: string[] = []): boolean {
  const parent = path.dirname(target);
  if (parent !== target && !stands(parent)) mkdirLeaf(parent, 0o755, {}, made);
  let listed: ReturnType<typeof lstatSync> | undefined;
  try {
    listed = lstatSync(target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (listed) {
    const ownUid = typeof process.getuid === "function" ? process.getuid() : undefined;
    const ownedHere = ownUid === undefined || listed.uid === ownUid;
    if (opts.existingOk !== true || listed.isSymbolicLink() || !listed.isDirectory() || !ownedHere) {
      const error = new Error(`EEXIST: file already exists, mkdir '${target}'`) as NodeJS.ErrnoException;
      error.code = "EEXIST";
      error.syscall = "mkdir";
      throw error;
    }
    applyLeafMode(target, mode);
    return false;
  }
  makeDir(target, mode);
  made.push(target);
  applyLeafMode(target, mode);
  return true;
}

/** True when the body answered /healthz with this install's nonce. A bare 200 is not the service. */
export function healthzProvesService(body: string, nonce: string): boolean {
  try {
    const parsed = JSON.parse(body) as { ok?: unknown; nonce?: unknown };
    return parsed.ok === true && parsed.nonce === nonce;
  } catch {
    return false;
  }
}

function healthOnce(port: number, nonce: string): Promise<boolean> {
  return new Promise((resolve) => {
    const req = get({ host: "127.0.0.1", port, path: "/healthz", timeout: 1_000 }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        if (res.statusCode !== 200) {
          resolve(false);
          return;
        }
        resolve(healthzProvesService(Buffer.concat(chunks).toString("utf8"), nonce));
      });
    });
    req.once("timeout", () => {
      req.destroy();
      resolve(false);
    });
    req.once("error", () => resolve(false));
  });
}

/** Bind and release. False when something is already listening. */
export function loopbackPortFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = createNetServer();
    server.once("error", () => resolve(false));
    server.listen(port, "127.0.0.1", () => {
      server.close(() => resolve(true));
    });
  });
}

export function serviceHealthIsNonce(port: number, nonce: string, timeoutMs = 1_000): Promise<boolean> {
  return waitHealth(port, timeoutMs, { stdout: { write() { return undefined; } }, stderr: { write() { return undefined; } } }, nonce);
}

async function waitPanel(record: PanelRecord, timeoutMs: number): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if ((await askPanelIdentity(record)) === "yes") return true;
    const left = timeoutMs - (Date.now() - start);
    if (left <= 0) break;
    await new Promise((r) => setTimeout(r, Math.min(200, left)));
  }
  return false;
}

async function waitHealth(port: number, timeoutMs: number, io: InstallIo, nonce: string): Promise<boolean> {
  const start = Date.now();
  let nextMark = 10_000;
  while (Date.now() - start < timeoutMs) {
    if (await healthOnce(port, nonce)) return true;
    const elapsed = Date.now() - start;
    while (elapsed >= nextMark && nextMark < timeoutMs) {
      io.stderr.write(`waiting for the body (${nextMark / 1000} s)...\n`);
      nextMark += 10_000;
    }
    const left = timeoutMs - (Date.now() - start);
    if (left <= 0) break;
    const untilMark = nextMark - (Date.now() - start);
    await new Promise((r) => setTimeout(r, Math.min(200, left, Math.max(untilMark, 1))));
  }
  return false;
}

function argvSecrets(argv: readonly string[]): string[] {
  const secrets: string[] = [];
  const rp = argv.indexOf("/RP");
  if (rp >= 0 && argv[rp + 1] && !argv[rp + 1]!.startsWith("/")) secrets.push(argv[rp + 1]!);
  if (systemToolName(argv[0] ?? "") === "net") {
    const at = argv.indexOf(VERAX_SVC);
    const next = argv[at + 1];
    if (at >= 0 && next && !next.startsWith("/")) secrets.push(next);
  }
  return secrets;
}

function stderrHasErrorMark(stderr: string): boolean {
  return stderr.split(/\r?\n/).some((line) => line.startsWith(PS_ERROR_MARK));
}

function powershellScriptStep(argv: readonly string[], stdin?: string): boolean {
  if (systemToolName(argv[0] ?? "") !== "powershell") return false;
  if (stdin !== undefined) return true;
  return argv.some((arg) => arg.includes("$ErrorActionPreference = 'Stop'"));
}

function redactSecrets(detail: string, argv: readonly string[], stdin?: string): string {
  let out = detail;
  for (const secret of argvSecrets(argv)) out = out.split(secret).join("[redacted]");
  const line = stdin?.replace(/\r?\n$/, "") ?? "";
  if (line !== "") out = out.split(line).join("[redacted]");
  return out;
}

function parentsOf(dir: string, platform: InstallPlatform): string[] {
  const norm = platform === "win32" ? path.win32.normalize(dir) : path.posix.normalize(dir);
  const root = platform === "win32" ? path.win32.parse(norm).root : "/";
  const dirs: string[] = [];
  let current = norm;
  for (;;) {
    dirs.push(current);
    if (current === root) break;
    const parent = platform === "win32" ? path.win32.dirname(current) : path.posix.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return dirs;
}

function ownerModeLine(platform: InstallPlatform, dir: string, exec: (argv: string[]) => ExecResult): string {
  if (platform === "win32") {
    const ran = exec(toolArgv("powershell", [
      "-NoProfile",
      "-Command",
      aclOwnerCommand(dir),
    ], "win32"));
    const owner = (ran.stdout ?? "").trim().split(/\r?\n/).filter((line) => line.trim() !== "").pop() ?? (ran.stderr ?? "").trim();
    return `${owner} ntfs ${dir}`;
  }
  const fmt = platform === "darwin" ? ["-f", "%Su|%p|%N", dir] : ["-c", "%U|%a|%n", dir];
  const ran = exec(toolArgv("stat", fmt, platform));
  const text = (ran.stdout ?? "").trim();
  const first = text.indexOf("|");
  const second = text.indexOf("|", first + 1);
  if (first < 0 || second < 0) return `${(ran.stderr || text || "stat failed").trim()} ${dir}`;
  const owner = text.slice(0, first);
  const raw = text.slice(first + 1, second);
  const name = text.slice(second + 1);
  const parsed = Number.parseInt(raw, 8);
  const mode = platform === "darwin" && Number.isFinite(parsed)
    ? (parsed & 0o777).toString(8).padStart(4, "0")
    : raw.padStart(4, "0");
  return `${owner} ${mode} ${name}`;
}

/** For an administrator's terminal, out of a file the service's account can write to. */
function tailFile(file: string, n: number): string | null {
  try {
    return terminalLines(cappedTail(readFileSync(file, "utf8"), n));
  } catch {
    return null;
  }
}

const NPM_FAIL_TAIL = 80;
/** How often `npm audit signatures` is asked before its refusal stands. */
const AUDIT_TRIES = 3;

/** Last `n` lines. A trailing newline is kept and does not count as an extra line. */
function cappedTail(text: string, n: number): string {
  const lines = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const tail = lines.slice(-n).join("\n");
  return tail === "" ? "" : `${tail}\n`;
}

function newestNpmDebugLog(tempDir: string, platform: InstallPlatform): string | null {
  const p = platform === "win32" ? path.win32 : path.posix;
  const logsDir = p.join(npmConfigPaths(tempDir, platform).cache, "_logs");
  let names: string[];
  try {
    names = readdirSync(logsDir);
  } catch {
    return null;
  }
  let best: { file: string; mtime: number } | null = null;
  for (const name of names) {
    if (!name.endsWith("-debug-0.log")) continue;
    const file = p.join(logsDir, name);
    let mtime = 0;
    try {
      mtime = statSync(file).mtimeMs;
    } catch {
      continue;
    }
    if (!best || mtime >= best.mtime) best = { file, mtime };
  }
  return best?.file ?? null;
}

/**
 * npm stdout+stderr, the newest cache debug log, then the code dir,
 * node_modules when it exists, and the private temp. Windows prints icacls.
 * POSIX prints `ls -ld` and the stat owner/mode line. Called before that temp is removed.
 */
function reportNpmFailure(
  platform: NodeJS.Platform,
  tempDir: string | undefined,
  argv: readonly string[],
  ran: ExecResult,
  exec: ToolExec,
  io: InstallIo,
): void {
  const plat: InstallPlatform = platform === "win32" ? "win32" : platform === "darwin" ? "darwin" : "linux";
  const combined = redactSecrets(`${ran.stdout ?? ""}${ran.stderr ?? ""}`, argv);
  const tail = cappedTail(combined, NPM_FAIL_TAIL);
  if (tail !== "") io.stderr.write(tail);
  if (tempDir) {
    const log = newestNpmDebugLog(tempDir, plat);
    const logged = log ? tailFile(log, NPM_FAIL_TAIL) : null;
    if (logged) io.stderr.write(logged.endsWith("\n") ? logged : `${logged}\n`);
  }
  const prefixAt = argv.indexOf("--prefix");
  const codeDir = prefixAt >= 0 ? (argv[prefixAt + 1] ?? "") : "";
  const pathFor = plat === "win32" ? path.win32 : path.posix;
  const targets: string[] = [];
  if (codeDir !== "") {
    targets.push(codeDir);
    const modules = pathFor.join(codeDir, "node_modules");
    if (existsSync(modules)) targets.push(modules);
  }
  if (tempDir) targets.push(tempDir);
  for (const dir of targets) {
    if (plat === "win32") {
      const acl = exec(toolArgv("icacls", [dir], "win32"));
      const text = `${acl.stdout ?? ""}${acl.stderr ?? ""}`;
      io.stderr.write(text.endsWith("\n") || text === "" ? text : `${text}\n`);
      continue;
    }
    const lsBin = plat === "darwin" ? "/bin/ls" : systemToolPath("ls", plat);
    const ls = exec([lsBin, "-ld", dir]);
    const lsText = `${ls.stdout ?? ""}${ls.stderr ?? ""}`;
    io.stderr.write(lsText.endsWith("\n") || lsText === "" ? lsText : `${lsText}\n`);
    io.stderr.write(`${ownerModeLine(plat, dir, exec)}\n`);
  }
}

function portLines(text: string, port: number): string {
  const re = new RegExp(`:${port}(?!\\d)`);
  const lines = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n").filter((line) => re.test(line));
  return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}

/** `ss` or `lsof` at a fixed absolute path. Absent tools are named and skipped. */
function writeListenerTool(
  io: InstallIo,
  exec: (argv: string[]) => ExecResult,
  candidates: readonly string[],
  args: readonly string[],
  port: number,
): void {
  const bin = candidates.find((candidate) => existsSync(candidate));
  if (!bin) {
    io.stderr.write(`not present: ${candidates[0]}\n`);
    return;
  }
  const ran = exec([bin, ...args]);
  io.stderr.write(`${[bin, ...args].join(" ")}\n`);
  const matched = portLines(`${ran.stdout ?? ""}\n${ran.stderr ?? ""}`, port);
  const raw = `${ran.stdout ?? ""}${ran.stderr ?? ""}`;
  const text = matched !== "" ? matched : raw;
  io.stderr.write(text.endsWith("\n") || text === "" ? text : `${text}\n`);
}

/**
 * `getenforce` through the injected exec.
 * A missing binary, a non-zero status, or an empty answer is not "no SELinux":
 * read `/sys/fs/selinux/enforce` (1 = enforcing, 0 = permissive) before that conclusion.
 */
function selinuxMode(exec: (argv: string[]) => ExecResult): string | null {
  const ran = exec(toolArgv("getenforce", [], "linux"));
  if ((ran.status ?? 1) === 0) {
    const mode = (ran.stdout ?? "").trim();
    if (mode !== "") return mode;
  }
  const flag = exec(["/bin/cat", "/sys/fs/selinux/enforce"]);
  if ((flag.status ?? 1) !== 0) return null;
  const value = (flag.stdout ?? "").trim();
  if (value === "1") return "Enforcing";
  if (value === "0") return "Permissive";
  return null;
}

function serviceMainPid(exec: (argv: string[]) => ExecResult): string | null {
  const ran = exec(toolArgv("systemctl", ["show", "verax", "-p", "MainPID", "--value"], "linux"));
  const pid = (ran.stdout ?? "").trim();
  if ((ran.status ?? 1) !== 0 || !/^[1-9]\d*$/.test(pid)) return null;
  return pid;
}

/** Live label from `ps`, then `/proc/<pid>/attr/current` when ps has nothing. */
function serviceSelinuxLabel(exec: (argv: string[]) => ExecResult): string | null {
  const pid = serviceMainPid(exec);
  if (pid === null) return null;
  const ran = exec(toolArgv("ps", ["-o", "label=", "-p", pid], "linux"));
  const label = (ran.stdout ?? "").trim();
  if ((ran.status ?? 1) === 0 && label.includes(":")) return label;
  try {
    const text = readFileSync(`/proc/${pid}/attr/current`, "utf8").replace(/\0/g, "").trim();
    return text.includes(":") ? text : null;
  } catch {
    return null;
  }
}

function selinuxType(label: string): string {
  return label.split(":")[2] ?? "";
}

/** systemd can only domain-transition from these entrypoint types. `lib_t` is not one of them. */
const SELINUX_NODE_TYPES = new Set(["bin_t", "usr_t"]);

function selinuxNodeFix(node: string): string {
  return `Either install Node from your distribution (dnf install nodejs), or label this one: sudo semanage fcontext -a -t bin_t '${node}' && sudo restorecon -v '${node}'`;
}

function selinuxNodeSentence(node: string, type: string): string {
  return `SELinux is enforcing and ${node} is labelled ${type}; systemd services can only start Node labelled bin_t or usr_t. ${selinuxNodeFix(node)}`;
}

/** `stat -c %C` through the injected exec. Empty when the tool fails or prints no type. */
function selinuxFileType(exec: (argv: string[]) => ExecResult, file: string): string {
  const ran = exec(toolArgv("stat", ["-c", "%C", file], "linux"));
  if ((ran.status ?? 1) !== 0) return "";
  const token = (ran.stdout ?? "").trim().split(/\s+/)[0] ?? "";
  return selinuxType(token);
}

/**
 * Enforcing only, and only before install creates anything.
 * Permissive and Disabled are not a check. A missing getenforce still reads the kernel flag.
 * Returns the refusal line, or null when the Node label may start a service.
 */
export function linuxSelinuxNodeRefusal(
  exec: (argv: string[]) => ExecResult,
  nodePath: string,
): string | null {
  if (selinuxMode(exec) !== "Enforcing") return null;
  const node = resolveTrustPath(nodePath, "linux");
  const type = selinuxFileType(exec, node);
  const labelled = type === "" ? "unknown" : type;
  if (SELINUX_NODE_TYPES.has(labelled)) return null;
  return `refusing: ${selinuxNodeSentence(node, labelled)}\n`;
}

function labelFromAudit(text: string): string | null {
  const match = /scontext=([^\s]+)/.exec(text);
  const label = match?.[1] ?? "";
  return label.includes(":") ? label : null;
}

function hasExecmemDenial(text: string): boolean {
  return /denied\s*\{[^}\n]*execmem/i.test(text);
}

const EXECMEM_DENIAL_SENTENCE = "SELinux denied execmem to node, so the process could not map executable memory.";

function writeSelinuxSuccess(exec: (argv: string[]) => ExecResult, io: InstallIo): void {
  if (selinuxMode(exec) !== "Enforcing") return;
  const label = serviceSelinuxLabel(exec);
  io.stdout.write(label ? `SELinux context ${label}\n` : "SELinux is Enforcing\n");
}

/**
 * Enforcing only. The process often exits before we can read its pid, so the
 * audit `scontext` is the fallback. ausearch is one argv and no stdin.
 */
function writeSelinuxFailure(exec: (argv: string[]) => ExecResult, io: InstallIo, journalText: string): void {
  if (selinuxMode(exec) !== "Enforcing") return;
  const audit = exec(toolArgv("ausearch", ["--input-logs", "-m", "avc"], "linux"));
  const auditText = `${audit.stdout ?? ""}${audit.stderr ?? ""}`;
  const label = serviceSelinuxLabel(exec) ?? labelFromAudit(journalText) ?? labelFromAudit(auditText);
  io.stderr.write(label ? `SELinux context ${label}\n` : "SELinux is Enforcing\n");
  if (hasExecmemDenial(journalText) || hasExecmemDenial(auditText)) {
    io.stderr.write(`${EXECMEM_DENIAL_SENTENCE}\n`);
  }
}

/** Linux doctor line: the SELinux mode, and when enforcing the service domain. `init_t` is a warning. */
export function linuxSelinuxCheck(
  exec: (argv: string[]) => ExecResult = defaultExec,
): { id: string; level: "ok" | "warn"; detail: string } {
  const mode = selinuxMode(exec);
  if (mode === null) return { id: "selinux", level: "ok", detail: "SELinux is not present" };
  if (mode !== "Enforcing") return { id: "selinux", level: "ok", detail: `SELinux is ${mode}` };
  const label = serviceSelinuxLabel(exec);
  if (label === null) return { id: "selinux", level: "warn", detail: "SELinux is Enforcing; service domain is unknown" };
  const domain = selinuxType(label);
  return {
    id: "selinux",
    level: domain === "init_t" ? "warn" : "ok",
    detail: `SELinux is Enforcing; service domain is ${domain === "" ? label : domain}`,
  };
}

/**
 * Linux doctor line for the Node binary this process runs.
 * Enforcing prints the type and warns when it is not `bin_t` or `usr_t`.
 * Any other mode is not a check.
 */
export function linuxNodeLabelCheck(
  exec: (argv: string[]) => ExecResult = defaultExec,
  nodePath: string = process.execPath,
): { id: string; level: "ok" | "warn"; detail: string } | null {
  if (selinuxMode(exec) !== "Enforcing") return null;
  const node = resolveTrustPath(nodePath, "linux");
  const type = selinuxFileType(exec, node);
  const labelled = type === "" ? "unknown" : type;
  if (SELINUX_NODE_TYPES.has(labelled)) {
    return { id: "selinux-node", level: "ok", detail: `SELinux is Enforcing; Node ${node} is labelled ${labelled}` };
  }
  return {
    id: "selinux-node",
    level: "warn",
    detail: `SELinux is Enforcing; Node ${node} is labelled ${labelled}; systemd services can only start Node labelled bin_t or usr_t. ${selinuxNodeFix(node)}`,
  };
}

export function reportHealthTimeout(
  platform: NodeJS.Platform,
  stateDir: string,
  port: number,
  exec: (argv: string[]) => ExecResult,
  io: InstallIo,
): void {
  const plat: InstallPlatform = platform === "win32" ? "win32" : platform === "darwin" ? "darwin" : "linux";
  const status =
    plat === "darwin"
      ? toolArgv("launchctl", ["print", `system/${DARWIN_LABEL}`], "darwin")
      : plat === "linux"
        ? toolArgv("systemctl", ["status", "verax", "--no-pager"], "linux")
        : toolArgv("schtasks", ["/Query", "/TN", TASK_NAME, "/V", "/FO", "LIST"], "win32");
  const ran = exec(status);
  io.stderr.write(`${status.join(" ")}\n`);
  io.stderr.write(`${ran.stdout ?? ""}${ran.stderr ?? ""}`);
  if (!`${ran.stdout ?? ""}${ran.stderr ?? ""}`.endsWith("\n")) io.stderr.write("\n");
  if (plat === "darwin") {
    const errFile = path.posix.join(stateDir, "body.err");
    const tail = tailFile(errFile, 40);
    io.stderr.write(tail === null ? `stderr log missing: ${errFile}\n` : `${tail.endsWith("\n") ? tail : `${tail}\n`}`);
  } else if (plat === "linux") {
    const journal = toolArgv("journalctl", ["-u", "verax", "-n", "40", "--no-pager"], "linux");
    const logged = exec(journal);
    const journalText = `${logged.stdout ?? ""}${logged.stderr ?? ""}`;
    io.stderr.write(`${journal.join(" ")}\n`);
    io.stderr.write(journalText);
    if (!journalText.endsWith("\n")) io.stderr.write("\n");
    writeSelinuxFailure(exec, io, journalText);
  }
  const logPath = (plat === "win32" ? path.win32 : path.posix).join(stateDir, "body.log");
  // On Windows the end of the log is not read: the service can write it, and a link there would lead elsewhere.
  if (plat === "win32") io.stderr.write(`The log of the service is ${logPath}.\n`);
  else {
    const bodyTail = tailFile(logPath, 60);
    io.stderr.write(bodyTail === null ? `body.log missing: ${logPath}\n` : bodyTail.endsWith("\n") || bodyTail === "" ? bodyTail : `${bodyTail}\n`);
  }
  if (plat === "win32") {
    const netstat = path.win32.join(windowsSystemRoot(), "System32", "NETSTAT.EXE");
    const listed = exec([netstat, "-ano", "-p", "tcp"]);
    io.stderr.write(`${netstat} -ano -p tcp\n`);
    const matched = portLines(`${listed.stdout ?? ""}\n${listed.stderr ?? ""}`, port);
    io.stderr.write(matched === "" ? "(no netstat line for the port)\n" : matched);
    const tasklist = path.win32.join(windowsSystemRoot(), "System32", "TASKLIST.EXE");
    const tasks = exec([tasklist, "/v", "/fi", "USERNAME eq verax-svc"]);
    io.stderr.write(`${tasklist} /v /fi "USERNAME eq verax-svc"\n`);
    const taskText = `${tasks.stdout ?? ""}${tasks.stderr ?? ""}`;
    io.stderr.write(taskText.endsWith("\n") || taskText === "" ? taskText : `${taskText}\n`);
  } else if (plat === "linux") {
    writeListenerTool(io, exec, ["/usr/sbin/ss", "/usr/bin/ss", "/sbin/ss", "/bin/ss"], ["-ltnp"], port);
  } else {
    writeListenerTool(io, exec, ["/usr/sbin/lsof", "/usr/bin/lsof"], [`-iTCP:${port}`], port);
  }
  for (const dir of parentsOf(stateDir, plat)) {
    // After the enabling the state is no longer looked at: the service can write there.
    if (plat === "win32" && path.win32.normalize(dir) === path.win32.normalize(stateDir)) continue;
    io.stderr.write(`${ownerModeLine(plat, dir, exec)}\n`);
  }
}

/**
 * Create the install scratch directory, refuse a planted path or reparse point,
 * and lock the Windows DACL to Administrators + SYSTEM before any file is written.
 * Returns an error sentence, or null. The parent directories it makes go into `createdParents`.
 */
function applyPrivateTemp(
  step: Extract<PlanOp, { op: "private-temp" }>,
  exec: ToolExec,
  platform: NodeJS.Platform,
  createdParents: string[],
  createdTemps: string[],
): { error: string } | null {
  const plat: InstallPlatform = platform === "win32" ? "win32" : platform === "darwin" ? "darwin" : "linux";
  const parent = plat === "win32" ? path.win32.dirname(step.path) : path.posix.dirname(step.path);
  if (pathIsReparse(parent, exec, platform)) {
    return { error: `refusing: ${parent} is a reparse point\n` };
  }
  if (stands(step.path)) {
    const why = pathIsReparse(step.path, exec, platform) ? "is a reparse point" : "already exists";
    return { error: `refusing: ${step.path} ${why}\n` };
  }
  if (!stands(parent)) createdParents.push(...makeDirs(parent, 0o755));
  mkdirSync(step.path, { mode: step.mode ?? 0o700 });
  createdTemps.push(step.path);
  if (pathIsReparse(step.path, exec, platform)) {
    return { error: `refusing: ${step.path} is a reparse point\n` };
  }
  if (plat === "win32") {
    const owner = exec(toolArgv("icacls", [step.path, "/setowner", step.owner ?? ADMINISTRATORS_SID], "win32"), undefined, systemToolEnv("win32", step.path));
    const grant = exec(toolArgv("icacls", [
      step.path,
      "/inheritance:r",
      "/grant:r",
      `${ADMINISTRATORS_SID}:(OI)(CI)F`,
      "/grant:r",
      `${SYSTEM_SID}:(OI)(CI)F`,
    ], "win32"), undefined, systemToolEnv("win32", step.path));
    const reset = exec(toolArgv("icacls", windowsResetInheritArgs(step.path), "win32"), undefined, systemToolEnv("win32", step.path));
    const resetOk = (reset.status ?? 1) === 0 || directoryIsEmpty(step.path);
    if ((owner.status ?? 1) !== 0 || (grant.status ?? 1) !== 0 || !resetOk) {
      const detail = (owner.stderr || owner.stdout || grant.stderr || grant.stdout || reset.stderr || reset.stdout || "icacls failed").trim();
      return { error: `icacls failed: ${detail}\n` };
    }
    return null;
  }
  try {
    chmodSync(step.path, 0o700);
  } catch {
    // Windows does not honour the mode bit. POSIX install is already root.
  }
  const spec = plat === "darwin" ? "darwin" : "linux";
  const ownerName = plat === "darwin" ? "root:wheel" : "root:root";
  const chowned = exec(toolArgv("chown", [ownerName, step.path], spec));
  const chmodded = exec(toolArgv("chmod", ["0700", step.path], spec));
  if ((chowned.status ?? 1) !== 0 || (chmodded.status ?? 1) !== 0) {
    const detail = (chowned.stderr || chmodded.stderr || "chown failed").trim();
    return { error: `${detail || "private temp ownership failed"}\n` };
  }
  return null;
}

function removeEmptyDirs(dirs: readonly string[]): void {
  for (const dir of [...dirs].reverse()) {
    try {
      if (readdirSync(dir).length === 0) rmdirSync(dir);
    } catch {
      // Already gone, or not empty because a later step wrote there.
    }
  }
}

const COPY_ATTEMPTS = 10;
const COPY_WAIT_MS = 500;
const COPY_RETRY_CODES = new Set(["EPERM", "EBUSY", "EACCES"]);

function waitMs(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** A disk can fail once and be well a moment later. What the step says itself has no error code, and is not asked for again. */
function twice<T>(step: () => T): T {
  try {
    return step();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === undefined) throw err;
    waitMs(100);
    return step();
  }
}

/** Check-time sha256. Sharing violations (antivirus) retry like the later copy. */
export function hashFileWithRetry(
  file: string,
  read: (file: string) => Buffer | string,
  io: { stderr: { write: (chunk: string) => void } },
  pauseMs = COPY_WAIT_MS,
): { ok: true; sha256: string } | { ok: false; error: string } {
  let retries = 0;
  let code = "";
  let message = "hash failed";
  for (let attempt = 1; attempt <= COPY_ATTEMPTS; attempt += 1) {
    try {
      const sha256 = createHash("sha256").update(read(file)).digest("hex");
      if (retries > 0) io.stderr.write(`retried ${file}\n`);
      return { ok: true, sha256 };
    } catch (err) {
      code = (err as NodeJS.ErrnoException).code ?? "";
      message = (err as Error).message || code || "hash failed";
      if (!COPY_RETRY_CODES.has(code) || attempt === COPY_ATTEMPTS) {
        return { ok: false, error: `could not hash ${file}: ${code === "" ? "" : `${code} `}${message}\n` };
      }
      retries += 1;
      waitMs(pauseMs);
    }
  }
  return { ok: false, error: `could not hash ${file}: ${code} ${message}\n` };
}

/** Opening a pipe waits for somebody who writes into it, so what is not known to be a file is not read. */
function readRegular(file: string): Buffer {
  if (!statSync(file).isFile()) throw new Error("it is not a regular file");
  return readFileSync(file);
}

function hashTarballDigests(
  files: readonly string[],
  io: InstallIo,
): { digests: { file: string; sha256: string }[] } | { error: string } {
  const digests: { file: string; sha256: string }[] = [];
  for (const file of files) {
    const hashed = hashFileWithRetry(file, readRegular, io);
    if (!hashed.ok) return { error: hashed.error };
    digests.push({ file, sha256: hashed.sha256 });
  }
  return { digests };
}

/** Copy each trusted tarball into the private temp. Retry sharing violations. The copy's sha256 must match the trust-check hash. */
export function stageTarballCopies(
  files: readonly { source: string; sha256: string; dest: string }[],
  copyFile: (source: string, dest: string) => void,
  io: { stderr: { write: (chunk: string) => void } },
  pauseMs = COPY_WAIT_MS,
): { ok: true } | { ok: false; error: string } {
  for (const file of files) {
    let retries = 0;
    let copied = false;
    let last = "copy failed";
    for (let attempt = 1; attempt <= COPY_ATTEMPTS; attempt += 1) {
      try {
        copyFile(file.source, file.dest);
        copied = true;
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code ?? "";
        last = (err as Error).message || code || "copy failed";
        if (!COPY_RETRY_CODES.has(code) || attempt === COPY_ATTEMPTS) {
          return { ok: false, error: `copy failed: ${file.source}: ${last}\n` };
        }
        retries += 1;
        waitMs(pauseMs);
      }
    }
    if (!copied) return { ok: false, error: `copy failed: ${file.source}: ${last}\n` };
    if (retries > 0) io.stderr.write(`retried ${file.source}\n`);
    let got = "";
    try {
      got = createHash("sha256").update(readFileSync(file.dest)).digest("hex");
    } catch {
      return { ok: false, error: `copy failed: ${file.dest} cannot be read\n` };
    }
    if (got.toLowerCase() !== file.sha256.toLowerCase()) {
      return { ok: false, error: `${file.source} changed after the trust check\n` };
    }
  }
  return { ok: true };
}

function applyLockRoot(
  step: Extract<PlanOp, { op: "lock-root" }>,
  exec: ToolExec,
  io: InstallIo,
): { error: string } | { ok: true } {
  const root = step.path;
  if (step.create) {
    const parent = path.win32.dirname(root);
    if (parent !== root && !stands(parent)) makeDirs(parent);
    try {
      makeDir(root);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") {
        return { error: `refusing: ${root} was not created by verax install\n` };
      }
      const message = err instanceof Error ? err.message : "mkdir failed";
      return { error: `refusing: ${root} ${message}\n` };
    }
  }
  const env = systemToolEnv("win32");
  const owner = exec(toolArgv("icacls", [root, "/setowner", ADMINISTRATORS_SID], "win32"), undefined, env);
  const grant = exec(toolArgv("icacls", [
    root,
    "/inheritance:r",
    "/grant:r",
    `${ADMINISTRATORS_SID}:(OI)(CI)F`,
    "/grant:r",
    `${SYSTEM_SID}:(OI)(CI)F`,
  ], "win32"), undefined, env);
  if ((owner.status ?? 1) !== 0 || (grant.status ?? 1) !== 0) {
    if (step.create) giveUpRoot(root, exec, io);
    const detail = (owner.stderr || owner.stdout || grant.stderr || grant.stdout || "icacls failed").trim();
    return { error: `icacls failed: ${detail}\n` };
  }
  if (step.create) {
    const inside = (): string[] => {
      try {
        return readdirSync(root);
      } catch {
        return ["unreadable"];
      }
    };
    let names = inside();
    // The root is closed to others now. A scanner's copy of the last record is gone again in a moment.
    for (let waited = 0; names.length > 0 && waited < 1_000; waited += 100) {
      waitMs(100);
      names = inside();
    }
    if (names.length > 0) {
      giveUpRoot(root, exec, io);
      const child = path.win32.join(root, names[0] ?? "");
      return { error: `refusing: ${terminalText(child)} appeared in ${root}. If nothing in it is yours, remove ${root}, then run the same command\n` };
    }
  }
  const read = exec(windowsSddlArgv(root), undefined, env);
  const text = `${read.stdout ?? ""}\n${read.stderr ?? ""}`;
  if ((read.status ?? 1) !== 0 || rootDaclRejected(text)) {
    if (step.create) giveUpRoot(root, exec, io);
    return { error: `refusing: ${root} was not created by verax install\n` };
  }
  return { ok: true };
}

function directoryIsEmpty(dir: string): boolean {
  try {
    return readdirSync(dir).length === 0;
  } catch {
    return false;
  }
}

/** `icacls <dir>\* /reset /T /C`. Null when this argv is not that reset. */
function inheritResetDir(argv: readonly string[]): string | null {
  if (!argv.includes("/reset")) return null;
  const star = argv.find((arg) => arg.endsWith("\\*") || arg.endsWith("/*"));
  return star ? star.slice(0, -2) : null;
}

/** Relative paths in MANIFEST.sha256. The manifest is written with forward slashes. */
function manifestCodeFiles(root: string): string[] {
  const list = path.win32.join(root, "MANIFEST.sha256");
  if (!stands(list)) return [];
  const text = readFileSync(list, "utf8");
  const files: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const sp = line.indexOf("  ");
    if (sp < 0) continue;
    const rel = line.slice(sp + 2).trim().replaceAll("\\", "/");
    const parts = rel.split("/");
    if (rel === "" || parts.some((part) => part === "" || part === "." || part === "..")) continue;
    files.push(path.win32.join(root, ...parts));
  }
  return files;
}

/**
 * Files whose DACL must match the directory grant. Missing files are skipped by the caller. When the directory or the list
 * that names the others cannot be read, `unread` gets the error: an install ends with it.
 */
export function serviceAclFiles(root: string, kind: "code" | "state", unread = (err: unknown): void => { throw err; }): string[] {
  const at = (...names: string[]): string => path.win32.join(root, ...names);
  const body = ["node_modules", "@verax-ai", "body"];
  const files = kind === "code" ? [at(...body, "package.json"), at(...body, "dist", "cli.js")] : [at("local-issuer", "key.pem"), at("verax.env")];
  try {
    if (kind === "code") files.push(...manifestCodeFiles(root));
    else if (stands(at("keys"))) files.push(...readdirSync(at("keys")).map((name) => at("keys", name)).filter((file) => statSync(file, { throwIfNoEntry: false })?.isFile()));
  } catch (err) {
    unread(err);
  }
  return [...new Map(files.map((file) => [file.toLowerCase(), file])).values()];
}

/** A grant to the service account. Other `(OI)(CI)` grants (Administrators, the token folder's user) are not one. */
function serviceGrantKind(argv: readonly string[], svcSid: string): "code" | "state" | null {
  if (svcSid === "") return null;
  for (const arg of argv) {
    const match = /^\*(S-1-[0-9-]+):\(OI\)\(CI\)(RX|F)$/.exec(arg);
    if (!match || match[1]!.toUpperCase() !== svcSid.toUpperCase()) continue;
    return match[2] === "RX" ? "code" : "state";
  }
  return null;
}

type CreatedThisRun = {
  linuxUser: boolean;
  linuxGroup: boolean;
  /** uid/gid read after this run's useradd. Rollback deletes only these ids. */
  linuxUid?: number | undefined;
  linuxGid?: number | undefined;
  /** The number that this run gave the account on macOS. */
  darwinUid?: number;
  darwinUser: boolean;
  darwinGroup: boolean;
  winAccount: boolean;
  /** What of the account the step makes that runs now, or that failed. */
  trying: AccountKind[];
  codeDir: boolean;
  stateDir: boolean;
  /** The Windows root over the state and the token, when this run made it. Left behind, it stops the next install. */
  winRoot: string;
  /** The marker. */
  changed: Changed;
  /** On Linux and macOS, once this run wrote it. Nothing stood there before. */
  serviceFile: { path: string; text: string } | null;
  /** The command was given that starts the service, or hands it to what can start it by itself. */
  started: boolean;
  /** Parent `node_modules` directories this run's create script printed. */
  parentModules: string[];
  /** The key and the record of the panel that this run wrote, and what it wrote. */
  panelFiles: Map<string, string>;
  /** The settings this run wrote, and what stood there before: `was` is null where nothing did. */
  settings: { path: string; text: string; was: string | null; stood: Stats | undefined } | null;
};

/** What of the account a command makes. */
function accountsMadeBy(argv: readonly string[]): AccountKind[] {
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "useradd") return ["user", "group"];
  if (tool === "dscl" && argv.includes("-create")) return [argv.includes(`/Users/${DARWIN_USER}`) ? "user" : "group"];
  return tool === "powershell" && argv.some((arg) => arg.includes("New-LocalUser")) ? ["user"] : [];
}

function rememberCreatedAccount(created: CreatedThisRun, argv: readonly string[]): void {
  created.trying = [];
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "useradd" && argv[argv.length - 1] === "verax") {
    created.linuxUser = true;
    const pinsGroup = argv.includes("-U") || argv.includes("--user-group");
    const suppressesGroup = argv.includes("-N") || argv.includes("--no-user-group");
    if (pinsGroup && !suppressesGroup) created.linuxGroup = true;
  }
  if (tool === "groupadd" && argv[argv.length - 1] === "verax") created.linuxGroup = true;
  if (tool === "dscl" && argv.includes("-create")) {
    if (argv.includes(`/Users/${DARWIN_USER}`)) created.darwinUser = true;
    if (argv.includes("UniqueID")) created.darwinUid = Number(argv.at(-1));
    if (argv.includes(`/Groups/${DARWIN_USER}`)) created.darwinGroup = true;
  }
  if (tool === "powershell" && argv.some((arg) => arg.includes("New-LocalUser"))) created.winAccount = true;
}

/** The task has a trigger that repeats, so it can start from the moment it is registered. */
function startsService(argv: readonly string[]): boolean {
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "systemctl") return argv.includes("--now");
  return tool === "launchctl" && argv.includes("bootstrap");
}

/** Read the ids useradd just produced. Uninstall and rollback delete only these. Whether it has the number of all that was made. */
function captureLinuxIds(created: CreatedThisRun, exec: ToolExec): boolean {
  if (created.linuxUser) created.linuxUid ??= linuxPasswdLine(exec)?.uid;
  if (created.linuxGroup) created.linuxGid ??= linuxGroupGid(exec) ?? undefined;
  return !(created.linuxUser && created.linuxUid === undefined) && !(created.linuxGroup && created.linuxGid === undefined);
}

/** A path, or its bytes. */
type Place = string | Buffer;

/**
 * What is in a directory, each with its path. By the bytes, for the service's account can make a name that is no text, and
 * what Node gives as the text of one leads nowhere.
 */
function entriesOf(dir: Place): { at: Buffer; entry: Dirent<Buffer> }[] {
  const above = Buffer.concat([typeof dir === "string" ? Buffer.from(dir) : dir, Buffer.from(path.sep)]);
  return readdirSync(dir, { withFileTypes: true, encoding: "buffer" }).map((entry) => ({ at: Buffer.concat([above, entry.name]), entry }));
}

/** A tree, and of a link the link alone. On Windows a virus scanner holds new files for a moment, and a program that has just ended holds its own. */
function removeTree(target: string): void {
  try {
    rmSync(target, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch {
    removeByHand(target);
  }
}

/**
 * What `rmSync` does not take. Where a disk is mounted in the tree, Node 22 stops before what is on it, and Node 24 deletes that
 * and has no code for the error. Nor does 24 say which file it was.
 */
function removeByHand(target: Place): void {
  const there = lookAt(target);
  if (there === undefined) return;
  if (!there.isDirectory()) return unlinkSync(target);
  for (const { at } of entriesOf(target)) removeByHand(at);
  rmdirSync(target);
}

/** For a directory that others can have files in: it goes when it is empty. A link is none, and on Windows `rmdir` takes one. */
function removeWhenEmpty(dir: string): void {
  if (!lookAt(dir)?.isDirectory()) return;
  try {
    // Where a disk is mounted, `rmdir` says that it is busy, and not that something is in it.
    if (readdirSync(dir).length === 0) rmdirSync(dir);
  } catch (err) {
    if (!["ENOENT", "ENOTEMPTY", "EEXIST", "ENOTDIR"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
  }
}

/** For what is one file. A directory that has its name is not the install's: it stays, and this throws. A file goes with its directory. */
function removeFile(target: string): void {
  if (stands(path.dirname(target))) putBackAtomic(target, null);
}

/** What is in it when it stays, or null when it is gone. A file that a scanner holds is given a second. */
function removeEmptyRoot(root: string): string[] | null {
  for (let n = 0; ; n += 1) {
    try {
      rmdirSync(root);
      return null;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      if (n < 10) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
        continue;
      }
      try {
        return readdirSync(root);
      } catch {
        return [];
      }
    }
  }
}

/**
 * A root that this run made and does not trust. A file that anybody could put there before the root was closed may
 * be an `install.json`, and in a closed root the next install would take it for its own. Open again, the root is
 * refused. When it cannot be opened, that one file gets another name: without it the root is refused too.
 */
function giveUpRoot(root: string, exec: ToolExec, io: InstallIo): void {
  if (removeEmptyRoot(root) === null) return;
  const env = systemToolEnv("win32");
  const reset = exec(toolArgv("icacls", [root, "/reset"], "win32"), undefined, env);
  const read = exec(windowsSddlArgv(root), undefined, env);
  if ((reset.status ?? 1) === 0 && (read.status ?? 1) === 0 && rootDaclRejected(read.stdout ?? "")) return;
  const file = path.win32.join(root, "install.json");
  const theirs = (): never => {
    throw new Error("it is not from this install");
  };
  try {
    // A directory of that name is no record.
    if (lookAt(file)?.isDirectory() !== true) setAside(file, theirs, io);
  } catch {
    io.stderr.write(`${file} is not from this install and could not be moved away. Remove ${root} before the next install\n`);
  }
}

/** Says what keeps a directory that Verax made. */
function removeOwnDir(dir: string, io: InstallIo, then = ""): void {
  const stays = removeEmptyRoot(dir);
  if (stays === null) return;
  const what = stays.length > 0 ? `: ${terminalText(stays.slice(0, 5).join(", "))} ${stays.length === 1 ? "is" : "are"} not from this install` : "";
  io.stderr.write(`${dir} stays${what}${then}\n`);
}

/** The directory of one person's token. What somebody else put there stays, and the directory with it. */
function removeTokenDir(dir: string, io: InstallIo): void {
  // A link would lead to files of somebody's with the same names.
  if (!lookAt(dir)?.isDirectory()) return void io.stderr.write(`${dir} stays: it is not from this install\n`);
  for (const name of readdirSync(dir)) {
    const file = path.win32.join(dir, name);
    const own = /^(agent\.token|panel\.json)\.[0-9]+\.[0-9a-f]{16}\.tmp$/.test(name) || name === "agent.token" || (name === PANEL_RECORD_FILE && isRecord(file));
    if (own && lookAt(file)?.isFile()) removeFile(file);
  }
  removeOwnDir(dir, io);
}

/** The root this run made. What an administrator has put there meanwhile is not this run's to remove. */
function takeBackRoot(root: string, io: InstallIo): void {
  const tokens = path.win32.join(root, "agent-token");
  removeRollbackPath(tokens, io, () => {
    if (!lookAt(tokens)?.isDirectory()) return;
    for (const name of readdirSync(tokens)) removeTokenDir(path.win32.join(tokens, name), io);
    removeWhenEmpty(tokens);
  });
  removeOwnDir(root, io, ". If nothing in it is yours, remove it before the next install");
}

/** A step of the way back. It is done once more when it fails: a disk that did not answer for a moment would leave what this run made. */
function removeRollbackPath(target: string, io: InstallIo, remove: (target: string) => unknown = removeTree): boolean {
  try {
    twice(() => remove(target));
    return true;
  } catch (err) {
    io.stderr.write(`rm exit 1: ${terminalText(err instanceof Error ? err.message : "remove failed")}\n`);
    return false;
  }
}

function isInstallMarker(file: string): boolean {
  return /[/\\]install\.json$/i.test(file);
}

/** Put the service SID captured at create into a marker that claims the Windows account. */
function stampAccountSid(contents: string, sid: string): string {
  try {
    const parsed = JSON.parse(contents) as Record<string, unknown>;
    if (parsed.createdAccount !== true) return contents;
    if (typeof parsed.accountSid === "string" && parsed.accountSid !== "") return contents;
    parsed.accountSid = sid;
    return `${JSON.stringify(parsed, null, 2)}\n`;
  } catch {
    return contents;
  }
}

function markerRecord(text: string | null): { parentModuleDirs?: unknown; createdTask?: unknown } | null {
  if (text === null) return null;
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as { parentModuleDirs?: unknown; createdTask?: unknown };
  } catch {
    return null;
  }
}

function parentModuleDirsIn(record: { parentModuleDirs?: unknown } | null): string[] {
  if (!record || !Array.isArray(record.parentModuleDirs)) return [];
  return record.parentModuleDirs.filter((dir): dir is string => typeof dir === "string" && parentModuleDirRecord(dir));
}

function mergeParentModuleDirs(lists: readonly (readonly string[])[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const list of lists) {
    for (const dir of list) {
      if (!parentModuleDirRecord(dir)) continue;
      const key = dir.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(dir);
    }
  }
  return out;
}

/** Parent `node_modules` folders this install recorded, including those a previous marker already named. */
function stampParentModuleDirs(contents: string, dirs: readonly string[]): string {
  try {
    const parsed = JSON.parse(contents) as Record<string, unknown>;
    const kept = mergeParentModuleDirs([parentModuleDirsIn(parsed), dirs]);
    if (kept.length === 0) return contents;
    parsed.parentModuleDirs = kept;
    return `${JSON.stringify(parsed, null, 2)}\n`;
  } catch {
    return contents;
  }
}

function registrationNamesExistingTask(ran: ExecResult): boolean {
  return (ran.stderr ?? "").split(/\r?\n/).some((line) => /^HRESULT 0x800700b7,Register-ScheduledTask$/i.test(line.trim()));
}

/** An absolute Windows path with no `..`. Anything else is not a folder this install recorded. */
function parentModuleDirRecord(dir: string): boolean {
  return /^[A-Za-z]:\\/.test(dir) && !pathHasDotDot(dir);
}

/** Record the uid and gid this run's useradd produced. A later reinstall keeps ids already in the text. */
function stampLinuxAccountIds(contents: string, created: CreatedThisRun): string {
  try {
    const parsed = JSON.parse(contents) as Record<string, unknown>;
    if (parsed.createdUser === true && created.linuxUid !== undefined && typeof parsed.accountUid !== "number") {
      parsed.accountUid = created.linuxUid;
    }
    if (parsed.createdGroup === true && created.linuxGid !== undefined && typeof parsed.accountGid !== "number") {
      parsed.accountGid = created.linuxGid;
    }
    return `${JSON.stringify(parsed, null, 2)}\n`;
  } catch {
    return contents;
  }
}

function windowsTaskStillRegistered(): string {
  return `scheduled task ${TASK_NAME} is still registered. Delete it with schtasks /Delete /TN "${TASK_NAME}" /F before running verax install again\n`;
}

function windowsTaskRemovalUnconfirmed(): string {
  return `scheduled task ${TASK_NAME} could not be confirmed removed; check with schtasks /Query /TN "${TASK_NAME}"\n`;
}

const changedMeanwhile = (path: string): string => `${path} was changed while this install ran, and is left as it is`;

/**
 * Throws when the settings are not `text` any more, or are there where none were (`null`). For a file that somebody
 * holds it throws what is worth another try. It is asked right before the one step that takes their place, at each try.
 * What is saved between the two is lost: to take the file out first would leave the service without settings, or with
 * two files of them, if the command ends there.
 */
function sameSettings(file: string, text: string | null): void {
  const there = settingsThere(file) ? readEnvFile(file) : null;
  if (there !== null && !there.ok && there.held) throw Object.assign(new Error(there.reason), { code: "EBUSY" });
  if (there === null ? text !== null : !there.ok || there.text !== text) throw new Error(changedMeanwhile(file));
}

/** What a file says. Throws for what is none: a directory, a link. */
function textOf(file: string): string {
  const there = asBefore(file);
  if (there === null || !("bytes" in there)) throw new Error(`${terminalText(file)} is not a file`);
  return there.bytes.toString("utf8");
}

/**
 * Takes a file out of its place that is Verax's own. It goes to `kept` first, so that whatever is saved until then is
 * looked at: what `ours` throws on is somebody's, and is kept there. True when it is. Throws when it could not be moved.
 */
function setAside(file: string, ours: (at: string) => void, io: InstallIo, kept = `${file}.${randomBytes(4).toString("hex")}`): boolean {
  let theirs = false;
  try {
    renameWhenLetGo(file, kept);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw err;
  }
  try {
    twice(() =>
      whenLetGo(`remove ${kept}`, () => {
        ours(kept);
        rmSync(kept);
      }),
    );
  } catch (err) {
    theirs = true;
    io.stderr.write(`${terminalText(file)} is kept as ${terminalText(kept)}: ${terminalText(err instanceof Error ? err.message : String(err))}\n`);
    twice(() => syncName(kept));
  }
  twice(() => syncName(file));
  return theirs;
}

/**
 * Whether the file with the name of a marker or of a panel record is one. `at` is where it stands now, when it was moved:
 * which of the two it has to be is in the name that it had. Throws when it cannot be read: that is no "no".
 */
function isRecord(file: string, at = file): boolean {
  if (!lookAt(at)?.isFile()) return false;
  const text = readFileSync(at, "utf8");
  return path.basename(file) === PANEL_RECORD_FILE ? panelRecordOf(text) !== null : markerText(text);
}

/**
 * Takes a record out of its place. What has its name and is somebody's is kept: beside the directory of the code and not
 * in it, for an install that fails takes that one as a whole.
 */
function takeRecord(file: string, io: InstallIo, codeDir?: string): boolean {
  const ours = (at: string): void => {
    if (!isRecord(file, at)) throw new Error("verax install did not write it");
  };
  const beside = path.dirname(file) === codeDir ? `${codeDir}.${path.basename(file)}` : file;
  return setAside(file, ours, io, `${beside}.${randomBytes(4).toString("hex")}`);
}

/** Before a record is written: what has its name and is somebody's is kept, also what is saved there meanwhile. */
function keepTheirs(file: string, io: InstallIo, codeDir: string): void {
  while (stands(file) && !isRecord(file)) takeRecord(file, io, codeDir);
}

/**
 * The state goes with what this run made. Settings in it that this run did not write are somebody's: they are moved into
 * a directory beside `made`, the outermost directory of this run, which the next install wants gone. On Linux and macOS
 * only root enters it, for the file is still the service account's, and its number can be the next account's. The state
 * stays when they cannot be moved. What somebody saves while the state goes, goes with it. Whether it is gone.
 */
function removeMadeState(stateDir: string, made: string, wrote: string | null, io: InstallIo, platform: NodeJS.Platform, take: Take): boolean {
  const file = path.join(stateDir, "verax.env");
  const ours = (at: string): void => sameSettings(at, wrote);
  const kept = `${made}-kept.${randomBytes(4).toString("hex")}`;
  // A full disk has no room for it. What this run wrote goes all the same.
  const room = onceLetGo(() => makeDir(kept));
  try {
    closeState(stateDir, platform, take);
    if (room) setAside(file, ours, io, path.join(kept, "verax.env"));
    else whenLetGo(`read ${file}`, () => stands(file) && ours(file));
  } catch (err) {
    io.stderr.write(`${file} was not moved, and ${stateDir} stays with it: ${terminalText(err instanceof Error ? err.message : String(err))}\n`);
    return false;
  } finally {
    if (room) removeRollbackPath(kept, io, removeWhenEmpty);
  }
  return removeRollbackPath(stateDir, io);
}

/**
 * An upgrade that is taken back gives the settings back too: a flag that kept the service from
 * answering must not be what the next install reads as the owner's own. Where there were none, none
 * stay. The old ones are written beside the new, with the owner and the rights that they had, and
 * take their place once they are on the disk. Only over what this install wrote: what somebody else
 * wrote there since is theirs.
 */
function putBackSettings(saved: CreatedThisRun["settings"], io: InstallIo): void {
  if (saved === null) return;
  const { path: file, text, was, stood } = saved;
  const tmp = `${file}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    if (was === null) {
      whenLetGo(`remove ${file}`, () => {
        sameSettings(file, text);
        rmSync(file);
      });
      return syncName(file);
    }
    const { uid, gid, mode } = stood ?? lstatSync(file);
    const fd = openSync(tmp, "wx", 0o600);
    try {
      writeFileSync(fd, was);
      if (process.platform !== "win32") {
        fchownSync(fd, uid, gid);
        fchmodSync(fd, mode & 0o777);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameWhenLetGo(tmp, file, () => sameSettings(file, text));
    syncName(file);
  } catch (err) {
    const what = was === null ? "the settings that this install wrote were not removed" : "the settings from before this install were not put back";
    const left = onceLetGo(() => rmSync(tmp, { force: true })) ? "" : `; remove ${tmp}`;
    io.stderr.write(`${what}: ${err instanceof Error ? err.message : String(err)}${left}\n`);
  }
}

/**
 * The account that this run made goes, and the state that it was given stays: it is root's before that. A file of a number
 * without a name would be the next account's that gets the number. False when it is not root's.
 */
function giveBackState(
  created: CreatedThisRun,
  stateDir: string,
  platform: NodeJS.Platform,
  call: ToolExec,
  io: InstallIo,
  take: Take,
): boolean {
  const argv = giveToRootArgv(platform, stateDir);
  const accountUid = created.linuxUid ?? created.darwinUid;
  // Every directory first, so that nobody can give a file in it a second name while the files follow.
  const refused = take({ op: "take-state", path: stateDir, mode: 0o700, tree: true, ...(accountUid !== undefined ? { accountUid } : {}) });
  const ran = refused === null ? call(argv) : null;
  if (ran?.status === 0) return true;
  if (ran) reportToolFailure(io, argv, ran);
  else io.stderr.write(`${terminalText(refused ?? "")}\n`);
  const when = ran ? "Before" : "When that is settled, and before";
  io.stderr.write(`${stateDir} was not given back to root. ${when} its account is deleted, run: ${typedLine(platform, argv)}\n`);
  return false;
}

/**
 * Takes back what this run made, and what it changed. False when the service could not be taken away: the files of the
 * install stay then, for it can run from them, and an uninstall goes on from there. Always the one that keeps the state:
 * somebody may have saved something there meanwhile. An account that stays is named, with the command that deletes it.
 */
function rollbackCreatedThisRun(
  created: CreatedThisRun,
  plan: Extract<InstallPlan, { ok: true }>,
  platform: NodeJS.Platform,
  call: ToolExec,
  io: InstallIo,
  take: Take,
): boolean {
  const { serviceFile } = created;
  const takeFile = (file: string): null => {
    setAside(file, (at) => {
      if (textOf(at) !== serviceFile?.text) throw new Error(changedMeanwhile(file));
    }, io);
    return null;
  };
  let left = false;
  try {
    if (created.started) left = removeService(platform, serviceFile?.path ?? null, takeFile, call, io).code !== null;
    // Nothing started it so far. The machine does when it starts, as long as that file is there.
    else if (serviceFile) takeFile(serviceFile.path);
  } catch (err) {
    left = true;
    io.stderr.write(`${terminalText(err instanceof Error ? err.message : String(err))}\n`);
  }
  if (!created.stateDir) putBackSettings(created.settings, io);
  if (left) {
    io.stderr.write("the install is not taken back whole: the service could not be, and the files of this install stay. Run verax uninstall --keep-state, which goes on from there\n");
    return false;
  }
  const stays = created.stateDir
    ? !removeMadeState(plan.stateDir, created.winRoot || plan.stateDir, created.settings?.text ?? null, io, platform, take)
    : plan.ops.some((op) => op.op === "take-state" && op.tree === true);
  const given = stays && (created.linuxUser || created.darwinUser) ? giveBackState(created, plan.stateDir, platform, call, io, take) : true;
  const linux = platform === "linux";
  const accounts: [boolean, AccountKind, () => AccountVerdict][] = [
    [created.linuxUser || created.darwinUser || created.winAccount, "user", () => (linux ? linuxUserVerdict(call, created.linuxUid) : { remove: true })],
    [created.linuxGroup || created.darwinGroup, "group", () => (linux ? linuxGroupVerdict(call, created.linuxGid) : { remove: true })],
  ];
  for (const [made, kind, verdictOf] of accounts) {
    // A step that failed can have made it all the same. That one is only named, for somebody else can have made it as well.
    if (!made && !created.trying.includes(kind)) continue;
    const { there, argv, ran } = accountThere(platform, kind, call);
    if (there === false) continue;
    if (there === null) reportToolFailure(io, argv, ran);
    else if (made && given) {
      const verdict = verdictOf();
      if (!verdict.remove) io.stderr.write(`${verdict.line}\n`);
      else if (deleteAccount(platform, kind, call, io) === null) continue;
    }
    // No record of it stays. The next install refuses an account that it does not know, and names this command too.
    io.stderr.write(`${accountName(platform, kind)} stays. If it is left from this install, delete it before the next one: ${typedLine(platform, deleteAccountArgv(platform, kind))}\n`);
  }
  for (const dir of created.parentModules) discardCreatedParentModule(dir);
  // What stands in the code directory goes with it.
  if (created.codeDir) for (const files of [created.changed, created.panelFiles]) for (const file of files.keys()) if (path.dirname(file) === plan.codeDir) files.delete(file);
  putBackChanged(created.changed, (file, why) => io.stderr.write(`${terminalText(file)} is not as it was before: ${terminalText(why)}\n`));
  for (const [file, text] of created.panelFiles) {
    const asWritten = (at: string): void => {
      if (textOf(at) !== text) throw new Error("it is not as this install wrote it");
    };
    removeRollbackPath(file, io, (at) => setAside(at, asWritten, io));
  }
  if (created.codeDir) removeRollbackPath(plan.codeDir, io);
  return true;
}

async function execute(
  plan: Extract<InstallPlan, { ok: true }>,
  exec: ToolExec,
  io: InstallIo,
  platform: NodeJS.Platform,
  copyFile: (source: string, dest: string) => void = copyFileSync,
  installEnv?: NodeJS.ProcessEnv,
  healthTimeoutMs?: number,
  spawnUserToken?: (spec: UserTokenSpawn) => ExecResult,
  keptMarkerPath?: string,
  take: TakeState = takeState,
  flags = "",
): Promise<number> {
  const tempStep = plan.ops.find((op): op is Extract<PlanOp, { op: "private-temp" }> => op.op === "private-temp");
  const tempDir = tempStep?.path;
  const call: ToolExec = (argv, stdin, env, cwd) => {
    if (env) return exec(argv, stdin, env, cwd);
    if (!tempDir) return exec(argv, stdin, undefined, cwd);
    return exec(argv, stdin, systemToolEnv(platform, tempDir), cwd);
  };
  let svcSid = "";
  let winSid = "";
  const serviceArgv = (argv: string[]): string[] | { error: string } => {
    if (!argv.some((arg) => arg.startsWith(`${VERAX_SVC}:`))) return argv;
    if (svcSid === "") {
      const ran = call(toolArgv("powershell", [
        "-NoProfile",
        "-Command",
        WINDOWS_SERVICE_SID_COMMAND,
      ], "win32"));
      svcSid = (ran.stdout ?? "").match(/S-1-[0-9-]+/)?.[0] ?? "";
      if (svcSid === "") return { error: "verax-svc has no SID\n" };
    }
    return argv.map((arg) => (arg.startsWith(`${VERAX_SVC}:`) ? `*${svcSid}${arg.slice(VERAX_SVC.length)}` : arg));
  };
  const takeStep = takeOn(platform, call, take);
  const createdTemps: string[] = [];
  const createdParents: string[] = [];
  const created: CreatedThisRun = {
    linuxUser: false,
    linuxGroup: false,
    darwinUser: false,
    darwinGroup: false,
    winAccount: false,
    trying: [],
    codeDir: false,
    stateDir: false,
    winRoot: "",
    changed: new Map(),
    serviceFile: null,
    started: false,
    parentModules: [],
    panelFiles: new Map(),
    settings: null,
  };
  let status = 0;
  let behind = false;
  const failedBehind: { current: { returned: boolean } | null } = { current: null };
  let copyPath: string | null = null;
  let earlierBytes: Buffer | null = null;
  let wroteEnv = false;
  let taskMade = false;
  const envFile = path.join(plan.stateDir, "verax.env");
  const finish = (code: number): number => {
    status = code;
    if (behind) {
      failedBehind.current = { returned: true };
      throw FAILED_BEHIND;
    }
    return code;
  };
  const endFailedInstall = (io: InstallIo, returned: boolean, thrown: unknown): number => {
    const message = terminalText(thrown instanceof Error ? thrown.message : thrown === null || thrown === undefined ? "" : String(thrown));
    io.stderr.write(returned ? "The install failed. It is not taken back.\n" : `The install failed: ${message}. It is not taken back.\n`);
    // Only a registration that ended well says that the task is of this install. Any other can be another program's, and the
    // first line below would remove it.
    if (!taskMade) io.stderr.write(`${TASK_NOT_OURS}\n`);
    let stepText = "";
    try {
      const done = stepOne({
        run: stopRunOf(call),
        stopService: (collected) => stopService("win32", call, collected),
        password: windowsServicePassword,
        made: false,
      });
      if (done.ok) {
        const said = done.said === "" || done.said.endsWith("\n") ? done.said : `${done.said}\n`;
        stepText = `${said}The service is stopped and its account is disabled.\n`;
      } else stepText = stepOneFailedSaid(done);
    } catch (err) {
      const why = terminalText(err instanceof Error ? err.message : String(err));
      stepText = `Step one failed: ${why}.\nWhether the service runs could not be asked.\nIts account is not there, or it could not be asked.\n`;
    }
    io.stderr.write(stepText);
    if (wroteEnv) {
      io.stderr.write("This install wrote verax.env and has not put the earlier settings back. The next install uses the file as it stands then. Give --days and --from-tarballs again if you need them.\n");
      io.stderr.write(copyPath === null ? "There were none before.\n" : `The settings from before are in ${copyPath}.\n`);
    }
    const collected: string[] = [];
    const collectIo: InstallIo = { stdout: { write: (s) => collected.push(s) }, stderr: { write: (s) => collected.push(s) } };
    for (const dir of createdTemps) {
      let left: boolean;
      try {
        removeRollbackPath(dir, collectIo);
        left = stands(dir);
      } catch (err) {
        // The two lines below are what the person needs. A directory that the disk cannot look at does not keep them back.
        collected.push(err instanceof Error ? err.message : String(err));
        left = true;
      }
      let said = collected.join("");
      collected.length = 0;
      if (left && !said.includes(dir)) {
        said = said === "" ? `${dir}\n` : said.endsWith("\n") ? `${said.slice(0, -1)} ${dir}\n` : `${said} ${dir}\n`;
      }
      if (said !== "") io.stderr.write(said.endsWith("\n") ? said : `${said}\n`);
    }
    const next = twoLines(flags);
    io.stderr.write(`${next.order}\nRun: ${next.first}\nRun: ${next.second}\n`);
    return 1;
  };
  try {
  for (const step of plan.ops) {
    if (step.op === "private-temp") {
      const applied = applyPrivateTemp(step, call, platform, createdParents, createdTemps);
      if (applied) {
        io.stderr.write(applied.error.endsWith("\n") ? applied.error : `${applied.error}\n`);
        return finish(EX_CONFIG);
      }
      continue;
    }
    if (step.op === "stage-tarballs") {
      const staged = stageTarballCopies(step.files, copyFile, io);
      if (!staged.ok) {
        io.stderr.write(staged.error.endsWith("\n") ? staged.error : `${staged.error}\n`);
        return finish(EX_CONFIG);
      }
      continue;
    }
    if (step.op === "mkdir") {
      const made = mkdirLeaf(step.path, step.mode ?? 0o755, { existingOk: step.existingOk === true }, createdParents);
      if (made && step.path === plan.codeDir) created.codeDir = true;
      if (made && step.path === plan.stateDir) created.stateDir = true;
      continue;
    }
    if (step.op === "manifest") {
      writeManifest(step.dir);
      continue;
    }
    if (step.op === "lock-root") {
      const applied = applyLockRoot(step, call, io);
      if ("error" in applied) {
        io.stderr.write(applied.error.endsWith("\n") ? applied.error : `${applied.error}\n`);
        return finish(EX_CONFIG);
      }
      if (step.create) created.winRoot = step.path;
      continue;
    }
    if (step.op === "lock-parent-modules") {
      const sid = winSid !== "" ? winSid : (windowsServiceSid(call) ?? "");
      const applied = applyParentModuleLocks(step.paths, call, sid);
      if ("error" in applied) {
        io.stderr.write(applied.error.endsWith("\n") ? applied.error : `${applied.error}\n`);
        return finish(EX_CONFIG);
      }
      created.parentModules.push(...applied.created);
      continue;
    }
    if (step.op === "remove-record" || step.op === "enable-account") {
      const body = step.op === "remove-record" ? stopRecordRemoveBody() : accountEnableBody();
      const argv = windowsPowerShellArgv(body);
      if (step.op === "enable-account" && platform === "win32") behind = true;
      const done = step.op === "remove-record" ? removeRecord({ run: stopRunOf(call) }) : enableAccount({ run: stopRunOf(call) });
      if (!done.ok) {
        const detail = redactSecrets(done.error ?? "", argv).trim();
        const code = done.code ?? 1;
        io.stderr.write(`powershell exit ${code}${detail ? `: ${detail}` : ""}\n`);
        if (done.code === EX_CONFIG) return finish(EX_CONFIG);
        return finish(1);
      }
      continue;
    }
    if (step.op === "argv") {
      const resolved = serviceArgv(step.argv);
      if ("error" in resolved) {
        io.stderr.write(resolved.error.endsWith("\n") ? resolved.error : `${resolved.error}\n`);
        return finish(EX_CONFIG);
      }
      // Looked at before the packages were fetched, which takes a while, and once more where it counts.
      const outside = platform === "win32" && resolved.includes("/T") && resolved[1]?.startsWith(plan.stateDir) ? outsideRefusal(plan.stateDir, platform) : null;
      if (outside) {
        io.stderr.write(`${outside}\n`);
        return finish(EX_CONFIG);
      }
      // Noted before: a command that failed can have done it all the same.
      created.started ||= step.registersTask === true || startsService(resolved);
      created.trying = accountsMadeBy(resolved);
      let ran = call(resolved, step.stdin, step.env, step.cwd);
      // npm says "invalid attestation" of whatever kept it from checking one, a lost connection as well.
      // A package that was changed fails every time, so asking again lets none of them through.
      // An npm that was stopped from outside (no exit code) is not asked again.
      for (let asked = 1; asked < AUDIT_TRIES && ran.status !== null && ran.status !== 0 && isNpmArgv(resolved) && resolved.includes("signatures"); asked += 1) {
        // The names tell a support person whether npm stumbles over one package or over another each time.
        const named = [...`${ran.stdout ?? ""}`.matchAll(/^((?:@[\w.-]+\/)?[\w.-]+@\d[\w.+-]*) \(/gm)].slice(0, 5).map((one) => one[1]);
        io.stderr.write(`npm could not confirm ${named.length > 0 ? named.join(", ") : "every signature"}; asking again (${asked + 1} of ${AUDIT_TRIES})\n`);
        ran = call(resolved, step.stdin, step.env, step.cwd);
      }
      if (powershellScriptStep(resolved, step.stdin)) {
        const failed = (ran.status ?? 1) !== 0 || stderrHasErrorMark(ran.stderr ?? "");
        if (failed && !step.optional) {
          if (step.registersTask && registrationNamesExistingTask(ran)) {
            created.started = false;
            io.stderr.write(behind ? `${TASK_ALREADY}\n` : `${serviceStands(platform)}\n`);
            return finish(behind ? 1 : EX_CONFIG);
          }
          // The script prints the SID only after New-LocalUser succeeded, so a later failure leaves the account.
          if (/VERAX_SVC_SID:S-1-/i.test(ran.stdout ?? "")) rememberCreatedAccount(created, resolved);
          if (step.rollbackDir) removeTree(step.rollbackDir);
          const detail = redactSecrets(ran.stderr ?? "", step.argv, step.stdin).trim();
          const code = ran.status ?? 1;
          const tool = systemToolName(resolved[0] ?? "") || "powershell";
          io.stderr.write(`${tool} exit ${code}${detail ? `: ${detail}` : ""}\n`);
          if (ran.status === EX_CONFIG) return finish(EX_CONFIG);
          return finish(1);
        }
        if (!failed) {
          const printed = /VERAX_SVC_SID:(S-1-[0-9-]+)/i.exec(ran.stdout ?? "");
          if (printed?.[1]) winSid = printed[1].toUpperCase();
          rememberCreatedAccount(created, resolved);
          if (step.registersTask) taskMade = true;
        }
        continue;
      }
      if (isNpmArgv(resolved) && (ran.status ?? 1) !== 0 && !step.optional) {
        reportNpmFailure(platform, tempDir, resolved, ran, call, io);
        if (ran.status !== EX_CONFIG && step.rollbackDir) removeTree(step.rollbackDir);
        const code = ran.status ?? 1;
        const detail = redactSecrets((ran.stderr || ran.stdout || "").trim(), step.argv, step.stdin);
        io.stderr.write(`npm exit ${code}${detail ? `: ${detail.split("\n")[0]}` : ""}\n`);
        if (ran.status === EX_CONFIG) return finish(EX_CONFIG);
        return finish(1);
      }
      if (ran.status === EX_CONFIG && !step.optional) {
        io.stderr.write(`${redactSecrets((ran.stderr || ran.stdout || "").trim(), step.argv, step.stdin)}\n`);
        return finish(EX_CONFIG);
      }
      if ((ran.status ?? 1) !== 0 && !step.optional) {
        const resetDir = inheritResetDir(resolved);
        if (resetDir !== null && directoryIsEmpty(resetDir)) continue;
        if (step.rollbackDir) removeTree(step.rollbackDir);
        const detail = redactSecrets((ran.stderr || ran.stdout || "").trim(), step.argv, step.stdin);
        const code = ran.status ?? 1;
        const tool = step.argv.includes("signatures")
          ? "npm"
          : step.argv.includes("--omit=dev")
            ? "npm"
            : (systemToolName(step.argv[0] ?? "") || (step.argv[0] ?? "command"));
        io.stderr.write(`${tool} exit ${code}${detail ? `: ${detail.split("\n")[0]}` : ""}\n`);
        return finish(1);
      }
      // Only the service's own roots carry the svc grant; the agent-token folder does not.
      const serviceRoot = resolved[1] === plan.stateDir || resolved[1] === plan.codeDir;
      const grantKind = platform === "win32" && serviceRoot ? serviceGrantKind(resolved, svcSid) : null;
      if (grantKind) {
        const target = resolved[1] ?? "";
        const files = serviceAclFiles(target, grantKind).filter(stands);
        const readBack = readSddlBatch(call, [target, ...files]);
        const read = sddlOrMiss(readBack, target);
        const text = read.text;
        const verdict = verifyServiceAcl(text, grantKind, { dir: target, svcSid });
        if (read.status !== 0 || !verdict.ok) {
          const detail = verdict.ok ? (text.trim() || "icacls failed") : verdict.detail;
          io.stderr.write(detail.endsWith("\n") ? detail : `${detail}\n`);
          return finish(EX_CONFIG);
        }
        for (const file of files) {
          const fileRead = sddlOrMiss(readBack, file);
          const fileVerdict = verifyServiceAcl(fileRead.text, grantKind, { dir: file, svcSid, file });
          if (fileRead.status !== 0 || !fileVerdict.ok) {
            const detail = fileVerdict.ok ? `empty ACL on ${file}` : fileVerdict.detail;
            io.stderr.write(detail.endsWith("\n") ? detail : `${detail}\n`);
            return finish(EX_CONFIG);
          }
        }
      }
      if (platform === "win32" && resolved.includes("/setowner") && resolved.includes("/T") && (resolved[1] ?? "") === plan.stateDir) {
        const files = serviceAclFiles(plan.stateDir, "state").filter(stands);
        const readBack = readSddlBatch(call, files);
        for (const file of files) {
          const fileRead = sddlOrMiss(readBack, file);
          const fileVerdict = verifyServiceAcl(fileRead.text, "state", { dir: file, svcSid, file });
          if (fileRead.status !== 0 || !fileVerdict.ok) {
            const detail = fileVerdict.ok ? `empty ACL on ${file}` : fileVerdict.detail;
            io.stderr.write(detail.endsWith("\n") ? detail : `${detail}\n`);
            return finish(EX_CONFIG);
          }
        }
      }
      const expected = registryBodyVersion(resolved);
      if (expected && resolved.includes("install") && resolved.includes("--prefix")) {
        const codeDir = resolved[resolved.indexOf("--prefix") + 1] ?? "";
        const problem = verifyRegistryInstall(codeDir, expected);
        if (problem) {
          if (step.rollbackDir) removeTree(step.rollbackDir);
          io.stderr.write(`${terminalText(problem)}\n`);
          return finish(1);
        }
      }
      if (platform === "linux" && linuxCodeTreeFind(resolved, plan.codeDir)) {
        if ((ran.status ?? 1) !== 0 || (ran.stdout ?? "").trim() !== "") {
          const reason = linuxCodeTreeRefusal(plan.codeDir, "");
          if (reason) {
            io.stderr.write(reason.endsWith("\n") ? reason : `${reason}\n`);
            return finish(EX_CONFIG);
          }
        }
      }
      rememberCreatedAccount(created, resolved);
      if (platform === "linux") captureLinuxIds(created, call);
      continue;
    }
    if (step.op === "write") {
      const service = step.path.endsWith("/verax.service") || step.path.endsWith("/com.verax-ai.body.plist");
      const marker = isInstallMarker(step.path);
      const mode = step.mode ?? 0o644;
      let contents = step.contents;
      const look = marker || step.path.endsWith(PANEL_RECORD_FILE) ? () => keepTheirs(step.path, io, plan.codeDir) : undefined;
      if (marker) {
        // Before it is read: a directory with this name could not be, and is somebody's as well.
        keepTheirs(step.path, io, plan.codeDir);
        if (winSid !== "") contents = stampAccountSid(contents, winSid);
        const noted = created.changed.get(step.path);
        const was = noted ? noted.was : asBefore(step.path);
        const prior = was && "bytes" in was ? was.bytes.toString("utf8") : "";
        const priorRecord = markerText(prior) ? markerRecord(prior) : null;
        const carriedModules = mergeParentModuleDirs([parentModuleDirsIn(priorRecord), created.parentModules]);
        if (carriedModules.length > 0) contents = stampParentModuleDirs(contents, carriedModules);
        if (platform === "linux") {
          // Without them no uninstall could tell the account from another one.
          if (!captureLinuxIds(created, call)) {
            io.stderr.write("the numbers of the account verax could not be read\n");
            return finish(1);
          }
          contents = stampLinuxAccountIds(contents, created);
        }
      }
      createdParents.push(...makeDirs(path.dirname(step.path), 0o755));
      const nonce = step.path.endsWith(INSTALL_HEALTH_NONCE);
      const identity = step.path.endsWith(PANEL_IDENTITY_FILE) || step.path.endsWith(PANEL_RECORD_FILE);
      if (service) {
        // Looked at before the packages were fetched, which takes a while, and once more where it counts.
        replaceFile(step.path, contents, undefined, mode, () => {
          if (stands(step.path)) throw new SystemToolError(standsAlready(step.path));
        });
        created.serviceFile = { path: step.path, text: contents };
      } else if (marker) {
        replaceNoted(created.changed, step.path, contents, mode, undefined, look);
      } else if (nonce || identity) {
        replaceFile(step.path, contents, undefined, step.mode ?? (nonce || step.path.endsWith(PANEL_IDENTITY_FILE) ? 0o600 : 0o644), look);
      } else {
        writeSynced(step.path, contents, { mode, flag: step.exclusive ? "wx" : "w" });
      }
      // One of an earlier install goes too: no service has it, and the next install makes its own.
      if (identity) created.panelFiles.set(step.path, contents);
      syncName(step.path);
      continue;
    }
    if (step.op === "init") {
      const file = path.join(step.stateDir, "verax.env");
      const stood = lookAt(file);
      if (platform === "win32" && stood?.isFile() && !stood.isSymbolicLink()) {
        try {
          whenLetGo(`settings in ${step.stateDir}`, () => sameSettings(file, step.envWas ?? null));
          const bytes = settingsBytes(file);
          if (bytes === null) throw new Error(changedMeanwhile(file));
          earlierBytes = bytes;
          copyPath = writeSettingsCopy(path.win32.dirname(step.stateDir), bytes, (at) => {
            copyPath = at;
          });
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "EBUSY") throw err;
          io.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
          return finish(1);
        }
      }
      const code = await runInitLocal(
        [
          "--local",
          step.stateDir,
          "--days",
          String(step.days),
          "--port",
          String(step.port),
          ...(step.force ? ["--force"] : []),
          ...(step.envText || !step.operatorDoor ? [] : ["--operator-door", step.operatorDoor]),
        ],
        io,
        {
          quiet: true,
          noOwnerGrant: step.noOwnerGrant,
          env: installEnv,
          installed: true,
          displayTokenPath: plan.tokenPath,
          port: step.port,
          ...(step.envText ? { envText: step.envText, beforeSettings: () => sameSettings(file, step.envWas ?? null) } : {}),
          ...(step.audience ? { audience: step.audience } : {}),
        },
      );
      if (code !== 0) return finish(code);
      wroteEnv = true;
      if (step.envText) created.settings = { path: file, text: step.envText, was: step.envWas ?? null, stood };
      continue;
    }
    if (step.op === "take-state") {
      const taken = takeStep(step);
      if (taken) {
        io.stderr.write(`${terminalText(taken)}\n`);
        return finish(EX_CONFIG);
      }
      continue;
    }
    if (step.op === "place-token") {
      const placed = placeInstalledToken(plan.stateDir, step.path, platform);
      if (!placed.ok) {
        io.stderr.write(placed.error.endsWith("\n") ? placed.error : `${placed.error}\n`);
        return finish(EX_CONFIG);
      }
      continue;
    }
    if (step.op === "user-token") {
      if (step.uid === 0) {
        io.stderr.write("refusing: the invoking uid is 0\n");
        return finish(EX_CONFIG);
      }
      const stateToken = path.posix.join(plan.stateDir, "local-issuer", "agent.token");
      let token = "";
      try {
        token = readFileSync(stateToken, "utf8");
      } catch {
        io.stderr.write("agent token was not created in the state directory\n");
        return finish(EX_CONFIG);
      }
      const spec: UserTokenSpawn = {
        uid: step.uid,
        gid: step.gid,
        tokenDir: step.tokenDir,
        tokenPath: step.tokenPath,
        token,
      };
      const ran = spawnUserToken
        ? spawnUserToken(spec)
        : spawnSync(process.execPath, ["--input-type=module", "-e", USER_TOKEN_WRITER], {
            uid: step.uid,
            gid: step.gid,
            input: token,
            encoding: "utf8",
            shell: false,
            windowsHide: true,
            env: { VERAX_TOKEN_DIR: step.tokenDir, VERAX_TOKEN_PATH: step.tokenPath },
          });
      if ((ran.status ?? 1) !== 0) {
        const detail = `${ran.stderr || ran.stdout || "token was not written"}`.trim();
        io.stderr.write(detail.endsWith("\n") ? detail : `${detail}\n`);
        return finish(ran.status === EX_CONFIG ? EX_CONFIG : 1);
      }
      continue;
    }
    if (step.op === "remove") {
      if (step.path.endsWith(PANEL_RECORD_FILE)) takeRecord(step.path, io, plan.codeDir);
      else (step.file ? removeFile : removeTree)(step.path);
      continue;
    }
    // After the last thing that has to hold: until then it is the one record of whose account this is.
    const dropKeptMarker = (): void => {
      if (keptMarkerPath) removeRollbackPath(keptMarkerPath, io, (file) => takeRecord(file, io));
    };
    if (step.op === "wait-healthz") {
      if (!(await waitHealth(step.port, healthTimeoutMs ?? step.timeoutMs, io, step.nonce))) {
        io.stderr.write(`install-health-timeout:${step.port}\n`);
        reportHealthTimeout(platform, plan.stateDir, step.port, call, io);
        return finish(1);
      }
      if (platform === "linux") writeSelinuxSuccess(call, io);
      if (!plan.ops.some((op) => op.op === "wait-panel")) dropKeptMarker();
      continue;
    }
    if (step.op === "wait-panel") {
      if (!(await waitPanel(step.record, healthTimeoutMs ?? step.timeoutMs))) {
        const { port, origin } = new URL(step.record.origin);
        io.stderr.write(`install-panel-timeout:${port}\nthe service answers, but the panel of this install does not answer at ${origin}\n`);
        return finish(1);
      }
      dropKeptMarker();
      continue;
    }
    io.stdout.write(step.text.endsWith("\n") ? step.text : `${step.text}\n`);
  }
  behind = false;
  if (copyPath !== null) {
    const left = copyPath;
    try {
      removeSettingsCopy(left);
      copyPath = null;
    } catch {
      nameCopy(io, left);
    }
  }
  return finish(0);
  } catch (err) {
    if (failedBehind.current !== null || behind || err === FAILED_BEHIND) {
      const returned = failedBehind.current?.returned === true || err === FAILED_BEHIND;
      behind = true;
      const held = heldStreams(io);
      try {
        return endFailedInstall(held, returned, returned ? null : err);
      } catch (failed) {
        const io = held;
        io.stderr.write(`The install failed: ${terminalText(failed instanceof Error ? failed.message : String(failed))}. It is not taken back.\n`);
        return 1;
      }
    }
    if (status === 0) status = 1;
    throw err;
  } finally {
    if (!behind) {
      const whole = status !== 0 && rollbackCreatedThisRun(created, plan, platform, call, io, takeStep);
      // One that stays is said, and does not undo an install that holds.
      for (const dir of createdTemps) removeRollbackPath(dir, io);
      if (whole && created.winRoot !== "") takeBackRoot(created.winRoot, io);
      if (status !== 0) removeEmptyDirs(createdParents);
      if (status !== 0) settleCopyBeforeEnable(io, envFile, copyPath, earlierBytes);
    }
  }
}

function invokingEnv(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  exec: (argv: string[]) => ExecResult,
): { env: NodeJS.ProcessEnv; invokingHome?: string } | { error: string } {
  const given = env.VERAX_INVOKING_HOME?.trim() ?? "";
  if (platform === "linux") {
    const user = env.SUDO_USER?.trim() ?? "";
    if (user === "") return { env };
    const looked = exec(toolArgv("getent", ["passwd", user], "linux"));
    const home = (looked.stdout ?? "").split(":")[5]?.trim() ?? "";
    if (looked.status === 0 && home !== "") {
      if (given !== "" && given !== home) {
        return { error: `refusing: VERAX_INVOKING_HOME ${given} is not the home ${home}` };
      }
      return { env: { ...env, VERAX_INVOKING_HOME: home }, invokingHome: home };
    }
    return { error: `verax install could not read the home of ${user} from getent` };
  }
  if (platform === "darwin") {
    const user = env.SUDO_USER?.trim() ?? "";
    if (user === "") return { env };
    const looked = exec(toolArgv("dscl", [".", "-read", `/Users/${user}`, "NFSHomeDirectory"], "darwin"));
    const home = (looked.stdout ?? "").match(/NFSHomeDirectory:\s*(\S+)/)?.[1] ?? "";
    if (looked.status === 0 && home !== "") {
      if (given !== "" && given !== home) {
        return { error: `refusing: VERAX_INVOKING_HOME ${given} is not the home ${home}` };
      }
      return { env: { ...env, VERAX_INVOKING_HOME: home }, invokingHome: home };
    }
    return { error: `verax install could not read the home of ${user} from dscl` };
  }
  return { env };
}

function installMarkerText(
  opts: PlanOpts,
  paths: Paths,
  extra?: {
    createdAccount?: boolean;
    createdUser?: boolean;
    createdGroup?: boolean;
    accountUid?: number;
    accountGid?: number;
    accountSid?: string;
    serviceFile?: string;
  },
): string {
  const body: Record<string, unknown> = {
    version: opts.bodyVersion,
    codeDir: paths.codeDir,
    stateDir: paths.stateDir,
    installedAt: new Date().toISOString(),
    source: opts.fromTarballs ? "tarballs" : "registry",
  };
  if (extra?.createdAccount) body.createdAccount = true;
  if (extra?.createdUser) body.createdUser = true;
  if (extra?.createdGroup) body.createdGroup = true;
  if (extra?.accountUid !== undefined) body.accountUid = extra.accountUid;
  if (extra?.accountGid !== undefined) body.accountGid = extra.accountGid;
  if (extra?.accountSid) body.accountSid = extra.accountSid;
  if (extra?.serviceFile) body.serviceFile = extra.serviceFile;
  return `${JSON.stringify(body, null, 2)}\n`;
}

/** The number of each record that has one. Null when it was not answered. */
function darwinNumbers(exec: ToolExec, records: "/Users" | "/Groups", field: string): Map<string, number> | null {
  const ran = exec(toolArgv("dscl", [".", "-list", records, field], "darwin"));
  if (ran.status !== 0) return null;
  const rows = (ran.stdout ?? "").split(/\r?\n/).map((line) => /^(\S.*?)\s+(-?\d+)\s*$/.exec(line));
  return new Map(rows.flatMap((row) => (row ? [[row[1]!, Number(row[2])] as const] : [])));
}

function firstFreeDarwinId(used: Map<string, number>): number | null {
  const taken = new Set(used.values());
  for (let n = 200; n <= 400; n += 1) if (!taken.has(n)) return n;
  return null;
}

/**
 * The numbers of the account: its own, or free ones. It is ours when the user and the group are both there, belong together
 * and have the numbers that the record of an install names. A list has an answer for a name that is not there. What an
 * install which was stopped left without its number is not in it either, and is made whole.
 */
function pickDarwinAccount(
  exec: ToolExec,
  prior: { createdUser: boolean; createdGroup: boolean; accountUid?: number | undefined; accountGid?: number | undefined },
  stateOf: (uid: number) => string | null,
): NonNullable<PlanOpts["darwinAccount"]> | { error: string } {
  const users = darwinNumbers(exec, "/Users", "UniqueID");
  const primary = darwinNumbers(exec, "/Users", "PrimaryGroupID");
  const groups = darwinNumbers(exec, "/Groups", "PrimaryGroupID");
  if (!users || !primary || !groups) return { error: unreadAccount("darwin") };
  const [liveUid, ownGid] = [users.get(DARWIN_USER), groups.get(DARWIN_USER)];
  if (liveUid !== undefined) {
    const whole = ownGid !== undefined && primary.get(DARWIN_USER) === ownGid;
    if (!whole || !prior.createdUser || !prior.createdGroup || !accountIdsMatch(prior.accountUid, prior.accountGid, liveUid, ownGid)) {
      return { error: strayAccount("darwin", "user", stateOf(liveUid)) };
    }
    return { uid: liveUid, gid: ownGid, createUser: false, createGroup: false, recordUser: true, recordGroup: true };
  }
  if (ownGid !== undefined) return { error: strayAccount("darwin", "group", null) };
  // The lists are of the accounts that this Mac keeps itself. It can know one from a directory service as well.
  if (exec(toolArgv("id", ["-u", DARWIN_USER], "darwin")).status === 0) {
    return { error: `refusing: this Mac knows an account ${DARWIN_USER} from a directory service, and verax install makes one of its own with that name. Give the other one another name, then run the same command` };
  }
  const uid = firstFreeDarwinId(users);
  if (uid === null) return { error: "no free UniqueID in 200-400" };
  const gid = firstFreeDarwinId(groups);
  if (gid === null) return { error: "no free PrimaryGroupID in 200-400" };
  return { uid, gid, createUser: true, createGroup: true, recordUser: true, recordGroup: true };
}

const MARKER_LIMIT = 64 * 1024;

/**
 * A regular file and no link, of at most 64 KiB, on POSIX one that root owns. Null when there is none, or none of ours.
 * A disk that does not give it is an error, not an answer.
 */
function readMarkerText(file: string, posix: boolean, ownerOk?: (uid: number) => boolean): string | null {
  const owned = ownerOk ?? ((uid: number) => uid === 0);
  let fd: number | undefined;
  try {
    const listed = lstatSync(file);
    if (listed.isSymbolicLink() || !listed.isFile() || listed.size > MARKER_LIMIT) return null;
    if (posix && !owned(listed.uid)) return null;
    fd = openSync(file, constants.O_RDONLY | (posix ? (constants.O_NOFOLLOW ?? 0) : 0));
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > MARKER_LIMIT) return null;
    if (posix && !owned(opened.uid)) return null;
    const buf = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch (err) {
    if (["ENOENT", "ENOTDIR", "ELOOP"].includes((err as NodeJS.ErrnoException).code ?? "")) return null;
    throw err;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

type InstallMarker = { path: string; text: string };

/**
 * A marker that has what every install writes. Null for any other text: what somebody else wrote is not believed.
 * `says` counts what an uninstall can use of it.
 */
function markerObject(file: string, text: string | null): (InstallMarker & { says: number }) | null {
  try {
    const parsed = JSON.parse(text ?? "null") as Record<string, unknown> | null;
    if (text === null || typeof parsed?.version !== "string" || typeof parsed.codeDir !== "string") return null;
    const made = ["createdAccount", "createdUser", "createdGroup"].filter((key) => parsed[key] === true).length;
    const ids = ["accountUid", "accountGid"].filter((key) => Number.isInteger(parsed[key])).length;
    // An id can be asked of the system again. That the account is the install's own is written nowhere else.
    return { path: file, text, says: made * 10 + ids + (typeof parsed.accountSid === "string" ? 1 : 0) };
  } catch {
    return null;
  }
}

/** Whether that text is a marker. One that was cut short is none: nobody can tell it from a file of somebody's. */
const markerText = (text: string): boolean => markerObject("", text) !== null;

/** The primary marker, unless the relocated copy says more. Throws when neither is a marker and one could not be read. */
function readInstallMarker(primary: string, kept: string | undefined, posix: boolean, ownerOk?: (uid: number) => boolean): InstallMarker | null {
  let failed: unknown;
  const [first, second] = [primary, kept].map((file) => {
    try {
      return file === undefined ? null : markerObject(file, readMarkerText(file, posix, ownerOk));
    } catch (err) {
      failed = err;
      return null;
    }
  });
  const best = second && second.says > (first?.says ?? -1) ? second : first;
  if (failed !== undefined && !best) throw failed;
  return best ? { path: best.path, text: best.text } : null;
}

/** Relocated trees are written by the test runner, not root. */
function ownerCheck(posixRoot: string | undefined): (uid: number) => boolean {
  return posixRoot ? () => true : (uid) => uid === 0;
}

function markerFlags(file: string, kept?: string, posix = false, ownerOk?: (uid: number) => boolean): MarkerFlags {
  return flagsOf(readInstallMarker(file, kept, posix, ownerOk)?.text);
}

function markerSays(file: string, kept?: string, posix = false, ownerOk?: (uid: number) => boolean): Record<string, unknown> {
  return JSON.parse(readInstallMarker(file, kept, posix, ownerOk)?.text ?? "{}") as Record<string, unknown>;
}

type MarkerFlags = {
  createdAccount: boolean;
  createdUser: boolean;
  createdGroup: boolean;
  accountUid?: number;
  accountGid?: number;
  accountSid?: string;
  /** SHA-256 of the service file that the install wrote. */
  serviceFile?: string;
  parentModuleDirs: string[];
  createdTask: boolean;
};

function flagsOf(text: string | undefined): MarkerFlags {
  const empty = { createdAccount: false, createdUser: false, createdGroup: false, parentModuleDirs: [] as string[], createdTask: false };
  try {
    if (text === undefined) return empty;
    const parsed = JSON.parse(text) as {
      createdAccount?: unknown;
      createdUser?: unknown;
      createdGroup?: unknown;
      accountUid?: unknown;
      accountGid?: unknown;
      accountSid?: unknown;
      serviceFile?: unknown;
      parentModuleDirs?: unknown;
      createdTask?: unknown;
    };
    const uid = typeof parsed.accountUid === "number" && Number.isInteger(parsed.accountUid) ? parsed.accountUid : undefined;
    const gid = typeof parsed.accountGid === "number" && Number.isInteger(parsed.accountGid) ? parsed.accountGid : undefined;
    const sid = typeof parsed.accountSid === "string" && /^S-1-[0-9-]+$/i.test(parsed.accountSid) ? parsed.accountSid.toUpperCase() : undefined;
    const parentModuleDirs = Array.isArray(parsed.parentModuleDirs)
      ? parsed.parentModuleDirs.filter((dir): dir is string => typeof dir === "string" && parentModuleDirRecord(dir))
      : [];
    return {
      createdAccount: parsed.createdAccount === true,
      createdUser: parsed.createdUser === true,
      createdGroup: parsed.createdGroup === true,
      createdTask: parsed.createdTask === true,
      parentModuleDirs,
      ...(uid !== undefined ? { accountUid: uid } : {}),
      ...(gid !== undefined ? { accountGid: gid } : {}),
      ...(sid !== undefined ? { accountSid: sid } : {}),
      ...(typeof parsed.serviceFile === "string" ? { serviceFile: parsed.serviceFile } : {}),
    };
  } catch {
    return empty;
  }
}

/**
 * Whether an install of Verax can be seen here: its record, its packages or the list of its files, its settings, or a service file
 * that starts it. Another program can have directories and a service with these names.
 */
function installSeen(records: readonly (string | undefined)[], dirs: { codeDir: string; stateDir: string }, serviceFile: string | null): boolean {
  const record = (file: string | undefined): boolean => file !== undefined && markerText(textAt(file));
  const settings = (): boolean => {
    const file = path.join(dirs.stateDir, "verax.env");
    if (!stands(file)) return false;
    // The account of the service can change that directory.
    const read = readEnvFile(file);
    if (!read.ok && read.held) throw new SystemToolError(read.reason);
    return read.ok && /^\s*(export\s+)?VERAX_STATE_DIR\s*=/m.test(read.text);
  };
  return records.some(record) || codeSeen(dirs.codeDir) || settings() || (serviceFile !== null && textAt(serviceFile).includes(BODY_FILES));
}

const BODY_FILES = "node_modules/@verax-ai/body/";
const textAt = (file: string): string => (lookAt(file)?.isFile() ? readFileSync(file, "utf8") : "");

/** Whether the directory itself shows an install: its packages, or the list of its files. */
function codeSeen(codeDir: string): boolean {
  return (
    textAt(path.join(codeDir, "node_modules", "@verax-ai", "body", "package.json")).includes('"@verax-ai/body"') ||
    textAt(path.join(codeDir, "MANIFEST.sha256")).includes(BODY_FILES)
  );
}

const NOT_SEEN = "nothing in it says that verax install made it. If it is from an install that was stopped, delete it";

function ourMarker(file: string, kept?: string, posix = false, ownerOk?: (uid: number) => boolean): boolean {
  const { version, codeDir } = markerSays(file, kept, posix, ownerOk);
  return typeof version === "string" && typeof codeDir === "string";
}

function markerVersion(file: string, kept?: string, posix = false, ownerOk?: (uid: number) => boolean): string | undefined {
  const { version } = markerSays(file, kept, posix, ownerOk);
  return typeof version === "string" ? version : undefined;
}

function accountIdsMatch(recordedUid: number | undefined, recordedGid: number | undefined, liveUid: number | undefined, liveGid: number | undefined): boolean {
  if (recordedUid !== undefined && liveUid !== recordedUid) return false;
  if (recordedGid !== undefined && liveGid !== recordedGid) return false;
  return true;
}

function compareVersions(left: string, right: string): number {
  const a = left.split(".").map((part) => Number(part));
  const b = right.split(".").map((part) => Number(part));
  for (let i = 0; i < 3; i += 1) {
    const d = (Number.isInteger(a[i]) ? a[i]! : 0) - (Number.isInteger(b[i]) ? b[i]! : 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** Existing token parent: real directory the agent cannot steal, or a refusal sentence. */
export function tokenParentRefusal(facts: {
  dir: string;
  symlink: boolean;
  directory: boolean;
  reparse: boolean;
  platform: NodeJS.Platform;
  uid: number;
  invokingUid?: number;
  ownerSid?: string;
  invokingSid?: string;
}): string | null {
  if (facts.symlink || facts.reparse) return `refusing: ${facts.dir} is a reparse point`;
  if (!facts.directory) return `refusing: ${facts.dir} is not a directory`;
  if (facts.platform === "win32") {
    const owner = facts.ownerSid?.trim().toUpperCase() ?? "";
    const invoking = facts.invokingSid?.trim().toUpperCase() ?? "";
    if (owner !== "" && (owner === invoking || TRUSTED_FOLDER_OWNER_SIDS.has(owner))) return null;
    return `refusing: ${facts.dir} is not owned by the invoking user`;
  }
  if (facts.uid === 0 || (facts.invokingUid !== undefined && facts.uid === facts.invokingUid)) return null;
  return `refusing: ${facts.dir} is not owned by the invoking user`;
}

/**
 * By-path chown and chmod. `ensureTokenParent` does not run these.
 * It opens the directory and changes that descriptor.
 */
export function rootOwnedTokenParentArgv(dir: string, invokingUid: number, platform: NodeJS.Platform): string[][] {
  const spec = platform === "darwin" ? "darwin" : "linux";
  return [
    toolArgv("chown", [`${invokingUid}:`, dir], spec),
    toolArgv("chmod", ["0700", dir], spec),
  ];
}

type WinOwnerCache = {
  sidResolved: boolean;
  sid?: string;
  owners: Map<string, string | undefined>;
};

let winOwnerCache: WinOwnerCache | null = null;
let winOwnerDepth = 0;

/** One invoking SID and one owner lookup per path for this install or init run. */
export function beginWinOwnerRun(): void {
  if (winOwnerDepth === 0) winOwnerCache = { sidResolved: false, owners: new Map() };
  winOwnerDepth += 1;
}

export function endWinOwnerRun(): void {
  winOwnerDepth = Math.max(0, winOwnerDepth - 1);
  if (winOwnerDepth === 0) winOwnerCache = null;
}

/** Owner SID of an existing directory, and the SID of this process. */
export function windowsDirectorySids(
  dir: string,
  exec: (argv: string[]) => ExecResult = defaultExec,
): { ownerSid: string | undefined; invokingSid: string | undefined } {
  return {
    ownerSid: directoryOwnerSid(dir, exec),
    invokingSid: invokingSid(exec),
  };
}

function directoryOwnerSid(dir: string, exec: (argv: string[]) => ExecResult): string | undefined {
  const cached = winOwnerCache?.owners;
  if (cached?.has(dir)) return cached.get(dir);
  const ran = exec(toolArgv("powershell", [
    "-NoProfile",
    "-Command",
    directoryOwnerSidCommand(dir),
  ], "win32"));
  const sid = (ran.status ?? 1) !== 0 ? undefined : `${ran.stdout ?? ""}`.match(/S-1-[0-9-]+/i)?.[0];
  cached?.set(dir, sid);
  return sid;
}

function sudoUserUid(env: NodeJS.ProcessEnv, exec: (argv: string[]) => ExecResult, platform: NodeJS.Platform): number | undefined {
  const user = env.SUDO_USER?.trim() ?? "";
  if (user === "") return undefined;
  const spec = platform === "darwin" ? "darwin" : "linux";
  const ran = exec(toolArgv("id", ["-u", user], spec));
  if ((ran.status ?? 1) !== 0) return undefined;
  const uid = Number.parseInt((ran.stdout ?? "").trim(), 10);
  return Number.isInteger(uid) ? uid : undefined;
}

/**
 * Create a missing token parent with recursive mkdir.
 * An existing directory must be a real directory, not a symlink or reparse point,
 * owned by the invoking user, Administrators, SYSTEM, or root. A root-owned
 * POSIX directory is given to the invoking uid and mode 0700 through the
 * directory descriptor, after the dev/ino is checked against the lstat.
 * `beforeChange` runs after that lstat and the owner check, before the descriptor
 * is opened. Tests use it to swap the directory.
 * Returns the directories that it made, the outermost first.
 */
export function ensureTokenParent(
  dir: string,
  env: NodeJS.ProcessEnv = process.env,
  exec: ToolExec = defaultExec,
  beforeChange?: () => void,
): string[] {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(dir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    const made = makeDirs(dir);
    if (process.platform !== "win32") {
      try {
        chmodSync(dir, 0o700);
      } catch {
        // The platform does not honour the mode bit.
      }
    }
    return made;
  }
  const platform = process.platform;
  const reparse = pathIsReparse(dir, exec, platform);
  const owned = !reparse && !st.isSymbolicLink() && st.isDirectory();
  const invokingUid = owned && platform !== "win32" ? sudoUserUid(env, exec, platform) : undefined;
  const reason = tokenParentRefusal({
    dir,
    symlink: st.isSymbolicLink(),
    directory: st.isDirectory(),
    reparse,
    platform,
    uid: st.uid,
    invokingUid,
    ownerSid: owned && platform === "win32" ? directoryOwnerSid(dir, exec) : undefined,
    invokingSid: owned && platform === "win32" ? invokingSid(exec) : undefined,
  });
  if (reason) throw new SystemToolError(reason);
  if (platform === "win32") return [];
  const repair = st.uid === 0 && invokingUid !== undefined && invokingUid !== 0;
  if (!repair && !beforeChange) return [];
  beforeChange?.();
  const fd = openTokenParentNoFollow(dir);
  try {
    const opened = fstatSync(fd);
    if (!opened.isDirectory() || opened.dev !== st.dev || opened.ino !== st.ino) {
      throw new SystemToolError(`refusing: ${dir} dev/ino mismatch`);
    }
    if (!repair || invokingUid === undefined) return [];
    try {
      fchownSync(fd, invokingUid, -1);
      fchmodSync(fd, 0o700);
    } catch (err) {
      const message = err instanceof Error ? err.message : "chown failed";
      throw new SystemToolError(message.trim() || "chown failed");
    }
    return [];
  } finally {
    closeSync(fd);
  }
}

/** Directory descriptor for the lstat'd inode. A symlink is a dev/ino mismatch. */
function openTokenParentNoFollow(dir: string): number {
  const directory = constants.O_DIRECTORY ?? 0;
  const nofollow = constants.O_NOFOLLOW ?? 0;
  try {
    return openSync(dir, constants.O_RDONLY | directory | nofollow);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "ENOTDIR" || code === "ENOENT") {
      throw new SystemToolError(`refusing: ${dir} dev/ino mismatch`);
    }
    throw err;
  }
}

function pathIsReparse(file: string, exec: (argv: string[]) => ExecResult, platform: NodeJS.Platform): boolean {
  const there = lookAt(file);
  if (there === undefined) return false;
  if (there.isSymbolicLink()) return true;
  if (platform !== "win32") return false;
  return exec(toolArgv("fsutil", ["reparsepoint", "query", file], "win32")).status === 0;
}

/** Takes the macOS access list off a directory: it can let an account write where owner and mode do not. */
type ClearAcl = (dir: Place) => boolean;

/** Opens a directory without following a link, and makes it root's. `mode` absent only takes away what group and others may change. */
function takeStateDir(dir: Place, mode?: number, accountUid?: number | "any", clearAcl?: ClearAcl): string | null {
  let listed: Stats;
  try {
    listed = lstatSync(dir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    return `refusing: ${dir} could not be read`;
  }
  if (listed.isSymbolicLink() || !listed.isDirectory()) return `refusing: ${dir} is not a directory`;
  let fd: number;
  try {
    fd = openSync(dir, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NOFOLLOW ?? 0));
  } catch {
    return `refusing: ${dir} could not be opened`;
  }
  try {
    const opened = fstatSync(fd);
    if (opened.uid !== 0 && accountUid !== "any" && opened.uid !== accountUid) {
      return `refusing: ${dir} is not owned by root or the recorded account`;
    }
    if (mode === 0o755 && (opened.mode & 0o022) !== 0) {
      return `refusing: ${dir} can be changed by group or others`;
    }
    fchownSync(fd, 0, 0);
    fchmodSync(fd, mode ?? opened.mode & 0o755);
    if (clearAcl && !clearAcl(dir)) return `refusing: the access list of ${dir} could not be removed`;
    return null;
  } catch (err) {
    return `refusing: ${dir} could not be taken: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    closeSync(fd);
  }
}

/** Every directory under `dir`, outermost first: what is above a name is root's before the name is read. */
function takeStateTree(dir: Place, mode?: number, accountUid?: number | "any", clearAcl?: ClearAcl): string | null {
  const refused = takeStateDir(dir, mode, accountUid, clearAcl);
  if (refused || !stands(dir)) return refused;
  for (const { at, entry } of entriesOf(dir)) {
    const inner = entry.isDirectory() ? takeStateTree(at, undefined, accountUid, clearAcl) : null;
    if (inner) return inner;
  }
  return null;
}

/**
 * The refusal for the first file under `dir` that has another name. `chown -R` would
 * give the service account that other file too, wherever its name is.
 */
export function secondNameRefusal(dir: Place): string | null {
  if (!stands(dir)) return null;
  for (const { at, entry } of entriesOf(dir)) {
    if (entry.isDirectory()) {
      const inner = secondNameRefusal(at);
      if (inner) return inner;
    } else if ((lookAt(at)?.nlink ?? 1) > 1) {
      // A file that a running service removes meanwhile has no name at all.
      return `refusing: ${terminalText(String(at))} has a second name (a hard link). Put a copy in its place, then run the same command`;
    }
  }
  return null;
}

/**
 * The install gives the kept directory another owner, file by file, and the service could write there. On Windows
 * `icacls /T` goes through a link to a directory too, and would give what is behind it other rights.
 */
function outsideRefusal(stateDir: string, platform: NodeJS.Platform): string | null {
  return (platform === "win32" ? windowsRemovalRefusal(stateDir) : null) ?? secondNameRefusal(stateDir);
}

type TakeStep = Extract<PlanOp, { op: "take-state" }>;
export type TakeState = (step: TakeStep, clearAcl?: ClearAcl) => string | null;

const takeState: TakeState = (step, clearAcl) =>
  step.tree
    ? (takeStateTree(step.path, step.mode, step.accountUid, clearAcl) ?? (step.accountUid === "any" ? null : secondNameRefusal(step.path)))
    : takeStateDir(step.path, step.mode, step.accountUid, clearAcl);

type Take = (step: TakeStep) => string | null;

function takeOn(platform: NodeJS.Platform, exec: ToolExec, take: TakeState = takeState): Take {
  return (step) => take(step, platform === "darwin" ? (dir) => exec(toolArgv("chmod", ["-N", String(dir)], "darwin")).status === 0 : undefined);
}

/**
 * Before root goes through a state that goes: every directory of it is root's. What still runs of the service could put a link in
 * the place of one meanwhile. Throws when that cannot be had, and nothing has gone by then. A link goes alone.
 */
function closeState(stateDir: string, platform: NodeJS.Platform, take: Take): void {
  if (platform === "win32" || !lookAt(stateDir)?.isDirectory()) return;
  const refused = take({ op: "take-state", path: stateDir, mode: 0o700, tree: true, accountUid: "any" });
  if (refused) throw new Error(refused);
}

function linuxFact(dir: string, exec: (argv: string[]) => ExecResult): { exists: boolean; symlink: boolean; owner: string } {
  const st = lookAt(dir);
  if (st === undefined) return { exists: false, symlink: false, owner: "" };
  const owner = (exec(toolArgv("stat", ["-c", "%U", dir], "linux")).stdout ?? "").trim();
  // What stat prints for a uid that no account has any more.
  return { exists: true, symlink: st.isSymbolicLink(), owner: owner === "UNKNOWN" ? String(st.uid) : owner };
}

/** Resolved path: root-owned and not group- or other-writable. A sticky ancestor is kept. The symlink itself is not the object. */
function posixEntryUntrusted(file: string, ancestor: boolean): boolean {
  try {
    const st = lstatSync(file);
    return posixOthersCanReplace({ uid: st.uid, mode: st.mode, symlink: st.isSymbolicLink() }, ancestor);
  } catch {
    return true;
  }
}

function linuxFileUntrusted(file: string): boolean {
  try {
    const listed = lstatSync(file);
    if (listed.uid !== 0 || (listed.mode & 0o022) !== 0) return true;
    if (listed.isSymbolicLink()) {
      const followed = statSync(file);
      if (followed.uid !== 0 || (followed.mode & 0o022) !== 0) return true;
    }
    return false;
  } catch {
    return true;
  }
}

/** Owner + Administrators + SYSTEM. Throws when whoami or icacls fails. */
/**
 * Owner, Administrators and SYSTEM only. A directory that already holds files needs `directory`:
 * the grants then carry `(OI)(CI)`, so its children inherit them. Without it `/inheritance:r`
 * leaves every existing child with an empty DACL.
 */
export function restrictToOwnerWin32(target: string, spawn: ToolSpawn = defaultToolSpawn, directory = false): void {
  const whoami = requireSystemTool("whoami", "win32");
  const icacls = requireSystemTool("icacls", "win32");
  const opts = { encoding: "utf8" as const, windowsHide: true as const, shell: false as const, env: systemToolEnv("win32") };
  let sid = winOwnerCache?.sidResolved ? winOwnerCache.sid : undefined;
  if (!winOwnerCache?.sidResolved) {
    const who = spawn(whoami, ["/user", "/fo", "csv", "/nh"], opts);
    if ((who.status ?? 1) !== 0) {
      throw new Error(`whoami failed: ${(who.stderr || who.stdout || "").trim()}`);
    }
    sid = /S-1-[0-9-]+/.exec(who.stdout ?? "")?.[0];
    if (winOwnerCache) {
      winOwnerCache.sidResolved = true;
      winOwnerCache.sid = sid;
    }
  }
  if (!sid) throw new Error("whoami did not return a SID");
  const rights = directory ? "(OI)(CI)F" : "F";
  const ran = spawn(icacls, [target, "/inheritance:r", "/grant:r", `*${sid}:${rights}`, `${ADMINISTRATORS_SID}:${rights}`, `${SYSTEM_SID}:${rights}`], opts);
  if ((ran.status ?? 1) !== 0) {
    throw new Error(`icacls failed: ${(ran.stderr || ran.stdout || "icacls failed").trim()}`);
  }
}

/** True for an access list that is not the parent's and allows these accounts only, each in a plain entry. */
export function allowsOnlyWin32(sddl: string, allowed: ReadonlySet<string>): boolean {
  const dacl = daclBody(sddl);
  const flags = dacl === null ? null : /^[A-Z]*/i.exec(dacl)![0];
  if (dacl === null || !/P/i.test(flags!)) return false;
  const entries = aceInners(dacl.slice(flags!.length));
  if (entries === null || entries.length === 0) return false;
  return entries.every((entry) => {
    const fields = entry.split(";");
    const sid = canonicalSid(fields[5] ?? "");
    return fields.length === 6 && fields[0]!.toUpperCase() === "A" && sid !== null && allowed.has(sid);
  });
}

/**
 * Whose state directory this is. An installed service's allows its account, Administrators, SYSTEM
 * and the person at the keyboard. Every other one is "own". "unknown" when Windows did not answer:
 * to take that for "own" would shut the service out of what is written next.
 */
export function stateDirOfWin32(dir: string, exec: ToolExec = defaultExec): "service" | "own" | "unknown" {
  const read = sddlOrMiss(readSddlBatch(exec, [dir]), dir);
  if (read.status !== 0) return "unknown";
  const ran = exec(toolArgv("powershell", ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SERVICE_SID_OR_NONE_COMMAND], "win32"));
  const service = (ran.status ?? 1) === 0 ? /^(none|S-1-[0-9-]+)$/im.exec((ran.stdout ?? "").trim())?.[0] : undefined;
  if (service === undefined) return "unknown";
  if (service.toLowerCase() === "none") return "own";
  const mine = windowsInvokingSid(exec);
  if (!mine) return "unknown";
  return allowsOnlyWin32(read.text, new Set(["S-1-5-18", "S-1-5-32-544", service.toUpperCase(), mine.toUpperCase()])) ? "service" : "own";
}

function tarballTrustMessage(target: string): string {
  return `${target} can be changed by a non-administrator; --from-tarballs refuses it`;
}

export function orderTarballs(files: readonly string[]): string[] {
  const rank = (file: string): number => {
    const base = path.basename(file);
    if (base.includes("inventory")) return 0;
    if (base.includes("proxy")) return 1;
    if (base.includes("body")) return 2;
    return 9;
  };
  return [...files].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}

function invokingSid(exec: (argv: string[]) => ExecResult): string | undefined {
  if (winOwnerCache?.sidResolved) return winOwnerCache.sid;
  const ask = (): string | undefined => `${exec(toolArgv("whoami", ["/user"], "win32")).stdout ?? ""}`.match(/S-1-[0-9-]+/)?.[0];
  const sid = ask() ?? ask();
  if (winOwnerCache) {
    winOwnerCache.sidResolved = true;
    winOwnerCache.sid = sid;
  }
  return sid;
}

const OWNER_DENIED = "VERAX-OWNER-DENIED";

/**
 * Prints the file's owner, then this token's user and the groups it holds
 * enabled. `WindowsIdentity.Groups` leaves out a group held for deny only,
 * which is what Administrators is in a session that is not elevated.
 */
function fileOwnerSidCommand(file: string): string {
  return psPrefixed(
    ["Microsoft.PowerShell.Security"],
    [
      `try { $owner = (Get-Acl -LiteralPath ${psQuoted(file)} -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }`,
      `catch [System.UnauthorizedAccessException] { '${OWNER_DENIED}'; exit 0 }`,
      "$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()",
      "'owner ' + $owner",
      "'user ' + $id.User.Value",
      "$id.Groups | ForEach-Object { 'group ' + $_.Value }",
    ].join("\n"),
  );
}

/**
 * Whether this process holds the owner's rights over `file`: the owner is its
 * user, or a group its token holds enabled. An owner reads the security
 * descriptor even under an entry that denies it the file, so a caller who is
 * refused the descriptor is not the owner. Output that names no owner or no
 * user is "unknown", never "other".
 */
export function windowsFileOwner(
  file: string,
  exec: (argv: string[]) => ExecResult = defaultExec,
): "self" | "other" | "unknown" {
  let ran: ExecResult;
  try {
    ran = exec(toolArgv("powershell", ["-NoProfile", "-NonInteractive", "-Command", fileOwnerSidCommand(file)], "win32"));
  } catch {
    return "unknown";
  }
  if ((ran.status ?? 1) !== 0) return "unknown";
  const lines = `${ran.stdout ?? ""}`.split(/\r?\n/).map((line) => line.trim());
  if (lines.includes(OWNER_DENIED)) return "other";
  const sidOf = (kind: string, line: string): string | undefined =>
    new RegExp(`^${kind} (S-1-[0-9-]+)$`, "i").exec(line)?.[1]?.toUpperCase();
  const owner = lines.map((line) => sidOf("owner", line)).find((sid) => sid !== undefined);
  const user = lines.map((line) => sidOf("user", line)).find((sid) => sid !== undefined);
  if (!owner || !user) return "unknown";
  const held = new Set([user, ...lines.map((line) => sidOf("group", line)).filter((sid) => sid !== undefined)]);
  return held.has(owner) ? "self" : "other";
}

/** The SID `whoami /user` names for this process. */
export function windowsInvokingSid(exec: (argv: string[]) => ExecResult = defaultExec): string | undefined {
  return invokingSid(exec);
}

function markerSource(file: string, kept?: string, posix = false, ownerOk?: (uid: number) => boolean): string | undefined {
  const { source } = markerSays(file, kept, posix, ownerOk);
  return typeof source === "string" ? source : undefined;
}

function listedTarballTargets(dirArg: string): { dir: string; files: string[] } | { dir: string; missing: true } | { dir: string; empty: true } {
  const dir = path.resolve(dirArg);
  let names: string[];
  try {
    names = readdirSync(dir).filter((name) => name.endsWith(".tgz"));
  } catch {
    return { dir, missing: true };
  }
  const files = orderTarballs(names.map((name) => path.join(dir, name)));
  if (files.length === 0) return { dir, empty: true };
  return { dir, files };
}

function collectTarballs(
  dirArg: string,
  platform: NodeJS.Platform,
  exec: (argv: string[]) => ExecResult,
  io: InstallIo,
  sddl: Map<string, SddlHit> | null = null,
): { dir: string; files: string[]; digests: { file: string; sha256: string }[]; sddl?: { path: string; sddl: string; ancestor: boolean }[]; modes?: { uid: number; mode: number }[] } | { error: true; code: number } {
  const listed = listedTarballTargets(dirArg);
  if ("missing" in listed) {
    io.stderr.write(`--from-tarballs ${listed.dir} is not a directory\n`);
    return { error: true, code: EX_CONFIG };
  }
  if ("empty" in listed) {
    io.stderr.write(`--from-tarballs ${listed.dir} has no tarballs\n`);
    return { error: true, code: EX_CONFIG };
  }
  const { dir, files } = listed;
  const targets = [dir, ...files];
  if (platform === "win32") {
    const sid = invokingSid(exec);
    const rows: { path: string; sddl: string; ancestor: boolean }[] = [];
    for (const file of targets) {
      const acl = sddl?.get(file) ?? { status: 1, text: "" };
      const text = acl.text;
      const ancestor = file === dir;
      if (acl.status !== 0 || windowsUserCanWrite(text, { path: file, userSid: sid, ancestor })) {
        io.stderr.write(`${refuseAcl(text, tarballTrustMessage(file))}\n`);
        return { error: true, code: EX_CONFIG };
      }
      rows.push({ path: file, sddl: text, ancestor });
    }
    const hashed = hashTarballDigests(files, io);
    if ("error" in hashed) {
      io.stderr.write(hashed.error.endsWith("\n") ? hashed.error : `${hashed.error}\n`);
      return { error: true, code: EX_CONFIG };
    }
    return { dir, files, digests: hashed.digests, sddl: rows };
  }
  if (platform === "linux" || platform === "darwin") {
    const modes: { uid: number; mode: number }[] = [];
    for (const file of targets) {
      if (linuxFileUntrusted(file)) {
        io.stderr.write(`${tarballTrustMessage(file)}\n`);
        return { error: true, code: EX_CONFIG };
      }
      const st = statSync(file);
      modes.push({ uid: st.uid, mode: st.mode });
    }
    const hashed = hashTarballDigests(files, io);
    if ("error" in hashed) {
      io.stderr.write(hashed.error.endsWith("\n") ? hashed.error : `${hashed.error}\n`);
      return { error: true, code: EX_CONFIG };
    }
    return { dir, files, digests: hashed.digests, modes };
  }
  io.stderr.write("--from-tarballs is not supported on this operating system\n");
  return { error: true, code: EX_CONFIG };
}

/**
 * Whether the user can change each code directory. Windows reads every SDDL the
 * check needs in one PowerShell process: one per path cost minutes on an elevated approve.
 */
function codeDirsWritable(dirs: readonly string[], platform: InstallPlatform, exec: ToolExec): (dir: string) => string | false {
  if (platform !== "win32") {
    const targets = dirs.flatMap((dir) => trustTargets(dir, platform));
    const acls = posixAclWriters(targets.map((file) => file.path), platform, exec);
    return (dir) => posixCodeDirectoryDetail(dir, platform, (file) => {
      try {
        const st = lstatSync(file);
        return { uid: st.uid, mode: st.mode, symlink: st.isSymbolicLink() };
      } catch {
        return null;
      }
    }, acls);
  }
  const sid = invokingSid(exec);
  const read = readSddlBatch(exec, dirs.flatMap((dir) => trustTargets(dir, "win32").map((file) => file.path)));
  return (dir) => {
    for (const file of trustTargets(dir, "win32")) {
      const hit = sddlOrMiss(read, file.path);
      if (hit.status !== 0) return `${file.path}: ACL could not be read`;
      if (windowsUserCanWrite(hit.text, { path: file.path, userSid: sid, ancestor: file.ancestor })) return `${file.path}: ${hit.text.trim()}`;
    }
    return false;
  };
}

const PRELOAD_FLAGS = new Set(["--require", "-r", "--import", "--loader", "--experimental-loader"]);

/**
 * Loader and module-path variables an elevated verax refuses.
 * Same set the desktop child drops, without `VERAX_DEV_TOKEN`.
 * Compared case-insensitively: on Windows `node_options` is `NODE_OPTIONS`.
 * A preload that already ran can clear these before this function reads them.
 */
export const ELEVATED_LOADER_ENV = [
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_REPL_EXTERNAL_MODULE",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "OPENSSL_CONF",
  "OPENSSL_MODULES",
  "OPENSSL_ENGINES",
  "NODE_COMPILE_CACHE",
] as const;

function envValue(env: NodeJS.ProcessEnv, name: string): string {
  const direct = env[name];
  if (typeof direct === "string") return direct;
  const key = Object.keys(env).find((item) => item.toUpperCase() === name);
  return key === undefined ? "" : (env[key] ?? "");
}

/**
 * Code which already ran can hide itself: a preload can clear `NODE_OPTIONS` and
 * `execArgv` before this function reads them. This catches only what is still set.
 */
export function elevatedPreloadRefusal(env: NodeJS.ProcessEnv, execArgv: readonly string[]): string | null {
  const options = envValue(env, "NODE_OPTIONS");
  const flagged = execArgv.some((arg) => PRELOAD_FLAGS.has((arg.split("=", 1)[0] ?? arg)));
  if (options.trim() !== "" || flagged) {
    return "refusing: NODE_OPTIONS or a preload flag is set; an elevated verax runs with none";
  }
  for (const name of ELEVATED_LOADER_ENV) {
    if (name === "NODE_OPTIONS") continue;
    if (envValue(env, name).trim() === "") continue;
    // NODE_PATH adds the caller's directories to the module search list of an elevated process.
    if (name === "NODE_PATH") {
      return "refusing: NODE_PATH is set; an elevated verax resolves modules only from its own install";
    }
    return `refusing: ${name} is set; an elevated verax does not take loaders from the caller's environment`;
  }
  return null;
}

export type NodeTrustProbe = {
  execPath?: string;
  execPathProbe?: (file: string) => boolean;
  execArgv?: readonly string[];
};

function nodeBinaryUntrusted(
  platform: InstallPlatform,
  execPath: string,
  exec: ToolExec,
  probe?: (file: string) => boolean,
): string | null {
  const files = trustTargets(execPath, platform);
  let hit: string | null = null;
  let aclNote: string | null = null;
  if (probe) {
    for (const file of files) {
      if (probe(file.path) && hit === null) hit = file.path;
    }
  } else if (platform === "win32") {
    let sid: string | undefined;
    try {
      sid = invokingSid(exec);
    } catch {
      sid = undefined;
    }
    const read = readSddlBatch(exec, files.map((file) => file.path));
    for (const file of files) {
      const acl = sddlOrMiss(read, file.path);
      if (acl.status !== 0 || windowsUserCanWrite(acl.text, { path: file.path, userSid: sid, ancestor: file.ancestor })) {
        hit = file.path;
        break;
      }
    }
  } else {
    const acls = posixAclWriters(files.map((file) => file.path), platform, exec);
    for (const file of files) {
      if (posixEntryUntrusted(file.path, file.ancestor)) {
        hit = file.path;
        break;
      }
      const detail = posixAclWriterDetail(acls.has(file.path) ? acls.get(file.path) : "unreadable");
      if (detail) {
        hit = file.path;
        aclNote = detail;
        break;
      }
    }
  }
  if (hit === null) return null;
  const message = nodeTrustMessageFor(hit, platform);
  return aclNote ? `${message} (${aclNote})` : message;
}

export function refuseWritableCode(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  exec: ToolExec,
  probe?: (dir: string) => boolean,
  node?: NodeTrustProbe,
): string | null {
  if (platform !== "win32" && platform !== "linux" && platform !== "darwin") return null;
  const spec = platform;
  const dirs = veraxCodeDirectories();
  const codeRefusal = elevatedCodeRefusal(spec, dirs, {
    account: codeTrustAccount(platform, env),
    ...(probe ? { probe } : { userWritable: codeDirsWritable(dirs, spec, exec) }),
  });
  if (codeRefusal) return codeRefusal;
  // A code probe that does not pass execArgv is stubbing the gate. Production reads process.execArgv.
  const execArgv = node?.execArgv ?? (probe ? [] : process.execArgv);
  const preload = elevatedPreloadRefusal(env, execArgv);
  if (preload) return preload;
  // A code probe with no Node probe is a test stubbing directories. Production passes neither.
  if (probe && !node?.execPathProbe) return null;
  return nodeBinaryUntrusted(spec, node?.execPath ?? process.execPath, exec, node?.execPathProbe);
}

/** Elevated approve uses the process exec. Install and uninstall pass their own. */
export function elevatedCommandCodeRefusal(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  probe?: (dir: string) => boolean,
  node?: NodeTrustProbe,
): string | null {
  return refuseWritableCode(platform, env, defaultExec, probe, node);
}

/**
 * True when `posixOthersCanReplace` would refuse this entry, except a non-root owner
 * the invoking user is not: the installed state directory is owned by the service account.
 * Unknown invoking uid refuses every non-root owner, because that owner may be the user.
 */
function posixStateUntrusted(
  st: { uid: number; mode: number; symlink?: boolean },
  ancestor: boolean,
  invokingUid: number | null,
): boolean {
  if (!posixOthersCanReplace(st, ancestor)) return false;
  if (st.symlink) return true;
  if ((st.mode & 0o022) !== 0) return true;
  if (invokingUid === null) return true;
  return st.uid === invokingUid;
}

function invokingUserCanChangeState(dir: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): boolean | string {
  if (platform !== "win32" && platform !== "linux" && platform !== "darwin") return false;
  try {
    if (lstatSync(dir).isSymbolicLink()) return true;
  } catch {
    return true;
  }
  const spec = platform;
  if (spec === "win32") {
    const files = trustTargets(dir, spec);
    let sid: string | undefined;
    try {
      sid = invokingSid(defaultExec);
    } catch {
      sid = undefined;
    }
    const read = readSddlBatch(defaultExec, files.map((file) => file.path));
    for (const file of files) {
      const acl = sddlOrMiss(read, file.path);
      if (acl.status !== 0 || windowsUserCanWrite(acl.text, { path: file.path, userSid: sid, ancestor: file.ancestor })) {
        return true;
      }
    }
    return false;
  }
  const uidText = env.SUDO_UID?.trim() ?? "";
  const invokingUid = /^\d+$/.test(uidText) ? Number(uidText) : null;
  const files = trustTargets(dir, spec);
  const safe: string[] = [];
  for (const file of files) {
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(file.path);
    } catch {
      return true;
    }
    if (posixStateUntrusted({ uid: st.uid, mode: st.mode, symlink: st.isSymbolicLink() }, file.ancestor, invokingUid)) {
      return true;
    }
    safe.push(file.path);
  }
  if (safe.length === 0) return false;
  const acls = posixAclWriters(safe, spec, defaultExec);
  for (const file of safe) {
    const detail = posixAclWriterDetail(acls.has(file) ? acls.get(file) : "unreadable");
    if (detail) return detail;
  }
  return false;
}

/** Elevated approve opens a state directory only when the invoking user cannot change it. */
export function elevatedStateDirRefusal(
  dir: string,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  probe?: (dir: string) => boolean,
): string | null {
  const writable = probe ? probe(dir) : invokingUserCanChangeState(dir, platform, env);
  if (writable === false) return null;
  const extra = typeof writable === "string" ? ` (${writable})` : "";
  return `refusing: ${dir} can be changed by ${codeTrustAccount(platform, env)}; an elevated approve only opens the installed state directory${extra}`;
}

/**
 * Set by the CLI after one passing code check, so install and approve do not
 * run the same check again in that process. Cleared when the command returns.
 */
let cliCodeCheckPassed = false;

export function markCliCodeCheckPassed(): void {
  cliCodeCheckPassed = true;
}

export function clearCliCodeCheckPassed(): void {
  cliCodeCheckPassed = false;
}

export function cliCodeCheckPassedAlready(): boolean {
  return cliCodeCheckPassed;
}

/**
 * The ancestor rule the installer applies to ProgramData: a non-administrator
 * who can replace or re-point an ancestor is a refusal. A path whose ACL
 * cannot be read is a refusal too.
 */
export function windowsProgramDataRefusal(
  env: NodeJS.ProcessEnv,
  exec: ToolExec = defaultExec,
  machine?: WindowsMachineRoots,
): string | null {
  let data: string;
  try {
    data = adoptWindowsInstallRoots(env, machine ?? readWindowsMachineRoots(exec)).programData;
  } catch (err) {
    if (err instanceof SystemToolError) return err.message.endsWith("\n") ? err.message.slice(0, -1) : err.message;
    throw err;
  }
  const targets = trustTargets(data, "win32").map((entry) => ({ path: entry.path, ancestor: true }));
  let sid: string | undefined;
  try {
    sid = invokingSid(exec);
  } catch {
    sid = undefined;
  }
  const cache = readSddlBatch(exec, targets.map((entry) => entry.path));
  for (const file of targets) {
    const acl = sddlOrMiss(cache, file.path);
    if (acl.status !== 0 || windowsUserCanWrite(acl.text, { path: file.path, userSid: sid, ancestor: true })) {
      const line = refuseAcl(acl.text, `refusing: ${file.path} can be changed by a non-administrator`);
      return line.endsWith("\n") ? line.slice(0, -1) : line;
    }
  }
  return null;
}

function resolveInvokingIds(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  exec: ToolExec,
): { uid: number; gid: number } | { error: string } {
  const user = env.SUDO_USER?.trim() ?? "";
  const sudoUid = env.SUDO_UID?.trim() ?? "";
  const sudoGid = env.SUDO_GID?.trim() ?? "";
  if (user === "" || !/^\d+$/.test(sudoUid) || !/^\d+$/.test(sudoGid)) {
    return { error: "verax install needs SUDO_USER, SUDO_UID, and SUDO_GID" };
  }
  const spec = platform === "darwin" ? "darwin" : "linux";
  const uidRan = exec(toolArgv("id", ["-u", user], spec));
  const gidRan = exec(toolArgv("id", ["-g", user], spec));
  const uid = (uidRan.stdout ?? "").trim();
  const gid = (gidRan.stdout ?? "").trim();
  if ((uidRan.status ?? 1) !== 0 || (gidRan.status ?? 1) !== 0 || !/^\d+$/.test(uid) || !/^\d+$/.test(gid)) {
    return { error: `verax install could not read the uid of ${user} from id` };
  }
  if (uid !== sudoUid || gid !== sudoGid) {
    return { error: `refusing: id for ${user} is ${uid}:${gid}, not SUDO_UID ${sudoUid} SUDO_GID ${sudoGid}` };
  }
  if (Number(uid) === 0) return { error: "refusing: the invoking uid is 0" };
  return { uid: Number(uid), gid: Number(gid) };
}

/**
 * Said after the install has held, and nothing here undoes it or changes its exit. The passkeys are read and the code
 * is written by the installed CLI, which gives up being root first: the service can write in that directory.
 */
function tellPanelPairing(opts: {
  platform: InstallPlatform;
  stateDir: string;
  execPath: string;
  codeDir: string;
  io: InstallIo;
  terminal: boolean;
  exec?: ToolExec;
}): void {
  const run = opts.exec ?? ((argv: string[]) => spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", windowsHide: true, shell: false, timeout: 30_000 }));
  const operator = (...args: string[]): ExecResult =>
    run([opts.execPath, cliBinFor(opts.codeDir, opts.platform), "operator", ...args, "--state", opts.stateDir]);
  const say = (line: string): unknown => opts.io.stdout.write(`${line}\n`);
  const quoted = opts.platform === "win32" ? psQuoted : shQuoted;
  const command = adminCopy(opts.platform, opts.execPath, `operator enroll --panel --state ${quoted(opts.stateDir)}`);
  const notMade = (why: string): void => {
    say(`No pairing code was made: ${why}`);
    say(`To make one, good for five minutes: ${command}`);
  };
  const failed = (ran: ExecResult): void => notMade(terminalText((ran.stderr ?? "").trim() || "the installed CLI did not answer"));
  if (opts.platform === "win32") {
    const places = [
      opts.stateDir,
      credentialsPath(opts.stateDir),
      removedPath(opts.stateDir),
      path.win32.join(opts.stateDir, "verax.env"),
      path.win32.join(opts.stateDir, PANEL_IDENTITY_FILE),
      pairingPath(opts.stateDir),
    ];
    for (const place of places) {
      let reparse: boolean;
      try {
        reparse = pathIsReparse(place, run, "win32");
      } catch {
        return notMade(`${place} could not be read`);
      }
      if (!reparse) continue;
      say(`No pairing code was made: ${place} is a reparse point`);
      return;
    }
  }
  const listed = operator("list");
  if (listed.status !== 0) return failed(listed);
  if (/\tin use\tpanel$/m.test(listed.stdout ?? "")) {
    say("Sign in at the panel with your passkey.");
    return;
  }
  if (!opts.terminal) {
    say(`A pairing code for a new panel passkey, good for five minutes: ${command}`);
    return;
  }
  const made = operator("enroll", "--panel");
  const code = (made.stdout ?? "").trim();
  if (made.status !== 0 || !/^[0-9]{8}$/.test(code)) return failed(made);
  // An earlier code that this one ends.
  const also = (made.stderr ?? "").trim();
  if (also !== "") say(terminalText(also));
  say(`Your pairing code for the panel, good for five minutes: ${code}`);
  say(`For another code: ${command}`);
}

/** What a command says and ends with that a disk or a system tool stopped. A defect of this program is thrown on. */
function stoppedBy(err: unknown, command: string, io: InstallIo, next = ""): number {
  const refused = err instanceof SystemToolError;
  if (!refused && typeof (err as NodeJS.ErrnoException).code !== "string") throw err;
  io.stderr.write(`verax ${command} stopped: ${terminalText((err as Error).message)}\n${next}`);
  return refused ? EX_CONFIG : 1;
}

export async function runInstall(argv: readonly string[], hooks: InstallHooks = {}): Promise<number> {
  beginWinOwnerRun();
  try {
    const result = await runInstallBody(argv, hooks);
    return (hooks.platform ?? process.platform) === "win32" ? commandCode(result) : (result as number);
  } catch (err) {
    // A disk that is full, a file that cannot be written: what this run made is taken back by now.
    return stoppedBy(err, "install", plainStreams(hooks.io));
  } finally {
    endWinOwnerRun();
  }
}

function adminCopy(platform: InstallPlatform, execPath: string, command: string): string {
  return platform === "win32"
    ? `& "$env:ProgramFiles\\verax-cli\\verax.cmd" ${command}`
    : `sudo ${shQuoted(execPath)} ${POSIX_CLI} ${command}`;
}

function installedUpgradeText(opts: {
  platform: InstallPlatform;
  codeDir: string;
  bodyVersion: string;
  installed: string | undefined;
  source: string | undefined;
  execPath: string;
  /** The flags of this command, quoted for a shell. */
  flags: string;
  fromTarballs: boolean;
  /** What stands in the way, or null. */
  problem: string | null;
  /** How the panel is opened, when the second line does not do it. */
  panel: string[];
}): string {
  const newer = opts.installed !== undefined && compareVersions(opts.installed, opts.bodyVersion) > 0;
  const first = newer
    ? `refusing: ${opts.codeDir} already exists`
    : `refusing: ${opts.codeDir} already exists. To upgrade, run verax uninstall --keep-state first`;
  const lines = [
    first,
    opts.installed ? `installed ${terminalText(opts.installed)}` : "installed version could not be read",
    `this command ${opts.bodyVersion}`,
  ];
  if (newer) return `${lines.join("\n")}\n`;
  if (opts.problem) lines.push(opts.problem);
  const same = opts.installed === opts.bodyVersion;
  if (opts.platform === "win32" && same) lines.push("If its install did not end well, or to install it again:");
  else {
    if (same) lines.push("upgrade is not needed");
    lines.push(same ? "To reinstall:" : "To upgrade:");
  }
  lines.push(adminCopy(opts.platform, opts.execPath, "uninstall --keep-state"));
  lines.push(adminCopy(opts.platform, opts.execPath, `install --force${opts.flags}`));
  if (opts.platform === "win32") lines.push(twoLines(opts.flags).refusal);
  if (opts.source === "tarballs" && !opts.fromTarballs) {
    lines.push("this install was made from tarballs; add --from-tarballs");
  }
  lines.push("The service stops between these two lines.");
  lines.push("Records, rules, passkeys, and settings stay.");
  lines.push("Agents that use the local token reconnect with the new token.");
  lines.push(...opts.panel);
  return `${lines.join("\n")}\n`;
}

/** Whether a port is free on the loopback addresses that a listener takes. */
type PortFree = (port: number, on: Listener) => Promise<boolean>;

const loopbacksFree: PortFree = async (port, { v4, v6 }) =>
  (!v4 || (await loopbackPortFree(port))) && (!v6 || (await ipv6LoopbackPortFree(port)));

/** The first port of `wanted` that another program has. What the running service holds itself is no obstacle. */
async function busyPort(
  wanted: readonly Listener[],
  held: readonly Listener[] = [],
  portFree: PortFree = loopbacksFree,
): Promise<number | null> {
  // A name is asked for as `listen` asks for it, and one address is taken.
  const six = [...wanted, ...held].some((one) => one.named) && (await lookup("localhost").catch(() => null))?.family === 6;
  const taken = (one: Listener): Listener => (one.named ? { port: one.port, v4: !six, v6: six } : one);
  for (const { port, v4, v6 } of wanted.map(taken)) {
    const own = held.map(taken).filter((one) => one.port === port);
    const more = { port, v4: v4 && !own.some((one) => one.v4), v6: v6 && !own.some((one) => one.v6) };
    if ((more.v4 || more.v6) && !(await portFree(port, more))) return port;
  }
  return null;
}

/** The first free port from `start` that none of `others` is. */
async function freePanelPort(start: number, others: readonly (number | undefined)[], portFree?: PortFree): Promise<number | null> {
  for (let port = start; port <= MAX_PORT; port += 1) {
    if (!others.includes(port) && (await busyPort([{ port, v4: true, v6: true }], [], portFree)) === null) return port;
  }
  return null;
}

/** The last look at the ports. On Windows, a panel port that this command did not name gets the two ways of the screen. */
async function refuseTakenPort(
  busy: number,
  platform: NodeJS.Platform,
  exec: ToolExec,
  io: InstallIo,
  hooks: InstallHooks,
  parsed: { panelPort?: number | null },
  prepared: { port: number; door?: { bindPort: number } | null; panelPort: number | null },
  argv: readonly string[],
): Promise<number> {
  const said = portTaken(busy, platform, exec);
  io.stderr.write(`${said}\n`);
  if (
    platform === "win32" &&
    said === `port-busy:${busy}` &&
    prepared.panelPort === busy &&
    parsed.panelPort === undefined
  ) {
    const free = await freePanelPort(DEFAULT_PANEL_PORT, [prepared.port, prepared.door?.bindPort], hooks.portFree);
    if (free !== null) {
      io.stderr.write(`To have the panel at this port, free it and add --panel-port ${busy} to the same line. To give it another one:\n`);
      const words = argv[0] === "install" ? [...argv] : ["install", ...argv];
      io.stderr.write(`Run: ${sameLine([...words, "--panel-port", String(free)])}\n`);
    }
  }
  return EX_CONFIG;
}

/** By the shell's own word, which decides nothing but which refusal comes first. */
function codeDirSeen(platform: NodeJS.Platform, env: NodeJS.ProcessEnv, posixRoot: string | undefined): boolean {
  try {
    if (platform !== "win32") return existsSync(codeDirFor(platform, env, posixRoot));
    return existsSync(path.win32.join(env.ProgramFiles?.trim() || WINDOWS_CANONICAL_ROOTS.programFiles, "Verax"));
  } catch {
    return false;
  }
}

/** POSIX: a real directory of root or of the recorded account, which group and others cannot change. */
function stateOwnerSound(stateDir: string, accountUid: number | undefined, rootOwned: (uid: number) => boolean): boolean {
  const st = lookAt(stateDir);
  return st !== undefined && st.isDirectory() && (st.mode & 0o022) === 0 && (rootOwned(st.uid) || (accountUid !== undefined && st.uid === accountUid));
}

/** Windows: the Verax root as the install left it. Below a sound root nobody else can put a directory. */
function windowsRootSound(root: string, stateDir: string, sddl: Map<string, SddlHit> | null, exec: ToolExec): boolean {
  const hit = sddlOrMiss(sddl ?? new Map(), root);
  return (
    hit.status === 0 &&
    ourMarker(path.win32.join(root, "install.json")) &&
    // An OWNER RIGHTS entry can make the list read sound while the owner is a user.
    adminOrSystem(sddlOwner(hit.text) ?? "") &&
    !rootDaclRejected(hit.text) &&
    !pathIsReparse(root, exec, "win32") &&
    !pathIsReparse(stateDir, exec, "win32")
  );
}

async function runInstallBody(argv: readonly string[], hooks: InstallHooks = {}): Promise<CommandResult> {
  const platform = hooks.platform ?? process.platform;
  const env = hooks.env ?? process.env;
  const io = plainStreams(hooks.io);
  const elevated = hooks.elevated ?? (() => defaultElevated(platform));
  let isElevated = false;
  try {
    isElevated = elevated();
  } catch (err) {
    if (err instanceof SystemToolError) {
      io.stderr.write(`${err.message}\n`);
      return EX_CONFIG;
    }
    throw err;
  }
  if (!isElevated) {
    io.stderr.write(`${ELEVATION_LINE}\n`);
    return EX_ELEVATION;
  }
  if (!cliCodeCheckPassed) {
    const codeRefusal = refuseWritableCode(platform, env, hooks.exec ?? defaultExec, hooks.codeProbe, {
      execPathProbe: hooks.execPathProbe,
      execArgv: hooks.execArgv,
    });
    if (codeRefusal) {
      io.stderr.write(codeRefusal.endsWith("\n") ? codeRefusal : `${codeRefusal}\n`);
      return EX_CONFIG;
    }
  }
  const parsed = parseInstallArgs(argv);
  if ("error" in parsed) {
    io.stderr.write(`${parsed.error}\n`);
    return EX_CONFIG;
  }
  const exec = hooks.exec ?? defaultExec;
  // A named port that another program holds is said before all else. An installed service holds its own: that is answered below.
  if (!codeDirSeen(platform, env, hooks.posixRoot)) {
    const taken = await busyPort([
      ...(parsed.port !== undefined ? [mainListener(parsed.port)] : []),
      ...(parsed.operatorDoor ? [doorListener(parsed.operatorDoor)] : []),
      ...(typeof parsed.panelPort === "number" ? [{ port: parsed.panelPort, v4: true, v6: true }] : []),
    ], [], hooks.portFree);
    if (taken !== null) {
      io.stderr.write(`${portTaken(taken, platform, exec)}\n`);
      return EX_CONFIG;
    }
  }
  const resolvedEnv = invokingEnv(platform, env, exec);
  if ("error" in resolvedEnv) {
    io.stderr.write(`${resolvedEnv.error}\n`);
    return EX_CONFIG;
  }
  const plannedEnv = resolvedEnv.env;
  const invokingHome = resolvedEnv.invokingHome;
  const discovered = hooks.layout ?? discoverLayout(process.execPath, platform);
  if ("error" in discovered) {
    io.stderr.write(`${discovered.error}\n`);
    return EX_CONFIG;
  }
  const layout = discovered;
  const posixRoot = platform === "win32" ? undefined : hooks.posixRoot;
  const fixed = fixedPosix(posixRoot);
  let stateDir: string;
  let adopted: WindowsMachineRoots | undefined;
  try {
    if (platform === "win32") windowsSystemRoot(plannedEnv);
    if (platform === "win32") adopted = adoptWindowsInstallRoots(plannedEnv, hooks.windowsMachineRoots ?? readWindowsMachineRoots(exec));
    stateDir = stateDirFor(platform, plannedEnv, posixRoot, adopted);
  } catch (err) {
    if (err instanceof SystemToolError) {
      io.stderr.write(err.message.endsWith("\n") ? err.message : `${err.message}\n`);
      return EX_CONFIG;
    }
    throw err;
  }
  let commandLock: { close: () => void } | undefined;
  let installLine = "";
  if (platform === "win32") {
    const body = argv[0] === "install" ? argv.slice(1) : argv;
    installLine = sameLine(["install", ...body]);
    const lock = takeCommandLock(adopted!.programFiles, io, installLine);
    if (typeof lock === "number" || lock instanceof CommandEnd) return lock;
    commandLock = lock;
  }
  try {
  const exists = (hooks.stateExists ?? stands)(stateDir);
  const codeDir = codeDirFor(platform, plannedEnv, posixRoot, adopted);
  const pathJoin = platform === "win32" ? path.win32 : path.posix;
  const envPath = pathJoin.join(stateDir, "verax.env");
  const policyFile = pathJoin.join(stateDir, "policy.json");
  const localJwksFile = pathJoin.join(stateDir, "local-issuer", "jwks.json");
  const markerPrimary =
    platform === "win32"
      ? path.win32.join(path.win32.dirname(stateDir), "install.json")
      : platform === "darwin"
        ? fixed.darwinMarker
        : path.posix.join(codeDir, "install.json");
  const markerKept = platform === "linux" ? fixed.linuxKeptMarker : platform === "darwin" ? fixed.darwinKeptMarker : undefined;
  const rootOwned = ownerCheck(posixRoot);
  const settings = (tokenFile: string, force: boolean, panelPort = parsed.panelPort) =>
    prepareSettings({
      envPath,
      stateDir,
      policyFile,
      codeRoot: codeDir,
      localJwksFile,
      tokenFile,
      installed: markerVersion(markerPrimary, markerKept, platform !== "win32", rootOwned),
      force,
      flags: {
        ...(parsed.port !== undefined ? { port: parsed.port } : {}),
        ...(parsed.operatorDoor ? { operatorDoor: parsed.operatorDoor } : {}),
        ...(panelPort !== undefined ? { panelPort } : {}),
      },
    });
  const trustPlat = platform === "win32" || platform === "linux" || platform === "darwin" ? platform as InstallPlatform : null;
  const trustFiles = trustPlat ? [...trustTargets(layout.execPath, trustPlat), ...trustTargets(layout.npmCli, trustPlat)] : [];
  if (platform === "win32") {
    try {
      const sys = windowsSystemRoot(plannedEnv);
      const data = adopted?.programData ?? adoptWindowsInstallRoots(plannedEnv, hooks.windowsMachineRoots).programData;
      const filesRoot = adopted?.programFiles ?? adoptWindowsInstallRoots(plannedEnv, hooks.windowsMachineRoots).programFiles;
      trustFiles.push(...trustTargets(path.win32.join(sys, "System32"), "win32"));
      for (const name of WIN32_TOOLS) trustFiles.push(...trustTargets(winToolUnder(sys, name), "win32"));
      // PowerShell 5.1 autoloads from here before System32, whatever PSModulePath says.
      const sharedModules = path.win32.join(filesRoot, "WindowsPowerShell", "Modules");
      if ((hooks.moduleDirExists ?? stands)(sharedModules)) trustFiles.push(...trustTargets(sharedModules, "win32"));
      // The install roots are parents of what the installer creates and locks, and stock ProgramData lets Users create
      // folders. They are judged by the ancestor rule (no write-DAC, owner or delete-child for a non-admin), not as objects.
      for (const root of [data, filesRoot]) {
        trustFiles.push(...trustTargets(root, "win32").map((entry) => ({ ...entry, ancestor: true })));
      }
    } catch (err) {
      if (err instanceof SystemToolError) {
        io.stderr.write(err.message.endsWith("\n") ? err.message : `${err.message}\n`);
        return EX_CONFIG;
      }
      throw err;
    }
  }
  if (trustPlat) {
    // npm (run by this install) and the installed body resolve bare specifiers
    // through every ancestor's node_modules. Each one on disk is judged as an object.
    const moduleExists = hooks.moduleDirExists ?? stands;
    // What a stopped install left in the code directory is not: while that directory is there, the answer below is to take it away.
    const dirs = [
      ...moduleSearchDirs((trustPlat === "win32" ? path.win32 : path.posix).dirname(layout.npmCli), trustPlat, moduleExists),
      ...parentModuleDirsOutside(codeDirFor(trustPlat, plannedEnv, posixRoot, adopted), trustPlat, moduleExists),
    ];
    const seen = new Set<string>();
    for (const dir of dirs) {
      const key = trustPlat === "win32" ? dir.toLowerCase() : dir;
      if (seen.has(key)) continue;
      seen.add(key);
      trustFiles.push(...trustTargets(dir, trustPlat));
    }
  }
  let sddlPlan: Map<string, SddlHit> | null = null;
  if (platform === "win32") {
    const root = path.win32.dirname(stateDir);
    const preview = parsed.fromTarballs ? listedTarballTargets(parsed.fromTarballs) : undefined;
    const tarballPaths = preview && "files" in preview ? [preview.dir, ...preview.files] : [];
    sddlPlan = readSddlBatch(exec, [
      ...trustFiles.map((file) => file.path),
      ...(stands(root) ? [root] : []),
      ...tarballPaths,
    ]);
  }
  if (trustPlat) {
    if (platform === "win32") {
      const sid = invokingSid(exec);
      const cache = sddlPlan ?? new Map<string, SddlHit>();
      for (const file of trustFiles) {
        const acl = sddlOrMiss(cache, file.path);
        if (acl.status !== 0 || windowsUserCanWrite(acl.text, { path: file.path, userSid: sid, ancestor: file.ancestor })) {
          const said = isModuleSearchDir(file.path) ? moduleDirTrustMessage(file.path, "win32") : nodeTrustMessage(file.path);
          io.stderr.write(`${refuseAcl(acl.text, said)}\n`);
          return EX_CONFIG;
        }
      }
    } else {
      const acls = posixAclWriters(trustFiles.map((file) => file.path), trustPlat, exec);
      for (const file of trustFiles) {
        const said = isModuleSearchDir(file.path) ? moduleDirTrustMessage(file.path, trustPlat) : nodeTrustMessageFor(file.path, trustPlat);
        if (posixEntryUntrusted(file.path, file.ancestor)) {
          io.stderr.write(`${said}\n`);
          return EX_CONFIG;
        }
        const detail = posixAclWriterDetail(acls.has(file.path) ? acls.get(file.path) : "unreadable");
        if (detail) {
          io.stderr.write(`${said} (${detail})\n`);
          return EX_CONFIG;
        }
      }
    }
  }
  const serviceFile = platform === "linux" ? fixed.systemdUnit : platform === "darwin" ? fixed.darwinPlist : null;
  if (trustPlat && stands(codeDir) && !installSeen([markerPrimary, markerKept], { codeDir, stateDir }, serviceFile)) {
    io.stderr.write(`refusing: ${codeDir} is there already, and ${NOT_SEEN}; if it is yours, move it away. Then run the same command\n`);
    return EX_CONFIG;
  }
  if (trustPlat && stands(codeDir)) {
    const posix = trustPlat !== "win32";
    // A directory that another account made may hold settings that point this elevated process anywhere.
    const ours = posix
      ? stateOwnerSound(stateDir, markerFlags(markerPrimary, markerKept, true, rootOwned).accountUid, rootOwned)
      : stands(stateDir) && windowsRootSound(path.win32.dirname(stateDir), stateDir, sddlPlan, exec);
    // Without this record the install after the uninstall refuses the state, and the code is gone by then.
    const recordGone =
      !posix && stands(stateDir) && !ourMarker(markerPrimary)
        ? `${markerPrimary} is not there or is not whole, and without it the second line below is refused. If you need what is in ${stateDir}, do not run the two lines: put that file back, then run the same command again.`
        : "";
    // The install after the uninstall refuses the same tarballs, and the service is gone by then.
    const tarballsRefused = (): string => {
      if (parsed.fromTarballs === undefined) return "";
      const said: string[] = [];
      const got = collectTarballs(parsed.fromTarballs, platform, exec, { stdout: io.stdout, stderr: { write: (s: string) => said.push(s) } }, sddlPlan);
      return "error" in got ? said.join("").trim() : "";
    };
    const located = pathsFor(trustPlat, plannedEnv, posixRoot, invokingHome, posix ? undefined : invokingSid(exec), adopted);
    const tokenFile = located.ok ? located.paths.tokenPath : "";
    const read = ours ? settings(tokenFile, true) : null;
    // The running service holds the ports that its settings name. One it does not have yet must be free.
    const taken = read?.ok && read.held.length > 0 ? await busyPort(read.listens, read.held, hooks.portFree) : null;
    const quoted = posix ? shQuoted : psQuoted;
    let flags = posix
      ? [
          ...(parsed.port !== undefined ? [` --port ${parsed.port}`] : []),
          ...(argv.includes("--days") ? [` --days ${parsed.days}`] : []),
          ...(parsed.operatorDoor ? [` --operator-door ${parsed.operatorDoor.origin}`] : []),
          ...(parsed.fromTarballs ? [` --from-tarballs ${quoted(parsed.fromTarballs)}`] : []),
          ...(parsed.panelPort === null ? [" --no-panel"] : parsed.panelPort !== undefined ? [` --panel-port ${parsed.panelPort}`] : []),
        ].join("")
      : installFlags(parsed, argv);
    const panel: string[] = [];
    if (parsed.panelPort === undefined && read?.ok && read.panelPort !== null) {
      panel.push(`The panel of this service is at http://localhost:${read.panelPort}.`);
    } else if (parsed.panelPort === undefined && read === null) {
      panel.push(`To open the panel, add --panel-port ${DEFAULT_PANEL_PORT} to the install line.`);
    } else if (parsed.panelPort === undefined && read?.ok && read.panelPort === null) {
      const free = await freePanelPort(DEFAULT_PANEL_PORT, [read.port, read.door?.bindPort], hooks.portFree);
      const open = free === null ? "" : ` --panel-port ${free}`;
      if (read.door?.rpID !== "localhost") flags += open;
      else if (!parsed.operatorDoor && open !== "") {
        panel.push(
          "The operator door at localhost stays. To have the panel in its place, where passkeys are enrolled again, the second line is:",
          adminCopy(trustPlat, layout.execPath, `install --force${flags}${open}`),
        );
      }
    }
    io.stderr.write(
      installedUpgradeText({
        platform: trustPlat,
        codeDir,
        bodyVersion: layout.bodyVersion,
        installed: markerVersion(markerPrimary, markerKept, posix, rootOwned),
        source: markerSource(markerPrimary, markerKept, posix, rootOwned),
        execPath: layout.execPath,
        flags,
        fromTarballs: parsed.fromTarballs !== undefined,
        problem:
          [
            foreignFileRefusal(codeDir, trustPlat) ??
              (read === null
                ? `the settings were not read: ${stateDir} is not a directory of this install`
                : !read.ok
                  ? read.error
                  : taken !== null
                    ? `port-busy:${taken}`
                    : outsideRefusal(stateDir, trustPlat)),
            recordGone,
            tarballsRefused(),
          ]
            .filter(Boolean)
            .join("\n") || null,
        panel,
      }),
    );
    return EX_CONFIG;
  }
  // The code is not there from here on. A service that somebody deleted it from under runs on, and its account does not go before it.
  const unit = platform === "win32" ? null : serviceState(platform, exec);
  if (unit?.state === "on") {
    io.stderr.write(`${serviceStands(platform)}\n`);
    return EX_CONFIG;
  }
  if (unit?.state === "other") {
    // Our unit would take the place of theirs, and a failed install would stop what runs under that name.
    io.stderr.write("refusing: systemd has a unit verax of another program, and an install would take its place. `systemctl show verax -p FragmentPath` names its file; nothing was changed\n");
    return EX_CONFIG;
  }
  if (platform === "linux" && unit?.state === "unread") {
    reportToolFailure(io, unit.argv, unit.ran);
    io.stderr.write("refusing: whether systemd has a unit verax already could not be read; nothing was changed\n");
    return EX_CONFIG;
  }
  if (platform === "linux") {
    const refusal = linuxSelinuxNodeRefusal(exec, layout.execPath);
    if (refusal) {
      io.stderr.write(refusal);
      return EX_CONFIG;
    }
  }
  let veraxRootExists = false;
  let markerExists = false;
  let scheduledTaskOwned = false;
  let reparsePath: string | undefined;
  let linuxState: PlanOpts["linuxState"];
  let linuxCode: PlanOpts["linuxCode"];
  let winAccount: PlanOpts["winAccount"];
  let linuxAccount: PlanOpts["linuxAccount"];
  let winRootOwner: string | undefined;
  let winRootAcl: string | undefined;
  let darwinAccount: PlanOpts["darwinAccount"];
  let darwinState: PlanOpts["darwinState"];
  let darwinRoot: PlanOpts["darwinRoot"];
  let darwinParent: PlanOpts["darwinParent"];
  function windowsProfileOf(sid: string): { profile?: string } | typeof EX_CONFIG {
    const upper = sid.toUpperCase();
    if (GROUP_TOKEN_SIDS.has(upper)) {
      io.stderr.write(`refusing token principal ${upper}: a well-known group is not the invoking user\n`);
      return EX_CONFIG;
    }
    const looked = exec(toolArgv("powershell", ["-NoProfile", "-Command", profileImagePathCommand(upper)], "win32"));
    // The agent token no longer lives in the profile (R14-8), so an unreadable
    // ProfileImagePath is not a refusal; a readable one that disagrees still is.
    const image = (looked.stdout ?? "").trim().split(/\r?\n/).filter((line) => line.trim() !== "").pop() ?? "";
    if (/^[A-Za-z]:\\/.test(image)) {
      const home = plannedEnv.USERPROFILE?.trim() ?? "";
      if (home !== "" && home !== image) {
        io.stderr.write(`refusing: USERPROFILE ${home} is not ProfileImagePath ${image}\n`);
        return EX_CONFIG;
      }
      return { profile: image };
    }
    return {};
  }
  async function windowsInstallFirstHalf(answer: StopAnswer): Promise<CommandResult> {
    if ("error" in parsed) return EX_CONFIG;
    const root = path.win32.dirname(stateDir);
    const reparse = pathIsReparse(root, exec, platform) ? root : undefined;
    const sid = invokingSid(exec);
    let profile: string | undefined;
    if (sid) {
      const got = windowsProfileOf(sid);
      if (got === EX_CONFIG) return EX_CONFIG;
      profile = got.profile;
    }
    if (!stands(codeDirFor("win32", plannedEnv, undefined, adopted))) {
      const task = serviceState(platform, exec).state;
      if (task === "on" || task === "off") {
        io.stderr.write(`${serviceStands(platform)}\n`);
        return EX_CONFIG;
      }
      if (task === "unread") {
        io.stderr.write(`refusing: scheduled task ${TASK_NAME} could not be read. Run the same command again\n`);
        return EX_CONFIG;
      }
    }
    const packed = parsed.fromTarballs ? collectTarballs(parsed.fromTarballs, platform, exec, io, sddlPlan) : undefined;
    if (packed && "error" in packed) return packed.code;
    const rootThere = stands(root);
    const acl = rootThere ? sddlOrMiss(sddlPlan ?? new Map(), root).text : undefined;
    const facts = {
      ...layout,
      days: parsed.days,
      force: parsed.force,
      posixRoot,
      stateExists: exists,
      veraxRootExists: rootThere,
      markerExists,
      scheduledTaskOwned,
      reparsePath: reparse,
      winAccount,
      winRootOwner: acl === undefined ? undefined : (sddlOwner(acl) ?? ""),
      winRootAcl: acl,
      userSid: sid,
      profileImagePath: profile,
      invokingHome,
      parentModuleLocks: windowsParentModuleLockPaths(codeDirFor("win32", plannedEnv, undefined, adopted)),
      ancestorStat: hooks.ancestorStat,
      windowsMachineRoots: adopted,
      ...(packed && !("error" in packed)
        ? { fromTarballs: packed.dir, tarballFiles: packed.files, tarballDigests: packed.digests, tarballSddl: packed.sddl, tarballModes: packed.modes }
        : {}),
    };
    const checked = planInstall("win32", plannedEnv, { ...facts, port: parsed.port ?? DEFAULT_PORT });
    if (!checked.ok) {
      io.stderr.write(checked.message);
      return checked.code;
    }
    if (!exists) {
      let prepared = settings(checked.tokenPath, false);
      if (!prepared.ok) {
        io.stderr.write(`${prepared.error}\n`);
        return EX_CONFIG;
      }
      if (prepared.panelByDefault && prepared.panelPort !== null) {
        const wanted = prepared.panelPort;
        const free = await freePanelPort(wanted, [prepared.port, prepared.door?.bindPort], hooks.portFree);
        if (free !== null && free !== wanted) {
          prepared = settings(checked.tokenPath, false, free);
          if (!prepared.ok) {
            io.stderr.write(`${prepared.error}\n`);
            return EX_CONFIG;
          }
        }
      }
      const busy = await busyPort(prepared.listens, [], hooks.portFree);
      if (busy !== null) {
        return await refuseTakenPort(busy, platform, exec, io, hooks, parsed, prepared, argv);
      }
      const plan = planInstall("win32", plannedEnv, {
        ...facts,
        port: prepared.port,
        ...(prepared.door ? { operatorDoor: prepared.door } : {}),
        issuerKind: prepared.issuerKind,
        issuer: prepared.issuer,
        audience: prepared.audience,
        envText: prepared.text,
        ...(prepared.was !== null ? { envWas: prepared.was } : {}),
        panelPort: prepared.panelPort,
      });
      if (!plan.ok) {
        io.stderr.write(plan.message);
        return plan.code;
      }
      if (stands(plan.codeDir)) {
        io.stderr.write(`refusing: ${plan.codeDir} already exists. To upgrade, run verax uninstall --keep-state first\n`);
        return EX_CONFIG;
      }
    } else if (stands(codeDir)) {
      io.stderr.write(`refusing: ${codeDir} already exists. To upgrade, run verax uninstall --keep-state first\n`);
      return EX_CONFIG;
    }
    return firstHalf(answer, exec, io, { line: installLine, removes: false });
  }
  if (platform === "win32") {
    const root = path.win32.dirname(stateDir);
    const marker = path.win32.join(root, "install.json");
    markerExists = ourMarker(marker);
    const priorMarker = markerFlags(marker);
    scheduledTaskOwned = priorMarker.createdTask;
    const answer = stopQuestion({ run: stopRunOf(exec), stateThere: exists });
    if (answer.account === "unread") {
      io.stderr.write(`${unreadAccount(platform)}\n`);
      return EX_CONFIG;
    }
    if (onlyTaskUnread(answer)) {
      io.stderr.write(taskUnreadText(answer, installLine));
      return 1;
    }
    if (answer.account === "foreign" && (exists || answer.task !== "missing" || stands(marker))) {
      io.stderr.write(foreignAccountText(installLine));
      return EX_CONFIG;
    }
    winAccount =
      answer.account === "ours"
        ? { exists: true, createdByUs: true }
        : answer.account === "none"
          ? { exists: false, createdByUs: false }
          : { exists: true, createdByUs: false };
    if (answer.answer !== "QUIET") return await windowsInstallFirstHalf(answer);
    if (answer.account === "ours") io.stdout.write(`${STOPPED_SINCE}\n`);
    veraxRootExists = stands(root);
    if (pathIsReparse(root, exec, platform)) reparsePath = root;
    else if (pathIsReparse(stateDir, exec, platform)) reparsePath = stateDir;
    const outside = reparsePath === undefined && parsed.force ? outsideRefusal(stateDir, platform) : null;
    if (outside) {
      io.stderr.write(`${outside}\n`);
      return EX_CONFIG;
    }
    if (veraxRootExists) {
      const text = sddlOrMiss(sddlPlan ?? new Map(), root).text;
      winRootAcl = text;
      winRootOwner = sddlOwner(text) ?? "";
    }
  } else if (platform === "linux") {
    const codeDir = codeDirFor(platform, plannedEnv, posixRoot);
    linuxState = linuxFact(stateDir, exec);
    linuxCode = linuxFact(codeDir, exec);
    const prior = markerFlags(path.posix.join(codeDir, "install.json"), fixed.linuxKeptMarker, true, rootOwned);
    const live = linuxPasswdLine(exec);
    const liveGid = linuxGroupGid(exec);
    if (live === null || liveGid === null) {
      io.stderr.write(`${unreadAccount(platform)}\n`);
      return EX_CONFIG;
    }
    const idsOk = liveGid !== undefined && accountIdsMatch(prior.accountUid, prior.accountGid, live?.uid, liveGid);
    linuxAccount = {
      exists: live !== undefined,
      createdByUs: prior.createdUser && idsOk,
      createdGroup: prior.createdGroup && idsOk,
      ...(live !== undefined ? { uid: live.uid } : {}),
      ...(liveGid !== undefined ? { gid: liveGid } : {}),
    };
  } else if (platform === "darwin") {
    markerExists = ourMarker(fixed.darwinMarker, fixed.darwinKeptMarker, true, rootOwned);
    const presence = (dir: string): { exists: boolean; symlink: boolean; ownerUid?: number; mode?: number } => {
      const st = lookAt(dir);
      if (st === undefined) return { exists: false, symlink: false };
      return { exists: true, symlink: st.isSymbolicLink(), ownerUid: rootOwned(st.uid) ? 0 : st.uid, mode: st.mode };
    };
    darwinState = presence(stateDir);
    darwinRoot = presence(fixed.darwinRoot);
    darwinParent = presence(fixed.darwinStateParent);
    const prior = markerFlags(fixed.darwinMarker, fixed.darwinKeptMarker, true, rootOwned);
    const { exists, symlink, ownerUid } = darwinState;
    // Only a state that is root's or this account's. What the refusal says of it is a `chown`.
    const picked = pickDarwinAccount(exec, prior, (uid) => (exists && !symlink && (ownerUid === 0 || ownerUid === uid) ? stateDir : null));
    if ("error" in picked) {
      io.stderr.write(`${picked.error}\n`);
      return EX_CONFIG;
    }
    darwinAccount = picked;
  }
  let userSid = platform === "win32" ? invokingSid(exec) : undefined;
  let profileImagePath: string | undefined;
  if (platform === "win32" && userSid) {
    const got = windowsProfileOf(userSid);
    if (got === EX_CONFIG) return EX_CONFIG;
    profileImagePath = got.profile;
  }
  let invokingIds: { uid: number; gid: number } | undefined;
  if (platform === "linux" || platform === "darwin") {
    const checked = resolveInvokingIds(platform, plannedEnv, exec);
    if ("error" in checked) {
      io.stderr.write(`${checked.error}\n`);
      return EX_CONFIG;
    }
    invokingIds = checked;
  }
  if (platform === "win32" && !stands(codeDirFor("win32", plannedEnv, undefined, adopted))) {
    const task = serviceState(platform, exec).state;
    if (task === "on" || task === "off") {
      io.stderr.write(`${serviceStands(platform)}\n`);
      return EX_CONFIG;
    }
    if (task === "unread") {
      io.stderr.write(`refusing: scheduled task ${TASK_NAME} could not be read. Run the same command again\n`);
      return EX_CONFIG;
    }
  }
  const parentModuleLocks = platform === "win32"
    ? windowsParentModuleLockPaths(codeDirFor("win32", plannedEnv, undefined, adopted))
    : [];
  const packed = parsed.fromTarballs ? collectTarballs(parsed.fromTarballs, platform, exec, io, sddlPlan) : undefined;
  if (packed && "error" in packed) return packed.code;
  const facts = {
    ...layout,
    days: parsed.days,
    force: parsed.force,
    posixRoot,
    stateExists: exists,
    veraxRootExists,
    markerExists,
    scheduledTaskOwned,
    reparsePath,
    linuxState,
    linuxCode,
    winAccount,
    linuxAccount,
    winRootOwner,
    winRootAcl,
    userSid,
    profileImagePath,
    invokingHome,
    darwinAccount,
    darwinState,
    darwinRoot,
    darwinParent,
    serviceFileThere: serviceFile !== null && stands(serviceFile),
    invokingIds,
    parentModuleLocks,
    ancestorStat: hooks.ancestorStat,
    windowsMachineRoots: adopted,
    ...(packed && !("error" in packed)
      ? { fromTarballs: packed.dir, tarballFiles: packed.files, tarballDigests: packed.digests, tarballSddl: packed.sddl, tarballModes: packed.modes }
      : {}),
  };
  // Every refusal of the plan first: only then is a kept settings file ours to open.
  const checked = planInstall(platform as InstallPlatform, plannedEnv, { ...facts, port: parsed.port ?? DEFAULT_PORT });
  if (!checked.ok) {
    io.stderr.write(checked.message);
    return checked.code;
  }
  let prepared = settings(checked.tokenPath, parsed.force);
  if (!prepared.ok) {
    io.stderr.write(`${prepared.error}\n`);
    return EX_CONFIG;
  }
  if (prepared.panelByDefault && prepared.panelPort !== null) {
    const wanted = prepared.panelPort;
    const free = await freePanelPort(wanted, [prepared.port, prepared.door?.bindPort], hooks.portFree);
    if (free !== null && free !== wanted) {
      prepared = settings(checked.tokenPath, parsed.force, free);
      if (!prepared.ok) {
        io.stderr.write(`${prepared.error}\n`);
        return EX_CONFIG;
      }
      io.stdout.write(`port ${wanted} is taken, so the panel opens at ${free}\n`);
    }
  }
  const busy = await busyPort(prepared.listens, [], hooks.portFree);
  if (busy !== null) {
    return await refuseTakenPort(busy, platform, exec, io, hooks, parsed, prepared, argv);
  }
  if (prepared.doorGoes) {
    io.stdout.write("The panel takes the place of the operator door at localhost. Passkeys are enrolled again at the panel.\n");
  }
  const made = prepared.panelPort !== null ? makePanelIdentity() : null;
  const panelRecord =
    made && prepared.panelPort !== null
      ? { origin: `http://localhost:${prepared.panelPort}`, publicKey: made.publicKey, version: 1 as const }
      : undefined;
  const plan = planInstall(platform as InstallPlatform, plannedEnv, {
    ...facts,
    port: prepared.port,
    ...(prepared.door ? { operatorDoor: prepared.door } : {}),
    issuerKind: prepared.issuerKind,
    issuer: prepared.issuer,
    audience: prepared.audience,
    envText: prepared.text,
    ...(prepared.was !== null ? { envWas: prepared.was } : {}),
    panelPort: prepared.panelPort,
    ...(panelRecord ? { panelRecord, panelKeyPem: made!.privateKeyPem } : {}),
  });
  if (!plan.ok) {
    io.stderr.write(plan.message);
    return plan.code;
  }
  // Refused here, not at its mkdir: by then the account step has changed a password the task still holds.
  if (stands(plan.codeDir)) {
    io.stderr.write(`refusing: ${plan.codeDir} already exists. To upgrade, run verax uninstall --keep-state first\n`);
    return EX_CONFIG;
  }
  const done = await execute(
    plan,
    exec,
    io,
    platform,
    hooks.copyFile ?? copyFileSync,
    plannedEnv,
    hooks.healthTimeoutMs,
    hooks.spawnUserToken,
    markerKept,
    hooks.takeState,
    platform === "win32" ? installFlags(parsed, argv) : "",
  );
  if (done === 0 && prepared.panelPort !== null) {
    tellPanelPairing({
      platform: platform as InstallPlatform,
      stateDir: plan.stateDir,
      execPath: layout.execPath,
      codeDir: plan.codeDir,
      io,
      terminal: hooks.terminal ?? (hooks.io === undefined && Boolean(process.stdout.isTTY)),
      ...(hooks.exec ? { exec: hooks.exec } : {}),
    });
  } else if (done === 0 && parsed.panelPort === undefined && !parsed.operatorDoor) {
    const free = await freePanelPort(DEFAULT_PANEL_PORT, [prepared.port, prepared.door?.bindPort], hooks.portFree);
    if (free !== null) io.stdout.write(`The panel is shut, as it was. To open it, run uninstall --keep-state and then install --force --panel-port ${free}.\n`);
  }
  return done;
  } finally {
    // What a return above gives is waited for first, or the lock would go before the last line is written.
    commandLock?.close();
  }
}

/**
 * What runs services says of ours. `gone`: it does not know it. `other`: what has its name is another program's. `off`: it
 * knows it, and nothing of it runs. `on`: anything else. `unread`: it did not say. A command that failed is no answer: a
 * service that is gone and a step that failed are told in the same words, and those change with the version and the
 * language. They are shown, and never read.
 */
type ServiceState = "gone" | "other" | "off" | "on" | "unread";
type ServiceAnswer = { state: ServiceState; argv: string[]; ran: ExecResult };

/** systemd names the file that it took a unit from. `verax` is a name that another program can have. An older one leaves an empty value out. */
function systemdState(exec: ToolExec): ServiceAnswer {
  const argv = toolArgv("systemctl", ["show", "verax", "-p", "LoadState", "-p", "ActiveState", "-p", "FragmentPath"], "linux");
  const ran = exec(argv);
  const value = (name: string): string | undefined => (ran.status === 0 ? new RegExp(`^${name}=(.+)$`, "m").exec(ran.stdout ?? "")?.[1]?.trim() : undefined);
  const [loaded, active, file = LINUX_UNIT] = [value("LoadState"), value("ActiveState"), value("FragmentPath")];
  if (loaded && active) {
    const runs = active !== "inactive" && active !== "failed";
    return { state: file !== LINUX_UNIT ? "other" : runs ? "on" : loaded === "not-found" ? "gone" : "off", argv, ran };
  }
  // Without systemctl, and where systemd is not what runs the machine, it runs no service either.
  const offline = ran.status === EX_CONFIG || (exec(toolArgv("systemctl", ["is-system-running"], "linux")).stdout ?? "").trim() === "offline";
  return { state: offline ? "gone" : "unread", argv, ran };
}

/** launchd's numbers (`launchctl error <n>`) for a service that it does not know, and for one that is on its way out. */
const DARWIN_NO_SERVICE = 113;
const DARWIN_IN_PROGRESS = 36;

function launchdState(exec: ToolExec): ServiceAnswer {
  const argv = toolArgv("launchctl", ["print", `system/${DARWIN_LABEL}`], "darwin");
  const ran = exec(argv);
  return { state: ran.status === 0 ? "on" : ran.status === DARWIN_NO_SERVICE ? "gone" : "unread", argv, ran };
}

/** Only one exact word is an answer. `PRESENT`, a SID, an ACL, and a word followed by more text are not. */
function windowsTaskState(exec: ToolExec): ServiceAnswer {
  const argv = toolArgv("powershell", ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_TASK_LOOKUP_COMMAND], "win32");
  const ran = exec(argv);
  const words = new Map<string, ServiceState>([["missing", "gone"], ["stopped", "off"], ["present", "on"]]);
  const heard = ran.status === 0 && !stderrHasErrorMark(ran.stderr ?? "");
  return { state: (heard && words.get((ran.stdout ?? "").trim())) || "unread", argv, ran };
}

/** A service manager that is busy for a moment is asked twice more. */
function serviceState(platform: NodeJS.Platform, exec: ToolExec): ServiceAnswer {
  const ask = platform === "win32" ? windowsTaskState : platform === "darwin" ? launchdState : systemdState;
  let answer = ask(exec);
  for (let more = 2; answer.state === "unread" && more > 0; more -= 1) {
    waitMs(250);
    answer = ask(exec);
  }
  return answer;
}

/** launchd gives a service 20 seconds before it kills it. */
const STOP_WAIT_MS = 30_000;

type Stopped = { was: boolean; state: ServiceState; code: number | null };

/**
 * Stops the service and asks whether it did. `was`: it was known. `code` is not null when it may still run; what went wrong
 * is told then, and only then.
 */
export function stopService(platform: NodeJS.Platform, exec: ToolExec, io: InstallIo): Stopped {
  let answer = serviceState(platform, exec);
  const was = answer.state === "on" || answer.state === "off";
  const steps =
    answer.state !== "on" ? []
    : platform === "win32"
      // Disabled first, or its repeating trigger could start it again right after its end, and /Delete leaves that one running.
      ? [toolArgv("schtasks", ["/Change", "/TN", TASK_NAME, "/DISABLE"], "win32"), toolArgv("schtasks", ["/End", "/TN", TASK_NAME], "win32")]
      : platform === "darwin"
        ? [toolArgv("launchctl", ["bootout", `system/${DARWIN_LABEL}`], "darwin")]
        // By itself: `disable --now` ends before it stops anything when the service file is gone, or when systemd cannot read its files again.
        : [toolArgv("systemctl", ["stop", "verax"], "linux")];
  const failed = steps
    .map((argv) => ({ argv, ran: exec(argv) }))
    .filter(({ ran }) => ran.status !== 0 && !(platform === "darwin" && ran.status === DARWIN_IN_PROGRESS));
  if (steps.length > 0) answer = serviceState(platform, exec);
  for (const until = performance.now() + STOP_WAIT_MS; answer.state === "on" && failed.length === 0 && performance.now() < until; ) {
    waitMs(250);
    answer = serviceState(platform, exec);
  }
  if (answer.state !== "on" && answer.state !== "unread") return { was, state: answer.state, code: null };
  const why = failed.length > 0 ? failed : answer.state === "unread" ? [answer] : [];
  for (const { argv, ran } of why) reportToolFailure(io, argv, ran);
  io.stderr.write(answer.state === "on" ? "the service still runs, or can be started\n" : "whether the service runs could not be read\n");
  return { was, state: answer.state, code: why.find(({ ran }) => ran.status)?.ran.status ?? 1 };
}

/** Takes the registration away, and asks. A program that the task started goes on without it, so the task is stopped before. */
function deleteWindowsTask(exec: ToolExec, io: InstallIo): number | null {
  const argv = toolArgv("schtasks", ["/Delete", "/TN", TASK_NAME, "/F"], "win32");
  const ran = exec(argv);
  const { state } = serviceState("win32", exec);
  if (state === "gone") return null;
  if (ran.status !== 0) reportToolFailure(io, argv, ran);
  io.stderr.write(state === "unread" ? windowsTaskRemovalUnconfirmed() : windowsTaskStillRegistered());
  return ran.status || 1;
}

/**
 * Takes the service away: stopped, then out of the start of the machine, then its file, with `takeFile`. Windows has no
 * `file` of it. `was`: there was one. `code` is not null when that ended early or something of it may run on: what it runs
 * from has to stay then.
 */
function removeService(
  platform: NodeJS.Platform,
  file: string | null,
  takeFile: (file: string) => number | null,
  exec: ToolExec,
  io: InstallIo,
): { was: boolean; code: number | null } {
  const { was: known, state, code } = stopService(platform, exec, io);
  const listed = file === null ? undefined : lookAt(file);
  // An install puts a file there and no link. One that leads to the file of another program's service is that program's.
  const there = listed !== undefined && !(state === "other" && listed.isSymbolicLink());
  const was = known || there;
  if (code !== null || !was) return { was, code };
  if (file === null) return { was, code: deleteWindowsTask(exec, io) };
  if (there) {
    if (platform === "linux" && state !== "other") {
      const argv = toolArgv("systemctl", ["disable", "verax"], "linux");
      const ran = exec(argv);
      if (ran.status !== 0) {
        reportToolFailure(io, argv, ran);
        return { was, code: ran.status || 1 };
      }
    }
    const failed = takeFile(file);
    if (failed !== null) return { was, code: failed };
  }
  if (platform === "linux") {
    // What was started in the meantime is stopped before systemd reads its files again: the name can be another program's then.
    const again = stopService(platform, exec, io);
    if (again.code !== null || again.state === "gone") return { was, code: again.code };
    // Also when the file went in an earlier run: systemd keeps what it has read of it until it is told.
    const failed = reloadUnits(exec, io);
    if (failed !== null) return { was, code: failed };
  }
  // Nothing can start it any more. What did in the meantime runs on without its file.
  return { was, code: stopService(platform, exec, io).code };
}

type AccountKind = "user" | "group";

function accountName(platform: NodeJS.Platform, kind: AccountKind): string {
  if (platform === "darwin") return `${kind} ${DARWIN_USER}`;
  return platform === "win32" ? `account ${VERAX_SVC}` : `${kind === "user" ? "account" : "group"} verax`;
}

/** Whether the account is there, by a question that has an answer of its own for one that is not. `null`: it was not answered. */
function accountThere(platform: NodeJS.Platform, kind: AccountKind, exec: ToolExec): { there: boolean | null; argv: string[]; ran: ExecResult } {
  if (platform === "win32") {
    const argv = toolArgv("powershell", ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SERVICE_SID_OR_NONE_COMMAND], "win32");
    const ran = exec(argv);
    const said = ran.status === 0 ? (ran.stdout ?? "").trim() : "";
    return { there: said === "none" ? false : /^S-1-[0-9-]+$/i.test(said) ? true : null, argv, ran };
  }
  if (platform === "darwin") {
    const argv = toolArgv("dscl", kind === "user" ? [".", "-read", `/Users/${DARWIN_USER}`, "UniqueID"] : [".", "-read", `/Groups/${DARWIN_USER}`, "PrimaryGroupID"], "darwin");
    const ran = exec(argv);
    // The name of an error number, and no sentence.
    return { there: ran.status === 0 ? true : `${ran.stdout ?? ""}${ran.stderr ?? ""}`.includes("eDSRecordNotFound") ? false : null, argv, ran };
  }
  // It ends with 2 for a name that is not there, and when it cannot read the accounts as well. Every machine has root: with that
  // line it did read them. Root goes first, for one kind of getent stops at the first name that is not there.
  const argv = toolArgv("getent", [kind === "user" ? "passwd" : "group", "root", "verax"], "linux");
  const ran = exec(argv);
  const has = (name: string): boolean => (ran.stdout ?? "").split(/\r?\n/).some((line) => line.startsWith(`${name}:`));
  return { there: has("verax") ? true : ran.status === 2 && has("root") ? false : null, argv, ran };
}

/** What a terminal would not show as it is goes as its bytes, as bash and zsh read them. */
const shTyped = (word: string): string =>
  terminalText(word) === word
    ? shQuoted(word)
    : `$'${[...word].map((ch) => (/['\\]/.test(ch) || terminalText(ch) !== ch ? Buffer.from(ch).toString("hex").replace(/../g, "\\x$&") : ch)).join("")}'`;

/** A command as somebody types it: a word is quoted that their shell would not take as it is. */
const typedLine = (platform: NodeJS.Platform, argv: readonly string[]): string => {
  const [plain, quoted] = platform === "win32" ? [/^(?:--?[A-Za-z][\w-]*|[\w/][\w./:\\-]*)$/, psQuoted] : [/^[\w./:=+@%,-]+$/, shTyped];
  return argv.map((word) => (plain.test(word) ? word : quoted(word))).join(" ");
};

/**
 * The same command on Windows, from the words that were typed, beginning with its name. Only the directory after
 * `--from-tarballs` is replaced, by its full path.
 */
export function sameLine(words: readonly string[]): string {
  const typed = words.map((word, i) => (i > 0 && words[i - 1] === "--from-tarballs" ? path.resolve(word) : word));
  return adminCopy("win32", "", typedLine("win32", typed));
}

/** The flags of this install, to be typed again. Each value is written as PowerShell reads it, and `--from-tarballs` has its full path. */
export function installFlags(
  parsed: { port?: number; days: number; operatorDoor?: { origin: string }; fromTarballs?: string; panelPort?: number | null },
  argv: readonly string[],
): string {
  const word = (value: string): string => typedLine("win32", [value]);
  return [
    ...(parsed.port !== undefined ? [` --port ${word(String(parsed.port))}`] : []),
    ...(argv.includes("--days") ? [` --days ${word(String(parsed.days))}`] : []),
    ...(parsed.operatorDoor ? [` --operator-door ${word(parsed.operatorDoor.origin)}`] : []),
    ...(parsed.fromTarballs ? [` --from-tarballs ${word(path.resolve(parsed.fromTarballs))}`] : []),
    ...(parsed.panelPort === null ? [" --no-panel"] : parsed.panelPort !== undefined ? [` --panel-port ${word(String(parsed.panelPort))}`] : []),
  ].join("");
}

/** The two lines of a failed install, and of the refusal for a code directory that is there already. */
export function twoLines(flags: string): { order: string; refusal: string; first: string; second: string } {
  const rest = "Run the first one, and when it asks for it restart Windows and run it again, until it ends without an error. Only then run the second.";
  return {
    order: `Save the two lines below. ${rest}`,
    refusal: `Save both lines first. ${rest}`,
    first: adminCopy("win32", "", "uninstall --keep-state"),
    second: adminCopy("win32", "", `install --force${flags}`),
  };
}

const TASK_ALREADY = "A scheduled task Verax Body is there already.";

const TASK_NOT_OURS =
  "This install did not get as far as a scheduled task Verax Body of its own, or could not confirm it. If a task of that name is there, it may be stopped and disabled now, and the first line below removes it. Look first whose it is. Is it not of Verax, do not run the lines: rename or move that task, then run the same command again.";

const FAILED_BEHIND = Symbol("failed behind the enabling");

/** The text of a step one that failed, without "Nothing has been removed." and without its line to run. */
function stepOneFailedSaid(failed: Extract<StepOne, { ok: false }>): string {
  const line = "verax-line-of-step-one";
  let text = stepFailedText(failed, { made: false, line });
  text = text.replace("Nothing has been removed.\n", "");
  const run = `Run: ${line}\n`;
  if (text.endsWith(run)) text = text.slice(0, -run.length);
  return text.endsWith("\n") ? text : `${text}\n`;
}

function settingsBytes(file: string): Buffer | null {
  const was = asBefore(file);
  if (was === null) return null;
  if (!("bytes" in was)) throw new Error(`${terminalText(file)} is not a file`);
  return was.bytes;
}

function nameCopy(io: InstallIo, file: string): void {
  io.stderr.write(`The settings from before are in ${file}.\n`);
}

/** After a failure before the enabling: the copy goes only when `verax.env` is the earlier bytes. */
function settleCopyBeforeEnable(io: InstallIo, file: string, copy: string | null, earlier: Buffer | null): void {
  if (copy === null) return;
  let same = false;
  try {
    const now = settingsBytes(file);
    same = now !== null && earlier !== null && now.equals(earlier);
  } catch {
    same = false;
  }
  if (same) {
    try {
      removeSettingsCopy(copy);
      return;
    } catch {
      // Named below.
    }
  }
  nameCopy(io, copy);
}

export const EX_RESTART = 3010;
export const EX_BUSY = 75;
/** K could not be removed. Its text comes after what went before it. */
const RECORD_STAYS = 1;

/** The two ends that alone may give 3010 and 75. */
class CommandEnd {
  readonly code: typeof EX_RESTART | typeof EX_BUSY;
  constructor(code: typeof EX_RESTART | typeof EX_BUSY) {
    this.code = code;
  }
}
type CommandResult = number | CommandEnd;

/** The code of a Windows command. 3010 and 75 of anything but their own two ends are 1. */
function commandCode(result: CommandResult): number {
  if (result instanceof CommandEnd) return result.code;
  return result === EX_RESTART || result === EX_BUSY ? 1 : result;
}

/** On another host a Windows command is only played by tests, and the lock is held in memory. */
function lockFsOfHost(): LockFs | undefined {
  if (process.platform === "win32") return undefined;
  return {
    lstatSync: () => {
      throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
    },
    openSync: () => 0,
    closeSync: () => undefined,
  };
}

/** Takes the lock of the Windows commands. What refuses it is written. */
function takeCommandLock(programFiles: string, io: InstallIo, line: string): { close: () => void } | CommandResult {
  const fs = lockFsOfHost();
  const lock = openCommandLock(programFiles, fs ? { platform: "win32", fs } : {});
  if (lock.held) return lock;
  io.stderr.write(lockText(lock, line));
  return lock.why === "busy" ? new CommandEnd(EX_BUSY) : 1;
}

const stopRunOf = (exec: ToolExec): StopRun => (body, stdin) => (stdin === undefined ? exec(windowsPowerShellArgv(body)) : exec(windowsPowerShellArgv(body), stdin));

/** The end of a command whose answer is ONE or WAIT: step one for ONE, and the line to run after the restart. */
function firstHalf(answer: StopAnswer, exec: ToolExec, io: InstallIo, { line, removes }: { line: string; removes: boolean }): CommandResult {
  if (answer.answer === "WAIT") {
    io.stderr.write(restartText({ said: "", made: false, removes, line }));
    return new CommandEnd(EX_RESTART);
  }
  const made = answer.account === "none";
  io.stderr.write(partsUnreadText(answer));
  const done = stepOne({ run: stopRunOf(exec), stopService: (collected) => stopService("win32", exec, collected), password: windowsServicePassword, made });
  if (done.ok) {
    io.stderr.write(restartText({ said: done.said, made: done.made, removes, line }));
    return new CommandEnd(EX_RESTART);
  }
  io.stderr.write(stepFailedText(done, { made, line }));
  return done.at === "service" ? (done.code ?? 1) : 1;
}

const giveToRootArgv = (platform: NodeJS.Platform, dir: string): string[] =>
  toolArgv("chown", ["-R", platform === "darwin" ? "root:wheel" : "root:root", dir], platform === "darwin" ? "darwin" : "linux");

/**
 * No record names this account as it is, and somebody can know that it is ours. The state goes to root before the account goes:
 * its files would be those of a number without a name, and of the next account that gets the number.
 */
function strayAccount(platform: NodeJS.Platform, kind: AccountKind, stateDir: string | null): string {
  const name = `${kind === "group" ? "group " : ""}${serviceAccount(platform)}`;
  const steps = [...(stateDir === null ? [] : [giveToRootArgv(platform, stateDir)]), deleteAccountArgv(platform, kind)];
  return `refusing: ${name} already exists, and no record of verax install matches it. If it is left from an install, run ${steps.map((argv) => typedLine(platform, argv)).join(", then ")}, then the same command`;
}

const serviceAccount = (platform: NodeJS.Platform): string => (platform === "win32" ? VERAX_SVC : platform === "darwin" ? DARWIN_USER : "verax");

const unreadAccount = (platform: NodeJS.Platform): string =>
  `refusing: the account ${serviceAccount(platform)} could not be read, so it is not known whose it is. Run the same command again`;

const deleteAccountArgv = (platform: NodeJS.Platform, kind: AccountKind): string[] =>
  platform === "win32" ? toolArgv("net", ["user", VERAX_SVC, "/delete"], "win32")
  : platform === "darwin" ? toolArgv("dscl", [".", "-delete", `/${kind === "user" ? "Users" : "Groups"}/${DARWIN_USER}`], "darwin")
  : toolArgv(kind === "user" ? "userdel" : "groupdel", ["verax"], "linux");

/** Deletes it. A command that failed is a failure unless the account is gone all the same. */
function deleteAccount(platform: NodeJS.Platform, kind: AccountKind, exec: ToolExec, io: InstallIo): number | null {
  const argv = deleteAccountArgv(platform, kind);
  const ran = exec(argv);
  if (ran.status === 0 || accountThere(platform, kind, exec).there === false) return null;
  reportToolFailure(io, argv, ran);
  io.stderr.write(`${accountName(platform, kind)} was not deleted\n`);
  return ran.status || 1;
}

function reportToolFailure(io: InstallIo, argv: readonly string[], ran: ExecResult): void {
  const tool = systemToolName(argv[0] ?? "") || (argv[0] ?? "command");
  const code = ran.status ?? 1;
  const err = plainText(`${ran.stderr ?? ""}`.replace(/\r\n/g, "\n").replace(/\s+$/, ""));
  io.stderr.write(err === "" ? `${tool} exit ${code}\n` : `${tool} exit ${code}: ${err}\n`);
}

/** `unread`: the account is there and could not be looked at. That is no answer to whose it is. */
type AccountVerdict = { remove: true } | { remove: false; line: string; unread?: boolean };

const LINUX_SYSTEM_ID_MAX = 999;
const LINUX_NOLOGIN = "/usr/sbin/nologin";

/** The number that the record names. Without a record, one of the usual range: a machine can give system accounts another. */
const linuxOwnId = (live: number, recorded: number | undefined): boolean =>
  Number.isInteger(live) && live >= 1 && (recorded === undefined ? live <= LINUX_SYSTEM_ID_MAX : live === recorded);

/** Null when it could not be read, and undefined when there is no such account. */
function linuxPasswdLine(exec: ToolExec): { uid: number; home: string; shell: string } | null | undefined {
  const { there, ran } = accountThere("linux", "user", exec);
  if (there === false) return undefined;
  const line = there ? (ran.stdout ?? "").split(/\r?\n/).find((row) => row.startsWith("verax:")) : undefined;
  const parts = (line ?? "").split(":");
  const uid = Number(parts[2]);
  return parts.length >= 7 && Number.isInteger(uid) ? { uid, home: parts[5] ?? "", shell: parts[6] ?? "" } : null;
}

/** Null when it could not be read, and undefined when there is no such group. */
function linuxGroupGid(exec: ToolExec): number | null | undefined {
  const { there, ran } = accountThere("linux", "group", exec);
  if (there === false) return undefined;
  const line = there ? (ran.stdout ?? "").split(/\r?\n/).find((row) => row.startsWith("verax:")) : undefined;
  const gid = Number(line?.split(":")[2]);
  return Number.isInteger(gid) ? gid : null;
}

/**
 * The login useradd creates: nologin shell, home `/` or none, and the uid that the marker recorded, or a system uid
 * when it recorded none.
 */
function linuxUserVerdict(exec: ToolExec, recordedUid?: number): AccountVerdict {
  const account = linuxPasswdLine(exec);
  if (!account) return { remove: false, unread: true, line: "not removing account verax: live account is not the system user this install creates" };
  const homeOk = account.home === "/" || account.home === "";
  if (linuxOwnId(account.uid, recordedUid) && account.shell === LINUX_NOLOGIN && homeOk) return { remove: true };
  if (recordedUid !== undefined && account.uid !== recordedUid) {
    return { remove: false, line: `not removing account verax: live uid ${account.uid} does not match marker uid ${recordedUid}` };
  }
  const home = account.home === "" ? "none" : account.home;
  return { remove: false, line: `not removing account verax: uid ${account.uid}, shell ${account.shell}, home ${home}` };
}

/** The gid that the marker recorded, or a system gid when it recorded none. */
function linuxGroupVerdict(exec: ToolExec, recordedGid?: number): AccountVerdict {
  const gid = linuxGroupGid(exec) ?? null;
  if (gid !== null && linuxOwnId(gid, recordedGid)) return { remove: true };
  if (recordedGid !== undefined && gid !== recordedGid) {
    const shown = gid === null ? "unknown" : String(gid);
    return { remove: false, unread: gid === null, line: `not removing group verax: live gid ${shown} does not match marker gid ${recordedGid}` };
  }
  const shown = gid === null ? "unknown" : String(gid);
  return { remove: false, unread: gid === null, line: `not removing group verax: gid ${shown} is outside the system range` };
}

/** Null when it was not answered, and undefined where the record has none: an install that was stopped can leave it so. */
function darwinNumber(exec: ToolExec, record: string, field: string): number | null | undefined {
  const ran = exec(toolArgv("dscl", [".", "-read", record, field], "darwin"));
  if ((ran.status ?? 1) !== 0) return null;
  const n = Number((ran.stdout ?? "").match(/(\d+)/)?.[1]);
  return Number.isInteger(n) ? n : undefined;
}

function darwinUserVerdict(
  exec: ToolExec,
  recordedUid: number | undefined,
  recordedGid: number | undefined,
): AccountVerdict {
  const uid = darwinNumber(exec, `/Users/${DARWIN_USER}`, "UniqueID");
  const gid = darwinNumber(exec, `/Users/${DARWIN_USER}`, "PrimaryGroupID");
  if (recordedUid !== undefined && recordedGid !== undefined && uid === recordedUid && gid === recordedGid) return { remove: true };
  return {
    remove: false,
    unread: uid === null || gid === null,
    line: `not removing user ${DARWIN_USER}: live uid ${uid ?? "unknown"} gid ${gid ?? "unknown"} does not match marker uid ${recordedUid ?? "unset"} gid ${recordedGid ?? "unset"}`,
  };
}

function darwinGroupVerdict(exec: ToolExec, recordedGid: number | undefined): AccountVerdict {
  const gid = darwinNumber(exec, `/Groups/${DARWIN_USER}`, "PrimaryGroupID");
  if (recordedGid !== undefined && gid === recordedGid) return { remove: true };
  return {
    remove: false,
    unread: gid === null,
    line: `not removing group ${DARWIN_USER}: live gid ${gid ?? "unknown"} does not match marker gid ${recordedGid ?? "unset"}`,
  };
}

function windowsServiceSid(exec: ToolExec): string | null {
  const ran = exec(toolArgv("powershell", [
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    WINDOWS_SERVICE_SID_COMMAND,
  ], "win32"));
  if ((ran.status ?? 1) !== 0) return null;
  return (ran.stdout ?? "").match(/S-1-[0-9-]+/i)?.[0]?.toUpperCase() ?? null;
}

/** `asked`: the SID of the account of ours that the stop question found. Without it the record's SID is compared. */
function windowsAccountVerdict(exec: ToolExec, recordedSid: string | undefined, asked?: string): AccountVerdict {
  const live = windowsServiceSid(exec);
  if (asked !== undefined) {
    if (live === asked.toUpperCase()) return { remove: true };
    return {
      remove: false,
      unread: live === null,
      line: `not removing account ${VERAX_SVC}: live SID ${live ?? "unknown"} does not match the SID that was asked before ${asked.toUpperCase()}`,
    };
  }
  if (recordedSid !== undefined && live === recordedSid) return { remove: true };
  return {
    remove: false,
    unread: live === null,
    line: `not removing account ${VERAX_SVC}: live SID ${live ?? "unknown"} does not match marker SID ${recordedSid ?? "unset"}`,
  };
}

/** What a Windows uninstall under QUIET carries from the stop question. */
type QuietUninstall = {
  answer: StopAnswer;
  line: string;
  /** Whether this run has removed something. */
  removed: boolean;
  /** Whether the run ended with a line to run next. */
  ended: boolean;
};

/** Has systemd read its service files again. There is nothing here that could be gone already: every failure is one. */
function reloadUnits(exec: ToolExec, io: InstallIo): number | null {
  const argv = toolArgv("systemctl", ["daemon-reload"], "linux");
  const ran = exec(argv);
  if (ran.status === 0) return null;
  reportToolFailure(io, argv, ran);
  return ran.status ?? 1;
}

/** Refuse a junction or symlink at `target`, at an ancestor, or, with `inside`, at a child. Does not follow one. */
function windowsRemovalRefusal(target: string, inside = true): string | null {
  const link = (at: Place): string => `refusing: ${terminalText(String(at))} is a reparse point. Move it, then run the same command`;
  for (const entry of ancestry(target, "win32")) {
    if (lookAt(entry)?.isSymbolicLink()) return link(entry);
  }
  const walk = (dir: Place): string | null => {
    const listed = lookAt(dir);
    if (listed === undefined) return null;
    if (listed.isSymbolicLink()) return link(dir);
    if (!listed.isDirectory()) return null;
    let inside: ReturnType<typeof entriesOf>;
    try {
      inside = entriesOf(dir);
    } catch {
      return `refusing: ${terminalText(String(dir))} could not be read`;
    }
    for (const { at, entry } of inside) {
      if (entry.isSymbolicLink()) return link(at);
      const nested = entry.isDirectory() ? walk(at) : null;
      if (nested) return nested;
    }
    return null;
  };
  return inside ? walk(target) : null;
}

/** `whole`: `remove` takes a directory with all that is in it. One that does not leaves a link in it where it is. */
function removeInstallPath(target: string, io: InstallIo, platform: NodeJS.Platform, remove = removeTree, whole = true): number | null {
  if (platform === "win32") {
    // Looked at before the first step. One that has come since then stops the run here.
    const refused = windowsRemovalRefusal(target, whole);
    if (refused) {
      io.stderr.write(`${refused}\n`);
      return 1;
    }
  }
  try {
    remove(target);
  } catch (err) {
    const message = err instanceof Error ? err.message : "remove failed";
    const { code, path: at = target } = err as NodeJS.ErrnoException;
    const disk = platform !== "win32" && code === "EBUSY" && directoryIsEmpty(at);
    io.stderr.write(`rm exit 1: ${terminalText(message)}${disk ? ". A disk is mounted there, and it is empty now: take it off (umount), then run the same command" : ""}\n`);
    return 1;
  }
  return null;
}

/** Folders the marker recorded that are still on this install's parent-module list. */
function recordedParentModules(codeDir: string, recorded: readonly string[]): string[] {
  const allowed = new Set(windowsParentModuleLockPaths(codeDir).map((dir) => dir.toLowerCase()));
  const seen = new Set<string>();
  const out: string[] = [];
  for (const dir of recorded) {
    if (!parentModuleDirRecord(dir)) continue;
    const key = dir.toLowerCase();
    if (!allowed.has(key) || seen.has(key)) continue;
    seen.add(key);
    out.push(dir);
  }
  return out;
}

/**
 * Full uninstall of a parent `node_modules` this install created.
 * An empty directory is removed. One that now holds files keeps those files and loses only the service grant.
 * A link or a file in its place is somebody else's, and stays.
 */
function releaseInstalledParentModule(dir: string, sid: string, exec: ToolExec, io: InstallIo): number | null {
  const there = lookAt(dir);
  if (there === undefined) return null;
  if (!there.isDirectory()) {
    io.stderr.write(`${dir} stays: it is not from this install\n`);
    return null;
  }
  if (directoryIsEmpty(dir)) {
    try {
      rmdirSync(dir);
    } catch (err) {
      const message = err instanceof Error ? err.message : "remove failed";
      io.stderr.write(`rm exit 1: ${message}\n`);
      return 1;
    }
    return null;
  }
  if (sid === "") return null;
  const argv = toolArgv("icacls", [dir, "/remove:g", `*${sid}`], "win32");
  const ran = exec(argv);
  if ((ran.status ?? 1) !== 0) {
    reportToolFailure(io, argv, ran);
    return ran.status ?? 1;
  }
  return null;
}

/** The file that shows whose the directory is goes last: a removal that was stopped goes on with it. */
function removeOurs(dir: string, shows: string): void {
  if (lookAt(dir)?.isDirectory()) for (const name of readdirSync(dir)) if (name !== shows) removeTree(path.join(dir, name));
  removeTree(dir);
}
const removeCode = (dir: string): void => removeOurs(dir, "MANIFEST.sha256");

/**
 * Why the account cannot go yet: a state that stays, or something in it, belongs to it, or the one that a link in its place
 * leads to. The next account can get its number, and with it the keys. Null when it can go.
 */
function accountHeldBy(platform: NodeJS.Platform, stateDir: string, exec: ToolExec): string | null {
  const found = lookAt(stateDir);
  if (found === undefined) return null;
  const linked = found.isSymbolicLink();
  let at = stateDir;
  try {
    if (linked) at = realpathSync(stateDir);
  } catch {
    const to = terminalText(path.resolve(path.dirname(stateDir), readlinkSync(stateDir)));
    return `${stateDir} leads to ${to}, which cannot be reached now. Mount the disk that it is on, or delete the link if that directory is gone, then`;
  }
  // The outermost of what is the account's: nothing below one of those is asked for.
  const ran = exec(toolArgv("find", [at, "-user", serviceAccount(platform), "-prune", "-print"], platform));
  if ((ran.stdout ?? "").trim() === "") return ran.status === 0 ? null : `the owners in ${terminalText(at)} could not be read. To go on,`;
  const give = `give the directory to root with everything in it (${terminalText(typedLine(platform, giveToRootArgv(platform, at)))}), then`;
  return linked
    ? `${terminalText(at)} belongs to it, or something in it, and ${stateDir} leads there. Delete both, or ${give}`
    : `${at} belongs to it, or something in it. Delete that directory, or ${give}`;
}

/**
 * Remove whatever is still installed. A clean machine prints `nothing to remove` and exits 0.
 * A real tool failure prints the tool, its exit code, and its stderr. What Verax cannot tell to be its own is moved
 * beside its place, and the new name is told.
 */
function executeUninstall(
  platform: NodeJS.Platform,
  plan: Extract<InstallPlan, { ok: true }>,
  exec: ToolExec,
  io: InstallIo,
  opts: {
    keepState: boolean;
    removeWinAccount: boolean;
    removeDarwinUser: boolean;
    removeDarwinGroup: boolean;
    removeLinuxUser: boolean;
    removeLinuxGroup: boolean;
    accountUid?: number;
    accountGid?: number;
    accountSid?: string;
    serviceFile?: string;
    parentModuleDirs?: readonly string[];
    posixRoot?: string;
    marker: InstallMarker | null;
    markerFile: string;
    keptMarker?: string;
    /** The file of the service. Windows has none. */
    unit: string | null;
    /** Something here is of an install of Verax. */
    seen: boolean;
    takeState: TakeState | undefined;
    quiet?: QuietUninstall;
  },
): number {
  const lines: string[] = [];
  let any = false;
  const fixed = fixedPosix(opts.posixRoot);
  let kept = false;
  const { quiet } = opts;
  const askedSid = quiet?.answer.account === "ours" ? (quiet.answer.sid ?? undefined) : undefined;
  let lastText = "";
  const note = (present: boolean, label: string): void => {
    any ||= present;
    if (present && quiet) quiet.removed = true;
    lines.push(`${kept ? "moved" : present ? "removed" : "already absent"}: ${label}`);
    kept = false;
  };
  const aside = (file: string, ours: (at: string) => void): void => {
    kept = setAside(file, ours, io);
  };
  const takeOwnRecord = (file: string): void => {
    kept = takeRecord(file, io);
  };
  const takeCode = (dir: string): void => {
    // Looked at before the service was stopped, which can take half a minute, and once more where it counts.
    const theirs = foreignFileRefusal(dir, platform);
    if (theirs) throw new Error(theirs);
    if (codeList(dir)) return removeCode(dir);
    removeWhenEmpty(dir);
    if (!stands(dir)) return;
    aside(dir, () => {
      throw new Error("it has no whole list of the install's files (MANIFEST.sha256), and one of them can be yours. If none is, delete it");
    });
  };

  const unseen = (dir: string): void => {
    removeWhenEmpty(dir);
    if (stands(dir)) io.stderr.write(`${dir} stays: ${NOT_SEEN}\n`);
  };
  // A record can be of an install that is gone, and another program can have come there since. What goes whole has to show ours
  // itself. For the state, the code or the service file does as well.
  const code = opts.keepState ? (opts.seen ? takeCode : unseen) : codeSeen(plan.codeDir) ? removeCode : unseen;
  const removeState = (dir: string): void => {
    closeState(dir, platform, takeOn(platform, exec, opts.takeState));
    removeOurs(dir, "verax.env");
  };
  const state = opts.keepState || !installSeen([], plan, opts.unit) ? unseen : removeState;
  const tokenDir = platform === "win32" && plan.tokenPath.includes(`${path.win32.sep}agent-token${path.win32.sep}`) ? path.win32.dirname(plan.tokenPath) : null;
  const tokens = (dir: string): void => removeTokenDir(dir, io);
  /** These two leave what is not ours in its place, a link as well. */
  const whole = (remove: unknown): boolean => remove !== unseen && remove !== tokens;

  const steps = (): number => {
    if (platform === "win32") {
      // A link that stops a run half way leaves half an install.
      const dirs: [string | null, unknown][] = [[plan.codeDir, code], [opts.keepState ? null : plan.stateDir, state], [tokenDir, tokens]];
      for (const [dir, remove] of dirs) {
        const refused = dir === null ? null : windowsRemovalRefusal(dir, whole(remove));
        if (refused === null) continue;
        io.stderr.write(`${refused}; nothing was removed\n`);
        return EX_CONFIG;
      }
    }
    const { keptMarker } = opts;
    const keptBefore = keptMarker !== undefined && stands(keptMarker);
    // Kept by every uninstall until its last step, so that one that stops half way can be run again and still
    // knows the account. With no sound marker, one kept by an earlier run stays as it is.
    if (keptMarker && opts.marker?.path === opts.markerFile) {
      try {
        writeFileAtomic(keptMarker, opts.marker.text, undefined, 0o644, () => keepTheirs(keptMarker, io, plan.codeDir));
      } catch (err) {
        io.stderr.write(`refusing: could not keep the install marker: ${err instanceof Error ? err.message : "write failed"}\n`);
        return EX_CONFIG;
      }
    }

    const file = opts.unit;
    const label = platform === "linux" ? "systemd unit verax.service" : platform === "darwin" ? `launchd plist ${fixed.darwinPlist}` : `scheduled task ${TASK_NAME}`;
    const takeFile = (at: string): void => aside(at, (moved) => ownServiceFile(moved, opts.serviceFile, platform, plan));
    const leave = (at: string): void => {
      if (stands(at)) io.stderr.write(`${at} stays: ${NOT_SEEN}\n`);
    };
    const { seen } = opts;
    // The label on macOS and the task on Windows are ours alone. On Linux another program can have a service with the name of ours.
    const another = !seen && file !== null && stands(file) && (platform === "linux" || serviceState(platform, exec).state === "gone");
    if (another) leave(file);
    else {
      const service = removeService(platform, file, (at) => removeInstallPath(at, io, platform, takeFile), exec, io);
      if (service.code !== null) return service.code;
      note(service.was, label);
    }

    const beside = platform === "darwin" && stands(fixed.darwinRoot) ? readdirSync(fixed.darwinRoot).map((name) => path.posix.join(fixed.darwinRoot, name)) : [];
    const goes: [string, ((target: string) => void)?][] = [[plan.codeDir, code]];
    if (platform === "darwin" && seen) goes.push([fixed.darwinMarker, takeOwnRecord]);
    goes.push(...beside.filter(leftBesideCode).map((file): [string] => [file]));
    // A link goes after the account. Until then it says where the keys are.
    const linked = platform !== "win32" && lookAt(plan.stateDir)?.isSymbolicLink() === true;
    if (!opts.keepState && !linked) goes.push([plan.stateDir, state]);
    if (tokenDir !== null) goes.push([tokenDir, tokens]);
    const take = ([target, remove]: (typeof goes)[number]): number | null => {
      const there = stands(target);
      // On Windows a link stops the run. Elsewhere it goes alone, and the keys can be where it leads.
      const led = lookAt(target)?.isSymbolicLink() ? path.resolve(path.dirname(target), readlinkSync(target)) : null;
      const deep = whole(remove);
      const counts = quiet !== undefined && askedSid !== undefined && !quiet.removed && there;
      const held = counts ? namesIn(target, deep) : null;
      let failed: number | null = 1;
      try {
        failed = there ? removeInstallPath(target, io, platform, remove, whole(remove)) : null;
      } finally {
        if (quiet && counts && (failed !== null || stands(target))) {
          const now = namesIn(target, deep);
          // Of names that could not be read nobody can say that nothing went.
          if (held === null || now === null || [...held].some((name) => !now.has(name))) quiet.removed = true;
        }
      }
      if (failed !== null) return failed;
      // One that stays has somebody's file in it, or is not of Verax at all, and stderr has named that.
      if (there && !kept && stands(target)) any ||= seen && remove !== unseen;
      else {
        if (led !== null && !kept) io.stderr.write(`${target} was a link. What it leads to stays: ${terminalText(led)}\n`);
        note(there, target);
      }
      return null;
    };
    for (const one of goes) {
      const failed = take(one);
      if (failed !== null) return failed;
    }
    if (platform === "win32" && !opts.keepState) {
      for (const dir of recordedParentModules(plan.codeDir, opts.parentModuleDirs ?? [])) {
        const was = quiet !== undefined && askedSid !== undefined && !quiet.removed && stands(dir);
        const failed = releaseInstalledParentModule(dir, opts.accountSid ?? "", exec, io);
        if (quiet && was && !stands(dir)) quiet.removed = true;
        if (failed !== null) return failed;
      }
    }

    const accounts: [boolean, AccountKind, () => AccountVerdict][] = [
      [platform === "win32" && opts.removeWinAccount, "user", () => windowsAccountVerdict(exec, opts.accountSid, askedSid)],
      [platform === "darwin" && opts.removeDarwinUser, "user", () => darwinUserVerdict(exec, opts.accountUid, opts.accountGid)],
      [platform === "darwin" && opts.removeDarwinGroup, "group", () => darwinGroupVerdict(exec, opts.accountGid)],
      [platform === "linux" && opts.removeLinuxUser, "user", () => linuxUserVerdict(exec, opts.accountUid)],
      [platform === "linux" && opts.removeLinuxGroup, "group", () => linuxGroupVerdict(exec, opts.accountGid)],
    ];
    let unread = false;
    for (const [ours, kind, verdictOf] of accounts) {
      if (!ours) continue;
      const { there, argv, ran } = accountThere(platform, kind, exec);
      if (there === null) {
        reportToolFailure(io, argv, ran);
        unread = true;
        break;
      }
      const verdict: AccountVerdict = there ? verdictOf() : { remove: true };
      if (!verdict.remove) {
        any = true;
        unread ||= verdict.unread === true;
        lines.push(verdict.line);
        continue;
      }
      const held = there && kind === "user" && platform !== "win32" ? accountHeldBy(platform, plan.stateDir, exec) : null;
      if (held !== null) {
        io.stderr.write(`${accountName(platform, kind)} stays, for ${held} run verax uninstall again\n`);
        return 1;
      }
      const failed = there ? deleteAccount(platform, kind, exec, io) : null;
      if (failed !== null) return failed;
      note(there, accountName(platform, kind));
    }
    if (unread) {
      io.stderr.write("the account could not be read; run verax uninstall again\n");
      return 1;
    }

    if (!opts.keepState && linked) {
      const failed = take([plan.stateDir, state]);
      if (failed !== null) return failed;
    }
    if (!opts.keepState && keptMarker && !seen) leave(keptMarker);
    else if (!opts.keepState && keptMarker && stands(keptMarker)) {
      const failed = removeInstallPath(keptMarker, io, platform, takeOwnRecord);
      if (failed !== null) return failed;
      if (keptBefore || kept) note(true, keptMarker);
    }
    // The record says which account is ours. Without one the account stays, for it can be another program's.
    if (!opts.keepState && !opts.marker && askedSid === undefined) {
      for (const kind of platform === "win32" ? (["user"] as const) : (["user", "group"] as const)) {
        const { there } = accountThere(platform, kind, exec);
        if (there === false) continue;
        const how = typedLine(platform, deleteAccountArgv(platform, kind));
        io.stderr.write(there === null
          ? `whether ${accountName(platform, kind)} is there could not be read. If an install left it, run verax uninstall again\n`
          : `${accountName(platform, kind)} stays: no record says that verax install made it. If it is from an install, and no file here belongs to it any more, delete it: ${how}\n`);
      }
    }
    if (platform === "darwin") {
      removeWhenEmpty(fixed.darwinRoot);
      // Releases up to 0.13.1 do not install where this one is left.
      if (!opts.keepState) removeWhenEmpty(fixed.darwinStateParent);
    }
    const allTokens = path.win32.join(path.win32.dirname(plan.stateDir), "agent-token");
    if (platform === "win32" && plan.tokenPath === "" && stands(allTokens) && !directoryIsEmpty(allTokens)) {
      io.stderr.write(`what this account has in ${allTokens} stays: whoami did not say which directory there is its own. Run the same command again\n`);
      return 1;
    }
    if (quiet && !opts.keepState && quiet.answer.record !== false) {
      const record = removeRecord({ run: stopRunOf(exec) });
      if (!record.ok) {
        lastText = recordStaysText(record, quiet.line);
        quiet.ended = true;
        return RECORD_STAYS;
      }
      if (record.was) note(true, `registry key ${STOP_KEY_SHOWN}`);
    }
    if (!any) lines.splice(0, lines.length, "nothing to remove");
    if (platform === "win32" && !opts.keepState) {
      const copies = settingsCopiesIn(path.win32.dirname(plan.stateDir));
      if (copies !== null && copies.length > 0) lines.push(settingsCopiesLine(copies));
    }
    return 0;
  };
  try {
    return steps();
  } finally {
    // Also of a run that ends early: what is gone by then.
    for (const line of lines) io.stdout.write(`${line}\n`);
    if (lastText !== "") io.stderr.write(lastText);
  }
}

/** What a directory holds, to see whether a removal took some of it. */
function namesIn(dir: string, deep: boolean): Set<string> | null {
  const names = new Set<string>();
  const walk = (at: Place): void => {
    for (const { at: one, entry } of entriesOf(at)) {
      names.add(one.toString("hex"));
      if (deep && entry.isDirectory()) walk(one);
    }
  };
  try {
    const there = lookAt(dir);
    if (there === undefined) return names;
    names.add("");
    if (there.isDirectory()) walk(dir);
    return names;
  } catch {
    return null;
  }
}

/** What `runUninstall` learns of a Windows uninstall that went on under QUIET. */
type UninstallSeen = { quiet?: QuietUninstall; said: string[] };

export async function runUninstall(argv: readonly string[], hooks: InstallHooks = {}): Promise<number> {
  const windows = (hooks.platform ?? process.platform) === "win32";
  const seen: UninstallSeen = { said: [] };
  let result: CommandResult;
  try {
    result = uninstall(argv, hooks, seen);
  } catch (err) {
    // What went by then is told.
    result = stoppedBy(err, "uninstall", plainStreams(hooks.io), "run the same command again: it goes on from there\n");
  }
  if (!windows) return result as number;
  const code = commandCode(result);
  const { quiet } = seen;
  if (quiet && quiet.answer.account === "ours" && code !== 0 && !quiet.removed && !quiet.ended && !/nothing was removed|could not be confirmed removed/.test(seen.said.join(""))) {
    plainStreams(hooks.io).stderr.write(`${NOTHING_REMOVED}\n`);
  }
  return code;
}

function uninstall(argv: readonly string[], hooks: InstallHooks, seen: UninstallSeen): CommandResult {
  const platform = hooks.platform ?? process.platform;
  const env = hooks.env ?? process.env;
  const io = plainStreams(hooks.io);
  const elevated = hooks.elevated ?? (() => defaultElevated(platform));
  let isElevated = false;
  try {
    isElevated = elevated();
  } catch (err) {
    if (err instanceof SystemToolError) {
      io.stderr.write(`${err.message}\n`);
      return EX_CONFIG;
    }
    throw err;
  }
  if (!isElevated) {
    io.stderr.write("verax uninstall needs an elevated shell (Administrator / root)\n");
    return EX_ELEVATION;
  }
  if (!cliCodeCheckPassed) {
    const codeRefusal = refuseWritableCode(platform, env, hooks.exec ?? defaultExec, hooks.codeProbe, {
      execPathProbe: hooks.execPathProbe,
      execArgv: hooks.execArgv,
    });
    if (codeRefusal) {
      io.stderr.write(codeRefusal.endsWith("\n") ? codeRefusal : `${codeRefusal}\n`);
      return EX_CONFIG;
    }
  }
  const parsed = parseUninstallArgs(argv);
  if (parsed.error) {
    io.stderr.write(`${parsed.error}\n`);
    return EX_CONFIG;
  }
  const body = argv[0] === "uninstall" ? argv.slice(1) : argv;
  const exec = hooks.exec ?? defaultExec;
  const resolvedEnv = invokingEnv(platform, env, exec);
  if ("error" in resolvedEnv) {
    io.stderr.write(`${resolvedEnv.error}\n`);
    return EX_CONFIG;
  }
  const plannedEnv = resolvedEnv.env;
  const posixRoot = platform === "win32" ? undefined : hooks.posixRoot;
  const fixed = fixedPosix(posixRoot);
  // Linux install.json lives in the code dir. Read it before that dir is removed.
  let markerFile: string;
  let adopted: WindowsMachineRoots | undefined;
  try {
    if (platform === "win32") windowsSystemRoot(plannedEnv);
    if (platform === "win32") adopted = adoptWindowsInstallRoots(plannedEnv, hooks.windowsMachineRoots ?? readWindowsMachineRoots(exec));
    markerFile = platform === "win32"
      ? path.win32.join(path.win32.dirname(stateDirFor(platform, plannedEnv, undefined, adopted)), "install.json")
      : platform === "darwin"
        ? fixed.darwinMarker
        : path.posix.join(fixed.linuxCode, "install.json");
  } catch (err) {
    if (err instanceof SystemToolError) {
      io.stderr.write(err.message.endsWith("\n") ? err.message : `${err.message}\n`);
      return EX_CONFIG;
    }
    throw err;
  }
  const { invokingHome } = resolvedEnv;
  if (adopted === undefined) return uninstallHeld();
  const line = sameLine(["uninstall", ...body]);
  const lock = takeCommandLock(adopted.programFiles, io, line);
  if (typeof lock === "number" || lock instanceof CommandEnd) return lock;
  try {
    return uninstallHeld(line);
  } finally {
    lock.close();
  }

  function uninstallHeld(line?: string): CommandResult {
    const keptMarker = platform === "linux" ? fixed.linuxKeptMarker : platform === "darwin" ? fixed.darwinKeptMarker : undefined;
    const unit = platform === "linux" ? fixed.systemdUnit : platform === "darwin" ? fixed.darwinPlist : null;
    const posix = platform === "linux" || platform === "darwin";
    let marker: InstallMarker | null;
    try {
      marker = readInstallMarker(markerFile, keptMarker, posix, ownerCheck(posixRoot));
    } catch (err) {
      const why = terminalText(err instanceof Error ? err.message : "read failed");
      if (line !== undefined) {
        io.stderr.write(markerUnreadText(why, line));
        return 1;
      }
      io.stderr.write(`refusing: the install marker could not be read (${why}), and it says which account is Verax's own; nothing was removed\n`);
      return EX_CONFIG;
    }
    const flags = flagsOf(marker?.text);
    const userSid = platform === "win32" ? invokingSid(exec) : undefined;
    const plan = planUninstall(platform as InstallPlatform, plannedEnv, {
      keepState: parsed.keepState,
      removeWinAccount: flags.createdAccount && !parsed.keepState,
      removeDarwinUser: flags.createdUser && !parsed.keepState,
      removeDarwinGroup: flags.createdGroup && !parsed.keepState,
      removeLinuxUser: flags.createdUser && !parsed.keepState,
      removeLinuxGroup: flags.createdGroup && !parsed.keepState,
      posixRoot,
      userSid,
      invokingHome,
      windowsMachineRoots: adopted,
    });
    if (!plan.ok) {
      io.stderr.write(plan.message);
      return plan.code;
    }
    let quiet: QuietUninstall | undefined;
    let out = io;
    if (line !== undefined) {
      const stateThere = stands(plan.stateDir);
      const answer = stopQuestion({ run: stopRunOf(exec), stateThere });
      if (answer.account === "unread") {
        io.stderr.write(accountUnreadText(answer, line));
        return 1;
      }
      if (onlyTaskUnread(answer)) {
        io.stderr.write(taskUnreadText(answer, line));
        return 1;
      }
      if (answer.account === "foreign" && (stateThere || answer.task !== "missing" || stands(plan.codeDir) || stands(markerFile))) {
        io.stderr.write(foreignAccountText(line));
        return EX_CONFIG;
      }
      if (answer.answer !== "QUIET") {
        const refused = earlyUninstallRefusal(plan, marker, parsed.keepState);
        if (refused !== null) {
          io.stderr.write(`${refused}; nothing was removed\n`);
          return EX_CONFIG;
        }
        return firstHalf(answer, exec, io, { line, removes: !parsed.keepState });
      }
      quiet = { answer, line, removed: false, ended: false };
      seen.quiet = quiet;
      if (answer.account === "ours") {
        io.stdout.write(`${STOPPED_SINCE}\n`);
        out = { stdout: io.stdout, stderr: { write: (s: string) => (seen.said.push(s), io.stderr.write(s)) } };
      }
    }
    if (parsed.keepState && stands(plan.codeDir)) {
      const root = path.win32.dirname(plan.stateDir);
      // As in the install: settings in a directory of another account's making are not followed.
      const ours = posix
        ? stateOwnerSound(plan.stateDir, flags.accountUid, ownerCheck(posixRoot))
        : platform === "win32" && ourMarker(markerFile) && windowsRootSound(root, plan.stateDir, readSddlBatch(exec, [root]), exec);
      const at = (...names: string[]): string => (platform === "win32" ? path.win32 : path.posix).join(plan.stateDir, ...names);
      const settings = {
        envPath: at("verax.env"),
        stateDir: plan.stateDir,
        policyFile: at("policy.json"),
        codeRoot: plan.codeDir,
        localJwksFile: at("local-issuer", "jwks.json"),
        tokenFile: plan.tokenPath,
      };
      const problem =
        foreignFileRefusal(plan.codeDir, platform) ??
        (ours ? keptSettingsRefusal(settings) : null) ??
        (ours ? outsideRefusal(plan.stateDir, platform) : null);
      if (problem) {
        out.stderr.write(`${problem}; nothing was removed\n`);
        return EX_CONFIG;
      }
    }
    return executeUninstall(platform, plan, exec, out, {
      keepState: parsed.keepState,
      removeWinAccount: (quiet?.answer.account === "ours" || flags.createdAccount) && !parsed.keepState,
      removeDarwinUser: flags.createdUser && !parsed.keepState,
      removeDarwinGroup: flags.createdGroup && !parsed.keepState,
      removeLinuxUser: flags.createdUser && !parsed.keepState,
      removeLinuxGroup: flags.createdGroup && !parsed.keepState,
      accountUid: flags.accountUid,
      accountGid: flags.accountGid,
      accountSid: flags.accountSid,
      serviceFile: flags.serviceFile,
      parentModuleDirs: flags.parentModuleDirs,
      posixRoot,
      marker,
      markerFile,
      keptMarker,
      unit,
      seen: installSeen([markerFile, keptMarker], plan, unit),
      takeState: hooks.takeState,
      ...(quiet ? { quiet } : {}),
    });
  }
}

/** What a Windows uninstall refuses without a look into the state. */
function earlyUninstallRefusal(plan: Extract<InstallPlan, { ok: true }>, marker: InstallMarker | null, keepState: boolean): string | null {
  if (keepState && stands(plan.codeDir)) {
    const theirs = foreignFileRefusal(plan.codeDir, "win32");
    if (theirs) return theirs;
  }
  const inside = (keepState && marker !== null) || codeSeen(plan.codeDir);
  const code = windowsRemovalRefusal(plan.codeDir, inside);
  if (code !== null) return code;
  const tokenDir = plan.tokenPath.includes(`${path.win32.sep}agent-token${path.win32.sep}`) ? path.win32.dirname(plan.tokenPath) : null;
  return tokenDir === null ? null : windowsRemovalRefusal(tokenDir, false);
}

function hashUnder(dir: string, rel: string): string | null {
  const full = path.join(dir, ...rel.split("/"));
  try {
    return hashFile(full);
  } catch {
    return null;
  }
}

export function liveInstalledChecks(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  exec: ToolExec = defaultExec,
  machine?: WindowsMachineRoots,
  machineReadError?: string,
): BoundaryCheck[] {
  let codeDir: string;
  let stateDir: string;
  try {
    if (platform === "win32" && machineReadError) throw new SystemToolError(machineReadError);
    const roots = platform === "win32" ? (machine ?? readWindowsMachineRoots(exec)) : undefined;
    codeDir = codeDirFor(platform, env, undefined, roots);
    stateDir = stateDirFor(platform, env, undefined, roots);
  } catch (err) {
    if (err instanceof SystemToolError) {
      return [{ id: "install-root", level: "fail", detail: err.message.trim() }];
    }
    throw err;
  }
  if (!existsSync(codeDir)) return [];
  // It runs for anybody: what this account may not read is not known, and no reason to end.
  const known = <T>(ask: () => T): T | undefined => {
    try {
      return ask();
    } catch {
      return undefined;
    }
  };
  let manifest: string | null = null;
  try {
    manifest = readFileSync(path.join(codeDir, "MANIFEST.sha256"), "utf8");
  } catch {
    manifest = null;
  }
  if (platform === "win32") {
    const rootDir = path.win32.dirname(stateDir);
    const unlisted: BoundaryCheck[] = [];
    const rows = ([["state", stateDir], ["code", codeDir]] as const).flatMap(([kind, dir]) =>
      serviceAclFiles(dir, kind, (err) => {
        unlisted.push({
          id: kind === "code" ? "install-code-acl" : "install-acl",
          level: "fail",
          detail: `not every file under ${dir} could be listed, and the rights of the others were not looked at: ${err instanceof Error ? err.message : String(err)}`,
        });
      })
        // One that could not be looked at stays in: its rights are asked for.
        .filter((file) => known(() => stands(file)) !== false)
        .map((file) => ({ path: file, kind })),
    );
    const readBack = readSddlBatch(exec, [stateDir, codeDir, rootDir, ...rows.map((file) => file.path)]);
    const textOf = (file: string): string => sddlOrMiss(readBack, file).text;
    const fileAcls = rows.map((file) => ({ path: file.path, kind: file.kind, text: textOf(file.path) }));
    const task = exec(toolArgv("schtasks", ["/Query", "/TN", TASK_NAME], "win32"));
    const ownerOf = (dir: string): string => sddlOwner(textOf(dir)) ?? "";
    const acl = { stdout: textOf(stateDir), stderr: "" };
    const codeAcl = { stdout: textOf(codeDir), stderr: "" };
    const rootAcl = { stdout: textOf(rootDir), stderr: "" };
    const marker = path.win32.join(rootDir, "install.json");
    // The SID the install recorded, so a replaced account with the same name is not trusted.
    const recordedSid = known(() => markerFlags(marker))?.accountSid;
    const liveSid = windowsServiceSid(exec);
    const svcSid = recordedSid ?? liveSid;
    const accountChecks: BoundaryCheck[] =
      recordedSid !== undefined && liveSid !== recordedSid
        ? [{ id: "install-account", level: "fail", detail: `${VERAX_SVC} is ${liveSid ?? "missing or could not be read"}; the install recorded ${recordedSid}` }]
        : [];
    return [...accountChecks, ...unlisted, ...installedBoundaryChecks({
      codeDir,
      stateDir,
      manifest,
      hashOf: (rel) => hashUnder(codeDir, rel),
      aclText: `${acl.stdout ?? ""}\n${acl.stderr ?? ""}`,
      codeAclText: `${codeAcl.stdout ?? ""}\n${codeAcl.stderr ?? ""}`,
      fileAcls,
      ...(svcSid ? { svcSid } : {}),
      winOwners: { state: ownerOf(stateDir), code: ownerOf(codeDir) },
      rootDir,
      rootAclText: `${rootAcl.stdout ?? ""}\n${rootAcl.stderr ?? ""}`,
      markerPresent: known(() => ourMarker(marker)) === true,
      installSource: known(() => markerSource(marker)),
      autostart: task.status === 0,
    })];
  }
  const unseen = (mode: number | undefined, owner: string | undefined): BoundaryCheck[] =>
    mode === undefined && owner === undefined ? [{ id: "install-mode", level: "fail", detail: `the mode and the owner of ${stateDir} could not be read` }] : [];
  if (platform === "darwin") {
    const statName = (flag: string, dir: string): string => (exec(toolArgv("stat", ["-f", flag, dir], "darwin")).stdout ?? "").trim();
    const statMode = (dir: string): number | undefined => {
      const bits = Number.parseInt(statName("%Lp", dir), 8);
      return Number.isNaN(bits) ? undefined : bits;
    };
    const loaded = exec(toolArgv("launchctl", ["print", `system/${DARWIN_LABEL}`], "darwin"));
    const mode = statMode(stateDir);
    const owner = statName("%Su", stateDir) || undefined;
    return [...unseen(mode, owner), ...installedBoundaryChecks({
      codeDir,
      stateDir,
      manifest,
      hashOf: (rel) => hashUnder(codeDir, rel),
      mode,
      owner,
      ownerGroup: statName("%Sg", stateDir) || undefined,
      codeOwner: statName("%Su", codeDir) || undefined,
      codeMode: statMode(codeDir),
      installSource: known(() => markerSource(DARWIN_MARKER)),
      autostart: loaded.status === 0 && existsSync(DARWIN_PLIST),
    })];
  }
  let mode: number | undefined;
  try {
    mode = statSync(stateDir).mode;
  } catch {
    mode = undefined;
  }
  const owner = (exec(toolArgv("stat", ["-c", "%U", stateDir], "linux")).stdout ?? "").trim() || undefined;
  const enabled = exec(toolArgv("systemctl", ["is-enabled", "verax"], "linux"));
  const codeStat = exec(toolArgv("stat", ["-c", "%U|%a|%n", codeDir], "linux"));
  const codeParsed = (codeStat.status ?? 1) === 0 ? linuxStatOwnerMode(codeStat.stdout ?? "") : null;
  return [...unseen(mode, owner), ...installedBoundaryChecks({
    codeDir,
    stateDir,
    manifest,
    hashOf: (rel) => hashUnder(codeDir, rel),
    mode,
    owner,
    codeOwner: codeParsed?.owner ?? "unreadable",
    ...(codeParsed ? { codeMode: codeParsed.mode } : {}),
    installSource: known(() => markerSource(path.posix.join(codeDir, "install.json"))),
    autostart: enabled.status === 0 || existsSync("/etc/systemd/system/verax.service"),
  })];
}

export function doctorStateTarget(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform = process.platform,
  machine?: WindowsMachineRoots,
  exec: ToolExec = defaultExec,
  machineReadError?: string,
): string | null {
  const named = env.VERAX_STATE_DIR?.trim() ?? "";
  if (named !== "") return named;
  try {
    if (platform === "win32" && machineReadError) return null;
    const roots = platform === "win32" ? (machine ?? readWindowsMachineRoots(exec)) : undefined;
    const installed = stateDirFor(platform, env, undefined, roots);
    return directoryAccess(installed) === "missing" ? null : installed;
  } catch (err) {
    if (err instanceof SystemToolError) return null;
    throw err;
  }
}
