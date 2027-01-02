/** Windows under a temporary root: accounts, the scheduler, access lists and the health answer are stand-ins, the files are real. */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { type ExecResult, type InstallHooks, runInstall, runUninstall, windowsPowerShellArgv } from "../packages/body/src/install.ts";
import { shareIpv6Loopback } from "../packages/body/src/loopback.ts";
import { PANEL_IDENTITY_FILE, panelIdentityBytes } from "../packages/body/src/panel-identity.ts";
import { accountEnableBody, accountOffBody, accountOffNewBody, stopQuestionBody, stopRecordRemoveBody, stopRecordWriteBody } from "../packages/body/src/windows-service-stop.ts";
import { type Asked, copyTree, fileSteps } from "./file-steps.ts";
import { heldLock, namesUnder, type Run, stageRegistryInstall } from "./install-machine.ts";
import { callMatcher, type Known } from "./install-windows-calls.ts";
import { answered, type Note, outside, rootOf, runRecord, toolNotes, unlistedError, within } from "./install-windows-notes.ts";
import { type Answer, type Entry, type Hives, type Key, type Keys, type Power, type Registry, type Why, windowsPower } from "./install-windows-power.ts";
import { type Safe, type SafeShot, windowsSafe } from "./install-windows-safe.ts";
import { freePort, V4 } from "./loopback-ports.ts";
import { serviceState, type Task } from "./service-state.ts";

const winEnv = {
  ProgramFiles: "C:\\Program Files",
  ProgramData: "C:\\ProgramData",
  USERPROFILE: "C:\\Users\\operator",
  USERNAME: "operator",
  USERDOMAIN: "DESKTOP",
};

const winOpts = {
  execPath: "C:\\Program Files\\nodejs\\node.exe",
  bodyVersion: "0.14.0",
  npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
};

function winServiceAcl(dir: string, svc: string, marker: "F" | "R" = "F"): string {
  const base = dir.replace(/[\\/]+$/, "");
  const codeFile = /[/\\]node_modules[/\\]@verax-ai[/\\]body[/\\]/i.test(base);
  const code = codeFile || /[/\\]Verax$/i.test(base);
  const record = /install\.json$/i.test(base);
  const state = /[/\\]state([/\\]|$)/i.test(base) || record;
  if (!code && !state) return "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)";
  const rights = code ? "0x1200a9" : record && marker === "R" ? "FR" : "FA";
  const flags = codeFile || record ? "ID" : "OICI";
  return `O:BAG:SYD:PAI(A;${flags};${rights};;;${svc})(A;${flags};FA;;;BA)(A;${flags};FA;;;SY)`;
}

const ok = (stdout = ""): ExecResult => ({ status: 0, stdout, stderr: "" });
const no = (stderr: string, status = 1): ExecResult => ({ status, stdout: "", stderr });

/** The names that .NET gives the kinds of registry values. */
const NET_KINDS: Record<string, string> = {
  string: "String",
  dword: "DWord",
  qword: "QWord",
  binary: "Binary",
  expand: "ExpandString",
  expandstring: "ExpandString",
  multistring: "MultiString",
  none: "None",
};

const registryError = (why: Why): { error: string } => ({
  error: why === "denied" ? "Requested registry access is not allowed." : "The registry key could not be read.",
});

/** What the script `stop-question` says of K. */
function stopRecordOf(key: Key): unknown {
  const values: Record<string, { kind: string; data: string | number | null } | null> = {};
  const all = key.values ?? {};
  for (const name of ["Format", "Sid", "PasswordLastSet", "Complete"]) {
    const there = Object.keys(all).find((one) => one.toLowerCase() === name.toLowerCase());
    if (there === undefined) {
      values[name] = null;
      continue;
    }
    const { kind, data } = all[there] ?? {};
    const named = (kind !== undefined && Object.hasOwn(NET_KINDS, kind.toLowerCase()) ? NET_KINDS[kind.toLowerCase()] : undefined) ?? "Unknown";
    if (named === "String") {
      if (typeof data !== "string") return registryError("failed");
      values[name] = { kind: named, data };
    } else if (named === "DWord") {
      if (typeof data !== "number" || !Number.isInteger(data)) return registryError("failed");
      // .NET gives a DWord as a signed Int32.
      values[name] = { kind: named, data: data | 0 };
    } else values[name] = { kind: named, data: null };
  }
  return { owner: key.owner, accessList: key.accessList, values };
}

/** The operations of the scripts of step one and of the enabling, in their order. `look` gives something back. */
const OPERATIONS = {
  "stop-record-remove": [
    ["look-K", "look"],
    ["remove-Complete", "change"],
    ["remove-V", "change"],
    ["remove-K", "change"],
    ["look-K-gone", "look"],
    ["flush", "change"],
  ],
  "account-off": [
    ["disable", "change"],
    ["read-back", "look"],
    ["set-password", "change"],
  ],
  "account-off-new": [
    ["create", "change"],
    ["leave-group", "change"],
    ["read-back", "look"],
  ],
  "stop-record-write": [
    ["read-account", "look"],
    ["look-K-absent", "look"],
    ["make-K", "change"],
    ["make-V", "change"],
    ["look-K", "look"],
    ["look-V", "look"],
    ["write-Format", "change"],
    ["write-Sid", "change"],
    ["write-PasswordLastSet", "change"],
    ["write-Complete", "change"],
    ["flush", "change"],
  ],
  "account-enable": [
    ["enable", "change"],
    ["read-back", "look"],
  ],
} as const;

export type StopScript = keyof typeof OPERATIONS;
export type Operation = { script: StopScript; operation: string };
export type StopAt = { script: StopScript; operation: string; nth?: number; how: "before" | "after" | "says well" };

/** What a script of PowerShell gives under the wrapper when it fails. */
const scriptError = (message: string): ExecResult => no(`verax-ps-error: ${message}\r\n${message}\r\n${message}\r\n`);

class Failed extends Error {}
const fail = (message: string): never => {
  throw new Failed(message);
};
const registryFailed = (why: Why): never => fail(why === "denied" ? "Requested registry access is not allowed." : "The registry key could not be changed.");
const changed = (answer: Answer<unknown>): void => {
  if (!answer.ok) registryFailed(answer.why);
};
/** A removal of what is not there goes on. */
const removed = (answer: Answer): void => {
  if (!answer.ok && answer.why !== "missing") registryFailed(answer.why);
};
const keyThere = (answer: Answer<{ key: Key }>): boolean => {
  if (answer.ok) return true;
  if (answer.why === "missing") return false;
  return fail(registryError(answer.why).error);
};
const accountDone = (said: ExecResult): void => {
  if (said.status !== 0) fail((said.stderr ?? "").trim());
};

const STOP_SECURITY = { owner: "S-1-5-32-544", accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)" };

export const UNKNOWN_CALL = "the simulated Windows does not know this call";

/** A call that the machine did not know. What came on stdin is not kept. */
export type UnknownCall = { tool: string; words: string[] };

const told = (calls: readonly UnknownCall[]): string =>
  `${UNKNOWN_CALL}:\n${calls.map(({ tool, words }) => JSON.stringify([tool, ...words])).join("\n")}`;

export type Account = {
  exists: boolean;
  sid: string;
  given: number;
  enabled: boolean;
  description: string;
  /** The number of the password that was set last; 0 is none that the machine knows. Stands in for a time of Windows. */
  passwordLastSet: number;
};

export type Accounts = {
  create: (made: { password: string; disabled: boolean; description: string }) => ExecResult;
  set: (change: { password?: string; description?: string }) => ExecResult;
  enable: () => ExecResult;
  disable: () => ExecResult;
  remove: () => ExecResult;
};

export type Ran = { code: number; out: string; err: string; asked: string[]; run: number; version?: string; writes?: ["stdout" | "stderr", string][] };

/** The product that a run of this machine is given: 0.14.1 of the tree, or 0.14.0 from `VERAX_BASE`. */
export type Product = {
  version: string;
  runInstall: (argv: readonly string[], hooks?: InstallHooks) => Promise<number>;
  runUninstall: (argv: readonly string[], hooks?: InstallHooks) => Promise<number>;
  operator: string;
  install: string;
};

export const TREE_PRODUCT: Product = {
  version: "0.14.1",
  runInstall,
  runUninstall,
  operator: join(import.meta.dirname, "..", "packages", "body", "src", "operator-cli.ts"),
  install: join(import.meta.dirname, "..", "packages", "body", "src", "install.ts"),
};

const LOCK_NAME = "verax-command-6f0c1be2a94d7358.lock";

/** What `windowsMachine` needs of a machine beside what it shows. */
const inside = new WeakMap<Fake, { living: () => boolean; picture: (at: string) => Shot }>();

export const SWITCHED_OFF = "the computer was switched off";

/** The error of a run that was cut, with what the installer had written at that call. */
export type SwitchedOff = Error & { out: string; err: string; run: number };

/** The one program that lives. `ofEntry`: whether it is that of the present entry of the task. */
export type Program = { ofEntry: boolean; sid: string | null; settings: string };

export type CutAt = { call: number; event: (power: Power) => unknown; after?: boolean };

export type Extra = {
  portFree?: (port: number, on?: { v4: boolean; v6: boolean }) => Promise<boolean>;
  /** "product": the installer is given no time, and waits as long as the product does. */
  healthTimeoutMs?: number | "product";
  terminal?: boolean;
  /** What the installed CLI answers to `operator enroll`. */
  enroll?: ExecResult;
  /** Whether this call of a tool fails, or what it gives back. */
  fails?: (command: string, argv: string[], stdin?: string) => boolean | ExecResult;
  /** The computer is switched off at this call of a tool of the run. */
  cutAt?: CutAt;
  /** Called right before each call of a tool of the run and right after its answer. */
  seen?: (n: number, when: "before" | "after", argv?: readonly string[]) => void;
  /** Called with each write of stdout. It may throw, as a stream can. */
  stdoutWrite?: (text: string) => void;
  /** Called with each write of stderr. It may throw, as a stream can. */
  stderrWrite?: (text: string) => void;
  /** Put over the environment of this run. Another administrator is a different `USERPROFILE`. */
  env?: NodeJS.ProcessEnv;
  /** The product of this run. Absent: 0.14.1 of the tree. */
  product?: Product;
  elevated?: () => boolean;
  /** `"product"`: the look of the product itself, not the fixed answer of today. */
  codeProbe?: ((dir: string) => boolean) | "product";
  execPathProbe?: (file: string) => boolean;
  execArgv?: readonly string[];
  layout?: InstallHooks["layout"] | "product";
  /** `"product"`: the directories of the machine, asked for with `readWindowsMachineRoots`. */
  machineRoots?: "hook" | "product";
};

export type Fake = {
  root: string;
  /** What a tool of this machine does when nothing refuses it. */
  does: (argv: string[], stdin?: string) => ExecResult;
  data: string;
  files: string;
  state: string;
  codeDir: string;
  tokenDir: string;
  port: number;
  panelPort: number;
  /** Whether verax-svc is there, whose it is, and how many of that name there were. */
  account: Account;
  /** What is done to the account. */
  accounts: Accounts;
  /** Locks the account that is there. */
  lockOut: () => void;
  /** Takes the lock away. */
  unlock: () => void;
  /** What the installers of this machine did with files and tools, in the order in which the calls began. */
  notes: Note[];
  /** Every call that the machine did not know. */
  unknown: UnknownCall[];
  /** How often `typedAgain` typed a command once more. */
  repeated: number;
  /** Whether the root is closed to everybody but an administrator. */
  rootAcl: { closed: boolean };
  /** The task of the service, as the scheduler has it. `runs`: the program of the present entry lives. */
  task: Task;
  /** The keys K and V of the registry. */
  registry: Registry;
  /** What is on the disk, and the events that start the computer again. */
  power: Power;
  /** The operations of the scripts of step one and of the enabling that were done, in order. */
  operations: Operation[];
  /** Orders one stop at an operation of such a script. One that is not used up fails `close`. */
  stopAt: (order: StopAt) => void;
  /** A copy of the program that lives, or null. */
  program: () => Program | null;
  /** Whether elevated work is safe, from what has happened to the machine. */
  safe: () => Safe;
  /** A child of the living program that stays behind. */
  stays: () => void;
  /** The SID of the program that stays behind, or null. */
  staying: () => string | null;
  /** The machine as it is now. Its files are copied to a directory of their own. */
  picture: () => Shot;
  /** Puts the machine of a picture back. */
  putBack: (picture: Shot) => Promise<void>;
  /** The service and its task are gone, as when this run took them back. */
  stop: () => void;
  /** The scheduler runs the service again. */
  start: () => void;
  /** The service with these settings, and those that the one which runs was started with. */
  serve: (settings: string) => void;
  serves: () => string | undefined;
  /** Asked for each look of the installer at a file, and for each file that it writes. */
  watch: (asked: Asked | null) => void;
  close: () => Promise<void>;
  run: (argv: string[], extra?: Extra) => Promise<Ran>;
};

/** A picture of the machine. One without `hives` has an empty registry and nothing open. One without `q` leaves `q` as it was. */
export type Shot = SafeShot & {
  step: string;
  at: string;
  account: Fake["account"];
  task: Fake["task"];
  closed: boolean;
  /** Whether the account can write or only read install.json. Without it: write. */
  recordRight?: "F" | "R";
  registry?: Keys;
  hives?: Hives;
  program?: Program | null;
  /** Whether a test had set `task.runs` by hand. */
  runsByHand?: boolean;
  /** The SID of the account that is locked. Without it none is. */
  locked?: string | null;
  /** The passwords of the account and of the task, in the order in which they were written. */
  passwords?: string[];
  operations?: Operation[];
};

/** The machine as it is before each call of a tool, which is what an install leaves that is stopped there. */
export async function stops(on: Fake, argv: string[]): Promise<Shot[]> {
  const shots: Shot[] = [];
  const good = await on.run(argv, {
    fails: (command) => {
      shots.push({ ...on.picture(), step: command });
      return false;
    },
  });
  assert.equal(good.code, 0, good.err);
  return shots;
}

export async function back(on: Fake, shot: Shot): Promise<void> {
  await on.putBack(shot);
}

/** Windows removes a directory in its own time: its name is free a moment after the call. */
export async function free(dir: string): Promise<void> {
  for (let n = 0; n < 100; n += 1) {
    try {
      lstatSync(dir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

/** A scanner can put its copy of a removed file back a moment after. Nobody types the command that fast. */
export async function typedAgain(on: Fake, argv: string[], extra?: Extra): Promise<Ran & { first: Ran; repeats: number }> {
  const first = await on.run(argv, extra);
  let said = first;
  let repeats = 0;
  while (repeats < 5 && /EPERM|EBUSY|\.tmp\b/i.test(said.err)) {
    repeats += 1;
    on.repeated += 1;
    console.log(`typedAgain: ${argv.join(" ")} is typed once more (${repeats} of 5)`);
    await new Promise((resolve) => setTimeout(resolve, 500));
    said = await on.run(argv, extra);
  }
  return { ...said, first, repeats };
}

/** The last line of a first half, as these words make it. */
export function expectedRunLine(argv: readonly string[]): string {
  const words = argv.map((word, i) => {
    const one = i > 0 && argv[i - 1] === "--from-tarballs" ? resolve(word) : word;
    return /^(?:--?[A-Za-z][\w-]*|[\w/][\w./:\\-]*)$/.test(one) ? one : `'${one.replace(/['\u2018-\u201b]/g, "$&$&")}'`;
  });
  return `Run: & "$env:ProgramFiles\\verax-cli\\verax.cmd" ${words.join(" ")}`;
}

type WindowsMachine = { run: (...argv: string[]) => Promise<Run>; ok: (...argv: string[]) => Promise<Run>; typed: (...argv: string[]) => Promise<Run> };
type PosixMachine = { run: (...argv: string[]) => Promise<Run>; ok: (...argv: string[]) => Promise<Run>; typed: (...argv: string[]) => Promise<Run> };
const machines = new WeakMap<object, Fake>();

/** `extra` for the first run, `second` for the one after the restart. `as`: the form of the call that it stands for. */
export type UninstallExtra = Extra & {
  second?: Extra;
  as?: "run" | "ok" | "typed" | "typedAgain";
  /** Told of the first run before the restart. False: no restart and no second run. */
  restarting?: (first: Run) => boolean;
};

/**
 * An uninstall as a person does it: on 3010 the computer is restarted and the same words are run again. The second run
 * comes back with the first in it. Any other code comes back as it is.
 */
export async function installed(on: Fake, argv: string[], extra?: UninstallExtra): Promise<Ran & { first?: Ran; repeats?: number }>;
export async function installed(on: WindowsMachine | PosixMachine, argv: string[], extra?: UninstallExtra): Promise<Run & { first?: Run }>;
export async function installed(on: Fake | WindowsMachine | PosixMachine, argv: string[], extra: UninstallExtra = {}): Promise<Run & { first?: Run }> {
  return uninstalled(on as Fake, argv, extra);
}

export async function uninstalled(on: Fake, argv: string[], extra?: UninstallExtra): Promise<Ran & { first?: Ran; repeats?: number }>;
export async function uninstalled(on: WindowsMachine | PosixMachine, argv: string[], extra?: UninstallExtra): Promise<Run & { first?: Run }>;
export async function uninstalled(on: Fake | WindowsMachine | PosixMachine, argv: string[], extra: UninstallExtra = {}): Promise<Run & { first?: Run }> {
  const { second, as = "run", restarting, ...first } = extra;
  const fake = "power" in on ? on : machines.get(on);
  const once = (more: Extra | undefined): Promise<Run> => {
    if ("power" in on) return as === "typedAgain" || as === "typed" || as === "ok" ? typedAgain(on, argv, more) : on.run(argv, more);
    const machine = on as WindowsMachine | PosixMachine;
    if (as === "run") return machine.run(...argv);
    return machine.typed(...argv);
  };
  if (fake === undefined) return as === "ok" ? (on as PosixMachine).ok(...argv) : once(first);
  const before = await once(Object.keys(first).length > 0 ? first : undefined);
  let said: Run & { first?: Run } = before;
  if (before.code === 3010 && (restarting?.(before) ?? true)) {
    assert.ok(before.err.endsWith("\n"), before.err);
    assert.equal(before.err.slice(0, -1).split("\n").at(-1), expectedRunLine(argv), before.err);
    fake.power.restart();
    said = { ...(await once(second)), first: before };
  }
  if (as === "ok") assert.equal(said.code, 0, `${argv.join(" ")}: ${said.err}`);
  return said;
}

/** The run and the call within it that a call counted through both runs of an uninstall is. */
export function cutOf(call: number, firstCalls: number): { run: 0 | 1; call: number } {
  return call < firstCalls ? { run: 0, call } : { run: 1, call: call - firstCalls };
}

/** `extra` of `uninstalled` with a cut at a call counted through both runs. */
export function cutThrough(call: number, firstCalls: number, cut: Omit<CutAt, "call">): UninstallExtra {
  const at = cutOf(call, firstCalls);
  const cutAt = { ...cut, call: at.call };
  return at.run === 0 ? { cutAt } : { second: { cutAt } };
}

export async function windowsInstall(opts: { panel?: boolean; answerIdentity?: boolean; answersHealth?: () => boolean; readyAfterMs?: { health?: number; panel?: number }; product?: Product } = {}): Promise<Fake> {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-install-panel-")));
  const data = join(root, "data");
  const files = join(root, "files");
  const home = join(root, "home");
  mkdirSync(home, { recursive: true });
  // Every Windows has a Program Files directory.
  mkdirSync(files, { recursive: true });
  const steps = fileSteps(root.replaceAll("\\", "/"));
  /** What is not of the installer: neither asked for nor noted. */
  const mine = <A extends unknown[], R>(call: (...args: A) => R): ((...args: A) => R) => outside(steps.mine(call));
  const watch = (asked: Asked | null): void => {
    if (asked === null) return steps.watch(null);
    const { look, write, change, synced } = asked;
    steps.watch({
      ...asked,
      ...(look ? { look: outside(look) } : {}),
      ...(write ? { write: outside(write) } : {}),
      ...(change ? { change: outside(change) } : {}),
      ...(synced ? { synced: outside(synced) } : {}),
    });
  };
  const notes: Note[] = [];
  const notesRoot = rootOf(root);
  let runsMade = 0;
  const answersHealth = outside((): boolean | undefined => opts.answersHealth?.());
  const state = join(data, "Verax", "state");
  const codeDir = join(files, "Verax");
  const tokenDir = join(data, "Verax", "agent-token", "S-1-5-21-1");
  const port = await freePort();
  const panelPort = await freePort(port);
  // Not the number of the person who types the command.
  const account: Account = { exists: false, sid: "S-1-5-21-5", given: 0, enabled: false, description: "", passwordLastSet: 0 };
  /** The SID of the account that is locked. Restart, fast startup and a cut leave it as it is (assumptions). */
  let locked: string | null = null;
  /** Every password that was written, in order. It only grows, and is shown nowhere. */
  const passwords: string[] = [];
  const write = (password: string): number => passwords.push(password);
  const passwordAt = (n: number | undefined): string | undefined => (n !== undefined && Number.isInteger(n) && n > 0 ? passwords[n - 1] : undefined);
  const samePassword = (a: number | undefined, b: number | undefined): boolean => {
    const one = passwordAt(a);
    return one !== undefined && one === passwordAt(b);
  };
  const compare = (): void => power.compare();
  const plainAccounts: Accounts = {
    create: ({ password, disabled, description }) => {
      if (account.exists) return no("New-LocalUser : User verax-svc already exists.\n");
      // Windows gives no number twice.
      account.sid = `S-1-5-21-${(account.given += 1) + 4}`;
      account.exists = true;
      account.enabled = !disabled;
      account.description = description;
      account.passwordLastSet = write(password);
      return ok();
    },
    set: ({ password, description }) => {
      if (!account.exists) return no("Set-LocalUser : User verax-svc was not found.\n");
      if (password !== undefined) account.passwordLastSet = write(password);
      // The password is written before the description (not measured).
      compare();
      if (description !== undefined) account.description = description;
      return ok();
    },
    enable: () => {
      if (!account.exists) return no("Enable-LocalUser : User verax-svc was not found.\n");
      account.enabled = true;
      return ok();
    },
    disable: () => {
      if (!account.exists) return no("Disable-LocalUser : User verax-svc was not found.\n");
      account.enabled = false;
      return ok();
    },
    remove: () => {
      if (!account.exists) return no("not found\n", 2);
      Object.assign(account, { exists: false, enabled: false, description: "", passwordLastSet: 0 });
      locked = null;
      return ok();
    },
  };
  const unknown: UnknownCall[] = [];
  const matcher = callMatcher(root);
  // As C:\\ProgramData gives it to a new directory: anybody can put a file in.
  const OPEN = "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)";
  const rootAcl = { closed: false };
  let markerGrant: "F" | "R" = "F";
  const task = { enabled: true } as Task;
  let there = false;
  let runs = false;
  let runsByHand = false;
  let program: Program | null = null;
  const writeRuns = (now: boolean): void => {
    runs = now;
    runsByHand = false;
  };
  const detach = (): void => {
    if (program?.ofEntry) program.ofEntry = false;
    writeRuns(false);
  };
  Object.defineProperties(task, {
    there: {
      enumerable: true,
      configurable: true,
      get: () => there,
      set: (now: boolean) => {
        there = now;
        if (!now && program?.ofEntry) detach();
      },
    },
    runs: {
      enumerable: true,
      configurable: true,
      get: () => runs,
      set: (now: boolean) => {
        runs = now;
        runsByHand = true;
      },
    },
  });
  const putEntry = (entry: Entry): void => {
    there = entry.there;
    task.enabled = entry.enabled;
    delete task.sid;
    delete task.password;
    if (entry.sid !== undefined) task.sid = entry.sid;
    if (entry.password !== undefined) task.password = entry.password;
  };
  let health: ReturnType<typeof createServer> | undefined;
  let panel: ReturnType<typeof createServer> | undefined;
  const stop = (): void => {
    health?.close();
    health?.closeAllConnections();
    panel?.close();
    panel?.closeAllConnections();
    health = undefined;
    panel = undefined;
    program = null;
    writeRuns(false);
  };
  const safe = windowsSafe({ account, task, state, mine });
  const sidOfProgram = (): string | null => (there && task.sid !== undefined ? task.sid : account.exists ? account.sid : null);
  const begin = (env: string, ofEntry: boolean, sid: string | null = sidOfProgram()): void => {
    stop();
    program = { ofEntry, sid, settings: env };
    safe.began(sid);
    const born = Date.now();
    const early = (ms: number | undefined): boolean => ms !== undefined && Date.now() - born < ms;
    writeRuns(ofEntry);
    health = createServer(mine((req, res) => {
      if (early(opts.readyAfterMs?.health) || req.url !== "/healthz" || answersHealth() === false) {
        res.writeHead(404);
        res.end();
        return;
      }
      const nonceFile = join(state, "install-health-nonce");
      const nonce = existsSync(nonceFile) ? readFileSync(nonceFile, "utf8").trim() : "";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, nonce }));
    }));
    health.listen(port, V4);
    if (opts.panel === false) return;
    const named = /VERAX_OPERATOR_PANEL_PORT=([0-9]+)/.exec(env);
    if (!named) return;
    const listenPort = Number(named[1]);
    const keyFile = join(state, PANEL_IDENTITY_FILE);
    panel = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (early(opts.readyAfterMs?.panel) || opts.answerIdentity === false || req.url !== "/api/identity") {
        res.writeHead(404);
        res.end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", mine(() => {
        try {
          const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
          const key = createPrivateKey(readFileSync(keyFile, "utf8"));
          const origin = `http://localhost:${listenPort}`;
          const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), key).toString("base64url");
          res.writeHead(200, { "content-type": "application/json", connection: "close" });
          res.end(JSON.stringify({ signature }));
        } catch {
          res.writeHead(500);
          res.end();
        }
      }));
    });
    // Both loopbacks, as the product's listener.
    const v4 = panel;
    v4.listen(listenPort, V4, () => void shareIpv6Loopback(v4));
  };
  const envFile = join(state, "verax.env");
  const cliFile = join(codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js");
  const settings = (): string => (existsSync(envFile) ? readFileSync(envFile, "utf8") : "");
  const start = (): void => {
    stop();
    begin(settings(), there);
  };
  const serve = (env: string): void => begin(env, false);
  const canSignIn = (): boolean =>
    task.sid === undefined || (account.exists && account.enabled && account.sid === task.sid && task.sid !== locked && samePassword(account.passwordLastSet, task.password));
  /** A start of the scheduler never ends a program that lives. */
  const schedule = (): void => {
    if (program !== null) return;
    begin(settings(), true);
  };
  const plain = (file: string): boolean => lstatSync(file, { throwIfNoEntry: false })?.isFile() === true;
  /** The rule for starts of the events and of the repetition after `/End`. */
  const boot = mine((): void => {
    if (there && task.enabled && canSignIn() && plain(cliFile) && plain(envFile)) schedule();
  });
  const power = windowsPower({ account, task, putEntry, endProgram: stop, boot, observe: safe.observe, started: safe.started });
  const accounts: Accounts = {
    create: power.around(plainAccounts.create),
    set: power.around(plainAccounts.set),
    enable: power.around(plainAccounts.enable),
    disable: power.around(plainAccounts.disable),
    remove: power.around(plainAccounts.remove),
  };
  const scheduler = (argv2: string[]): ExecResult => {
    const state = serviceState(argv2, !there ? "gone" : task.enabled || runs ? "on" : "off");
    if (state) return state;
    if (!there) return no("ERROR: The system cannot find the file specified.\n");
    if (argv2.includes("/DISABLE")) task.enabled = false;
    if (argv2.includes("/End")) {
      if (program?.ofEntry) stop();
      else writeRuns(false);
      // The next five-minute repetition counts as come: a decision of this machine.
      if (task.enabled) boot();
    }
    if (argv2.includes("/Delete")) {
      detach();
      there = false;
      delete task.sid;
      delete task.password;
    }
    return ok();
  };
  const rootDir = join(data, "Verax");
  /** The one entry that takes this call. None is noted as unknown. */
  const owner = (argv2: string[], stdin: string | undefined, byHand: boolean): Known | null => {
    const found = matcher.find(argv2, stdin, account.sid, byHand);
    if (found.length === 1) return found[0]!;
    unknown.push({ tool: argv2[0] ?? "", words: argv2.slice(1) });
    return null;
  };
  const operations: Operation[] = [];
  let stopOrder: (Required<StopAt> & { seen: number }) | null = null;
  const stopAt = ({ script, operation, nth = 1, how }: StopAt): void => {
    if (!Object.hasOwn(OPERATIONS, script)) throw new Error(`no such script: ${String(script)}`);
    const found = OPERATIONS[script].find(([name]) => name === operation);
    if (!found) throw new Error(`${script} has no operation ${String(operation)}`);
    if (how !== "before" && how !== "after" && how !== "says well") throw new Error(`no such stop: ${String(how)}`);
    if (how === "says well" && found[1] !== "change") throw new Error(`${script} ${operation} gives something back and cannot only say well`);
    if (!Number.isInteger(nth) || nth < 1) throw new Error(`nth is no whole number from 1: ${String(nth)}`);
    if (stopOrder !== null) throw new Error("another stop is ordered already");
    stopOrder = { script, operation, nth, how, seen: 0 };
  };
  /** Does the operations of a script one by one, until the first that fails. */
  const script = (name: StopScript, acts: Record<string, () => void>, output: () => string = () => ""): ExecResult => {
    try {
      for (const [operation] of OPERATIONS[name]) {
        compare();
        let how: StopAt["how"] | null = null;
        if (stopOrder !== null && stopOrder.script === name && stopOrder.operation === operation) {
          stopOrder.seen += 1;
          if (stopOrder.seen === stopOrder.nth) {
            how = stopOrder.how;
            stopOrder = null;
          }
        }
        if (how === "before") return scriptError(`stopped before ${operation}`);
        if (how === "says well") continue;
        acts[operation]!();
        operations.push({ script: name, operation });
        compare();
        if (how === "after") return scriptError(`stopped after ${operation}`);
      }
      return ok(output());
    } catch (err) {
      if (err instanceof Failed) return scriptError(err.message);
      throw err;
    }
  };
  const registryNow = (): Registry => on.registry;
  const accountsNow = (): Accounts => on.accounts;
  const readAccount = (): Account => {
    if (!account.exists) fail("The account is not there.");
    return { ...account };
  };
  const sidLine = (sid: string): string => `VERAX_STOP_SID:${sid}\r\n`;
  /** What the tools of this machine do for a call that they know. */
  const entry = ({ call, values, password = "", paths = [] }: Known, argv2: string[]): ExecResult => {
    const target = values.target ?? "";
    if (call.tool.endsWith("\\icacls.exe") && target === rootDir) {
      if (argv2.includes("/inheritance:r")) rootAcl.closed = true;
      if (argv2.includes("/reset")) rootAcl.closed = false;
    }
    if (call.name === "grant-install-json") markerGrant = "F";
    if (call.name === "grant-install-json-read") markerGrant = "R";
    switch (call.owner) {
      case "fixed":
        return { ...call.answer! };
      case "register":
        if (task.there) return no("HRESULT 0x800700b7,Register-ScheduledTask\n");
        if (!account.exists) return no("Get-LocalUser : User verax-svc was not found.\n");
        if (!account.enabled) return no("This user can't sign in because this account is currently disabled.\n");
        if (locked !== null && locked === account.sid) return no("The referenced account is currently locked out and may not be logged on to.\n");
        if (passwordAt(account.passwordLastSet) !== password) return no("The user name or password is incorrect.\n");
        detach();
        putEntry({ there: true, enabled: true, sid: account.sid, password: account.passwordLastSet });
        return ok();
      case "start":
        if (!task.there || !task.enabled) return no("HRESULT 0x80070002,Start-ScheduledTask\n");
        if (!canSignIn()) return ok();
        schedule();
        return ok();
      case "sddl":
        return ok(!rootAcl.closed && target === rootDir ? `${OPEN}\n` : `${winServiceAcl(target, account.sid, markerGrant)}\n`);
      case "sddlBatch": {
        const listed: Record<string, string> = {};
        for (const path of paths) listed[path] = winServiceAcl(path, account.sid, markerGrant);
        if (!rootAcl.closed && rootDir in listed) listed[rootDir] = OPEN;
        return ok(JSON.stringify(listed));
      }
      case "icaclsLook":
        return ok(winServiceAcl(target, account.sid, markerGrant));
      case "scheduler":
        return scheduler(argv2);
      case "accountCreate":
      case "accountUpdate": {
        const done = call.owner === "accountCreate" ? accounts.create({ password, disabled: false, description: "Verax body service account" }) : accounts.set({ password });
        if (done.status !== 0) return done;
        const enabled = accounts.enable();
        if (enabled.status !== 0) return enabled;
        return ok(`VERAX_SVC_SID:${account.sid}\n`);
      }
      case "accountCreateNow":
      case "accountUpdateNow": {
        const done =
          call.owner === "accountCreateNow"
            ? accounts.create({ password, disabled: true, description: "Verax body service account" })
            : accounts.set({ password, description: "Verax body service account" });
        if (done.status !== 0) return done;
        return ok(`VERAX_SVC_SID:${account.sid}\n`);
      }
      case "accountRemove":
        return accounts.remove();
      case "serviceSid":
        return account.exists ? ok(`${account.sid}\n`) : no("not found\n");
      case "serviceSidOrNone":
        return ok(`${account.exists ? account.sid : "none"}\n`);
      case "stopQuestion": {
        const user = account.exists
          ? { sid: account.sid, description: account.description, enabled: account.enabled, passwordLastSet: account.passwordLastSet === 0 ? null : String(account.passwordLastSet) }
          : null;
        const k = power.registry.look("K");
        const record = k.ok ? stopRecordOf(k.key) : k.why === "missing" ? null : registryError(k.why);
        const v = power.registry.look("V");
        const thisStart = v.ok ? true : v.why === "missing" ? false : registryError(v.why);
        const state = !there ? "missing" : task.enabled || runs ? "present" : "stopped";
        const facts = JSON.stringify({ account: user, record, thisStart, task: state });
        return ok(`VERAX_STOP_QUESTION:${Buffer.from(facts, "utf8").toString("base64")}\r\n`);
      }
      case "stopRecordRemove": {
        let was = false;
        return script("stop-record-remove", {
          "look-K": () => void (was = keyThere(registryNow().look("K"))),
          "remove-Complete": () => removed(registryNow().removeValue("K", "Complete")),
          "remove-V": () => removed(registryNow().remove("V")),
          "remove-K": () => removed(registryNow().remove("K")),
          "look-K-gone": () => {
            if (keyThere(registryNow().look("K"))) fail("The registry key of the stopped service is still there.");
          },
          flush: () => changed(registryNow().flush()),
        }, () => `${was ? "VERAX_STOP_RECORD_WAS" : "VERAX_STOP_RECORD_NONE"}\r\n`);
      }
      case "accountOff": {
        let sid = "";
        return script(
          "account-off",
          {
            disable: () => accountDone(accountsNow().disable()),
            "read-back": () => {
              const user = readAccount();
              if (user.enabled) fail("The account is not disabled.");
              sid = user.sid;
            },
            "set-password": () => accountDone(accountsNow().set({ password })),
          },
          () => sidLine(sid),
        );
      }
      case "accountOffNew": {
        let sid = "";
        return script(
          "account-off-new",
          {
            create: () => accountDone(accountsNow().create({ password, disabled: true, description: "Verax body service account" })),
            // Groups are not in this machine, and a failure here is passed over.
            "leave-group": () => undefined,
            "read-back": () => {
              const user = readAccount();
              if (user.enabled) fail("The account is not disabled.");
              sid = user.sid;
            },
          },
          () => sidLine(sid),
        );
      }
      case "stopRecordWrite": {
        let sid = "";
        let set = "";
        return script("stop-record-write", {
          "read-account": () => {
            const user = readAccount();
            if (user.enabled) fail("The account is not disabled.");
            if (user.sid !== values.anySid) fail("The account has another SID.");
            if (user.passwordLastSet === 0) fail("The account has no date of its password.");
            sid = user.sid;
            set = String(user.passwordLastSet);
          },
          "look-K-absent": () => {
            if (keyThere(registryNow().look("K"))) fail("The registry key of the stopped service is there already.");
          },
          "make-K": () => changed(registryNow().make("K", STOP_SECURITY)),
          "make-V": () => changed(registryNow().make("V", STOP_SECURITY)),
          "look-K": () => {
            if (!keyThere(registryNow().look("K"))) fail("The registry key of the stopped service was not made.");
          },
          "look-V": () => {
            if (!keyThere(registryNow().look("V"))) fail("The registry key of this start was not made.");
          },
          "write-Format": () => changed(registryNow().write("K", "Format", "dword", 1)),
          "write-Sid": () => changed(registryNow().write("K", "Sid", "string", sid)),
          "write-PasswordLastSet": () => changed(registryNow().write("K", "PasswordLastSet", "string", set)),
          "write-Complete": () => changed(registryNow().write("K", "Complete", "dword", 1)),
          flush: () => changed(registryNow().flush()),
        });
      }
      case "accountEnable":
        return script("account-enable", {
          enable: () => accountDone(accountsNow().enable()),
          "read-back": () => {
            if (!readAccount().enabled) fail("The account is not enabled.");
          },
        });
      case "profile":
        return ok(`${home}\n`);
      case "parentModulesCreate":
        return ok(matcher.parents.map((dir) => `VERAX_PARENT_MODULE_EXISTED:${dir}\n`).join(""));
      case "npmInstall":
        stageRegistryInstall(argv2, winOpts.bodyVersion);
        return ok();
      case "operatorList":
      case "operatorEnroll":
        // A test's own call of the operator changes nothing. The installer's is answered in `run`.
        return ok();
      case "machineRoot": {
        const name = argv2.includes("ProgramFilesDir") ? "ProgramFilesDir" : argv2.includes("ProgramData") ? "ProgramData" : "SystemRoot";
        const value = name === "ProgramFilesDir" ? files : name === "ProgramData" ? data : "C:\\Windows";
        return ok(`\r\nHKEY_LOCAL_MACHINE\\...\r\n    ${name}    REG_SZ    ${value}\r\n\r\n`);
      }
    }
  };
  const answer = power.around(entry);
  /** What the tools of this machine do. */
  const does = (argv2: string[], stdin?: string): ExecResult => {
    const known = owner(argv2, stdin, true);
    if (!known) throw new Error(told(unknown.slice(-1)));
    return answer(known, argv2);
  };
  let pictures = 0;
  const picture = mine((at?: string): Shot => {
    compare();
    const dir = at ?? join(root, `picture${(pictures += 1)}`);
    if (at === undefined) rmSync(dir, { recursive: true, force: true });
    for (const one of ["data", "files"]) {
      if (!existsSync(join(root, one))) continue;
      if (one === "files" && heldLock(join(files, LOCK_NAME))) {
        mkdirSync(join(dir, one), { recursive: true });
        for (const entry of readdirSync(files, { withFileTypes: true })) {
          if (entry.name === LOCK_NAME) continue;
          const from = join(files, entry.name);
          const to = join(dir, one, entry.name);
          if (entry.isSymbolicLink()) symlinkSync(readlinkSync(from), to, "junction");
          else if (entry.isDirectory()) copyTree(from, to);
          else copyFileSync(from, to);
        }
        continue;
      }
      copyTree(join(root, one), join(dir, one));
    }
    return {
      step: "",
      at: dir,
      account: { ...account },
      task: { ...task },
      closed: rootAcl.closed,
      recordRight: markerGrant,
      ...power.picture(),
      program: program && { ...program },
      runsByHand,
      locked,
      passwords: [...passwords],
      operations: operations.map((one) => ({ ...one })),
      ...safe.picture(),
    };
  });
  const putBack = async (shot: Shot): Promise<void> => {
    safe.restoring();
    stop();
    Object.assign(account, shot.account);
    locked = shot.locked ?? null;
    rootAcl.closed = shot.closed;
    markerGrant = shot.recordRight ?? "F";
    if (shot.passwords) {
      passwords.length = 0;
      passwords.push(...shot.passwords);
    }
    // The notes stay, and the next run has a number that no run had before.
    if (shot.operations) {
      operations.length = 0;
      operations.push(...shot.operations);
    }
    for (const dir of [data, files]) {
      if (dir === files && heldLock(join(files, LOCK_NAME))) {
        mine(() => {
          for (const entry of readdirSync(files, { withFileTypes: true })) {
            if (entry.name === LOCK_NAME) continue;
            rmSync(join(files, entry.name), { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
          }
        })();
        continue;
      }
      mine(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }))();
      await mine(free)(dir);
    }
    mine(() => {
      if (existsSync(shot.at)) copyTree(shot.at, root);
      // Every Windows has a Program Files directory.
      mkdirSync(files, { recursive: true });
      putEntry(shot.task);
      if (shot.hives === undefined) {
        power.putBack({});
        // A shot of before: the program ends at once when its settings are a link to somewhere else, and the task with it.
        if (shot.task.runs && lstatSync(envFile, { throwIfNoEntry: false })?.isFile() !== false) {
          begin(settings(), there);
          runs = true;
          runsByHand = !there;
        }
        safe.putBack(shot);
        return;
      }
      power.putBack(shot);
      if (shot.program) begin(shot.program.settings, shot.program.ofEntry, shot.program.sid);
      runs = shot.task.runs;
      runsByHand = shot.runsByHand ?? false;
      safe.putBack(shot);
    })();
  };
  const run = async (argv: string[], extra: Extra = {}): Promise<Ran> => {
    const before = unknown.length;
    const out: string[] = [];
    const err: string[] = [];
    const writes: ["stdout" | "stderr", string][] = [];
    const asked: string[] = [];
    const product = extra.product ?? opts.product ?? TREE_PRODUCT;
    const { cutAt } = extra;
    const seen = outside((n: number, when: "before" | "after", argv2?: readonly string[]): void => extra.seen?.(n, when, argv2));
    const failsOf = outside((command: string, argv2: string[], stdin?: string) => extra.fails?.(command, argv2, stdin));
    const number = (runsMade += 1);
    let calls = 0;
    let cut: { picture: Shot; error: SwitchedOff } | undefined;
    const switchOff = (): never => {
      const error = Object.assign(new Error(SWITCHED_OFF), { out: out.join(""), err: err.join(""), run: number });
      record.on = false;
      cut = { picture: picture(), error };
      throw error;
    };
    const tool = (argv2: string[], stdin?: string): ExecResult => {
      const known = owner(argv2, stdin, false);
      if (!known) return no(`${UNKNOWN_CALL}\n`);
      const made = toolNotes(record, known);
      const said = knownTool(known, argv2, stdin);
      answered(made, said.status);
      return said;
    };
    const knownTool = power.around((known: Known, argv2: string[], stdin?: string): ExecResult => {
      const blob = argv2.join("\n");
      const fails = failsOf(blob, argv2, stdin);
      if (fails) return fails === true ? { status: 1, stdout: "", stderr: "stopped\n" } : fails;
      if (known.call.owner === "operatorList" || known.call.owner === "operatorEnroll") {
        asked.push(argv2.slice(1).join(" "));
        if (known.call.owner === "operatorEnroll") return extra.enroll ?? { status: 0, stdout: "12345678\n", stderr: "" };
        // The real command reads the passkeys that are really there. It is not started through `cli.ts`,
        // which refuses to run from a checkout the user can change when this runs as an administrator.
        const command = pathToFileURL(product.operator).href;
        const start = `import { runOperator } from ${JSON.stringify(command)}; process.exitCode = await runOperator(process.argv.slice(1));`;
        const ran = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", start, "--", ...argv2.slice(2)], { encoding: "utf8" });
        return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr };
      }
      return answer(known, argv2);
    });
    let thrown: { failure: unknown } | undefined;
    const own = safe.begin();
    const end = own.end;
    const record = runRecord(number, notesRoot, notes, () => ({ q: safe.now().q, q0: own.q0 }));
    const code = await within(record, () => (argv[0] === "uninstall" ? product.runUninstall : product.runInstall)(argv, {
      platform: "win32",
      env: { ...winEnv, ProgramData: data, ProgramFiles: files, USERPROFILE: home, ...extra.env },
      ...(extra.machineRoots === "product" ? {} : { windowsMachineRoots: { programData: data, programFiles: files } }),
      elevated: extra.elevated ?? (() => true),
      ...(extra.codeProbe === "product" ? {} : { codeProbe: extra.codeProbe ?? (() => false) }),
      ...(extra.execPathProbe ? { execPathProbe: extra.execPathProbe } : {}),
      ...(extra.execArgv ? { execArgv: extra.execArgv } : {}),
      ...(extra.layout === "product" ? {} : { layout: extra.layout ?? winOpts }),
      ...(extra.healthTimeoutMs === "product" ? {} : { healthTimeoutMs: extra.healthTimeoutMs ?? 8_000 }),
      ...(extra.portFree ? { portFree: outside(extra.portFree) } : {}),
      ...(extra.terminal !== undefined ? { terminal: extra.terminal } : {}),
      exec: mine((argv2: string[], stdin?: string) => {
        if (cut) throw cut.error;
        const n = (calls += 1) - 1;
        const here = cutAt !== undefined && cutAt.call === n;
        seen(n, "before", argv2);
        if (here && cutAt!.after !== true) switchOff();
        const said = tool(argv2, stdin);
        seen(n, "after", argv2);
        if (here) switchOff();
        return said;
      }),
      io: {
        stdout: {
          write: (s: string) => {
            extra.stdoutWrite?.(s);
            writes.push(["stdout", s]);
            out.push(s);
          },
        },
        stderr: {
          write: (s: string) => {
            extra.stderrWrite?.(s);
            writes.push(["stderr", s]);
            err.push(s);
          },
        },
      },
    })).catch((failure: unknown) => {
      if (cutAt !== undefined) {
        thrown = { failure };
        return -1;
      }
      if (unknown.length > before) throw new Error(told(unknown.slice(before)), { cause: failure });
      if (record.unlisted.length > 0) throw unlistedError(record.unlisted);
      throw failure;
    }).finally(end);
    if (cutAt !== undefined) {
      let failure: Error;
      if (cut) {
        await putBack(cut.picture);
        mine(() => rmSync(cut!.picture.at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }))();
        await outside(() => cutAt.event(power.power))();
        failure = cut.error;
      } else {
        failure = new Error(`call ${cutAt.call} was not reached`, thrown ? { cause: thrown.failure } : undefined);
      }
      if (unknown.length > before) throw new Error(told(unknown.slice(before)), { cause: failure });
      throw failure;
    }
    if (unknown.length > before) throw new Error(told(unknown.slice(before)));
    if (record.unlisted.length > 0) throw unlistedError(record.unlisted, code);
    return { code, out: out.join(""), err: err.join(""), asked, run: number, version: product.version, writes };
  };
  const on: Fake = {
    root,
    data,
    files,
    state,
    codeDir,
    tokenDir,
    port,
    panelPort,
    account,
    accounts,
    lockOut: () => {
      if (!account.exists) throw new Error("no account is there to lock");
      locked = account.sid;
    },
    unlock: () => {
      locked = null;
    },
    notes,
    unknown,
    repeated: 0,
    rootAcl,
    task,
    registry: power.registry,
    power: power.power,
    operations,
    stopAt,
    program: () => program && { ...program },
    safe: () => {
      compare();
      return safe.now();
    },
    stays: () => safe.stays(program?.sid),
    staying: safe.staying,
    picture: () => picture(),
    putBack,
    stop: power.around(() => {
      stop();
      putEntry({ there: false, enabled: true });
    }),
    start: power.around(start),
    serve: power.around(serve),
    serves: () => program?.settings,
    does,
    watch,
    close: async () => {
      watch(null);
      stop();
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      if (stopOrder !== null) {
        const { script: name, operation, nth } = stopOrder;
        stopOrder = null;
        throw new Error(`the stop at ${name} ${operation} (${nth}) was not used up`);
      }
    },
    run,
  };
  inside.set(on, { living: () => (runsByHand ? runs : program !== null), picture });
  return on;
}

/** The same Windows under the names of the machine in `install-machine.ts`, for tests that are for every system. */
export async function windowsMachine() {
  const nobody = (): null => null;
  let asked: (step: string, argv?: string[], stdin?: string) => ExecResult | null = nobody;
  let look: ((step: string) => boolean) | undefined;
  let change: ((step: string) => string | undefined) | undefined;
  let patience: number | "product" = 8_000;
  const it = await windowsInstall({ answersHealth: () => asked("ask for health") === null });
  // Every Windows has these two.
  for (const top of [it.data, it.files]) mkdirSync(top, { recursive: true });
  const write = (step: string): string | undefined => (asked(step) ? "ENOSPC" : undefined);
  const extra = (): Extra => ({
    healthTimeoutMs: patience === "product" ? "product" : asked === nobody ? 60_000 : patience,
    fails: (command, words, stdin) => asked(command.replaceAll("\n", " "), words, stdin) ?? false,
  });
  const run = async (...argv: string[]) => {
    const more = extra();
    return argv[0] === "install" ? installed(it, argv, { ...more, second: more }) : it.run(argv, more);
  };
  const typed = (argv: string[]): Promise<Run> => {
    const more = patience === "product" ? { healthTimeoutMs: "product" as const } : {};
    return argv[0] === "install" ? installed(it, argv, { ...more, as: "typedAgain", second: more }) : patience === "product" ? typedAgain(it, argv, { healthTimeoutMs: "product" }) : typedAgain(it, argv);
  };
  let copies = 0;
  const machine = {
    root: it.root,
    port: it.port,
    panelPort: it.panelPort,
    state: it.state,
    code: it.codeDir,
    run,
    typed: (...argv: string[]) => typed(argv),
    ok: async (...argv: string[]) => {
      const done = await typed(argv);
      assert.equal(done.code, 0, `${argv.join(" ")}: ${done.err}`);
      return done;
    },
    has: () => ({ user: it.account.exists, group: it.account.exists }),
    running: () => inside.get(it)!.living(),
    /** The entry of the task, for a test that sets it by hand. */
    task: it.task,
    registered: () => it.task.there,
    tool: it.does,
    unknown: it.unknown,
    get repeated() {
      return it.repeated;
    },
    wait: (ms: number | "product") => {
      patience = ms;
    },
    before: (fn?: typeof asked) => {
      asked = fn ?? nobody;
      it.watch(fn || look ? { look, write, change } : null);
    },
    changes: (fn?: typeof change) => {
      change = fn;
      it.watch(fn ? { look, write, change } : null);
    },
    looks: (fn?: typeof look) => {
      look = fn;
      it.watch(fn ? { look, write, change } : null);
    },
    /** What is there now, but for the mark, which an uninstall leaves here, the token and the panel's key, which each install makes anew, and what a scanner has. */
    found: (): ((after: string) => void) => {
      const now = () => [it.data, it.files].map((top) => outside(namesUnder)(top).filter((name) => !/install\.json|\\agent-token\\|\\panel-identity\.pem$|\.tmp$/i.test(name)).sort());
      const was = now();
      return (after) => assert.deepEqual(now(), was, after);
    },
    /** The machine as it is now. The answer puts it back, and with `boots` starts it anew, as a task that is there and not disabled does. */
    copy: (once = false): ((boots?: boolean) => Promise<void>) => {
      const at = join(it.root, `copy${(copies += 1)}`);
      const then = inside.get(it)!.picture(at);
      return async (boots = false) => {
        await it.putBack(then);
        if (boots) it.power.restart();
        if (once) rmSync(at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      };
    },
    /** What a person takes out of the directory of Verax, and removes the rest of it, as a refused install asks for. */
    takeOut: (): void => {
      if (!existsSync(join(it.data, "Verax"))) return;
      copyTree(join(it.data, "Verax"), join(it.data, "taken out"));
      rmSync(join(it.data, "Verax"), { recursive: true, maxRetries: 10, retryDelay: 50 });
    },
    close: it.close,
  };
  machines.set(machine, it);
  return machine;
}

/** What the calls of step one change on the simulated Windows below a `windowsMachine`. */
export function windowsNow(on: WindowsMachine): unknown[] {
  const it = machines.get(on)!;
  const { K, V } = it.registry.now();
  return [it.account.enabled, it.account.passwordLastSet, it.task.enabled, K?.values ?? null, V?.values ?? null];
}

/**
 * A Windows uninstall with hooks of a test's own. The hooks get a Program Files directory and the answers of the stop
 * question and of step one; on 3010 a restart is played by the next answer, and the same words are run again.
 * `sid`: the account of ours that the question finds; null: none.
 */
export async function hookedUninstall(argv: readonly string[], hooks: InstallHooks, sid: string | null = null): Promise<number> {
  const roots = hooks.windowsMachineRoots;
  if (roots && process.platform === "win32") mkdirSync(roots.programFiles, { recursive: true });
  let account = sid === null ? null : { sid, description: "Verax body service account", enabled: true, passwordLastSet: "1" };
  let record = false;
  let thisStart = false;
  const exec = hooks.exec!;
  const script = (body: string): string => windowsPowerShellArgv(body).at(-1)!;
  const [question, remove, off, made] = [stopQuestionBody(), stopRecordRemoveBody(), accountOffBody(), accountOffNewBody()].map(script);
  const answer: typeof exec = (words, stdin, env, cwd) => {
    const last = words.at(-1) ?? "";
    if (last === question) {
      const facts = {
        account,
        record: record && account
          ? {
              owner: "S-1-5-32-544",
              accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
              values: {
                Format: { kind: "DWord", data: 1 },
                Sid: { kind: "String", data: account.sid },
                PasswordLastSet: { kind: "String", data: account.passwordLastSet },
                Complete: { kind: "DWord", data: 1 },
              },
            }
          : null,
        thisStart,
        task: "missing",
      };
      return ok(`VERAX_STOP_QUESTION:${Buffer.from(JSON.stringify(facts)).toString("base64")}\r\n`);
    }
    if (last === remove) {
      const was = record;
      record = false;
      thisStart = false;
      return ok(`${was ? "VERAX_STOP_RECORD_WAS" : "VERAX_STOP_RECORD_NONE"}\r\n`);
    }
    if (last === off || last === made) {
      account = { sid: account?.sid ?? "S-1-5-21-1", description: "Verax body service account", enabled: false, passwordLastSet: "2" };
      return ok(`VERAX_STOP_SID:${account.sid}\r\n`);
    }
    if (account && last === script(stopRecordWriteBody({ sid: account.sid }))) {
      record = true;
      thisStart = true;
      return ok();
    }
    return exec(words, stdin, env, cwd);
  };
  const io = hooks.io ?? { stdout: process.stdout, stderr: process.stderr };
  const held: ["stdout" | "stderr", string][] = [];
  const first = await runUninstall(argv, {
    ...hooks,
    exec: answer,
    io: { stdout: { write: (s) => held.push(["stdout", s]) }, stderr: { write: (s) => held.push(["stderr", s]) } },
  });
  if (first !== 3010) {
    for (const [stream, s] of held) io[stream].write(s);
    return first;
  }
  thisStart = false;
  return runUninstall(argv, { ...hooks, exec: answer });
}

/**
 * A Windows install with hooks of a test's own. The hooks get a Program Files directory and the answers of the stop
 * question, of `removeRecord` and of `enableAccount`; on 3010 a restart is played by the next answer, and the same
 * words are run again. `sid`: the account of ours that the question finds; null: none.
 */
export async function hookedInstall(argv: readonly string[], hooks: InstallHooks, sid: string | null = null): Promise<number> {
  const roots = hooks.windowsMachineRoots;
  if (roots && process.platform === "win32") mkdirSync(roots.programFiles, { recursive: true });
  let account = sid === null ? null : { sid, description: "Verax body service account", enabled: true, passwordLastSet: "1" };
  let record = false;
  let thisStart = false;
  const exec = hooks.exec!;
  const script = (body: string): string => windowsPowerShellArgv(body).at(-1)!;
  const [question, remove, enable, off, made] = [stopQuestionBody(), stopRecordRemoveBody(), accountEnableBody(), accountOffBody(), accountOffNewBody()].map(script);
  const answer: typeof exec = (words, stdin, env, cwd) => {
    const last = words.at(-1) ?? "";
    if (last === question) {
      const facts = {
        account,
        record: record && account
          ? {
              owner: "S-1-5-32-544",
              accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
              values: {
                Format: { kind: "DWord", data: 1 },
                Sid: { kind: "String", data: account.sid },
                PasswordLastSet: { kind: "String", data: account.passwordLastSet },
                Complete: { kind: "DWord", data: 1 },
              },
            }
          : null,
        thisStart,
        task: "missing",
      };
      return ok(`VERAX_STOP_QUESTION:${Buffer.from(JSON.stringify(facts)).toString("base64")}\r\n`);
    }
    if (last === remove) {
      const was = record;
      record = false;
      thisStart = false;
      return ok(`${was ? "VERAX_STOP_RECORD_WAS" : "VERAX_STOP_RECORD_NONE"}\r\n`);
    }
    if (last === enable) {
      if (account) account = { ...account, enabled: true };
      return ok();
    }
    if (last === off || last === made) {
      account = { sid: account?.sid ?? "S-1-5-21-1", description: "Verax body service account", enabled: false, passwordLastSet: "2" };
      return ok(`VERAX_STOP_SID:${account.sid}\r\n`);
    }
    if (account && last === script(stopRecordWriteBody({ sid: account.sid }))) {
      record = true;
      thisStart = true;
      return ok();
    }
    const said = exec(words, stdin, env, cwd);
    if (said.status === 0 && last.includes("New-LocalUser") && /VERAX_SVC_SID:(S-1-[0-9-]+)/i.test(said.stdout ?? "")) {
      const found = /VERAX_SVC_SID:(S-1-[0-9-]+)/i.exec(said.stdout ?? "")!;
      account = { sid: found[1]!, description: "Verax body service account", enabled: false, passwordLastSet: "2" };
    }
    return said;
  };
  const io = hooks.io ?? { stdout: process.stdout, stderr: process.stderr };
  const held: ["stdout" | "stderr", string][] = [];
  const first = await runInstall(argv, {
    ...hooks,
    exec: answer,
    io: { stdout: { write: (s) => held.push(["stdout", s]) }, stderr: { write: (s) => held.push(["stderr", s]) } },
  });
  if (first !== 3010) {
    for (const [stream, s] of held) io[stream].write(s);
    return first;
  }
  thisStart = false;
  if (account) account = { ...account, enabled: false };
  return runInstall(argv, { ...hooks, exec: answer });
}
