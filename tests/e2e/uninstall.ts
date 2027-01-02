/**
 * Removing `ThisStart` stands in for the restart in one respect only: it is the one thing that changes the answer of the product from WAIT to QUIET. It ends no process and no session, and it does not show that none of the account is left: only those whose owner could be read were looked at, and the others are named in the output. It starts no task, and says nothing on whether Windows keeps `ServiceStopped` and drops `ThisStart` over a restart, with Fast Startup or without. That is checked on a real machine before a release.
 *
 * The Windows job and the two install scripts uninstall through this file. Linux and macOS run the command once and ask for 0.
 *
 *   node --experimental-strip-types tests/e2e/uninstall.ts <running|state-alone|any> [--keep-state]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { toolArgv, windowsPowerShellArgv, type ExecResult } from "../../packages/body/src/install.ts";
import { psQuoted } from "../../packages/body/src/connect-text.ts";
import { psModuleImports } from "../../packages/body/src/ps-module-imports.ts";
import {
  decideStop,
  plainText,
  readStopFacts,
  STOP_ACCOUNT,
  STOP_KEY,
  STOP_THIS_START,
  STOP_VALUE_NAMES,
  STOPPED_SINCE,
  stopQuestionBody,
  type StopFacts,
  type StopValueName,
} from "../../packages/body/src/windows-service-stop.ts";

export type From = "running" | "state-alone" | "any";

export type Said = { code: number; stdout: string; stderr: string };

export type AccountRead =
  | { there: false }
  | { there: true; sid: string; passwordLastSet: string; enabled: boolean };

export type ValueRead = { kind: string; data: string | number | null } | null;

export type RecordRead =
  | { there: false }
  | {
      there: true;
      owner: string;
      accessList: string | null;
      thisStart: boolean;
      values: Record<StopValueName, ValueRead>;
    };

export type TaskRead = { there: false } | { there: true; enabled: boolean; running: boolean };

export type ProcessRead = { name: string; pid: number; owner: string | null };

/** What talks to the computer. A test gives another one. */
export type Computer = {
  platform: NodeJS.Platform;
  run: (argv: readonly string[]) => Said;
  account: () => AccountRead;
  record: () => RecordRead;
  task: () => TaskRead;
  present: (path: string) => boolean;
  names: (path: string) => string[];
  invokingSid: () => string;
  askStop: () => ExecResult;
  removeThisStart: () => void;
  digest: (path: string) => string;
  processes: () => ProcessRead[];
  now: () => number;
  pause: (ms: number) => void;
  tell: (line: string) => void;
  cli: string;
  stateDir: string;
  codeDir: string;
  marker: string;
  tokenDir: string;
};

export type UninstallOpts = { from: From; keep?: boolean; waitToo?: boolean };

/** Names in the state that the service writes while it runs. Each has one reason. */
export const SERVICE_WRITES: readonly { name: string; why: string }[] = [
  { name: "body.log", why: "the scheduled task appends the service's stdout and stderr to this file" },
  { name: "ledger.lock", why: "the running body holds this lock and writes its beat into it" },
  { name: "starts.jsonl", why: "each start of the body appends a signed row" },
  { name: "decisions.jsonl", why: "the body appends a row when an agent asks" },
  { name: "effects.jsonl", why: "the body appends a row after a decision is carried out" },
  { name: "inputs.jsonl", why: "the body records the input of a decision" },
  { name: "pieces", why: "the ledger is cut into pieces as it grows" },
  { name: "memory-commits.jsonl", why: "a memory write is recorded here" },
  { name: "model-incidents", why: "a model incident is recorded here" },
  { name: "ledger-manifest.json", why: "the body writes the list of ledger pieces" },
  { name: "unlocks.jsonl", why: "a start with --clear-stale-lock records a cleared lock" },
];

const ADMIN_COPY = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const RESTART_TEXT =
  "Nothing has been removed. The service is stopped. Its account verax-svc is disabled and has a new password that is kept nowhere.";
const RESTART_MADE = "There was no such account, so one was made for this.";
const RESTART_LINE =
  "Save the line below and restart Windows (Restart, not Shut down). Then sign in with the same account, open PowerShell as administrator and run it.";
const WAIT_MS = 30_000;
const PAUSE_MS = 500;
const DIGEST_STATE = [
  "verax.env",
  "keys/record.private.pem",
  "keys/record.public.pem",
  "keys/effect.private.pem",
  "keys/effect.public.pem",
  "policy.json",
  "operator-credentials.json",
  "local-issuer/agent.token",
] as const;

const MARK = {
  account: "VERAX_E2E_ACCOUNT:",
  record: "VERAX_E2E_RECORD:",
  task: "VERAX_E2E_TASK:",
  processes: "VERAX_E2E_PROCESSES:",
  sid: "VERAX_E2E_SID:",
} as const;

function fail(why: string): never {
  throw new Error(why);
}

const isObj = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

function wordsOf(keep: boolean): string[] {
  return keep ? ["uninstall", "--keep-state"] : ["uninstall"];
}

function cliArgv(computer: Computer, keep: boolean): string[] {
  const argv = [process.execPath, computer.cli, ...wordsOf(keep)];
  if (computer.platform === "win32") return argv;
  return ["sudo", "-E", "env", `PATH=${process.env.PATH ?? ""}`, ...argv];
}

function shown(said: Said): string {
  return plainText(`${said.stdout}${said.stderr}`);
}

function checkAccount(value: unknown): AccountRead {
  if (!isObj(value) || typeof value.there !== "boolean") fail("the account was not read");
  if (value.there === false) {
    if (Object.keys(value).length !== 1) fail("the account was not read");
    return { there: false };
  }
  if (typeof value.sid !== "string" || value.sid === "" || typeof value.passwordLastSet !== "string" || !/^[0-9]+$/.test(value.passwordLastSet) || typeof value.enabled !== "boolean") {
    fail("the account was not read");
  }
  return { there: true, sid: value.sid, passwordLastSet: value.passwordLastSet, enabled: value.enabled };
}

function checkValue(value: unknown): ValueRead {
  if (value === null) return null;
  if (!isObj(value) || typeof value.kind !== "string" || value.kind === "") fail("the registry key was not read");
  if (!(value.data === null || typeof value.data === "string" || (typeof value.data === "number" && Number.isInteger(value.data)))) fail("the registry key was not read");
  return { kind: value.kind, data: value.data as string | number | null };
}

function checkRecord(value: unknown): RecordRead {
  if (!isObj(value) || typeof value.there !== "boolean") fail("the registry key was not read");
  if (value.there === false) {
    if (Object.keys(value).length !== 1) fail("the registry key was not read");
    return { there: false };
  }
  if (typeof value.owner !== "string" || value.owner === "" || !(value.accessList === null || typeof value.accessList === "string") || typeof value.thisStart !== "boolean" || !isObj(value.values)) {
    fail("the registry key was not read");
  }
  const values = {} as Record<StopValueName, ValueRead>;
  for (const name of STOP_VALUE_NAMES) values[name] = checkValue(value.values[name]);
  if (Object.keys(value.values).length !== STOP_VALUE_NAMES.length) fail("the registry key was not read");
  return { there: true, owner: value.owner, accessList: value.accessList, thisStart: value.thisStart, values };
}

function checkTask(value: unknown): TaskRead {
  if (!isObj(value) || typeof value.there !== "boolean") fail("the task was not read");
  if (value.there === false) {
    if (Object.keys(value).length !== 1) fail("the task was not read");
    return { there: false };
  }
  if (typeof value.enabled !== "boolean" || typeof value.running !== "boolean") fail("the task was not read");
  return { there: true, enabled: value.enabled, running: value.running };
}

function checkNames(value: unknown, what: string): string[] {
  if (!Array.isArray(value) || value.some((name) => typeof name !== "string")) fail(`${what} was not read`);
  return [...value].map(String).sort();
}

/** A write of Verax fills a file of this name first and then gives it the name that stays. */
const HALF_WRITTEN = /\.[0-9]+\.[0-9a-f]{16}\.tmp$/;

function writtenByService(name: string): boolean {
  return HALF_WRITTEN.test(name) || SERVICE_WRITES.some((row) => name === row.name || name.startsWith(`${row.name}/`));
}

type Picture = {
  account: AccountRead;
  record: RecordRead;
  task: TaskRead;
  state: boolean;
  code: boolean;
  tokenDir: boolean;
  marker: boolean;
  codeNames: string[];
  tokenNames: string[];
  stateNames: string[];
  invokingSid: string;
  digests: Record<string, string>;
};

function take(computer: Computer): Picture {
  let account: AccountRead;
  let record: RecordRead;
  let task: TaskRead;
  let invokingSid: string;
  try {
    account = checkAccount(computer.account());
  } catch (err) {
    fail(err instanceof Error && err.message !== "" ? err.message : "the account was not read");
  }
  try {
    record = checkRecord(computer.record());
  } catch (err) {
    fail(err instanceof Error && err.message !== "" ? err.message : "the registry key was not read");
  }
  try {
    task = checkTask(computer.task());
  } catch (err) {
    fail(err instanceof Error && err.message !== "" ? err.message : "the task was not read");
  }
  try {
    invokingSid = computer.invokingSid();
  } catch {
    fail("the SID of the caller was not read");
  }
  if (typeof invokingSid !== "string" || !/^S-1-[0-9-]+$/.test(invokingSid)) fail("the SID of the caller was not read");

  const present = (path: string, what: string): boolean => {
    try {
      const there = computer.present(path);
      if (typeof there !== "boolean") fail(`${what} was not read`);
      return there;
    } catch (err) {
      fail(err instanceof Error && /was not read/.test(err.message) ? err.message : `${what} was not read`);
    }
  };
  const names = (path: string, there: boolean, what: string): string[] => {
    if (!there) return [];
    try {
      return checkNames(computer.names(path), what);
    } catch (err) {
      fail(err instanceof Error && /was not read/.test(err.message) ? err.message : `${what} was not read`);
    }
  };

  const state = present(computer.stateDir, "the state");
  const code = present(computer.codeDir, "the code directory");
  const tokenDir = present(computer.tokenDir, "the token directory of the caller");
  const marker = present(computer.marker, "install.json");
  const codeNames = names(computer.codeDir, code, "the list of the code directory");
  const tokenNames = names(computer.tokenDir, tokenDir, "the list of the token directory of the caller");
  const stateNames = names(computer.stateDir, state, "the list of the state");

  const digests: Record<string, string> = {};
  const digestIf = (path: string, key: string): void => {
    if (!present(path, key)) return;
    try {
      const hex = computer.digest(path);
      if (typeof hex !== "string" || !/^[0-9a-f]{64}$/.test(hex)) fail(`${key} was not read`);
      digests[key] = hex;
    } catch (err) {
      fail(err instanceof Error && /was not read/.test(err.message) ? err.message : `${key} was not read`);
    }
  };
  for (const rel of DIGEST_STATE) digestIf(join(computer.stateDir, ...rel.split("/")), rel);
  digestIf(join(computer.tokenDir, "agent.token"), "caller-token");
  digestIf(computer.marker, "install.json");

  return { account, record, task, state, code, tokenDir, marker, codeNames, tokenNames, stateNames, invokingSid, digests };
}

function sameAccount(a: AccountRead, b: AccountRead): boolean {
  if (a.there !== b.there) return false;
  if (!a.there || !b.there) return true;
  return a.sid === b.sid && a.passwordLastSet === b.passwordLastSet && a.enabled === b.enabled;
}

function sameRecord(a: RecordRead, b: RecordRead, { ignoreThisStart = false } = {}): boolean {
  if (a.there !== b.there) return false;
  if (!a.there || !b.there) return true;
  if (a.owner !== b.owner || a.accessList !== b.accessList) return false;
  if (!ignoreThisStart && a.thisStart !== b.thisStart) return false;
  return STOP_VALUE_NAMES.every((name) => {
    const left = a.values[name];
    const right = b.values[name];
    if (left === null || right === null) return left === right;
    return left.kind === right.kind && left.data === right.data;
  });
}

function sameTask(a: TaskRead, b: TaskRead): boolean {
  if (a.there !== b.there) return false;
  if (!a.there || !b.there) return true;
  return a.enabled === b.enabled && a.running === b.running;
}

function point4(before: Picture, now: Picture, computer: Computer, when: string, { token = true } = {}): void {
  if (before.state !== now.state) fail(`${when}: the state is not as before`);
  if (before.code !== now.code) fail(`${when}: the code directory is not as before`);
  if (before.tokenDir !== now.tokenDir) fail(`${when}: the token directory of the caller is not as before`);
  if (before.marker !== now.marker) fail(`${when}: install.json is not as before`);
  if (before.code && before.codeNames.join("\0") !== now.codeNames.join("\0")) fail(`${when}: the list of the code directory is not as before`);
  if (before.tokenDir && before.tokenNames.join("\0") !== now.tokenNames.join("\0")) fail(`${when}: the list of the token directory of the caller is not as before`);
  for (const name of before.stateNames) {
    if (writtenByService(name)) continue;
    if (!now.stateNames.includes(name)) fail(`${when}: ${name} of the state is gone`);
  }
  for (const [key, hex] of Object.entries(before.digests)) {
    if (!token && key === "caller-token") continue;
    const path =
      key === "install.json" ? computer.marker : key === "caller-token" ? join(computer.tokenDir, "agent.token") : join(computer.stateDir, ...key.split("/"));
    let nowHex: string;
    try {
      nowHex = computer.digest(path);
    } catch {
      fail(`${when}: ${key} was not read`);
    }
    if (nowHex !== hex) fail(`${when}: ${key} is not as before`);
  }
}

function runLineOf(stderr: string, keep: boolean): string {
  const body = stderr.replace(/\r\n/g, "\n").replace(/\n$/, "");
  const lines = body === "" ? [] : body.split("\n");
  const found = lines.filter((line) => line.startsWith("Run: "));
  if (found.length === 0) fail("no Run: line");
  if (found.length > 1) fail("two Run: lines");
  const last = lines[lines.length - 1] ?? "";
  if (!last.startsWith("Run: ")) fail("the Run: line is not the last");
  const cmd = last.slice("Run: ".length);
  if (cmd.includes("cli.js")) fail("the Run: line has the path of cli.js");
  const want = `${ADMIN_COPY} ${wordsOf(keep).join(" ")}`;
  if (cmd !== want) fail("the Run: line has other options");
  return cmd;
}

function restartSaid(stderr: string, { keep, made }: { keep: boolean; made: boolean }): void {
  if (!stderr.includes(RESTART_TEXT)) fail("stderr does not have the text of the restart");
  if (!stderr.includes(RESTART_LINE)) fail("stderr does not have the text of the restart");
  if (!keep && !stderr.includes("After the restart the same line removes Verax, this account included.")) fail("stderr does not have the text of the restart");
  if (made && !stderr.includes(RESTART_MADE)) fail("stderr does not have the text of the restart");
}

function askProduct(computer: Computer, stateThere: boolean): ReturnType<typeof decideStop> {
  let said: ExecResult;
  try {
    said = computer.askStop();
  } catch {
    fail("the question of the product was not read");
  }
  const read = readStopFacts(said);
  if ("error" in read) fail("the question of the product was not read");
  return decideStop(read.facts, stateThere);
}

function afterFirstHalf(computer: Computer, before: Picture, first: Said, from: From, keep: boolean): Picture {
  const now = take(computer);
  if (!now.account.there) fail("the account is gone after the first half");
  if (now.account.enabled) fail("the account is enabled after the first half");
  if (from === "running") {
    if (!before.account.there) fail("the account was not there before a running service");
    if (now.account.sid !== before.account.sid) fail("the account has another SID");
    if (now.account.passwordLastSet === before.account.passwordLastSet) fail("the date of the password is the same number");
    if (before.task.there && !now.task.there) fail("the task is gone after the first half");
  }
  if (from === "state-alone" && before.account.there) fail("an account was there before state-alone");
  if (from === "state-alone" && !now.account.there) fail("the account was not made");

  if (now.task.there && now.task.enabled) fail("the task is on");
  if (now.task.there && now.task.running) fail("the task is off and has a running instance");

  const answer = askProduct(computer, now.state);
  if (answer.answer !== "WAIT" || answer.against.length !== 1 || answer.against[0] !== "this-start") {
    fail(`the product says ${answer.answer}, not WAIT with this-start as its one reason`);
  }
  if (!now.record.there) fail("K is not there after the first half");
  if (!now.record.thisStart) fail("K without V");
  const format = now.record.values.Format;
  const complete = now.record.values.Complete;
  const sid = now.record.values.Sid;
  const date = now.record.values.PasswordLastSet;
  if (format === null || format.kind !== "DWord" || format.data !== 1) fail("Format is not 1");
  if (complete === null || complete.kind !== "DWord" || complete.data !== 1) fail("Complete is not 1");
  if (sid === null || sid.kind !== "String" || sid.data !== now.account.sid) fail("Sid of K is not that of the live account");
  if (date === null || date.kind !== "String" || date.data !== now.account.passwordLastSet) fail("PasswordLastSet of K is not that of the live account");
  if (now.record.values.Format === null || now.record.values.Sid === null || now.record.values.PasswordLastSet === null || now.record.values.Complete === null) {
    fail("K does not have its four values");
  }

  point4(before, now, computer, "after the first half");
  const made = from === "state-alone" || (!before.account.there && now.account.there);
  restartSaid(first.stderr, { keep, made });
  runLineOf(first.stderr, keep);
  return now;
}

function lookProcesses(computer: Computer, sid: string, caller: string): { ours: ProcessRead[]; unread: ProcessRead[] } {
  let list: ProcessRead[];
  try {
    list = computer.processes();
  } catch {
    fail("the question about the processes could not be asked");
  }
  if (!Array.isArray(list)) fail("the question about the processes could not be asked");
  const ours: ProcessRead[] = [];
  const unread: ProcessRead[] = [];
  for (const one of list) {
    if (!isObj(one) || typeof one.name !== "string" || typeof one.pid !== "number" || !Number.isInteger(one.pid)) {
      fail("the question about the processes could not be asked");
    }
    if (one.owner === null) unread.push(one);
    else if (typeof one.owner !== "string" || one.owner === "") fail("the question about the processes could not be asked");
    else if (one.owner.toUpperCase() === sid.toUpperCase()) ours.push(one);
  }
  // The one who asks is a process of the caller. A list without it was not read, however long it is.
  if (!list.some((one) => one.owner?.toUpperCase() === caller.toUpperCase())) fail("the question about the processes could not be asked");
  if (unread.length > 0) {
    computer.tell(`owner not read: ${unread.map((one) => `${plainText(one.name)} ${one.pid}`).join(", ")}`);
  }
  return { ours, unread };
}

function waitForQuietAccount(computer: Computer, sid: string, caller: string): void {
  const start = computer.now();
  for (;;) {
    const { ours } = lookProcesses(computer, sid, caller);
    if (ours.length === 0) return;
    if (computer.now() - start >= WAIT_MS) {
      const one = ours[0]!;
      fail(`the stand-in for the restart cannot be used here: ${plainText(one.name)} ${one.pid}`);
    }
    computer.pause(PAUSE_MS);
  }
}

function afterLast(computer: Computer, before: Picture, beforeLast: Picture, keep: boolean): void {
  const now = take(computer);
  if (now.task.there) fail(keep ? "after --keep-state the task is left" : "after a full uninstall the task is left");
  if (now.code) fail(keep ? "after --keep-state the code directory is left" : "after a full uninstall the code directory is left");
  if (now.tokenDir) fail(keep ? "after --keep-state the token directory of the caller is left" : "after a full uninstall the token directory of the caller is left");
  if (before.marker) {
    if (!now.marker) fail("install.json is gone");
    const hex = computer.digest(computer.marker);
    if (hex !== before.digests["install.json"]) fail("install.json is not as before");
  }
  if (!keep) {
    if (now.state) fail("after a full uninstall the state is left");
    const foreignAlone = before.account.there && !before.state && !before.code && !before.task.there && !before.marker;
    if (foreignAlone) {
      if (!now.account.there || !sameAccount(before.account, now.account)) fail("an account of somebody else with nothing beside it is not as before");
    } else if (now.account.there) {
      fail("after a full uninstall the account is left");
    }
    if (now.record.there) fail("after a full uninstall K is left");
    return;
  }
  if (before.state) {
    if (!now.state) fail("after --keep-state the state is gone");
    const kept: Picture = { ...before, stateNames: before.stateNames.filter((name) => !writtenByService(name)) };
    point4(
      { ...kept, code: false, tokenDir: false, codeNames: [], tokenNames: [], marker: before.marker },
      { ...now, code: false, tokenDir: false, codeNames: [], tokenNames: [] },
      computer,
      "after --keep-state",
      { token: false },
    );
  } else if (now.state) {
    fail("after --keep-state a state is there that was not there before");
  }
  if (beforeLast.account.there) {
    if (!now.account.there) fail("after --keep-state the account is gone");
    if (!sameAccount(beforeLast.account, now.account)) {
      if (now.account.there && beforeLast.account.there && now.account.passwordLastSet !== beforeLast.account.passwordLastSet) {
        fail("after --keep-state another date in the account");
      }
      fail("after --keep-state the account is not as right before this run");
    }
  } else if (now.account.there) {
    fail("after --keep-state an account is there that was not there before");
  }
  if (beforeLast.record.there) {
    if (!now.record.there) fail("after --keep-state K is gone");
    if (now.record.thisStart) fail("after --keep-state V is there");
    if (!sameRecord(beforeLast.record, now.record, { ignoreThisStart: true })) {
      if (now.record.there && beforeLast.record.there && now.record.accessList !== beforeLast.record.accessList) fail("after --keep-state another access list of K");
      if (
        now.record.there &&
        beforeLast.record.there &&
        now.record.values.PasswordLastSet?.data !== beforeLast.record.values.PasswordLastSet?.data
      ) {
        fail("after --keep-state another date in K");
      }
      fail("after --keep-state K is not as right before this run");
    }
  } else if (now.record.there) {
    fail("after --keep-state a K is there that was not there before");
  }
}

function expectedFirst(computer: Computer, from: From, before: Picture): 0 | 3010 {
  if (from === "running" || from === "state-alone") return 3010;
  const answer = askProduct(computer, before.state);
  if (answer.answer === "QUIET") return 0;
  if (answer.answer === "ONE" || answer.answer === "WAIT") return 3010;
  fail("the question of the product was not read");
}

function runOnce(computer: Computer, argv: readonly string[]): Said {
  const said = computer.run(argv);
  if (said === null || typeof said !== "object" || typeof said.code !== "number" || typeof said.stdout !== "string" || typeof said.stderr !== "string") {
    fail("a command was not read");
  }
  computer.tell(`$ ${argv.join(" ")}\n${shown(said)}`);
  return said;
}

/** By itself `-Command` ends with 1 for every code but 0, so a 3010 and a 75 would look the same. */
export function typedArgv(line: string): string[] {
  return ["powershell", "-NoProfile", "-NonInteractive", "-Command", `${line}\nexit $LASTEXITCODE`];
}

function powershellRun(computer: Computer, line: string): Said {
  return runOnce(computer, typedArgv(line));
}

/**
 * Uninstall as the Windows job does: 3010, the stand-in for the restart, then the line the product printed.
 * Linux and macOS: one run, 0.
 */
export function uninstalled(opts: UninstallOpts, computer: Computer = realComputer()): { first: Said; last: Said } {
  const keep = opts.keep === true;
  if (computer.platform !== "win32") {
    const first = runOnce(computer, cliArgv(computer, keep));
    if (first.code !== 0) fail(`uninstall ended with ${first.code}, not 0\n${shown(first)}`);
    return { first, last: first };
  }

  const before = take(computer);
  if (opts.from === "running" && (!before.account.there || !before.account.enabled)) fail("running: the service account is not there and enabled");
  if (opts.from === "state-alone") {
    if (before.account.there) fail("state-alone: an account is there");
    if (!before.state) fail("state-alone: the state is not there");
    if (before.stateNames.length !== 0) fail("state-alone: the state is not empty");
  }

  const want = expectedFirst(computer, opts.from, before);
  const firstArgv = cliArgv(computer, keep);
  const first = runOnce(computer, firstArgv);
  if (first.code !== want) {
    if (opts.from === "running" && (first.code === 0 || first.code === 1 || first.code === 75)) {
      fail(`running ended with ${first.code}, not 3010\n${shown(first)}`);
    }
    if (opts.from === "any" && first.code === 0 && want === 3010) fail(`any ended with 0 where the question said ONE or WAIT\n${shown(first)}`);
    if (opts.from === "any" && first.code === 3010 && want === 0) fail(`any ended with 3010 where the question said QUIET\n${shown(first)}`);
    fail(`the first run ended with ${first.code}, not ${want}\n${shown(first)}`);
  }

  if (first.code === 0) {
    afterLast(computer, before, before, keep);
    return { first, last: first };
  }

  let after = afterFirstHalf(computer, before, first, opts.from, keep);

  if (opts.waitToo === true) {
    const again = runOnce(computer, firstArgv);
    if (again.code !== 3010) fail(`the WAIT run ended with ${again.code}, not 3010\n${shown(again)}`);
    const waited = take(computer);
    if (!sameAccount(after.account, waited.account)) {
      if (waited.account.there && after.account.there && waited.account.passwordLastSet !== after.account.passwordLastSet) fail("the WAIT run changed the date of the password");
      fail("the WAIT run changed the account");
    }
    if (!sameTask(after.task, waited.task)) fail("the WAIT run changed the task");
    if (!sameRecord(after.record, waited.record)) fail("the WAIT run changed K");
    if (after.record.there && waited.record.there && after.record.thisStart !== waited.record.thisStart) fail("the WAIT run changed V");
    point4(after, waited, computer, "the WAIT run");
    after = waited;
  }

  if (!after.account.there) fail("the account is gone after the first half");
  waitForQuietAccount(computer, after.account.sid, after.invokingSid);

  const beforeStandIn = take(computer);
  try {
    computer.removeThisStart();
  } catch {
    fail("V could not be removed");
  }
  const stood = take(computer);
  if (!stood.record.there) fail("K gone with V");
  if (stood.record.thisStart) fail("V still there after its removal");
  if (!beforeStandIn.record.there || !sameRecord(beforeStandIn.record, stood.record, { ignoreThisStart: true })) fail("K is not as before after V was removed");

  const line = runLineOf(first.stderr, keep);
  const last = powershellRun(computer, line);
  if (last.code !== 0) fail(`the run after V ended with ${last.code}\n${shown(last)}`);
  const stopped = last.stdout.split(/\r?\n/).filter((row) => row === STOPPED_SINCE);
  if (stopped.length !== 1) fail("the stopped line is missing on stdout");

  afterLast(computer, before, stood, keep);
  return { first, last };
}

/** The owner of a process by its token, or null. `Win32_Process.GetOwnerSid` takes 0.3 s for each process: 376 of them took 113 s. */
const OWNER_OF = `using System; using System.Runtime.InteropServices; using System.Security.Principal;
public static class VeraxE2eOwner {
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  public static string Of(int pid) {
    IntPtr process = OpenProcess(0x1000, false, pid);
    if (process == IntPtr.Zero) return null;
    try {
      IntPtr token;
      if (!OpenProcessToken(process, 8, out token)) return null;
      try { using (WindowsIdentity who = new WindowsIdentity(token)) return who.User == null ? null : who.User.Value; }
      finally { CloseHandle(token); }
    } catch { return null; } finally { CloseHandle(process); }
  }
}`;

function parseMarked(said: Said, mark: string, what: string): unknown {
  if (said.code !== 0) fail(`${what} was not read`);
  const lines = said.stdout.split(/\r?\n/).filter((line) => line.includes(mark));
  if (lines.length !== 1) fail(`${what} was not read`);
  const line = lines[0]!;
  if (!line.startsWith(mark)) fail(`${what} was not read`);
  const coded = line.slice(mark.length);
  if (coded === "" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(coded)) fail(`${what} was not read`);
  const bytes = Buffer.from(coded, "base64");
  if (bytes.toString("base64") !== coded) fail(`${what} was not read`);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail(`${what} was not read`);
  }
}

function powershellBody(body: string): Said {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toLowerCase() !== "psmodulepath"));
  const argv = windowsPowerShellArgv(body);
  const done = spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", env, timeout: 120_000, maxBuffer: 64 * 1024 * 1024 });
  if (done.error) fail("a command was not read");
  return { code: done.status ?? 1, stdout: done.stdout ?? "", stderr: done.stderr ?? "" };
}

function encodeAsk(body: string): string {
  return [
    psModuleImports(["Microsoft.PowerShell.Utility"]),
    body,
  ].join("\n");
}

/** The computer of this machine. Tests do not use it. */
export function realComputer(): Computer {
  const win = process.platform === "win32";
  const mac = process.platform === "darwin";
  const files = process.env.ProgramFiles ?? "";
  const data = process.env.ProgramData ?? "";
  const prefix = win ? join(files, "verax-cli") : "/opt/verax-cli";
  const cli = join(prefix, ...(win ? [] : ["lib"]), "node_modules", "@verax-ai", "body", "dist", "cli.js");
  const stateDir = win ? join(data, "Verax", "state") : mac ? "/Library/Application Support/Verax/state" : "/var/lib/verax";
  const codeDir = win ? join(files, "Verax") : mac ? "/Library/Verax/code" : "/opt/verax";
  const marker = win ? join(data, "Verax", "install.json") : mac ? "/Library/Verax/install.json" : "/opt/verax/install.json";

  const run = (argv: readonly string[]): Said => {
    const env =
      argv[0] === "powershell"
        ? Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toLowerCase() !== "psmodulepath"))
        : process.env;
    const done = spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", env, timeout: 10 * 60_000, maxBuffer: 64 * 1024 * 1024 });
    if (done.error) fail("a command was not read");
    return { code: done.status ?? 1, stdout: done.stdout ?? "", stderr: done.stderr ?? "" };
  };

  const ask = (body: string, mark: string, what: string): unknown => parseMarked(powershellBody(encodeAsk(body)), mark, what);

  let tokenDir = "";
  const computer: Computer = {
    platform: process.platform,
    run,
    account: () => {
      if (!win) fail("the account was not read");
      const body = [
        psModuleImports(["Microsoft.PowerShell.LocalAccounts", "Microsoft.PowerShell.Utility"]),
        "$found = $null",
        "foreach ($user in Get-LocalUser) {",
        `if ($user.Name -eq ${psQuoted(STOP_ACCOUNT)}) {`,
        "$set = $null",
        "if ($null -ne $user.PasswordLastSet) { $set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture) }",
        "if ($null -eq $set) { throw 'password date unread' }",
        "$found = [ordered]@{ there = $true; sid = [string]$user.SID.Value; passwordLastSet = $set; enabled = [bool]$user.Enabled }",
        "}",
        "}",
        "if ($null -eq $found) { $found = [ordered]@{ there = $false } }",
        "$json = ConvertTo-Json -InputObject $found -Compress -Depth 4",
        `[Console]::Out.WriteLine(('${MARK.account}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))))`,
      ].join("\n");
      return checkAccount(ask(body, MARK.account, "the account"));
    },
    record: () => {
      if (!win) fail("the registry key was not read");
      const names = STOP_VALUE_NAMES.map(psQuoted).join(", ");
      const body = [
        psModuleImports(["Microsoft.PowerShell.Utility"]),
        "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
        `$k = $base.OpenSubKey(${psQuoted(STOP_KEY)}, $false)`,
        "$found = $null",
        "if ($null -eq $k) { $found = [ordered]@{ there = $false } } else {",
        "$sec = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]'Owner, Access')",
        "$owner = [string]$sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        "$list = [string]$sec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)",
        "$have = @($k.GetValueNames())",
        "$values = [ordered]@{}",
        `foreach ($name in @(${names})) {`,
        "if ($have -contains $name) {",
        "$kind = [string]$k.GetValueKind($name)",
        "$data = $null",
        "if ($kind -eq 'String') { $data = [string]$k.GetValue($name) } elseif ($kind -eq 'DWord') { $data = [int]$k.GetValue($name) }",
        "$values[$name] = [ordered]@{ kind = $kind; data = $data }",
        "} else { $values[$name] = $null }",
        "}",
        `$v = $base.OpenSubKey(${psQuoted(`${STOP_KEY}\\${STOP_THIS_START}`)}, $false)`,
        "$thisStart = ($null -ne $v)",
        "if ($null -ne $v) { $v.Close() }",
        "$found = [ordered]@{ there = $true; owner = $owner; accessList = $list; thisStart = $thisStart; values = $values }",
        "$k.Close()",
        "}",
        "$base.Close()",
        "$json = ConvertTo-Json -InputObject $found -Compress -Depth 6",
        `[Console]::Out.WriteLine(('${MARK.record}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))))`,
      ].join("\n");
      return checkRecord(ask(body, MARK.record, "the registry key"));
    },
    task: () => {
      if (!win) fail("the task was not read");
      const body = [
        psModuleImports(["Microsoft.PowerShell.Utility"]),
        "$c = New-Object -ComObject Schedule.Service; $c.Connect()",
        "$found = $null",
        "try {",
        "$t = $c.GetFolder('\\').GetTask('Verax Body')",
        "$found = [ordered]@{ there = $true; enabled = [bool]$t.Enabled; running = ($t.GetInstances(0).Count -gt 0) }",
        "} catch {",
        "if ($_.Exception.HResult -eq -2147024894) { $found = [ordered]@{ there = $false } } else { throw }",
        "}",
        "$json = ConvertTo-Json -InputObject $found -Compress -Depth 4",
        `[Console]::Out.WriteLine(('${MARK.task}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))))`,
      ].join("\n");
      return checkTask(ask(body, MARK.task, "the task"));
    },
    present: (path) => {
      try {
        lstatSync(path);
        return true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
        fail(`${path} was not read`);
      }
    },
    names: (path) => {
      const out: string[] = [];
      const walk = (at: string): void => {
        let entries;
        try {
          entries = readdirSync(at, { withFileTypes: true });
        } catch {
          fail(`${path} was not read`);
        }
        for (const entry of entries) {
          const full = join(at, entry.name);
          const rel = relative(path, full).split(sep).join("/");
          out.push(rel);
          if (entry.isDirectory()) walk(full);
        }
      };
      walk(path);
      return out.sort();
    },
    invokingSid: () => {
      if (!win) return "S-1-0-0";
      // By its full path: the PATH of Git Bash has another whoami, which does not know /user.
      const said = run(toolArgv("whoami", ["/user"], "win32"));
      if (said.code !== 0) fail("the SID of the caller was not read");
      const sid = /S-1-[0-9-]+/.exec(said.stdout)?.[0];
      if (!sid) fail("the SID of the caller was not read");
      tokenDir = join(data, "Verax", "agent-token", sid);
      computer.tokenDir = tokenDir;
      return sid;
    },
    askStop: () => {
      const said = powershellBody(stopQuestionBody());
      return { status: said.code, stdout: said.stdout, stderr: said.stderr };
    },
    removeThisStart: () => {
      const body = [
        "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
        `$k = $base.OpenSubKey(${psQuoted(STOP_KEY)}, $true)`,
        "if ($null -eq $k) { throw 'K missing' }",
        `$k.DeleteSubKey(${psQuoted(STOP_THIS_START)}, $false)`,
        "$k.Close(); $base.Close()",
      ].join("\n");
      const said = powershellBody(body);
      if (said.code !== 0) fail("V could not be removed");
    },
    digest: (path) => createHash("sha256").update(readFileSync(path)).digest("hex"),
    processes: () => {
      if (!win) fail("the question about the processes could not be asked");
      const body = [
        psModuleImports(["Microsoft.PowerShell.Utility", "Microsoft.PowerShell.Management"]),
        `Add-Type -TypeDefinition ${psQuoted(OWNER_OF)}`,
        // An administrator has this right, and has to turn it on to look at the processes of other accounts.
        "try { [Diagnostics.Process]::EnterDebugMode() } catch { }",
        "$list = @(foreach ($p in Get-Process) { [ordered]@{ name = [string]$p.ProcessName; pid = [int]$p.Id; owner = [VeraxE2eOwner]::Of($p.Id) } })",
        "$json = ConvertTo-Json -InputObject $list -Compress -Depth 4",
        "if ($null -eq $json -or $json -eq '') { throw 'processes unread' }",
        `[Console]::Out.WriteLine(('${MARK.processes}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))))`,
      ].join("\n");
      const parsed = ask(body, MARK.processes, "the processes");
      const rows = Array.isArray(parsed) ? parsed : parsed === null ? [] : fail("the question about the processes could not be asked");
      return rows.map((row) => {
        if (!isObj(row) || typeof row.name !== "string" || typeof row.pid !== "number") fail("the question about the processes could not be asked");
        const owner = row.owner === null || row.owner === undefined ? null : typeof row.owner === "string" ? row.owner : fail("the question about the processes could not be asked");
        return { name: row.name, pid: row.pid, owner };
      });
    },
    now: () => Date.now(),
    pause: (ms) => {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    },
    tell: (line) => {
      process.stdout.write(line.endsWith("\n") ? line : `${line}\n`);
    },
    cli,
    stateDir,
    codeDir,
    marker,
    tokenDir,
  };
  if (win) computer.invokingSid();
  return computer;
}

function parseCli(argv: string[]): UninstallOpts {
  const from = argv[0];
  if (from !== "running" && from !== "state-alone" && from !== "any") fail("usage: uninstall.ts <running|state-alone|any> [--keep-state]");
  const rest = argv.slice(1);
  if (rest.length === 0) return { from };
  if (rest.length === 1 && rest[0] === "--keep-state") return { from, keep: true };
  fail("usage: uninstall.ts <running|state-alone|any> [--keep-state]");
}

function isMain(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const here = realpathSync(fileURLToPath(import.meta.url));
    const there = realpathSync(resolve(entry));
    return process.platform === "win32" ? here.toLowerCase() === there.toLowerCase() : here === there;
  } catch {
    return pathToFileURL(resolve(entry)).href === import.meta.url;
  }
}

if (isMain()) {
  try {
    uninstalled(parseCli(process.argv.slice(2)));
  } catch (err) {
    const text = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${plainText(text)}\n`);
    process.exitCode = 1;
  }
}
