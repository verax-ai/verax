/**
 * The lock that lets one Windows install or uninstall run at a time, and the question whether the service's account
 * is off since before the last start of the computer.
 */
import fsModule, { constants } from "node:fs";
import { win32 } from "node:path";

import { psQuoted } from "./connect-text.ts";
import type { ExecResult, InstallIo } from "./install.ts";
import { psModuleImports } from "./ps-module-imports.ts";

/** The file of the lock in the Program Files directory. Its sixteen characters were chosen at random once. */
export const COMMAND_LOCK_NAME = "verax-command-6f0c1be2a94d7358.lock";

/**
 * `UV_FS_O_EXLOCK` and `UV_FS_O_TEMPORARY` of libuv, as numbers. Node 22 has neither in `fs.constants`, and Node 24
 * only the second: a name that is not there is `undefined`, and the opening would go well without a lock.
 */
export const LOCK_EXCLUSIVE = 0x10000000;
export const LOCK_TEMPORARY = 0x40;

const LOCK_FLAGS = constants.O_RDWR | constants.O_CREAT | LOCK_EXCLUSIVE | LOCK_TEMPORARY;

export type LockFs = {
  lstatSync: (path: string) => { isFile: () => boolean; size: number };
  openSync: (path: string, flags: number) => number;
  closeSync: (fd: number) => void;
};

export type CommandLock =
  | { held: true; close: () => void }
  | { held: false; why: "busy" }
  | { held: false; why: "foreign"; path: string }
  | { held: false; why: "error"; path: string; error: Error };

const codeOf = (err: unknown): unknown => (err as NodeJS.ErrnoException | null)?.code;

function lockFailure(path: string, err: unknown): CommandLock {
  if (codeOf(err) === "EBUSY") return { held: false, why: "busy" };
  return { held: false, why: "error", path, error: err instanceof Error ? err : new Error(String(err)) };
}

/**
 * How long EPERM is asked again. A file that its holder has just let go of answers so for a moment, as long as
 * another command still looks at it: 1.3 ms with two processes on Windows 11, 55 ms with twenty.
 */
const LETTING_GO_MS = 500;

/**
 * Takes the lock of the commands. The file is gone once it is closed or its holder has ended.
 * What stands there and is no empty ordinary file is neither opened nor removed.
 */
export function openCommandLock(
  programFiles: string,
  { platform = process.platform, fs = fsModule }: { platform?: NodeJS.Platform; fs?: LockFs } = {},
): CommandLock {
  if (platform !== "win32") throw new Error(`the lock of the commands is for Windows, not for ${platform}`);
  const path = win32.join(programFiles, COMMAND_LOCK_NAME);
  const until = performance.now() + LETTING_GO_MS;
  for (;;) {
    const got = tryCommandLock(path, fs);
    if (got.held || got.why !== "error" || codeOf(got.error) !== "EPERM" || performance.now() >= until) return got;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
}

function tryCommandLock(path: string, fs: LockFs): CommandLock {
  let there: ReturnType<LockFs["lstatSync"]> | null = null;
  try {
    there = fs.lstatSync(path);
  } catch (err) {
    if (codeOf(err) !== "ENOENT") return lockFailure(path, err);
  }
  if (there !== null && !(there.isFile() && there.size === 0)) return { held: false, why: "foreign", path };
  // Only administrators write in this directory, so nothing is asked again after the opening.
  let fd: number;
  try {
    fd = fs.openSync(path, LOCK_FLAGS);
  } catch (err) {
    return lockFailure(path, err);
  }
  let open = true;
  return {
    held: true,
    close: () => {
      if (!open) return;
      open = false;
      fs.closeSync(fd);
    },
  };
}

export const STOP_ACCOUNT = "verax-svc";
export const STOP_DESCRIPTION = "Verax body service account";
/** K below its hive. */
export const STOP_KEY = "SOFTWARE\\Verax\\ServiceStopped";
/** V below K. */
export const STOP_THIS_START = "ThisStart";
const STOP_TASK = "Verax Body";

export const STOP_HIVES = ["ClassesRoot", "CurrentUser", "LocalMachine", "Users", "PerformanceData", "CurrentConfig"] as const;
export type StopHive = (typeof STOP_HIVES)[number];
export const STOP_HIVE: StopHive = "LocalMachine";

/** The values of K, in the order in which they are written. */
export const STOP_VALUES = {
  Format: { kind: "DWord", holds: 1 },
  Sid: { kind: "String", holds: "sid" },
  PasswordLastSet: { kind: "String", holds: "passwordLastSet" },
  Complete: { kind: "DWord", holds: 1 },
} as const;

export type StopValueName = keyof typeof STOP_VALUES;
export const STOP_VALUE_NAMES = Object.keys(STOP_VALUES) as StopValueName[];

/** What the line of the script begins with. */
export const STOP_QUESTION_MARK = "VERAX_STOP_QUESTION:";

const failed = (part: string): string =>
  `catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $facts['${part}'] = [ordered]@{ error = [string]$e.Message } }`;

/** The body of the script `stop-question`. It only reads. */
export function stopQuestionBody({
  account = STOP_ACCOUNT,
  hive = STOP_HIVE,
  key = STOP_KEY,
}: { account?: string; hive?: StopHive; key?: string } = {}): string {
  if (!STOP_HIVES.includes(hive)) throw new Error(`no such hive of the registry: ${String(hive)}`);
  if (account === "" || /[\u0000-\u001f]/.test(account)) throw new Error("no such name of an account");
  if (key === "" || key.startsWith("\\") || key.endsWith("\\") || /[\u0000-\u001f]/.test(key)) throw new Error("no such key of the registry");
  const open = `$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::${hive}, [Microsoft.Win32.RegistryView]::Registry64)`;
  const names = STOP_VALUE_NAMES.map(psQuoted).join(", ");
  return [
    psModuleImports(["Microsoft.PowerShell.Utility"]),
    "$facts = [ordered]@{ account = $null; record = $null; thisStart = $false; task = $null }",
    "try {",
    psModuleImports(["Microsoft.PowerShell.LocalAccounts"]),
    "$found = $null",
    "foreach ($user in Get-LocalUser) {",
    `if ($user.Name -eq ${psQuoted(account)}) {`,
    "$set = $null",
    "if ($null -ne $user.PasswordLastSet) { $set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture) }",
    "$found = [ordered]@{ sid = [string]$user.SID.Value; description = [string]$user.Description; enabled = [bool]$user.Enabled; passwordLastSet = $set }",
    "}",
    "}",
    "$facts['account'] = $found",
    `} ${failed("account")}`,
    "$base = $null; $k = $null",
    "try {",
    open,
    `$k = $base.OpenSubKey(${psQuoted(key)}, $false)`,
    "if ($null -ne $k) {",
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
    "$facts['record'] = [ordered]@{ owner = $owner; accessList = $list; values = $values }",
    "}",
    `} ${failed("record")} finally { if ($null -ne $k) { $k.Close() }; if ($null -ne $base) { $base.Close() } }`,
    "$base = $null; $v = $null",
    "try {",
    open,
    `$v = $base.OpenSubKey(${psQuoted(`${key}\\${STOP_THIS_START}`)}, $false)`,
    "$facts['thisStart'] = ($null -ne $v)",
    `} ${failed("thisStart")} finally { if ($null -ne $v) { $v.Close() }; if ($null -ne $base) { $base.Close() } }`,
    "try {",
    `$c = New-Object -ComObject Schedule.Service; $c.Connect(); try { $t = $c.GetFolder('\\').GetTask('${STOP_TASK}'); if ($t.Enabled -or $t.GetInstances(0).Count -gt 0) { $facts['task'] = 'present' } else { $facts['task'] = 'stopped' } } catch { if ($_.Exception.HResult -eq -2147024894) { $facts['task'] = 'missing' } else { throw } }`,
    `} ${failed("task")}`,
    "$json = ConvertTo-Json -InputObject $facts -Compress -Depth 6",
    `[Console]::Out.WriteLine(('${STOP_QUESTION_MARK}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))))`,
  ].join("\n");
}

export type StopFailed = { error: string };
export type StopAccountFacts = { sid: string; description: string; enabled: boolean; passwordLastSet: string | null };
export type StopValue = { kind: string; data: string | number | null };
export type StopRecordFacts = { owner: string; accessList: string | null; values: Record<StopValueName, StopValue | null> };
export type StopTask = "missing" | "stopped" | "present";

export type StopFacts = {
  account: StopAccountFacts | null | StopFailed;
  record: StopRecordFacts | null | StopFailed;
  thisStart: boolean | StopFailed;
  task: StopTask | StopFailed;
};

const PARTS = ["account", "record", "thisStart", "task"] as const;

export function stopFailed(part: unknown): part is StopFailed {
  return part !== null && typeof part === "object" && "error" in part;
}

type Obj = Record<string, unknown>;
const isObj = (value: unknown): value is Obj => value !== null && typeof value === "object" && !Array.isArray(value);
const hasExactly = (value: Obj, names: readonly string[]): boolean => {
  const keys = Object.keys(value);
  return keys.length === names.length && names.every((name) => Object.hasOwn(value, name));
};
const isString = (value: unknown): value is string => typeof value === "string";

function isFailure(part: unknown): part is StopFailed {
  return isObj(part) && hasExactly(part, ["error"]) && isString(part.error);
}

function isAccount(part: unknown): boolean {
  if (part === null || isFailure(part)) return true;
  if (!isObj(part) || !hasExactly(part, ["sid", "description", "enabled", "passwordLastSet"])) return false;
  const set = part.passwordLastSet;
  return isString(part.sid) && part.sid !== "" && isString(part.description) && typeof part.enabled === "boolean" && (set === null || (isString(set) && /^[0-9]+$/.test(set)));
}

function isValue(value: unknown): boolean {
  if (value === null) return true;
  if (!isObj(value) || !hasExactly(value, ["kind", "data"]) || !isString(value.kind) || value.kind === "") return false;
  if (value.data === null) return true;
  if (value.kind === "String") return isString(value.data);
  if (value.kind === "DWord") return Number.isInteger(value.data);
  return false;
}

function isRecord(part: unknown): boolean {
  if (part === null || isFailure(part)) return true;
  if (!isObj(part) || !hasExactly(part, ["owner", "accessList", "values"])) return false;
  const { owner, accessList, values } = part;
  if (!isString(owner) || !(accessList === null || isString(accessList))) return false;
  return isObj(values) && hasExactly(values, STOP_VALUE_NAMES) && STOP_VALUE_NAMES.every((name) => isValue(values[name]));
}

const isThisStart = (part: unknown): boolean => typeof part === "boolean" || isFailure(part);
const isTask = (part: unknown): boolean => part === "missing" || part === "stopped" || part === "present" || isFailure(part);

export const STOP_NOT_UNDERSTOOD = "The answer of the stop question was not understood.";

/** The facts of the one line that the script printed, or why there are none. */
export function readStopFacts(said: ExecResult): { facts: StopFacts } | { error: string } {
  if (said.status !== 0) {
    const told = (said.stderr ?? "").trim();
    return { error: told !== "" ? told : STOP_NOT_UNDERSTOOD };
  }
  const not = { error: STOP_NOT_UNDERSTOOD };
  const lines = (said.stdout ?? "").split(/\r?\n/).filter((line) => line.includes(STOP_QUESTION_MARK));
  if (lines.length !== 1) return not;
  const line = lines[0]!;
  if (!line.startsWith(STOP_QUESTION_MARK)) return not;
  const coded = line.slice(STOP_QUESTION_MARK.length);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(coded) || coded === "") return not;
  const bytes = Buffer.from(coded, "base64");
  if (bytes.toString("base64") !== coded) return not;
  let facts: unknown;
  try {
    facts = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return not;
  }
  if (!isObj(facts) || !hasExactly(facts, PARTS)) return not;
  if (!isAccount(facts.account) || !isRecord(facts.record) || !isThisStart(facts.thisStart) || !isTask(facts.task)) return not;
  return { facts: facts as StopFacts };
}

const ADMINISTRATORS = "S-1-5-32-544";
const SYSTEM = "S-1-5-18";
const OWNERS = new Set([ADMINISTRATORS, SYSTEM]);
const WRITERS = new Set(["BA", "SY", ADMINISTRATORS, SYSTEM]);
const READ_ONLY = new Set(["KR", "GR", "0x20019"]);

const ACE_FLAGS = /^(?:CI|OI|NP|IO|ID|SA|FA|TP|CR)*$/;
const RIGHTS = /^(?:(?:GA|GR|GW|GX|RC|SD|WD|WO|RP|WP|CC|DC|LC|SW|LO|DT|CR|FA|FR|FW|FX|KA|KR|KW|KX)+|0x[0-9A-Fa-f]{1,8})$/;
const SID = /^S-1-[0-9]+(?:-[0-9]+)+$/;
const ALIASES = new Set(
  "AA AC AN AO AP AS AU BA BG BO BU CA CD CG CN CO CY DA DC DD DG DU EA ED EK ER ES HA HI IS IU KA LA LG LS LU LW ME MP MS MU NO NS NU OW PA PO PS PU RA RC RD RE RM RO RS RU SA SI SO SS SU SY UD WD WR".split(" "),
);

/** Whether an access list lets nobody but Administrators and SYSTEM do more than read. */
function onlyOursWrite(list: string | null): boolean {
  if (list === null) return false;
  const head = /^D:(?:P|AR|AI)*/.exec(list);
  if (!head) return false;
  let rest = list.slice(head[0].length);
  while (rest !== "") {
    const entry = /^\(([^()]*)\)/.exec(rest);
    if (!entry) return false;
    rest = rest.slice(entry[0].length);
    const fields = entry[1]!.split(";");
    if (fields.length !== 6) return false;
    const [type, flags, rights, object, inherited, who] = fields as [string, string, string, string, string, string];
    if (type !== "A" && type !== "D") return false;
    if (!ACE_FLAGS.test(flags) || !RIGHTS.test(rights) || object !== "" || inherited !== "") return false;
    if (!SID.test(who) && !ALIASES.has(who)) return false;
    if (type === "A" && !WRITERS.has(who) && !READ_ONLY.has(rights)) return false;
  }
  return true;
}

/** Whether K is of us: Administrators or SYSTEM own it, and nobody else may write to it. */
export function stopRecordOurs(record: StopRecordFacts): boolean {
  return OWNERS.has(record.owner) && onlyOursWrite(record.accessList);
}

function holds(record: StopRecordFacts, name: StopValueName, account: StopAccountFacts | null): boolean {
  const want = STOP_VALUES[name];
  const value = record.values[name];
  if (value === null || value.kind !== want.kind) return false;
  if (typeof want.holds === "number") return value.data === want.holds;
  const live = account?.[want.holds] ?? null;
  return live !== null && value.data === live;
}

export type StopAccount = "unread" | "none" | "ours" | "foreign";
export type StopVerdict = "QUIET" | "WAIT" | "ONE";
export type StopReason =
  | "account-unread"
  | "account-foreign"
  | "account-missing"
  | "account-enabled"
  | "task-unread"
  | "task-on"
  | "record-unread"
  | "record-missing"
  | "record-not-ours"
  | "record-incomplete"
  | "record-other-account"
  | "record-other-password"
  | "this-start";

export type StopAnswer = {
  account: StopAccount;
  sid: string | null;
  enabled: boolean | null;
  answer: StopVerdict;
  against: StopReason[];
  errors: string[];
  /** The task as it was read; null when it was not. */
  task: StopTask | null;
  /** Whether K is there; null when it was not read. */
  record: boolean | null;
};

/** Decides from the facts of the script. */
export function decideStop(facts: StopFacts, stateThere: boolean): StopAnswer {
  const errors = PARTS.flatMap((part) => {
    const one = facts[part];
    return stopFailed(one) ? [one.error] : [];
  });
  const live = facts.account !== null && !stopFailed(facts.account) ? facts.account : null;
  const recordUnread = stopFailed(facts.record);
  const record = facts.record !== null && !stopFailed(facts.record) ? facts.record : null;
  const ours = record !== null && stopRecordOurs(record);

  let account: StopAccount;
  if (stopFailed(facts.account)) account = "unread";
  else if (live === null) account = "none";
  else if (live.description === STOP_DESCRIPTION) account = "ours";
  else if (recordUnread) account = "unread";
  else if (ours && holds(record!, "Sid", live)) account = "ours";
  else account = "foreign";

  const sid = live?.sid ?? null;
  const enabled = live?.enabled ?? null;
  const seen = {
    task: stopFailed(facts.task) ? null : facts.task,
    record: recordUnread ? null : facts.record !== null,
  };
  if ((account === "none" || account === "foreign") && !stateThere) {
    return { account, sid, enabled, answer: "QUIET", against: [], errors, ...seen };
  }

  const against: StopReason[] = [];
  if (account === "unread") against.push("account-unread");
  if (account === "foreign") against.push("account-foreign");
  if (account === "none") against.push("account-missing");
  if (live !== null && live.enabled) against.push("account-enabled");
  if (stopFailed(facts.task)) against.push("task-unread");
  if (facts.task === "present") against.push("task-on");
  if (recordUnread || stopFailed(facts.thisStart)) against.push("record-unread");
  if (facts.record === null) against.push("record-missing");
  if (record !== null) {
    if (!ours) against.push("record-not-ours");
    if (!holds(record, "Format", live) || !holds(record, "Complete", live)) against.push("record-incomplete");
    if (live !== null) {
      if (!holds(record, "Sid", live)) against.push("record-other-account");
      if (!holds(record, "PasswordLastSet", live)) against.push("record-other-password");
    }
  }
  if (facts.thisStart === true) against.push("this-start");

  const answer: StopVerdict = against.length === 0 ? "QUIET" : against.length === 1 && against[0] === "this-start" ? "WAIT" : "ONE";
  return { account, sid, enabled, answer, against, errors, ...seen };
}

/**
 * All that is left in the way is a task that could not be read. A restart does not make it readable. Beside an account of
 * somebody else that task can be theirs too.
 */
export const onlyTaskUnread = ({ account, task, against }: Pick<StopAnswer, "account" | "task" | "against">): boolean =>
  task === null && (account === "foreign" || (against.length === 1 && against[0] === "task-unread"));

/** How often the question is asked when a part of it could not be read, and how long it waits between. */
const ASKS = 3;
const ASK_AGAIN_MS = 250;

/** Asks the question through `run` and decides. What Windows could not say for a moment is no reason for another restart. */
export function stopQuestion({ run, stateThere }: { run: (body: string) => ExecResult; stateThere: boolean }): StopAnswer {
  for (let asked = 1; ; asked += 1) {
    const read = readStopFacts(run(stopQuestionBody()));
    const answer: StopAnswer =
      "error" in read
        ? { account: "unread", sid: null, enabled: null, answer: "ONE", against: ["account-unread", "task-unread", "record-unread"], errors: [read.error], task: null, record: null }
        : decideStop(read.facts, stateThere);
    const enough = answer.answer === "QUIET" && !onlyTaskUnread(answer);
    if (answer.errors.length === 0 || enough || asked === ASKS) return answer;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ASK_AGAIN_MS);
  }
}

// Step one and the enabling

/** The owner and the access list that K and V are made with. */
export const STOP_OWNER = ADMINISTRATORS;
export const STOP_ACCESS_LIST = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";

/** What the line with the SID of the account begins with. */
export const STOP_SID_MARK = "VERAX_STOP_SID:";

export type StopPlace = { account?: string; hive?: StopHive; key?: string };
export type StopSecurity = { owner?: string; accessList?: string };

function checkHive(hive: StopHive): void {
  if (!STOP_HIVES.includes(hive)) throw new Error(`no such hive of the registry: ${String(hive)}`);
}
function checkAccount(account: string): void {
  if (account === "" || /[\u0000-\u001f*?[\]]/.test(account)) throw new Error("no such name of an account");
}
function checkKey(key: string): void {
  if (key === "" || key.startsWith("\\") || key.endsWith("\\") || /[\u0000-\u001f]/.test(key)) throw new Error("no such key of the registry");
}
function checkSid(sid: string): void {
  if (!SID.test(sid)) throw new Error("no such SID");
}

const baseOf = (name: string, hive: StopHive): string =>
  `$${name} = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::${hive}, [Microsoft.Win32.RegistryView]::Registry64)`;

const thisStartOf = (key: string): string => `${key}\\${STOP_THIS_START}`;

/** The value that is written last and removed first. */
const LAST_VALUE: StopValueName = "Complete";
const lastValue = (): string => psQuoted(STOP_VALUE_NAMES.find((name) => name === LAST_VALUE)!);

/** `RegFlushKey` of Windows on the key `$flushed`, reached without a compiler. */
export function stopFlushCall(method = "RegFlushKey"): string {
  if (!/^[A-Za-z][A-Za-z0-9]*$/.test(method)) throw new Error("no such name of a method");
  return [
    "$native = [Microsoft.Win32.RegistryKey].Assembly.GetType('Microsoft.Win32.Win32Native')",
    "$flush = $null",
    `if ($null -ne $native) { $flush = $native.GetMethod('${method}', [Reflection.BindingFlags]'NonPublic, Static') }`,
    `if ($null -eq $flush) { throw 'The method ${method} of Microsoft.Win32.Win32Native is not there.' }`,
    "$flushedWith = $flush.Invoke($null, [object[]]@($flushed.Handle))",
    `if ($flushedWith -ne 0) { throw ('${method} gave ' + [string]$flushedWith + '.') }`,
  ].join("\n");
}

/** The flush that the scripts share: the whole hive is written through `SOFTWARE`, opened for reading. */
export function stopFlushBody({ hive = STOP_HIVE, method = "RegFlushKey" }: { hive?: StopHive; method?: string } = {}): string {
  checkHive(hive);
  return [
    "$flushBase = $null; $flushed = $null",
    "try {",
    baseOf("flushBase", hive),
    "$flushed = $flushBase.OpenSubKey('SOFTWARE', $false)",
    "if ($null -eq $flushed) { throw 'The key SOFTWARE of the registry is not there.' }",
    stopFlushCall(method),
    "} finally { if ($null -ne $flushed) { $flushed.Close() }; if ($null -ne $flushBase) { $flushBase.Close() } }",
  ].join("\n");
}

/** The two words that `stop-record-remove` prints: K was there, or it was not. */
export const STOP_RECORD_WAS = "VERAX_STOP_RECORD_WAS";
export const STOP_RECORD_NONE = "VERAX_STOP_RECORD_NONE";

/** The body of the script `stop-record-remove`: `Complete`, then V, then K, seen gone, the flush, and whether K was there. */
export function stopRecordRemoveBody({ hive = STOP_HIVE, key = STOP_KEY }: Omit<StopPlace, "account"> = {}): string {
  checkHive(hive);
  checkKey(key);
  const k = psQuoted(key);
  return [
    `$base = $null; $k = $null; $was = '${STOP_RECORD_NONE}'`,
    "try {",
    baseOf("base", hive),
    `$k = $base.OpenSubKey(${k}, $true)`,
    `if ($null -ne $k) { $was = '${STOP_RECORD_WAS}'; $k.DeleteValue(${lastValue()}, $false); $k.Close(); $k = $null }`,
    `$base.DeleteSubKeyTree(${psQuoted(thisStartOf(key))}, $false)`,
    `$base.DeleteSubKeyTree(${k}, $false)`,
    `$k = $base.OpenSubKey(${k}, $false)`,
    "if ($null -ne $k) { throw 'The registry key of the stopped service is still there.' }",
    "} finally { if ($null -ne $k) { $k.Close() }; if ($null -ne $base) { $base.Close() } }",
    stopFlushBody({ hive }),
    "[Console]::Out.WriteLine($was)",
  ].join("\n");
}

const PASSWORD_IN = [
  "$plain = [Console]::In.ReadLine()",
  "if ([string]::IsNullOrEmpty($plain)) { throw 'No password came for the account.' }",
  "$sec = ConvertTo-SecureString -String $plain -AsPlainText -Force",
  "$plain = $null",
];

/** `$user` is the account of that name, or `$null`. */
const lookUp = (account: string): string[] => [
  "$user = $null",
  `foreach ($one in Get-LocalUser) { if ($one.Name -eq ${psQuoted(account)}) { $user = $one } }`,
  "if ($null -eq $user) { throw 'The account is not there.' }",
];
const MUST_BE_OFF = "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }";
const MUST_BE_ON = "if ($user.Enabled -ne $true) { throw 'The account is not enabled.' }";
const SID_OUT = `[Console]::Out.WriteLine(('${STOP_SID_MARK}' + $sid))`;
const ACCOUNT_MODULES = psModuleImports(["Microsoft.PowerShell.Security", "Microsoft.PowerShell.LocalAccounts"]);

/** The body of the script `account-off`. The new password comes over stdin. */
export function accountOffBody({ account = STOP_ACCOUNT }: Pick<StopPlace, "account"> = {}): string {
  checkAccount(account);
  const name = psQuoted(account);
  return [
    ACCOUNT_MODULES,
    ...PASSWORD_IN,
    `Disable-LocalUser -Name ${name}`,
    ...lookUp(account),
    MUST_BE_OFF,
    "$sid = [string]$user.SID.Value",
    `Set-LocalUser -Name ${name} -Password $sec`,
    SID_OUT,
  ].join("\n");
}

/** The body of the script `account-off-new`. The password comes over stdin. */
export function accountOffNewBody({ account = STOP_ACCOUNT }: Pick<StopPlace, "account"> = {}): string {
  checkAccount(account);
  return [
    ACCOUNT_MODULES,
    ...PASSWORD_IN,
    `$sid = (New-LocalUser -Name ${psQuoted(account)} -Password $sec -Disabled -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description ${psQuoted(STOP_DESCRIPTION)}).SID.Value`,
    "Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue",
    ...lookUp(account),
    MUST_BE_OFF,
    "$sid = [string]$user.SID.Value",
    SID_OUT,
  ].join("\n");
}

/** The body of the script `account-enable`. */
export function accountEnableBody({ account = STOP_ACCOUNT }: Pick<StopPlace, "account"> = {}): string {
  checkAccount(account);
  return [psModuleImports(["Microsoft.PowerShell.LocalAccounts"]), `Enable-LocalUser -Name ${psQuoted(account)}`, ...lookUp(account), MUST_BE_ON].join("\n");
}

const LIVE = { sid: "$sid", passwordLastSet: "$set" } as const;

function writeValue(name: StopValueName): string {
  const { kind, holds } = STOP_VALUES[name];
  const data = typeof holds === "number" ? `[int]${holds}` : `[string]${LIVE[holds]}`;
  return `$k.SetValue(${psQuoted(name)}, ${data}, [Microsoft.Win32.RegistryValueKind]::${kind})`;
}

/**
 * The part of `stop-record-write` that makes K and V and writes the values. `$sid` and `$set` are those of the account.
 */
export function stopRecordMakeBody({
  hive = STOP_HIVE,
  key = STOP_KEY,
  owner = STOP_OWNER,
  accessList = STOP_ACCESS_LIST,
}: Omit<StopPlace, "account"> & StopSecurity = {}): string {
  checkHive(hive);
  checkKey(key);
  checkSid(owner);
  if (!/^D:[A-Za-z0-9;()\-]*$/.test(accessList)) throw new Error("no such access list");
  const k = psQuoted(key);
  const v = psQuoted(thisStartOf(key));
  const made = (options: "None" | "Volatile"): string =>
    `[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::${options}, $sec`;
  const seen = (path: string, what: string): string[] => [
    `$seen = $base.OpenSubKey(${path}, $false)`,
    `if ($null -eq $seen) { throw '${what} was not made.' }`,
    "$seen.Close(); $seen = $null",
  ];
  return [
    "$base = $null; $k = $null; $v = $null; $seen = $null",
    "try {",
    baseOf("base", hive),
    `$seen = $base.OpenSubKey(${k}, $false)`,
    "if ($null -ne $seen) { throw 'The registry key of the stopped service is there already.' }",
    `$owner = ${psQuoted(owner)}`,
    `$list = ${psQuoted(accessList)}`,
    "$sec = [System.Security.AccessControl.RegistrySecurity]::new()",
    "$sec.SetSecurityDescriptorSddlForm(('O:' + $owner + $list), [System.Security.AccessControl.AccessControlSections]'Owner, Access')",
    `$k = $base.CreateSubKey(${k}, ${made("None")})`,
    `$v = $k.CreateSubKey(${psQuoted(STOP_THIS_START)}, ${made("Volatile")})`,
    ...seen(k, "The registry key of the stopped service"),
    ...seen(v, "The registry key of this start"),
    ...STOP_VALUE_NAMES.map(writeValue),
    "} finally { foreach ($open in @($seen, $v, $k, $base)) { if ($null -ne $open) { $open.Close() } } }",
    stopFlushBody({ hive }),
  ].join("\n");
}

/** The body of the script `stop-record-write`. `sid` is the one that the account has to have. */
export function stopRecordWriteBody({
  sid,
  account = STOP_ACCOUNT,
  hive = STOP_HIVE,
  key = STOP_KEY,
  owner = STOP_OWNER,
  accessList = STOP_ACCESS_LIST,
}: { sid: string } & StopPlace & StopSecurity): string {
  checkSid(sid);
  checkAccount(account);
  return [
    psModuleImports(["Microsoft.PowerShell.LocalAccounts"]),
    ...lookUp(account),
    MUST_BE_OFF,
    "$sid = [string]$user.SID.Value",
    `if ($sid -cne ${psQuoted(sid)}) { throw 'The account has another SID.' }`,
    "if ($null -eq $user.PasswordLastSet) { throw 'The account has no date of its password.' }",
    "$set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)",
    stopRecordMakeBody({ hive, key, owner, accessList }),
  ].join("\n");
}

/** Runs the body of a script under the wrapper of the installer, with `stdin` when given. */
export type StopRun = (body: string, stdin?: string) => ExecResult;

export type StopCall = { ok: true } | { ok: false; code: number | null; error: string | null };

const toldBy = (ran: ExecResult): string | null => {
  const told = (ran.stderr ?? "").trim();
  return told !== "" ? told : null;
};

function oneCall(run: StopRun, body: string): StopCall {
  const ran = run(body);
  return ran.status === 0 ? { ok: true } : { ok: false, code: ran.status, error: toldBy(ran) };
}

export const RECORD_NOT_UNDERSTOOD = "The answer about the registry key was not understood.";

export type RecordRemoval = { ok: true; was: boolean } | Extract<StopCall, { ok: false }>;

/** Removes K, and says whether it was there. */
export function removeRecord({ run }: { run: StopRun }): RecordRemoval {
  const ran = run(stopRecordRemoveBody());
  if (ran.status !== 0) return { ok: false, code: ran.status, error: toldBy(ran) };
  const lines = (ran.stdout ?? "").split(/\r?\n/).filter((line) => line !== "");
  if (lines.length === 1 && lines[0] === STOP_RECORD_WAS) return { ok: true, was: true };
  if (lines.length === 1 && lines[0] === STOP_RECORD_NONE) return { ok: true, was: false };
  return { ok: false, code: ran.status, error: RECORD_NOT_UNDERSTOOD };
}

/** Enables the account before the registration. */
export function enableAccount({ run }: { run: StopRun }): StopCall {
  return oneCall(run, accountEnableBody());
}

export const ACCOUNT_NOT_UNDERSTOOD = "The answer about the account was not understood.";

/** The one SID that an account script printed, or null. */
function sidOf(stdout: string): string | null {
  const lines = stdout.split(/\r?\n/).filter((line) => line !== "");
  if (lines.length !== 1 || !lines[0]!.startsWith(STOP_SID_MARK)) return null;
  const sid = lines[0]!.slice(STOP_SID_MARK.length);
  return SID.test(sid) ? sid : null;
}

export type StepOneAt = "service" | "record" | "account" | "stopped";

export type StepOne =
  | { ok: true; sid: string; made: boolean; said: string }
  | { ok: false; at: StepOneAt; code: number | null; error: string | null; said: string; on: boolean | null; enabled: boolean | null };

export type StepOneInput = {
  run: StopRun;
  /** `stopService` of the installer, bound to the machine. */
  stopService: (io: InstallIo) => { code: number | null };
  /** A new password each time. */
  password: () => string;
  /** There is no account, and one has to be made. */
  made: boolean;
};

/** The last words that `stopService` writes after what the tools said. */
const STOP_SERVICE_END = ["the service still runs, or can be started\n", "whether the service runs could not be read\n"];

function serviceError(said: string): string | null {
  const end = STOP_SERVICE_END.find((words) => said.endsWith(words));
  const told = (end === undefined ? said : said.slice(0, -end.length)).trim();
  return told !== "" ? told : null;
}

/** Whether the service is on and the account enabled, from one question. */
function standsNow(run: StopRun): { on: boolean | null; enabled: boolean | null } {
  let read: ReturnType<typeof readStopFacts>;
  try {
    read = readStopFacts(run(stopQuestionBody()));
  } catch {
    return { on: null, enabled: null };
  }
  if ("error" in read) return { on: null, enabled: null };
  const { task, account } = read.facts;
  return {
    on: stopFailed(task) ? null : task === "present",
    enabled: account === null || stopFailed(account) ? null : account.enabled,
  };
}

/**
 * Switches the service and its account off and leaves the record that a restart makes true. It prints nothing and
 * gives no exit code. The first part that fails ends it.
 */
export function stepOne({ run, stopService, password, made }: StepOneInput): StepOne {
  const collected: string[] = [];
  const io: InstallIo = { stdout: { write: (s) => collected.push(s) }, stderr: { write: (s) => collected.push(s) } };
  const said = (): string => collected.join("");
  const failedAt = (at: StepOneAt, code: number | null, error: string | null): StepOne => ({ ok: false, at, code, error, said: said(), ...standsNow(run) });

  const service = stopService(io);
  if (service.code !== null) return failedAt("service", service.code, serviceError(said()));

  const record = removeRecord({ run });
  if (!record.ok) return failedAt("record", record.code, record.error);

  const secret = password();
  const account = run(made ? accountOffNewBody() : accountOffBody(), `${secret}\n`);
  if (account.status !== 0) {
    const told = toldBy(account);
    return failedAt("account", account.status, told !== null && secret !== "" ? told.replaceAll(secret, "***") : told);
  }
  const sid = sidOf(account.stdout ?? "");
  if (sid === null) return failedAt("account", account.status, ACCOUNT_NOT_UNDERSTOOD);

  const stopped = run(stopRecordWriteBody({ sid }));
  if (stopped.status !== 0) return failedAt("stopped", stopped.status, toldBy(stopped));

  return { ok: true, sid, made, said: said() };
}

// What a command says about the lock, the account and step one

/** K as a person reads it. */
export const STOP_KEY_SHOWN = `HKLM\\${STOP_KEY}`;

export const STOPPED_SINCE = "The service is stopped and its account is disabled since before the last restart.";
export const NOTHING_REMOVED = "Nothing was removed.";

/** The command that gives the account the description of Verax. */
export const STOP_DESCRIPTION_LINE = `Set-LocalUser -Name ${STOP_ACCOUNT} -Description ${psQuoted(STOP_DESCRIPTION)}`;

/** What a terminal would act on is written out. */
export const plainText = (text: string): string =>
  text.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
/** An error of a tool as one part of a sentence. */
const shown = (error: string): string => plainText(error.replace(/\r\n/g, "\n").trim());
const stopped = (text: string): string => (text.endsWith(".") ? text : `${text}.`);
const withError = (what: string, error: string | null): string => (error === null || error.trim() === "" ? `${what}.` : stopped(`${what}: ${shown(error)}`));

/** `text`, and below it the line to run next. */
export function thenRun(text: string, line: string): string {
  return `${text.endsWith("\n") ? text : `${text}\n`}Run: ${line}\n`;
}

/** What was collected by step one, ended with a line break. */
const collectedOf = (said: string): string => (said === "" || said.endsWith("\n") ? said : `${said}\n`);

export function lockText(lock: Exclude<CommandLock, { held: true }>, line: string): string {
  if (lock.why === "busy") return thenRun("Another verax install or uninstall is running. Wait until it has ended.", line);
  const at = plainText(lock.path.replace(/\n/g, "\\n"));
  if (lock.why === "foreign") return thenRun(`${at} is not of Verax. Move it.`, line);
  return thenRun(withError(`${at} could not be opened`, lock.error.message), line);
}

export function markerUnreadText(error: string, line: string): string {
  return thenRun(`${withError("The install marker could not be read", error)} Nothing was removed. Mend this.`, line);
}

/** Why a command stops the service once more: something could not be read. Empty when all was. */
export function partsUnreadText({ errors }: Pick<StopAnswer, "errors">): string {
  const error = errors[0];
  return error === undefined ? "" : `${withError("Whether the service is off could not be read whole, so this run stops it", error)}\n`;
}

const whyUnread = (error: string | undefined): string =>
  error === undefined || error === STOP_NOT_UNDERSTOOD || error.trim() === "" ? "" : ` ${stopped(shown(error))}`;

export function accountUnreadText(answer: Pick<StopAnswer, "errors">, line: string): string {
  return thenRun(`The account ${STOP_ACCOUNT} could not be read.${whyUnread(answer.errors[0])} Nothing was removed.`, line);
}

export function taskUnreadText(answer: Pick<StopAnswer, "errors">, line: string): string {
  // The errors come in the order of `PARTS`, and the task is the last of them.
  return thenRun(`The scheduled task Verax Body could not be read.${whyUnread(answer.errors.at(-1))} Nothing was changed. A restart is not needed for this.`, line);
}

export function foreignAccountText(line: string): string {
  return thenRun(
    `There is an account ${STOP_ACCOUNT}, and neither its description nor the registry says that Verax made it. If verax install made it and somebody has changed its description since, run\n${STOP_DESCRIPTION_LINE}\nIf it is somebody else's, give that account another name.`,
    line,
  );
}

export function recordStaysText(failed: Extract<StopCall, { ok: false }>, line: string): string {
  const error = failed.error ?? `powershell exit ${failed.code ?? 1}`;
  return thenRun(`Everything else is done. ${withError(`The registry key ${STOP_KEY_SHOWN} could not be removed`, error)} Remove it.`, line);
}

/** What the screen says when Windows has to be restarted. `removes`: the command is a full uninstall. */
export function restartText({ said, made, removes, line }: { said: string; made: boolean; removes: boolean; line: string }): string {
  const words = [
    `Nothing has been removed. The service is stopped. Its account ${STOP_ACCOUNT} is disabled and has a new password that is kept nowhere.`,
    ...(made ? ["There was no such account, so one was made for this."] : []),
    ...(removes ? ["After the restart the same line removes Verax, this account included."] : []),
    "Save the line below and restart Windows (Restart, not Shut down). Then sign in with the same account, open PowerShell as administrator and run it.",
  ];
  return `${collectedOf(said)}${thenRun(words.join(" "), line)}`;
}

function failedAtText({ at, error }: Extract<StepOne, { ok: false }>, made: boolean): string {
  switch (at) {
    case "service":
      return error === null || error.trim() === "" ? "The service could not be confirmed stopped within the time allowed." : withError("Stopping the service failed", error);
    case "record":
      return withError(`Removing the registry key ${STOP_KEY_SHOWN} failed`, error);
    case "account":
      return withError(`${made ? "Making" : "Disabling"} the account ${STOP_ACCOUNT} failed`, error);
    case "stopped":
      return withError(`Writing the registry key ${STOP_KEY_SHOWN} failed`, error);
  }
}

/** What a command says when step one, as its first half, failed. */
export function stepFailedText(failed: Extract<StepOne, { ok: false }>, { made, line }: { made: boolean; line: string }): string {
  const service = failed.on === null ? "Whether the service runs could not be asked." : failed.on ? "The service runs or can be started." : "The service is stopped.";
  const account = failed.enabled === null ? "Its account is not there, or it could not be asked." : failed.enabled ? "Its account is enabled." : "Its account is disabled.";
  return `${collectedOf(failed.said)}${thenRun([failedAtText(failed, made), "Nothing has been removed.", service, account].join("\n"), line)}`;
}
