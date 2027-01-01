import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";

import { type ExecResult, type InstallIo, runUninstall, sameLine, stopService, systemToolName, windowsPowerShellArgv, windowsServicePassword } from "../packages/body/src/install.ts";
import {
  decideStop,
  LOCK_EXCLUSIVE,
  openCommandLock,
  readStopFacts,
  removeRecord,
  restartText,
  stepOne,
  type StopFacts,
  stopQuestion,
  stopQuestionBody,
  stopRecordRemoveBody,
} from "../packages/body/src/windows-service-stop.ts";
import { getentAnswer, heldLock, namesUnder, treeDigest } from "./install-machine.ts";
import { cutOf, cutThrough, type Extra, type Fake, type Ran, type Shot, SWITCHED_OFF, type SwitchedOff, typedAgain, uninstalled, windowsInstall, windowsMachine, windowsNow } from "./install-windows.ts";
import { callMatcher } from "./install-windows-calls.ts";
import { type Note, touches } from "./install-windows-notes.ts";
import type { Key } from "./install-windows-power.ts";
import { serviceState } from "./service-state.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
// An uninstall is stopped at each of its calls, and at each the power goes: one of the two before the call and the other after it,
// by turns. What comes after is cut once more, in the same way: over all the first cuts, each of its calls once. With
// VERAX_EVERY_FAULT=1 it is both before and after, and each second cut comes after each first one.
const EVERY = process.env.VERAX_EVERY_FAULT === "1";
const CUTS_MS = EVERY ? 7_200_000 : 600_000;

const LOCK = "verax-command-6f0c1be2a94d7358.lock";
const LOCK_NOTE = `/files/${LOCK}`;
const STATE = "/data/Verax/state";
const MARKER = "/data/Verax/install.json";
const K = "HKLM\\SOFTWARE\\Verax\\ServiceStopped";
const OURS = "Verax body service account";
const PASSWORD = "Abcdefghijkmnopqrstuvwxyz2345678";
const SINCE = "The service is stopped and its account is disabled since before the last restart.\n";
const SET_LOCAL_USER = "Set-LocalUser -Name verax-svc -Description 'Verax body service account'";
const CLI = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const FULL = ["uninstall"];
const KEEP = ["uninstall", "--keep-state"];
const BOTH = [FULL, KEEP];

const runLine = (argv: readonly string[]): string => `Run: ${CLI} ${argv.join(" ")}\n`;
const restartSaid = (argv: readonly string[], made = false): string =>
  [
    "Nothing has been removed. The service is stopped. Its account verax-svc is disabled and has a new password that is kept nowhere.",
    ...(made ? ["There was no such account, so one was made for this."] : []),
    ...(argv.includes("--keep-state") ? [] : ["After the restart the same line removes Verax, this account included."]),
    "Save the line below and restart Windows (Restart, not Shut down). Then sign in with the same account, open PowerShell as administrator and run it.",
  ].join(" ") + `\n${runLine(argv)}`;
const foreignSaid = (argv: readonly string[]): string =>
  `There is an account verax-svc, and neither its description nor the registry says that Verax made it. If verax install made it and somebody has changed its description since, run\n${SET_LOCAL_USER}\nIf it is somebody else's, give that account another name.\n${runLine(argv)}`;
const busySaid = (argv: readonly string[]): string => `Another verax install or uninstall is running. Wait until it has ended.\n${runLine(argv)}`;
const scriptFailed = (message: string): string => `verax-ps-error: ${message}\n${message}\n${message}`;

async function withMachine(body: (on: Fake) => Promise<void> | void): Promise<void> {
  const on = await windowsInstall();
  try {
    await body(on);
  } catch (err) {
    await on.close().catch(() => undefined);
    throw err;
  }
  await on.close();
}

const gone = (at: string): void => rmSync(at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
const drop = (shot: Shot): void => gone(shot.at);
const markerOf = (on: Fake): string => join(dirname(on.state), "install.json");
const lockOf = (on: Fake): string => join(on.files, LOCK);
const notesOf = (on: Fake, run: number): Note[] => on.notes.filter((note) => note.run === run);
const toolsOf = (on: Fake, run: number): string[] => notesOf(on, run).filter((note) => note.kind === "tool").map((note) => note.op);
const installOf = (on: Fake): string[] => ["install", "--port", String(on.port), "--no-panel"];

async function install(on: Fake, argv = installOf(on)): Promise<void> {
  const said = await typedAgain(on, argv);
  assert.equal(said.code, 0, said.err);
}

function keyFor(on: Fake): Key {
  return {
    owner: "S-1-5-32-544",
    accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
    values: {
      Format: { kind: "dword", data: 1 },
      Sid: { kind: "string", data: on.account.sid },
      PasswordLastSet: { kind: "string", data: String(on.account.passwordLastSet) },
      Complete: { kind: "dword", data: 1 },
    },
  };
}
const kOf = (on: Fake): Key | null => on.registry.now().K;

function step(on: Fake): void {
  const done = stepOne({
    run: (body, stdin) => on.does(windowsPowerShellArgv(body), stdin),
    stopService: (io: InstallIo) => stopService("win32", (argv, stdin) => on.does(argv, stdin), io),
    password: windowsServicePassword,
    made: false,
  });
  assert.equal(done.ok, true, JSON.stringify(done));
}

/** Step one and a restart: the next run begins under QUIET. */
function quieted(on: Fake): void {
  step(on);
  on.power.restart();
  assert.equal(on.safe().q, true);
}

const schtasks = (on: Fake, ...words: string[]): void => assert.equal(on.does(["C:\\Windows\\System32\\schtasks.exe", ...words]).status, 0);

async function keptNow(on: Fake): Promise<void> {
  await install(on);
  const said = await uninstalled(on, KEEP);
  assert.equal(said.code, 0, said.err);
  on.power.restart();
}

async function kept0140(on: Fake): Promise<void> {
  await keptNow(on);
  assert.equal(on.registry.remove("K").ok, true);
  assert.equal(on.accounts.enable().status, 0);
  on.power.restart();
}

async function byK(on: Fake): Promise<void> {
  await keptNow(on);
  await install(on, [...installOf(on), "--force"]);
  assert.equal(on.registry.put("K", keyFor(on)).ok, true);
  assert.equal(on.accounts.set({ description: "changed" }).status, 0);
  on.power.restart();
}

const account = (on: Fake, description = OURS, disabled = false): void =>
  assert.equal(on.accounts.create({ password: PASSWORD, disabled, description }).status, 0);

/** Every name below the machine's two directories, and the record and the task. */
function leftBy(on: Fake): { names: string[]; record: unknown; task: boolean } {
  const names: string[] = [];
  for (const top of [on.data, on.files]) {
    if (!existsSync(top)) continue;
    for (const name of namesUnder(top)) {
      if (name.endsWith(".tmp")) continue;
      const at = join(top, name);
      names.push(`${at.slice(on.root.length + 1).replaceAll("\\", "/")}${lstatSync(at).isDirectory() ? "/" : ""}`);
    }
  }
  let record: unknown = null;
  if (existsSync(markerOf(on))) {
    const { installedAt: _, ...rest } = JSON.parse(readFileSync(markerOf(on), "utf8")) as Record<string, string>;
    record = { ...rest, codeDir: rest.codeDir!.replace(on.root, ""), stateDir: rest.stateDir!.replace(on.root, "") };
  }
  return { names: names.sort(), record, task: on.task.there };
}

/** The bytes of the state, the code directory, the token directory and the record. */
function bytesOf(on: Fake): string {
  const out: string[] = [];
  for (const top of [on.state, on.codeDir, on.tokenDir, markerOf(on)]) {
    const there = lstatSync(top, { throwIfNoEntry: false });
    if (there === undefined) {
      out.push(`${top} none`);
      continue;
    }
    const all = there.isDirectory() ? ["", ...readdirSync(top, { recursive: true, encoding: "utf8" }).sort()] : [""];
    for (const name of all) {
      const at = name === "" ? top : join(top, name);
      const st = lstatSync(at);
      out.push(`${at} ${st.isDirectory() ? "dir" : st.isSymbolicLink() ? "link" : readFileSync(at).toString("base64")}`);
    }
  }
  return out.join("\n");
}

const machineOf = (on: Fake): unknown => ({ account: { ...on.account }, task: { ...on.task }, keys: on.registry.now(), program: on.program() });

/** Each note that touches the state has q or q0, but for the one look for stateThere right before the question. */
function safeNotes(on: Fake, run: number, where = ""): void {
  const notes = notesOf(on, run);
  const asked = notes.findIndex((note) => note.op === "stop-question");
  const early = notes.flatMap((note, n) => (touches(note, STATE) && !note.q && !note.q0 ? [[n, note.op, note.path, note.run]] : []));
  const look = asked > 0 && notes[asked - 1]!.path === STATE && !notes[asked - 1]!.q && !notes[asked - 1]!.q0 ? [[asked - 1, "lstatSync", STATE, run]] : [];
  // A run cut before the question may have made that look last.
  const cut = asked < 0 && early.length === 1 && early[0]![0] === notes.length - 1 ? [[notes.length - 1, "lstatSync", STATE, run]] : [];
  assert.deepEqual(early, [...look, ...cut], `${where}: work in the state too early`);
}

function unchanged(on: Fake, said: Ran, before: string, where = ""): void {
  assert.equal(bytesOf(on), before, `${where}: files changed before the restart`);
  const changes = notesOf(on, said.run).filter((note) => note.kind === "change").map((note) => `${note.op} ${note.path}`);
  assert.deepEqual(changes, [`openSync ${LOCK_NOTE}`], where);
  assert.equal(existsSync(lockOf(on)), false, where);
}

async function waited(on: Fake, argv: string[], where = ""): Promise<Ran> {
  const before = bytesOf(on);
  const machine = machineOf(on);
  const said = await on.run(argv);
  assert.equal(said.code, 3010, `${where}: ${said.err}`);
  assert.equal(said.out, "", where);
  assert.equal(said.err, restartSaid(argv), where);
  unchanged(on, said, before, where);
  assert.deepEqual(toolsOf(on, said.run), ["whoami", "stop-question"], where);
  assert.deepEqual(machineOf(on), machine, where);
  safeNotes(on, said.run, where);
  return said;
}

// What 0.14.0 leaves, taken from the base once.
const RECORD = { version: "0.14.0", codeDir: "\\files\\Verax", stateDir: "\\data\\Verax\\state", source: "registry", createdAccount: true, accountSid: "S-1-5-21-5" };
const ROOT_LEFT = ["data/Verax/", "data/Verax/agent-token/", "data/Verax/install.json"];
const STATE_LEFT = [
  "data/Verax/state/",
  "data/Verax/state/install-health-nonce",
  "data/Verax/state/local-issuer/",
  "data/Verax/state/local-issuer/agent.token",
  "data/Verax/state/local-issuer/jwks.json",
  "data/Verax/state/local-issuer/key.pem",
  "data/Verax/state/policy.json",
  "data/Verax/state/verax.env",
];
type Left = ReturnType<typeof leftBy>;
const LEFT = {
  removed: { names: ROOT_LEFT, record: RECORD, task: false },
  kept: { names: [...ROOT_LEFT, ...STATE_LEFT], record: RECORD, task: false },
  keptPanel: { names: [...ROOT_LEFT, ...STATE_LEFT, "data/Verax/state/panel-identity.pem"].sort(), record: RECORD, task: false },
  theirs: { names: ["data/Verax/", "data/Verax/state/", "data/Verax/state/data.db"], record: null, task: false },
  empty: { names: [], record: null, task: false },
} satisfies Record<string, Left>;

type Half = { codes: number[]; left: Left; account: boolean; k: boolean; stayed?: boolean };
type Start = { name: string; make: (on: Fake) => Promise<void> | void; full: Half; keep: Half; made?: boolean };

const healthy = (left: Left, stayed = false): Pick<Start, "full" | "keep"> => ({
  full: { codes: [3010, 0, 0], left: LEFT.removed, account: false, k: false, stayed },
  keep: { codes: [3010, 0, 0], left, account: true, k: true, stayed },
});
const twice = (codes: number[], full: Left, keep: Left, after: [boolean, boolean] = [true, true]): Pick<Start, "full" | "keep"> => ({
  full: { codes, left: full, account: false, k: false },
  keep: { codes, left: keep, account: after[0], k: after[1] },
});

const STARTS: Start[] = [
  { name: "a healthy service with the panel", make: (on) => install(on, ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)]), ...healthy(LEFT.keptPanel) },
  { name: "a healthy service without the panel", make: (on) => install(on), ...healthy(LEFT.kept) },
  { name: "a healthy service with a program that stays", make: async (on) => (await install(on), on.stays()), ...healthy(LEFT.kept, true) },
  {
    name: "a healthy service whose task is ended and switched off, the account enabled",
    make: async (on) => {
      await install(on);
      schtasks(on, "/Change", "/TN", "Verax Body", "/DISABLE");
      schtasks(on, "/End", "/TN", "Verax Body");
      assert.deepEqual([on.program(), on.account.enabled], [null, true]);
    },
    ...healthy(LEFT.kept),
  },
  { name: "a state that this version has kept, after a restart", make: keptNow, ...twice([0], LEFT.removed, LEFT.kept) },
  { name: "a state that 0.14.0 has kept", make: kept0140, ...twice([3010, 0], LEFT.removed, LEFT.kept) },
  {
    name: "a state of Verax and no account",
    make: async (on) => {
      await kept0140(on);
      assert.equal(on.accounts.remove().status, 0);
      on.power.restart();
    },
    made: true,
    ...twice([3010, 0], LEFT.removed, LEFT.kept),
  },
  {
    name: "a state with a file in it and nothing that shows an install, and no account",
    make: (on) => {
      mkdirSync(on.state, { recursive: true });
      writeFileSync(join(on.state, "data.db"), "theirs");
    },
    made: true,
    full: { codes: [3010, 0, 3010, 0], left: LEFT.theirs, account: false, k: false },
    keep: { codes: [3010, 0, 0], left: LEFT.theirs, account: true, k: true },
  },
  { name: "an account of ours, enabled, no K, and no state", make: (on) => account(on), ...twice([3010, 0], LEFT.empty, LEFT.empty) },
  {
    name: "a record alone",
    make: async (on) => {
      await install(on);
      assert.equal((await uninstalled(on, FULL)).code, 0);
      on.power.restart();
    },
    ...twice([0], LEFT.removed, LEFT.removed, [false, false]),
  },
  { name: "nothing at all", make: () => undefined, ...twice([0], LEFT.empty, LEFT.empty, [false, false]) },
  { name: "K alone", make: (on) => void assert.equal(on.registry.put("K", keyFor(on)).ok, true), ...twice([0, 0], LEFT.empty, LEFT.empty, [false, true]) },
  { name: "a service installed again after step one, known by K alone", make: byK, ...twice([3010, 0], LEFT.removed, LEFT.kept) },
];

async function follow(on: Fake, argv: string[], start: Start, half: Half): Promise<Ran[]> {
  const where = `${start.name}: ${argv.join(" ")}`;
  const runs: Ran[] = [];
  let done = false;
  for (const code of half.codes) {
    if (code === 3010) done = false;
    const before = bytesOf(on);
    const was = { account: { ...on.account }, k: kOf(on) };
    const made = !on.account.exists;
    const said = await on.run(argv);
    runs.push(said);
    assert.equal(said.code, code, `${where}: ${said.out}${said.err}`);
    safeNotes(on, said.run, where);
    assert.equal(existsSync(lockOf(on)), false, where);
    if (code === 3010) {
      assert.equal(said.out, "", where);
      assert.equal(said.err, restartSaid(argv, made), where);
      if (start.made) assert.ok(said.err.includes("one was made for this"), where);
      unchanged(on, said, before, where);
      await waited(on, argv, where);
      on.power.restart();
      continue;
    }
    if (was.account.exists && was.account.description === OURS) assert.ok(said.out.startsWith(SINCE), `${where}: ${said.out}`);
    if (argv === KEEP && was.account.exists) {
      const { sid, enabled, passwordLastSet } = on.account;
      assert.deepEqual({ sid, enabled, passwordLastSet }, { sid: was.account.sid, enabled: was.account.enabled, passwordLastSet: was.account.passwordLastSet }, where);
      assert.deepEqual(kOf(on), was.k, where);
    }
    if (argv === KEEP && !was.account.exists) assert.deepEqual(kOf(on), was.k, where);
    assert.deepEqual(leftBy(on), half.left, where);
    assert.equal(on.account.exists, half.account, `${where}: account`);
    if (half.account) assert.equal(on.account.enabled, false, where);
    assert.equal(kOf(on) !== null, half.k, `${where}: K`);
    assert.equal(on.staying(), null, where);
    assert.equal(on.program(), null, where);
    if (done && argv === FULL) assert.equal(said.out, "nothing to remove\n", where);
    done = true;
  }
  return runs;
}

describe("what each start of a Windows uninstall gives", { skip: ON_WINDOWS }, () => {
  it("a word that it does not know: its line, 78, and nothing is changed", () =>
    withMachine(async (on) => {
      await install(on);
      const usage = "verax uninstall [--keep-state]\n";
      for (const [argv, line] of [
        [["uninstall", "state"], usage],
        [["uninstall", "--keep-state", "now"], usage],
        [["uninstall", "--keep-stat"], "flag-unknown:--keep-stat\n"],
      ] as const) {
        const where = argv.join(" ");
        const was = [bytesOf(on), machineOf(on)];
        const said = await on.run([...argv]);
        assert.deepEqual([said.code, said.err, said.out], [78, line, ""], where);
        assert.deepEqual(notesOf(on, said.run).filter((note) => note.kind === "change"), [], where);
        assert.deepEqual([bytesOf(on), machineOf(on)], was, where);
      }
    }));

  for (const start of STARTS) {
    it(start.name, () =>
      withMachine(async (on) => {
        await start.make(on);
        const shot = on.picture();
        for (const [argv, half] of [[FULL, start.full], [KEEP, start.keep]] as const) {
          await on.putBack(shot);
          if (half.stayed) assert.equal(on.staying(), on.account.sid);
          const runs = await follow(on, argv, start, half);
          if (start.name === "K alone" && argv === FULL) {
            assert.ok(runs[0]!.out.endsWith(`removed: registry key ${K}\n`), runs[0]!.out);
            assert.equal(runs[1]!.out, "nothing to remove\n");
          }
        }
      }));
  }

  it("a healthy service, no K, the description changed: 78, and after the line of the text 3010, 0", () =>
    withMachine(async (on) => {
      await install(on);
      assert.equal(on.accounts.set({ description: "changed" }).status, 0);
      const shot = on.picture();
      for (const [argv, half] of [[FULL, twice([3010, 0], LEFT.removed, LEFT.kept).full], [KEEP, twice([3010, 0], LEFT.removed, LEFT.kept).keep]] as const) {
        await on.putBack(shot);
        const machine = machineOf(on);
        const said = await on.run(argv);
        assert.deepEqual([said.code, said.out, said.err], [78, "", foreignSaid(argv)]);
        assert.deepEqual(machineOf(on), machine);
        safeNotes(on, said.run);
        assert.equal(on.accounts.set({ description: OURS }).status, 0);
        await follow(on, argv, STARTS[1]!, half);
      }
    }));

  it("the same, and K cannot be read: 1", () =>
    withMachine(async (on) => {
      await install(on);
      assert.equal(on.accounts.set({ description: "changed" }).status, 0);
      assert.equal(on.registry.put("K", keyFor(on)).ok, true);
      for (const argv of BOTH) {
        const machine = machineOf(on);
        // It is asked three times, and there is no V.
        for (let asked = 0; asked < 3; asked += 1) on.registry.next("look", "denied");
        const said = await on.run(argv);
        assert.deepEqual([said.code, said.out, said.err], [1, "", `The account verax-svc could not be read. Requested registry access is not allowed. Nothing was removed.\n${runLine(argv)}`]);
        assert.deepEqual(machineOf(on), machine);
        assert.deepEqual(toolsOf(on, said.run), ["whoami", "stop-question", "stop-question", "stop-question"]);
        safeNotes(on, said.run);
      }
    }));

  it("an account of somebody else alone: as 0.14.0", () =>
    withMachine(async (on) => {
      account(on, "somebody else", true);
      on.power.restart();
      const machine = machineOf(on);
      const full = await on.run(FULL);
      assert.deepEqual([full.code, full.out, full.err], [0, "nothing to remove\n", "account verax-svc stays: no record says that verax install made it. If it is from an install, and no file here belongs to it any more, delete it: C:\\Windows\\System32\\net.exe user verax-svc /delete\n"]);
      const keep = await on.run(KEEP);
      assert.deepEqual([keep.code, keep.out, keep.err], [0, "nothing to remove\n", ""]);
      assert.deepEqual(machineOf(on), machine);
      assert.deepEqual(leftBy(on), LEFT.empty);
      for (const said of [full, keep]) safeNotes(on, said.run);
    }));

  it("waits after fast startup", () =>
    withMachine(async (on) => {
      await install(on);
      const shot = on.picture();
      for (const argv of BOTH) {
        await on.putBack(shot);
        assert.equal((await on.run(argv)).code, 3010);
        on.power.fastStartup();
        await waited(on, argv);
        on.power.restart();
        const said = await on.run(argv);
        assert.equal(said.code, 0, said.err);
        safeNotes(on, said.run);
      }
    }));
});

type Fault = ExecResult | true;
const failed = (status: number, stderr = "refused\n"): ExecResult => ({ status, stdout: "", stderr });

/** The name of each call of a run, and an answer for those that `answer` names. */
function calls(on: Fake, answer: (name: string, n: number, argv: string[], stdin?: string) => Fault | false = () => false) {
  const matcher = callMatcher(on.root);
  const names: string[] = [];
  const fails: NonNullable<Extra["fails"]> = (_, argv, stdin) => {
    const name = matcher.find(argv, stdin, on.account.sid, false)[0]!.call.name;
    names.push(name);
    return answer(name, names.length - 1, argv, stdin);
  };
  return { names, fails };
}

async function namesOf(on: Fake, argv: string[]): Promise<{ said: Ran; names: string[] }> {
  const seen = calls(on);
  const said = await on.run(argv, { fails: seen.fails });
  return { said, names: seen.names };
}

/** Answers the stop question with these changes of its facts. */
function questioned(on: Fake, change: (facts: StopFacts) => void): Extra {
  const seen = calls(on, (name, _, argv) => {
    if (name !== "stop-question") return false;
    const read = readStopFacts(on.does(argv));
    assert.ok("facts" in read);
    change(read.facts);
    return { status: 0, stdout: `VERAX_STOP_QUESTION:${Buffer.from(JSON.stringify(read.facts)).toString("base64")}\r\n`, stderr: "" };
  });
  return { fails: seen.fails };
}

async function overFs<T>(name: string, make: (there: (...args: unknown[]) => unknown) => (...args: unknown[]) => unknown, body: () => Promise<T>): Promise<T> {
  const patched = fs as unknown as Record<string, (...args: unknown[]) => unknown>;
  const there = patched[name]!;
  patched[name] = make(there);
  syncBuiltinESMExports();
  try {
    return await body();
  } finally {
    patched[name] = there;
    syncBuiltinESMExports();
  }
}

const refusing = <T>(path: string, code: string, body: () => Promise<T>): Promise<T> =>
  overFs(
    "openSync",
    (there) => (...args) => {
      if (String(args[0]) === path) throw Object.assign(new Error(`${code}: refused, open '${path}'`), { code });
      return there(...args);
    },
    body,
  );

function link(on: Fake, at: string): string {
  const to = join(on.root, "elsewhere");
  mkdirSync(to, { recursive: true });
  writeFileSync(join(to, "theirs.txt"), "theirs");
  symlinkSync(to, at, "junction");
  return at;
}
const linkIn = (on: Fake, dir: string): string => link(on, join(dir, "elsewhere"));
function tokenLink(on: Fake): string {
  gone(on.tokenDir);
  mkdirSync(dirname(on.tokenDir), { recursive: true });
  return link(on, on.tokenDir);
}
const reparse = (at: string): string => `refusing: ${at} is a reparse point. Move it, then run the same command; nothing was removed\n`;
const notOfInstall = (at: string): string =>
  `refusing: ${at} is not of the install, or was changed after it, and an uninstall removes the whole directory. Move it; if verax.env names it, write its new path there; nothing was removed\n`;

function editMarker(on: Fake, change: (marker: Record<string, unknown>) => void): void {
  const marker = JSON.parse(readFileSync(markerOf(on), "utf8")) as Record<string, unknown>;
  change(marker);
  writeFileSync(markerOf(on), `${JSON.stringify(marker, null, 2)}\n`);
}

/** A run of the product on this machine whose tools a test may answer itself, with both streams in one list. */
async function direct(on: Fake, argv: string[], own: (argv: string[]) => ExecResult | null = () => null) {
  const all: [string, string][] = [];
  const code = await runUninstall(argv, {
    platform: "win32",
    env: { ProgramData: on.data, ProgramFiles: on.files, USERPROFILE: join(on.root, "home"), USERNAME: "operator", USERDOMAIN: "DESKTOP" },
    windowsMachineRoots: { programData: on.data, programFiles: on.files },
    elevated: () => true,
    codeProbe: () => false,
    exec: (words, stdin) => own(words) ?? on.does(words, stdin),
    io: { stdout: { write: (s: string) => all.push(["out", s]) }, stderr: { write: (s: string) => all.push(["err", s]) } },
  });
  const of = (stream: string): string => all.filter(([one]) => one === stream).map(([, s]) => s).join("");
  return { code, all, out: of("out"), err: of("err") };
}

describe("the three facts more", () => {
  const facts = (more: Partial<StopFacts> = {}): StopFacts => ({
    account: { sid: "S-1-5-21-5", description: OURS, enabled: false, passwordLastSet: "1" },
    record: null,
    thisStart: false,
    task: "missing",
    ...more,
  });
  const record = { owner: "S-1-5-32-544", accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)", values: { Format: null, Sid: null, PasswordLastSet: null, Complete: null } };

  it("gives the task and whether K is there, and null for a part that was not read", () => {
    for (const task of ["missing", "stopped", "present"] as const) assert.equal(decideStop(facts({ task }), true).task, task);
    assert.equal(decideStop(facts({ task: { error: "x" } }), true).task, null);
    assert.equal(decideStop(facts(), true).record, false);
    assert.equal(decideStop(facts({ record }), true).record, true);
    assert.equal(decideStop(facts({ record: { error: "x" } }), true).record, null);
    assert.equal(decideStop(facts({ thisStart: { error: "x" } }), true).record, false);
    const exception = decideStop(facts({ account: null, task: "present", record }), false);
    assert.deepEqual(exception, { account: "none", sid: null, enabled: null, answer: "QUIET", against: [], errors: [], task: "present", record: true });
    const unread = stopQuestion({ run: () => failed(1, "no\n"), stateThere: true });
    assert.deepEqual([unread.task, unread.record], [null, null]);
  });

  it("says whether K was there when it is removed, and takes no other answer", () => {
    const said = (stdout: string, status = 0, stderr = "") => removeRecord({ run: () => ({ status, stdout, stderr }) });
    assert.deepEqual(said("VERAX_STOP_RECORD_WAS\r\n"), { ok: true, was: true });
    assert.deepEqual(said("VERAX_STOP_RECORD_NONE\r\n"), { ok: true, was: false });
    for (const other of ["", "yes\r\n", "VERAX_STOP_RECORD_WAS\r\nVERAX_STOP_RECORD_NONE\r\n", " VERAX_STOP_RECORD_WAS\r\n"]) {
      assert.deepEqual(said(other), { ok: false, code: 0, error: "The answer about the registry key was not understood." }, other);
    }
    assert.deepEqual(said("VERAX_STOP_RECORD_WAS\r\n", 5, "denied\n"), { ok: false, code: 5, error: "denied" });
  });

  it("removes K on the machine with the operations of before", { skip: ON_WINDOWS }, () =>
    withMachine((on) => {
      const run = (body: string) => on.does(windowsPowerShellArgv(body));
      assert.deepEqual(removeRecord({ run }), { ok: true, was: false });
      on.registry.put("K", keyFor(on));
      on.operations.length = 0;
      assert.deepEqual(removeRecord({ run }), { ok: true, was: true });
      assert.deepEqual(on.operations.map((one) => one.operation), ["look-K", "remove-Complete", "remove-V", "remove-K", "look-K-gone", "flush"]);
      assert.equal(kOf(on), null);
    }));

  it("prints with the real script whether K was there", { skip: ON_WINDOWS }, () => {
    const key = `Software\\verax-uninstall-test-${process.pid}-${Date.now()}`;
    const real = (body: string): ExecResult => {
      const [file, ...args] = windowsPowerShellArgv(body);
      const ran = spawnSync(file!, args, { encoding: "utf8", windowsHide: true, timeout: 60_000 });
      return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
    };
    const remove = (): ExecResult => real(stopRecordRemoveBody({ hive: "CurrentUser", key }));
    try {
      assert.equal(real(`[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('${key}').Close()`).status, 0);
      assert.deepEqual(removeRecord({ run: remove }), { ok: true, was: true });
      assert.deepEqual(removeRecord({ run: remove }), { ok: true, was: false });
    } finally {
      real(`[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('${key}', $false)`);
    }
  });

  it("takes no other answer of stop-record-remove in step one", { skip: ON_WINDOWS }, () =>
    withMachine(async (on) => {
      await install(on);
      const said = await on.run(FULL, { fails: calls(on, (name) => (name === "stop-record-remove" ? { status: 0, stdout: "", stderr: "" } : false)).fails });
      assert.deepEqual([said.code, said.out, said.err], [1, "", `Removing the registry key ${K} failed: The answer about the registry key was not understood.\nNothing has been removed.\nThe service is stopped.\nIts account is enabled.\n${runLine(FULL)}`]);
      assert.ok(!toolsOf(on, said.run).includes("account-off"));
    }));
});

describe("the order of a Windows uninstall", { skip: ON_WINDOWS }, () => {
  it("takes the lock, reads the record, asks who invokes, looks at the state, asks the question and then refuses or goes on", () =>
    withMachine(async (on) => {
      await install(on);
      const said = await on.run(KEEP);
      assert.equal(said.code, 3010, said.err);
      const notes = notesOf(on, said.run);
      const at = (op: string, path?: string): number => {
        const n = notes.findIndex((note) => note.op === op && (path === undefined || note.path === path));
        assert.ok(n >= 0, `${op} ${path ?? ""}`);
        return n;
      };
      const order = [
        at("lstatSync", "/files"),
        at("lstatSync", LOCK_NOTE),
        at("openSync", LOCK_NOTE),
        at("lstatSync", MARKER),
        at("readSync", MARKER),
        at("whoami"),
        at("lstatSync", STATE),
        at("stop-question"),
        at("readFileSync", "/files/Verax/MANIFEST.sha256"),
        at("lstatSync", "/data/Verax/agent-token/S-1-5-21-1"),
        at("task-lookup"),
        at("stop-record-remove"),
      ];
      assert.deepEqual(order, [...order].sort((a, b) => a - b));
      assert.equal(notes.filter((note) => note.op === "stop-question").length, 1);
      assert.equal(notes.filter((note) => note.op === "readSync" && note.path === MARKER).length, 1);
      assert.deepEqual(toolsOf(on, said.run), ["whoami", "stop-question", "task-lookup", "task-disable", "task-end", "task-lookup", "stop-record-remove", "account-off", "stop-record-write"]);
      on.power.restart();
      const quiet = await on.run(KEEP);
      assert.equal(quiet.code, 0, quiet.err);
      const later = notesOf(on, quiet.run);
      assert.equal(later.filter((note) => note.op === "stop-question").length, 1);
      // As often as 0.14.0 reads it.
      assert.equal(later.filter((note) => note.op === "readSync" && note.path === MARKER).length, 3);
      const asked = later.findIndex((note) => note.op === "stop-question");
      assert.equal(later[asked - 1]!.path, STATE);
      assert.ok(later.findIndex((note) => note.op === "sddl-batch") > asked);
      assert.ok(!toolsOf(on, quiet.run).includes("stop-record-remove"));
    }));

  it("lets the earlier of two reasons speak", () =>
    withMachine(async (on) => {
      await install(on);
      const shot = on.picture();
      const foreignFile = join(on.codeDir, "theirs.txt");

      // A wrong flag before the lock.
      writeFileSync(lockOf(on), "theirs");
      const flag = await on.run(["uninstall", "--nope"]);
      assert.deepEqual([flag.code, flag.err], [78, "flag-unknown:--nope\n"]);
      // The lock before the record.
      const locked = await refusing(markerOf(on), "EACCES", () => on.run(FULL));
      assert.deepEqual([locked.code, locked.err], [1, `${lockOf(on)} is not of Verax. Move it.\n${runLine(FULL)}`]);
      gone(lockOf(on));
      // The record before the account.
      on.accounts.set({ description: "changed" });
      const marker = await refusing(markerOf(on), "EACCES", () => on.run(FULL));
      assert.deepEqual([marker.code, marker.out, marker.err], [1, "", `The install marker could not be read: EACCES: refused, open '${markerOf(on)}'. Nothing was removed. Mend this.\n${runLine(FULL)}`]);
      assert.deepEqual(toolsOf(on, marker.run), []);
      // The account before an early refusal.
      writeFileSync(foreignFile, "theirs");
      const foreign = await on.run(KEEP);
      assert.deepEqual([foreign.code, foreign.err], [78, foreignSaid(KEEP)]);
      const unread = await on.run(KEEP, questioned(on, (facts) => void (facts.account = { error: "Access is denied." })));
      assert.deepEqual([unread.code, unread.err], [1, `The account verax-svc could not be read. Access is denied. Nothing was removed.\n${runLine(KEEP)}`]);
      on.accounts.set({ description: OURS });
      // A foreign file before a link in the code directory.
      const inCode = linkIn(on, on.codeDir);
      const token = tokenLink(on);
      const first = await on.run(KEEP);
      assert.deepEqual([first.code, first.out, first.err], [78, "", notOfInstall(inCode)]);
      // A link in the code directory before one in the token directory.
      const second = await on.run(FULL);
      assert.deepEqual([second.code, second.out, second.err], [78, "", reparse(inCode)]);
      gone(inCode);
      const third = await on.run(FULL);
      assert.deepEqual([third.code, third.out, third.err], [78, "", reparse(token)]);
      assert.equal(on.program() !== null, true);
      for (const said of [flag, locked, marker, foreign, unread, first, second, third]) safeNotes(on, said.run);
      await on.putBack(shot);
    }));

  it("refuses a foreign file in the code directory under --keep-state before step one, and with a full uninstall after the restart", () =>
    withMachine(async (on) => {
      await install(on);
      const file = join(on.codeDir, "theirs.txt");
      writeFileSync(file, "theirs");
      const shot = on.picture();
      const one = await on.run(KEEP);
      assert.deepEqual([one.code, one.out, one.err], [78, "", notOfInstall(file)]);
      assert.equal(existsSync(lockOf(on)), false);
      assert.equal(on.task.runs, true);
      assert.equal(on.account.enabled, true);
      assert.equal(kOf(on), null);
      safeNotes(on, one.run);

      step(on);
      const machine = machineOf(on);
      const wait = await on.run(KEEP);
      assert.deepEqual([wait.code, wait.out, wait.err], [78, "", notOfInstall(file)]);
      assert.equal(existsSync(lockOf(on)), false);
      assert.deepEqual(machineOf(on), machine);
      safeNotes(on, wait.run);

      await on.putBack(shot);
      const full = await uninstalled(on, FULL);
      assert.equal(full.first?.code, 3010);
      assert.deepEqual([full.code, full.err], [0, ""]);
      assert.deepEqual(leftBy(on), LEFT.removed);
      safeNotes(on, full.first!.run);
      safeNotes(on, full.run);
    }));

  it("names links in the code and the token directory before the restart, and one in the state after it", () =>
    withMachine(async (on) => {
      await install(on);
      const shot = on.picture();
      const cases: { name: string; make: () => { code?: string; token?: string; state?: string } }[] = [
        { name: "code", make: () => ({ code: linkIn(on, on.codeDir) }) },
        { name: "token", make: () => ({ token: tokenLink(on) }) },
        { name: "state", make: () => ({ state: linkIn(on, on.state) }) },
        { name: "code and token", make: () => ({ code: linkIn(on, on.codeDir), token: tokenLink(on) }) },
        { name: "code and state", make: () => ({ code: linkIn(on, on.codeDir), state: linkIn(on, on.state) }) },
        { name: "token and state", make: () => ({ token: tokenLink(on), state: linkIn(on, on.state) }) },
      ];
      for (const one of cases) {
        for (const argv of BOTH) {
          await on.putBack(shot);
          const made = one.make();
          const where = `${one.name}: ${argv.join(" ")}`;
          const said = await on.run(argv);
          safeNotes(on, said.run, where);
          const early = made.code ?? made.token;
          if (early !== undefined) {
            const words = made.code !== undefined && argv === KEEP ? notOfInstall(made.code) : reparse(early);
            assert.deepEqual([said.code, said.out, said.err], [78, "", words], where);
            assert.equal(on.task.runs, true, where);
            continue;
          }
          assert.equal(said.code, 3010, `${where}: ${said.err}`);
          on.power.restart();
          const later = await on.run(argv);
          assert.deepEqual([later.code, later.out, later.err], [78, SINCE, reparse(made.state!)], where);
          safeNotes(on, later.run, where);
        }
      }
      assert.equal(readFileSync(join(on.root, "elsewhere", "theirs.txt"), "utf8"), "theirs");
    }));

  it("looks into a code directory that only verax.env shows to be of an install under QUIET", () =>
    withMachine(async (on) => {
      await install(on);
      gone(markerOf(on));
      gone(on.codeDir);
      mkdirSync(on.codeDir);
      const at = linkIn(on, on.codeDir);
      const shot = on.picture();

      const keep = await uninstalled(on, KEEP);
      assert.equal(keep.first?.code, 3010, keep.err);
      assert.deepEqual([keep.code, keep.out, keep.err], [78, SINCE, reparse(at)]);
      safeNotes(on, keep.first!.run);
      safeNotes(on, keep.run);

      await on.putBack(shot);
      const full = await uninstalled(on, FULL);
      assert.equal(full.first?.code, 3010, full.err);
      assert.equal(full.code, 0, full.err);
      assert.equal(full.err, `${on.codeDir} stays: nothing in it says that verax install made it. If it is from an install that was stopped, delete it\n`);
      assert.equal(lstatSync(at).isSymbolicLink(), true);
      assert.equal(existsSync(on.state), false);
      safeNotes(on, full.first!.run);
      safeNotes(on, full.run);
    }));

  it("looks into a code directory that the record shows to be of an install before the restart under --keep-state", () =>
    withMachine(async (on) => {
      await install(on);
      gone(on.codeDir);
      mkdirSync(on.codeDir);
      const at = linkIn(on, on.codeDir);
      const keep = await on.run(KEEP);
      assert.deepEqual([keep.code, keep.out, keep.err], [78, "", reparse(at)]);
      assert.equal(on.task.runs, true);
      const full = await uninstalled(on, FULL);
      assert.equal(full.first?.code, 3010);
      assert.equal(full.code, 0, full.err);
      assert.equal(lstatSync(at).isSymbolicLink(), true);
    }));
});

describe("nothing was removed under QUIET", { skip: ON_WINDOWS }, () => {
  const lookupFails = (on: Fake): Extra => ({ fails: calls(on, (name) => (name === "task-lookup" ? failed(5) : false)).fails });

  it("says it once behind the line of step 7", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      for (const argv of BOTH) {
        const said = await direct(on, argv, (words) => (callMatcher(on.root).find(words, undefined, on.account.sid, false)[0]?.call.name === "task-lookup" ? failed(5) : null));
        assert.equal(said.code, 5, said.err);
        assert.deepEqual(said.all[0], ["out", SINCE]);
        assert.equal(said.out, SINCE);
        assert.equal(said.err, "powershell exit 5: refused\nwhether the service runs could not be read\nNothing was removed.\n");
      }
      const file = join(on.codeDir, "theirs.txt");
      writeFileSync(file, "theirs");
      const refused = await on.run(KEEP);
      assert.deepEqual([refused.code, refused.out, refused.err], [78, SINCE, notOfInstall(file)]);
      gone(file);
      const thrown = await on.run(FULL, { fails: calls(on, (name) => {
        if (name === "task-lookup") throw Object.assign(new Error("EIO: disk"), { code: "EIO" });
        return false;
      }).fails });
      assert.deepEqual([thrown.code, thrown.out, thrown.err], [1, SINCE, "verax uninstall stopped: EIO: disk\nrun the same command again: it goes on from there\nNothing was removed.\n"]);
    }));

  it("counts a removal by itself, also where what stays sets the count of today", () =>
    withMachine(async (on) => {
      await keptNow(on);
      // The verdict sets `any`, and nothing went.
      gone(on.state);
      const matcher = callMatcher(on.root);
      let asked = 0;
      const said = await direct(on, FULL, (words) => {
        const name = matcher.find(words, undefined, on.account.sid, false)[0]?.call.name;
        if (name === "service-sid-noninteractive") return { status: 0, stdout: "", stderr: "" };
        if (name === "service-sid-or-none") asked += 1;
        return null;
      });
      assert.equal(asked, 1);
      assert.equal(said.code, 1, said.err);
      assert.ok(said.out.includes("not removing account verax-svc: live SID unknown"), said.out);
      assert.equal(said.err, "the account could not be read; run verax uninstall again\nNothing was removed.\n");
    }));

  it("does not say it when something was removed", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const shot = on.picture();
      const said = await on.run(FULL, { fails: calls(on, (name) => (name === "account-delete" ? failed(2) : false)).fails });
      assert.equal(said.code, 2, said.err);
      assert.ok(said.out.includes("removed: scheduled task Verax Body\n"), said.out);
      assert.ok(!said.err.includes("Nothing was removed."), said.err);

      // A part of a directory went before the removal failed.
      await on.putBack(shot);
      on.stop();
      let taken = "";
      on.watch({
        change: (step) => {
          const name = /^(?:rmSync|rmdirSync|unlinkSync) \/files\/Verax\/([^/]+)/.exec(step)?.[1];
          if (name === undefined) return undefined;
          taken ||= name;
          return name === taken ? undefined : "EACCES";
        },
      });
      let part: Ran;
      try {
        part = await on.run(FULL);
      } finally {
        on.watch(null);
      }
      assert.equal(part.code, 1, part.err);
      assert.ok(part.err.startsWith("rm exit 1: "), part.err);
      assert.ok(!part.err.includes("Nothing was removed."), part.err);
      assert.equal(existsSync(join(on.codeDir, taken)), false);
      assert.equal(existsSync(on.codeDir), true);

      // A file deeper in a directory went, and the names at its top are as before.
      await on.putBack(shot);
      on.stop();
      const top = readdirSync(on.codeDir).sort();
      let deeper = "";
      on.watch({
        change: (step) => {
          const [, op, at] = /^(rmSync|rmdirSync|unlinkSync) (\/files\/Verax\/.+)$/.exec(step) ?? [];
          if (at === undefined) return undefined;
          if (op === "unlinkSync" && deeper === "" && at.split("/").length > 4) {
            deeper = at;
            return undefined;
          }
          return "EACCES";
        },
      });
      try {
        part = await on.run(FULL);
      } finally {
        on.watch(null);
      }
      assert.equal(part.code, 1, part.err);
      assert.ok(part.err.startsWith("rm exit 1: "), part.err);
      assert.notEqual(deeper, "");
      assert.equal(existsSync(join(on.root, deeper)), false);
      assert.deepEqual(readdirSync(on.codeDir).sort(), top);
      assert.ok(!part.err.includes("Nothing was removed."), part.err);
    }));

  it("does not say it when it cannot tell what a removal took", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const shot = on.picture();
      // Each reading of the directory fails once, in a run in which the removal takes one part of it and then fails.
      const partly: number[] = [];
      for (let nth = 1; ; nth += 1) {
        await on.putBack(shot);
        on.stop();
        let [taken, reads] = ["", 0];
        on.watch({
          look: (step) => step === "readdirSync /files/Verax" && (reads += 1) === nth,
          change: (step) => {
            const name = /^(?:rmSync|rmdirSync|unlinkSync) \/files\/Verax(?:\/([^/]+))?/.exec(step);
            if (name === null) return undefined;
            taken ||= name[1] ?? "";
            return name[1] !== undefined && name[1] === taken ? undefined : "EACCES";
          },
        });
        let part: Ran;
        try {
          part = await on.run(FULL);
        } finally {
          on.watch(null);
        }
        if (reads < nth) break;
        assert.notEqual(part.code, 0, part.err);
        if (taken === "" || existsSync(join(on.codeDir, taken))) continue;
        partly.push(nth);
        assert.ok(!part.err.includes("Nothing was removed."), `reading ${nth} failed, and ${taken} is gone: ${part.err}`);
      }
      assert.ok(partly.length >= 2, `readings that failed in a run that removed something: ${partly.join(", ")}`);
    }));

  it("counts a module directory that went", () =>
    withMachine(async (on) => {
      await keptNow(on);
      gone(on.state);
      const dir = join(on.files, "node_modules");
      mkdirSync(dir);
      editMarker(on, (marker) => void (marker.parentModuleDirs = [dir]));
      const said = await on.run(FULL, { fails: calls(on, (name) => (name === "account-delete" ? failed(2) : false)).fails });
      assert.equal(said.code, 2, said.err);
      assert.equal(existsSync(dir), false);
      assert.ok(!said.out.includes("removed: "), said.out);
      assert.ok(!said.err.includes("Nothing was removed."), said.err);
    }));

  it("says neither without an account of ours", () =>
    withMachine(async (on) => {
      const said = await on.run(FULL, lookupFails(on));
      assert.deepEqual([said.code, said.out, said.err], [5, "", "powershell exit 5: refused\nwhether the service runs could not be read\n"]);
      account(on, "somebody else", true);
      on.power.restart();
      const theirs = await on.run(FULL, lookupFails(on));
      assert.deepEqual([theirs.code, theirs.out, theirs.err], [5, "", "powershell exit 5: refused\nwhether the service runs could not be read\n"]);
    }));
});

describe("the account of a Windows uninstall", { skip: ON_WINDOWS }, () => {
  for (const argv of BOTH) {
    const name = argv.join(" ");
    it(`goes on with ours and with none: ${name}`, () =>
      withMachine(async (on) => {
        const none = await on.run(argv);
        assert.deepEqual([none.code, none.out, none.err], [0, "nothing to remove\n", ""]);
        account(on);
        const ours = await on.run(argv);
        assert.deepEqual([ours.code, ours.err], [3010, restartSaid(argv)]);
        assert.ok(toolsOf(on, ours.run).includes("account-off"));
      }));

    it(`stops at an account that cannot be read: ${name}`, () =>
      withMachine(async (on) => {
        await install(on);
        const machine = machineOf(on);
        const cases: [ExecResult, string][] = [
          [failed(1, "Access is denied.\r\n"), " Access is denied."],
          [{ status: 0, stdout: "something\r\n", stderr: "" }, ""],
          [failed(3010, ""), ""],
        ];
        for (const [answer, why] of cases) {
          const said = await on.run(argv, { fails: calls(on, (call) => (call === "stop-question" ? answer : false)).fails });
          assert.deepEqual([said.code, said.out, said.err], [1, "", `The account verax-svc could not be read.${why} Nothing was removed.\n${runLine(argv)}`]);
          assert.deepEqual(toolsOf(on, said.run), ["whoami", "stop-question", "stop-question", "stop-question"]);
          assert.deepEqual(machineOf(on), machine);
        }
      }));

    it(`refuses an account of somebody else with each of the four things alone: ${name}`, () =>
      withMachine(async (on) => {
        account(on, "somebody else", true);
        on.power.restart();
        const shot = on.picture();
        const things: [string, () => Extra | void][] = [
          ["state", () => void mkdirSync(on.state, { recursive: true })],
          ["code", () => void mkdirSync(on.codeDir, { recursive: true })],
          ["task stopped", () => void Object.assign(on.task, { there: true, enabled: false })],
          ["task present", () => void Object.assign(on.task, { there: true, enabled: true })],
          ["record", () => {
            mkdirSync(dirname(markerOf(on)), { recursive: true });
            writeFileSync(markerOf(on), JSON.stringify({ version: "0.14.0", codeDir: on.codeDir }));
          }],
          ["another install.json", () => {
            mkdirSync(dirname(markerOf(on)), { recursive: true });
            writeFileSync(markerOf(on), "{}");
          }],
        ];
        for (const [thing, make] of things) {
          await on.putBack(shot);
          const extra = make() ?? {};
          const machine = machineOf(on);
          const said = await on.run(argv, extra);
          assert.deepEqual([said.code, said.out, said.err], [78, "", foreignSaid(argv)], thing);
          assert.deepEqual(toolsOf(on, said.run), ["whoami", "stop-question"], thing);
          assert.deepEqual(machineOf(on), machine, thing);
          safeNotes(on, said.run, thing);
        }
        await on.putBack(shot);
        const alone = await on.run(argv);
        assert.deepEqual([alone.code, alone.out], [0, "nothing to remove\n"]);
        assert.equal(on.account.exists, true);
      }));
  }

  it("removes the account of the question whatever the record says", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const shot = on.picture();
      const records: [string, () => void][] = [
        ["without a SID", () => editMarker(on, (marker) => void delete marker.accountSid)],
        ["a false SID", () => editMarker(on, (marker) => void (marker.accountSid = "S-1-5-21-99"))],
        ["no createdAccount", () => editMarker(on, (marker) => void (marker.createdAccount = false))],
        ["none", () => gone(markerOf(on))],
      ];
      for (const [what, make] of records) {
        await on.putBack(shot);
        make();
        const said = await on.run(FULL);
        assert.deepEqual([said.code, said.err], [0, ""], what);
        assert.ok(said.out.includes("removed: account verax-svc\n"), `${what}: ${said.out}`);
        assert.equal(on.account.exists, false, what);
      }
    }));

  it("leaves an account that became another one after the question", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const asked = on.account.sid;
      const said = await on.run(FULL, {
        fails: calls(on, (name) => {
          if (name === "service-sid-or-none") on.account.sid = "S-1-5-21-77";
          return false;
        }).fails,
      });
      assert.equal(said.code, 0, said.err);
      assert.ok(said.out.includes(`not removing account verax-svc: live SID S-1-5-21-77 does not match the SID that was asked before ${asked}\n`), said.out);
      assert.deepEqual([on.account.exists, on.account.sid], [true, "S-1-5-21-77"]);
      assert.equal(kOf(on), null);
    }));

  it("says nothing of an account of ours without a record that stays", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      gone(markerOf(on));
      const asked = on.account.sid;
      const said = await on.run(FULL, {
        fails: calls(on, (name) => {
          if (name === "service-sid-or-none") on.account.sid = "S-1-5-21-77";
          return false;
        }).fails,
      });
      assert.deepEqual([said.code, said.err], [0, ""]);
      assert.ok(said.out.includes(`not removing account verax-svc: live SID S-1-5-21-77 does not match the SID that was asked before ${asked}\n`), said.out);
    }));

  it("keeps what 0.14.0 does where there is no account", () =>
    withMachine(async (on) => {
      await install(on);
      on.stop();
      on.accounts.remove();
      gone(on.state);
      on.power.restart();
      const said = await on.run(FULL);
      assert.equal(said.code, 0, said.err);
      assert.equal(said.out, `already absent: scheduled task Verax Body\nremoved: ${on.codeDir}\nalready absent: ${on.state}\nremoved: ${on.tokenDir}\nalready absent: account verax-svc\n`);
      assert.equal(said.err, "");
      assert.ok(!toolsOf(on, said.run).includes("stop-record-remove"));
    }));

  it("gives the module directories the SID of the record", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const dir = join(on.files, "node_modules");
      mkdirSync(dir);
      writeFileSync(join(dir, "theirs.txt"), "theirs");
      editMarker(on, (marker) => {
        marker.accountSid = "S-1-5-21-99";
        marker.parentModuleDirs = [dir];
      });
      const given: string[][] = [];
      const said = await direct(on, FULL, (words) => {
        if (!words.includes("/remove:g")) return null;
        given.push(words.slice(1));
        return { status: 0, stdout: "", stderr: "" };
      });
      assert.equal(said.code, 0, said.err);
      assert.deepEqual(given, [[dir, "/remove:g", "*S-1-5-21-99"]]);
      assert.equal(on.account.exists, false);
    }));
});

describe("K under QUIET", { skip: ON_WINDOWS }, () => {
  it("goes last, and only where it may be there", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const said = await on.run(FULL);
      assert.equal(said.code, 0, said.err);
      assert.equal(toolsOf(on, said.run).at(-1), "stop-record-remove");
      const notes = notesOf(on, said.run);
      // After K is gone the root is listed once, for files that have the name of a settings copy.
      const lastK = notes.map((note) => note.op).lastIndexOf("stop-record-remove");
      assert.ok(lastK >= 0, said.err);
      assert.equal(notes.at(-1)!.op, "readdirSync");
      assert.equal(String(notes.at(-1)!.path).replaceAll("\\", "/").endsWith("/data/Verax"), true, String(notes.at(-1)!.path));
      assert.equal(lastK < notes.length - 1, true);
      assert.ok(said.out.endsWith(`removed: account verax-svc\nremoved: registry key ${K}\n`), said.out);

      const none = await on.run(FULL);
      assert.ok(!toolsOf(on, none.run).includes("stop-record-remove"));

      const unread = await on.run(FULL, questioned(on, (facts) => void (facts.record = { error: "no" })));
      assert.deepEqual([unread.code, unread.out, unread.err], [0, "nothing to remove\n", ""]);
      assert.equal(toolsOf(on, unread.run).at(-1), "stop-record-remove");
    }));

  it("says nothing of a K that was not there", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const said = await on.run(FULL, {
        fails: calls(on, (name) => {
          if (name === "account-delete") assert.equal(on.registry.remove("K").ok, true);
          return false;
        }).fails,
      });
      assert.equal(said.code, 0, said.err);
      assert.equal(toolsOf(on, said.run).at(-1), "stop-record-remove");
      assert.ok(said.out.endsWith("removed: account verax-svc\n"), said.out);
    }));

  it("stays when an earlier step ends the uninstall", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      const said = await on.run(FULL, { fails: calls(on, (name) => (name === "account-delete" ? failed(2) : false)).fails });
      assert.equal(said.code, 2);
      assert.notEqual(kOf(on), null);
      assert.ok(!toolsOf(on, said.run).includes("stop-record-remove"));
    }));

  it("tells what went before it, and then that it stays", () =>
    withMachine(async (on) => {
      await install(on);
      quieted(on);
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const said = await direct(on, FULL);
      assert.equal(said.code, 1, said.err);
      const text = `Everything else is done. The registry key ${K} could not be removed: ${scriptFailed("stopped before remove-K")}. Remove it.\n${runLine(FULL)}`;
      assert.equal(said.err, text);
      assert.deepEqual(said.all.at(-1), ["err", text]);
      assert.ok(said.all.slice(0, -1).every(([stream]) => stream === "out"));
      assert.ok(said.out.endsWith("removed: account verax-svc\n"), said.out);

      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const again = await on.run(FULL);
      const absent = ["scheduled task Verax Body", on.codeDir, on.state, on.tokenDir, "account verax-svc"].map((what) => `already absent: ${what}\n`).join("");
      assert.deepEqual([again.code, again.out, again.err], [1, absent, text]);
      const last = await on.run(FULL);
      assert.equal(last.code, 0, last.err);
      assert.ok(last.out.endsWith(`removed: registry key ${K}\n`), last.out);
    }));

  it("says nothing after its line also where nothing else went", () =>
    withMachine(async (on) => {
      await keptNow(on);
      gone(on.state);
      // The account went between the question and its removal.
      const matcher = callMatcher(on.root);
      const said = await direct(on, FULL, (words) => {
        const name = matcher.find(words, undefined, on.account.sid, false)[0]?.call.name;
        if (name === "service-sid-or-none") on.accounts.remove();
        return name === "stop-record-remove" ? failed(5, "") : null;
      });
      assert.equal(said.code, 1, said.err);
      assert.equal(said.err, `Everything else is done. The registry key ${K} could not be removed: powershell exit 5. Remove it.\n${runLine(FULL)}`);
    }));
});

type Ending = "stop" | "power";

async function cutRun(on: Fake, argv: string[], call: number, after: boolean, how: Ending): Promise<SwitchedOff> {
  try {
    await on.run(argv, { cutAt: { call, after, event: (power) => (how === "power" ? power.cut() : undefined) } });
  } catch (err) {
    assert.equal((err as Error).message, SWITCHED_OFF);
    const off = err as SwitchedOff;
    safeNotes(on, off.run, `cut ${call}`);
    assert.equal(existsSync(lockOf(on)), false);
    return off;
  }
  assert.fail(`call ${call} was not cut`);
}

/** The words of the last whole Run: line, or the same ones. */
function nextOf(err: string, argv: string[]): string[] {
  const found = /^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)\n(?![\s\S])/m.exec(err);
  return found ? found[1]!.split(" ") : argv;
}

/** Goes on as a person does until the command ends with 0. Gives the restarts. */
async function until0(on: Fake, argv: string[], where: string, from = ""): Promise<number> {
  let restarts = 0;
  let words = nextOf(from, argv);
  for (let n = 0; n < 6; n += 1) {
    const said = await on.run(words);
    safeNotes(on, said.run, where);
    if (said.code === 0) return restarts;
    if (said.code === 3010) {
      restarts += 1;
      on.power.restart();
    } else if (said.code === 78 && said.err.includes(`\n${SET_LOCAL_USER}\n`)) {
      assert.equal(on.accounts.set({ description: OURS }).status, 0);
    } else assert.fail(`${where}: ${said.code} ${said.out}${said.err}`);
    words = nextOf(said.err, argv);
  }
  assert.fail(`${where}: did not end`);
}

const moments = (call: number, how: Ending): boolean[] => (EVERY ? [false, true] : [(call % 2 === 1) === (how === "stop")]);

function triedAll(calls: number, cuts: number, seconds: string[], could: Set<string>): void {
  assert.equal(cuts, EVERY ? calls * 2 : calls);
  assert.deepEqual([...could].filter((name) => !seconds.includes(name)), [], `not tried, of ${could.size} second cuts`);
  assert.ok(could.size >= calls / 2, `${could.size} second cuts after ${cuts}`);
}

for (const argv of BOTH) {
  for (const how of ["stop", "power"] as const) {
    for (const half of [0, 1] as const) {
      it(`${argv.join(" ")}: a ${how} at each call of run ${half + 1}, and once more in the run after it`, { skip: ON_WINDOWS, timeout: CUTS_MS }, () =>
        withMachine(async (on) => {
          await install(on);
          const start = on.picture();
          const first = calls(on);
          const second = calls(on);
          const whole = await uninstalled(on, argv, { fails: first.fails, second: { fails: second.fails } });
          assert.equal(whole.code, 0, whole.err);
          const left = leftBy(on);
          const offset = half === 0 ? 0 : first.names.length;
          const count = (half === 0 ? first : second).names.length;
          assert.ok(count > 0);
          let cuts = 0;
          const seconds: string[] = [];
          const could = new Set<string>();
          for (let i = 0; i < count; i += 1) {
            for (const after of moments(i, how)) {
              const where = `call ${offset + i} ${after ? "after" : "before"}`;
              if (EVERY) console.log(where);
              await on.putBack(start);
              const at = cutOf(offset + i, first.names.length);
              assert.deepEqual(at, { run: half, call: i });
              if (at.run === 1) {
                assert.equal((await on.run(argv)).code, 3010);
                on.power.restart();
              }
              const off = await cutRun(on, argv, at.call, after, how);
              cuts += 1;
              const of = at.run === 0 ? whole.first! : whole;
              assert.ok(of.out.startsWith(off.out) && of.err.startsWith(off.err), where);
              const then = on.picture();
              const next = await namesOf(on, nextOf(off.err, argv));
              safeNotes(on, next.said.run, where);
              await on.putBack(then);
              const restarts = await until0(on, argv, where, off.err);
              assert.ok(half + restarts <= 2, `${where}: ${restarts}`);
              assert.deepEqual(leftBy(on), left, where);
              const all = next.names.flatMap((_, call) => moments(call, how).map((later) => ({ call, later, name: `${call} ${later}` })));
              for (const { name } of all) could.add(name);
              const fresh = all.filter(({ name }) => !seconds.includes(name));
              const many = Math.max(12, Math.ceil(all.length / 8));
              const tried = EVERY ? all : fresh.filter((_, n) => n % Math.ceil(Math.max(fresh.length, 1) / many) === 0);
              for (const { call, later } of tried) {
                const inner = `${where}, then ${call} ${later ? "after" : "before"}`;
                await on.putBack(then);
                const again = await cutRun(on, argv, call, later, how);
                const more = await until0(on, argv, inner, again.err);
                assert.ok(half + more <= 2, `${inner}: ${more}`);
                assert.deepEqual(leftBy(on), left, inner);
                assert.equal(on.account.exists, argv === KEEP, inner);
                assert.equal(kOf(on) !== null, argv === KEEP, inner);
              }
              seconds.push(...tried.map(({ name }) => name));
              drop(then);
              on.notes.length = 0;
            }
          }
          triedAll(count, cuts, seconds, could);
        }));
    }
  }
}

describe("failures of a Windows uninstall", { skip: ON_WINDOWS }, () => {
  it("asks for the description where an account known by K alone lost K", () =>
    withMachine(async (on) => {
      await byK(on);
      const start = on.picture();
      for (const argv of BOTH) {
        await on.putBack(start);
        const { said, names } = await namesOf(on, argv);
        assert.equal(said.code, 3010, said.err);
        const from = names.indexOf("stop-record-remove");
        const to = names.indexOf("stop-record-write");
        assert.ok(from > 0 && to > from);
        for (let n = 0; n < names.length; n += 1) {
          for (const after of [false, true]) {
            for (const how of ["stop", "power"] as const) {
              const where = `${argv.join(" ")} ${n} ${after} ${how}`;
              await on.putBack(start);
              const off = await cutRun(on, argv, n, after, how);
              const between = (n > from && n < to) || (n === from && after) || (n === to && !after);
              if (between) {
                const next = await on.run(argv);
                assert.deepEqual([next.code, next.out, next.err], [78, "", foreignSaid(argv)], where);
                safeNotes(on, next.run, where);
                assert.equal(on.accounts.set({ description: OURS }).status, 0);
              }
              assert.ok((await until0(on, argv, where, off.err)) <= 2, where);
              on.notes.length = 0;
            }
          }
        }
      }
    }));

  const stepText = (argv: string[], at: string, service: string, who: string, said = ""): string =>
    `${said}${at}\nNothing has been removed.\n${service}\n${who}\n${runLine(argv)}`;

  it("says the whole text of each part of step one that fails", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      for (const argv of BOTH) {
        await on.putBack(start);
        const service = await on.run(argv, { fails: calls(on, (name) => (name === "task-disable" ? failed(5) : false)).fails });
        assert.deepEqual([service.code, service.out, service.err], [5, "", stepText(argv, "Stopping the service failed: schtasks exit 5: refused.", "The service runs or can be started.", "Its account is enabled.", "schtasks exit 5: refused\nthe service still runs, or can be started\n")]);

        await on.putBack(start);
        on.stopAt({ script: "stop-record-remove", operation: "flush", how: "before" });
        const record = await on.run(argv);
        assert.deepEqual([record.code, record.out, record.err], [1, "", stepText(argv, `Removing the registry key ${K} failed: ${scriptFailed("stopped before flush")}.`, "The service is stopped.", "Its account is enabled.")]);

        await on.putBack(start);
        on.stopAt({ script: "account-off", operation: "set-password", how: "before" });
        const off = await on.run(argv);
        assert.deepEqual([off.code, off.out, off.err], [1, "", stepText(argv, `Disabling the account verax-svc failed: ${scriptFailed("stopped before set-password")}.`, "The service is stopped.", "Its account is disabled.")]);

        await on.putBack(start);
        on.stopAt({ script: "stop-record-write", operation: "make-K", how: "before" });
        const write = await on.run(argv);
        assert.deepEqual([write.code, write.out, write.err], [1, "", stepText(argv, `Writing the registry key ${K} failed: ${scriptFailed("stopped before make-K")}.`, "The service is stopped.", "Its account is disabled.")]);

        await on.putBack(start);
        let questions = 0;
        const unknown = await on.run(argv, {
          fails: calls(on, (name) => {
            if (name === "stop-question") return (questions += 1) > 1 ? failed(1) : false;
            return name === "stop-record-remove" ? failed(1, "") : false;
          }).fails,
        });
        assert.deepEqual([unknown.code, unknown.out, unknown.err], [1, "", stepText(argv, `Removing the registry key ${K} failed.`, "Whether the service runs could not be asked.", "Its account is not there, or it could not be asked.")]);

        await on.putBack(start);
        on.stop();
        on.accounts.remove();
        on.power.restart();
        on.stopAt({ script: "account-off-new", operation: "create", how: "before" });
        const made = await on.run(argv);
        assert.deepEqual([made.code, made.out, made.err], [1, "", stepText(argv, `Making the account verax-svc failed: ${scriptFailed("stopped before create")}.`, "The service is stopped.", "Its account is not there, or it could not be asked.")]);
        for (const said of [service, record, off, write, unknown, made]) safeNotes(on, said.run);
      }
    }));

  it("says that the service could not be confirmed stopped when the wait runs out", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      await install(on);
      const now = performance.now.bind(performance);
      let ahead = 0;
      Object.defineProperty(performance, "now", { configurable: true, value: () => now() + ahead });
      let said: Ran;
      try {
        said = await on.run(FULL, {
          fails: calls(on, (name) => {
            if (name === "task-lookup") ahead += 20_000;
            return name === "task-disable" || name === "task-end" ? { status: 0, stdout: "", stderr: "" } : false;
          }).fails,
        });
      } finally {
        Reflect.deleteProperty(performance, "now");
      }
      assert.deepEqual([said.code, said.out, said.err], [1, "", stepText(FULL, "The service could not be confirmed stopped within the time allowed.", "The service runs or can be started.", "Its account is enabled.", "the service still runs, or can be started\n")]);
    }));

  it("writes out what a terminal would act on in the error of a tool, and leaves the letters of every language", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      const evil = { status: 1, stdout: "", stderr: "\u001b[2JZugriff\u00a0verweigert: \u202egnp\u202c \u015f\u0131\r\nsecond\tline\r\n" };
      const told = "exit 1: \\u001b[2JZugriff\u00a0verweigert: \\u202egnp\\u202c \u015f\u0131\nsecond\\u0009line\n";
      for (const [name, before] of [["task-disable", false], ["task-end", false], ["task-delete", true]] as const) {
        await on.putBack(start);
        if (before) quieted(on);
        const ran = await on.run(FULL, { fails: calls(on, (at) => (at === name ? evil : false)).fails });
        assert.ok(ran.err.includes(told), `${name}: ${JSON.stringify(ran.err)}`);
        assert.doesNotMatch(ran.err, /[\u001b\u202e\r\t]/, name);
      }
    }));

  it("keeps 5 and 78 of stopService", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      for (const code of [5, 78]) {
        await on.putBack(start);
        const one = await on.run(FULL, { fails: calls(on, (name) => (name === "task-disable" ? failed(code) : false)).fails });
        assert.equal(one.code, code, one.err);
        await on.putBack(start);
        quieted(on);
        const quiet = await on.run(FULL, { fails: calls(on, (name) => (name === "task-lookup" ? failed(code) : false)).fails });
        assert.equal(quiet.code, code, quiet.err);
      }
    }));

  it("says what a step one that went well collected", () => {
    assert.equal(restartText({ said: "collected\n", made: false, removes: true, line: `${CLI} uninstall` }), `collected\n${restartSaid(FULL)}`);
  });

  it("ends another failed part of step one with 1", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      for (const part of ["stop-record-remove", "account-off", "stop-record-write"]) {
        await on.putBack(start);
        const said = await on.run(FULL, { fails: calls(on, (name) => (name === part ? failed(5) : false)).fails });
        assert.equal(said.code, 1, `${part}: ${said.err}`);
        assert.ok(said.err.endsWith(runLine(FULL)), said.err);
      }
    }));

  it("ends with 1 where a tool ends an uninstall with 75 or 3010", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      const first = await namesOf(on, FULL);
      on.power.restart();
      const quiet = on.picture();
      const second = await namesOf(on, FULL);
      const ended = new Set<string>();
      await on.putBack(quiet);
      const kept = await namesOf(on, KEEP);
      assert.ok(kept.names.includes("sddl-batch"));
      for (const code of [75, 3010]) {
        for (const [shot, names, argv] of [[start, first.names, FULL], [quiet, second.names, FULL], [quiet, kept.names, KEEP]] as const) {
          for (const name of new Set(names)) {
            await on.putBack(shot);
            const said = await on.run(argv, { fails: calls(on, (call) => (call === name ? failed(code) : false)).fails });
            assert.notEqual(said.code, 75, name);
            if (said.code === 3010) {
              assert.equal(said.err, restartSaid(argv), name);
              continue;
            }
            if (said.code !== 0) {
              assert.equal(said.code, 1, `${name}: ${said.err}`);
              ended.add(name);
            }
          }
        }
      }
      for (const name of ["stop-question", "task-lookup", "task-disable", "stop-record-remove", "account-off", "stop-record-write", "task-delete", "service-sid-or-none", "service-sid-noninteractive", "account-delete"]) {
        assert.ok(ended.has(name), name);
      }
    }));

  it("accepts a tool that ended with 75 or 3010 and did its work, where 0.14.0 looks it up", () =>
    withMachine(async (on) => {
      await install(on);
      const start = on.picture();
      for (const code of [75, 3010]) {
        const did = (names: string[]): Extra => ({
          fails: calls(on, (name, _, argv, stdin) => {
            if (!names.includes(name)) return false;
            assert.equal(on.does(argv, stdin).status, 0);
            return failed(code);
          }).fails,
        });
        await on.putBack(start);
        const one = await on.run(FULL, did(["task-disable", "task-end"]));
        assert.deepEqual([one.code, one.err], [3010, restartSaid(FULL)]);
        on.power.restart();
        const two = await on.run(FULL, did(["task-delete", "account-delete"]));
        assert.deepEqual([two.code, two.err], [0, ""]);
        assert.ok(two.out.includes("removed: scheduled task Verax Body\n") && two.out.includes("removed: account verax-svc\n"), two.out);
      }
    }));
});

describe("the lock of a Windows uninstall", { skip: ON_WINDOWS }, () => {
  const ROOTS = ["lstatSync /data", "lstatSync /", "realpathSync /data", "lstatSync /files", "lstatSync /", "realpathSync /files"];
  const BEFORE_LOCK = [...ROOTS, ...ROOTS];
  const shown = (notes: Note[]): string[] => notes.map((note) => `${note.op} ${note.path}`);

  it("turns a second uninstall away at each call of the first", () =>
    withMachine(async (on) => {
      await install(on);
      for (const code of [3010, 0]) {
        const inner: Promise<Ran>[] = [];
        const outer = await on.run(FULL, {
          seen: (_, when) => {
            if (when === "before") inner.push(on.run(KEEP));
          },
        });
        assert.equal(outer.code, code, outer.err);
        assert.ok(inner.length > 5);
        for (const one of inner) {
          const said = await one;
          assert.deepEqual([said.code, said.out, said.err], [75, "", busySaid(KEEP)]);
          assert.deepEqual(shown(notesOf(on, said.run)), [...BEFORE_LOCK, `lstatSync ${LOCK_NOTE}`, `openSync ${LOCK_NOTE}`]);
        }
        assert.equal(existsSync(lockOf(on)), false);
        on.power.restart();
      }
    }));

  it("turns a second uninstall away from the moment the lock is held", () =>
    withMachine(async (on) => {
      await install(on);
      let inner: Promise<Ran> | undefined;
      const outer = await overFs(
        "openSync",
        (there) => (...args) => {
          const fd = there(...args);
          if (inner === undefined && String(args[0]) === lockOf(on)) inner = on.run(KEEP);
          return fd;
        },
        () => on.run(FULL),
      );
      assert.equal(outer.code, 3010, outer.err);
      const said = await inner!;
      assert.deepEqual([said.code, said.err], [75, busySaid(KEEP)]);
    }));

  it("does not open the lock for a wrong flag", () =>
    withMachine(async (on) => {
      await install(on);
      let inner: Promise<Ran> | undefined;
      const outer = await on.run(FULL, { seen: () => void (inner ??= on.run(["uninstall", "--nope"])) });
      assert.equal(outer.code, 3010, outer.err);
      const said = await inner!;
      assert.deepEqual([said.code, said.out, said.err], [78, "", "flag-unknown:--nope\n"]);
      assert.deepEqual(notesOf(on, said.run), []);
    }));

  it("lets go when the first one throws", () =>
    withMachine(async (on) => {
      await install(on);
      const own = new Error("the test's own");
      await assert.rejects(on.run(FULL, { fails: calls(on, (name) => {
        if (name === "stop-question") throw own;
        return false;
      }).fails }), (err) => err === own);
      assert.equal(existsSync(lockOf(on)), false);
      const next = await on.run(FULL);
      assert.equal(next.code, 3010, next.err);
    }));

  it("leaves a foreign thing under its name, also in a picture", () =>
    withMachine(async (on) => {
      const things: [string, () => void, () => boolean][] = [
        ["file", () => writeFileSync(lockOf(on), "theirs"), () => readFileSync(lockOf(on), "utf8") === "theirs"],
        ["directory", () => mkdirSync(lockOf(on)), () => lstatSync(lockOf(on)).isDirectory()],
        ["link", () => void link(on, lockOf(on)), () => lstatSync(lockOf(on)).isSymbolicLink()],
      ];
      for (const [what, make, stays] of things) {
        make();
        const said = await on.run(FULL);
        assert.deepEqual([said.code, said.out, said.err], [1, "", `${lockOf(on)} is not of Verax. Move it.\n${runLine(FULL)}`], what);
        assert.ok(stays(), what);
        assert.equal(heldLock(lockOf(on)), false, what);
        assert.equal(namesUnder(on.files)[0], LOCK, what);
        const shot = on.picture();
        assert.ok(lstatSync(join(shot.at, "files", LOCK), { throwIfNoEntry: false }), what);
        await on.putBack(shot);
        assert.ok(stays(), what);
        gone(lockOf(on));
      }
    }));

  it("names the path and the error when it cannot be opened", () =>
    withMachine(async (on) => {
      const said = await refusing(lockOf(on), "EACCES", () => on.run(FULL));
      assert.deepEqual([said.code, said.out, said.err], [1, "", `${lockOf(on)} could not be opened: EACCES: refused, open '${lockOf(on)}'.\n${runLine(FULL)}`]);
      assert.deepEqual(toolsOf(on, said.run), []);
    }));
});

const POWERSHELL = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

/** A verax.cmd as npm makes it, in a Program Files directory of its own. */
function shim(program: string): { files: string; dir: string } {
  const files = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-shim-")));
  const dir = join(files, "verax-cli");
  mkdirSync(dir);
  writeFileSync(join(dir, "program.js"), program);
  writeFileSync(join(dir, "verax.cmd"), [
    "@ECHO off",
    "GOTO start",
    ":find_dp0",
    "SET dp0=%~dp0",
    "EXIT /b",
    ":start",
    "SETLOCAL",
    "CALL :find_dp0",
    "",
    'IF EXIST "%dp0%\\node.exe" (',
    '  SET "_prog=%dp0%\\node.exe"',
    ") ELSE (",
    '  SET "_prog=node"',
    ")",
    "",
    'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & set PATHEXT=%PATHEXT:;.JS;=;% & "%_prog%"  "%dp0%\\program.js" %*',
    "",
  ].join("\r\n"));
  return { files, dir };
}

function powerShell(script: string, cwd: string): string {
  const ran = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], { cwd, encoding: "utf8", windowsHide: true });
  assert.equal(ran.status, 0, `${ran.stdout}${ran.stderr}`);
  return ran.stdout;
}
const ps = (text: string): string => `'${text.replaceAll("'", "''")}'`;

describe("the same line", { skip: ON_WINDOWS }, () => {
  it("writes the typed words so that Windows PowerShell gives them back", () => {
    const cwd = process.cwd();
    const tarballs = resolve(cwd, "my dir\\it's");
    const table: [string[], string, string[]][] = [
      [["uninstall"], "uninstall", ["uninstall"]],
      [["uninstall", "--keep-state"], "uninstall --keep-state", ["uninstall", "--keep-state"]],
      [["uninstall", "--keep-state", "--keep-state"], "uninstall --keep-state --keep-state", ["uninstall", "--keep-state", "--keep-state"]],
      [["uninstall", "--unused", "@sample"], "uninstall --unused '@sample'", ["uninstall", "--unused", "@sample"]],
      [["uninstall", "--unused", "two words"], "uninstall --unused 'two words'", ["uninstall", "--unused", "two words"]],
      [["install", "--unused", "-x.y"], "install --unused '-x.y'", ["install", "--unused", "-x.y"]],
      [["install", "--from-tarballs", "my dir\\it's"], `install --from-tarballs '${tarballs.replaceAll("'", "''")}'`, ["install", "--from-tarballs", tarballs]],
      [["install", "--from-tarballs", "C:\\tarballs"], "install --from-tarballs C:\\tarballs", ["install", "--from-tarballs", "C:\\tarballs"]],
    ];
    const { files, dir } = shim('require("fs").appendFileSync(process.env.VERAX_WORDS, JSON.stringify(process.argv.slice(2)) + "\\n");');
    try {
      const words = join(dir, "words.txt");
      const lines = table.map(([typed, text]) => {
        const line = sameLine(typed);
        assert.equal(line, `${CLI} ${text}`);
        return line;
      });
      powerShell([`$env:ProgramFiles = ${ps(files)}`, `$env:VERAX_WORDS = ${ps(words)}`, ...lines].join("\n"), files);
      const got = readFileSync(words, "utf8").trim().split("\n").map((one) => JSON.parse(one) as string[]);
      assert.deepEqual(got, table.map(([, , want]) => want));
    } finally {
      gone(files);
    }
  });

  it("is the line that each end of an uninstall prints", () =>
    withMachine(async (on) => {
      await install(on);
      const argv = ["uninstall", "--keep-state", "--force", "--unused", "@sample"];
      const want = `Run: ${CLI} uninstall --keep-state --force --unused '@sample'\n`;
      const last = (said: Ran): string => said.err.slice(said.err.lastIndexOf("Run: "));
      const unread = await on.run(argv, { fails: calls(on, (name) => (name === "stop-question" ? failed(1) : false)).fails });
      assert.deepEqual([unread.code, last(unread)], [1, want]);
      const broken = await on.run(argv, { fails: calls(on, (name) => (name === "stop-record-remove" ? failed(1) : false)).fails });
      assert.deepEqual([broken.code, last(broken)], [1, want]);
      let inner: Promise<Ran> | undefined;
      const one = await on.run(argv, { seen: () => void (inner ??= on.run(argv)) });
      assert.deepEqual([one.code, last(one)], [3010, want]);
      const busy = await inner!;
      assert.deepEqual([busy.code, last(busy)], [75, want]);
      const wait = await on.run(argv);
      assert.deepEqual([wait.code, last(wait)], [3010, want]);
      assert.deepEqual(toolsOf(on, wait.run), ["whoami", "stop-question"]);
    }));

  it("gives 3010 and 75 out of a verax.cmd like the one of the guide", () => {
    const { files } = shim("process.exit(Number(process.argv[2]));");
    try {
      const said = powerShell([`$env:ProgramFiles = ${ps(files)}`, `${CLI} 3010`, "$LASTEXITCODE", `${CLI} 75`, "$LASTEXITCODE"].join("\n"), files);
      assert.deepEqual(said.trim().split(/\r?\n/), ["3010", "75"]);
    } finally {
      gone(files);
    }
    const cli = readFileSync(new URL("../packages/body/src/cli.ts", import.meta.url), "utf8").replaceAll("\r\n", "\n").split("\n");
    assert.deepEqual(cli.slice(739, 747), [
      "async function exitAfterStdioDrain(code: number): Promise<void> {",
      "  await Promise.all([drainStdioStream(process.stdout), drainStdioStream(process.stderr)]);",
      "  process.exit(code);",
      "}",
      "",
      "if (isCliEntry()) {",
      "  try {",
      "    await exitAfterStdioDrain(await runCli(process.argv.slice(2)));",
    ]);
  });
});

describe("the simulated Windows for an uninstall", { skip: ON_WINDOWS }, () => {
  it("has a Program Files directory", () => withMachine((on) => assert.equal(lstatSync(on.files, { throwIfNoEntry: false })?.isDirectory(), true)));

  it("leaves a held lock out of a picture, a digest and a list of names", () =>
    withMachine(async (on) => {
      writeFileSync(join(on.files, "other.txt"), "other");
      mkdirSync(join(on.files, "dir"));
      writeFileSync(join(on.files, "dir", "in.txt"), "in");
      const digest = treeDigest(on.files);
      const names = namesUnder(on.files);
      const lock = openCommandLock(on.files);
      assert.ok(lock.held);
      let shot: Shot;
      try {
        assert.equal(heldLock(lockOf(on)), true);
        assert.deepEqual(namesUnder(on.files), names);
        assert.doesNotThrow(() => treeDigest(on.files));
        assert.equal(treeDigest(on.files), digest);
        assert.doesNotThrow(() => (shot = on.picture()));
      } finally {
        lock.close();
      }
      assert.deepEqual(namesUnder(join(shot!.at, "files")), names);
      await on.putBack(shot!);
      assert.equal(existsSync(lockOf(on)), false);
      assert.equal(treeDigest(on.files), digest);

      // An empty file of that name that nobody holds is copied.
      writeFileSync(lockOf(on), "");
      assert.equal(heldLock(lockOf(on)), false);
      const free = on.picture();
      assert.equal(existsSync(join(free.at, "files", LOCK)), true);
      gone(lockOf(on));
    }));

  it("leaves out only the whole name of the lock", () =>
    withMachine((on) => {
      for (const name of [`x${LOCK}`, `${LOCK}x`, LOCK.toUpperCase()]) {
        const at = join(on.files, name);
        const fd = fs.openSync(at, fs.constants.O_RDWR | fs.constants.O_CREAT | LOCK_EXCLUSIVE);
        try {
          assert.throws(() => fs.copyFileSync(at, join(on.root, "copy")), { code: "EBUSY" });
          assert.equal(heldLock(at), false, name);
          assert.deepEqual(namesUnder(on.files), [name]);
        } finally {
          fs.closeSync(fd);
          gone(at);
        }
      }
    }));

  it("runs the second half after a restart, each with its own output and faults", () =>
    withMachine(async (on) => {
      await install(on);
      const first = calls(on);
      const second = calls(on);
      const said = await uninstalled(on, FULL, { fails: first.fails, second: { fails: second.fails } });
      assert.equal(said.code, 0, said.err);
      assert.equal(said.first?.code, 3010);
      assert.equal(said.first!.err, restartSaid(FULL));
      assert.ok(said.out.startsWith(SINCE));
      assert.equal(said.run, said.first!.run + 1);
      assert.ok(first.names.includes("account-off") && !first.names.includes("account-delete"));
      assert.ok(second.names.includes("account-delete") && !second.names.includes("account-off"));
      assert.ok(notesOf(on, said.first!.run).length > 0 && notesOf(on, said.run).length > 0);

      const once = await uninstalled(on, FULL, { second: { fails: () => assert.fail("a second run") } });
      assert.deepEqual([once.code, once.first], [0, undefined]);
      const wrong = await uninstalled(on, ["uninstall", "--nope"]);
      assert.deepEqual([wrong.code, wrong.first], [78, undefined]);
    }));

  it("holds the last line of the first half to the words", () =>
    withMachine(async (on) => {
      await install(on);
      const run = on.run;
      on.run = async (argv, extra) => ({ ...(await run(argv, extra)), err: "Run: something else\n" });
      try {
        await assert.rejects(uninstalled(on, FULL), /something else/);
      } finally {
        on.run = run;
      }
    }));

  it("gives a counted cut to one run", () =>
    withMachine(async (on) => {
      const event = (): void => undefined;
      assert.deepEqual(cutOf(0, 9), { run: 0, call: 0 });
      assert.deepEqual(cutOf(8, 9), { run: 0, call: 8 });
      assert.deepEqual(cutOf(9, 9), { run: 1, call: 0 });
      assert.deepEqual(cutOf(12, 9), { run: 1, call: 3 });
      assert.deepEqual(cutThrough(3, 9, { event }), { cutAt: { event, call: 3 } });
      assert.deepEqual(cutThrough(11, 9, { event, after: true }), { second: { cutAt: { event, after: true, call: 2 } } });
      await install(on);
      const first = await namesOf(on, FULL);
      const shot = on.picture();
      on.power.restart();
      const second = await namesOf(on, FULL);
      await on.putBack(shot);
      on.power.restart();
      const at = second.names.indexOf("task-delete");
      let there: boolean | undefined;
      const cut = cutThrough(first.names.length + at, first.names.length, { after: true, event: () => void (there = on.task.there) });
      await assert.rejects(on.run(FULL, cut.second), { message: SWITCHED_OFF });
      assert.equal(there, false);
    }));

  it("shows K and V without using up a failure of the registry", () =>
    withMachine((on) => {
      on.registry.put("K", keyFor(on));
      on.registry.next("look", "denied");
      assert.deepEqual(on.registry.now(), { K: keyFor(on), V: null });
      assert.deepEqual(on.registry.look("K"), { ok: false, why: "denied" });
    }));

  it("shows what step one changes of a machine", async () => {
    const on = await windowsMachine();
    try {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const before = windowsNow(on);
      assert.deepEqual([before[0], before[2], before[3], before[4]], [true, true, null, null]);
      assert.equal((await on.run("uninstall")).code, 3010);
      const after = windowsNow(on);
      assert.deepEqual([after[0], after[2]], [false, false]);
      assert.notEqual(after[1], before[1]);
      assert.notEqual(after[3], null);
      assert.deepEqual(Object.keys(after[3] as object).sort(), ["Complete", "Format", "PasswordLastSet", "Sid"]);
      assert.notEqual(after[4], null);
      await on.copy()(true);
      const restarted = windowsNow(on);
      assert.deepEqual(restarted.slice(0, 4), after.slice(0, 4));
      assert.equal(restarted[4], null);
      const source = readFileSync(new URL("./install-random.test.ts", import.meta.url), "utf8");
      assert.match(source, /const machineNow = .*\bwindowsNow\(on\)/);
    } finally {
      await on.close();
    }
  });
});

type Posix = "linux" | "darwin";
type PosixStart = {
  name: string;
  platform: Posix;
  argv?: string[];
  files: (at: PosixPaths) => Record<string, string>;
  exec: (argv: string[]) => ExecResult;
  elevated?: boolean;
};
type PosixPaths = { root: string; code: string; state: string; marker: string; kept: string; service: string };

const posixPaths = (platform: Posix, root: string): PosixPaths =>
  platform === "darwin"
    ? { root, code: `${root}/Library/Verax/code`, state: `${root}/Library/Application Support/Verax/state`, marker: `${root}/Library/Verax/install.json`, kept: `${root}/Library/Application Support/Verax/install-kept.json`, service: `${root}/Library/LaunchDaemons/com.verax-ai.body.plist` }
    : { root, code: `${root}/opt/verax`, state: `${root}/var/lib/verax`, marker: `${root}/opt/verax/install.json`, kept: `${root}/var/lib/verax-install.json`, service: `${root}/etc/systemd/system/verax.service` };

const yes = (stdout = ""): ExecResult => ({ status: 0, stdout, stderr: "" });
const nope = (status = 1, stderr = ""): ExecResult => ({ status, stdout: "", stderr });
const json = (value: unknown): string => `${JSON.stringify(value)}\n`;
const LINUX_HOME = "/home/runner";

const plainLinux = (argv: string[]): ExecResult => serviceState(argv) ?? getentAnswer(argv, LINUX_HOME) ?? yes();
const otherLinux = (passwd: string, group: string, more: (tool: string) => ExecResult | null = () => null) => (argv: string[]): ExecResult => {
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "getent" && argv[1] === "passwd" && argv[2] === "runner") return yes("runner:x:1000:1000::/home/runner:/bin/bash\n");
  if (tool === "getent" && argv[1] === "passwd") return yes(passwd);
  if (tool === "getent" && argv[1] === "group" && group !== "") return yes(group);
  return more(tool) ?? serviceState(argv) ?? nope();
};
const darwinWith = (uid: string, gid: string, rest: ExecResult) => (argv: string[]): ExecResult => {
  const service = serviceState(argv);
  if (service) return service;
  const tool = systemToolName(argv[0] ?? "");
  if (tool === "dscl" && argv.includes("NFSHomeDirectory")) return yes("NFSHomeDirectory: /Users/runner\n");
  if (tool === "id") return yes(`${uid}\n`);
  if (tool === "dscl" && argv.includes("UniqueID")) return yes(`UniqueID: ${uid}\n`);
  if (tool === "dscl" && argv.includes("PrimaryGroupID")) return yes(`PrimaryGroupID: ${gid}\n`);
  return rest;
};

const installedPosix = (at: PosixPaths): Record<string, string> => ({
  [`${at.code}/node_modules/@verax-ai/body/package.json`]: json({ name: "@verax-ai/body", version: "0.14.0" }),
  [`${at.code}/node_modules/@verax-ai/body/dist/cli.js`]: "",
  [`${at.state}/verax.env`]: `VERAX_STATE_DIR=${at.state}\n`,
  [`${at.state}/policy.json`]: "{}\n",
  [at.marker]: json({ version: "0.14.0", codeDir: at.code, createdUser: true, createdGroup: true, accountUid: 999, accountGid: 999 }),
  [at.service]: "node_modules/@verax-ai/body/dist/cli.js\n",
});

function posixStarts(): PosixStart[] {
  const linux = (name: string, files: PosixStart["files"], exec = plainLinux, argv?: string[]): PosixStart => ({ name: `linux ${name}`, platform: "linux", files, exec, ...(argv ? { argv } : {}) });
  const darwin = (name: string, files: PosixStart["files"], exec = darwinWith("999", "999", yes()), argv?: string[]): PosixStart => ({ name: `darwin ${name}`, platform: "darwin", files, exec, ...(argv ? { argv } : {}) });
  const marker = (more: Record<string, unknown>, version = "0.13.1") => (at: PosixPaths) => ({ [at.marker]: json({ version, codeDir: at.code, ...more }) });
  const sound = (at: PosixPaths): string => json({ version: "0.14.0", codeDir: at.code, createdUser: true, accountUid: 999 });
  const out: PosixStart[] = [
    linux("with a user", marker({ createdUser: true })),
    linux("without a user", marker({}, "0.3.0")),
    linux("a claimed record", (at) => ({ [at.marker]: json({ createdUser: true, createdGroup: true }) })),
    linux("with a group", marker({ createdUser: true, createdGroup: true })),
    linux("r8 another account", marker({ createdUser: true, createdGroup: true }), otherLinux("verax:x:1000:1000::/home/verax:/bin/bash\n", "verax:x:1000:\n")),
    linux("r9 another id", marker({ createdUser: true, createdGroup: true, accountUid: 999, accountGid: 999 }, "0.3.0"), otherLinux("verax:x:480:480::/:/usr/sbin/nologin\n", "verax:x:480:\n")),
    linux("r9 a failed delete", marker({ createdUser: true }, "0.3.0"), otherLinux("verax:x:480:480::/:/usr/sbin/nologin\n", "", (tool) => (tool === "userdel" ? nope() : null))),
    linux("a kept state alone", (at) => ({ [`${at.state}/verax.env`]: "VERAX_INSTALLED=1\n", [at.kept]: json({ version: "0.14.0", codeDir: at.code, createdUser: true, createdGroup: true, accountUid: 999, accountGid: 999 }) }), plainLinux, KEEP),
    linux("the kept marker", (at) => ({ [at.kept]: json({ version: "0.14.0", codeDir: at.code, createdUser: true, accountUid: 999, accountGid: 999 }) })),
    linux("a cut marker", (at) => ({ [at.kept]: sound(at), [at.marker]: '{"version":"0.14.0","createdU' }), plainLinux, KEEP),
    linux("an empty marker", (at) => ({ [at.kept]: sound(at), [at.marker]: "{}" })),
    linux("a poorer marker", (at) => ({ [at.kept]: sound(at), [at.marker]: json({ version: "0.14.0", codeDir: at.code, accountUid: 999, accountGid: 999 }) }), plainLinux, KEEP),
    darwin("r8 another account", marker({ createdUser: true, accountUid: 280, accountGid: 280 }), darwinWith("501", "20", nope())),
  ];
  for (const [make, exec] of [[linux, plainLinux], [darwin, darwinWith("999", "999", yes())]] as const) {
    out.push(
      make("nothing", () => ({})),
      make("installed", installedPosix),
      make("installed, keep-state", installedPosix, exec, KEEP),
      make("installed without a record", (at) => {
        const { [at.marker]: _, ...rest } = installedPosix(at);
        return rest;
      }),
      make("a state of somebody else", (at) => ({ [`${at.state}/data.db`]: "theirs" })),
      make("a foreign file in the code", (at) => ({ ...installedPosix(at), [`${at.code}/MANIFEST.sha256`]: `${"0".repeat(64)}  node_modules/@verax-ai/body/dist/cli.js\n`, [`${at.code}/theirs.txt`]: "theirs" }), exec, KEEP),
      make("a wrong flag", installedPosix, exec, ["uninstall", "--nope"]),
      make("a tool that ends with 75", installedPosix, (argv) => (["userdel", "dscl"].includes(systemToolName(argv[0] ?? "")) && (argv.includes("-delete") || systemToolName(argv[0] ?? "") === "userdel") ? nope(75) : exec(argv))),
      make("a tool that ends with 3010", installedPosix, (argv) => (["userdel", "dscl"].includes(systemToolName(argv[0] ?? "")) && (argv.includes("-delete") || systemToolName(argv[0] ?? "") === "userdel") ? nope(3010) : exec(argv))),
      { ...make("not elevated", installedPosix), elevated: false },
    );
  }
  return out;
}

async function posixRun(start: PosixStart): Promise<string> {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-posix-")));
  const root = dir.replaceAll("\\", "/");
  try {
    const at = posixPaths(start.platform, root);
    for (const [file, text] of Object.entries(start.files(at))) {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, text);
    }
    const seen: string[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const code = await runUninstall(start.argv ?? FULL, {
      platform: start.platform,
      env: start.platform === "linux" ? { SUDO_USER: "runner", SUDO_UID: "1000", SUDO_GID: "1000", VERAX_INVOKING_HOME: LINUX_HOME } : { SUDO_USER: "runner", VERAX_INVOKING_HOME: "/Users/runner" },
      posixRoot: root,
      elevated: () => start.elevated ?? true,
      codeProbe: () => false,
      takeState: (step) => (seen.push(`take ${step.path}`), null),
      exec: (argv) => (seen.push([systemToolName(argv[0] ?? ""), ...argv.slice(1)].join(" ")), start.exec(argv)),
      io: { stdout: { write: (s: string) => out.push(s) }, stderr: { write: (s: string) => err.push(s) } },
    });
    const left = readdirSync(dir, { recursive: true, encoding: "utf8" }).map((name) => name.replaceAll("\\", "/")).sort();
    return JSON.stringify({ code, seen, out: out.join(""), err: err.join(""), left })
      .replaceAll(root, "<root>")
      .replaceAll(dir.replaceAll("\\", "\\\\"), "<root>")
      .replace(/\.[0-9a-f]{8}\b/g, ".<hex>")
      .replace(/\/(?:usr\/)?s?bin\/(userdel|groupdel|dscl)/g, "$1");
  } finally {
    gone(dir);
  }
}

/** The code and a digest of the calls, the output and what is left, taken from the base once. */
const POSIX_BASE: Record<string, [number, string]> = {
  "linux with a user": [0, "54e1e84cd6ed2a28"],
  "linux without a user": [0, "1a6d6cda505a7033"],
  "linux a claimed record": [0, "bd5b478517575c87"],
  "linux with a group": [0, "37fa72cd1317e4fd"],
  "linux r8 another account": [0, "cff3c60565c1d720"],
  "linux r9 another id": [0, "d6617620d3ddfc34"],
  "linux r9 a failed delete": [1, "685eaab29794c9d9"],
  "linux a kept state alone": [0, "9ef694f0cd2b6d9b"],
  "linux the kept marker": [0, "f93686a44e63bf3e"],
  "linux a cut marker": [0, "6064eaa17740b733"],
  "linux an empty marker": [0, "ae7d9d9ffed216dd"],
  "linux a poorer marker": [0, "6064eaa17740b733"],
  "darwin r8 another account": [0, "5251fc96d438dad9"],
  "linux nothing": [0, "d31458d93987769c"],
  "linux installed": [0, "9ac831953975b3e2"],
  "linux installed, keep-state": [0, "a8dde5efbac03c18"],
  "linux installed without a record": [0, "0fc49d62190b4890"],
  "linux a state of somebody else": [0, "6875f65de65e1bd9"],
  "linux a foreign file in the code": [0, "6e9776c2a8796699"],
  "linux a wrong flag": [78, "cd05bb4cdeb5a855"],
  "linux a tool that ends with 75": [75, "ef2cae9d2557c5c8"],
  "linux a tool that ends with 3010": [3010, "2ea69fcbdba1696c"],
  "linux not elevated": [77, "b57843dc3f9c455a"],
  "darwin nothing": [0, "d63fa429af9db23e"],
  "darwin installed": [0, "4517e94bb50f4fdf"],
  "darwin installed, keep-state": [0, "72d70fe8e93393aa"],
  "darwin installed without a record": [0, "4fa479a1ece7912b"],
  "darwin a state of somebody else": [0, "eded331891901c4e"],
  "darwin a foreign file in the code": [0, "49172460906f1645"],
  "darwin a wrong flag": [78, "0396ea4edf039fb3"],
  "darwin a tool that ends with 75": [75, "8241781e8653ccae"],
  "darwin a tool that ends with 3010": [3010, "d6659be3932ebea9"],
  "darwin not elevated": [77, "a37d44d62b29ad42"],
};

describe("Linux and macOS", () => {
  it("uninstall as on the base", async () => {
    const starts = posixStarts();
    assert.deepEqual(starts.map((one) => one.name), Object.keys(POSIX_BASE));
    const digestOf = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 16);
    for (const start of starts) {
      const [code, digest] = POSIX_BASE[start.name]!;
      let got = await posixRun(start);
      // Windows can take a directory for full for a moment after its last entry went, and then the empty one stays.
      for (let again = 0; again < 2 && process.platform === "win32" && digestOf(got) !== digest; again += 1) got = await posixRun(start);
      assert.equal((JSON.parse(got) as { code: number }).code, code, start.name + ": " + got);
      assert.ok(!got.includes("verax-svc") && !got.includes(SINCE.trim()) && !got.includes("Run: "), start.name);
      if (process.platform === "win32" || process.platform === "linux") assert.equal(digestOf(got), digest, start.name + ": " + got);
    }
  });
});
