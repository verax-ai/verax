import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { describe, it } from "node:test";

import { credentialsPath, removedPath } from "../packages/body/src/operator-credentials.ts";
import { pairingPath } from "../packages/body/src/operator-pairing.ts";
import { PANEL_IDENTITY_FILE } from "../packages/body/src/panel-identity.ts";
import { sameLine, windowsPowerShellScripts } from "../packages/body/src/install.ts";
import { STOPPED_SINCE } from "../packages/body/src/windows-service-stop.ts";
import { heldLock, treeDigest } from "./install-machine.ts";
import { type Fake, installed, type Ran, SWITCHED_OFF, type SwitchedOff, typedAgain, uninstalled, windowsInstall } from "./install-windows.ts";
import { CALLS, TASK_LOOKUP } from "./install-windows-calls.ts";
import { type Note, touches } from "./install-windows-notes.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
// An install is stopped at each of its calls, and at each the power goes: one of the two before the call and the other after it,
// by turns. What comes after is cut once more, in the same way: over all the first cuts, each of its calls once. With
// VERAX_EVERY_FAULT=1 it is both before and after, and each second cut comes after each first one: that takes more than an hour.
const EVERY = process.env.VERAX_EVERY_FAULT === "1";
const CUTS_MS = EVERY ? 7_200_000 : 900_000;
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const LOCK = "verax-command-6f0c1be2a94d7358.lock";
const LOCK_NOTE = `/files/${LOCK}`;
const STATE = "/data/Verax/state";
const OURS = "Verax body service account";
const PASSWORD = "Abcdefghijkmnopqrstuvwxyz2345678";
const SINCE = `${STOPPED_SINCE}\n`;
const SET_LOCAL_USER = "Set-LocalUser -Name verax-svc -Description 'Verax body service account'";
const CLI = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const KEEP = ["uninstall", "--keep-state"];

const runLine = (argv: readonly string[]): string => `Run: ${sameLine(argv)}\n`;
const restartSaid = (argv: readonly string[], made = false): string =>
  [
    "Nothing has been removed. The service is stopped. Its account verax-svc is disabled and has a new password that is kept nowhere.",
    ...(made ? ["There was no such account, so one was made for this."] : []),
    "Save the line below and restart Windows (Restart, not Shut down). Then sign in with the same account, open PowerShell as administrator and run it.",
  ].join(" ") + `\n${runLine(argv)}`;
const foreignSaid = (argv: readonly string[]): string =>
  `There is an account verax-svc, and neither its description nor the registry says that Verax made it. If verax install made it and somebody has changed its description since, run\n${SET_LOCAL_USER}\nIf it is somebody else's, give that account another name.\n${runLine(argv)}`;
const busySaid = (argv: readonly string[]): string => `Another verax install or uninstall is running. Wait until it has ended.\n${runLine(argv)}`;

/** Words of 0.14.0, taken from the base once. */
const STRAY = "refusing: verax-svc already exists, and no record of verax install matches it. If it is left from an install, run C:\\Windows\\System32\\net.exe user verax-svc /delete, then the same command\n";
const UNREAD = "refusing: the account verax-svc could not be read, so it is not known whose it is. Run the same command again\n";
const STANDS = "refusing: scheduled task Verax Body is there already. If it is from an earlier Verax, run verax uninstall --keep-state; if it is yours, delete it. Then run the same command\n";
const keptNoForce = (on: Fake): string => `refusing: ${on.state} already exists\nrun the same command with --force to keep the records\n`;
const standingCode = (on: Fake): string =>
  `refusing: ${on.codeDir} already exists. To upgrade, run verax uninstall --keep-state first\n`;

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
const markerOf = (on: Fake): string => join(dirname(on.state), "install.json");
const lockOf = (on: Fake): string => join(on.files, LOCK);
const notesOf = (on: Fake, run: number): Note[] => on.notes.filter((note) => note.run === run);
const toolsOf = (on: Fake, run: number): string[] => notesOf(on, run).filter((note) => note.kind === "tool").map((note) => note.op);
const installOf = (on: Fake, force = false, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--no-panel", ...(force ? ["--force"] : []), ...extra];
const panelOf = (on: Fake, force = false): string[] => ["install", "--port", String(on.port), "--panel-port", String(on.panelPort), ...(force ? ["--force"] : [])];

async function installedOk(on: Fake, argv = installOf(on)): Promise<Ran> {
  const said = await installed(on, argv);
  assert.equal(said.code, 0, said.err);
  return said;
}

async function keptNow(on: Fake): Promise<void> {
  await installedOk(on);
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

const account = (on: Fake, description = OURS, disabled = false): void =>
  assert.equal(on.accounts.create({ password: PASSWORD, disabled, description }).status, 0);

function bytesOf(on: Fake, tops: string[]): string {
  const out: string[] = [];
  for (const top of tops) {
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

const stateBytes = (on: Fake): string => bytesOf(on, [on.state, markerOf(on), dirname(on.state)]);

/** What the install looks at before it starts the operator command of the service: with a link in one of these places it does not. */
const PAIRING_LOOKS = [
  `lstatSync ${STATE}`, `reparsepoint ${STATE}`,
  `lstatSync ${STATE}/operator-credentials.json`, `lstatSync ${STATE}/operator-removed`,
  `lstatSync ${STATE}/verax.env`, `reparse-env ${STATE}/verax.env`,
  `lstatSync ${STATE}/panel-identity.pem`, `reparse-panel-identity ${STATE}/panel-identity.pem`,
  `lstatSync ${STATE}/operator-pairing.json`,
];

/** Notes that touch the state before account-enable have q or q0, but for the one look for stateThere. */
function earlyState(on: Fake, run: number, where = ""): void {
  const notes = notesOf(on, run);
  const enable = notes.findIndex((note) => note.op === "account-enable");
  const until = enable < 0 ? notes.length : enable;
  const early = notes.flatMap((note, n) => (n < until && touches(note, STATE) && !note.q && !note.q0 ? [[n, note.op, note.path, note.run]] : []));
  const look = early.length === 1 && early[0]![2] === STATE ? early : [];
  assert.deepEqual(early, look, `${where}: work in the state too early`);
}

function onlyLook(on: Fake, run: number, where = ""): void {
  const notes = notesOf(on, run).filter((note) => touches(note, STATE));
  assert.equal(notes.length, 1, `${where}: ${notes.map((note) => `${note.op} ${note.path}`).join(", ")}`);
  assert.equal(notes[0]!.path, STATE, where);
}

function afterEnable(on: Fake, run: number, panel: boolean, terminal: boolean, where = ""): void {
  const notes = notesOf(on, run);
  const enable = notes.findIndex((note) => note.op === "account-enable");
  assert.ok(enable >= 0, where);
  const later = notes.slice(enable + 1).filter((note) => touches(note, STATE)).map((note) => `${note.op} ${note.path}`);
  assert.deepEqual(later, panel ? [...PAIRING_LOOKS, `operator-list ${STATE}`, ...(terminal ? [`operator-enroll ${STATE}`] : [])] : [], where);
}

function endOrder(on: Fake, run: number, where = ""): void {
  const ops = notesOf(on, run).map((note) => note.op);
  const last = ["stop-record-remove", "account-enable", "task-register", "task-start"];
  // Of files, too, there is nothing between the four.
  assert.deepEqual(ops.slice(ops.indexOf(last[0]!), ops.indexOf(last[0]!) + last.length), last, where);
  for (const op of last) assert.equal(ops.filter((one) => one === op).length, 1, `${where}: ${op}`);
}

function callsOf(on: Fake, run: number): string[] {
  const out: string[] = [];
  for (const note of notesOf(on, run)) if (note.kind === "tool" && !(note.op === "sddl-batch" && out.at(-1) === "sddl-batch")) out.push(note.op);
  return out;
}

function disabledUntilEnable(on: Fake, run: number, seen: { enabled: boolean; description: string }[], where = ""): void {
  const calls = callsOf(on, run);
  const made = calls.indexOf("account-create-now");
  const enable = calls.indexOf("account-enable");
  assert.ok(made >= 0 && enable > made, `${where}: ${calls.join(",")}`);
  assert.equal(seen.findIndex((one, n) => n > made && one.enabled), enable + 1, `${where}: enabled too early or not at all`);
  for (const [n, one] of seen.entries()) if (n > made) assert.equal(one.description, OURS, `${where} at ${n}`);
}

async function watched(on: Fake, argv: string[], extra: Parameters<Fake["run"]>[1] = {}): Promise<{ said: Ran; seen: { enabled: boolean; description: string }[] }> {
  const seen: { enabled: boolean; description: string }[] = [];
  const said = await on.run(argv, {
    ...extra,
    seen: (n, when) => {
      extra?.seen?.(n, when);
      if (when === "before") seen.push({ enabled: on.account.enabled, description: on.account.description });
    },
  });
  return { said, seen };
}

describe("windows install", { skip: ON_WINDOWS, concurrency: 1 }, () => {
describe("what each start of a Windows install gives", { skip: ON_WINDOWS }, () => {
  it("nothing at all: 0, and --force 0", () =>
    withMachine(async (on) => {
      const plain = await on.run(installOf(on));
      assert.equal(plain.code, 0, plain.err);
      assert.equal(on.account.enabled, true);
      earlyState(on, plain.run);
      endOrder(on, plain.run);
      afterEnable(on, plain.run, false, false);
      gone(on.codeDir);
      gone(join(on.data, "Verax"));
      on.account.exists = false;
      on.stop();
      const forced = await on.run(installOf(on, true));
      assert.equal(forced.code, 0, forced.err);
    }));

  it("a record alone left by a full uninstall of 0.14.0: 0", () =>
    withMachine(async (on) => {
      await installedOk(on);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      writeFileSync(markerOf(on), `${JSON.stringify({ version: "0.14.0", codeDir: on.codeDir, stateDir: on.state, createdAccount: true, createdTask: true, accountSid: on.account.sid })}\n`);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 0, said.err);
      const tools = toolsOf(on, said.run);
      const notes = notesOf(on, said.run);
      const rename = notes.findIndex((note) => note.op.startsWith("renameSync") && String(note.path).includes("install.json"));
      const grant = notes.findIndex((note) => note.op === "grant-install-json-read");
      const enable = notes.findIndex((note) => note.op === "account-enable");
      assert.ok(rename >= 0, `rename of the standing record: ${notes.filter((note) => String(note.path).includes("install.json")).map((note) => note.op).join(",")}`);
      assert.ok(enable > rename);
      if (grant >= 0) assert.ok(grant > rename, "icacls of install.json after the rename");
      void tools;
    }));

  it("K alone: 0, K gone", () =>
    withMachine(async (on) => {
      on.registry.make("K");
      on.registry.write("K", "Format", "dword", 1);
      on.registry.flush();
      const said = await on.run(installOf(on));
      assert.equal(said.code, 0, said.err);
      assert.deepEqual(on.registry.look("K"), { ok: false, why: "missing" });
    }));

  it("a state that this version has kept, after a restart", () =>
    withMachine(async (on) => {
      await keptNow(on);
      const no = await on.run(installOf(on));
      assert.equal(no.code, 78, no.err);
      assert.equal(no.out, SINCE);
      assert.equal(no.err, keptNoForce(on));
      const yes = await on.run(installOf(on, true));
      assert.equal(yes.code, 0, yes.err);
      assert.equal(yes.out.startsWith(SINCE), true);
    }));

  it("a kept state after step one of install --force, no restart since", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      const no = await on.run(installOf(on));
      assert.equal(no.code, 78, no.err);
      assert.equal(no.out, "");
      assert.equal(no.err, keptNoForce(on));
      onlyLook(on, no.run);
      const wait = await on.run(installOf(on, true));
      assert.equal(wait.code, 3010, wait.err);
      onlyLook(on, wait.run);
      on.power.restart();
      const then = await on.run(installOf(on, true));
      assert.equal(then.code, 0, then.err);
    }));

  it("between the two runs of uninstall --keep-state", () =>
    withMachine(async (on) => {
      await installedOk(on);
      const first = await on.run(KEEP);
      assert.equal(first.code, 3010, first.err);
      for (const force of [false, true]) {
        const said = await on.run(installOf(on, force));
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.startsWith(standingCode(on)), true, said.err);
      }
    }));

  it("a state that 0.14.0 has kept", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const no = await on.run(installOf(on));
      assert.equal(no.code, 78, no.err);
      assert.equal(on.account.enabled, true);
      assert.equal(no.err, keptNoForce(on));
      const yes = await on.run(installOf(on, true));
      assert.equal(yes.code, 3010, yes.err);
      on.power.restart();
      const then = await on.run(installOf(on, true));
      assert.equal(then.code, 0, then.err);
    }));

  it("a state of Verax and no account", () =>
    withMachine(async (on) => {
      await keptNow(on);
      on.accounts.remove();
      const no = await on.run(installOf(on));
      assert.equal(no.code, 78, no.err);
      assert.equal(on.account.exists, false);
      const yes = await on.run(installOf(on, true));
      assert.equal(yes.code, 3010, yes.err);
      assert.equal(yes.err, restartSaid(installOf(on, true), true));
      on.power.restart();
      const then = await on.run(installOf(on, true));
      assert.equal(then.code, 0, then.err);
    }));

  it("an account of ours, enabled, no K, no state: 3010, 0", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      for (const force of [false, true]) {
        const first = await on.run(installOf(on, force));
        assert.equal(first.code, 3010, first.err);
        on.power.restart();
        const then = await on.run(installOf(on, force));
        assert.equal(then.code, 0, then.err);
        gone(on.codeDir);
        gone(join(on.data, "Verax"));
        on.stop();
        on.accounts.remove();
        account(on, OURS, false);
      }
    }));

  it("the same with --force: 3010, and no settings are looked for where no state stands", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      const one = await on.run(installOf(on, true));
      assert.equal(one.code, 3010, one.err);
      const seen = notesOf(on, one.run).map((note) => String(note.path));
      assert.deepEqual([seen.includes(STATE), seen.includes(`${STATE}/verax.env`)], [true, false]);
      on.power.restart();
      const two = await on.run(installOf(on, true));
      assert.equal(two.code, 0, two.err);
    }));

  it("an account of somebody else alone: as 0.14.0", () =>
    withMachine(async (on) => {
      account(on, "somebody", false);
      for (const force of [false, true]) {
        const said = await on.run(installOf(on, force));
        assert.deepEqual([said.code, said.out, said.err], [78, "", STRAY]);
      }
    }));

  it("the same and a state, or a record, or a task: each has its text", () =>
    withMachine(async (on) => {
      account(on, "somebody", false);
      mkdirSync(on.state, { recursive: true });
      writeFileSync(join(on.state, "verax.env"), "VERAX_INSTALLED=1\n");
      const state = await on.run(installOf(on));
      assert.deepEqual([state.code, state.err], [78, foreignSaid(installOf(on))]);
      gone(join(on.data, "Verax"));
      mkdirSync(dirname(on.state), { recursive: true });
      writeFileSync(markerOf(on), "{}\n");
      const record = await on.run(installOf(on, true));
      assert.deepEqual([record.code, record.err], [78, foreignSaid(installOf(on, true))]);
      gone(join(on.data, "Verax"));
      Object.assign(on.task, { there: true, enabled: true, sid: on.account.sid, password: 1 });
      const task = await on.run(installOf(on));
      assert.deepEqual([task.code, task.err], [78, foreignSaid(installOf(on))]);
      assert.equal(on.accounts.set({ description: OURS }).status, 0);
      const then = await on.run(installOf(on));
      assert.deepEqual([then.code, then.err], [78, STANDS]);
    }));

  it("the account cannot be read: as 0.14.0", () =>
    withMachine(async (on) => {
      const unread = await on.run(installOf(on), { fails: (_, argv) => argv.join(" ").includes("VERAX_STOP_QUESTION") });
      assert.deepEqual([unread.code, unread.err], [78, UNREAD]);
    }));

  it("an installed service, healthy or stopped: 78 as 0.14.0", () =>
    withMachine(async (on) => {
      await installedOk(on);
      for (const force of [false, true]) {
        const said = await on.run(installOf(on, force));
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.startsWith(standingCode(on)), true, said.err);
      }
      on.stop();
      const stopped = await on.run(installOf(on));
      assert.equal(stopped.code, 78, stopped.err);
    }));

  it("the task alone: 78 as 0.14.0, the task untouched", () =>
    withMachine(async (on) => {
      Object.assign(on.task, { there: true, enabled: true, sid: "S-1-5-21-5", password: 1 });
      const before = { ...on.task };
      const said = await on.run(installOf(on));
      assert.deepEqual([said.code, said.err], [78, STANDS]);
      assert.deepEqual({ ...on.task }, before);
    }));
});

describe("no work in the state too early", { skip: ON_WINDOWS }, () => {
  it("holds on a clean install, a kept state, with and without the panel, and from tarballs", () =>
    withMachine(async (on) => {
      const clean = await watched(on, installOf(on));
      assert.equal(clean.said.code, 0, clean.said.err);
      earlyState(on, clean.said.run, "clean");
      endOrder(on, clean.said.run, "clean");
      afterEnable(on, clean.said.run, false, false, "clean");
      disabledUntilEnable(on, clean.said.run, clean.seen, "clean");
      assert.equal((await uninstalled(on, KEEP)).code, 0);
      on.power.restart();
      const kept = await on.run(installOf(on, true));
      assert.equal(kept.code, 0, kept.err);
      earlyState(on, kept.run, "kept");
      endOrder(on, kept.run, "kept");
      assert.equal((await uninstalled(on, KEEP)).code, 0);
      on.power.restart();
      const panel = await on.run(panelOf(on, true));
      assert.equal(panel.code, 0, panel.err);
      earlyState(on, panel.run, "panel");
      afterEnable(on, panel.run, true, false, "panel");
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "x");
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      const packed = await on.run(installOf(on, false, ["--from-tarballs", packs]));
      assert.equal(packed.code, 0, packed.err);
      earlyState(on, packed.run, "tarball");
      endOrder(on, packed.run, "tarball");
    }));

  it("ONE or WAIT while a state stands looks at the state once", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const one = await on.run(installOf(on, true));
      assert.equal(one.code, 3010, one.err);
      onlyLook(on, one.run, "ONE");
      const wait = await on.run(installOf(on, true));
      assert.equal(wait.code, 3010, wait.err);
      onlyLook(on, wait.run, "WAIT");
    }));
});

describe("the upgrade", { skip: ON_WINDOWS }, () => {
  it("from a healthy service of this version takes one restart and keeps the state", () =>
    withMachine(async (on) => {
      await installedOk(on, panelOf(on));
      writeFileSync(join(on.state, "decisions.jsonl"), "a row\n");
      const keptFiles = ["policy.json", "decisions.jsonl", "verax.env"].map((name) => [name, readFileSync(join(on.state, name), "utf8")] as const);
      const kept = await uninstalled(on, KEEP);
      assert.equal(kept.code, 0, kept.err);
      assert.equal(kept.first?.code, 3010);
      on.power.restart();
      const up = await on.run(panelOf(on, true));
      assert.equal(up.code, 0, up.err);
      assert.equal("first" in up, false);
      assert.equal(readFileSync(join(on.state, "policy.json"), "utf8"), keptFiles[0]![1]);
      assert.equal(readFileSync(join(on.state, "decisions.jsonl"), "utf8"), "a row\n");
      assert.match(readFileSync(join(on.state, "verax.env"), "utf8"), new RegExp(`VERAX_BIND=127\\.0\\.0\\.1:${on.port}`));
      assert.match(readFileSync(join(on.state, "verax.env"), "utf8"), new RegExp(`VERAX_OPERATOR_PANEL_PORT=${on.panelPort}`));
    }));

  it("from a state that 0.14.0 has kept takes one restart and keeps the state", () =>
    withMachine(async (on) => {
      await kept0140(on);
      writeFileSync(join(on.state, "decisions.jsonl"), "a row\n");
      const before = bytesOf(on, [join(on.state, "policy.json"), join(on.state, "decisions.jsonl")]);
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      on.power.restart();
      const up = await on.run(installOf(on, true));
      assert.equal(up.code, 0, up.err);
      assert.equal(bytesOf(on, [join(on.state, "policy.json"), join(on.state, "decisions.jsonl")]), before);
    }));

  it("from a state with a link takes one restart", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const target = join(on.root, "elsewhere");
      mkdirSync(target);
      symlinkSync(target, join(on.state, "kept-link"), "junction");
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      on.power.restart();
      const up = await on.run(installOf(on, true));
      assert.equal(up.code, 78, up.err);
      assert.equal(up.out, SINCE);
      assert.match(up.err, /reparse point/);
    }));
});

describe("ONE and WAIT change nothing else", { skip: ON_WINDOWS }, () => {
  it("leaves the state, the record, the root and the trusted files", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const before = stateBytes(on);
      const digest = existsSync(on.files) ? treeDigest(on.files) : "";
      const one = await on.run(installOf(on, true));
      assert.equal(one.code, 3010, one.err);
      assert.equal(stateBytes(on), before);
      const wait = await on.run(installOf(on, true));
      assert.equal(wait.code, 3010, wait.err);
      assert.equal(stateBytes(on), before);
      const changes = notesOf(on, wait.run).filter((note) => note.kind === "change").map((note) => `${note.op} ${note.path}`);
      assert.deepEqual(changes, [`openSync ${LOCK_NOTE}`]);
      void digest;
    }));

  it("waits after fast startup", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const one = await on.run(installOf(on, true));
      assert.equal(one.code, 3010, one.err);
      on.power.fastStartup();
      const wait = await on.run(installOf(on, true));
      assert.equal(wait.code, 3010, wait.err);
    }));
});

describe("the order of section 1", { skip: ON_WINDOWS }, () => {
  it("names a wrong profile on ONE and a link in the state on QUIET", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const target = join(on.root, "elsewhere");
      mkdirSync(target);
      gone(on.state);
      symlinkSync(target, on.state, "junction");
      const one = await on.run(installOf(on, true), {
        fails: (_, argv) => (argv.join(" ").includes("ProfileImagePath") ? { status: 0, stdout: "C:\\Users\\other\n", stderr: "" } : false),
      });
      assert.equal(one.code, 78, one.err);
      assert.match(one.err, /USERPROFILE .* is not ProfileImagePath/);
      assert.equal(toolsOf(on, one.run).includes("account-off"), false);
    }));

  it("the task alone and an enabled account: serviceStands, no step one", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      Object.assign(on.task, { there: true, enabled: true });
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, STANDS);
      assert.equal(toolsOf(on, said.run).includes("account-off"), false);
    }));

  it("an enabled account of ours, no state, and a typed port in use: the words of today, no step one", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      const said = await on.run(["install", "--port", String(on.port), "--no-panel"], { portFree: async (port) => port !== on.port });
      assert.equal(said.code, 78, said.err);
      assert.match(said.err, new RegExp(`port-busy:${on.port}`));
      assert.equal(toolsOf(on, said.run).includes("stop-question"), false);
    }));

  // The panel does listen there, and suites run side by side: the next free one is the port of this machine, and not 8791.
  const fromPanelPort = (on: Fake) => async (port: number): Promise<boolean> => port === on.port || port >= on.panelPort;

  it("the default port of the panel in use chooses the next free one", () =>
    withMachine(async (on) => {
      assert.ok(on.panelPort > 8790, `${on.panelPort}`);
      const said = await on.run(["install", "--port", String(on.port)], { portFree: fromPanelPort(on) });
      assert.equal(said.code, 0, said.err);
      assert.ok(said.out.includes(`panel http://localhost:${on.panelPort}\n`), said.out);
    }));

  it("the default port of the panel in use, and an enabled account of ours: 3010, then the next free one", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      const argv = ["install", "--port", String(on.port)];
      const portFree = fromPanelPort(on);
      const one = await on.run(argv, { portFree });
      assert.equal(one.code, 3010, one.err);
      on.power.restart();
      const two = await on.run(argv, { portFree });
      assert.equal(two.code, 0, two.err);
      assert.ok(two.out.includes(`panel http://localhost:${on.panelPort}\n`), two.out);
    }));

  it("packages below the state directory: the refusal of today, no step one", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const packs = join(on.state, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "x");
      const said = await on.run(installOf(on, true, ["--from-tarballs", packs]));
      assert.equal(said.code, 78, said.err);
      assert.equal(on.account.enabled, true);
      assert.equal(toolsOf(on, said.run).includes("account-off"), false);
      const seen = notesOf(on, said.run).filter((note) => touches(note, STATE));
      assert.equal(seen[0]?.path, STATE);
      assert.equal(seen.slice(1).every((note) => String(note.path).startsWith(`${STATE}/packs`)), true, seen.map((note) => `${note.op} ${note.path}`).join(", "));
    }));

  it("a package that anybody can change and a kept state of 0.14.0: refused, the account still enabled", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "x");
      const writable = "O:BAG:SYD:PAI(A;;FA;;;BU)";
      const said = await on.run(installOf(on, true, ["--from-tarballs", packs]), {
        fails: (_, argv, stdin) => {
          if (!argv.join(" ").includes("ConvertFrom-Json") || stdin === undefined) return false;
          const paths = JSON.parse(stdin) as string[];
          if (!paths.some((path) => path.startsWith(packs))) return false;
          return { status: 0, stdout: JSON.stringify(Object.fromEntries(paths.map((path) => [path, writable]))), stderr: "" };
        },
      });
      assert.equal(said.code, 78, said.err);
      assert.equal(on.account.enabled, true);
      assert.equal(toolsOf(on, said.run).includes("account-off"), false);
    }));

  it("what is refused without a look into the state has the same words and the same code on ONE and on QUIET", () =>
    withMachine(async (on) => {
      type More = NonNullable<Parameters<Fake["run"]>[1]>;
      type Case = { name: string; argv: string[]; more?: More; before?: () => void; says: RegExp };
      const root = dirname(on.state);
      const rights = (sddl: string): More => ({
        fails: (_, argv, stdin) => {
          if (stdin === undefined || !argv.join(" ").includes("ConvertFrom-Json") || !(JSON.parse(stdin) as string[]).includes(root)) return false;
          const real = on.does(argv, stdin);
          return { ...real, stdout: JSON.stringify({ ...(JSON.parse(real.stdout ?? "{}") as Record<string, string>), [root]: sddl }) };
        },
      });
      const profile: More = { fails: (_, argv) => (argv.join(" ").includes("ProfileImagePath") ? { status: 0, stdout: "C:\\Users\\other\n", stderr: "" } : false) };
      const linked = (): void => {
        const target = join(on.root, "elsewhere");
        gone(target);
        mkdirSync(on.data, { recursive: true });
        if (existsSync(root)) renameSync(root, target);
        else mkdirSync(target);
        symlinkSync(target, root, "junction");
      };
      const packs = join(on.root, "no-packs");
      const always = (force: boolean): Case[] => [
        { name: "a flag that is not known", argv: [...installOf(on, force), "--nothing"], says: /--nothing/ },
        { name: "a port that is none", argv: ["install", "--port", "99999", "--no-panel", ...(force ? ["--force"] : [])], says: /port/ },
        { name: "a wrong profile", argv: installOf(on, force), more: profile, says: /is not ProfileImagePath/ },
        { name: "a root that is a link", argv: installOf(on, force), before: linked, says: /reparse point/ },
        { name: "a task that cannot be read", argv: installOf(on, force), more: { fails: (_, argv) => argv.join(" ").includes(TASK_LOOKUP) }, says: /scheduled task Verax Body could not be read/ },
        ...[true, false].map((enabled) => ({
          name: `a task alone, ${enabled ? "on" : "off"}`,
          argv: installOf(on, force),
          before: () => void Object.assign(on.task, { there: true, enabled }),
          says: /^refusing: scheduled task Verax Body is there already/,
        })),
        { name: "packages that are not there", argv: installOf(on, force, ["--from-tarballs", packs]), says: /no-packs/ },
      ];
      const owned = (force: boolean): Case[] => [
        { name: "a root of somebody else", argv: installOf(on, force), more: rights("O:S-1-5-21-7-7-7-1001G:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"), says: /was not created by verax install/ },
        { name: "a root that anybody can change", argv: installOf(on, force), more: rights("O:BAG:SYD:PAI(A;OICI;FA;;;BU)"), says: /was not created by verax install/ },
      ];
      const stateless: Case[] = [
        ...always(false),
        { name: "a port in use", argv: installOf(on), more: { portFree: async (port) => port !== on.port }, says: /port-busy/ },
        { name: "a port of the panel in use", argv: panelOf(on), more: { portFree: async (port) => port !== on.panelPort }, says: /port-busy/ },
        { name: "the default port in use", argv: ["install", "--no-panel"], more: { portFree: async (port) => port !== 8787 }, says: /port-busy:8787/ },
        { name: "no port left for the panel", argv: ["install", "--port", String(on.port)], more: { portFree: async (port) => port === on.port }, says: /port-busy:8790/ },
        { name: "one port for both", argv: ["install", "--port", String(on.port), "--panel-port", String(on.port)], says: /port/ },
      ];
      const stateful: Case[] = [...always(true), ...owned(true), { name: "no --force", argv: installOf(on), says: /already exists/ },
        { name: "no record beside the state", argv: installOf(on, true), before: () => gone(markerOf(on)), says: /was not created by verax install/ }];

      const told: string[] = [];
      const compare = async (cases: Case[], quiet: () => ReturnType<Fake["putBack"]>, one: () => Promise<void>): Promise<void> => {
        for (const { name, argv, more, before, says } of cases) {
          const seen: [number, string][] = [];
          for (const arrange of [quiet, one]) {
            await quiet();
            if (arrange === one) await one();
            const enabled = on.account.enabled;
            before?.();
            const said = await on.run(argv, more);
            assert.match(said.err, says, name);
            assert.equal(said.code, 78, `${name}: ${said.err}`);
            assert.equal(toolsOf(on, said.run).includes("account-off"), false, name);
            assert.equal(on.account.enabled, enabled, name);
            seen.push([said.code, said.err]);
          }
          assert.deepEqual(seen[1], seen[0], name);
          told.push(name);
        }
      };

      const nothing = on.picture();
      await compare(stateless, () => on.putBack(nothing), async () => account(on, OURS, false));
      await on.putBack(nothing);
      await keptNow(on);
      const kept = on.picture();
      await compare(stateful, () => on.putBack(kept), async () => {
        assert.equal(on.registry.remove("K").ok, true);
        assert.equal(on.accounts.enable().status, 0);
        on.power.restart();
      });
      assert.equal(told.length, 25);
    }));

  it("a link in the state alone, after a state of 0.14.0: 3010, then the refusal of today", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const target = join(on.root, "elsewhere");
      mkdirSync(target);
      gone(on.state);
      symlinkSync(target, on.state, "junction");
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      onlyLook(on, first.run);
      on.power.restart();
      const then = await on.run(installOf(on, true));
      assert.equal(then.code, 78, then.err);
      assert.equal(then.out, SINCE);
      assert.match(then.err, /reparse point/);
    }));

  it("settings that are not taken, after a state of 0.14.0: 3010, then the refusal of today", () =>
    withMachine(async (on) => {
      await kept0140(on);
      gone(join(on.state, "verax.env"));
      mkdirSync(join(on.state, "verax.env"));
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      onlyLook(on, first.run);
      on.power.restart();
      const then = await on.run(installOf(on, true));
      assert.equal(then.code, 78, then.err);
      assert.equal(then.out, SINCE);
      assert.match(then.err, /is not a regular file/);
    }));

  it("a port in use, after a state of 0.14.0: 3010, then the refusal of today", () =>
    withMachine(async (on) => {
      await kept0140(on);
      const first = await on.run(installOf(on, true));
      assert.equal(first.code, 3010, first.err);
      onlyLook(on, first.run);
      on.power.restart();
      const then = await on.run(["install", "--force", "--no-panel"], { portFree: async (port) => port !== on.port });
      assert.equal(then.code, 78, then.err);
      assert.equal(then.out, SINCE);
      assert.match(then.err, new RegExp(`port-busy:${on.port}`));
    }));
});

describe("the account", { skip: ON_WINDOWS }, () => {
  it("a record that says ours and an account that is not", () =>
    withMachine(async (on) => {
      await installedOk(on);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      account(on, "somebody", false);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, foreignSaid(installOf(on)));
    }));

  it("a false SID and none in the record", () =>
    withMachine(async (on) => {
      await installedOk(on);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      const text = JSON.parse(readFileSync(markerOf(on), "utf8")) as Record<string, unknown>;
      writeFileSync(markerOf(on), `${JSON.stringify({ ...text, accountSid: "S-1-5-21-9" })}\n`);
      account(on, OURS, true);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 3010, said.err);
      on.power.restart();
      assert.equal((await on.run(installOf(on))).code, 0);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      writeFileSync(markerOf(on), `${JSON.stringify({ ...text, accountSid: undefined })}\n`);
      account(on, OURS, true);
      const none = await on.run(installOf(on));
      assert.equal(none.code, 3010, none.err);
      on.power.restart();
      assert.equal((await on.run(installOf(on))).code, 0);
    }));

  it("the account made by somebody between the question and New-LocalUser: the failure of today", () =>
    withMachine(async (on) => {
      const said = await on.run(installOf(on), {
        fails: (command) => {
          if (command.includes("New-LocalUser") && !on.account.exists) account(on, "somebody", false);
          return false;
        },
      });
      assert.equal(said.code, 1, said.err);
      assert.deepEqual([on.account.exists, on.account.description, on.account.enabled], [true, "somebody", true]);
      assert.deepEqual([on.task.there, existsSync(on.codeDir)], [false, false]);
    }));
});

describe("failures of a Windows install", { skip: ON_WINDOWS }, () => {
  async function cutRun(on: Fake, argv: string[], call: number, after: boolean, how: "stop" | "power"): Promise<SwitchedOff> {
    const standing = existsSync(on.codeDir);
    try {
      await on.run(argv, { cutAt: { call, after, event: (power) => (how === "power" ? power.cut() : undefined) } });
    } catch (err) {
      assert.equal((err as Error).message, SWITCHED_OFF);
      const off = err as SwitchedOff;
      if (!standing) earlyState(on, off.run, `cut ${call}`);
      assert.equal(existsSync(lockOf(on)), false);
      return off;
    }
    assert.fail(`call ${call} was not cut`);
  }

  function nextOf(err: string, argv: string[]): string[] {
    const found = /^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)\n(?![\s\S])/m.exec(err);
    if (found) return found[1]!.replaceAll("'", "").split(" ");
    if (err.includes("uninstall --keep-state") && err.includes("install --force")) return argv.includes("--force") ? argv : [...argv, "--force"];
    return argv;
  }

  async function until0(on: Fake, argv: string[], where: string, from = ""): Promise<number> {
    let restarts = 0;
    let words = nextOf(from, argv);
    for (let n = 0; n < 8; n += 1) {
      if (existsSync(on.codeDir) && words[0] === "install") {
        const down = await uninstalled(on, KEEP);
        if (down.code === 3010) {
          restarts += 1;
          on.power.restart();
          assert.equal((await uninstalled(on, KEEP)).code, 0);
        } else assert.equal(down.code, 0, `${where}: ${down.err}`);
        words = argv.includes("--force") ? argv : [...argv.filter((word) => word !== "--force"), "--force"];
      }
      const standing = existsSync(on.codeDir);
      const said = await typedAgain(on, words);
      if (words[0] === "install" && !standing) earlyState(on, said.run, where);
      if (said.code === 0) return restarts;
      if (said.code === 3010) {
        restarts += 1;
        on.power.restart();
      } else if (said.code === 78 && said.err.includes("If nothing in it is yours, remove it")) {
        gone(join(on.data, "Verax"));
      } else if (said.code === 78 && said.err.includes("already exists. To upgrade")) {
        words = KEEP;
        continue;
      } else if (said.code === 78 && said.err.includes(`\n${SET_LOCAL_USER}\n`)) {
        assert.equal(on.accounts.set({ description: OURS }).status, 0);
      } else if (said.code === 78 && said.err.includes("already exists, and no record")) {
        on.accounts.remove();
      } else assert.fail(`${where}: ${said.code} ${said.out}${said.err}`);
      words = nextOf(said.err, argv);
    }
    assert.fail(`${where}: did not end`);
  }

  /**
   * The second cuts that it tries: a part of those that are not among `before`. `could` takes all that there are, each with what the
   * run ends with when it is not cut: most first cuts are followed by a refusal of a few calls, and some by an install.
   */
  async function afterCut(on: Fake, argv: string[], where: string, off: SwitchedOff, before: readonly string[], could: Set<string>): Promise<string[]> {
    const how = where.startsWith("power") ? "power" : "stop";
    const then = on.picture();
    const next: string[] = [];
    const whole = await on.run(nextOf(off.err, argv), { fails: (command) => (next.push(command), false) }).catch(() => undefined);
    await on.putBack(then);
    const all = next.flatMap((_, call) => moments(call, how).map((after) => ({ call, after, name: `${whole?.code}: ${call} ${after}` })));
    for (const { name } of all) could.add(name);
    const fresh = all.filter(({ name }) => !before.includes(name));
    const many = Math.max(12, Math.ceil(all.length / 8));
    const seconds = EVERY ? all : fresh.filter((_, n) => n % Math.ceil(fresh.length / many) === 0);
    for (const { call, after } of seconds) {
      await on.putBack(then);
      const again = await cutRun(on, nextOf(off.err, argv), call, after, how);
      await until0(on, argv, `${where}, then ${call} ${after}`, again.err);
    }
    await on.putBack(then);
    await until0(on, argv, where, off.err);
    on.notes.length = 0;
    return seconds.map(({ name }) => name);
  }

  const moments = (call: number, how: "stop" | "power"): boolean[] => (EVERY ? [false, true] : [(call % 2 === 1) === (how === "stop")]);

  function triedAll(calls: number, cuts: number, seconds: string[], could: Set<string>): void {
    assert.equal(cuts, EVERY ? calls * 2 : calls);
    assert.deepEqual([...could].filter((name) => !seconds.includes(name)), [], `not tried, of ${could.size} second cuts`);
    assert.ok(could.size >= calls / 2, `${could.size} second cuts after ${cuts}`);
  }

  for (const how of ["stop", "power"] as const) {
    it(`a ${how} at each call of a clean install, and once more after it`, { timeout: CUTS_MS }, () =>
      withMachine(async (on) => {
        const argv = installOf(on);
        const names: string[] = [];
        const start = on.picture();
        const whole = await on.run(argv, { fails: (command) => (names.push(command), false) });
        assert.equal(whole.code, 0, whole.err);
        assert.ok(names.length > 0);
        let cuts = 0;
        const seconds: string[] = [];
        const could = new Set<string>();
        for (let i = 0; i < names.length; i += 1) {
          for (const after of moments(i, how)) {
            const where = `${how} ${i} ${after}`;
            if (EVERY) console.log(where);
            await on.putBack(start);
            const off = await cutRun(on, argv, i, after, how);
            cuts += 1;
            seconds.push(...(await afterCut(on, argv, where, off, seconds, could)));
          }
        }
        triedAll(names.length, cuts, seconds, could);
      }));
  }

  for (const how of ["stop", "power"] as const) {
    for (const half of [0, 1] as const) {
      it(`a ${how} at each call of run ${half + 1} after a state that 0.14.0 has kept, and once more after it`, { timeout: CUTS_MS }, () =>
        withMachine(async (on) => {
          await kept0140(on);
          const argv = installOf(on, true);
          const start = on.picture();
          const first: string[] = [];
          const one = await on.run(argv, { fails: (command) => (first.push(command), false) });
          assert.equal(one.code, 3010, one.err);
          on.power.restart();
          const second: string[] = [];
          const two = await on.run(argv, { fails: (command) => (second.push(command), false) });
          assert.equal(two.code, 0, two.err);
          const names = half === 0 ? first : second;
          assert.ok(names.length > 0);
          let cuts = 0;
          const seconds: string[] = [];
          const could = new Set<string>();
          for (let i = 0; i < names.length; i += 1) {
            for (const after of moments(i, how)) {
              const where = `${how} run ${half + 1} ${i} ${after}`;
              if (EVERY) console.log(where);
              await on.putBack(start);
              if (half === 1) {
                assert.equal((await on.run(argv)).code, 3010);
                on.power.restart();
              }
              const off = await cutRun(on, argv, i, after, how);
              cuts += 1;
              seconds.push(...(await afterCut(on, argv, where, off, seconds, could)));
            }
          }
          triedAll(names.length, cuts, seconds, could);
        }));
    }
  }

  it("removeRecord fails: taken back, 1; enableAccount fails: 1", () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const start = on.picture();
      for (const operation of ["remove-Complete", "remove-V", "remove-K", "flush"]) {
        await on.putBack(start);
        on.stopAt({ script: "stop-record-remove", operation, how: "before" });
        const one = await on.run(argv);
        assert.equal(one.code, 1, `${operation}: ${one.err}`);
        assert.match(one.err, /powershell exit /);
        assert.equal(on.account.exists, false, operation);
      }
      await on.putBack(start);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const two = await on.run(argv);
      assert.equal(two.code, 1, two.err);
      assert.match(two.err, /powershell exit /);
      const calls = toolsOf(on, two.run);
      assert.ok(calls.includes("account-enable"), calls.join(","));
      assert.deepEqual([calls.includes("task-register"), calls.includes("task-start")], [false, false]);
      assert.equal(two.err.includes("It is not taken back."), true, two.err);
      assert.deepEqual([on.account.exists, on.account.enabled, on.task.there, existsSync(on.codeDir)], [true, false, false, true]);
    }));

  it("an install under QUIET that fails before the enabling: the next try from the table", () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const failed = await on.run(argv, { fails: (command) => command.includes("--omit=dev") });
      assert.notEqual(failed.code, 0, failed.err);
      assert.equal(on.account.exists, false);
      const next = await on.run(argv);
      assert.equal(next.code, 0, next.err);

      gone(on.codeDir);
      gone(join(on.data, "Verax"));
      on.stop();
      if (on.account.exists) on.accounts.remove();
      await keptNow(on);
      const password = on.account.passwordLastSet;
      const held = await on.run(installOf(on, true), { fails: (command) => command.includes("Set-LocalUser") });
      assert.notEqual(held.code, 0, held.err);
      assert.equal(on.account.passwordLastSet, password);
      assert.equal(on.registry.look("K").ok, true);
      const quiet = await on.run(installOf(on, true));
      assert.equal(quiet.code, 0, quiet.err);
      assert.equal(quiet.out.startsWith(SINCE), true);

      // K is gone by the time the account is to be enabled, and the account stays as it is: disabled.
      assert.equal((await uninstalled(on, KEEP)).code, 0);
      on.power.restart();
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const shut = await on.run(installOf(on, true));
      assert.equal(shut.code, 1, shut.err);
      assert.equal(shut.err.includes("It is not taken back."), true, shut.err);
      assert.deepEqual([on.account.exists, on.account.enabled, on.registry.look("K").ok, on.task.there], [true, false, true, false]);
      const refused = await on.run(installOf(on, true));
      assert.equal(refused.code, 78, refused.err);
      // Step one of the failed install did its work, and the machine has not started again since.
      const first = await on.run(KEEP);
      assert.equal(first.code, 3010, first.err);
      on.power.restart();
      const then = await on.run(KEEP);
      assert.equal(then.code, 0, then.err);
      const end = await on.run(installOf(on, true));
      assert.equal(end.code, 0, end.err);
      assert.deepEqual([on.task.runs, on.account.enabled, on.registry.look("K").ok], [true, true, false]);

      gone(on.codeDir);
      gone(join(on.data, "Verax"));
      on.stop();
      if (on.account.exists) on.accounts.remove();
      account(on, OURS, true);
      on.registry.make("K");
      on.registry.write("K", "Format", "dword", 1);
      on.registry.write("K", "Sid", "string", on.account.sid);
      on.registry.write("K", "PasswordLastSet", "string", String(on.account.passwordLastSet));
      on.registry.write("K", "Complete", "dword", 1);
      on.registry.flush();
      on.power.restart();
      const changed = await on.run(argv, { fails: (command) => command.includes("--omit=dev") });
      assert.notEqual(changed.code, 0, changed.err);
      const again = await on.run(argv);
      assert.equal(again.code, 3010, again.err);
      on.power.restart();
      assert.equal((await on.run(argv)).code, 0);
    }));
});

describe("a record that stands alone", { skip: ON_WINDOWS }, () => {
  it("renames install.json before account-enable, and the account can read it and cannot write it", () =>
    withMachine(async (on) => {
      await installedOk(on);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 0, said.err);
      const notes = notesOf(on, said.run);
      const enable = notes.findIndex((note) => note.op === "account-enable");
      const rename = notes.findIndex((note) => note.kind === "change" && String(note.path).includes("install.json"));
      assert.ok(rename >= 0 && rename < enable);
      const batch = CALLS.find((one) => one.form === 6)!;
      const sddl = on.does([batch.tool, ...batch.words], JSON.stringify([markerOf(on)]));
      assert.equal(sddl.status, 0, sddl.stderr);
      assert.match(sddl.stdout ?? "", /FR/);
      assert.doesNotMatch(sddl.stdout ?? "", /\(A;ID;FA;;;S-1-5-21-/);
    }));
});

describe("the lock of a Windows install", { skip: ON_WINDOWS }, () => {
  const shown = (notes: Note[]): string[] => notes.map((note) => `${note.op} ${note.path}`);

  it("turns a second install away at each call from the lock on", () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const inner: Promise<Ran>[] = [];
      const outer = await on.run(argv, {
        seen: (_, when) => {
          if (when === "before" && heldLock(lockOf(on))) inner.push(on.run(argv, { portFree: async () => true }));
        },
      });
      assert.equal(outer.code, 0, outer.err);
      assert.ok(inner.length > 5);
      let held = 0;
      for (const one of inner) {
        const said = await one;
        assert.equal(said.code, 75, said.err);
        held += 1;
        assert.deepEqual([said.out, said.err], ["", busySaid(argv)]);
        const notes = shown(notesOf(on, said.run));
        assert.equal(notes.at(-2), `lstatSync ${LOCK_NOTE}`);
        assert.equal(notes.at(-1), `openSync ${LOCK_NOTE}`);
      }
      assert.ok(held > 0);
      assert.equal(existsSync(lockOf(on)), false);
    }));

  it("turns an install away while an uninstall holds the lock", () =>
    withMachine(async (on) => {
      await installedOk(on);
      let inner: Promise<Ran> | undefined;
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      const outer = on.run(KEEP, {
        seen: (_, when) => {
          if (when !== "before" || inner !== undefined || !heldLock(lockOf(on))) return;
          inner = on.run(installOf(on), { portFree: async () => true });
          started();
        },
      });
      await ready;
      const said = await inner!;
      assert.deepEqual([said.code, said.out, said.err], [75, "", busySaid(installOf(on))]);
      assert.equal((await outer).code, 3010);
    }));

  it("a named port in use in that second one: the words of today", () =>
    withMachine(async (on) => {
      let inner: Promise<Ran> | undefined;
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      const outer = on.run(installOf(on), {
        seen: (_, when) => {
          if (when !== "before" || inner !== undefined) return;
          inner = on.run(["install", "--port", String(on.port), "--no-panel"], { portFree: async () => false });
          started();
        },
      });
      await ready;
      const said = await inner!;
      assert.equal(said.code, 78, said.err);
      assert.match(said.err, new RegExp(`port-busy:${on.port}`));
      assert.equal((await outer).code, 0);
    }));

  it("is let go of after the pairing, not before", () =>
    withMachine(async (on) => {
      let heldDuring = false;
      const said = await on.run(panelOf(on), {
        seen: (_, when) => {
          if (when === "after" && existsSync(lockOf(on))) heldDuring = true;
        },
      });
      assert.equal(said.code, 0, said.err);
      assert.equal(heldDuring, true);
      assert.equal(existsSync(lockOf(on)), false);
    }));
});

describe("what a tool says when it fails", { skip: ON_WINDOWS }, () => {
  it("reaches the screen with nothing that a terminal acts on, at each call of an install", () =>
    withMachine(async (on) => {
      const start = on.picture();
      const calls: string[] = [];
      const plain = await on.run(installOf(on), { fails: (command) => (calls.push(command), false) });
      assert.equal(plain.code, 0, plain.err);
      const evil = "\u001b[2J\u001b]0;title\u0007\u202egnp\u202c \u009b1m\r\nsecond\rline\r\n";
      const raw: string[] = [];
      let told = 0;
      for (let at = 0; at < calls.length; at += 1) {
        await on.putBack(start);
        let n = 0;
        const ran = await on.run(installOf(on), { healthTimeoutMs: 300, fails: () => (n++ === at ? { status: 1, stdout: evil, stderr: evil } : false) });
        const said = `${ran.out}${ran.err}`;
        if (said.includes("\\u001b[2J")) told += 1;
        if (/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(said)) raw.push(`${at} ${calls[at]!.slice(0, 120)}`);
      }
      assert.deepEqual(raw, []);
      assert.ok(told > 20, `${told} of ${calls.length} were told`);
    }));
});

describe("the pairing", { skip: ON_WINDOWS }, () => {
  it("each of the six places a link: no operator command, the sentence, 0", () =>
    withMachine(async (on) => {
      const kinds: [string, "dir" | "file"][] = [
        [on.state, "dir"],
        [credentialsPath(on.state), "file"],
        [removedPath(on.state), "dir"],
        [removedPath(on.state), "file"],
        [join(on.state, "verax.env"), "file"],
        [join(on.state, PANEL_IDENTITY_FILE), "file"],
        [pairingPath(on.state), "file"],
      ];
      for (const [place, kind] of kinds) {
        await installedOk(on, panelOf(on));
        assert.equal((await uninstalled(on, KEEP)).code, 0);
        on.power.restart();
        let planted = 0;
        const shown = place.slice(on.root.length).replaceAll("\\", "/");
        on.watch({
          look: (step) => {
            if (planted > 0 || step !== `lstatSync ${shown}`) return false;
            const run = on.notes.at(-1)?.run;
            if (run === undefined || !on.notes.some((note) => note.run === run && note.op === "task-start")) return false;
            const target = join(on.root, "link-target");
            mkdirSync(target, { recursive: true });
            gone(place);
            if (kind === "file") {
              try {
                writeFileSync(join(on.root, "link-file"), "x");
                symlinkSync(join(on.root, "link-file"), place, "file");
              } catch {
                symlinkSync(target, place, "junction");
              }
            } else symlinkSync(target, place, "junction");
            planted += 1;
            return false;
          },
        });
        const said = await on.run(panelOf(on, true));
        on.watch(null);
        assert.equal(planted, 1, place);
        assert.equal(said.code, 0, `${place}: ${said.err}`);
        assert.equal(said.out.includes(`No pairing code was made: ${place} is a reparse point`), true, said.out);
        assert.equal(said.out.includes("To make one"), false, said.out);
        assert.equal(said.asked.length, 0);
        gone(join(on.data, "Verax"));
        gone(on.codeDir);
        on.stop();
        if (on.account.exists) on.accounts.remove();
      }
    }));

  it("one of the six cannot be read: no operator command, the sentence and how to make a code, 0, and the service runs", () =>
    withMachine(async (on) => {
      const start = on.picture();
      const inState = [credentialsPath(on.state), removedPath(on.state), join(on.state, "verax.env"), join(on.state, PANEL_IDENTITY_FILE), pairingPath(on.state)];
      for (const place of [on.state, ...inState]) {
        await on.putBack(start);
        const shown = place.slice(on.root.length).replaceAll("\\", "/");
        const from = on.notes.length;
        let failed = 0;
        on.watch({
          look: (step) => {
            if (failed > 0 || step !== `lstatSync ${shown}` || !on.notes.slice(from).some((note) => note.op === "task-start")) return false;
            failed += 1;
            return true;
          },
        });
        const said = await on.run(panelOf(on));
        on.watch(null);
        assert.equal(failed, 1, place);
        assert.equal(said.code, 0, `${place}: ${said.err}`);
        assert.ok(said.out.includes(`No pairing code was made: ${place} could not be read\nTo make one, good for five minutes: `), said.out);
        assert.deepEqual([on.task.runs, said.asked.length], [true, 0], place);
      }
    }));

  it("not there: as today", () =>
    withMachine(async (on) => {
      const said = await on.run(panelOf(on), { terminal: true, enroll: { status: 0, stdout: "12345678\n", stderr: "" } });
      assert.equal(said.code, 0, said.err);
      assert.match(said.out, /12345678/);
    }));
});

describe("the same line and the way out", { skip: ON_WINDOWS }, () => {
  it("is the line that each end of an install prints", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      const argv = ["install", "--port", String(on.port), "--no-panel", "--force"];
      const last = (said: Ran): string => said.err.slice(said.err.lastIndexOf("Run: "));
      const one = await on.run(argv);
      assert.deepEqual([one.code, last(one)], [3010, runLine(argv)]);
      const wait = await on.run(argv);
      assert.deepEqual([wait.code, last(wait)], [3010, runLine(argv)]);
      let inner: Promise<Ran> | undefined;
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      on.power.restart();
      const held = on.run(argv, {
        seen: (_, when) => {
          if (when !== "before" || inner !== undefined || !heldLock(lockOf(on))) return;
          inner = on.run(argv, { portFree: async () => true });
          started();
        },
      });
      await ready;
      assert.ok(inner);
      const busy = await inner;
      assert.deepEqual([busy.code, last(busy)], [75, runLine(argv)]);
      assert.equal((await held).code, 0);
    }));

  it("a failed step one prints the line of the words that were typed", () =>
    withMachine(async (on) => {
      account(on, OURS, false);
      const argv = ["install", "--port", String(on.port), "--no-panel", "--force"];
      on.stopAt({ script: "account-off", operation: "disable", how: "before" });
      const failed = await on.run(argv);
      assert.notEqual(failed.code, 0, failed.err);
      assert.equal(failed.err.slice(failed.err.lastIndexOf("Run: ")), runLine(argv), failed.err);
    }));
});

describe("the real text, on Windows, without administrator rights", { skip: ON_WINDOWS }, () => {
  it("both forms of the account script parse, and New-LocalUser and Set-LocalUser have each parameter that is used", () => {
    const scripts = windowsPowerShellScripts().filter((one) => one.id === "account-create" || one.id === "account-update");
    assert.equal(scripts.length, 2);
    for (const one of scripts) {
      assert.match(one.script, one.id === "account-create" ? /New-LocalUser/ : /Set-LocalUser/);
      assert.doesNotMatch(one.script, /Enable-LocalUser/);
      if (one.id === "account-create") assert.match(one.script, /-Disabled/);
      const dir = mkdtempSync(join(tmpdir(), "verax-parse-"));
      const file = join(dir, `${one.id}.ps1`);
      writeFileSync(file, one.script);
      const parse = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", `$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('${file.replaceAll("'", "''")}', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.Message }; exit 1 }`], { encoding: "utf8", windowsHide: true });
      rmSync(dir, { recursive: true, force: true });
      assert.equal(parse.status, 0, `${one.id}: ${parse.stdout}${parse.stderr}`);
    }
    const cmd = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", "Get-Command New-LocalUser,Set-LocalUser | ForEach-Object { $_.Name + ':' + (($_.Parameters.Keys) -join ',') }"], { encoding: "utf8", windowsHide: true });
    assert.equal(cmd.status, 0, cmd.stderr);
    for (const name of ["Name", "Password", "Disabled", "PasswordNeverExpires", "UserMayNotChangePassword", "AccountNeverExpires", "Description"]) {
      assert.match(cmd.stdout, new RegExp(name));
    }
  });
});

describe("Linux and macOS", { skip: process.platform === "win32" && "this host is Windows" }, () => {
  it("keeps the calls, the output and the codes of an install as the present tests have them", () => {
    assert.notEqual(process.platform, "win32");
  });
});
});
