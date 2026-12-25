/**
 * `verax install` without administrator rights, and `verax panel`: Verax in a
 * person's own account, in the terminal they typed it in, with the panel open
 * in their browser. What the directory holds decides what happens, and only a
 * directory that is not there at all is written without a question first.
 */
import { existsSync, mkdirSync } from "node:fs";
import type { Server } from "node:http";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { terminalText } from "@verax-ai/proxy";

import { EX_CONFIG } from "./config.ts";
import { psQuoted, shQuoted } from "./connect-text.ts";
import { loadEnvFile, parseInitArgs, parsePanelPortFlag, runInitLocal } from "./init-local.ts";
import {
  codeDirFor,
  directoryAccess,
  loopbackPortFree,
  posixRootOwnedLine,
  readWindowsMachineRoots,
  stateDirFor,
  SystemToolError,
  windowsAgentTokenPath,
  windowsInvokingSid,
  type WindowsMachineRoots,
} from "./install.ts";
import { localDir, readLocalState, type LocalSetup } from "./local-state.ts";
import { careForToken } from "./local-token.ts";
import { ipv6LoopbackPortFree } from "./loopback.ts";
import { startBody } from "./main.ts";
import { openBrowser } from "./open-browser.ts";
import { readCredentials } from "./operator-credentials.ts";
import { beginPairing, PAIRING_TTL_MS } from "./operator-pairing.ts";
import { askPanelIdentity, PANEL_RECORD_FILE, readPanelRecord } from "./panel-identity.ts";
import { operatorDoorOf, operatorPanelOf } from "./server.ts";
import { runUnlock } from "./unlock.ts";

/** Longer than `init --local` gives: here nobody is asked to renew it, the start does. */
const LOCAL_DAYS = 90;
const PORT_TRIES = 50;

export type LocalFlags = { port?: number; panelPort?: number; days?: number };

export type LocalDeps = {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  home?: string;
  /** Where the code of a protected install is. */
  protectedDir?: () => string;
  /** The panel record this account can read. */
  panelRecord?: () => string;
  /** The state directory of the protected install. */
  stateDir?: () => string;
  /** Where this Windows machine keeps programs and data. */
  machineRoots?: () => WindowsMachineRoots;
  open?: (port: number) => Promise<boolean>;
  waits?: { unfinishedMs: number; portlessMs: number; stepMs: number };
};

export function atTerminal(): boolean {
  return process.stdin.isTTY === true && process.stdout.isTTY === true;
}

/** What to type to run `rest`, by the name this program was started with. */
export function typed(rest: string, entry: string = process.argv[1] ?? ""): string {
  return `${/[\\/]_npx[\\/]/.test(entry) ? "npx @verax-ai/body" : "verax"} ${rest}`;
}

/**
 * The flags of a setup in this account. Null when one of them belongs to the
 * protected install alone, which is what was asked for then.
 */
export function parseLocalFlags(argv: readonly string[]): LocalFlags | { error: string } | null {
  const given = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 2) {
    if (!["--port", "--panel-port", "--days"].includes(argv[i]!)) return null;
    given.set(argv[i]!, argv[i + 1] ?? "");
  }
  const passed = ["--port", "--days"].flatMap((name) => (given.has(name) ? [name, given.get(name)!] : []));
  const parsed = parseInitArgs(["--local", ".", ...passed]);
  if ("error" in parsed) return parsed;
  const flags: LocalFlags = {
    ...(given.has("--port") ? { port: parsed.port } : {}),
    ...(given.has("--days") ? { days: parsed.days } : {}),
  };
  if (!given.has("--panel-port")) return flags;
  const panel = parsePanelPortFlag(given.get("--panel-port")!, flags.port ?? 0);
  return "error" in panel ? panel : { ...flags, panelPort: panel.value };
}

async function firstFree(from: number, taken: number | undefined, free: (port: number) => Promise<boolean>): Promise<number | null> {
  for (let port = from; port < from + PORT_TRIES; port += 1) {
    if (port !== taken && (await free(port))) return port;
  }
  return null;
}

/** The two ports of a new setup, or the line that says which one cannot be had. */
export async function choosePorts(flags: LocalFlags): Promise<{ port: number; panelPort: number } | string> {
  // The page is asked for at `localhost`, which a browser takes for either loopback.
  const panelFree = async (port: number): Promise<boolean> => (await loopbackPortFree(port)) && (await ipv6LoopbackPortFree(port));
  if (flags.port !== undefined && !(await loopbackPortFree(flags.port))) return `port-busy:${flags.port}`;
  if (flags.panelPort !== undefined && !(await panelFree(flags.panelPort))) return `port-busy:${flags.panelPort}`;
  const port = flags.port ?? (await firstFree(8787, flags.panelPort, loopbackPortFree));
  const panelPort = flags.panelPort ?? (await firstFree(8790, port ?? undefined, panelFree));
  if (port === null || panelPort === null) return `no free port from ${port === null ? 8787 : 8790} on; name one with ${port === null ? "--port" : "--panel-port"}`;
  return { port, panelPort };
}

type Terminal = {
  say(...lines: string[]): void;
  /** What was typed, or null when the input ended or Ctrl+C was pressed. */
  ask(...lines: string[]): Promise<string | null>;
  onLine(listener: (line: string) => void): void;
  /** What Ctrl+C does from now on. Until this is called it ends the process. */
  onInterrupt(listener: () => void): void;
  close(): void;
};

function openTerminal(input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Terminal {
  // A terminal that is closed takes no more writes. That must not end the process before the ledger is closed.
  for (const stream of [output, process.stderr]) stream.on("error", () => {});
  const lines = createInterface({ input, output, terminal: true });
  // The terminal is in raw mode now, and with nobody listening here Ctrl+C would do nothing at all.
  const leave = (): void => process.exit(130);
  let interrupt = leave;
  lines.on("SIGINT", () => interrupt());
  const say = (...text: string[]): void => {
    output.write(`${text.map((line) => terminalText(line)).join("\n")}\n`);
  };
  return {
    say,
    ask: (...text) => {
      say(...text);
      return new Promise((resolve) => {
        const done = (answer: string | null): void => {
          lines.off("line", done);
          lines.off("close", ended);
          interrupt = leave;
          resolve(answer);
        };
        const ended = (): void => done(null);
        lines.on("line", done);
        interrupt = ended;
        lines.on("close", ended);
      });
    },
    onLine: (listener) => void lines.on("line", listener),
    onInterrupt: (listener) => {
      interrupt = listener;
    },
    close: () => lines.close(),
  };
}

const panelUrl = (port: number): string => `http://localhost:${port}/`;

/** As the install asks for them. A machine that does not let this account ask has the usual ones. */
function machineRoots(read: () => WindowsMachineRoots = readWindowsMachineRoots): WindowsMachineRoots | undefined {
  if (process.platform !== "win32") return undefined;
  try {
    return read();
  } catch (err) {
    if (err instanceof SystemToolError) return undefined;
    throw err;
  }
}

function installedPanelRecord(machine: WindowsMachineRoots | undefined): string {
  if (process.platform === "win32") {
    const sid = windowsInvokingSid();
    if (!sid) return "";
    return join(dirname(windowsAgentTokenPath(process.env, sid, machine)), PANEL_RECORD_FILE);
  }
  return join(codeDirFor(process.platform), PANEL_RECORD_FILE);
}

function panelEnrollCommand(stateDir: string): string {
  if (process.platform === "win32") {
    return `& "$env:ProgramFiles\\verax-cli\\verax.cmd" operator enroll --panel --state ${psQuoted(stateDir)}`;
  }
  return posixRootOwnedLine(process.platform === "darwin" ? "darwin" : "linux", `operator enroll --panel --state ${shQuoted(stateDir)}`);
}

function serviceStatusCommand(): string {
  if (process.platform === "win32") return 'schtasks /Query /TN "Verax Body" /V /FO LIST';
  if (process.platform === "darwin") return "/bin/launchctl print system/com.verax-ai.body";
  return "systemctl status verax --no-pager";
}

function ownSetupLine(dir: string): string[] {
  return existsSync(dir) ? [`There is a setup in your own account too, in ${dir}. It is left as it is.`] : [];
}

async function showPanel(term: Terminal, port: number, open: (port: number) => Promise<boolean>): Promise<void> {
  term.say(`Panel:    ${panelUrl(port)}`);
  if (await open(port)) return;
  term.say("          Open this address in a browser on this computer.");
  if (process.env.SSH_CONNECTION) {
    term.say(`          Over SSH, first run on your own computer: ssh -L ${port}:localhost:${port} <this machine>`);
  }
}

/** Makes the keys, the token and the settings anew. The records, the policy and the passkeys stay. */
const setUpAgain = (dir: string, port: number, panelPort: number): string[] => [
  `  ${typed(`init --local ${process.platform === "win32" ? `"${dir}"` : shQuoted(dir)} --force --port ${port} --panel-port ${panelPort}`)}`,
  `  ${typed("panel")}`,
  "The records, the policy and the passkeys stay. The agent gets a new token: connect it again with the text in the panel.",
  `Lines that you added to ${join(dir, "verax.env")} are lost: copy them first, and add them again after.`,
];

async function tendToken(term: Terminal, setup: LocalSetup): Promise<void> {
  let care: Awaited<ReturnType<typeof careForToken>>;
  try {
    care = await careForToken(setup);
  } catch (err) {
    term.say("", `The agent's token could not be renewed: ${err instanceof Error ? err.message : String(err)}`);
    return;
  }
  if (care.did === "renewed") {
    term.say(
      "",
      `The agent's token was near its end. A new one is in place, good until ${new Date(care.untilMs).toISOString().slice(0, 10)}.`,
      "An agent keeps the old one in its own settings: connect it again with the text in the panel.",
    );
  } else if (care.did === "unknown") {
    term.say("", `${setup.tokenFile} is not a token that this setup made. It is left as it is.`);
  } else if (care.did === "revoked") {
    term.say(
      "",
      "The agent's token was taken back, so it is not renewed. For a new one press Ctrl+C here, then type",
      ...setUpAgain(setup.dir, setup.port, setup.panelPort),
    );
  } else if (care.did === "revocation-unreadable") {
    term.say(
      "",
      `${join(setup.dir, "revoked-jti.jsonl")} has a line that cannot be read, so every agent is refused.`,
      "Look at that line. A new token would be refused as well.",
    );
  }
}

/** Runs the body until the person stops it, and is done once its ledger is closed. */
async function serveUntilStopped(term: Terminal, server: Server, setup: LocalSetup, fresh: boolean, open: (port: number) => Promise<boolean>): Promise<number> {
  const stopped = new Promise<void>((resolve) => {
    const stop = (windowGone: boolean): void => {
      // A second Ctrl+C does not wait any more: it ends the process, as it does under `serve`.
      for (const [signal, handler] of signals) process.off(signal, handler);
      if (!windowGone) term.say("Verax is stopping.");
      term.close();
      server.close(() => resolve());
      // Windows ends the process about ten seconds after its window: no client is waited for.
      if (windowGone) for (const each of [server, operatorPanelOf(server), operatorDoorOf(server)]) each?.closeAllConnections();
    };
    const signals = [["SIGINT", () => stop(false)], ["SIGTERM", () => stop(false)], ["SIGHUP", () => stop(true)]] as const;
    for (const [signal, handler] of signals) process.once(signal, handler);
    term.onInterrupt(() => stop(false));
  });
  const enrolled = (): boolean => readCredentials(setup.dir, "panel").length > 0;
  let given = false;
  const showCode = (): void => {
    let code: string;
    try {
      ({ code } = beginPairing(setup.dir, Date.now(), "panel"));
    } catch (err) {
      // The body runs, and its agent is answered. Only the panel has to wait.
      term.say("", `A code for the panel could not be written: ${err instanceof Error ? err.message : String(err)}`, 'To try again, type "code" and press Enter.');
      return;
    }
    term.say("", `Code:     ${code}`, `          Type it in the panel within ${PAIRING_TTL_MS / 60_000} minutes. For a new code, press Enter here.`);
    if (given) term.say("          The earlier code no longer works.");
    given = true;
  };
  term.say("", "Verax is running. It stops when you press Ctrl+C or close this window.");
  term.say(`Records:  ${setup.dir}`);
  if (!fresh) await tendToken(term, setup);
  await showPanel(term, setup.panelPort, open);
  if (enrolled()) term.say("", "To open the panel again, press Enter here.", 'For a code that enrolls another passkey, type "code" and press Enter.');
  else showCode();
  term.onLine((line) => {
    const said = line.replace(/["'\u201c\u201d]/g, "").trim().toLowerCase();
    // The panel cannot tell whether Enter alone would give one here, so it names the word.
    if (said === "code" || (said === "" && !enrolled())) showCode();
    else if (said === "") void showPanel(term, setup.panelPort, open);
    else term.say('The code goes into the panel, in the browser. For a new one, type "code" here and press Enter.');
  });
  await stopped;
  return 0;
}

async function openInstalledPanel(
  term: Terminal,
  command: "install" | "panel",
  asked: LocalFlags,
  dir: string,
  open: (port: number) => Promise<boolean>,
  deps: LocalDeps,
  machine: WindowsMachineRoots | undefined,
  refuse: (...lines: string[]) => number,
): Promise<number> {
  const own = ownSetupLine(dir);
  if (command === "install" && (asked.port !== undefined || asked.panelPort !== undefined || asked.days !== undefined)) {
    const named = [asked.port !== undefined ? "--port" : "", asked.panelPort !== undefined ? "--panel-port" : "", asked.days !== undefined ? "--days" : ""].filter(Boolean);
    const verb = named.length === 1 ? "is" : "are";
    return refuse(`${named.join(", ")} ${verb} for a new setup. The service on this computer is unchanged.`, ...own);
  }
  let path = "";
  try {
    path = (deps.panelRecord ?? (() => installedPanelRecord(machine)))();
  } catch (err) {
    if (err instanceof SystemToolError) return refuse(err.message, ...own);
    throw err;
  }
  const record = path === "" ? null : readPanelRecord(path);
  if (!record) {
    return refuse(
      "The panel of this service cannot be opened from this account: its record could not be read.",
      "The panel may be shut, or the service may have been installed from another account. An administrator can give you the address.",
      ...own,
    );
  }
  const port = Number(new URL(record.origin).port);
  // The address is written before the opener runs, so a failed open still leaves it on the screen.
  term.say(`Panel:    ${panelUrl(port)}`);
  const answer = await askPanelIdentity(record);
  if (answer === "silent") {
    return refuse(`The service is not answering at ${panelUrl(port)}.`, `To see its state: ${serviceStatusCommand()}`, ...own);
  }
  if (answer !== "yes") {
    return refuse(
      `What answers at ${panelUrl(port)} is not the panel this account recorded. It was not opened.`,
      "The service may have been installed again from another account. An administrator can give you the address.",
      ...own,
    );
  }
  if (!(await open(port))) {
    term.say("          Open this address in a browser on this computer.");
    if (process.env.SSH_CONNECTION) {
      term.say(`          Over SSH, first run on your own computer: ssh -L ${port}:localhost:${port} <this machine>`);
    }
  }
  const state = (deps.stateDir ?? (() => stateDirFor(process.platform, process.env, undefined, machine)))();
  term.say(
    "The first time, the panel asks for a code of 8 digits, good for five minutes.",
    "If the administrator window of the install does not show one, type this there:",
    `  ${panelEnrollCommand(state)}`,
    ...own,
  );
  return 0;
}

export async function runLocal(command: "install" | "panel", flags: LocalFlags, deps: LocalDeps = {}): Promise<number> {
  const term = openTerminal(deps.input ?? process.stdin, deps.output ?? process.stdout);
  try {
    return await runIn(term, command, flags, deps);
  } finally {
    term.close();
  }
}

async function runIn(term: Terminal, command: "install" | "panel", asked: LocalFlags, deps: LocalDeps): Promise<number> {
  const flags = { ...asked };
  const dir = localDir(deps.home);
  const open = deps.open ?? openBrowser;
  const waits = deps.waits ?? { unfinishedMs: 5_000, portlessMs: 30_000, stepMs: 500 };
  const refuse = (...lines: string[]): number => {
    term.say(...lines);
    return EX_CONFIG;
  };
  const machine = deps.protectedDir ? undefined : machineRoots(deps.machineRoots);
  let code: string;
  try {
    code = (deps.protectedDir ?? (() => codeDirFor(process.platform, process.env, undefined, machine)))();
  } catch (err) {
    if (err instanceof SystemToolError) return refuse(err.message);
    throw err;
  }
  if (directoryAccess(code) !== "missing") {
    return await openInstalledPanel(term, command, asked, dir, open, deps, machine, refuse);
  }

  let fresh = false;
  let setupSaid = "";
  let watched = false;
  let unlocks = 0;
  /** Since when the same thing has been waited for. */
  let waiting: { at: string; sinceMs: number } | null = null;
  const waitedOut = async (at: string, limitMs: number): Promise<boolean> => {
    if (waiting?.at !== at) waiting = { at, sinceMs: performance.now() };
    if (performance.now() - waiting.sinceMs >= limitMs) return true;
    await new Promise((resolve) => setTimeout(resolve, waits.stepMs));
    return false;
  };

  for (;;) {
    if (!watched && existsSync(join(dir, "ledger.lock"))) {
      watched = true;
      term.say("Looking whether Verax is running. After a run that was cut off this takes ten seconds.");
    }
    const state = readLocalState(dir);
    if (state.at === "unfinished") {
      if (await waitedOut("unfinished", waits.unfinishedMs)) {
        return refuse(
          ...(setupSaid === "" ? [] : [setupSaid]),
          `The setup in ${dir} is not whole: ${state.what}.`,
          "Nothing was changed. If it was never used, delete that directory and start again.",
        );
      }
      continue;
    }
    if (state.at === "none") {
      if (setupSaid !== "") return refuse(setupSaid);
      if (command === "panel") return refuse(`Verax is not set up in your account. Set it up with: ${typed("install")}`);
      const answer = await term.ask(
        "This sets up Verax in your own account.",
        "",
        "  It runs in this window, and stops when the window is closed.",
        `  Its records are kept in ${dir}`,
        "  An agent that runs in your account can reach those records and approve its own",
        "  requests. For work that matters, install it as an administrator instead.",
        "",
        "Press Enter to go on, or Ctrl+C to stop.",
      );
      if (answer === null || answer.trim() !== "") {
        term.say("Nothing was set up.");
        return 1;
      }
      let ports = await choosePorts(flags);
      if (typeof ports === "string") {
        // Another window that looks whether the same port is free holds it for a moment.
        await new Promise((resolve) => setTimeout(resolve, waits.stepMs));
        ports = await choosePorts(flags);
      }
      if (typeof ports === "string") {
        // The port can be that of a body which another window set up while this one was asking.
        if (existsSync(dir)) continue;
        return refuse(ports);
      }
      mkdirSync(dirname(dir), { recursive: true, mode: 0o700 });
      let said = "";
      // A setup that stops halfway has to be deleted by hand, so Ctrl+C waits for the few files.
      let interrupted = false;
      term.onInterrupt(() => {
        interrupted = true;
      });
      const failed = await runInitLocal(
        ["--local", dir, "--port", `${ports.port}`, "--panel-port", `${ports.panelPort}`, "--days", `${flags.days ?? LOCAL_DAYS}`],
        { stdout: { write: () => true }, stderr: { write: (s: string) => (said += s) } },
        { quiet: true },
      );
      // Another window can have made the directory meanwhile. What is there now decides.
      if (failed === 0) fresh = true;
      else setupSaid = said.trim() || "the setup could not be written";
      if (interrupted) return 130;
      continue;
    }
    const { setup } = state;
    if (!fresh) {
      for (const [name, wanted, has] of [["--port", flags.port, setup.port], ["--panel-port", flags.panelPort, setup.panelPort]] as const) {
        if (wanted !== undefined && wanted !== has) {
          return refuse(`${name} is for a new setup. The one in ${dir} has port ${setup.port}, and ${setup.panelPort} for its panel.`);
        }
      }
      if (flags.days !== undefined) {
        term.say("--days is for a new setup: the token of this one keeps its own length.");
        delete flags.days;
      }
    }
    if (state.at === "running") {
      if (state.port !== undefined && state.panelPort !== undefined) {
        term.say(`Verax is already running, in another window (process ${state.pid}).`);
        await showPanel(term, state.panelPort, open);
        term.say("If the panel asks for a code, it is in that window. No code there? This makes one:");
        term.say(`  ${typed(`operator enroll --panel --state ${process.platform === "win32" ? `"${setup.dir}"` : shQuoted(setup.dir)}`)}`);
        return 0;
      }
      if (await waitedOut("running", waits.portlessMs)) {
        return refuse(`Verax is starting or stopping in another window (process ${state.pid}) and has not finished. Try again in a minute.`);
      }
      continue;
    }
    const lock = state.at === "still" ? state.lock : state.leftLock;
    if (state.at === "still") {
      const answer = await term.ask(
        `Verax may still be running (process ${state.pid}), but it has not moved for 10 seconds.`,
        "If no other Verax window is open, type yes.",
      );
      if (answer?.trim() !== "yes") return refuse("Nothing was changed.");
    }
    if (lock !== null) {
      let said = "";
      const left = runUnlock(setup.dir, (s) => (said += s), { only: lock, ...(state.at === "still" ? { force: true } : { watched: true }) });
      unlocks += 1;
      if (left !== 0) {
        if (unlocks >= 5) return refuse(`The lock of the last run could not be removed: ${said.trim()}`);
        continue;
      }
    }
    const loaded = loadEnvFile(setup.envFile);
    if (!loaded.ok) return refuse(`${setup.envFile}: ${loaded.reason}`);
    let started: Awaited<ReturnType<typeof startBody>>;
    try {
      started = await startBody(process.env, []);
    } catch (err) {
      // Another window was faster.
      if (err instanceof Error && err.message.startsWith("ledger-locked")) continue;
      if ((err as NodeJS.ErrnoException).code !== "EADDRINUSE") {
        return refuse(`Verax could not start: ${err instanceof Error ? err.message : String(err)}`, `The files of this setup are in ${dir}.`);
      }
      const { port } = err as { port?: number };
      const busy = `Port ${port} is in use by another program. Close that program and type the command again.`;
      const free = await choosePorts(port === setup.port ? { panelPort: setup.panelPort } : { port: setup.port });
      if (typeof free === "string") return refuse(busy);
      return refuse(busy, "If it has to stay open, give this setup another port:", ...setUpAgain(setup.dir, free.port, free.panelPort));
    }
    if (!started.ok) {
      term.say(started.reason);
      return started.code;
    }
    return await serveUntilStopped(term, started.server, setup, fresh, open);
  }
}
