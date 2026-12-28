/** Windows under a temporary root: accounts, the scheduler, access lists and the health answer are stand-ins, the files are real. */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { type ExecResult, runInstall, runUninstall, systemToolName } from "../packages/body/src/install.ts";
import { shareIpv6Loopback } from "../packages/body/src/loopback.ts";
import { PANEL_IDENTITY_FILE, panelIdentityBytes } from "../packages/body/src/panel-identity.ts";
import { type Asked, copyTree, fileSteps } from "./file-steps.ts";
import { stageRegistryInstall } from "./install-machine.ts";
import { freePort, V4 } from "./loopback-ports.ts";
import { taskScheduler } from "./service-state.ts";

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

function winServiceAcl(dir: string, svc: string): string {
  const base = dir.replace(/[\\/]+$/, "");
  const codeFile = /[/\\]node_modules[/\\]@verax-ai[/\\]body[/\\]/i.test(base);
  const code = codeFile || /[/\\]Verax$/i.test(base);
  const state = /[/\\]state([/\\]|$)/i.test(base) || /install\.json$/i.test(base);
  if (!code && !state) return "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)";
  const rights = code ? "0x1200a9" : "FA";
  const flags = codeFile || /install\.json$/i.test(base) ? "ID" : "OICI";
  return `O:BAG:SYD:PAI(A;${flags};${rights};;;${svc})(A;${flags};FA;;;BA)(A;${flags};FA;;;SY)`;
}

function sddlBatchPaths(stdin: string | undefined): string[] | null {
  if (stdin === undefined || stdin === "") return null;
  try {
    const parsed = JSON.parse(stdin) as unknown;
    if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === "string")) return null;
    return parsed;
  } catch {
    return null;
  }
}

function sddlStdout(argv: readonly string[], stdin: string | undefined, svc: string): string | null {
  const cmd = argv.join("\n");
  if (cmd.includes("[Console]::In.ReadToEnd()")) {
    const paths = sddlBatchPaths(stdin);
    if (!paths) return null;
    const listed: Record<string, string> = {};
    for (const target of paths) listed[target] = winServiceAcl(target, svc);
    return JSON.stringify(listed);
  }
  if (!cmd.includes(".Sddl")) return null;
  const matched = cmd.match(/LiteralPath '([^']*)'/);
  const target = (matched?.[1] ?? "").replace(/''/g, "'");
  return `${winServiceAcl(target, svc)}\n`;
}

export type Extra = {
  portFree?: (port: number) => Promise<boolean>;
  healthTimeoutMs?: number;
  terminal?: boolean;
  /** What the installed CLI answers to `operator enroll`. */
  enroll?: ExecResult;
  /** Whether this call of a tool fails, or what it gives back. */
  fails?: (command: string, argv: string[], stdin?: string) => boolean | ExecResult;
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
  account: { exists: boolean; sid: string; given: number };
  /** Whether the root is closed to everybody but an administrator. */
  rootAcl: { closed: boolean };
  /** The task of the service, as the scheduler has it. */
  task: ReturnType<typeof taskScheduler>["task"];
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
  run: (argv: string[], extra?: Extra) => Promise<{ code: number; out: string; err: string; asked: string[] }>;
};

export type Shot = { step: string; at: string; account: Fake["account"]; task: Fake["task"]; closed: boolean };

/** The machine as it is before each call of a tool, which is what an install leaves that is stopped there. */
export async function stops(on: Fake, argv: string[]): Promise<Shot[]> {
  const shots: Shot[] = [];
  const good = await on.run(argv, {
    fails: (command) => {
      const at = join(on.root, `shots-${on.account.sid}`, String(shots.length));
      for (const dir of ["data", "files"]) if (existsSync(join(on.root, dir))) copyTree(join(on.root, dir), join(at, dir));
      shots.push({ step: command, at, account: { ...on.account }, task: { ...on.task }, closed: on.rootAcl.closed });
      return false;
    },
  });
  assert.equal(good.code, 0, good.err);
  return shots;
}

export async function back(on: Fake, { at, account, task, closed }: Shot): Promise<void> {
  on.stop();
  Object.assign(on.account, account);
  on.rootAcl.closed = closed;
  for (const dir of [on.data, on.files]) {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    await free(dir);
  }
  if (existsSync(at)) copyTree(at, on.root);
  Object.assign(on.task, task);
  // The program ends at once when its settings are a link to somewhere else, and the task with it.
  if (task.runs && lstatSync(join(on.state, "verax.env"), { throwIfNoEntry: false })?.isFile() === false) on.task.runs = false;
  else if (task.runs) on.start();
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
export async function typedAgain(on: Fake, argv: string[], extra?: Extra): ReturnType<Fake["run"]> {
  let said = await on.run(argv, extra);
  for (let n = 0; n < 5 && /EPERM|EBUSY|\.tmp\b/i.test(said.err); n += 1) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    said = await on.run(argv, extra);
  }
  return said;
}

export async function windowsInstall(opts: { panel?: boolean; answerIdentity?: boolean; answersHealth?: () => boolean } = {}): Promise<Fake> {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-install-panel-")));
  const data = join(root, "data");
  const files = join(root, "files");
  const home = join(root, "home");
  mkdirSync(home, { recursive: true });
  const { mine, watch } = fileSteps(root.replaceAll("\\", "/"));
  const state = join(data, "Verax", "state");
  const codeDir = join(files, "Verax");
  const tokenDir = join(data, "Verax", "agent-token", "S-1-5-21-1");
  const port = await freePort();
  const panelPort = await freePort(port);
  // Not the number of the person who types the command.
  const account = { exists: false, sid: "S-1-5-21-5", given: 0 };
  // As C:\\ProgramData gives it to a new directory: anybody can put a file in.
  const OPEN = "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)";
  const rootAcl = { closed: false };
  const scheduler = taskScheduler({ there: false, enabled: true, runs: false });
  let health: ReturnType<typeof createServer> | undefined;
  let panel: ReturnType<typeof createServer> | undefined;
  const stop = (): void => {
    health?.close();
    health?.closeAllConnections();
    panel?.close();
    panel?.closeAllConnections();
    health = undefined;
    panel = undefined;
  };
  let began = "";
  const serve = (env: string): void => {
    stop();
    began = env;
    health = createServer(mine((req, res) => {
      if (req.url !== "/healthz" || opts.answersHealth?.() === false) {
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
      if (opts.answerIdentity === false || req.url !== "/api/identity") {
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
  const start = (): void => {
    stop();
    const envFile = join(state, "verax.env");
    serve(existsSync(envFile) ? readFileSync(envFile, "utf8") : "");
  };
  /** What the tools of this machine do. */
  const does = (argv2: string[], stdin?: string): ExecResult => {
    const blob = argv2.join("\n");
    if (blob.includes("Register-ScheduledTask")) {
      if (scheduler.task.there) return { status: 1, stdout: "", stderr: "HRESULT 0x800700b7,Register-ScheduledTask\n" };
      Object.assign(scheduler.task, { there: true, enabled: true, runs: false });
      return { status: 0, stdout: "", stderr: "" };
    }
    if (blob.includes("Start-ScheduledTask")) {
      if (!scheduler.task.there || !scheduler.task.enabled) return { status: 1, stdout: "", stderr: "HRESULT 0x80070002,Start-ScheduledTask\n" };
      scheduler.task.runs = true;
      start();
      return { status: 0, stdout: "", stderr: "" };
    }
    const rootDir = join(data, "Verax");
    if (systemToolName(argv2[0] ?? "") === "icacls" && argv2[1] === rootDir) {
      if (argv2.includes("/inheritance:r")) rootAcl.closed = true;
      if (argv2.includes("/reset")) rootAcl.closed = false;
    }
    const sddl = sddlStdout(argv2, stdin, account.sid);
    if (sddl !== null) {
      if (rootAcl.closed) return { status: 0, stdout: sddl, stderr: "" };
      const all = sddlBatchPaths(stdin);
      if (!all) return { status: 0, stdout: blob.includes(`'${rootDir}'`) ? `${OPEN}\n` : sddl, stderr: "" };
      const listed = JSON.parse(sddl) as Record<string, string>;
      if (rootDir in listed) listed[rootDir] = OPEN;
      return { status: 0, stdout: JSON.stringify(listed), stderr: "" };
    }
    const task = scheduler.exec(argv2);
    if (task) {
      if (!scheduler.task.runs) stop();
      return task;
    }
    if (/(New|Set)-LocalUser -Name 'verax-svc'/.test(blob)) {
      const makes = blob.includes("New-LocalUser -Name");
      if (makes === account.exists) return { status: 1, stdout: "", stderr: makes ? "New-LocalUser : User verax-svc already exists.\n" : "Set-LocalUser : User verax-svc was not found.\n" };
      // Windows gives no number twice.
      if (!account.exists) account.sid = `S-1-5-21-${(account.given += 1) + 4}`;
      account.exists = true;
      return { status: 0, stdout: `VERAX_SVC_SID:${account.sid}\n`, stderr: "" };
    }
    if (blob.includes("(Get-LocalUser -Name 'verax-svc').SID.Value")) {
      return account.exists ? { status: 0, stdout: `${account.sid}\n`, stderr: "" } : { status: 1, stdout: "", stderr: "not found\n" };
    }
    if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: `${account.exists ? account.sid : "none"}\n`, stderr: "" };
    const tool = systemToolName(argv2[0] ?? "");
    if (tool === "whoami" || tool === "powershell") return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
    if (tool === "net" && argv2[1] === "user" && argv2[2] === "verax-svc") {
      const was = account.exists;
      if (argv2[3] === "/delete") account.exists = false;
      return was ? { status: 0, stdout: "", stderr: "" } : { status: 2, stdout: "", stderr: "not found\n" };
    }
    if (tool === "fsutil") return { status: 1, stdout: "", stderr: "" };
    if (tool === "icacls" && argv2.length === 2) return { status: 0, stdout: winServiceAcl(argv2[1] ?? "", account.sid), stderr: "" };
    stageRegistryInstall(argv2, winOpts.bodyVersion);
    return { status: 0, stdout: "", stderr: "" };
  };
  const run = async (
    argv: string[],
    extra: Extra = {},
  ): Promise<{ code: number; out: string; err: string; asked: string[] }> => {
    const out: string[] = [];
    const err: string[] = [];
    const asked: string[] = [];
    const code = await (argv[0] === "uninstall" ? runUninstall : runInstall)(argv, {
      platform: "win32",
      env: { ...winEnv, ProgramData: data, ProgramFiles: files, USERPROFILE: home },
      windowsMachineRoots: { programData: data, programFiles: files },
      elevated: () => true,
      codeProbe: () => false,
      layout: winOpts,
      healthTimeoutMs: extra.healthTimeoutMs ?? 8_000,
      ...(extra.portFree ? { portFree: extra.portFree } : {}),
      ...(extra.terminal !== undefined ? { terminal: extra.terminal } : {}),
      exec: mine((argv2: string[], stdin?: string) => {
        const blob = argv2.join("\n");
        const fails = extra.fails?.(blob, argv2, stdin);
        if (fails) return fails === true ? { status: 1, stdout: "", stderr: "stopped\n" } : fails;
        if (argv2[2] === "operator") {
          asked.push(argv2.slice(1).join(" "));
          if (argv2[3] === "enroll") return extra.enroll ?? { status: 0, stdout: "12345678\n", stderr: "" };
          // The real command reads the passkeys that are really there. It is not started through `cli.ts`,
          // which refuses to run from a checkout the user can change when this runs as an administrator.
          const command = pathToFileURL(join(import.meta.dirname, "..", "packages", "body", "src", "operator-cli.ts")).href;
          const start = `import { runOperator } from ${JSON.stringify(command)}; process.exitCode = await runOperator(process.argv.slice(1));`;
          const ran = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", start, "--", ...argv2.slice(2)], { encoding: "utf8" });
          return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr };
        }
        return does(argv2, stdin);
      }),
      io: { stdout: { write: (s: string) => out.push(s) }, stderr: { write: (s: string) => err.push(s) } },
    });
    return { code, out: out.join(""), err: err.join(""), asked };
  };
  return {
    root,
    data,
    files,
    state,
    codeDir,
    tokenDir,
    port,
    panelPort,
    account,
    rootAcl,
    task: scheduler.task,
    stop: () => {
      stop();
      Object.assign(scheduler.task, { there: false, enabled: true, runs: false });
    },
    start,
    serve,
    serves: () => health && began,
    does,
    watch,
    close: async () => {
      watch(null);
      stop();
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    },
    run,
  };
}

/** The same Windows under the names of the machine in `install-machine.ts`, for tests that are for every system. */
export async function windowsMachine() {
  const nobody = (): null => null;
  let asked: (step: string, argv?: string[], stdin?: string) => ExecResult | null = nobody;
  let look: ((step: string) => boolean) | undefined;
  let change: ((step: string) => string | undefined) | undefined;
  let patience = 8_000;
  const it = await windowsInstall({ answersHealth: () => asked("ask for health") === null });
  // Every Windows has these two.
  for (const top of [it.data, it.files]) mkdirSync(top, { recursive: true });
  const write = (step: string): string | undefined => (asked(step) ? "ENOSPC" : undefined);
  const run = async (...argv: string[]) => it.run(argv, { healthTimeoutMs: asked === nobody ? 60_000 : patience, fails: (command, words, stdin) => asked(command.replaceAll("\n", " "), words, stdin) ?? false });
  let copies = 0;
  return {
    root: it.root,
    port: it.port,
    panelPort: it.panelPort,
    state: it.state,
    code: it.codeDir,
    run,
    typed: (...argv: string[]) => typedAgain(it, argv),
    ok: async (...argv: string[]) => {
      const done = await typedAgain(it, argv);
      assert.equal(done.code, 0, `${argv.join(" ")}: ${done.err}`);
      return done;
    },
    has: () => ({ user: it.account.exists, group: it.account.exists }),
    running: () => it.task.runs,
    registered: () => it.task.there,
    tool: it.does,
    wait: (ms: number) => {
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
      const now = () => [it.data, it.files].map((top) => readdirSync(top, { recursive: true, encoding: "utf8" }).filter((name) => !/install\.json|\\agent-token\\|\\panel-identity\.pem$|\.tmp$/i.test(name)).sort());
      const was = now();
      return (after) => assert.deepEqual(now(), was, after);
    },
    /** The machine as it is now. The answer puts it back, and with `boots` starts it anew, as a task that is there and not disabled does. */
    copy: (once = false): ((boots?: boolean) => Promise<void>) => {
      const at = join(it.root, `copy${(copies += 1)}`);
      for (const dir of ["data", "files"]) if (existsSync(join(it.root, dir))) copyTree(join(it.root, dir), join(at, dir));
      const then: Shot = { step: "", at, account: { ...it.account }, task: { ...it.task }, closed: it.rootAcl.closed };
      const ran = it.serves();
      return async (boots = false) => {
        await back(it, { ...then, task: { ...then.task, runs: false } });
        const plain = (file: string): boolean => lstatSync(file, { throwIfNoEntry: false })?.isFile() === true;
        const whole = plain(join(it.codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js")) && plain(join(it.state, "verax.env"));
        it.task.runs = boots ? then.task.there && then.task.enabled && whole : then.task.runs;
        if (boots && it.task.runs) it.start();
        if (!boots && ran !== undefined) it.serve(ran);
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
}
