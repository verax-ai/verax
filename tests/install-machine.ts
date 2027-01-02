// A Linux or a macOS for the tests of the installer: a disk under a temporary directory, and stand-ins for the accounts,
// the service manager and the health answer. Shared by the tests of an upgrade and those of a step that fails.

import { strict as assert } from "node:assert";
import { createHash, createPrivateKey, sign } from "node:crypto";
import fs, { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadConfig } from "../packages/body/src/config.ts";
import { loadEnvText } from "../packages/body/src/init-local.ts";
import {
  runInstall,
  runUninstall,
  systemToolName,
  writeAgentTokenFile,
  type ExecResult,
  type PlanOp,
  type UserTokenSpawn,
} from "../packages/body/src/install.ts";
import { panelIdentityBytes } from "../packages/body/src/panel-identity.ts";
import { copyTree, fileSteps } from "./file-steps.ts";
import { freePort } from "./loopback-ports.ts";
import { serviceState } from "./service-state.ts";

export function rootOwnedAncestor(): { uid: number; mode: number } {
  return { uid: 0, mode: 0o755 };
}

export function userTokenStandIn(spec: UserTokenSpawn): ExecResult {
  const wrote = writeAgentTokenFile(spec.tokenDir, spec.tokenPath, spec.token);
  return wrote.ok ? { status: 0, stdout: "", stderr: "" } : { status: 78, stdout: "", stderr: `${wrote.error}\n` };
}

/** The account of the service. `first` is the number of its first group, where it is not that of the group with its name. */
export type Accounts = { user: boolean; group: boolean; uid: string; gid: string; first?: string | undefined };

/** What the tools of a Linux say of its accounts, and the accounts after it. Null: the question is another one. */
export function linuxAccounts(argv: readonly string[], home: string, has: Accounts): { ran: ExecResult; has: Accounts } | null {
  const tool = systemToolName(argv[0] ?? "");
  const said = (status: number, stderr = "", now = has): { ran: ExecResult; has: Accounts } => ({ ran: { status, stdout: "", stderr }, has: now });
  const first = has.first ?? has.gid;
  if (tool === "getent" && (argv[1] === "passwd" || argv[1] === "group")) {
    const passwd = argv[1] === "passwd";
    const line = (name: string): string | null => {
      if (name === "root") return passwd ? "root:x:0:0:root:/root:/bin/bash" : "root:x:0:";
      if (name !== "verax") return passwd ? `${name}:x:1000:1000::${home}:/bin/bash` : `${name}:x:1000:`;
      if (!(passwd ? has.user : has.group)) return null;
      return passwd ? `verax:x:${has.uid}:${first}::/:/usr/sbin/nologin` : `verax:x:${has.gid}:`;
    };
    // It prints what it found, and ends with 2 when it did not find all.
    const lines = argv.slice(2).map(line);
    return { ran: { status: lines.includes(null) ? 2 : 0, stdout: lines.map((one) => (one === null ? "" : `${one}\n`)).join(""), stderr: "" }, has };
  }
  if (argv.at(-1) !== "verax") return null;
  if (tool === "useradd") {
    if (has.user) return said(9, "useradd: user 'verax' already exists\n");
    if (has.group) return said(9, "useradd: group verax exists - if you want to add this user to that group, use -g.\n");
    return said(0, "", { ...has, user: true, group: true, first: undefined });
  }
  if (tool === "userdel") return has.user ? said(0, "", { ...has, user: false }) : said(6, "userdel: user 'verax' does not exist\n");
  if (tool === "groupdel") {
    if (!has.group) return said(6, "groupdel: group 'verax' does not exist\n");
    if (has.user && first === has.gid) return said(8, "groupdel: cannot remove the primary group of user 'verax'\n");
    return said(0, "", { ...has, group: false });
  }
  return null;
}

/** A Linux that has no account of the service yet. */
export function newLinux(home: string): { ask: (argv: readonly string[]) => ExecResult | null; has: () => Accounts } {
  let has: Accounts = { user: false, group: false, uid: "999", gid: "999" };
  return {
    has: () => has,
    ask: (argv) => {
      const of = linuxAccounts(argv, home, has);
      if (of) has = of.has;
      return of?.ran ?? null;
    },
  };
}

/** For a machine where the account is there. */
export function getentAnswer(argv: readonly string[], home: string): ExecResult | null {
  const tool = argv[0] ?? "";
  if (systemToolName(tool) === "getent") return linuxAccounts(argv, home, { user: true, group: true, uid: "999", gid: "999" })?.ran ?? null;
  if (tool.endsWith("dscl") && argv.includes("NFSHomeDirectory")) {
    return { status: 0, stdout: `NFSHomeDirectory: ${home}\n`, stderr: "" };
  }
  if (tool.endsWith("id") && (argv[1] === "-u" || argv[1] === "-g")) {
    const who = argv[2] ?? "";
    if (who !== "" && who !== "verax" && who !== "_verax") return { status: 0, stdout: "1000\n", stderr: "" };
  }
  return null;
}

export function stageRegistryInstall(argv: readonly string[], version: string): void {
  if (!argv.includes("install") || !argv.includes("--prefix")) return;
  const codeDir = argv[argv.indexOf("--prefix") + 1];
  if (!codeDir) return;
  const pkgDir = join(codeDir, "node_modules", "@verax-ai", "body");
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(join(pkgDir, "package.json"), JSON.stringify({ name: "@verax-ai/body", version }));
  mkdirSync(join(pkgDir, "dist"), { recursive: true });
  writeFileSync(join(pkgDir, "dist", "cli.js"), "// the program\n");
  writeFileSync(join(codeDir, "package.json"), JSON.stringify({ dependencies: { "@verax-ai/body": version } }));
  writeFileSync(
    join(codeDir, "package-lock.json"),
    JSON.stringify({
      packages: { "node_modules/@verax-ai/body": { resolved: `https://registry.npmjs.org/@verax-ai/body/-/body-${version}.tgz` } },
    }),
  );
}

export function codeTreeStat(argv: readonly string[]): ExecResult | null {
  if (systemToolName(argv[0] ?? "") !== "stat") return null;
  if (!argv.some((arg) => arg.includes("%a"))) return null;
  return { status: 0, stdout: `root|755|${argv[argv.length - 1] ?? ""}\n`, stderr: "" };
}

export function standInNode(): string | undefined {
  return [process.execPath, "/usr/bin/bash", "/bin/bash", "/usr/bin/dash", "/usr/bin/true", "/bin/true"].find((file) => {
    try {
      const st = lstatSync(file);
      return !st.isSymbolicLink() && st.uid === 0 && (st.mode & 0o022) === 0;
    } catch {
      return false;
    }
  });
}

const COMMAND_LOCK = "verax-command-6f0c1be2a94d7358.lock";

/** Whether `file` is the lock of the commands while a command holds it: copying it gives EBUSY. */
export function heldLock(file: string): boolean {
  if (file.split(/[\\/]/).at(-1) !== COMMAND_LOCK) return false;
  if (lstatSync(file, { throwIfNoEntry: false })?.isFile() !== true) return false;
  const to = mkdtempSync(join(tmpdir(), "verax-lock-copy-"));
  try {
    copyFileSync(file, join(to, "copy"));
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EBUSY";
  } finally {
    rmSync(to, { recursive: true, force: true });
  }
}

/** Every name under `dir`, but for a held lock of the commands. */
export function namesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((name) => !heldLock(join(dir, name)));
}

/** Every name under `dir` with its bytes. */
export function treeDigest(dir: string): string {
  const names = namesUnder(dir).sort();
  const hash = createHash("sha256");
  for (const name of names) {
    hash.update(name);
    if (lstatSync(join(dir, name)).isFile()) hash.update(readFileSync(join(dir, name)));
  }
  return hash.digest("hex");
}

export type Run = { code: number; out: string; err: string };

/** Linux or macOS under a temporary root: accounts, the service manager and the health answer are stand-ins, the files are real. */
export async function machine(platform: "linux" | "darwin", node: string, panel = false) {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-machine-")));
  const live = `${root.replaceAll("\\", "/")}/live`;
  const home = `${live}/home`;
  const posixRoot = `${live}/fsroot`;
  const mac = platform === "darwin";
  const at = (path: string) => `${posixRoot}${path}`;
  const parent = at("/Library/Application Support/Verax");
  const paths = mac
    ? { state: `${parent}/state`, code: at("/Library/Verax/code"), marker: at("/Library/Verax/install.json"), kept: `${parent}/install-kept.json`, service: at("/Library/LaunchDaemons/com.verax-ai.body.plist") }
    : { state: at("/var/lib/verax"), code: at("/opt/verax"), marker: at("/opt/verax/install.json"), kept: at("/var/lib/verax-install.json"), service: at("/etc/systemd/system/verax.service") };
  mkdirSync(home, { recursive: true });
  if (mac) mkdirSync(at("/Library/Application Support"), { recursive: true });
  const port = await freePort();
  const panelPort = panel ? await freePort(port) : 0;
  let has: Accounts = { user: false, group: false, uid: "999", gid: "999" };
  /** Whether a directory service gives this Mac an account with the name of ours. It is in no list of the Mac's own. */
  let served = false;
  /** The numbers that a record of macOS lacks: it is made first, and gets them one after the other. */
  let half: string[] = [];
  const nobody = (): null => null;
  let asked: (step: string, argv?: string[]) => ExecResult | null = nobody;
  const files = fileSteps(live);
  const { mine } = files;
  const before = mine((step: string, argv?: string[]) => asked(step, argv));
  let look: ((step: string) => boolean) | undefined;
  let change: ((step: string) => string | undefined) | undefined;
  let health: ReturnType<typeof createServer> | undefined;
  let identity: ReturnType<typeof createServer> | undefined;
  /** Whose the state directory is, and what root wrote there after it was given away. */
  let owner: "root" | "service" = "root";
  /** Only the directory itself was given to root, and nothing in it. */
  let bare = false;
  const late: string[] = [];
  let leftBy: string | undefined;
  const stop = (): void => {
    health?.close();
    health?.closeAllConnections();
    health = undefined;
    identity?.close();
    identity?.closeAllConnections();
    identity = undefined;
  };
  /** The settings that the service which runs was started with. */
  let began = "";
  const serve = (settings: string): void => {
    stop();
    began = settings;
    health = createServer(mine((_req, res) => {
      if (before("ask for health")) return void res.writeHead(503).end();
      const file = `${paths.state}/install-health-nonce`;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, nonce: existsSync(file) ? readFileSync(file, "utf8").trim() : "" }));
    }));
    health.listen(port, "127.0.0.1");
    if (!panel) return;
    const named = /VERAX_OPERATOR_PANEL_PORT=([0-9]+)/.exec(settings);
    if (!named) return;
    const listenPort = Number(named[1]);
    identity = createServer((req, res) => {
      if (before("ask for panel")) return void res.writeHead(503).end();
      if (req.url !== "/api/identity") {
        res.writeHead(404);
        res.end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", mine(() => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const key = createPrivateKey(readFileSync(`${paths.state}/panel-identity.pem`, "utf8"));
        const origin = `http://localhost:${listenPort}`;
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), key).toString("base64url");
        res.writeHead(200, { "content-type": "application/json", connection: "close" });
        res.end(JSON.stringify({ signature }));
      }));
    });
    identity.listen(listenPort, "127.0.0.1");
  };
  /** Its settings, read with the product's own reader, and why it cannot run with them. */
  const settingsNow = (): { text: string; why: string } => {
    const text = readFileSync(`${paths.state}/verax.env`, "utf8");
    const env: NodeJS.ProcessEnv = {};
    const read = loadEnvText(text, env);
    const loaded = read.ok ? loadConfig(env) : read;
    return { text, why: !loaded.ok ? JSON.stringify(loaded) : owner === "service" ? "" : "the service started in a directory of root" };
  };
  const start = (): void => {
    stop();
    // Neither systemd nor launchd can start anything for an account that is not there.
    if (!has.user || !has.group) return;
    const { text, why } = settingsNow();
    assert.equal(why, "");
    serve(text);
  };
  /** Whether systemd starts it with the machine. */
  let enabled = false;
  /** The machine starts anew, and the service with it when all that it needs is there. */
  const boot = (): void => {
    stop();
    read = existsSync(paths.service);
    if (!has.user || !has.group) return;
    const plain = (file: string): boolean => lstatSync(file, { throwIfNoEntry: false })?.isFile() === true;
    if (!plain(paths.service) || !readFileSync(paths.service, "utf8").includes("node_modules/@verax-ai/body/") || !(mac || enabled)) return;
    if (!plain(`${paths.code}/node_modules/@verax-ai/body/dist/cli.js`) || !plain(`${paths.state}/verax.env`)) return;
    const { text, why } = settingsNow();
    if (why === "") serve(text);
  };
  const said = (yes: boolean, stdout = ""): ExecResult => (yes ? { status: 0, stdout, stderr: "" } : { status: 1, stdout: "", stderr: "" });
  /** What systemd has read of the service file: it keeps that until it is told to read again. */
  let read = false;
  // As systemd 252 answers. A service whose file is gone runs on, is not disabled, and is still stopped by its name.
  const systemd = (verb: string, now: boolean): ExecResult => {
    const there = existsSync(paths.service);
    if (verb === "show") {
      const known = there || read;
      return said(true, `LoadState=${known ? "loaded" : "not-found"}\nActiveState=${health ? "active" : "inactive"}\nFragmentPath=${known ? "/etc/systemd/system/verax.service" : ""}\n`);
    }
    if (verb === "daemon-reload") read = there;
    if (verb.endsWith("able") && !there) return { status: 1, stdout: "", stderr: `Failed to ${verb} unit: Unit file verax.service does not exist.\n` };
    if (verb.endsWith("able")) enabled = verb === "enable";
    if (verb === "enable" && now) start();
    if (verb === "stop" || (verb === "disable" && now)) stop();
    return said(true);
  };
  const directory = (argv: string[]): ExecResult => {
    const [, , verb, record = "", field = "", value = ""] = argv;
    const ofUser = record.startsWith("/Users");
    const kind = ofUser ? "/Users" : "/Groups";
    const there = ofUser ? has.user : has.group;
    const number = !ofUser ? has.gid : field === "UniqueID" ? has.uid : (has.first ?? has.gid);
    const lacks = half.includes(`${kind} ${field}`);
    // The accounts that macOS brings, with their real numbers. A new one of ours starts to look at 200.
    if (verb === "-list") return said(true, `nobody -2\n${ofUser ? "root" : "wheel"} 0\n_softwareupdate 200\n_coreaudiod 202\n${there ? `_verax${lacks ? "" : ` ${number}`}\n` : ""}`);
    if (field === "NFSHomeDirectory" && verb === "-read") return said(true, `NFSHomeDirectory: ${home}\n`);
    if (verb === "-read") {
      if (!there) return { status: 56, stdout: "", stderr: "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n" };
      if (lacks) return { status: 0, stdout: "", stderr: `No such key: ${field}\n` };
      return said(true, `${field}: ${number}\n`);
    }
    if (verb === "-delete" || (verb === "-create" && field === "" && !there)) {
      has = { ...has, [ofUser ? "user" : "group"]: verb === "-create" };
      half = [...half.filter((one) => !one.startsWith(kind)), ...(verb === "-create" ? [...(ofUser ? ["/Users UniqueID"] : []), `${kind} PrimaryGroupID`] : [])];
    }
    if (verb === "-create" && field !== "") half = half.filter((one) => one !== `${kind} ${field}`);
    if (field === "UniqueID") has = { ...has, uid: value };
    if (field === "PrimaryGroupID") has = { ...has, [ofUser ? "first" : "gid"]: value };
    return said(true);
  };
  /** Whose the state directory is. One that is made anew is root's. */
  const owned = (): typeof owner => {
    if (!existsSync(paths.state)) owner = "root";
    return owner;
  };
  /** The directory of the state, by any path that leads there. */
  const isState = (at = ""): boolean => existsSync(at) && existsSync(paths.state) && realpathSync(at) === realpathSync(paths.state);
  const tool = (argv: string[]): ExecResult => {
    const name = systemToolName(argv[0] ?? "");
    owned();
    if (name === "systemctl") return systemd(argv[1] ?? "", argv.includes("--now"));
    if (name === "launchctl" && argv[1] === "bootstrap") start();
    if (name === "launchctl" && argv[1] === "bootout") {
      if (!health) return { status: 3, stdout: "", stderr: "Boot-out failed: 3: No such process\n" };
      stop();
    }
    if (name === "launchctl" && argv[1] === "print") return serviceState(argv, health ? "on" : "gone")!;
    if (name === "chown" && isState(argv.at(-1))) {
      const root = argv.some((arg) => arg === "root" || arg.startsWith("root:"));
      if (argv.includes("-R")) owner = root ? "root" : "service";
      bare = root && !argv.includes("-R");
    }
    if (name === "dscl") return directory(argv);
    // As the real one: not while a process of the account runs.
    if (name === "userdel" && health) return { status: 8, stdout: "", stderr: "userdel: user verax is currently used by process 4711\n" };
    const of = mac ? null : linuxAccounts(argv, home, has);
    if (of) {
      has = of.has;
      return of.ran;
    }
    const who = getentAnswer(argv, home);
    if (who) return who;
    if (name === "id") {
      if (served) return said(true, "1234567\n");
      if (!has.user || half.includes("/Users UniqueID")) return { status: 1, stdout: "", stderr: `id: ${argv.at(-1)}: no such user\n` };
      return said(true, argv.includes("-u") ? `${has.uid}\n` : argv.includes("-g") ? `${has.gid}\n` : `uid=${has.uid}(verax) gid=${has.gid}(verax)\n`);
    }
    const held = codeTreeStat(argv);
    if (held) return held;
    // The name of an account that is gone is none: `stat` says its number, or UNKNOWN.
    const service = platform === "darwin" ? { there: "_verax", gone: has.uid } : { there: "verax", gone: "UNKNOWN" };
    if (name === "stat" && !argv.includes(platform === "darwin" ? "-f" : "-c")) return { status: 1, stdout: "", stderr: `stat: illegal option ${argv[1]}\n` };
    // A link is root's own. With -L it is the directory that it leads to.
    const itself = isState(argv.at(-1)) && (argv.includes("-L") || !lstatSync(argv.at(-1)!).isSymbolicLink());
    if (name === "stat") return said(true, itself ? `${leftBy ?? (owner === "root" || bare ? "root" : has.user ? service.there : service.gone)}\n` : "root\n");
    if (name === "find" && argv.includes("-prune")) {
      if (leftBy === "") return { status: 1, stdout: "", stderr: `find: ${argv[1]}: Input/output error\n` };
      const theirs = isState(argv[1]) && !lstatSync(argv[1]!).isSymbolicLink() && has.user && (leftBy ?? (owner === "service" ? service.there : "root")) === argv[argv.indexOf("-user") + 1];
      return said(true, theirs ? `${argv[1]}${bare ? "/decisions.jsonl" : ""}\n` : "");
    }
    stageRegistryInstall(argv, "0.14.0");
    return said(true);
  };
  const exec = mine((argv: string[]): ExecResult => before(argv.join(" "), argv) ?? tool(argv));
  const hooks = {
    platform,
    env: { SUDO_USER: "runner", SUDO_UID: "1000", SUDO_GID: "1000", VERAX_INVOKING_HOME: home },
    elevated: () => true,
    spawnUserToken: mine((spec: UserTokenSpawn) => before("place the token") ?? userTokenStandIn(spec)),
    codeProbe: () => false,
    layout: { execPath: node, bodyVersion: "0.14.0", npmCli: node },
    posixRoot,
    ancestorStat: rootOwnedAncestor,
    // Only root can take a directory. The order is checked here, the step itself in install-e2e.
    takeState: (step: Extract<PlanOp, { op: "take-state" }>) => {
      // Whoever has a directory in it could change what is there.
      assert.ok(step.tree || step.path !== paths.state, "the state is taken with every directory in it");
      const stopped = before(`take ${step.path}`);
      if (!stopped && step.path === paths.state) owner = "root";
      return stopped ? "refusing: stopped" : null;
    },
    exec,
  };
  let patience = 0;
  let itself = false;
  const run = async (...argv: string[]): Promise<Run> => {
    const out: string[] = [];
    const err: string[] = [];
    const io = { stdout: { write: (s: string) => out.push(s) }, stderr: { write: (s: string) => err.push(s) } };
    const code = await (argv[0] === "install" ? runInstall : runUninstall)(argv, { ...hooks, ...(patience && asked !== nobody ? { healthTimeoutMs: patience } : {}), ...(itself ? { takeState: undefined } : {}), io });
    return { code, out: out.join(""), err: err.join("") };
  };
  const real = { ...fs };
  // Settings that got their name before they were on the disk: a power cut would leave none.
  const synced = new Set<bigint>();
  const early: string[] = [];
  // A file that is written, and one that takes its name, are steps as well.
  const write = (step: string, from: string): string | undefined => {
    const path = `${live}${step.slice(step.indexOf(" ") + 1)}`;
    if (owner === "service" && path.startsWith(`${paths.state}/`)) late.push(path);
    const stopped = asked(step);
    if (stopped) return stopped.stderr === "EPERM" ? "EPERM" : "ENOSPC";
    const named = step.startsWith("renameSync ") && path === `${paths.state}/verax.env`;
    if (named && !synced.has(real.lstatSync(from, { bigint: true }).ino)) early.push(path);
    return undefined;
  };
  const watch = (on: boolean): void => {
    files.watch(on ? { look, write, change, synced: (fd) => void synced.add(real.fstatSync(fd, { bigint: true }).ino) } : null);
  };
  let copies = 0;
  return {
    ...paths,
    root: live,
    port,
    panelPort,
    panel,
    run,
    has: () => has,
    /** Whose the state directory is. "nobody": of a number whose account is gone. */
    owner: () => (owned() === "service" && !has.user ? "nobody" : owner),
    /** Somebody gives the state directory to root, as the notes on an upgrade say. */
    giveToRoot: () => {
      owner = "root";
    },
    /** From here on the step that takes a directory is the real one. Only root can do it. */
    takes: () => {
      itself = true;
    },
    /** As a person types it, who does it again when a scanner had a file. There is none on this machine. */
    typed: (...argv: string[]) => run(...argv),
    running: () => health !== undefined,
    /** Whether the machine would start the service again. */
    registered: () => existsSync(paths.service),
    /** Somebody has systemd read its service files again. */
    reload: () => void systemd("daemon-reload", false),
    ok: async (...argv: string[]): Promise<Run> => {
      const done = await run(...argv);
      assert.equal(done.code, 0, `${argv.join(" ")}: ${done.err}`);
      return done;
    },
    /** How long the install waits for an answer while steps can be refused, in milliseconds. One that comes can take longer on a busy machine. */
    wait: (ms: number) => {
      patience = ms;
    },
    /** Called with every step that reaches outside. An answer takes the place of the step. */
    before: (fn?: typeof asked) => {
      asked = fn ?? nobody;
      watch(fn !== undefined || look !== undefined);
    },
    /** Called with every change of a file that `before` is not asked for. An answer is the code of the error it ends with. */
    changes: (fn?: typeof change) => {
      change = fn;
      watch(fn !== undefined);
    },
    /** Called with every look of the installer at a file. One that is answered with true fails, as on a disk that does not give it for once. */
    looks: (fn?: typeof look) => {
      look = fn;
      watch(fn !== undefined);
    },
    /** What a person types that is no command of Verax. */
    tool,
    late,
    early,
    start,
    stop,
    home,
    parent,
    digest: () => treeDigest(live),
    /** Every file and directory as it is now. The answer says that an install that failed left them so, but for what each install makes anew. */
    found: (): ((after: string) => void) => {
      const anew = /\/local-issuer\/(key\.pem|jwks\.json|agent\.token)$|\/\.verax(\/agent\.token)?$|\/panel-identity\.pem$|\/install-health-nonce$/;
      const now = () =>
        Object.fromEntries(
          readdirSync(live, { recursive: true, encoding: "utf8" })
            .map((name) => name.replaceAll("\\", "/"))
            .filter((name) => !anew.test(name))
            .map((name) => [name, lstatSync(`${live}/${name}`)] as const)
            .filter(([, st]) => st.isFile() || st.isDirectory())
            .map(([name, st]) => [name, st.isFile() ? readFileSync(`${live}/${name}`, "utf8") : "a directory"]),
        );
      const was = now();
      return (after) => assert.deepEqual(now(), was, after);
    },
    setAccount: (over: Partial<Accounts>) => {
      has = { ...has, ...over };
    },
    /** A directory service has an account with the name of ours from here on, or has none. */
    serveAccount: (on: boolean) => {
      served = on;
    },
    setOwnerName: (name: string | undefined) => {
      leftBy = name;
    },
    /** The machine as it is now. The answer puts it back, and with `boots` starts it anew: a service that ran can have lost what it needs, and one that was stopped can come back. */
    copy: (once = false): ((boots?: boolean) => void) => {
      const kept = `${root}/copy${(copies += 1)}`;
      const then = { has, half, owner, bare, read, enabled };
      const ran = health && began;
      copyTree(live, kept);
      return (boots = false) => {
        stop();
        rmSync(live, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        copyTree(kept, live);
        ({ has, half, owner, bare, read, enabled } = then);
        if (boots) boot();
        else if (ran !== undefined) serve(ran);
        if (once) rmSync(kept, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      };
    },
    close: () => {
      watch(false);
      stop();
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    },
  };
}

export const AUDIENCE = "https://verax.example";
export const LINES = `VERAX_ALARM_RETRY_MS=1500\nVERAX_AUDIENCE=${AUDIENCE}\n`;
export const STAYS = ["policy.json", "decisions.jsonl", "effects.jsonl", "inputs.jsonl", "keys/record.private.pem", "operator-credentials.json"];

/** An installed service with a line of the administrator's own, and what has to be the same after an upgrade. */
export async function installed(platform: "linux" | "darwin", node: string, panel = false) {
  const it = await machine(platform, node, panel);
  await it.ok("install", "--port", String(it.port), ...(panel ? ["--panel-port", String(it.panelPort)] : ["--no-panel"]));
  writeFileSync(`${it.state}/verax.env`, `${readFileSync(`${it.state}/verax.env`, "utf8")}${LINES}`);
  writeFileSync(`${it.state}/policy.json`, `${readFileSync(`${it.state}/policy.json`, "utf8")}\n`);
  mkdirSync(`${it.state}/keys`, { recursive: true });
  for (const name of STAYS.slice(1)) writeFileSync(`${it.state}/${name}`, `${name}\n`);
  const env = readFileSync(`${it.state}/verax.env`, "utf8");
  const stays = (): string[] => STAYS.map((name) => readFileSync(`${it.state}/${name}`, "utf8"));
  const before = stays();
  const { uid, gid } = it.has();
  return {
    ...it,
    upgraded: (after: string) => {
      assert.equal(readFileSync(`${it.state}/verax.env`, "utf8"), env, after);
      assert.deepEqual(stays(), before, after);
      const { first, ...has } = it.has();
      assert.deepEqual([has, first ?? gid], [{ user: true, group: true, uid, gid }, gid], after);
      const marker = JSON.parse(readFileSync(it.marker, "utf8")) as { createdUser?: boolean; createdGroup?: boolean; accountUid?: number; accountGid?: number };
      assert.deepEqual([marker.createdUser, marker.createdGroup, String(marker.accountUid), String(marker.accountGid)], [true, true, uid, gid], after);
      const token = readFileSync(`${it.home}/.verax/agent.token`, "utf8").split(".")[1] ?? "";
      assert.equal((JSON.parse(Buffer.from(token, "base64url").toString("utf8")) as { aud?: string }).aud, AUDIENCE, after);
      assert.equal(existsSync(it.kept), false, `${after}: the kept marker`);
      if (panel) {
        assert.equal(existsSync(`${it.state}/panel-identity.pem`), true, `${after}: panel key`);
        assert.equal(existsSync(`${it.code}/panel.json`), true, `${after}: panel record`);
      }
    },
    gone: (after: string) => {
      assert.deepEqual([it.has().user, it.has().group], [false, false], after);
      for (const path of [it.code, it.state, it.marker, it.kept, it.parent]) assert.equal(existsSync(path), false, `${after}: ${path}`);
    },
  };
}
