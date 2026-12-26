import { strict as assert } from "node:assert";
import { createHash, createPrivateKey, sign } from "node:crypto";
import fs, {
  chmodSync,
  cpSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { lookup } from "node:dns/promises";
import { createServer } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";

import { writeFileAtomic } from "../packages/body/src/atomic-write.ts";
import { loadConfig } from "../packages/body/src/config.ts";
import { loadEnvText, runInitLocal } from "../packages/body/src/init-local.ts";
import {
  loopbackPortFree,
  planInstall,
  planUninstall,
  runInstall,
  runUninstall,
  secondNameRefusal,
  successText,
  systemToolName,
  type ExecResult,
  type PlanOp,
  type UserTokenSpawn,
} from "../packages/body/src/install.ts";
import { ipv6LoopbackPortFree } from "../packages/body/src/loopback.ts";
import { panelIdentityBytes } from "../packages/body/src/panel-identity.ts";
import { writeAgentTokenFile } from "../packages/body/src/install.ts";
import { freePort } from "./loopback-ports.ts";

const linuxEnv = {
  SUDO_USER: "runner",
  SUDO_UID: "1000",
  SUDO_GID: "1000",
  VERAX_INVOKING_HOME: "/home/runner",
};

const darwinEnv = {
  SUDO_USER: "runner",
  SUDO_UID: "1000",
  SUDO_GID: "1000",
  VERAX_INVOKING_HOME: "/Users/runner",
};

const winEnv = {
  ProgramFiles: "C:\\Program Files",
  ProgramData: "C:\\ProgramData",
  USERPROFILE: "C:\\Users\\operator",
  USERNAME: "operator",
  USERDOMAIN: "DESKTOP",
};

function rootOwnedAncestor(): { uid: number; mode: number } {
  return { uid: 0, mode: 0o755 };
}

const linuxOpts = {
  port: 8801,
  days: 30,
  force: false,
  execPath: "/usr/bin/node",
  bodyVersion: "0.14.0",
  npmCli: "/usr/lib/node_modules/npm/bin/npm-cli.js",
  stateExists: false,
  ancestorStat: rootOwnedAncestor,
};

const darwinOpts = {
  ...linuxOpts,
  execPath: "/usr/local/bin/node",
  npmCli: "/usr/local/lib/node_modules/npm/bin/npm-cli.js",
};

function userTokenStandIn(spec: UserTokenSpawn): ExecResult {
  const wrote = writeAgentTokenFile(spec.tokenDir, spec.tokenPath, spec.token);
  return wrote.ok ? { status: 0, stdout: "", stderr: "" } : { status: 78, stdout: "", stderr: `${wrote.error}\n` };
}

function getentAnswer(argv: readonly string[], home: string): ExecResult | null {
  const tool = argv[0] ?? "";
  if (tool.endsWith("getent") && argv[1] === "passwd") {
    if (argv[2] === "verax") return { status: 0, stdout: "verax:x:999:999::/:/usr/sbin/nologin\n", stderr: "" };
    return { status: 0, stdout: `${argv[2]}:x:1000:1000::${home}:/bin/bash\n`, stderr: "" };
  }
  if (tool.endsWith("dscl") && argv.includes("NFSHomeDirectory")) {
    return { status: 0, stdout: `NFSHomeDirectory: ${home}\n`, stderr: "" };
  }
  if (tool.endsWith("id") && (argv[1] === "-u" || argv[1] === "-g")) {
    const who = argv[2] ?? "";
    if (who !== "" && who !== "verax" && who !== "_verax") return { status: 0, stdout: "1000\n", stderr: "" };
  }
  return null;
}

function stageRegistryInstall(argv: readonly string[], version: string): void {
  if (!argv.includes("install") || !argv.includes("--prefix")) return;
  const codeDir = argv[argv.indexOf("--prefix") + 1];
  if (!codeDir) return;
  const pkgDir = join(codeDir, "node_modules", "@verax-ai", "body");
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(join(pkgDir, "package.json"), JSON.stringify({ name: "@verax-ai/body", version }));
  writeFileSync(
    join(codeDir, "package-lock.json"),
    JSON.stringify({
      packages: { "node_modules/@verax-ai/body": { resolved: `https://registry.npmjs.org/@verax-ai/body/-/body-${version}.tgz` } },
    }),
  );
}

function codeTreeStat(argv: readonly string[]): ExecResult | null {
  if (systemToolName(argv[0] ?? "") !== "stat") return null;
  if (!argv.some((arg) => arg.includes("%a"))) return null;
  return { status: 0, stdout: `root|755|${argv[argv.length - 1] ?? ""}\n`, stderr: "" };
}

function standInNode(): string | undefined {
  return [process.execPath, "/usr/bin/bash", "/bin/bash", "/usr/bin/dash", "/usr/bin/true", "/bin/true"].find((file) => {
    try {
      const st = lstatSync(file);
      return !st.isSymbolicLink() && st.uid === 0 && (st.mode & 0o022) === 0;
    } catch {
      return false;
    }
  });
}

/** The port A7 puts on the second line when the kept env has no panel. Bind-check only; no request is sent. */
async function firstOpenPanelPort(taken: readonly number[] = []): Promise<number> {
  for (let port = 8790; port <= 65535; port += 1) {
    if (taken.includes(port)) continue;
    if ((await loopbackPortFree(port)) && (await ipv6LoopbackPortFree(port))) return port;
  }
  throw new Error("no free panel port");
}

describe("POSIX uninstall --keep-state", () => {
  it("linux plan with keep-state does not userdel or groupdel", () => {
    const kept = planUninstall("linux", linuxEnv, {
      keepState: true,
      removeLinuxUser: true,
      removeLinuxGroup: true,
    });
    if (!kept.ok) throw new Error(kept.message);
    assert.equal(kept.ops.some((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "userdel"), false);
    assert.equal(kept.ops.some((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "groupdel"), false);
    const full = planUninstall("linux", linuxEnv, {
      keepState: false,
      removeLinuxUser: true,
      removeLinuxGroup: true,
    });
    if (!full.ok) throw new Error(full.message);
    assert.equal(full.ops.some((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "userdel"), true);
  });

  it("darwin plan with keep-state does not delete _verax", () => {
    const kept = planUninstall("darwin", darwinEnv, {
      keepState: true,
      removeDarwinUser: true,
      removeDarwinGroup: true,
    });
    if (!kept.ok) throw new Error(kept.message);
    assert.equal(
      kept.ops.some((op) => op.op === "argv" && op.argv.includes("-delete") && op.argv.some((a) => a.includes("_verax"))),
      false,
    );
  });
});

describe("POSIX install plan ownership order", () => {
  it("linux --force on an existing state dir takes the directory before mkdir and does not chown the account before init", () => {
    const plan = planInstall("linux", linuxEnv, {
      ...linuxOpts,
      force: true,
      stateExists: true,
      linuxState: { exists: true, symlink: false, owner: "verax" },
      linuxAccount: { exists: true, createdByUs: true, createdGroup: true },
    });
    if (!plan.ok) throw new Error(plan.message);
    const takeAt = plan.ops.findIndex((op) => op.op === "take-state");
    const mkdirAt = plan.ops.findIndex((op) => op.op === "mkdir" && op.path === plan.stateDir);
    const initAt = plan.ops.findIndex((op) => op.op === "init");
    assert.ok(takeAt >= 0 && mkdirAt > takeAt && initAt > mkdirAt);
    const beforeInit = plan.ops.slice(0, initAt);
    assert.equal(
      beforeInit.some(
        (op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "chown" && op.argv.includes("verax:verax") && op.argv.includes(plan.stateDir),
      ),
      false,
    );
    const afterInit = plan.ops.slice(initAt);
    assert.equal(
      afterInit.some(
        (op) =>
          op.op === "argv" &&
          systemToolName(op.argv[0] ?? "") === "chown" &&
          op.argv.includes("-R") &&
          op.argv.includes("verax:verax") &&
          op.argv.includes(plan.stateDir),
      ),
      true,
    );
  });

  it("linux first install does not chown the state directory to verax before init", () => {
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const initAt = plan.ops.findIndex((op) => op.op === "init");
    assert.ok(initAt > 0);
    assert.equal(
      plan.ops.slice(0, initAt).some(
        (op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "chown" && op.argv.includes(plan.stateDir),
      ),
      false,
    );
  });

  it("darwin --force accepts a root-owned leftover state dir and verifies Application Support/Verax when it exists", () => {
    const refused = planInstall("darwin", darwinEnv, {
      ...darwinOpts,
      darwinState: { exists: true, symlink: false },
    });
    if (refused.ok) throw new Error("accepted leftover without --force");
    const plan = planInstall("darwin", darwinEnv, {
      ...darwinOpts,
      force: true,
      stateExists: true,
      markerExists: false,
      darwinState: { exists: true, symlink: false, ownerUid: 0 },
      darwinRoot: { exists: true, symlink: false, ownerUid: 0 },
      darwinAccount: { uid: 280, gid: 280, createUser: false, createGroup: false, recordUser: true, recordGroup: true },
    });
    if (!plan.ok) throw new Error(plan.message);
    const parent = "/Library/Application Support/Verax";
    assert.equal(plan.ops.some((op) => op.op === "take-state" && "path" in op && (op as { path?: string }).path === parent), true);
  });

  it("an organisation issuer drops place-token and user-token from the plan", () => {
    const win = planInstall("win32", winEnv, {
      port: 8801,
      days: 30,
      force: true,
      execPath: "C:\\Program Files\\nodejs\\node.exe",
      bodyVersion: "0.14.0",
      npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
      stateExists: true,
      markerExists: true,
      veraxRootExists: true,
      userSid: "S-1-5-21-1001",
      issuerKind: "organisation",
    });
    if (!win.ok) throw new Error(win.message);
    assert.equal(win.ops.some((op) => op.op === "place-token"), false);
    const linux = planInstall("linux", linuxEnv, {
      ...linuxOpts,
      force: true,
      stateExists: true,
      linuxAccount: { exists: true, createdByUs: true, createdGroup: true },
      linuxState: { exists: true, symlink: false, owner: "root" },
      issuerKind: "organisation",
    });
    if (!linux.ok) throw new Error(linux.message);
    assert.equal(linux.ops.some((op) => op.op === "user-token"), false);
  });
});

describe("init writes through a rename", () => {
  it("a hard link at verax.env and at the issuer key is replaced and the other name keeps the old bytes", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-link-"));
    try {
      const first = await runInitLocal(["--local", stateDir, "--port", "8801"], { stdout: { write() {} }, stderr: { write() {} } });
      assert.equal(first, 0);
      const envPath = join(stateDir, "verax.env");
      const keyPath = join(stateDir, "local-issuer", "key.pem");
      const envCopy = join(stateDir, "env.copy");
      const keyCopy = join(stateDir, "key.copy");
      const envBefore = readFileSync(envPath);
      const keyBefore = readFileSync(keyPath);
      linkSync(envPath, envCopy);
      linkSync(keyPath, keyCopy);
      const again = await runInitLocal(
        ["--local", stateDir, "--force", "--port", "8801"],
        { stdout: { write() {} }, stderr: { write() {} } },
      );
      assert.equal(again, 0);
      assert.deepEqual(readFileSync(envCopy), envBefore);
      assert.deepEqual(readFileSync(keyCopy), keyBefore);
      assert.notDeepEqual(readFileSync(keyPath), keyBefore);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("a symlink at the issuer key is not followed", async (t) => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-sym-"));
    try {
      const first = await runInitLocal(["--local", stateDir, "--port", "8801"], { stdout: { write() {} }, stderr: { write() {} } });
      assert.equal(first, 0);
      const keyPath = join(stateDir, "local-issuer", "key.pem");
      const target = join(stateDir, "outside.pem");
      writeFileSync(target, "outside-bytes\n");
      rmSync(keyPath);
      try {
        symlinkSync(target, keyPath);
      } catch (err) {
        t.skip(`symlink not created: ${(err as NodeJS.ErrnoException).code ?? err}`);
        return;
      }
      const again = await runInitLocal(
        ["--local", stateDir, "--force", "--port", "8801"],
        { stdout: { write() {} }, stderr: { write() {} } },
      );
      assert.equal(again, 0);
      assert.equal(readFileSync(target, "utf8"), "outside-bytes\n");
      assert.equal(lstatSync(keyPath).isSymbolicLink(), false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });
});

const SOUND = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)";

/** The next `times` reads of `file` fail, until what this returns is called. */
function unreadable(file: string, times = Infinity): () => void {
  const real = { openSync: fs.openSync, readFileSync: fs.readFileSync };
  let left = times;
  for (const name of ["openSync", "readFileSync"] as const) {
    const call = real[name] as (...args: unknown[]) => unknown;
    (fs as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
      if (String(args[0]).replaceAll("\\", "/") === file && left-- > 0) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
      return call(...args);
    };
  }
  syncBuiltinESMExports();
  return () => {
    Object.assign(fs, real);
    syncBuiltinESMExports();
  };
}

/** `save` comes right before the first step, once `now()`, that takes one of `paths` away or its name. The answer ends that, and says whether it came. */
function rightBefore(paths: readonly string[], now: () => boolean, save: () => void): () => boolean {
  const real = { renameSync: fs.renameSync, unlinkSync: fs.unlinkSync, rmSync: fs.rmSync };
  let saved = false;
  for (const name of Object.keys(real) as (keyof typeof real)[]) {
    (fs as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
      if (now() && !saved && args.some((at) => paths.includes(String(at).replaceAll("\\", "/")))) {
        saved = true;
        save();
      }
      return (real[name] as (...all: unknown[]) => unknown)(...args);
    };
  }
  syncBuiltinESMExports();
  return () => {
    Object.assign(fs, real);
    syncBuiltinESMExports();
    return saved;
  };
}

/** Every name under `dir` with its bytes. */
function treeDigest(dir: string): string {
  const names = readdirSync(dir, { recursive: true, encoding: "utf8" }).sort();
  const hash = createHash("sha256");
  for (const name of names) {
    hash.update(name);
    if (lstatSync(join(dir, name)).isFile()) hash.update(readFileSync(join(dir, name)));
  }
  return hash.digest("hex");
}

/** One Windows machine under a temporary directory, with what an earlier install left there. */
async function onWindows(
  argv: readonly string[],
  left: { version?: string; source?: string; env?: string; code?: boolean; rootSddl?: string; file?: string; link?: "directory" | "file"; late?: boolean },
): Promise<{ code: number; text: string; same: boolean; changing: string[][]; root: string; files: string; state: string }> {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-a7-")));
  try {
    const files = join(root, "files");
    const data = join(root, "data");
    const veraxRoot = join(data, "Verax");
    const state = join(veraxRoot, "state");
    if (left.code !== false) mkdirSync(join(files, "Verax"), { recursive: true });
    if (left.file) writeFileSync(join(files, "Verax", left.file), "{}");
    mkdirSync(join(state, "local-issuer"), { recursive: true });
    if (left.version !== undefined) {
      writeFileSync(join(veraxRoot, "install.json"), JSON.stringify({ version: left.version, codeDir: join(files, "Verax"), stateDir: state, source: left.source }));
    }
    writeFileSync(
      join(state, "verax.env"),
      left.env ??
        [
          "VERAX_ISSUER=verax-local",
          `VERAX_JWKS_FILE=${join(state, "local-issuer", "jwks.json")}`,
          "VERAX_AUDIENCE=http://127.0.0.1:8801",
          `VERAX_STATE_DIR=${state}`,
          `VERAX_POLICY_FILE=${join(state, "policy.json")}`,
          "VERAX_BIND=127.0.0.1:8801",
          "VERAX_INSTALLED=1",
          "",
        ].join("\n"),
    );
    writeFileSync(join(state, "policy.json"), "{}\n");
    if (left.link) mkdirSync(join(root, "elsewhere"));
    const plant = (): void => fs.symlinkSync(join(root, "elsewhere"), join(state, "local-issuer", "to\u202eelsewhere"), "junction");
    if (left.link === "directory" && !left.late) plant();
    if (left.link === "file") {
      writeFileSync(join(root, "elsewhere", "theirs"), "x");
      fs.linkSync(join(root, "elsewhere", "theirs"), join(state, "local-issuer", "again"));
    }
    const before = treeDigest(root);
    const err: string[] = [];
    const calls: string[][] = [];
    const code = await (argv[0] === "uninstall" ? runUninstall : runInstall)(argv, {
      platform: "win32",
      env: { ...winEnv, ProgramData: data, ProgramFiles: files, USERPROFILE: join(root, "home") },
      windowsMachineRoots: { programData: data, programFiles: files },
      elevated: () => true,
      codeProbe: () => false,
      layout: {
        execPath: "C:\\Program Files\\nodejs\\node.exe",
        bodyVersion: "0.14.0",
        npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
      },
      exec: (command, stdin) => {
        calls.push([...command]);
        const tool = systemToolName(command[0] ?? "");
        // The password of the service account comes this way as well.
        if (stdin && !stdin.startsWith("[")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
        if (stdin) {
          const out: Record<string, string> = {};
          const service = (file: string): string => (file.startsWith(state) ? "(A;OICI;FA;;;S-1-5-21-1)" : file.startsWith(join(files, "Verax")) ? "(A;OICI;0x1200a9;;;S-1-5-21-1)" : "");
          for (const file of JSON.parse(stdin) as string[]) out[file] = file === veraxRoot ? (left.rootSddl ?? SOUND) : `${SOUND}${left.late ? service(file) : ""}`;
          return { status: 0, stdout: JSON.stringify(out), stderr: "" };
        }
        if (command.join("\n").includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
        if (left.late && command.join("\n").includes(".Sddl")) return { status: 0, stdout: `${SOUND}\n`, stderr: "" };
        if (left.late && command.includes("--prefix") && command.includes("install")) {
          stageRegistryInstall([...command], "0.14.0");
          plant();
        }
        if (tool === "whoami" || tool === "powershell") return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
        if (tool === "net") return { status: 2, stdout: "", stderr: "not found\n" };
        if (tool === "fsutil") return { status: 1, stdout: "", stderr: "" };
        return { status: 0, stdout: `${SOUND}\n`, stderr: "" };
      },
      io: { stdout: { write() {} }, stderr: { write: (line: string) => err.push(line) } },
    });
    const changing = calls.filter((command) => {
      const tool = systemToolName(command[0] ?? "");
      return (tool === "net" && command.length > 3) || (tool === "icacls" && command.length > 2) || command.some((arg) => /New-LocalUser|Register-ScheduledTask|Start-ScheduledTask|--prefix/.test(arg));
    });
    return { code, text: err.join("").replaceAll("\r\n", "\n"), same: treeDigest(root) === before, changing, root, files, state };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// The files are real and the install asks for them by their Windows paths.
describe("installed service read-only check", { skip: process.platform !== "win32" }, () => {
  it("an existing code directory prints the two lines to run, and changes nothing", async () => {
    const said = await onWindows(["install", "--port", "8801", "--days", "7", "--from-tarballs", "C:\\it's here\\packs"], { version: "0.13.1" });
    const panel = await firstOpenPanelPort([8801]);
    assert.equal(
      said.text,
      [
        `refusing: ${join(said.files, "Verax")} already exists. To upgrade, run verax uninstall --keep-state first`,
        "installed 0.13.1",
        "this command 0.14.0",
        "To upgrade:",
        '& "$env:ProgramFiles\\verax-cli\\verax.cmd" uninstall --keep-state',
        `& "$env:ProgramFiles\\verax-cli\\verax.cmd" install --force --port 8801 --days 7 --from-tarballs 'C:\\it''s here\\packs' --panel-port ${panel}`,
        "The service stops between these two lines.",
        "Records, rules, passkeys, and settings stay.",
        "Agents that use the local token reconnect with the new token.",
        "",
      ].join("\n"),
    );
    assert.deepEqual([said.code, said.same, said.changing], [78, true, []]);
  });

  it("says what stands in the way while the service still runs", async () => {
    const door = await onWindows(["install"], { version: "0.13.1", env: "VERAX_OPERATOR_DOOR=http://localhost\n" });
    assert.match(door.text, /add --operator-door http:\/\/localhost:8788 to the install command/);
    // An administrator pastes what this prints. The service account can write the file it comes from.
    for (const port of ["8788; calc", "8788 & calc", "$(calc)", "`calc`", "80", "99999", "08788"]) {
      for (const env of [`VERAX_OPERATOR_DOOR=http://localhost:${port}\nVERAX_OPERATOR_BIND=127.0.0.1:9000\n`, `VERAX_OPERATOR_DOOR=http://localhost\nVERAX_OPERATOR_BIND=127.0.0.1:${port}\n`]) {
        const said = await onWindows(["install"], { version: "0.13.1", env });
        assert.match(said.text, /\nadd --operator-door http:\/\/localhost:(8788|9000) to the install command\n/, env);
      }
    }
    const coded = await onWindows(["install"], { version: "0.13.1", env: "EVIL\u001b[2J\u202e=1\n" });
    assert.match(coded.text, /env file refuses EVIL\\u001b\[2J\\u202e/);
    const name = await onWindows(["install"], { version: "0.13.1", env: "PATH=x\n" });
    assert.match(name.text, /env file refuses PATH/);
    const elsewhere = await onWindows(["install"], { version: "0.13.1", env: "VERAX_STATE_DIR=C:\\other\n" });
    assert.match(elsewhere.text, /VERAX_STATE_DIR in .*verax\.env must be /);
    for (const one of [door, name, elsewhere]) assert.deepEqual([one.code, one.same, one.changing], [78, true, []]);
  });

  it("an uninstall that keeps the settings says what the install would not take, and removes nothing", async () => {
    const keep = ["uninstall", "--keep-state"];
    const env = await onWindows(keep, { version: "0.13.1", env: "PATH=x\n" });
    assert.match(env.text, /^env file refuses PATH; nothing was removed\n$/);
    const file = await onWindows(keep, { version: "0.13.1", file: "company-policy.json" });
    assert.match(file.text, /company-policy\.json is not of the install.*; nothing was removed\n$/);
    for (const one of [env, file]) assert.deepEqual([one.code, one.same], [78, true]);
    // What a flag of the install puts right does not hold it up, and settings of another account's making are not read.
    const door = await onWindows(keep, { version: "0.13.1", env: "VERAX_OPERATOR_DOOR=http://localhost\n" });
    const theirs = await onWindows(keep, { version: "0.13.1", env: "PATH=x\n", rootSddl: "O:S-1-5-21-1G:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)" });
    for (const one of [door, theirs]) assert.doesNotMatch(one.text, /nothing was removed|env file refuses/);
  });

  it("a link in the kept directory stops all three commands before any right is changed", async () => {
    for (const [link, why] of [["directory", /to\\u202eelsewhere is a reparse point/], ["file", /again has a second name \(a hard link\)/]] as const) {
      for (const [argv, code] of [[["install"], true], [["uninstall", "--keep-state"], true], [["install", "--force"], false]] as const) {
        const said = await onWindows(argv, { version: "0.13.1", link, code });
        assert.match(said.text, why, argv.join(" "));
        assert.deepEqual([said.code, said.same, said.changing], [78, true, []]);
      }
    }
  });

  it("a link that comes while the packages are fetched stops the install before the rights of the kept files are changed", async () => {
    const said = await onWindows(["install", "--force"], { version: "0.14.0", code: false, link: "directory", late: true });
    assert.match(said.text, /to\\u202eelsewhere is a reparse point/);
    assert.equal(said.code, 78);
    assert.ok(said.changing.some((command) => command.includes("--prefix")), "the packages were fetched");
    assert.deepEqual(said.changing.filter((command) => command.includes("/T") && command[1]?.startsWith(said.state)), []);
  });

  it("what the service could write into the marker or the settings does not reach the terminal as it is", async () => {
    const info = { codeDir: "c", stateDir: "s", tokenPath: "t", port: 8787, issuerKind: "organisation", issuer: "https://idp\u202e.example" } as const;
    assert.match(successText("win32", info), /tokens from https:\/\/idp\\u202e\.example, unchanged/);
    const said = await onWindows(["install"], { version: "0.13.1\u001b[2J\u202e" });
    assert.match(said.text, /\ninstalled 0\.13\.1\\u001b\[2J\\u202e\n/);
  });

  it("says now that a new port is taken, and nothing of the ports the service holds itself", async () => {
    const other = createServer();
    await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
    const held = (other.address() as AddressInfo).port;
    try {
      const taken = await onWindows(["install", "--port", String(held)], { version: "0.13.1" });
      assert.match(taken.text, new RegExp(`\nport-busy:${held}\nTo upgrade:`));
      const door = await onWindows(["install", "--operator-door", `http://localhost:${held}`], { version: "0.13.1" });
      assert.match(door.text, new RegExp(`\nport-busy:${held}\n`));
      const own = await onWindows(["install", "--port", String(held)], { version: "0.13.1", env: `VERAX_BIND=127.0.0.1:${held}\n` });
      assert.doesNotMatch(own.text, /port-busy/);
      for (const one of [taken, door, own]) assert.deepEqual([one.code, one.same, one.changing], [78, true, []]);
    } finally {
      await new Promise<void>((resolve) => other.close(() => resolve()));
    }
  });

  it("tells the same, a newer and an unreadable installed version apart", async () => {
    const same = await onWindows(["install"], { version: "0.14.0", source: "tarballs" });
    assert.match(same.text, /upgrade is not needed\nTo reinstall:\n/);
    assert.match(same.text, /this install was made from tarballs; add --from-tarballs/);
    const newer = await onWindows(["install"], { version: "0.15.0" });
    assert.equal(newer.text, `refusing: ${join(newer.files, "Verax")} already exists\ninstalled 0.15.0\nthis command 0.14.0\n`);
    const unknown = await onWindows(["install"], {});
    assert.match(unknown.text, /installed version could not be read\n/);
    assert.match(unknown.text, /install --force\n/);
    assert.match(unknown.text, /To open the panel, add --panel-port 8790 to the install line\./);
  });

  it("offers the panel only where the command does not say what becomes of it", async () => {
    const shut = await onWindows(["install", "--no-panel"], { version: "0.13.1" });
    assert.match(shut.text, /install --force --no-panel\n/);
    const unread = await onWindows(["install", "--no-panel"], {});
    const open = await onWindows(["install"], { version: "0.14.0", env: "VERAX_BIND=127.0.0.1:8801\nVERAX_OPERATOR_PANEL_PORT=18790\n" });
    assert.match(open.text, /install --force\n/);
    for (const one of [shut, unread, open]) assert.doesNotMatch(one.text, /--panel-port/);
    assert.match(open.text, /The panel of this service is at http:\/\/localhost:18790\.\n$/);
    const free = await firstOpenPanelPort([8801, 18788]);
    const door = "VERAX_BIND=127.0.0.1:8801\nVERAX_OPERATOR_DOOR=http://localhost:18788\n";
    const local = await onWindows(["install", "--days", "7"], { version: "0.14.0", env: door });
    assert.match(local.text, /install --force --days 7\nThe service stops/);
    assert.match(local.text, new RegExp(`The operator door at localhost stays\\..* the second line is:\n& .* install --force --days 7 --panel-port ${free}\n$`));
    for (const one of [shut, unread, open, local]) assert.deepEqual([one.code, one.same, one.changing], [78, true, []]);
    // Beside the panel no door stands at localhost, and the install takes either away with a flag.
    const both = await onWindows(["uninstall", "--keep-state"], { version: "0.14.0", env: `${door}VERAX_OPERATOR_PANEL_PORT=18790\n` });
    assert.doesNotMatch(both.text, /nothing was removed/);
    const noPort = await onWindows(["uninstall", "--keep-state"], { version: "0.14.0", env: "VERAX_BIND=127.0.0.1:8801\nVERAX_OPERATOR_PANEL_PORT=87900\n" });
    assert.doesNotMatch(noPort.text, /nothing was removed/);
  });

  it("opens no settings in a directory that another account made", async () => {
    // The second list takes the owner's own rights away, so it reads as sound: the owner still counts.
    const theirs = ["O:S-1-5-21-1G:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)", "O:S-1-5-21-1G:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;RC;;;OW)"];
    for (const [code, rootSddl] of [true, false].flatMap((there) => theirs.map((list) => [there, list] as const))) {
      const said = await onWindows(["install", "--force"], { version: "0.13.1", code, env: "PATH=x\n", rootSddl });
      assert.doesNotMatch(said.text, /env file refuses/);
      assert.match(said.text, code ? /the settings were not read: / : /was not created by verax install/);
      assert.deepEqual([said.code, said.same, said.changing], [78, true, []]);
    }
    // The same file under a sound root is read, so the two above say something.
    const ours = await onWindows(["install", "--force"], { version: "0.13.1", code: false, env: "PATH=x\n" });
    assert.match(ours.text, /env file refuses PATH/);
  });

  it("leftover state without --force says --force keeps the records", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-a7-state-")));
    const err: string[] = [];
    try {
      const files = join(root, "files");
      const data = join(root, "data");
      mkdirSync(join(data, "Verax", "state"), { recursive: true });
      writeFileSync(join(data, "Verax", "install.json"), `${JSON.stringify({ version: "0.14.0", codeDir: join(files, "Verax") })}\n`);
      const code = await runInstall(["install", "--port", "8801"], {
        platform: "win32",
        env: { ...winEnv, ProgramData: data, ProgramFiles: files, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData: data, programFiles: files },
        elevated: () => true,
        codeProbe: () => false,
        layout: {
          execPath: "C:\\Program Files\\nodejs\\node.exe",
          bodyVersion: "0.14.0",
          npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
        },
        exec: (argv, stdin) => {
          const tool = systemToolName(argv[0] ?? "");
          if (stdin) {
            const paths = JSON.parse(stdin) as string[];
            const out: Record<string, string> = {};
            for (const file of paths) out[file] = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)";
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (argv.join("\n").includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
          if (tool === "whoami" || tool === "powershell") return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (tool === "net") return { status: 2, stdout: "", stderr: "not found\n" };
          if (tool === "fsutil") return { status: 1, stdout: "", stderr: "" };
          return { status: 0, stdout: "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)\n", stderr: "" };
        },
        io: { stdout: { write() {} }, stderr: { write: (s: string) => err.push(s) } },
      });
      assert.equal(code, 78, err.join(""));
      assert.match(err.join(""), /already exists/);
      assert.match(err.join(""), /--force/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

type Run = { code: number; out: string; err: string };

/** Linux or macOS under a temporary root: accounts, the service manager and the health answer are stand-ins, the files are real. */
async function machine(platform: "linux" | "darwin", node: string, panel = false) {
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
  let has = { user: false, group: false, uid: "999", gid: "999" };
  let before: (step: string) => ExecResult | null = () => null;
  let health: ReturnType<typeof createServer> | undefined;
  let identity: ReturnType<typeof createServer> | undefined;
  /** Whose the state directory is, and what root wrote there after it was given away. */
  let owner: "root" | "service" = "root";
  const late: string[] = [];
  let leftBy = "root";
  const stop = (): void => {
    health?.close();
    health?.closeAllConnections();
    health = undefined;
    identity?.close();
    identity?.closeAllConnections();
    identity = undefined;
  };
  const start = (): void => {
    stop();
    // The service reads its settings with the product's own reader, from a directory that has to be its own.
    const env: NodeJS.ProcessEnv = {};
    const read = loadEnvText(readFileSync(`${paths.state}/verax.env`, "utf8"), env);
    const loaded = read.ok ? loadConfig(env) : read;
    assert.ok(loaded.ok, JSON.stringify(loaded));
    assert.equal(owner, "service", "the service started in a directory of root");
    health = createServer((_req, res) => {
      if (before("ask for health")) return void res.writeHead(503).end();
      const file = `${paths.state}/install-health-nonce`;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, nonce: existsSync(file) ? readFileSync(file, "utf8").trim() : "" }));
    });
    health.listen(port, "127.0.0.1");
    if (!panel) return;
    const named = /VERAX_OPERATOR_PANEL_PORT=([0-9]+)/.exec(readFileSync(`${paths.state}/verax.env`, "utf8"));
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
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const key = createPrivateKey(readFileSync(`${paths.state}/panel-identity.pem`, "utf8"));
        const origin = `http://localhost:${listenPort}`;
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), key).toString("base64url");
        res.writeHead(200, { "content-type": "application/json", connection: "close" });
        res.end(JSON.stringify({ signature }));
      });
    });
    identity.listen(listenPort, "127.0.0.1");
  };
  const said = (yes: boolean, stdout = ""): ExecResult => (yes ? { status: 0, stdout, stderr: "" } : { status: 1, stdout: "", stderr: "" });
  const directory = (argv: string[]): ExecResult => {
    const [, , verb, record = "", field = "", value = ""] = argv;
    const ofUser = record.startsWith("/Users");
    if (verb === "-list") return said(true, `root 0\n${(ofUser ? has.user : has.group) ? `_verax ${ofUser ? has.uid : has.gid}\n` : ""}`);
    if (field === "NFSHomeDirectory" && verb === "-read") return said(true, `NFSHomeDirectory: ${home}\n`);
    if (verb === "-read") {
      if (!(ofUser ? has.user : has.group)) return { status: 56, stdout: "", stderr: "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n" };
      return said(true, `${field}: ${ofUser && field === "UniqueID" ? has.uid : has.gid}\n`);
    }
    if (verb === "-delete") has = { ...has, [ofUser ? "user" : "group"]: false };
    if (verb === "-create" && field === "") has = { ...has, [ofUser ? "user" : "group"]: true };
    if (field === "UniqueID") has = { ...has, uid: value };
    if (field === "PrimaryGroupID") has = { ...has, gid: value };
    return said(true);
  };
  const exec = (argv: string[]): ExecResult => {
    const stopped = before(argv.join(" "));
    if (stopped) return stopped;
    const tool = systemToolName(argv[0] ?? "");
    if (tool === "systemctl" && argv.includes("--now")) (argv.includes("disable") ? stop : start)();
    if (tool === "launchctl" && argv[1] === "bootstrap") start();
    if (tool === "launchctl" && argv[1] === "bootout") {
      if (!health) return { status: 3, stdout: "", stderr: "Boot-out failed: 3: No such process\n" };
      stop();
    }
    if (tool === "launchctl" && argv[1] === "print") return said(health !== undefined, "state = running\n");
    if (tool === "chown" && argv.includes("-R") && argv.at(-1) === paths.state) owner = "service";
    if (tool === "dscl") return directory(argv);
    if (tool === "getent" && argv[1] === "passwd" && argv[2] === "verax") {
      return has.user ? said(true, `verax:x:${has.uid}:${has.gid}::/:/usr/sbin/nologin\n`) : { status: 2, stdout: "", stderr: "" };
    }
    const who = getentAnswer(argv, home);
    if (who) return who;
    if (tool === "id") {
      if (!has.user) return { status: 1, stdout: "", stderr: `id: ${argv.at(-1)}: no such user\n` };
      return said(true, argv.includes("-u") ? `${has.uid}\n` : argv.includes("-g") ? `${has.gid}\n` : `uid=${has.uid}(verax) gid=${has.gid}(verax)\n`);
    }
    if (tool === "useradd" && has.user) return { status: 9, stdout: "", stderr: "useradd: user 'verax' already exists\n" };
    if (tool === "useradd") has = { ...has, user: true, group: true };
    if (tool === "userdel") has = { ...has, user: false };
    if (tool === "groupdel") has = { ...has, group: false };
    if (tool === "getent" && argv[1] === "group") return has.group ? said(true, `verax:x:${has.gid}:\n`) : { status: 2, stdout: "", stderr: "" };
    const held = codeTreeStat(argv);
    if (held) return held;
    if (tool === "stat") return said(true, argv.at(-1) === paths.state ? `${leftBy}\n` : "root\n");
    stageRegistryInstall(argv, "0.14.0");
    return said(true);
  };
  const hooks = {
    platform,
    env: { SUDO_USER: "runner", SUDO_UID: "1000", SUDO_GID: "1000", VERAX_INVOKING_HOME: home },
    elevated: () => true,
    spawnUserToken: (spec: UserTokenSpawn) => before("place the token") ?? userTokenStandIn(spec),
    codeProbe: () => false,
    layout: { execPath: node, bodyVersion: "0.14.0", npmCli: node },
    posixRoot,
    ancestorStat: rootOwnedAncestor,
    moduleDirExists: existsSync,
    // Only root can take a directory. The order is checked here, the step itself in install-e2e.
    takeState: (step: Extract<PlanOp, { op: "take-state" }>) => {
      const stopped = before(`take ${step.path}`);
      if (!stopped && step.path === paths.state) owner = "root";
      return stopped ? "refusing: stopped" : null;
    },
    exec,
  };
  let patience = 0;
  const run = async (...argv: string[]): Promise<Run> => {
    const out: string[] = [];
    const err: string[] = [];
    const io = { stdout: { write: (s: string) => out.push(s) }, stderr: { write: (s: string) => err.push(s) } };
    const code = await (argv[0] === "install" ? runInstall : runUninstall)(argv, { ...hooks, ...(patience ? { healthTimeoutMs: patience } : {}), io });
    return { code, out: out.join(""), err: err.join("") };
  };
  // A file that is written, and one that takes its name, are steps as well.
  const real = { writeFileSync: fs.writeFileSync, renameSync: fs.renameSync };
  const watch = (on: boolean): void => {
    for (const name of ["writeFileSync", "renameSync"] as const) {
      const call = real[name] as (...args: unknown[]) => unknown;
      (fs as unknown as Record<string, unknown>)[name] = on
        ? (...args: unknown[]) => {
            const path = String(args.at(name === "renameSync" ? 1 : 0)).replaceAll("\\", "/");
            if (path.startsWith(live)) {
              if (owner === "service" && path.startsWith(`${paths.state}/`)) late.push(path);
              const stopped = before(`${name} ${path.slice(live.length)}`);
              const code = stopped?.stderr === "EPERM" ? "EPERM" : "ENOSPC";
              if (stopped) throw Object.assign(new Error(`${code}: ${name}`), { code });
            }
            return call(...args);
          }
        : call;
    }
    syncBuiltinESMExports();
  };
  let copies = 0;
  return {
    ...paths,
    port,
    panelPort,
    panel,
    run,
    has: () => has,
    ok: async (...argv: string[]): Promise<Run> => {
      const done = await run(...argv);
      assert.equal(done.code, 0, `${argv.join(" ")}: ${done.err}`);
      return done;
    },
    /** Called with every step that reaches outside. An answer takes the place of the step. */
    /** How long the install waits for an answer, in milliseconds. */
    wait: (ms: number) => {
      patience = ms;
    },
    before: (fn?: typeof before) => {
      before = fn ?? (() => null);
      watch(fn !== undefined);
    },
    late,
    stop,
    home,
    parent,
    digest: () => treeDigest(live),
    /** Every file as it is now. The answer says that an install that failed left them so, but for what each install makes anew. */
    found: (): ((after: string) => void) => {
      const anew = /\/local-issuer\/(key\.pem|jwks\.json|agent\.token)$|\/\.verax\/agent\.token$|\/panel-identity\.pem$|\/install-health-nonce$/;
      const now = () =>
        Object.fromEntries(
          readdirSync(live, { recursive: true, encoding: "utf8" })
            .map((name) => name.replaceAll("\\", "/"))
            .filter((name) => !anew.test(name) && lstatSync(`${live}/${name}`).isFile())
            .map((name) => [name, readFileSync(`${live}/${name}`, "utf8")]),
        );
      const was = now();
      return (after) => assert.deepEqual(now(), was, after);
    },
    setAccount: (over: Partial<typeof has>) => {
      has = { ...has, ...over };
    },
    setOwnerName: (name: string) => {
      leftBy = name;
    },
    /** The disk and the accounts as they are now. The answer puts them back. */
    copy: (): (() => void) => {
      const kept = `${root}/copy${(copies += 1)}`;
      const then = { has, owner, running: health !== undefined };
      cpSync(live, kept, { recursive: true });
      return () => {
        if (!then.running) stop();
        rmSync(live, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        cpSync(kept, live, { recursive: true });
        ({ has, owner } = then);
        if (then.running && !health) start();
      };
    },
    close: () => {
      watch(false);
      stop();
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    },
  };
}

/** What a person types first after a kill. The code left there is still the user's, as npm leaves it while it writes. */
async function namesTheTwo(on: Awaited<ReturnType<typeof installed>>, step: string): Promise<boolean> {
  if (!existsSync(`${on.code}/node_modules`)) return false;
  const asked = await on.run("install");
  assert.equal(asked.code, 78, step);
  assert.match(asked.err, /uninstall --keep-state\r?\n.*install --force/, step);
  return true;
}

const AUDIENCE = "https://verax.example";
const LINES = `VERAX_ALARM_RETRY_MS=1500\nVERAX_AUDIENCE=${AUDIENCE}\n`;
const STAYS = ["policy.json", "decisions.jsonl", "effects.jsonl", "inputs.jsonl", "keys/record.private.pem", "operator-credentials.json"];

/** An installed service with a line of the administrator's own, and what has to be the same after an upgrade. */
async function installed(platform: "linux" | "darwin", node: string, panel = false) {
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
      assert.deepEqual(it.has(), { user: true, group: true, uid, gid }, after);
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

for (const platform of ["linux", "darwin"] as const) {
  describe(`${platform} keep-state and upgrade execution`, () => {
    const needsNode = (name: string, body: (node: string) => Promise<void>): void => {
      it(name, async (t) => {
        const node = standInNode();
        if (node === undefined) t.skip("no root-owned binary to stand in for Node");
        else await body(node);
      });
    };

    needsNode("two upgrades in a row keep the account, the settings and the rules", async (node) => {
      const on = await installed(platform, node);
      try {
        for (const round of ["first", "second"]) {
          await on.ok("uninstall", "--keep-state");
          assert.deepEqual([existsSync(on.code), existsSync(on.kept), on.has().user, on.has().group], [false, true, true, true], round);
          const steps: string[] = [];
          on.before((step) => (steps.push(step), null));
          const up = await on.ok("install", "--force");
          on.before();
          const taken = steps.filter((step) => step.startsWith("take ")).map((step) => step.slice(5));
          assert.deepEqual(taken.slice(-2), [on.state, `${on.state}/local-issuer`], round);
          assert.match(up.out, new RegExp(`127\\.0\\.0\\.1:${on.port}`));
          on.upgraded(round);
          assert.deepEqual(on.late, [], "written by root in a directory that was given away");
        }
        // An administrator may have stopped the service by hand.
        on.stop();
        await on.ok("uninstall");
        on.gone("uninstall");
        await on.ok("install", "--port", String(on.port), "--no-panel");
        await on.ok("uninstall");
        on.gone("the second install");
      } finally {
        on.close();
      }
    });

    needsNode("two upgrades in a row keep the account, the settings and the rules, with the panel open", async (node) => {
      const on = await installed(platform, node, true);
      try {
        for (const round of ["first", "second"]) {
          await on.ok("uninstall", "--keep-state");
          assert.deepEqual([existsSync(on.code), existsSync(on.kept), on.has().user, on.has().group], [false, true, true, true], round);
          assert.equal(existsSync(`${on.state}/panel-identity.pem`), true, `${round}: the key stays with the kept state`);
          const steps: string[] = [];
          on.before((step) => (steps.push(step), null));
          const up = await on.ok("install", "--force");
          on.before();
          const taken = steps.filter((step) => step.startsWith("take ")).map((step) => step.slice(5));
          assert.deepEqual(taken.slice(-2), [on.state, `${on.state}/local-issuer`], round);
          assert.match(up.out, new RegExp(`127\\.0\\.0\\.1:${on.port}`));
          on.upgraded(round);
          assert.deepEqual(on.late, [], "written by root in a directory that was given away");
        }
        on.stop();
        await on.ok("uninstall");
        on.gone("uninstall");
        await on.ok("install", "--port", String(on.port), "--panel-port", String(on.panelPort));
        await on.ok("uninstall");
        on.gone("the second install");
      } finally {
        on.close();
      }
    });

    needsNode("a service file from before stands there again when an install fails, and is not written over unread", async (node) => {
      const on = await machine(platform, node);
      const install = async (): Promise<Run & { wrote: boolean }> => {
        // A failed install leaves it empty, and it is root's on a real Mac.
        rmSync(on.parent, { recursive: true, force: true });
        const steps: string[] = [];
        on.before((step) => (steps.push(step), step === "ask for health" ? { status: 1, stdout: "", stderr: "" } : null));
        const done = await on.run("install", "--port", String(on.port), "--no-panel");
        on.before();
        return { ...done, wrote: steps.some((step) => step.startsWith("writeFileSync ") && on.service.endsWith(step.slice("writeFileSync /fsroot".length))) };
      };
      try {
        on.wait(200);
        const first = await install();
        assert.deepEqual([first.code, first.wrote, existsSync(on.service)], [1, true, false], first.err);
        mkdirSync(dirname(on.service), { recursive: true });
        writeFileSync(on.service, "theirs\n", { mode: 0o640 });
        const { mode } = lstatSync(on.service);
        const second = await install();
        assert.deepEqual([second.code, second.wrote], [1, true], second.err);
        assert.deepEqual([readFileSync(on.service, "utf8"), lstatSync(on.service).mode], ["theirs\n", mode]);
        const readable = unreadable(on.service);
        const third = await install().finally(readable);
        assert.deepEqual([third.code === 0, third.wrote], [false, false], third.err);
        assert.match(third.err, /EIO/);
        assert.equal(readFileSync(on.service, "utf8"), "theirs\n");
      } finally {
        on.close();
      }
    });

    needsNode("the two commands finish an upgrade that was killed or that failed at any step", async (node) => {
      const on = await installed(platform, node);
      const again = async (after: string): Promise<void> => {
        await on.ok("uninstall", "--keep-state");
        await on.ok("install", "--force");
        on.upgraded(after);
        await on.ok("uninstall");
        on.gone(after);
      };
      try {
        await on.ok("uninstall", "--keep-state");
        const kept = on.copy();
        // A kill leaves the disk as it is at that moment. A failed step is followed by the install's own way back.
        const kills: { step: string; back: () => void }[] = [];
        on.before((step) => (kills.push({ step, back: on.copy() }), null));
        await on.ok("install", "--force");
        on.before();
        for (const part of ["useradd", "take ", "renameSync /fsroot", "writeFileSync /fsroot", "place the token", "ask for health"]) {
          assert.equal(kills.some(({ step }) => step.includes(part)), part !== "useradd", part);
        }
        // A list that is cut short would call the install's own files the administrator's.
        assert.ok(kills.some(({ step }) => /^renameSync .*\/MANIFEST\.sha256$/.test(step)));
        let told = 0;
        for (const { step, back } of kills) {
          back();
          if (await namesTheTwo(on, step)) told += 1;
          await again(`killed before ${step}`);
        }
        assert.ok(told > 0, "no kill left code behind");
        for (const [i, { step }] of kills.entries()) {
          kept();
          const same = on.found();
          let n = 0;
          // npm is asked three times about the signatures; a step that failed is one that went on failing.
          const audit = step.includes("audit signatures");
          on.before((one) => (n++ === i || (audit && one.includes("audit signatures")) ? { status: 1, stdout: "", stderr: "stopped\n" } : null));
          const stopped = await on.run("install", "--force");
          on.before();
          assert.ok(n > i, `never came to ${step}`);
          if (/^(writeFileSync|renameSync) /.test(step)) assert.match(stopped.err, /ENOSPC/, step);
          if (step === "place the token") assert.equal(stopped.code, 1, stopped.err);
          if (stopped.code !== 0) same(`failed at ${step}: ${stopped.err}`);
          // The health is asked for again until the time is up, and a system without SELinux has no getenforce.
          assert.equal(stopped.code !== 0, !/ask for health|getenforce|selinux/.test(step), `${step}: ${stopped.code}`);
          await again(`failed at ${step}`);
        }
      } finally {
        on.close();
      }
    });

    needsNode("the two commands finish an upgrade that was killed or that failed at any step, with the panel open", async (node) => {
      const on = await installed(platform, node, true);
      const again = async (after: string): Promise<void> => {
        await on.ok("uninstall", "--keep-state");
        await on.ok("install", "--force");
        on.upgraded(after);
        await on.ok("uninstall");
        on.gone(after);
      };
      try {
        await on.ok("uninstall", "--keep-state");
        const kept = on.copy();
        const kills: { step: string; back: () => void }[] = [];
        on.before((step) => (kills.push({ step, back: on.copy() }), null));
        await on.ok("install", "--force");
        on.before();
        for (const part of ["useradd", "take ", "renameSync /fsroot", "writeFileSync /fsroot", "place the token", "ask for health", "ask for panel"]) {
          assert.equal(kills.some(({ step }) => step.includes(part)), part !== "useradd", part);
        }
        assert.ok(kills.some(({ step }) => /^renameSync .*\/MANIFEST\.sha256$/.test(step)));
        let told = 0;
        for (const { step, back } of kills) {
          back();
          if (await namesTheTwo(on, step)) told += 1;
          await again(`killed before ${step}`);
        }
        assert.ok(told > 0, "no kill left code behind");
        for (const [i, { step }] of kills.entries()) {
          kept();
          const same = on.found();
          let n = 0;
          // npm is asked three times about the signatures; a step that failed is one that went on failing.
          const audit = step.includes("audit signatures");
          on.before((one) => (n++ === i || (audit && one.includes("audit signatures")) ? { status: 1, stdout: "", stderr: "stopped\n" } : null));
          const stopped = await on.run("install", "--force");
          on.before();
          assert.ok(n > i, `never came to ${step}`);
          if (/^(writeFileSync|renameSync) /.test(step)) assert.match(stopped.err, /ENOSPC/, step);
          if (step === "place the token") assert.equal(stopped.code, 1, stopped.err);
          if (stopped.code !== 0) same(`failed at ${step}: ${stopped.err}`);
          // The pairing code comes after the install has held, and does not undo it.
          assert.equal(stopped.code !== 0, !/ask for health|ask for panel|operator list|getenforce|selinux/.test(step), `${step}: ${stopped.code}`);
          if (step.includes("operator list")) assert.match(stopped.out, /No pairing code was made: stopped\n.*operator enroll --panel --state/);
          await again(`failed at ${step}`);
        }
        // Not one lost answer but none at all: the install does not hold, and what it kept still names the account.
        kept();
        on.before((step) => (step === "ask for panel" ? { status: 1 } : null));
        on.wait(2_000);
        const silent = await on.run("install", "--force");
        on.wait(0);
        on.before();
        assert.equal(silent.code, 1, silent.err);
        assert.match(silent.err, new RegExp(`install-panel-timeout:${on.panelPort}\n`));
        assert.equal(existsSync(on.kept), true, "the record of the account");
        await again("the panel never answered");
        // What the service wrote is shown when it does not come up, and says nothing to the terminal.
        kept();
        writeFileSync(`${on.state}/body.log`, "a line\r\n\u001b]0;title\u0007\u001b[2Jno fault\u202e\n");
        on.before((step) => (step === "ask for health" ? { status: 1 } : null));
        on.wait(2_000);
        const down = await on.run("install", "--force");
        on.wait(0);
        on.before();
        assert.equal(down.code, 1, down.err);
        assert.ok(down.err.includes("a line\n\\u001b]0;title\\u0007\\u001b[2Jno fault\\u202e\n"), down.err);
        assert.doesNotMatch(down.err, /[\u001b\u0007\u202e]/);
        await again("the service never answered");
        // A flag that kept the service from answering is not what the next install reads as the owner's own.
        kept();
        const settings = readFileSync(`${on.state}/verax.env`, "utf8");
        chmodSync(`${on.state}/verax.env`, 0o640);
        const asked: string[] = [];
        on.before((step) => (step === "ask for panel" ? (asked.push(readFileSync(`${on.state}/verax.env`, "utf8")), { status: 1 }) : null));
        on.wait(2_000);
        const other = await freePort(on.port, on.panelPort);
        const moved = await on.run("install", "--force", "--panel-port", String(other));
        on.wait(0);
        on.before();
        assert.equal(moved.code, 1, moved.err);
        assert.match(asked[0] ?? "", new RegExp(`VERAX_OPERATOR_PANEL_PORT=${other}\n`));
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), settings);
        assert.equal(lstatSync(`${on.state}/verax.env`).mode & 0o777, 0o640);
        await again("another port never answered");
        // The same when the install wrote what was there.
        kept();
        chmodSync(`${on.state}/verax.env`, 0o640);
        on.before((step) => (step === "ask for panel" ? { status: 1 } : null));
        on.wait(2_000);
        const alike = await on.run("install", "--force");
        on.wait(0);
        on.before();
        assert.equal(alike.code, 1, alike.err);
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), settings);
        assert.equal(lstatSync(`${on.state}/verax.env`).mode & 0o777, 0o640);
        await again("the same settings, and no answer");
        // Where there were none, none stay, but for what somebody wrote there since.
        for (const theirs of [null, `${settings}# written while the install waited\n`]) {
          kept();
          rmSync(`${on.state}/verax.env`);
          on.before((step) => {
            if (step !== "ask for panel") return null;
            assert.match(readFileSync(`${on.state}/verax.env`, "utf8"), new RegExp(`VERAX_OPERATOR_PANEL_PORT=${other}\n|# written while`));
            if (theirs !== null) writeFileSync(`${on.state}/verax.env`, theirs);
            return { status: 1 };
          });
          on.wait(2_000);
          const none = await on.run("install", "--force", "--port", String(on.port), "--panel-port", String(other));
          on.wait(0);
          on.before();
          assert.equal(none.code, 1, none.err);
          assert.equal(existsSync(`${on.state}/verax.env`) ? readFileSync(`${on.state}/verax.env`, "utf8") : null, theirs, none.err);
          assert.equal(/verax\.env was changed while this install ran/.test(none.err), theirs !== null, none.err);
          writeFileSync(`${on.state}/verax.env`, settings);
          await again("no settings before, and no answer");
        }
        // What the owner wrote while the install ran is theirs: it is not put back over, and not written over.
        const EDITED = `${settings}# written while the install ran\n`;
        const meanwhile = async (at: (step: string) => boolean, answer: { status: number } | null) => {
          kept();
          let edited = false;
          on.before((step) => {
            if (!at(step)) return null;
            if (!edited) writeFileSync(`${on.state}/verax.env`, EDITED);
            edited = true;
            return answer;
          });
          on.wait(2_000);
          const ran = await on.run("install", "--force");
          on.wait(0);
          on.before();
          assert.ok(edited);
          assert.notEqual(ran.code, 0, ran.err);
          assert.match(ran.err, /verax\.env was changed while this install ran/);
          assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), EDITED);
          writeFileSync(`${on.state}/verax.env`, settings);
          await again("the settings were changed meanwhile");
        };
        await meanwhile((step) => step === "ask for panel", { status: 1 });
        await meanwhile((step) => step.startsWith("take "), null);
        await meanwhile((step) => /^renameSync .*\/agent\.token$/.test(step), null);
        const beside = () => readdirSync(on.state).filter((name) => name.startsWith("verax.env."));
        // Something still reads the file, so many times, when it is put back.
        const heldUp = async (times: number, onceSaved?: string): Promise<string> => {
          kept();
          let over = false;
          let met = 0;
          on.before((step) => {
            if (step === "ask for panel") over = true;
            if (over && /^renameSync .*\/verax\.env$/.test(step) && met < times) {
              met += 1;
              if (met === times && onceSaved !== undefined) writeFileSync(`${on.state}/verax.env`, onceSaved);
              return { status: 1, stderr: "EPERM" };
            }
            return step === "ask for panel" ? { status: 1 } : null;
          });
          on.wait(2_000);
          const ran = await on.run("install", "--force", "--panel-port", String(await freePort(on.port, on.panelPort)));
          on.wait(0);
          on.before();
          assert.equal(ran.code, 1, ran.err);
          assert.ok(met >= 3, "the way back was never held up");
          assert.deepEqual(beside(), []);
          return ran.err;
        };
        await heldUp(3);
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), settings);
        await again("the settings were still read");
        // And the one who had it open saves it before letting go.
        assert.match(await heldUp(3, EDITED), /verax\.env was changed while this install ran/);
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), EDITED);
        // Or never lets go.
        assert.match(await heldUp(Infinity), /the settings from before this install were not put back: EPERM/);
        // Saved in the moment between the look at them and the step that takes their place, or takes them away.
        for (const had of [true, false]) {
          kept();
          if (!had) rmSync(`${on.state}/verax.env`);
          const other = String(await freePort(on.port, on.panelPort));
          let back = false;
          let saved = false;
          on.before((step) => (step === "ask for panel" ? ((back = true), { status: 1 }) : null));
          const done = rightBefore([`${on.state}/verax.env`], () => back, () => writeFileSync(`${on.state}/verax.env`, EDITED));
          on.wait(2_000);
          const quick = await on.run("install", "--force", ...(had ? [] : ["--port", String(on.port)]), "--panel-port", other).finally(() => {
            saved = done();
            on.wait(0);
            on.before();
          });
          assert.equal(quick.code, 1, quick.err);
          assert.ok(saved, quick.err);
          assert.match(quick.err, /verax\.env was changed while this install ran/);
          assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), EDITED);
          assert.deepEqual(beside(), []);
        }
        // Settings that were not there when it began, and are now, are somebody's too.
        kept();
        rmSync(`${on.state}/verax.env`);
        on.before((step) => {
          if (/^renameSync .*\/jwks\.json$/.test(step)) writeFileSync(`${on.state}/verax.env`, EDITED);
          return null;
        });
        const came = await on.run("install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort));
        on.before();
        assert.notEqual(came.code, 0);
        assert.match(came.err, /verax\.env was changed while this install ran/);
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), EDITED);
        // They come while the new ones are put in their place, where the setup's own way back must not take them for its own.
        kept();
        rmSync(`${on.state}/verax.env`);
        on.before((step) => {
          if (!/^renameSync .*\/verax\.env$/.test(step)) return null;
          writeFileSync(`${on.state}/verax.env`, EDITED);
          return { status: 1, stderr: "EPERM" };
        });
        const late = await on.run("install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort));
        on.before();
        assert.notEqual(late.code, 0);
        assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), EDITED);
        // Saved by the one who held it, while the new settings waited to take its place; and saved as what no install reads.
        const LARGE = `${EDITED}#${"x".repeat(70_000)}`;
        for (const text of [EDITED, LARGE]) {
          kept();
          const key = readFileSync(`${on.state}/local-issuer/key.pem`, "utf8");
          let first = true;
          on.before((step) => {
            if (!first || !(text === LARGE ? step.startsWith("take ") : /^renameSync .*\/verax\.env$/.test(step))) return null;
            first = false;
            writeFileSync(`${on.state}/verax.env`, text);
            return text === LARGE ? null : { status: 1, stderr: "EPERM" };
          });
          const put = await on.run("install", "--force");
          on.before();
          assert.ok(!first);
          assert.notEqual(put.code, 0);
          assert.match(put.err, /verax\.env was changed while this install ran/);
          assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), text);
          // The keys are the ones that were there, before the new ones were written and after.
          assert.equal(readFileSync(`${on.state}/local-issuer/key.pem`, "utf8"), key);
          // Typed again at once, it goes through with settings that can be read, and names those that cannot.
          const again = await on.run("install", "--force");
          assert.equal(again.code === 0, text === EDITED, again.err);
          if (text === LARGE) assert.match(again.err, /verax\.env/);
          if (text === LARGE) assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), text);
        }
        // One that is only held for a moment is not changed.
        kept();
        const openSync = fs.openSync;
        let shut = 0;
        on.before((step) => {
          if (/^renameSync .*\/jwks\.json$/.test(step)) shut = 3;
          return null;
        });
        (fs as unknown as Record<string, unknown>).openSync = (...args: Parameters<typeof openSync>) => {
          if (String(args[0]).endsWith("verax.env") && shut-- > 0) throw Object.assign(new Error("EBUSY"), { code: "EBUSY" });
          return openSync(...args);
        };
        syncBuiltinESMExports();
        try {
          await on.ok("install", "--force");
        } finally {
          (fs as unknown as Record<string, unknown>).openSync = openSync;
          syncBuiltinESMExports();
          on.before();
        }
        assert.ok(shut <= 0);
      } finally {
        on.close();
      }
    });

    needsNode("a first install that failed at any step can be typed again", async (node) => {
      const on = await installed(platform, node, true);
      const install = ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)] as const;
      try {
        await on.ok("uninstall");
        const bare = on.copy();
        const steps: string[] = [];
        on.before((step) => (steps.push(step), null));
        await on.ok(...install);
        on.before();
        const stuck: string[] = [];
        on.wait(2_000);
        for (const [i, step] of steps.entries()) {
          bare();
          const same = on.found();
          let n = 0;
          // npm is asked three times about the signatures; a step that failed is one that went on failing.
          const audit = step.includes("audit signatures");
          on.before((one) => (n++ === i || (audit && one.includes("audit signatures")) ? { status: 1, stdout: "", stderr: "stopped\n" } : null));
          const failed = await on.run(...install);
          on.before();
          if (failed.code === 0) continue;
          same(`failed at ${step}: ${failed.err}`);
          // What this install wrote is nobody else's, and leaves with it.
          assert.doesNotMatch(failed.err, /It is kept as/);
          const again = await on.run(...install);
          if (again.code !== 0) stuck.push(`${step} -> ${again.err}`);
        }
        assert.deepEqual(stuck, []);
        // Nor is it somebody else's for being held for a moment.
        {
          bare();
          const openSync = fs.openSync;
          let shut = 0;
          on.before((step) => (step === "ask for panel" ? ((shut = 3), { status: 1 }) : null));
          (fs as unknown as Record<string, unknown>).openSync = (...args: Parameters<typeof openSync>) => {
            if (String(args[0]).endsWith("verax.env") && shut-- > 0) throw Object.assign(new Error("EBUSY"), { code: "EBUSY" });
            return openSync(...args);
          };
          syncBuiltinESMExports();
          try {
            const failed = await on.run(...install);
            assert.notEqual(failed.code, 0);
            assert.doesNotMatch(failed.err, /It is kept as/);
          } finally {
            (fs as unknown as Record<string, unknown>).openSync = openSync;
            syncBuiltinESMExports();
            on.before();
          }
          assert.ok(shut <= 0);
          assert.equal(existsSync(on.state), false);
        }
        // Settings that somebody else puts into the new state do not go with it.
        bare();
        await on.ok(...install);
        const same = readFileSync(`${on.state}/verax.env`, "utf8");
        // The same text is somebody's too, where this install had not written it yet.
        for (const [at, text] of [[/^renameSync .*\/jwks\.json$/, "# mine\n"], [/^ask for panel$/, "# mine\n"], [/^renameSync .*\/jwks\.json$/, same]] as const) {
          bare();
          on.before((step) => {
            if (!at.test(step)) return null;
            writeFileSync(`${on.state}/verax.env`, text);
            return step === "ask for panel" ? { status: 1 } : null;
          });
          const failed = await on.run(...install);
          on.before();
          assert.notEqual(failed.code, 0);
          assert.equal(existsSync(on.state), false);
          const [, aside] = /It is kept as (.+)/.exec(failed.err) ?? [];
          assert.ok(aside, failed.err);
          assert.equal(readFileSync(aside, "utf8"), text);
          await on.ok(...install);
        }
        // Nor what comes in the moment between the look at them and the step that takes them away.
        bare();
        let back = false;
        let saved = false;
        on.before((step) => (step === "ask for panel" ? ((back = true), { status: 1 }) : null));
        const done = rightBefore([`${on.state}/verax.env`, on.state], () => back, () => writeFileSync(`${on.state}/verax.env`, "# mine\n"));
        const failed = await on.run(...install).finally(() => {
          saved = done();
          on.before();
        });
        assert.notEqual(failed.code, 0);
        assert.ok(saved, failed.err);
        const [, aside] = /It is kept as (.+)/.exec(failed.err) ?? [];
        assert.ok(aside, failed.err);
        assert.equal(readFileSync(aside, "utf8"), "# mine\n");
        on.wait(0);
      } finally {
        on.close();
      }
    });

    needsNode("an installed service is answered and left as it is", async (node) => {
      const on = await installed(platform, node);
      const other = createServer();
      await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
      const held = (other.address() as AddressInfo).port;
      const env = readFileSync(`${on.state}/verax.env`, "utf8");
      const look = async (extra: string, ...flags: string[]): Promise<string> => {
        writeFileSync(`${on.state}/verax.env`, `${env}${extra}`);
        const was = on.digest();
        const steps: string[] = [];
        on.before((step) => (steps.push(step), null));
        const said = await on.run("install", ...flags);
        on.before();
        assert.deepEqual([said.code, on.digest() === was], [78, true], said.err);
        assert.deepEqual(steps.filter((step) => /useradd|userdel|groupdel|systemctl|launchctl|-create|-delete|chown|chmod|--prefix|^(take|place|writeFileSync|renameSync) /.test(step)), []);
        assert.match(said.err, /uninstall --keep-state\n.*install --force.*\n/);
        return said.err.split("To reinstall:")[0]!;
      };
      try {
        assert.doesNotMatch(await look(""), /port-busy|needs|refus.*verax\.env/);
        assert.match(await look("", "--port", String(held)), new RegExp(`\nport-busy:${held}\n`));
        assert.doesNotMatch(await look("", "--port", String(on.port)), /port-busy/);
        // A door of the old form is no reason to keep quiet about the port of the new one.
        assert.match(await look("VERAX_OPERATOR_DOOR=http://localhost\n", "--operator-door", `http://localhost:${held}`), new RegExp(`\nport-busy:${held}\n`));
        // The two ports of the service may change places.
        const door = `VERAX_OPERATOR_DOOR=https://approve.example\nVERAX_OPERATOR_BIND=127.0.0.1:${held}\n`;
        assert.match(await look(door, "--port", String(held)), new RegExp(`listens on ${held}, which --port has taken`));
        assert.doesNotMatch(await look(door, "--port", String(held), "--operator-door", `http://localhost:${on.port}`), /port-busy|has taken/);
        // The door listens on both loopbacks, and the port that the service has it has on one.
        const six = createServer();
        await new Promise<void>((resolve) => six.listen(on.port, "::1", resolve));
        const busy = await look(door, "--port", String(held), "--operator-door", `http://localhost:${on.port}`);
        await new Promise<void>((resolve) => six.close(() => resolve()));
        assert.match(busy, new RegExp(`\nport-busy:${on.port}\n`));
        // A door that listens on ::1 alone leaves 127.0.0.1 to others.
        const onSix = `VERAX_OPERATOR_DOOR=https://approve.example\nVERAX_OPERATOR_BIND=::1:${held}\n`;
        assert.match(await look(onSix, "--port", String(held), "--operator-door", "https://approve.example"), new RegExp(`\nport-busy:${held}\n`));
        // `localhost` is one address here, the one the service got from the system.
        const elsewhere = (await lookup("localhost")).family === 6;
        const byName = await look(`VERAX_OPERATOR_DOOR=https://approve.example\nVERAX_OPERATOR_BIND=localhost:${held}\n`, "--port", String(held), "--operator-door", "https://approve.example");
        assert.equal(new RegExp(`\nport-busy:${held}\n`).test(byName), elsewhere, byName);
        // Before 0.14.0 a door without VERAX_OPERATOR_BIND listened on 8788, whatever its origin said.
        const marker = readFileSync(on.marker, "utf8");
        // There was no panel either.
        for (const named of [`VERAX_OPERATOR_DOOR=http://localhost:${held}\n`, `VERAX_OPERATOR_PANEL_PORT=${held}\n`]) {
          assert.doesNotMatch(await look(named), /port-busy/);
          writeFileSync(on.marker, JSON.stringify({ ...JSON.parse(marker), version: "0.13.1" }));
          assert.match(await look(named), new RegExp(`\nport-busy:${held}\n`));
          writeFileSync(on.marker, marker);
        }
        assert.match(await look("VERAX_BIND=[::1]:8801\n"), /VERAX_BIND needs 127\.0\.0\.1/);
        assert.match(await look("VERAX_ISSUER=https://idp.example\nVERAX_JWKS_FILE=/etc/none/jwks.json\n"), /VERAX_JWKS_FILE/);
      } finally {
        await new Promise<void>((resolve) => other.close(() => resolve()));
        on.close();
      }
    });

    needsNode("what the uninstall would lose for good stops it before anything is gone", async (node) => {
      const on = await installed(platform, node);
      const refused = async (why: RegExp, ...flags: string[]): Promise<void> => {
        const was = on.digest();
        const steps: string[] = [];
        on.before((step) => (steps.push(step), null));
        const said = await on.run("uninstall", ...flags);
        on.before();
        assert.deepEqual([said.code, on.digest() === was], [78, true], said.err);
        assert.match(said.err, why);
        assert.deepEqual(steps.filter((step) => /userdel|groupdel|systemctl|launchctl|-delete|writeFileSync|renameSync/.test(step)), []);
      };
      try {
        const env = readFileSync(`${on.state}/verax.env`, "utf8");
        const root = platform === "darwin" ? on.code.replace(/(\/Library\/Verax)\/.*/, "$1") : on.code;
        const nested = `${on.code}/node_modules/of-the-administrator`;
        mkdirSync(nested, { recursive: true });
        await on.ok("uninstall", "--keep-state");
        await on.ok("install", "--force");
        mkdirSync(nested, { recursive: true });
        const said = async (command: string, ...flags: string[]) => {
          const { err } = await on.run(command, ...flags);
          return err.replaceAll("\\u005c", "/").replaceAll("\\", "/");
        };
        /** Both commands name it, and nothing is touched. */
        const named = async (why: RegExp): Promise<void> => {
          assert.match(await said("install"), why);
          const was = on.digest();
          assert.match(await said("uninstall", "--keep-state"), new RegExp(`${why.source}[^]*; nothing was removed`));
          assert.equal(on.digest(), was);
        };
        const foreign = (at: string): Promise<void> =>
          named(new RegExp(`refusing: .*/${at.split("/").at(-1)} is not of the install, or was changed after it, and an uninstall removes the whole directory\\. Move it`));
        for (const at of [`${root}/company-policy.json`, `${nested}/downstream.json`, `${on.code}/install.json.bak`]) {
          writeFileSync(at, "{}");
          await foreign(at);
          rmSync(at);
        }
        const list = `${on.code}/MANIFEST.sha256`;
        const listed = readFileSync(list, "utf8");
        const shipped = `${on.code}/${listed.split("\n")[0]!.slice(66)}`;
        const asShipped = readFileSync(shipped);
        // Rules of the administrator's own, written into a file that came with a package.
        writeFileSync(shipped, "{}");
        await foreign(shipped);
        writeFileSync(shipped, asShipped);
        for (const key of ["VERAX_POLICY_FILE", "VERAX_DOWNSTREAM"]) {
          writeFileSync(`${on.state}/verax.env`, `${env}${key}=${shipped}\n`);
          await named(new RegExp(`${key} names a file under .*, which an uninstall removes whole: copy it to another directory`));
        }
        // What the install would not read is said while the service still runs.
        for (const [text, why] of [[`${env}#${"x".repeat(70_000)}\n`, /verax\.env is larger than 64 KiB/], [`${env}PATH=/bin\n`, /env file refuses PATH/]] as const) {
          writeFileSync(`${on.state}/verax.env`, text);
          await named(why);
        }
        // An organisation's key set that is gone, empty, or in the place of the install's own.
        const keySet = `${on.home}/org-jwks.json`;
        const organisation = (at: string) => env.replace(/^VERAX_(ISSUER|JWKS_FILE)=.*\n/gm, "") + `VERAX_ISSUER=https://idp.example\nVERAX_JWKS_FILE=${at}\n`;
        writeFileSync(`${on.state}/verax.env`, organisation(keySet));
        await named(/VERAX_JWKS_FILE/);
        writeFileSync(keySet, "");
        await named(/VERAX_JWKS_FILE/);
        writeFileSync(`${on.state}/verax.env`, organisation(`${on.state}/local-issuer/jwks.json`));
        await named(/move the JWKS file/);
        // A sound one, and what a flag of the install replaces, do not stop the uninstall.
        writeFileSync(keySet, readFileSync(`${on.state}/local-issuer/jwks.json`));
        const running = on.copy();
        for (const text of [organisation(keySet), `${env}VERAX_BIND=0.0.0.0:80\n`, `${env}VERAX_BIND=127.0.0.1:8788\nVERAX_OPERATOR_DOOR=https://approve.example\nVERAX_OPERATOR_BIND=127.0.0.1:9000\nVERAX_OPERATOR_PANEL_PORT=8788\n`, `${env}VERAX_BIND=0.0.0.0:80\nVERAX_OPERATOR_PANEL_PORT=8788\n`, `${env}VERAX_OPERATOR_DOOR=http://localhost\n`, `${env}VERAX_OPERATOR_PANEL_PORT=8789\nVERAX_OPERATOR_DOOR=ftp://x\n`]) {
          writeFileSync(`${on.state}/verax.env`, text);
          await on.ok("uninstall", "--keep-state");
          running();
        }
        // The install writes its own keys' path anew. A line with another one does not stop the uninstall.
        writeFileSync(`${on.state}/verax.env`, env.replace(/^VERAX_JWKS_FILE=.*$/m, "VERAX_JWKS_FILE=//elsewhere/jwks.json"));
        const then = on.copy();
        await on.ok("uninstall", "--keep-state");
        await on.ok("install", "--force");
        then();
        writeFileSync(`${on.state}/verax.env`, env);
        fs.linkSync(`${on.state}/policy.json`, `${on.state}/policy.again.json`);
        await named(/has a second name \(a hard link\)/);
        rmSync(`${on.state}/policy.again.json`);
        // A list that is lost, or cut short by an older release, does not make npm's files the administrator's, nor theirs the install's.
        for (const cut of [null, "", listed.slice(0, 100), listed.slice(0, -1)]) {
          if (cut === null) rmSync(list);
          else writeFileSync(list, cut);
          writeFileSync(`${on.code}/company-policy.json`, "{}");
          await foreign(`${on.code}/company-policy.json`);
          rmSync(`${on.code}/company-policy.json`);
          const back = on.copy();
          await on.ok("uninstall", "--keep-state");
          back();
        }
        writeFileSync(list, listed);
        // A second run after one that stopped half way does not miss what is gone.
        rmSync(shipped);
        if (platform === "darwin") {
          // The code directory is gone, and what is beside it is removed with its parent.
          const both = on.copy();
          rmSync(on.code, { recursive: true });
          writeFileSync(`${root}/company-policy.json`, "{}");
          assert.match(await said("uninstall", "--keep-state"), /company-policy\.json is not of the install.*; nothing was removed/);
          assert.equal(existsSync(`${root}/company-policy.json`), true);
          both();
        }
        // What a kill leaves of the install's own writing is the install's own.
        writeFileSync(`${on.code}/MANIFEST.sha256.123.00ff00ff00ff00ff.tmp`, "");
        await on.ok("uninstall", "--keep-state");
        // The file was moved, and its new path was not written.
        for (const key of ["VERAX_POLICY_FILE", "VERAX_DOWNSTREAM"]) {
          writeFileSync(`${on.state}/verax.env`, `${env}${key}=${on.code}/company.json\n`);
          const said = await on.run("install", "--force");
          assert.deepEqual([said.code, said.err.includes(`${key} names a file that is not there`)], [78, true], said.err);
        }
        writeFileSync(`${on.state}/verax.env`, env);
        await on.ok("install", "--force");

        const lost = async (file: string, times: number, ...flags: string[]): Promise<void> => {
          const was = on.digest();
          const readable = unreadable(file, times);
          const said = await on.run("uninstall", ...flags).finally(readable);
          assert.deepEqual([said.code, on.digest() === was], [78, true], said.err);
          assert.match(said.err, /could not be read \(EIO: i\/o error\), and it says which account is Verax's own; nothing was removed/);
        };
        for (const times of [1, 99]) for (const flags of [["--keep-state"], []]) await lost(on.marker, times, ...flags);
        const back = on.copy();
        await on.ok("uninstall", "--keep-state");
        await lost(on.kept, 1);
        back();
        const readable = unreadable(`${on.code}/MANIFEST.sha256`, 1);
        const unlisted = await on.run("uninstall", "--keep-state").finally(readable);
        assert.deepEqual([unlisted.code, /MANIFEST\.sha256 could not be read; nothing was removed/.test(unlisted.err)], [78, true], unlisted.err);

        // A service manager that says nothing has not said that the service has stopped.
        for (const status of [null, 1]) {
          on.before((step) => (/systemctl disable|launchctl bootout/.test(step) ? { status, stdout: "", stderr: "" } : null));
          const said = await on.run("uninstall", "--keep-state");
          on.before();
          assert.deepEqual([said.code, existsSync(on.code)], [1, true], said.err);
        }
        await on.ok("uninstall", "--keep-state");
        await on.ok("install", "--force");
        on.upgraded("after the refusals");
      } finally {
        on.close();
      }
    });

    needsNode("an account with another id, and a directory of no account, are not taken", async (node) => {
      const on = await installed(platform, node);
      try {
        await on.ok("uninstall", "--keep-state");
        on.setAccount({ uid: "777" });
        const was = on.digest();
        const other = await on.run("install", "--force");
        assert.deepEqual([other.code, on.digest() === was], [78, true], other.err);
        assert.match(other.err, /was not created by verax install/);
        if (platform === "darwin") return;
        on.setAccount({ uid: "999" });
        on.setOwnerName("UNKNOWN");
        const nobody = await on.run("install", "--force");
        assert.deepEqual([nobody.code, on.digest() === was], [78, true], nobody.err);
        assert.match(nobody.err, /another account may have had its user number since/);
      } finally {
        on.close();
      }
    });

    needsNode("a full uninstall that stops half way still knows the account when it runs again", async (node) => {
      const on = await installed(platform, node);
      try {
        const whole = on.copy();
        const steps: string[] = [];
        on.before((step) => (steps.push(step), null));
        await on.ok("uninstall");
        for (const [i, step] of steps.entries()) {
          whole();
          let n = 0;
          on.before(() => (n++ === i ? { status: 1, stdout: "", stderr: "stopped\n" } : null));
          const stopped = await on.run("uninstall");
          on.before();
          assert.ok(n > i, `never came to ${step}`);
          assert.notEqual(stopped.code, 0, step);
          await on.ok("uninstall");
          on.gone(`failed at ${step}`);
        }
      } finally {
        on.close();
      }
    });

    needsNode("a full uninstall that stops half way still knows the account when it runs again, with the panel open", async (node) => {
      const on = await installed(platform, node, true);
      try {
        const whole = on.copy();
        const steps: string[] = [];
        on.before((step) => (steps.push(step), null));
        await on.ok("uninstall");
        for (const [i, step] of steps.entries()) {
          whole();
          let n = 0;
          on.before(() => (n++ === i ? { status: 1, stdout: "", stderr: "stopped\n" } : null));
          const stopped = await on.run("uninstall");
          on.before();
          assert.ok(n > i, `never came to ${step}`);
          assert.notEqual(stopped.code, 0, step);
          await on.ok("uninstall");
          on.gone(`failed at ${step}`);
        }
      } finally {
        on.close();
      }
    });
  });
}

describe("linux keep-state and leftovers", () => {
  it("uninstall --keep-state still runs when the marker, unit, or code directory is missing", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-linux-half-")));
    const posixRoot = root.replaceAll("\\", "/");
    try {
      mkdirSync(`${posixRoot}/var/lib/verax`, { recursive: true });
      writeFileSync(`${posixRoot}/var/lib/verax/verax.env`, "VERAX_INSTALLED=1\n");
      writeFileSync(
        `${posixRoot}/var/lib/verax-install.json`,
        `${JSON.stringify({ version: "0.14.0", codeDir: `${posixRoot}/opt/verax`, createdUser: true, createdGroup: true, accountUid: 999, accountGid: 999 })}\n`,
      );
      const seen: string[][] = [];
      const code = await runUninstall(["uninstall", "--keep-state"], {
        platform: "linux",
        env: linuxEnv,
        posixRoot,
        elevated: () => true,
        codeProbe: () => false,
        exec: (argv) => {
          seen.push([...argv]);
          const passwd = getentAnswer(argv, linuxEnv.VERAX_INVOKING_HOME);
          if (passwd) return passwd;
          const tool = systemToolName(argv[0] ?? "");
          if (tool === "id") return { status: 0, stdout: "uid=999(verax)\n", stderr: "" };
          if (tool === "getent" && argv[1] === "group") return { status: 0, stdout: "verax:x:999:\n", stderr: "" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write() {} }, stderr: { write() {} } },
      });
      assert.equal(code, 0);
      assert.equal(seen.some((argv) => systemToolName(argv[0] ?? "") === "userdel"), false);
      assert.equal(existsSync(`${posixRoot}/var/lib/verax/verax.env`), true);
      assert.equal(existsSync(`${posixRoot}/var/lib/verax-install.json`), true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("a kept state directory of a number or of another account is refused with the notes to read, on Linux and macOS", () => {
    const refusal = (plan: ReturnType<typeof planInstall>): string => {
      if (plan.ok) throw new Error("accepted a directory that is not ours");
      return plan.message;
    };
    const said = [
      ...["999", "somebody"].map((owner) =>
        refusal(planInstall("linux", linuxEnv, { ...linuxOpts, force: true, stateExists: true, linuxState: { exists: true, symlink: false, owner } })),
      ),
      refusal(planInstall("darwin", darwinEnv, { ...darwinOpts, force: true, stateExists: true, darwinState: { exists: true, symlink: false, ownerUid: 301 } })),
    ];
    for (const message of said) {
      assert.match(message, /another account may have had its user number since\. Read \S+#upgrading-an-installed-service before you change its owner/);
      assert.doesNotMatch(message, /chown/);
    }
    const ours = refusal(planInstall("darwin", darwinEnv, { ...darwinOpts, stateExists: true, darwinState: { exists: true, symlink: false, ownerUid: 0 } }));
    assert.match(ours, /was not created by verax install$/m);
  });

  it("an account whose uid no longer matches the marker is not ours", () => {
    const plan = planInstall("linux", linuxEnv, {
      ...linuxOpts,
      force: true,
      stateExists: true,
      linuxState: { exists: true, symlink: false, owner: "root" },
      linuxAccount: { exists: true, createdByUs: false, createdGroup: false },
    });
    if (plan.ok) throw new Error("accepted an account the marker does not own");
    assert.match(plan.message, /was not created by verax install/);
  });
});

describe("windows uninstall", { skip: process.platform !== "win32" }, () => {
  it("an account that cannot be looked at is no account that is gone, and a second run removes it", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-win-sid-")));
    try {
      const [files, data] = [join(root, "files"), join(root, "data")];
      mkdirSync(join(data, "Verax", "state"), { recursive: true });
      mkdirSync(files);
      writeFileSync(join(data, "Verax", "install.json"), JSON.stringify({ version: "0.14.0", codeDir: join(files, "Verax"), createdAccount: true, accountSid: "S-1-5-21-7" }));
      const noTask = { status: 1, stdout: "", stderr: "ERROR: The system cannot find the file specified.\n" };
      const run = async (account: ExecResult, sid: ExecResult, task: ExecResult = noTask, second = "missing\n"): Promise<{ code: number; deleted: boolean }> => {
        let deleted = false;
        const code = await runUninstall(["uninstall"], {
          platform: "win32",
          env: { ...winEnv, ProgramData: data, ProgramFiles: files, USERPROFILE: join(root, "home") },
          windowsMachineRoots: { programData: data, programFiles: files },
          elevated: () => true,
          codeProbe: () => false,
          exec: (argv) => {
            const tool = systemToolName(argv[0] ?? "");
            if (argv.includes("/delete")) deleted = true;
            if (tool === "net" && !argv.includes("/delete")) return account;
            if (tool === "schtasks") return task;
            if (tool === "whoami") return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
            if (tool === "powershell") return argv.join(" ").includes("Schedule.Service") ? { status: 0, stdout: second, stderr: "" } : sid;
            return { status: 0, stdout: "", stderr: "" };
          },
          io: { stdout: { write() {} }, stderr: { write() {} } },
        });
        return { code, deleted };
      };
      const there = { status: 0, stdout: "User name verax-svc\n", stderr: "" };
      const silent = { status: 1, stdout: "", stderr: "" };
      const ours = { status: 0, stdout: "S-1-5-21-7\n", stderr: "" };
      // The task may be running from this directory: a question that got no answer does not say it is gone.
      mkdirSync(join(files, "Verax"));
      for (const task of [silent, { ...silent, status: null }]) assert.deepEqual(await run(there, ours, task, "present\n"), { code: 1, deleted: false });
      assert.equal(existsSync(join(files, "Verax")), true);
      assert.deepEqual(await run(there, silent), { code: 1, deleted: false });
      assert.deepEqual(await run({ ...silent, status: null }, ours), { code: 1, deleted: false });
      assert.deepEqual(await run(silent, ours), { code: 1, deleted: false });
      assert.deepEqual(await run(there, ours), { code: 0, deleted: true });
    } finally {
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });
});

describe("marker reader", () => {
  it("a marker cut short, or without what every install writes, does not hide the kept one, nor take its place", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-marker-cut-")));
    const posixRoot = root.replaceAll("\\", "/");
    try {
      const kept = `${posixRoot}/var/lib/verax-install.json`;
      const sound = `${JSON.stringify({ version: "0.14.0", codeDir: `${posixRoot}/opt/verax`, createdUser: true, accountUid: 999 })}\n`;
      const seen: string[][] = [];
      const uninstall = async (primary: string, ...flags: string[]): Promise<number> => {
        mkdirSync(`${posixRoot}/opt/verax`, { recursive: true });
        writeFileSync(`${posixRoot}/opt/verax/install.json`, primary);
        return await runUninstall(["uninstall", ...flags], {
          platform: "linux",
          env: linuxEnv,
          posixRoot,
          elevated: () => true,
          codeProbe: () => false,
          exec: (argv) => {
            seen.push([...argv]);
            return getentAnswer(argv, linuxEnv.VERAX_INVOKING_HOME) ?? { status: 0, stdout: "", stderr: "" };
          },
          io: { stdout: { write() {} }, stderr: { write() {} } },
        });
      };
      mkdirSync(`${posixRoot}/var/lib`, { recursive: true });
      writeFileSync(kept, sound);
      const bare = JSON.stringify({ version: "0.14.0", codeDir: `${posixRoot}/opt/verax` });
      const poorer = JSON.stringify({ ...JSON.parse(bare), accountUid: 999, accountGid: 999 });
      for (const primary of ['{"version":"0.14.0","createdU', "{}", '{"version":"0.14.0"}', "[]", bare, poorer]) {
        assert.equal(await uninstall(primary, "--keep-state"), 0);
        assert.equal(readFileSync(kept, "utf8"), sound, primary);
      }
      assert.equal(await uninstall("{}"), 0);
      assert.equal(seen.some((argv) => systemToolName(argv[0] ?? "") === "userdel"), true);
      assert.equal(existsSync(kept), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("falls back to the relocated marker", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-marker-")));
    const posixRoot = root.replaceAll("\\", "/");
    try {
      mkdirSync(`${posixRoot}/var/lib`, { recursive: true });
      const kept = `${posixRoot}/var/lib/verax-install.json`;
      writeFileSync(
        kept,
        `${JSON.stringify({ version: "0.14.0", codeDir: `${posixRoot}/opt/verax`, createdUser: true, accountUid: 999, accountGid: 999 })}\n`,
      );
      const seen: string[][] = [];
      const code = await runUninstall(["uninstall"], {
        platform: "linux",
        env: linuxEnv,
        posixRoot,
        elevated: () => true,
        codeProbe: () => false,
        exec: (argv) => {
          seen.push([...argv]);
          const passwd = getentAnswer(argv, linuxEnv.VERAX_INVOKING_HOME);
          if (passwd) return passwd;
          if (systemToolName(argv[0] ?? "") === "id") return { status: 0, stdout: "uid=999(verax)\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "getent") return { status: 0, stdout: "verax:x:999:\n", stderr: "" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write() {} }, stderr: { write() {} } },
      });
      assert.equal(code, 0);
      assert.equal(seen.some((argv) => systemToolName(argv[0] ?? "") === "userdel"), true);
      assert.equal(existsSync(kept), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("ignores a symlink at the relocated marker", async (t) => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-marker-sym-")));
    const posixRoot = root.replaceAll("\\", "/");
    try {
      mkdirSync(`${posixRoot}/var/lib`, { recursive: true });
      const kept = `${posixRoot}/var/lib/verax-install.json`;
      const target = `${posixRoot}/var/lib/target.json`;
      writeFileSync(target, `${JSON.stringify({ version: "0.14.0", codeDir: "x", createdUser: true })}\n`);
      try {
        symlinkSync(target, kept);
      } catch (err) {
        t.skip(`symlink not created: ${(err as NodeJS.ErrnoException).code ?? err}`);
        return;
      }
      const seen2: string[][] = [];
      await runUninstall(["uninstall"], {
        platform: "linux",
        env: linuxEnv,
        posixRoot,
        elevated: () => true,
        codeProbe: () => false,
        exec: (argv) => {
          seen2.push([...argv]);
          if (systemToolName(argv[0] ?? "") === "id") return { status: 0, stdout: "uid=999(verax)\n", stderr: "" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write() {} }, stderr: { write() {} } },
      });
      assert.equal(seen2.some((argv) => systemToolName(argv[0] ?? "") === "userdel"), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

void chmodSync;
void dirname;

describe("what is given to the service account", () => {
  it("a write takes the place of a link and leaves alone what it led to", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-link-"));
    try {
      const theirs = join(dir, "theirs");
      for (const link of [linkSync, symlinkSync]) {
        writeFileSync(theirs, "theirs");
        const name = join(dir, link === linkSync ? "hard" : "symbolic");
        try {
          link(theirs, name);
        } catch (err) {
          // Windows lets only some accounts make a symbolic link.
          if (link === symlinkSync && (err as NodeJS.ErrnoException).code === "EPERM") continue;
          throw err;
        }
        writeFileAtomic(name, "ours");
        assert.deepEqual([readFileSync(name, "utf8"), readFileSync(theirs, "utf8"), lstatSync(name).isSymbolicLink()], ["ours", "theirs", false]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a write that fails leaves what was there and no temporary file", () => {
    const root = mkdtempSync(join(tmpdir(), "verax-atomic-"));
    try {
      mkdirSync(join(root, "target", "inside"), { recursive: true });
      assert.throws(() => writeFileAtomic(join(root, "target"), "x"));
      assert.deepEqual(readdirSync(root), ["target"]);
      const long = "ş".repeat(3_000_000);
      writeFileAtomic(join(root, "long"), long);
      assert.equal(readFileSync(join(root, "long"), "utf8"), long);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("names the first file with a second name, however deep, and no other", () => {
    const root = mkdtempSync(join(tmpdir(), "verax-second-"));
    try {
      const state = join(root, "state");
      mkdirSync(join(state, "keys", "old"), { recursive: true });
      writeFileSync(join(state, "decisions.jsonl"), "a\n");
      writeFileSync(join(state, "keys", "old", "k.pem"), "k\n");
      assert.equal(secondNameRefusal(state), null);
      assert.equal(secondNameRefusal(join(root, "gone")), null);
      const list = fs.readdirSync;
      (fs as unknown as Record<string, unknown>).readdirSync = () => [{ name: "delivered-meanwhile", isDirectory: () => false }];
      syncBuiltinESMExports();
      try {
        assert.equal(secondNameRefusal(state), null);
      } finally {
        Object.assign(fs, { readdirSync: list });
        syncBuiltinESMExports();
      }
      writeFileSync(join(root, "of-root"), "root's own\n");
      linkSync(join(root, "of-root"), join(state, "keys", "old", "planted"));
      assert.ok(secondNameRefusal(state)!.startsWith(`refusing: ${join(state, "keys", "old", "planted")} has a second name`));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("a file name cannot write a line of its own, nor turn one around", () => {
    for (const [name, shown] of [["a\nTo upgrade:", "a\\u000aTo upgrade:"], ["a\u202eb", "a\\u202eb"]] as const) {
      const dir = mkdtempSync(join(tmpdir(), "verax-line-"));
      try {
        try {
          writeFileSync(join(dir, name), "x");
        } catch (err) {
          // Windows takes no line end in a name.
          assert.equal(process.platform, "win32", String(err));
          continue;
        }
        linkSync(join(dir, name), `${dir}-other`);
        const said = secondNameRefusal(dir) ?? "";
        assert.ok(said.includes(`${shown} has a second name`) && !said.includes("\n"), JSON.stringify(said));
      } finally {
        rmSync(dir, { recursive: true, force: true });
        rmSync(`${dir}-other`, { force: true });
      }
    }
  });

  it("macOS refuses a parent that others can change, before any step", () => {
    const parent = (fact: object) => planInstall("darwin", darwinEnv, { ...darwinOpts, darwinParent: { exists: true, symlink: false, ownerUid: 0, mode: 0o40755, ...fact } });
    assert.equal(parent({}).ok, true);
    for (const fact of [{ ownerUid: 501 }, { mode: 0o40775 }, { mode: 0o40757 }, { symlink: true }]) {
      const plan = parent(fact);
      assert.ok(!plan.ok && /Application Support\/Verax is not a directory that only root can change/.test(plan.message), JSON.stringify(fact));
    }
  });

  it("the new local token is made for the audience the service checks", async () => {
    const plan = planInstall("linux", linuxEnv, { ...linuxOpts, audience: "https://verax.example", envText: "VERAX_INSTALLED=1\n" });
    const init = plan.ok ? plan.ops.find((op) => op.op === "init") : undefined;
    assert.equal((init as { audience?: string }).audience, "https://verax.example");
    const root = mkdtempSync(join(tmpdir(), "verax-aud-"));
    try {
      const said: string[] = [];
      const sink = { write: (line: string) => said.push(line) };
      const code = await runInitLocal(["--local", join(root, "state")], { stdout: sink, stderr: sink } as never, { audience: "https://verax.example", quiet: true });
      assert.equal(code, 0, said.join(""));
      const token = readFileSync(join(root, "state", "local-issuer", "agent.token"), "utf8").trim();
      assert.equal(JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")).aud, "https://verax.example");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
