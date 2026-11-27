import { strict as assert } from "node:assert";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { runCli } from "../packages/body/src/cli.ts";
import {
  ELEVATED_LOADER_ENV,
  elevatedPreloadRefusal,
  installTreeRoot,
  installedServiceModuleRefusal,
  linuxCodeTreeRefusal,
  parentModuleAclRefusal,
  planInstall,
  runInstall,
  systemToolName,
  windowsParentModuleLockPaths,
  type PlanOp,
} from "../packages/body/src/install.ts";

const adminSddl = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)";
const plantedSddl = "O:S-1-5-21-9G:S-1-5-21-9D:AI(A;OICIID;0x1301bf;;;S-1-5-21-9)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)";
const writableAdminSddl = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;BU)";

const winEnv = {
  ProgramFiles: "C:\\Program Files",
  ProgramData: "C:\\ProgramData",
  USERPROFILE: "C:\\Users\\operator",
  USERNAME: "operator",
  USERDOMAIN: "DESKTOP",
};

const winOpts = {
  port: 8801,
  days: 30,
  force: false,
  execPath: "C:\\Program Files\\nodejs\\node.exe",
  bodyVersion: "0.3.0",
  npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
  stateExists: false,
  userSid: "S-1-5-21-1001",
};

const linuxEnv = {
  SUDO_USER: "runner",
  SUDO_UID: "1000",
  SUDO_GID: "1000",
  VERAX_INVOKING_HOME: "/home/runner",
};

const linuxOpts = {
  port: 8801,
  days: 30,
  force: false,
  execPath: "/usr/bin/node",
  bodyVersion: "0.3.0",
  npmCli: "/usr/lib/node_modules/npm/bin/npm-cli.js",
  stateExists: false,
  ancestorStat: () => ({ uid: 0, mode: 0o755 }),
};

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = addr && typeof addr !== "string" ? addr.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function argvs(ops: PlanOp[]): string[][] {
  return ops.filter((op): op is Extract<PlanOp, { op: "argv" }> => op.op === "argv").map((op) => op.argv);
}

/** The shape the existing install mock uses for a service directory read-back. */
function serviceAcl(dir: string): string {
  const base = dir.replace(/[\\/]+$/, "");
  const codeFile = /[/\\]node_modules[/\\]@verax-ai[/\\]body[/\\]/i.test(base);
  const code = codeFile || /[/\\]Verax$/i.test(base);
  const state = /[/\\]state([/\\]|$)/i.test(base) || /install\.json$/i.test(base);
  if (!code && !state) return adminSddl;
  const rights = code ? "0x1200a9" : "FA";
  const flags = codeFile || /install\.json$/i.test(base) ? "ID" : "OICI";
  return `O:BAG:SYD:PAI(A;${flags};${rights};;;S-1-5-21-1)(A;${flags};FA;;;BA)(A;${flags};FA;;;SY)`;
}

function outsideParent(dir: string): boolean {
  const base = dir.replace(/[\\/]+$/, "");
  return /[/\\]node_modules$/i.test(base) && !/[/\\]Verax[/\\]node_modules$/i.test(base);
}

describe("parent module directories", () => {
  it("names the two directories Node searches above Program Files\\Verax", () => {
    assert.deepEqual(windowsParentModuleLockPaths("C:\\Program Files\\Verax"), [
      "C:\\Program Files\\node_modules",
      "C:\\node_modules",
    ]);
  });

  it("refuses a standard-user owner, a writable administrator directory, and an unreadable ACL", () => {
    const planted = parentModuleAclRefusal("C:\\node_modules", plantedSddl);
    assert.match(planted ?? "", /parent module directory C:\\node_modules is outside the install tree and is not administrator-owned/);
    const writable = parentModuleAclRefusal("C:\\node_modules", writableAdminSddl);
    assert.match(writable ?? "", /can be changed by a non-administrator/);
    assert.match(parentModuleAclRefusal("C:\\node_modules", null) ?? "", /its ACL could not be read/);
    assert.equal(parentModuleAclRefusal("C:\\node_modules", adminSddl), null);
  });

  it("does not read an ACL when the process is not the installed service or the directory is absent", () => {
    let reads = 0;
    const sddl = (): { status: number; text: string } => {
      reads += 1;
      return { status: 0, text: plantedSddl };
    };
    assert.equal(installTreeRoot("C:\\work\\verax\\packages\\body\\src\\cli.ts"), null);
    assert.equal(installedServiceModuleRefusal("C:\\work\\verax\\packages\\body\\src\\cli.ts", "win32", { sddl }), null);
    const entry = "C:\\Program Files\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js";
    assert.equal(installedServiceModuleRefusal(entry, "win32", { exists: () => false, sddl }), null);
    assert.equal(installedServiceModuleRefusal(entry, "linux", { exists: () => true, sddl }), null);
    assert.equal(reads, 0);
  });

  it("refuses service start when a parent node_modules is not administrator-owned", () => {
    const entry = "C:\\Program Files\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js";
    const reason = installedServiceModuleRefusal(entry, "win32", {
      exists: (dir) => dir.toLowerCase() === "c:\\node_modules",
      sddl: () => ({ status: 0, text: plantedSddl }),
    });
    assert.match(reason ?? "", /parent module directory C:\\node_modules is outside the install tree and is not administrator-owned/);
    assert.match(reason ?? "", /the service will not start/);
    const held = installedServiceModuleRefusal(entry, "win32", {
      exists: () => true,
      sddl: () => ({ status: 0, text: adminSddl }),
    });
    assert.equal(held, null);
  });

  it("serve and the default command return 78 before the server listens", async () => {
    const reason = "refusing: parent module directory C:\\node_modules is outside the install tree and is not administrator-owned; the service will not start";
    for (const argv of [["serve"], []] as const) {
      const err: string[] = [];
      const code = await runCli([...argv], {
        elevated: () => false,
        serviceParentModules: () => reason,
        stderr: { write: (line: string) => err.push(line) },
        stdout: { write: () => undefined },
      });
      assert.equal(code, 78, argv.join(" ") || "(default)");
      assert.match(err.join(""), /is not administrator-owned/);
      assert.match(err.join(""), /the service will not start/);
    }
  });

  it("puts the lock on the plan only when install names missing parent directories, and before npm", () => {
    const plain = planInstall("win32", winEnv, winOpts);
    if (!plain.ok) throw new Error(plain.message);
    assert.equal(plain.ops.some((op) => op.op === "lock-parent-modules"), false);
    const locked = planInstall("win32", winEnv, { ...winOpts, parentModuleLocks: ["C:\\node_modules"] });
    if (!locked.ok) throw new Error(locked.message);
    const at = locked.ops.findIndex((op) => op.op === "lock-parent-modules");
    const step = locked.ops[at];
    if (!step || step.op !== "lock-parent-modules") throw new Error("missing lock");
    assert.deepEqual(step.paths, ["C:\\node_modules"]);
    const npmAt = locked.ops.findIndex((op) => op.op === "argv" && op.argv.includes("install") && op.argv.includes("--prefix"));
    assert.ok(at >= 0 && at < npmAt, `${at} then ${npmAt}`);
  });

  it("install reads the new directory back and refuses a standard-user owner", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-parent-mod-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const calls: string[][] = [];
    const err: string[] = [];
    try {
      const code = await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        exec: (argv, stdin) => {
          calls.push([...argv]);
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const out: Record<string, string> = {};
            for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
          if (blob.includes(".Sddl")) {
            const matched = blob.match(/LiteralPath '([^']*)'/);
            const target = (matched?.[1] ?? "").replace(/''/g, "'");
            return { status: 0, stdout: `${outsideParent(target) ? plantedSddl : serviceAcl(target)}\n`, stderr: "" };
          }
          if (systemToolName(argv[0] ?? "") === "net") return { status: 2, stdout: "", stderr: "not found\n" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (blob.includes("CreateDirectory")) return { status: 0, stdout: "", stderr: "" };
          return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      const text = err.join("");
      assert.notEqual(code, 0, text);
      assert.match(text, /parent module directory .+ is outside the install tree and is not administrator-owned/);
      assert.ok(calls.some((argv) => argv.join("\n").includes("CreateDirectory")), "create script did not run");
      assert.ok(
        calls.some((argv) => systemToolName(argv[0] ?? "") === "icacls" && argv.some((arg) => arg.includes(":(OI)(CI)RX"))),
        "service was not granted read-execute",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("a pre-registered Verax Body task", () => {
  async function installWith(taskStdout: string, marker: boolean): Promise<string> {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-task-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    try {
      if (marker) {
        const codeDir = join(programFiles, "Verax");
        mkdirSync(join(programData, "Verax"), { recursive: true });
        mkdirSync(codeDir, { recursive: true });
        writeFileSync(join(programData, "Verax", "install.json"), `${JSON.stringify({ version: "0.3.0", codeDir })}\n`);
      }
      await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        exec: (argv, stdin) => {
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const out: Record<string, string> = {};
            for (const file of JSON.parse(stdin) as string[]) out[file] = adminSddl;
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: taskStdout, stderr: "" };
          if (systemToolName(argv[0] ?? "") === "net") return { status: 2, stdout: "", stderr: "not found\n" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      return err.join("");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  it("refuses when the task exists and verax did not write the marker", async () => {
    const text = await installWith("present\n", false);
    assert.match(text, /refusing: scheduled task Verax Body already exists and was not created by verax install/);
  });

  it("refuses when the task query fails", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-task-blind-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    try {
      const code = await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        exec: (argv, stdin) => {
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const out: Record<string, string> = {};
            for (const file of JSON.parse(stdin) as string[]) out[file] = adminSddl;
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 1, stdout: "", stderr: "access denied\n" };
          return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      assert.equal(code, 78);
      assert.match(err.join(""), /scheduled task Verax Body could not be read/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("with the marker, a present task and a missing task stop at the same pre-existing install", async () => {
    const present = await installWith("present\n", true);
    const missing = await installWith("missing\n", true);
    assert.equal(present.includes("scheduled task Verax Body already exists"), false, present);
    assert.equal(missing.includes("scheduled task Verax Body already exists"), false, missing);
    assert.match(present, /already exists\. To upgrade, run verax uninstall --keep-state first/);
    assert.match(missing, /already exists\. To upgrade, run verax uninstall --keep-state first/);
  });
});

describe("Linux code tree ownership", () => {
  it("plans chown -R root:root and chmod -R go-w after npm and before the manifest", () => {
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const npmAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("install") && op.argv.includes("--prefix"));
    const chownAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("-R") && op.argv.includes("root:root") && op.argv.includes(plan.codeDir));
    const chmodAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("-R") && op.argv.includes("go-w") && op.argv.includes(plan.codeDir));
    const manifestAt = plan.ops.findIndex((op) => op.op === "manifest");
    assert.ok(npmAt >= 0 && chownAt > npmAt && chmodAt === chownAt + 1 && manifestAt > chmodAt);
    const chown = plan.ops[chownAt];
    const mode = plan.ops[chmodAt];
    if (!chown || chown.op !== "argv" || !mode || mode.op !== "argv") throw new Error("missing ownership steps");
    assert.equal(systemToolName(chown.argv[0] ?? ""), "chown");
    assert.equal(systemToolName(mode.argv[0] ?? ""), "chmod");
    assert.equal(chown.argv.includes("root:wheel"), false);
    assert.equal(argvs(plan.ops).some((argv) => argv.includes("root:wheel")), false);
  });

  it("accepts root mode 0755 and refuses another owner or a group-writable mode", () => {
    assert.equal(linuxCodeTreeRefusal("/opt/verax", "root|755|/opt/verax\n"), null);
    assert.match(linuxCodeTreeRefusal("/opt/verax", "runner|755|/opt/verax") ?? "", /not owned by root or is group- or other-writable/);
    assert.match(linuxCodeTreeRefusal("/opt/verax", "root|777|/opt/verax") ?? "", /not owned by root or is group- or other-writable/);
    assert.match(linuxCodeTreeRefusal("/opt/verax", "") ?? "", /not owned by root or is group- or other-writable/);
  });
});

describe("elevated loader environment", () => {
  it("refuses the loader list and keeps the NODE_OPTIONS and NODE_PATH sentences", () => {
    assert.deepEqual([...ELEVATED_LOADER_ENV], [
      "NODE_OPTIONS",
      "NODE_PATH",
      "NODE_REPL_EXTERNAL_MODULE",
      "LD_PRELOAD",
      "LD_LIBRARY_PATH",
      "LD_AUDIT",
      "DYLD_INSERT_LIBRARIES",
      "DYLD_LIBRARY_PATH",
    ]);
    assert.match(elevatedPreloadRefusal({ NODE_OPTIONS: "--require /tmp/p.js" }, []) ?? "", /NODE_OPTIONS or a preload flag is set/);
    assert.match(elevatedPreloadRefusal({}, ["--require", "/tmp/p.js"]) ?? "", /preload flag/);
    assert.match(elevatedPreloadRefusal({ NODE_PATH: "/tmp/mods" }, []) ?? "", /NODE_PATH is set/);
    assert.equal(elevatedPreloadRefusal({ NODE_PATH: "  " }, []), null);
    assert.equal(elevatedPreloadRefusal({ node_path: "  " }, []), null);
    for (const name of ["NODE_REPL_EXTERNAL_MODULE", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH"]) {
      const reason = elevatedPreloadRefusal({ [name.toLowerCase()]: "/tmp/agent" }, []);
      assert.match(reason ?? "", new RegExp(`refusing: ${name} is set; an elevated verax does not take loaders from the caller's environment`));
    }
    assert.equal(elevatedPreloadRefusal({}, []), null);
  });

  it("refuses NODE_OPTIONS and LD_PRELOAD on elevated install before a tool runs", async () => {
    for (const env of [{ NODE_OPTIONS: "--require C:\\agent\\preload.js" }, { LD_PRELOAD: "/tmp/agent.so" }]) {
      const err: string[] = [];
      let ran = false;
      const code = await runInstall(["install", "--port", "8801"], {
        platform: "linux",
        env: { ...linuxEnv, ...env },
        elevated: () => true,
        codeProbe: () => false,
        layout: linuxOpts,
        exec: () => {
          ran = true;
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      assert.equal(code, 78, err.join(""));
      assert.equal(ran, false);
      const text = err.join("");
      if ("NODE_OPTIONS" in env) assert.match(text, /NODE_OPTIONS or a preload flag is set/);
      else assert.match(text, /LD_PRELOAD is set/);
    }
  });
});
