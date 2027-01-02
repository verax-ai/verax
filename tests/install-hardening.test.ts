import { strict as assert } from "node:assert";
import childProcess, { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { runCli } from "../packages/body/src/cli.ts";
import {
  ELEVATED_LOADER_ENV,
  codeDirFor,
  defaultExec,
  elevatedPreloadRefusal,
  installTreeRoot,
  installedServiceModuleRefusal,
  linuxCodeTreeRefusal,
  parentModuleAclRefusal,
  planInstall,
  powerShellScript,
  runUninstall,
  systemToolEnv,
  systemToolName,
  windowsParentModuleLockPaths,
  windowsPowerShellScripts,
  type PlanOp,
  type ToolExec,
} from "../packages/body/src/install.ts";
import { hookedUninstall } from "./install-windows.ts";
import { stageRegistryInstall } from "./install-machine.ts";
import { runInstall } from "./run-install.ts";
import { taskScheduler } from "./service-state.ts";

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
      reparse: () => false,
      empty: () => true,
    });
    assert.equal(held, null);
  });

  it("refuses the same parent ACL when the installed service uses custom machine roots", () => {
    const parent = "D:\\Apps\\node_modules";
    const reads: string[] = [];
    const reason = installedServiceModuleRefusal("D:\\Apps\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js", "win32", {
      exec: (argv) => {
        const value = argv.includes("/v") ? argv[argv.indexOf("/v") + 1] ?? "" : "";
        const data = value === "ProgramFilesDir" ? "D:\\Apps" : value === "ProgramData" ? "E:\\ServiceData" : "C:\\Windows";
        return { status: 0, stdout: `    ${value}    REG_SZ    ${data}\n`, stderr: "" };
      },
      exists: (dir) => dir === parent,
      sddl: (dir) => {
        reads.push(dir);
        return { status: 0, text: plantedSddl };
      },
    });
    assert.deepEqual(reads, [parent]);
    assert.equal(reason, `${parentModuleAclRefusal(parent, plantedSddl)}; the service will not start`);
  });

  it("refuses a custom install root when the machine roots cannot be read", () => {
    const entry = "D:\\Apps\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js";
    const cases: { name: string; stdout: string; stderr: string; status: number; pattern: RegExp }[] = [
      {
        name: "query error",
        status: 1,
        stdout: "",
        stderr: "registry failed\n",
        pattern: /ProgramData and ProgramFiles could not be read/,
      },
      {
        name: "empty output",
        status: 0,
        stdout: "\n",
        stderr: "",
        pattern: /ProgramFilesDir is empty/,
      },
      {
        name: "ProgramData missing",
        status: 0,
        stdout: "ProgramFilesDir=D:\\Apps\nSystemDrive=C:\n",
        stderr: "",
        pattern: /ProgramData is empty/,
      },
    ];
    for (const item of cases) {
      let reads = 0;
      const reason = installedServiceModuleRefusal(entry, "win32", {
        userName: () => {
          throw new Error("userinfo-unavailable");
        },
        exec: (argv) => {
          if (systemToolName(argv[0] ?? "") === "whoami") {
            return { status: 0, stdout: "desktop\\verax-svc\n", stderr: "" };
          }
          if (item.name === "ProgramData missing") {
            const value = argv.includes("/v") ? argv[argv.indexOf("/v") + 1] ?? "" : "";
            if (value === "ProgramFilesDir") {
              return { status: 0, stdout: "    ProgramFilesDir    REG_SZ    D:\\Apps\n", stderr: "" };
            }
            return { status: 0, stdout: "\n", stderr: "" };
          }
          return { status: item.status, stdout: item.stdout, stderr: item.stderr };
        },
        exists: () => true,
        sddl: () => {
          reads += 1;
          return { status: 0, text: plantedSddl };
        },
      });
      assert.equal(reads, 0, item.name);
      assert.match(reason ?? "", item.pattern, item.name);
      assert.match(reason ?? "", /the service will not start/, item.name);
    }
  });

  it("refuses when exec fails for every command, except the two developer layouts with no account name", () => {
    const custom = "D:\\Apps\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js";
    const layouts = [
      "C:\\Users\\op\\AppData\\Roaming\\npm\\node_modules\\@verax-ai\\body\\dist\\cli.js",
      "C:\\Users\\op\\proj\\node_modules\\@verax-ai\\body\\dist\\cli.js",
    ];
    const failures: { name: string; exec: ToolExec }[] = [
      {
        name: "throws",
        exec: () => {
          throw new Error("spawn EPERM");
        },
      },
      { name: "status null", exec: () => ({ status: null, stdout: "", stderr: "" }) },
      { name: "status 78", exec: () => ({ status: 78, stdout: "", stderr: "" }) },
      { name: "status 1", exec: () => ({ status: 1, stdout: "", stderr: "" }) },
      { name: "status 0 empty", exec: () => ({ status: 0, stdout: "", stderr: "" }) },
    ];
    for (const failure of failures) {
      let reads = 0;
      const sddl = (): { status: number; text: string } => {
        reads += 1;
        return { status: 0, text: plantedSddl };
      };
      const service = installedServiceModuleRefusal(custom, "win32", {
        exec: failure.exec,
        userName: () => "verax-svc",
        exists: () => true,
        sddl,
      });
      assert.equal(reads, 0, `service ${failure.name}`);
      assert.match(service ?? "", /the service will not start/, `service ${failure.name}`);
      const unknown = installedServiceModuleRefusal(custom, "win32", {
        exec: failure.exec,
        userName: () => {
          throw new Error("userinfo-unavailable");
        },
        exists: () => true,
        sddl,
      });
      assert.equal(reads, 0, `unknown ${failure.name}`);
      assert.match(unknown ?? "", /the service will not start/, `unknown ${failure.name}`);
      for (const layout of layouts) {
        const started = installedServiceModuleRefusal(layout, "win32", {
          exec: failure.exec,
          userName: () => {
            throw new Error("userinfo-unavailable");
          },
          exists: () => true,
          sddl,
        });
        assert.equal(reads, 0, `${layout} ${failure.name}`);
        assert.equal(started, null, `${layout} ${failure.name}`);
      }
    }
  });

  it("does not refuse a user-level or project install when the machine root query fails", () => {
    const entries = [
      "C:\\Users\\op\\AppData\\Roaming\\npm\\node_modules\\@verax-ai\\body\\dist\\cli.js",
      "C:\\Users\\op\\proj\\node_modules\\@verax-ai\\body\\dist\\cli.js",
    ];
    for (const entry of entries) {
      let reads = 0;
      const reason = installedServiceModuleRefusal(entry, "win32", {
        userName: () => "operator",
        exec: () => ({ status: 1, stdout: "", stderr: "registry failed\n" }),
        exists: () => true,
        sddl: () => {
          reads += 1;
          return { status: 0, text: plantedSddl };
        },
      });
      assert.equal(reads, 0, entry);
      assert.equal(reason, null, entry);
    }
    let reads = 0;
    const operator = installedServiceModuleRefusal("D:\\Apps\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js", "win32", {
      userName: () => "operator",
      exec: (argv) => {
        if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "desktop\\operator\n", stderr: "" };
        return { status: 1, stdout: "", stderr: "registry failed\n" };
      },
      exists: () => true,
      sddl: () => {
        reads += 1;
        return { status: 0, text: plantedSddl };
      },
    });
    assert.equal(reads, 0);
    assert.equal(operator, null);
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
            const planted = outsideParent(target) && !existsSync(target);
            return { status: 0, stdout: `${planted ? plantedSddl : serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (blob.includes("CreateDirectory")) {
            const created = windowsParentModuleLockPaths(join(programFiles, "Verax"))
              .filter((dir) => !existsSync(dir))
              .map((dir) => `VERAX_PARENT_MODULE_CREATED:${dir}`);
            return { status: 0, stdout: created.join("\n"), stderr: "" };
          }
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
    assert.match(text, /refusing: scheduled task Verax Body is there already\. If it is from an earlier Verax, run verax uninstall --keep-state/);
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

  it("with the marker, a present task and a missing task stop at the same pre-existing install", { skip: process.platform !== "win32" }, async () => {
    const present = await installWith("present\n", true);
    const missing = await installWith("missing\n", true);
    assert.equal(present.includes("scheduled task Verax Body already exists"), false, present);
    assert.equal(missing.includes("scheduled task Verax Body already exists"), false, missing);
    assert.match(present, /already exists\. To upgrade, run verax uninstall --keep-state first/);
    assert.match(missing, /already exists\. To upgrade, run verax uninstall --keep-state first/);
  });
});

describe("Linux code tree ownership", () => {
  it("plans chown -R root:root and chmod -R u=rwX,go=rX after npm and before the manifest", () => {
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const npmAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("install") && op.argv.includes("--prefix"));
    const chownAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("-R") && op.argv.includes("root:root") && op.argv.includes(plan.codeDir));
    const chmodAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("-R") && op.argv.includes("u=rwX,go=rX") && op.argv.includes(plan.codeDir));
    const findAt = plan.ops.findIndex((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "find" && op.argv.includes("/022"));
    const manifestAt = plan.ops.findIndex((op) => op.op === "manifest");
    assert.ok(npmAt >= 0 && chownAt > npmAt && chmodAt === chownAt + 1 && findAt === chmodAt + 1 && manifestAt > findAt);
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
      "OPENSSL_CONF",
      "OPENSSL_MODULES",
      "OPENSSL_ENGINES",
      "NODE_COMPILE_CACHE",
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

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const inheritOnlyWriteSddl = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;OICIIO;WD;;;BU)";
const inheritOnlyReadSddl = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;OICIIO;0x1200a9;;;BU)";
const newLoaderNames = ["OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "NODE_COMPILE_CACHE"] as const;

describe("install hardening c2", () => {
  const serviceEntry = () => `${codeDirFor("win32")}\\node_modules\\@verax-ai\\body\\dist\\cli.js`;

  it("grants the new service SID on a parent node_modules left by an earlier install", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-grant-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const grants: string[] = [];
    try {
      await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        moduleDirExists: () => true,
        exec: (argv, stdin) => {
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
            return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "icacls" && argv.some((arg) => arg.includes(":(OI)(CI)RX"))) {
            grants.push(argv.join(" "));
          }
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (argv.includes("--omit=dev")) return { status: 1, stdout: "", stderr: "npm failed\n" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: () => undefined } },
      });
      assert.ok(
        grants.some((line) => /\\node_modules /i.test(line) && !/\\Verax\\node_modules /i.test(line) && line.includes("*S-1-5-21-1:(OI)(CI)RX")),
        grants.join("\n"),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rollback removes a parent node_modules this install created", { skip: process.platform !== "win32" }, async () => {
    let account = false;
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-roll-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const parent = join(programFiles, "node_modules");
    try {
      const code = await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        moduleDirExists: (dir) => dir.toLowerCase() === parent.toLowerCase(),
        exec: (argv, stdin) => {
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const out: Record<string, string> = {};
            for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
          if (blob.includes("CreateDirectory")) {
            mkdirSync(parent);
            return { status: 0, stdout: `VERAX_PARENT_MODULE_CREATED:${parent}\n`, stderr: "" };
          }
          if (blob.includes(".Sddl")) {
            const matched = blob.match(/LiteralPath '([^']*)'/);
            const target = (matched?.[1] ?? "").replace(/''/g, "'");
            return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("New-LocalUser")) account = true;
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: account ? "S-1-5-21-1\n" : "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "net") {
            const deleted = account && argv.includes("/delete");
            if (deleted) account = false;
            return deleted ? { status: 0, stdout: "", stderr: "" } : { status: 2, stdout: "", stderr: "not found\n" };
          }
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (argv.includes("--omit=dev")) return { status: 1, stdout: "", stderr: "npm failed\n" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: () => undefined } },
      });
      assert.notEqual(code, 0);
      assert.equal(existsAfter(parent), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("full uninstall removes an empty parent Verax created and drops the grant when it is not empty", { skip: process.platform !== "win32" }, async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-uninst-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const emptyParent = join(programFiles, "node_modules");
    const filledParent = join(root, "node_modules");
    const planted = join(filledParent, "planted.js");
    const removed: string[] = [];
    mkdirSync(join(programData, "Verax"), { recursive: true });
    mkdirSync(emptyParent, { recursive: true });
    mkdirSync(filledParent, { recursive: true });
    writeFileSync(planted, "x");
    writeFileSync(
      join(programData, "Verax", "install.json"),
      `${JSON.stringify({ version: "0.3.0", codeDir: join(programFiles, "Verax"), parentModuleDirs: [emptyParent, filledParent], accountSid: "S-1-5-21-9" })}\n`,
    );
    try {
      const code = await hookedUninstall(["uninstall"], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        exec: (argv) => {
          if (systemToolName(argv[0] ?? "") === "icacls" && argv.includes("/remove:g")) {
            removed.push(argv.join(" "));
            return { status: 0, stdout: "", stderr: "" };
          }
          if (systemToolName(argv[0] ?? "") === "schtasks") return { status: 1, stdout: "", stderr: "" };
          if (argv.some((arg) => arg.includes("Schedule.Service"))) return { status: 0, stdout: "missing\n", stderr: "" };
          return { status: 1, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: () => undefined } },
      });
      assert.equal(code, 0);
      assert.equal(existsAfter(emptyParent), false);
      assert.equal(existsAfter(planted), true);
      assert.ok(removed.some((line) => line.toLowerCase().includes(filledParent.toLowerCase()) && line.includes("*S-1-5-21-9")), removed.join("\n"));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("refuses an inheritable write ACE, including inherit-only, and a parent that is a reparse point or not empty", () => {
    assert.match(parentModuleAclRefusal("C:\\node_modules", inheritOnlyWriteSddl) ?? "", /can be changed by a non-administrator/);
    assert.equal(parentModuleAclRefusal("C:\\node_modules", inheritOnlyReadSddl), null);
    const entry = serviceEntry();
    const reparse = installedServiceModuleRefusal(entry, "win32", {
      exists: () => true,
      sddl: () => ({ status: 0, text: adminSddl }),
      reparse: () => true,
      empty: () => true,
    });
    assert.match(reparse ?? "", /is a reparse point/);
    assert.match(reparse ?? "", /the service will not start/);
    const filled = installedServiceModuleRefusal(entry, "win32", {
      exists: () => true,
      sddl: () => ({ status: 0, text: adminSddl }),
      reparse: () => false,
      empty: () => false,
    });
    assert.match(filled ?? "", /is not empty/);
    const script = windowsPowerShellScripts().find((item) => item.id === "parent-module-lock")?.script ?? "";
    assert.match(script, /SetAccessRuleProtection/);
    assert.match(script, /DirectorySecurity/);
  });

  it("refuses install when a parent is a junction or not empty after it is locked", async () => {
    for (const failure of ["is a reparse point", "is not empty"] as const) {
      const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-race-")));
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
          moduleDirExists: () => false,
          exec: (argv, stdin) => {
            const blob = argv.join("\n");
            if (stdin && stdin.startsWith("[")) {
              const out: Record<string, string> = {};
              for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
              return { status: 0, stdout: JSON.stringify(out), stderr: "" };
            }
            if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
            if (blob.includes("FileAttributes") && blob.includes("ReparsePoint")) {
              return { status: 1, stdout: "", stderr: `refusing: parent module directory C:\\node_modules is outside the install tree and ${failure}\n` };
            }
            if (blob.includes(".Sddl")) {
              const matched = blob.match(/LiteralPath '([^']*)'/);
              const target = (matched?.[1] ?? "").replace(/''/g, "'");
              return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
            }
            if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
            if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
            if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
            if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
            if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
            if (argv.includes("--omit=dev")) return { status: 1, stdout: "", stderr: "npm failed\n" };
            return { status: 0, stdout: "", stderr: "" };
          },
          io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
        });
        assert.equal(code, 78, err.join(""));
        assert.match(err.join(""), new RegExp(failure));
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  it("does not check a user-level entry, and does check a mixed-separator path under the installed code directory", () => {
    const userEntry = "C:\\Users\\operator\\AppData\\Roaming\\npm\\node_modules\\@verax-ai\\body\\dist\\cli.js";
    const user = installedServiceModuleRefusal(userEntry, "win32", {
      exists: () => true,
      sddl: () => ({ status: 0, text: plantedSddl }),
      serviceCodeDirs: [codeDirFor("win32")],
    });
    assert.equal(user, null);
    const code = codeDirFor("win32");
    const mixed = `${code}\\node_modules/@verax-ai/body\\dist/cli.js`;
    assert.equal(installTreeRoot(mixed), null);
    const checked = installedServiceModuleRefusal(mixed, "win32", {
      exists: () => true,
      sddl: () => ({ status: 0, text: plantedSddl }),
      reparse: () => false,
      empty: () => true,
      serviceCodeDirs: [code],
    });
    assert.match(checked ?? "", /is not administrator-owned/);
    assert.match(checked ?? "", /the service will not start/);
  });

  it("refuses a Verax Body task when the marker remains and the code directory does not", async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-task-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    mkdirSync(join(programData, "Verax"), { recursive: true });
    writeFileSync(
      join(programData, "Verax", "install.json"),
      `${JSON.stringify({ version: "0.3.0", codeDir: join(programFiles, "Verax") })}\n`,
    );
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
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: "present\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "net") return { status: 2, stdout: "", stderr: "not found\n" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      assert.equal(code, 78);
      assert.match(err.join(""), /refusing: scheduled task Verax Body is there already\. If it is from an earlier Verax, run verax uninstall --keep-state/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("refuses a task query that is not exactly missing", async () => {
    for (const taskStdout of ["PRESENT\n", "present\r\n#< CLIXML"]) {
      const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c2-query-")));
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
            if (blob.includes("Schedule.Service")) return { status: 0, stdout: taskStdout, stderr: "" };
            if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
            if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
            if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
            return { status: 0, stdout: "", stderr: "" };
          },
          io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
        });
        assert.equal(code, 78, taskStdout);
        assert.match(err.join(""), /scheduled task Verax Body could not be read/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  it("refuses the new elevated loader variables and matches that list in the docs", () => {
    for (const name of newLoaderNames) {
      assert.ok(ELEVATED_LOADER_ENV.includes(name), name);
      const reason = elevatedPreloadRefusal({ [name.toLowerCase()]: "C:\\agent\\value" }, []);
      assert.match(reason ?? "", new RegExp(`refusing: ${name} is set`));
    }
    const docs = ["README.md", "docs/THREAT_MODEL.md", "docs/STATUS.md"].map((rel) => readFileSync(join(repoRoot, rel), "utf8"));
    for (const name of ELEVATED_LOADER_ENV) {
      for (const text of docs) assert.ok(text.includes(name), name);
    }
  });

  it("tells POSIX operators to use a separate administrator session and a full npm path", () => {
    const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
    const threat = readFileSync(join(repoRoot, "docs/THREAT_MODEL.md"), "utf8");
    assert.match(readme, /separate administrator session/);
    assert.match(readme, /<node prefix>\/lib\/node_modules\/npm\/bin\/npm-cli\.js/);
    assert.match(readme, /root-owned Node such as `\/opt\/verax-node\/<dir>\/bin\/node`/);
    assert.equal(readme.includes("the clean shell is the control"), false);
    assert.match(readme, /extra measure/);
    assert.match(threat, /separate administrator session/);
    assert.equal(threat.includes("the clean shell is the control"), false);
  });

  it("plans chmod u=rwX,go=rX and a find read-back the service can read", () => {
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const chmodAt = plan.ops.findIndex((op) => op.op === "argv" && op.argv.includes("u=rwX,go=rX") && op.argv.includes(plan.codeDir));
    const findAt = plan.ops.findIndex((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "find" && op.argv.includes(plan.codeDir) && op.argv.includes("/022"));
    const manifestAt = plan.ops.findIndex((op) => op.op === "manifest");
    assert.ok(chmodAt > 0 && findAt > chmodAt && manifestAt > findAt);
    const mode = plan.ops[chmodAt];
    const found = plan.ops[findAt];
    if (!mode || mode.op !== "argv" || !found || found.op !== "argv") throw new Error("missing linux code-tree steps");
    assert.equal(systemToolName(mode.argv[0] ?? ""), "chmod");
    assert.ok(found.argv.includes("!"));
    assert.ok(found.argv.includes("-user"));
    assert.ok(found.argv.includes("-perm"));
    assert.ok(found.argv.includes("-print"));
    assert.ok(found.argv.includes("-quit"));
  });
});

describe("install hardening c3", () => {
  function taskScript(owned: boolean): string {
    const plan = planInstall("win32", winEnv, { ...winOpts, ...(owned ? { scheduledTaskOwned: true } : {}) });
    if (!plan.ok) throw new Error(plan.message);
    const task = plan.ops.find((op) => op.op === "argv" && op.argv.some((arg) => arg.includes("Register-ScheduledTask")));
    if (!task || task.op !== "argv") throw new Error("missing scheduled task registration");
    return task.argv[task.argv.length - 1] ?? "";
  }

  it("registers a first install without -Force", () => {
    assert.doesNotMatch(taskScript(false), /Register-ScheduledTask\b[^;]*-Force/);
  });

  it("does not pass -Force when the marker says this install owns the task", () => {
    assert.doesNotMatch(taskScript(true), /Register-ScheduledTask\b[^;]*-Force/);
  });

  it("refuses a task that appears before a first install's registration", { skip: process.platform !== "win32" }, async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c3-task-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    const scripts: string[] = [];
    const touched: string[] = [];
    let taskOff = false;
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
            for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Register-ScheduledTask")) {
            scripts.push(blob);
            return { status: 1, stdout: "", stderr: "HRESULT 0x800700b7,Register-ScheduledTask\n" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: scripts.length > 0 ? (taskOff ? "stopped\n" : "present\n") : "missing\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "schtasks") {
            touched.push(argv.slice(1).join(" "));
            if (argv.includes("/DISABLE") || argv.includes("/End")) taskOff = true;
          }
          if (blob.includes(".Sddl")) {
            const matched = blob.match(/LiteralPath '([^']*)'/);
            const target = (matched?.[1] ?? "").replace(/''/g, "'");
            return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (argv.includes("install") && argv.includes("--prefix")) {
            stageRegistryInstall(argv, winOpts.bodyVersion);
            return { status: 0, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      const text = err.join("");
      assert.equal(scripts.length, 1, text);
      assert.doesNotMatch(scripts[0] ?? "", /Register-ScheduledTask\b[^;]*-Force/);
      // From the registration on the install is not taken back: code 1, the two lines to run, and step one stops the task.
      assert.equal(code, 1, text);
      assert.equal(text.startsWith("A scheduled task Verax Body is there already.\n"), true, text);
      assert.equal(text.includes("This install did not get as far as a scheduled task Verax Body of its own, or could not confirm it. If a task of that name is there, it may be stopped and disabled now, and the first line below removes it. Look first whose it is. Is it not of Verax, do not run the lines: rename or move that task, then run the same command again."), true, text);
      assert.equal(text.includes("It is not taken back."), true, text);
      assert.equal(text.includes("delete it"), false, text);
      assert.equal(touched.some((one) => one.includes("/DISABLE")), true, text);
      assert.equal(touched.some((one) => one.includes("/Delete")), false, text);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("carries the previous marker's parentModuleDirs across reinstall", { skip: process.platform !== "win32" }, async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c3-marker-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const kept = join(programFiles, "node_modules");
    const markerPath = join(programData, "Verax", "install.json");
    const err: string[] = [];
    const scripts: string[] = [];
    mkdirSync(join(programData, "Verax"), { recursive: true });
    mkdirSync(kept, { recursive: true });
    writeFileSync(
      markerPath,
      `${JSON.stringify({ version: "0.3.0", codeDir: join(programFiles, "Verax"), parentModuleDirs: [kept], createdTask: true })}\n`,
    );
    const port = await freePort();
    let healthListening = false;
    const health = createHttpServer((req, res) => {
      if (req.url !== "/healthz") {
        res.writeHead(404);
        res.end();
        return;
      }
      const nonceFile = join(programData, "Verax", "state", "install-health-nonce");
      let nonce = "";
      try {
        nonce = readFileSync(nonceFile, "utf8").trim();
      } catch {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, nonce }));
    });
    const ensureHealth = (): void => {
      if (healthListening) return;
      healthListening = true;
      health.listen(port, "127.0.0.1");
    };
    try {
      const code = await runInstall(["install", "--port", String(port), "--no-panel"], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        healthTimeoutMs: 10_000,
        exec: (argv, stdin) => {
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const out: Record<string, string> = {};
            for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Register-ScheduledTask")) {
            scripts.push(blob);
            ensureHealth();
            return { status: 0, stdout: "", stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
          if (blob.includes(".Sddl")) {
            const matched = blob.match(/LiteralPath '([^']*)'/);
            const target = (matched?.[1] ?? "").replace(/''/g, "'");
            return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          if (argv.includes("install") && argv.includes("--prefix")) {
            stageRegistryInstall(argv, winOpts.bodyVersion);
            return { status: 0, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      assert.equal(code, 0, err.join(""));
      const written = JSON.parse(readFileSync(markerPath, "utf8")) as { parentModuleDirs?: string[]; createdTask?: boolean };
      assert.ok(written.parentModuleDirs?.some((dir) => dir.toLowerCase() === kept.toLowerCase()), JSON.stringify(written.parentModuleDirs));
      assert.doesNotMatch(scripts[0] ?? "", /Register-ScheduledTask\b[^;]*-Force/);
    } finally {
      await new Promise<void>((resolve) => health.close(() => resolve()));
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("judges an existing parent folder before setowner", { skip: process.platform !== "win32" }, async () => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c3-owner-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const folder = join(programFiles, "node_modules");
    const err: string[] = [];
    const order: string[] = [];
    mkdirSync(folder, { recursive: true });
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
            for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
            return { status: 0, stdout: JSON.stringify(out), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
          if (blob.includes(".Sddl")) {
            const matched = blob.match(/LiteralPath '([^']*)'/);
            const target = (matched?.[1] ?? "").replace(/''/g, "'");
            order.push(`sddl ${target}`);
            const planted = target.toLowerCase() === folder.toLowerCase();
            return { status: 0, stdout: `${planted ? plantedSddl : serviceAcl(target)}\n`, stderr: "" };
          }
          if (systemToolName(argv[0] ?? "") === "icacls" && argv.includes("/setowner")) order.push(`setowner ${argv[1] ?? ""}`);
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      const text = err.join("");
      const owned = order.filter((line) => line.toLowerCase().includes(folder.toLowerCase()));
      assert.equal(code, 78, text);
      assert.match(text, /is not administrator-owned/);
      assert.equal(owned.some((line) => line.startsWith("setowner")), false, owned.join("\n"));
      assert.ok(owned.some((line) => line.startsWith("sddl")), owned.join("\n") || text);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("plans a find that does not treat a symlink mode as group-writable", () => {
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const found = plan.ops.find((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "find" && op.argv.includes(plan.codeDir));
    if (!found || found.op !== "argv") throw new Error("missing find");
    const typeAt = found.argv.indexOf("-type");
    const permAt = found.argv.indexOf("/022");
    assert.deepEqual(found.argv.slice(typeAt - 1, permAt + 1), ["!", "-type", "l", "-perm", "/022"]);
  });

  it("runs the planned find over a root-owned symlink and a group-writable file", { skip: process.platform === "win32" ? "POSIX find read-back is not run on Windows" : false }, (t) => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c3-find-")));
    const posixRoot = root.replaceAll("\\", "/");
    try {
      const plan = planInstall("linux", linuxEnv, { ...linuxOpts, posixRoot });
      if (!plan.ok) throw new Error(plan.message);
      const found = plan.ops.find((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "find" && op.argv.includes(plan.codeDir));
      if (!found || found.op !== "argv") throw new Error("missing find");
      const file = join(plan.codeDir, "plain");
      mkdirSync(plan.codeDir, { recursive: true });
      writeFileSync(file, "x");
      symlinkSync("plain", join(plan.codeDir, "link"));
      chmodSync(file, 0o644);
      const chowned = spawnSync("chown", ["-R", "root:root", plan.codeDir], { encoding: "utf8" });
      if ((chowned.status ?? 1) !== 0) {
        t.skip("the find read-back needs a root-owned tree");
        return;
      }
      const runFind = (): string => {
        const ran = spawnSync(found.argv[0] ?? "find", found.argv.slice(1), { encoding: "utf8" });
        assert.equal(ran.status ?? 1, 0, ran.stderr ?? "");
        return (ran.stdout ?? "").trim();
      };
      assert.equal(runFind(), "");
      chmodSync(file, 0o664);
      assert.notEqual(runFind(), "");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("install hardening c4", () => {
  async function secondRegistration(keepState: boolean): Promise<void> {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-c4-task-")));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const markerPath = join(programData, "Verax", "install.json");
    const err: string[] = [];
    const scripts: string[] = [];
    let phase: "first" | "second" = "first";
    const port = await freePort();
    let healthListening = false;
    const health = createHttpServer((req, res) => {
      if (req.url !== "/healthz") {
        res.writeHead(404);
        res.end();
        return;
      }
      const nonceFile = join(programData, "Verax", "state", "install-health-nonce");
      let nonce = "";
      try {
        nonce = readFileSync(nonceFile, "utf8").trim();
      } catch {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, nonce }));
    });
    const ensureHealth = (): void => {
      if (healthListening) return;
      healthListening = true;
      health.listen(port, "127.0.0.1");
    };
    const env = { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") };
    const windowsMachineRoots = { programData, programFiles };
    let account = false;
    const exec = (argv: readonly string[], stdin?: string) => {
      const blob = argv.join("\n");
      if (blob.includes("New-LocalUser")) account = true;
      if (blob.includes("/delete") && blob.includes("verax-svc")) account = false;
      if (stdin && stdin.startsWith("[")) {
        const out: Record<string, string> = {};
        for (const file of JSON.parse(stdin) as string[]) out[file] = serviceAcl(file);
        return { status: 0, stdout: JSON.stringify(out), stderr: "" };
      }
      if (blob.includes("Register-ScheduledTask")) {
        scripts.push(blob);
        if (phase === "second") {
          return {
            status: 1,
            stdout: "",
            stderr: "HRESULT 0x800700b7,Register-ScheduledTask\n",
          };
        }
        ensureHealth();
        return { status: 0, stdout: "", stderr: "" };
      }
      if (blob.includes("Schedule.Service")) return { status: 0, stdout: "missing\n", stderr: "" };
      if (blob.includes(".Sddl")) {
        const matched = blob.match(/LiteralPath '([^']*)'/);
        const target = (matched?.[1] ?? "").replace(/''/g, "'");
        return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
      }
      if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
      if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: account ? "S-1-5-21-1\n" : "none\n", stderr: "" };
      if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
      if (systemToolName(argv[0] ?? "") === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
      if (systemToolName(argv[0] ?? "") === "fsutil") return { status: 1, stdout: "", stderr: "" };
      if (argv.includes("install") && argv.includes("--prefix")) {
        stageRegistryInstall(argv, winOpts.bodyVersion);
        return { status: 0, stdout: "", stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    };
    const io = { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } };
    try {
      const first = await runInstall(["install", "--port", String(port), "--no-panel"], {
        platform: "win32",
        env,
        windowsMachineRoots,
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        healthTimeoutMs: 10_000,
        exec,
        io,
      });
      assert.equal(first, 0, err.join(""));
      const marker = JSON.parse(readFileSync(markerPath, "utf8")) as { createdTask?: boolean };
      marker.createdTask = true;
      writeFileSync(markerPath, `${JSON.stringify(marker, null, 2)}\n`);
      err.length = 0;
      const removed = await hookedUninstall(keepState ? ["uninstall", "--keep-state"] : ["uninstall"], {
        platform: "win32",
        env,
        windowsMachineRoots,
        elevated: () => true,
        codeProbe: () => false,
        exec,
        io,
      }, "S-1-5-21-1");
      assert.equal(removed, 0, err.join(""));
      phase = "second";
      scripts.length = 0;
      err.length = 0;
      await new Promise<void>((resolve) => health.close(() => resolve()));
      const second = await runInstall(keepState ? ["install", "--port", String(port), "--force", "--no-panel"] : ["install", "--port", String(port), "--no-panel"], {
        platform: "win32",
        env,
        windowsMachineRoots,
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        healthTimeoutMs: 10_000,
        exec,
        io,
      });
      const text = err.join("");
      assert.equal(scripts.length, 1, text);
      assert.doesNotMatch(scripts[0] ?? "", /Register-ScheduledTask\b[^;]*-Force/);
      assert.match(scripts[0] ?? "", /catch\s*\{[^}]*\[string\]\$_\.FullyQualifiedErrorId\);\s*exit\s+1/);
      // From the registration on the install is not taken back: code 1 and the two lines to run.
      assert.equal(second, 1, text);
      assert.equal(text.startsWith("A scheduled task Verax Body is there already.\n"), true, text);
      assert.equal(text.includes("This install did not get as far as a scheduled task Verax Body of its own, or could not confirm it. If a task of that name is there, it may be stopped and disabled now, and the first line below removes it. Look first whose it is. Is it not of Verax, do not run the lines: rename or move that task, then run the same command again."), true, text);
      assert.equal(text.includes("It is not taken back."), true, text);
    } finally {
      await new Promise<void>((resolve) => health.close(() => resolve()));
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }

  it("refuses a task registered between uninstall --keep-state and the next install", { skip: process.platform !== "win32" }, async () => {
    await secondRegistration(true);
  });

  it("refuses a task registered between a full uninstall and the next install", { skip: process.platform !== "win32" }, async () => {
    await secondRegistration(false);
  });

  it(
    "a failing command in the real Windows PowerShell prints its FullyQualifiedErrorId and no uint32 conversion error",
    { skip: process.platform === "win32" ? false : "runs the real powershell.exe" },
    () => {
      const powershell = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
      // A plain `throw` would make the FullyQualifiedErrorId the message itself; Get-Item on a missing path
      // gives an id the message does not contain, so the match below proves the id line is printed.
      const script = powerShellScript("Get-Item 'C:\\definitely-not-here-xyz'");
      const ran = spawnSync(powershell, ["-NoProfile", "-NonInteractive", "-Command", script], {
        encoding: "utf8",
        windowsHide: true,
      });
      const stderr = ran.stderr ?? "";
      assert.notEqual(ran.status, 0, stderr);
      assert.match(stderr, /PathNotFound,/);
      assert.doesNotMatch(stderr, /Cannot convert value/);
      assert.doesNotMatch(stderr, /UInt32/);
    },
  );
});

describe("install hardening c7", () => {
  async function runWindowsInstallDouble(
    prefix: string,
    override: (argv: readonly string[], programFiles: string) => ReturnType<ToolExec> | undefined,
  ): Promise<{ code: number; stderr: string }> {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    let account = false;
    let task = false;
    try {
      const code = await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        moduleDirExists: () => false,
        exec: (argv, stdin) => {
          const response = override(argv, programFiles);
          if (response) return response;
          const blob = argv.join("\n");
          if (stdin && stdin.startsWith("[")) {
            const files = JSON.parse(stdin) as string[];
            return { status: 0, stdout: JSON.stringify(Object.fromEntries(files.map((file) => [file, serviceAcl(file)]))), stderr: "" };
          }
          if (blob.includes("Schedule.Service")) return { status: 0, stdout: task ? "stopped\n" : "missing\n", stderr: "" };
          if (blob.includes("Register-ScheduledTask")) {
            task = true;
            return { status: 0, stdout: "", stderr: "" };
          }
          if (blob.includes(".Sddl")) {
            const target = (blob.match(/LiteralPath '([^']*)'/)?.[1] ?? "").replace(/''/g, "'");
            return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
          }
          if (blob.includes("New-LocalUser")) account = true;
          if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
          if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: account ? "S-1-5-21-1\n" : "none\n", stderr: "" };
          if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
          const tool = systemToolName(argv[0] ?? "");
          if (tool === "schtasks" && argv.includes("/Delete")) task = false;
          if (tool === "net" && argv.includes("/delete")) {
            account = false;
            return { status: 0, stdout: "", stderr: "" };
          }
          if (tool === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
          if (tool === "net" || tool === "fsutil") return { status: 1, stdout: "", stderr: "" };
          stageRegistryInstall(argv, winOpts.bodyVersion);
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      return { code, stderr: err.join("") };
    } finally {
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }

  /** A failed install, then an uninstall with the fault that the failed install no longer makes. */
  async function uninstallAfterFailedInstall(
    prefix: string,
    override: (argv: readonly string[], programFiles: string) => ReturnType<ToolExec> | undefined,
  ): Promise<{ code: number; stderr: string }> {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
    const programData = join(root, "data");
    const programFiles = join(root, "files");
    const err: string[] = [];
    let account = false;
    let task = false;
    let uninstalling = false;
    const exec: ToolExec = (argv, stdin) => {
      if (uninstalling) {
        const response = override(argv, programFiles);
        if (response) return response;
      }
      const blob = argv.join("\n");
      if (!uninstalling && blob.includes("Start-ScheduledTask")) {
        return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
      }
      if (stdin && stdin.startsWith("[")) {
        const files = JSON.parse(stdin) as string[];
        return { status: 0, stdout: JSON.stringify(Object.fromEntries(files.map((file) => [file, serviceAcl(file)]))), stderr: "" };
      }
      if (blob.includes("Schedule.Service")) return { status: 0, stdout: task ? "stopped\n" : "missing\n", stderr: "" };
      if (blob.includes("Register-ScheduledTask")) {
        task = true;
        return { status: 0, stdout: "", stderr: "" };
      }
      if (blob.includes(".Sddl")) {
        const target = (blob.match(/LiteralPath '([^']*)'/)?.[1] ?? "").replace(/''/g, "'");
        return { status: 0, stdout: `${serviceAcl(target)}\n`, stderr: "" };
      }
      if (blob.includes("New-LocalUser")) account = true;
      if (blob.includes("New-LocalUser")) return { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-1\n", stderr: "" };
      if (blob.includes("foreach ($user in Get-LocalUser)")) return { status: 0, stdout: account ? "S-1-5-21-1\n" : "none\n", stderr: "" };
      if (blob.includes("Get-LocalUser")) return { status: 0, stdout: "S-1-5-21-1\n", stderr: "" };
      const tool = systemToolName(argv[0] ?? "");
      if (tool === "schtasks" && argv.includes("/DISABLE")) return { status: 0, stdout: "", stderr: "" };
      if (tool === "schtasks" && argv.includes("/End")) return { status: 0, stdout: "", stderr: "" };
      if (tool === "schtasks" && argv.includes("/Delete")) task = false;
      if (tool === "net" && argv.includes("/delete")) {
        account = false;
        return { status: 0, stdout: "", stderr: "" };
      }
      if (tool === "whoami") return { status: 0, stdout: "S-1-5-21-1001\n", stderr: "" };
      if (tool === "net" || tool === "fsutil") return { status: 1, stdout: "", stderr: "" };
      stageRegistryInstall(argv, winOpts.bodyVersion);
      return { status: 0, stdout: "", stderr: "" };
    };
    try {
      mkdirSync(join(root, "home"), { recursive: true });
      const installed = await runInstall(["install", "--port", String(await freePort())], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        layout: winOpts,
        moduleDirExists: () => false,
        exec,
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      });
      if (installed !== 1) return { code: installed, stderr: err.join("") };
      err.length = 0;
      uninstalling = true;
      const code = await hookedUninstall(["uninstall"], {
        platform: "win32",
        env: { ...winEnv, ProgramData: programData, ProgramFiles: programFiles, USERPROFILE: join(root, "home") },
        windowsMachineRoots: { programData, programFiles },
        elevated: () => true,
        codeProbe: () => false,
        exec,
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      }, "S-1-5-21-1");
      return { code, stderr: err.join("") };
    } finally {
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }

  it("refuses a parent that appeared during creation before changing its owner or grants", { skip: process.platform !== "win32" }, async () => {
    const changes: string[] = [];
    let appeared = false;
    let payload = "";
    const result = await runWindowsInstallDouble("verax-c7-parent-", (argv, programFiles) => {
      const dir = join(programFiles, "node_modules");
      const blob = argv.join("\n");
      if (blob.includes("CreateDirectory")) {
        appeared = true;
        mkdirSync(dir);
        payload = join(dir, "keep.txt");
        writeFileSync(payload, "keep");
        return { status: 0, stdout: `VERAX_PARENT_MODULE_EXISTED:${dir}\n`, stderr: "" };
      }
      if (appeared && blob.includes("GetFileSystemEntries") && blob.includes(dir)) {
        return { status: 1, stdout: "", stderr: `refusing: parent module directory ${dir} is outside the install tree and is not empty\n` };
      }
      if (argv[1] === dir && systemToolName(argv[0] ?? "") === "icacls") {
        changes.push(...argv.slice(2));
      }
      return undefined;
    });
    assert.ok(payload, "the create step did not run");
    assert.equal(result.code, 78, result.stderr);
    assert.match(result.stderr, /parent module directory .+ is outside the install tree and is not empty/);
    assert.deepEqual(changes, []);
  });

  it("leaves files in a parent created by this run if rollback finds it nonempty", { skip: process.platform !== "win32" }, async () => {
    let payload = "";
    let retained = false;
    const result = await runWindowsInstallDouble("verax-c7-parent-rollback-", (argv, programFiles) => {
      const dir = join(programFiles, "node_modules");
      const blob = argv.join("\n");
      if (blob.includes("CreateDirectory")) {
        mkdirSync(dir);
        payload = join(dir, "keep.txt");
        writeFileSync(payload, "keep");
        return { status: 0, stdout: `VERAX_PARENT_MODULE_CREATED:${dir}\n`, stderr: "" };
      }
      if (payload !== "" && blob.includes("GetFileSystemEntries") && blob.includes(dir)) {
        return { status: 1, stdout: "", stderr: `refusing: parent module directory ${dir} is outside the install tree and is not empty\n` };
      }
      if (payload !== "" && systemToolName(argv[0] ?? "") === "net" && argv.includes("/delete")) {
        retained = existsSync(payload);
      }
      return undefined;
    });
    assert.equal(result.code, 78, result.stderr);
    assert.match(result.stderr, /is not empty/);
    assert.equal(retained, true);
  });

  async function failWindowsTaskStart(message: string): Promise<{ code: number; stderr: string; registered: boolean }> {
    let registered = false;
    let attemptedStart = false;
    const result = await runWindowsInstallDouble("verax-c7-task-start-", (argv) => {
      const blob = argv.join("\n");
      if (blob.includes("Register-ScheduledTask")) registered = true;
      if (blob.includes("Start-ScheduledTask")) {
        assert.equal(registered, true);
        attemptedStart = true;
        return { status: 1, stdout: "", stderr: `${message}\n` };
      }
      if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete") && argv.includes("Verax Body")) {
        registered = false;
      }
      return undefined;
    });
    assert.equal(attemptedStart, true, result.stderr);
    return { ...result, registered };
  }

  it("rolls back a registered task when its start fails", { skip: process.platform !== "win32" }, async () => {
    const result = await failWindowsTaskStart("Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask");
    assert.equal(result.code, 1, result.stderr);
    assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
    assert.equal(result.registered, true);
  });

  it("takes a task away as an uninstall does, and says so when it could not be stopped", { skip: process.platform !== "win32" }, async () => {
    for (const refused of [undefined, "/DISABLE", "/End"]) {
      const { task, asked, exec } = taskScheduler({ there: false, enabled: true, runs: false });
      const result = await runWindowsInstallDouble("verax-b14-task-stop-", (argv) => {
        if (argv.join("\n").includes("Start-ScheduledTask")) {
          Object.assign(task, { there: true, runs: true });
          return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
        }
        return exec(argv, refused) ?? undefined;
      });
      // Step one of a failed install stops and disables the task. It does not delete it.
      assert.deepEqual([result.code, asked, task.there], [1, ["/DISABLE", "/End"], true], result.stderr);
      assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
      const told = [`schtasks exit 1: ERROR: ${refused} was refused.`, "Stopping the service failed"];
      for (const line of told) assert.equal(result.stderr.includes(line), refused !== undefined, result.stderr);
      assert.equal(asked.includes("/Delete"), false);
    }
  });

  it("reports a task that remains when delete is denied", { skip: process.platform !== "win32" }, async () => {
    let deletes = 0;
    const result = await runWindowsInstallDouble("verax-c8-task-delete-", (argv) => {
      const blob = argv.join("\n");
      if (blob.includes("Start-ScheduledTask")) {
        return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
      }
      if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
        deletes += 1;
        return { status: 1, stdout: "", stderr: "Access is denied.\n" };
      }
      if (blob.includes("Schedule.Service") && deletes > 0) {
        return { status: 0, stdout: "present\n", stderr: "" };
      }
      return undefined;
    });
    assert.equal(deletes, 0, result.stderr);
    assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
    const gone = await uninstallAfterFailedInstall("verax-c8-task-delete-uninstall-", (argv) => {
      if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
        deletes += 1;
        return { status: 1, stdout: "", stderr: "Access is denied.\n" };
      }
      if (argv.join("\n").includes("Schedule.Service") && deletes > 0) {
        return { status: 0, stdout: "present\n", stderr: "" };
      }
      return undefined;
    });
    assert.equal(deletes > 0, true, gone.stderr);
    assert.match(gone.stderr, /schtasks exit 1: Access is denied/);
    assert.match(gone.stderr, /scheduled task Verax Body is still registered/);
    assert.match(gone.stderr, /before running verax install again/);
  });

  it("reports a delete that failed with no error text when the task is still present", { skip: process.platform !== "win32" }, async () => {
    const failures: { status: number | null; stderr: string }[] = [
      { status: 1, stderr: "" },
      { status: null, stderr: "" },
    ];
    for (const failed of failures) {
      let deletes = 0;
      const result = await runWindowsInstallDouble("verax-c9-task-delete-empty-", (argv) => {
        const blob = argv.join("\n");
        if (blob.includes("Start-ScheduledTask")) {
          return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
        }
        if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
          deletes += 1;
          return { status: failed.status, stdout: "", stderr: failed.stderr };
        }
        if (blob.includes("Schedule.Service") && deletes > 0) {
          return { status: 0, stdout: "present\n", stderr: "" };
        }
        return undefined;
      });
      assert.equal(deletes, 0, result.stderr);
      assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
      const gone = await uninstallAfterFailedInstall("verax-c9-task-delete-empty-uninstall-", (argv) => {
        if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
          deletes += 1;
          return { status: failed.status, stdout: "", stderr: failed.stderr };
        }
        if (argv.join("\n").includes("Schedule.Service") && deletes > 0) {
          return { status: 0, stdout: "present\n", stderr: "" };
        }
        return undefined;
      });
      assert.equal(deletes > 0, true, gone.stderr);
      assert.match(gone.stderr, /schtasks exit 1/, `status ${String(failed.status)}`);
      assert.match(gone.stderr, /scheduled task Verax Body is still registered/);
      assert.match(gone.stderr, /schtasks \/Delete/);
    }
  });

  it("does not report an unreadable task query as still registered", { skip: process.platform !== "win32" }, async () => {
    const queries: { status: number; stdout: string }[] = [
      { status: 1, stdout: "" },
      { status: 0, stdout: "" },
    ];
    for (const query of queries) {
      let deletes = 0;
      const result = await runWindowsInstallDouble("verax-c9-task-query-", (argv) => {
        const blob = argv.join("\n");
        if (blob.includes("Start-ScheduledTask")) {
          return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
        }
        if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
          deletes += 1;
          return { status: 0, stdout: "", stderr: "" };
        }
        if (blob.includes("Schedule.Service") && deletes > 0) {
          return { status: query.status, stdout: query.stdout, stderr: "" };
        }
        return undefined;
      });
      assert.equal(deletes, 0, result.stderr);
      assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
      const gone = await uninstallAfterFailedInstall("verax-c9-task-query-uninstall-", (argv) => {
        if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
          deletes += 1;
          return { status: 0, stdout: "", stderr: "" };
        }
        if (argv.join("\n").includes("Schedule.Service") && deletes > 0) {
          return { status: query.status, stdout: query.stdout, stderr: "" };
        }
        return undefined;
      });
      assert.equal(deletes > 0, true, gone.stderr);
      assert.match(gone.stderr, /could not be confirmed removed/);
      assert.match(gone.stderr, /schtasks \/Query/);
      assert.doesNotMatch(gone.stderr, /still registered/);
    }
  });

  it("reports the delete failure when the task cannot be confirmed removed", { skip: process.platform !== "win32" }, async () => {
    let deletes = 0;
    const result = await runWindowsInstallDouble("verax-c9-task-delete-unreadable-", (argv) => {
      const blob = argv.join("\n");
      if (blob.includes("Start-ScheduledTask")) {
        return { status: 1, stdout: "", stderr: "Access is denied.\nHRESULT 0x80070005,Start-ScheduledTask\n" };
      }
      if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
        deletes += 1;
        return { status: 1, stdout: "", stderr: "" };
      }
      if (blob.includes("Schedule.Service") && deletes > 0) {
        return { status: 1, stdout: "", stderr: "" };
      }
      return undefined;
    });
    assert.equal(deletes, 0, result.stderr);
    assert.equal(result.stderr.includes("It is not taken back."), true, result.stderr);
    const gone = await uninstallAfterFailedInstall("verax-c9-task-delete-unreadable-uninstall-", (argv) => {
      if (systemToolName(argv[0] ?? "") === "schtasks" && argv.includes("/Delete")) {
        deletes += 1;
        return { status: 1, stdout: "", stderr: "" };
      }
      if (argv.join("\n").includes("Schedule.Service") && deletes > 0) {
        return { status: 1, stdout: "", stderr: "" };
      }
      return undefined;
    });
    assert.equal(deletes > 0, true, gone.stderr);
    assert.match(gone.stderr, /schtasks exit 1/);
    assert.match(gone.stderr, /could not be confirmed removed/);
    assert.doesNotMatch(gone.stderr, /still registered/);
  });

  it("reports a task start error containing already exists without diagnosing a registration conflict", { skip: process.platform !== "win32" }, async () => {
    const message = "A file already exists.";
    const result = await failWindowsTaskStart(`${message}\nHRESULT 0x800700b7,Start-ScheduledTask`);
    assert.equal(result.code, 1, result.stderr);
    assert.ok(result.stderr.includes(message), result.stderr);
    assert.doesNotMatch(result.stderr, /was not created by verax install/);
  });

  it("passes only the planned environment to the Linux find child", { skip: process.platform === "darwin" }, (t) => {
    const marker = "VERAX_TEST_CALLER_FIND_MARKER";
    const plan = planInstall("linux", linuxEnv, linuxOpts);
    if (!plan.ok) throw new Error(plan.message);
    const find = plan.ops.find((op) => op.op === "argv" && systemToolName(op.argv[0] ?? "") === "find");
    if (!find || find.op !== "argv") throw new Error("missing find");
    const planned = systemToolEnv("linux", "/var/lib/verax/install-tmp");
    const environments: (NodeJS.ProcessEnv | undefined)[] = [];
    const spawn = t.mock.method(childProcess, "spawnSync", (_file: string, _args: readonly string[], options?: { env?: NodeJS.ProcessEnv }) => {
      environments.push(options?.env);
      return { status: 0, stdout: "", stderr: "" };
    });
    const previous = process.env[marker];
    process.env[marker] = "caller";
    syncBuiltinESMExports();
    try {
      assert.equal(defaultExec(find.argv, undefined, planned).status, 0);
      assert.equal(environments[0]?.[marker], undefined);
      assert.deepEqual(environments, [planned]);
    } finally {
      spawn.mock.restore();
      syncBuiltinESMExports();
      if (previous === undefined) delete process.env[marker];
      else process.env[marker] = previous;
    }
  });
});

function existsAfter(dir: string): boolean {
  try {
    return readFileSync(dir, "utf8") !== undefined || true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return false;
    if (code === "EISDIR") return true;
    return true;
  }
}
