// R20: each `it` asserts the behaviour after the fix. On de516d2 the
// implementation does the other thing, so the assertion fails.

import { strict as assert } from "node:assert";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createConnection, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { hookedUninstall } from "./install-windows.ts";
import { desktopAncestorDaclHook, privateTempDir } from "./private-temp.ts";
import { serviceState } from "./service-state.ts";

import {
  forwardIpv6Loopback,
  ipv6LoopbackAvailable,
  runDesktop,
} from "../packages/body/src/desktop.ts";
import { runCli } from "../packages/body/src/cli.ts";
import {
  adoptWindowsInstallRoots,
  defaultExec,
  doctorStateTarget,
  liveInstalledChecks,
  planInstall,
  readWindowsMachineRoots,
  runUninstall,
  successText,
  windowsProgramDataRefusal,
  type ToolExec,
  type WindowsMachineRoots,
} from "../packages/body/src/install.ts";

function ownerDir(prefix: string): string {
  const dir = privateTempDir(prefix);
  if (process.platform !== "win32") chmodSync(dir, 0o700);
  return dir;
}

/** Lets the directory check pass so the assertion is about the live lock. */
function ownerDirectoryHooks(): {
  restrictOwner: () => void;
  windowsDirectoryOwner?: () => { ownerSid: string; invokingSid: string };
  windowsDirectoryDacl?: () => string;
} {
  const restrictOwner = () => {};
  if (process.platform !== "win32") return { restrictOwner };
  const sid = "S-1-5-21-1";
  return {
    restrictOwner,
    windowsDirectoryOwner: () => ({ ownerSid: sid, invokingSid: sid }),
    windowsDirectoryDacl: () => `O:${sid}D:(A;;FA;;;${sid})`,
  };
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Answers `reg query` for ProgramFilesDir, ProgramData, and SystemRoot. */
function machineRootsExec(current: () => WindowsMachineRoots | null): ToolExec {
  return (argv) => {
    const machine = current();
    if (machine === null) return { status: 1, stdout: "", stderr: "registry failed\n" };
    const systemRoot = "C:\\Windows";
    const value = argv.includes("/v") ? argv[argv.indexOf("/v") + 1] ?? "" : "";
    const data =
      value === "ProgramFilesDir" ? machine.programFiles
        : value === "ProgramData" ? machine.programData
          : value === "SystemRoot" ? systemRoot
            : "";
    if (data === "") return { status: 1, stdout: "", stderr: "missing value\n" };
    const type = value === "ProgramData" ? "REG_EXPAND_SZ" : "REG_SZ";
    return {
      status: 0,
      stdout: `\r\nHKEY_LOCAL_MACHINE\\mock\r\n    ${value}    ${type}    ${data}\r\n`,
      stderr: "",
    };
  };
}

async function ipv6LeftFree(port: number): Promise<void> {
  const opened = await forwardIpv6Loopback(port);
  if (!opened.ok) {
    assert.equal(opened.reason, "unsupported");
    return;
  }
  await new Promise<void>((resolve) => opened.server.close(() => resolve()));
}

function listen(server: Server, port: number, host: string): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ port, host, ipv6Only: host === "::1" }, () => resolve());
  });
}

function close(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

function takePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("free-port")));
        return;
      }
      const port = addr.port;
      server.close(() => resolve(port));
    });
  });
}

function linkDir(target: string, path: string): void {
  if (process.platform === "win32") symlinkSync(target, path, "junction");
  else symlinkSync(target, path);
}

const winPlan = {
  execPath: "C:\\Program Files\\nodejs\\node.exe",
  bodyVersion: "0.3.0",
  npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
  stateExists: false,
  userSid: "S-1-5-21-1001",
};

describe("attack R20", () => {
  it("R20-1 a listener on [::1] is refused, and a connection there reaches the 127.0.0.1 listener", async (t) => {
    if (!(await ipv6LoopbackAvailable())) {
      t.skip("this host has no IPv6 loopback");
      return;
    }
    const dir = ownerDir("verax-r20-desk-");
    const [issuerPort, bodyPort, panelPort] = await Promise.all([takePort(), takePort(), takePort()]);
    const occupant = createServer();
    const err: string[] = [];
    try {
      await listen(occupant, issuerPort, "::1");
      const code = await runDesktop(
        { stateDir: dir, issuerPort, bodyPort, panelPort, browser: "fake-browser.mjs" },
        (line) => err.push(line),
        {
          readyMs: 500,
          ...desktopAncestorDaclHook(),
          restrictOwner: () => {},
          spawn: () => {
            throw new Error("spawned while [::1] was already taken");
          },
        },
      );
      assert.equal(code, 1, err.join(""));
      assert.match(err.join(""), new RegExp(`desktop-port-busy:issuer:${issuerPort}:ipv6`));
    } finally {
      await close(occupant);
      rmSync(dir, { recursive: true, force: true });
    }

    const port = await takePort();
    const received: Buffer[] = [];
    const child = createServer((socket) => {
      socket.on("data", (chunk) => received.push(Buffer.from(chunk)));
      socket.end("pong");
    });
    const held = await forwardIpv6Loopback(port);
    try {
      await listen(child, port, "127.0.0.1");
      assert.equal(held.ok, true);
      if (!held.ok) return;
      const reply = await new Promise<string>((resolve, reject) => {
        const sock = createConnection({ host: "::1", port }, () => sock.write("ping"));
        const chunks: Buffer[] = [];
        sock.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        sock.on("end", () => resolve(Buffer.concat(chunks).toString()));
        sock.on("error", reject);
      });
      assert.equal(reply, "pong");
      assert.equal(Buffer.concat(received).toString(), "ping");
    } finally {
      if (held.ok) await close(held.server);
      await close(child);
    }
  });

  it("R20-1 a live body on the state directory is refused before any port is claimed", async () => {
    const dir = ownerDir("verax-r20-attach-");
    const [issuerPort, bodyPort, panelPort] = await Promise.all([takePort(), takePort(), takePort()]);
    writeFileSync(
      join(dir, "ledger.lock"),
      `${JSON.stringify({ pid: process.pid, startedAt: Date.now(), token: "t", port: bodyPort })}\n`,
      "utf8",
    );
    const err: string[] = [];
    const spawned: string[] = [];
    try {
      const code = await runDesktop(
        { stateDir: dir, issuerPort, bodyPort, panelPort, browser: "fake-browser.mjs" },
        (line) => err.push(line),
        {
          readyMs: 500,
          ...ownerDirectoryHooks(),
          listenerPid: () => process.pid,
          spawn: (name) => {
            spawned.push(name);
            throw new Error("spawned while a body was already running");
          },
        },
      );
      const text = err.join("");
      assert.equal(code, 1, text);
      assert.match(text, new RegExp(`desktop-body-running:${bodyPort}`));
      assert.match(text, /verax unlock is for a dead lock only/);
      assert.deepEqual(spawned, []);
      await ipv6LeftFree(bodyPort);
      await ipv6LeftFree(issuerPort);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R20-2 install roots come from the machine, and uninstall does not follow a reparse point", async () => {
    const drifted = planInstall(
      "win32",
      {
        ProgramFiles: "C:\\Program Files",
        ProgramData: "C:\\Users\\agent\\junction",
        USERPROFILE: "C:\\Users\\operator",
      },
      {
        ...winPlan,
        windowsMachineRoots: { programData: "C:\\ProgramData", programFiles: "C:\\Program Files" },
      },
    );
    assert.equal(drifted.ok, false);
    if (!drifted.ok) {
      assert.match(
        drifted.message,
        /refusing: ProgramData in this shell is C:\\Users\\agent\\junction, the machine says C:\\ProgramData/,
      );
    }

    const expanded = readWindowsMachineRoots(machineRootsExec(() => ({
      programData: "%SystemDrive%\\ProgramData",
      programFiles: "C:\\Program Files",
    })));
    assert.equal(expanded.programData, "C:\\ProgramData");
    assert.equal(expanded.programFiles, "C:\\Program Files");
    assert.throws(
      () =>
        readWindowsMachineRoots(machineRootsExec(() => ({
          programData: "%SystemRoot%\\ProgramData",
          programFiles: "C:\\Program Files",
        }))),
      /unexpanded variable/,
    );

    // The rest builds real junctions and Windows paths on disk; elsewhere a
    // POSIX temp path read with win32 rules names nothing.
    if (process.platform !== "win32") return;
    const root = ownerDir("verax-r20-root-");
    const real = join(root, "real");
    const link = join(root, "link");
    const keep = join(real, "Verax", "state", "keep.txt");
    try {
      mkdirSync(join(real, "Verax", "state"), { recursive: true });
      if (process.platform !== "win32") chmodSync(join(real, "Verax", "state"), 0o700);
      writeFileSync(keep, "stay\n", { mode: 0o600 });
      linkDir(real, link);
      assert.throws(
        () =>
          adoptWindowsInstallRoots(
            { ProgramData: link, ProgramFiles: "C:\\Program Files" },
            { programData: link, programFiles: "C:\\Program Files" },
          ),
        /reparse point/,
      );

      const data = join(root, "data");
      const files = join(root, "files");
      mkdirSync(data);
      mkdirSync(files);
      if (process.platform !== "win32") chmodSync(data, 0o700);
      linkDir(join(real, "Verax"), join(data, "Verax"));
      const err: string[] = [];
      const code = await hookedUninstall(["uninstall"], {
        platform: "win32",
        env: {
          ProgramFiles: files,
          ProgramData: data,
          USERPROFILE: join(root, "home"),
          USERNAME: "operator",
          USERDOMAIN: "DESKTOP",
        },
        // A directory of this test: a Verax that is installed on the machine that runs it is not looked at.
        windowsMachineRoots: { programData: data, programFiles: files },
        elevated: () => true,
        codeProbe: () => false,
        // No task of that name. Silence would not say that there is none.
        exec: (argv) => serviceState(argv) ?? { status: 1, stdout: "", stderr: "" },
        io: {
          stdout: { write: () => undefined },
          stderr: { write: (line: string) => err.push(String(line)) },
        },
      });
      assert.equal(code, 78, err.join(""));
      assert.match(err.join(""), /reparse point/);
      assert.equal(existsSync(keep), true);
      assert.equal(readFileSync(keep, "utf8"), "stay\n");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("R20-2 a real Windows read returns ProgramData and Program Files", (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows registry");
      return;
    }
    const roots = readWindowsMachineRoots();
    assert.match(roots.programData, /^[A-Za-z]:\\/);
    assert.match(roots.programFiles, /^[A-Za-z]:\\/);
    assert.match(roots.programData, /\\ProgramData$/i);
    assert.match(roots.programFiles, /\\Program Files$/i);
  });

  it("R20-2 a SystemDrive on the child does not change ProgramData", (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows registry");
      return;
    }
    const plain = readWindowsMachineRoots();
    // A spread of process.env keeps the host's own spelling (e.g. SYSTEMDRIVE);
    // a second spelling would lose to it in the child, so drop every spelling first.
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (key.toLowerCase() !== "systemdrive") env[key] = value;
    }
    env.SystemDrive = "Q:";
    const redirected = readWindowsMachineRoots((argv) => defaultExec(argv, undefined, env));
    assert.equal(redirected.programData, plain.programData);
  });

  it("R20-2 an empty or non-drive SystemDrive line is refused", () => {
    const roots = { programData: "C:\\ProgramData", programFiles: "C:\\Program Files" };
    assert.throws(
      () =>
        readWindowsMachineRoots((argv) => {
          if ((argv[argv.indexOf("/v") + 1] ?? "") === "SystemRoot") {
            return { status: 0, stdout: "    SystemRoot    REG_SZ    \n", stderr: "" };
          }
          return machineRootsExec(() => roots)(argv);
        }),
      /the machine SystemDrive is empty/,
    );
    assert.throws(
      () =>
        readWindowsMachineRoots((argv) => {
          if ((argv[argv.indexOf("/v") + 1] ?? "") === "SystemRoot") {
            return { status: 0, stdout: "    SystemRoot    REG_SZ    not-a-drive\n", stderr: "" };
          }
          return machineRootsExec(() => roots)(argv);
        }),
      /the machine SystemDrive is not-a-drive/,
    );
  });

  it("an independent product call after a change to the machine roots sees the new roots", (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows machine roots");
      return;
    }
    const root = ownerDir("verax-r20-roots-");
    const filesA = join(root, "files-a");
    const dataA = join(root, "data-a");
    const filesB = join(root, "files-b");
    const dataB = join(root, "data-b");
    try {
      mkdirSync(join(filesA, "Verax"), { recursive: true });
      mkdirSync(join(dataA, "Verax", "state"), { recursive: true });
      mkdirSync(filesB, { recursive: true });
      mkdirSync(join(dataB, "Verax", "state"), { recursive: true });
      let machine: WindowsMachineRoots = { programData: dataA, programFiles: filesA };
      const exec = machineRootsExec(() => machine);
      assert.equal(doctorStateTarget({}, "win32", undefined, exec), join(dataA, "Verax", "state"));
      machine = { programData: dataB, programFiles: filesB };
      assert.equal(doctorStateTarget({}, "win32", undefined, exec), join(dataB, "Verax", "state"));
      assert.deepEqual(liveInstalledChecks("win32", {}, exec), []);
      const refusal = windowsProgramDataRefusal({ ProgramData: dataA, ProgramFiles: filesA }, exec);
      assert.match(refusal ?? "", /the machine says/);
      assert.match(refusal ?? "", new RegExp(escapeRegExp(dataB)));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("a read failure after a successful machine-roots read is reported, not hidden", (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows machine roots");
      return;
    }
    const root = ownerDir("verax-r20-roots-fail-");
    const files = join(root, "files");
    const data = join(root, "data");
    try {
      mkdirSync(join(files, "Verax"), { recursive: true });
      mkdirSync(join(data, "Verax", "state"), { recursive: true });
      let fail = false;
      const exec = machineRootsExec(() => {
        if (fail) return null;
        return { programData: data, programFiles: files };
      });
      assert.equal(doctorStateTarget({}, "win32", undefined, exec), join(data, "Verax", "state"));
      fail = true;
      assert.equal(doctorStateTarget({}, "win32", undefined, exec), null);
      const live = liveInstalledChecks("win32", {}, exec);
      assert.equal(live.length, 1);
      assert.equal(live[0]?.id, "install-root");
      assert.equal(live[0]?.level, "fail");
      assert.match(live[0]?.detail ?? "", /could not be read/);
      assert.match(windowsProgramDataRefusal({}, exec) ?? "", /could not be read/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("a failed first machine-roots read in a doctor run is reported even if a later read would succeed", async (t) => {
    if (process.platform !== "win32") {
      t.skip("Windows machine roots");
      return;
    }
    const root = ownerDir("verax-r20-doctor-roots-");
    const files = join(root, "files");
    const data = join(root, "data");
    const state = join(root, "state");
    try {
      mkdirSync(join(files, "Verax"), { recursive: true });
      mkdirSync(join(data, "Verax", "state"), { recursive: true });
      mkdirSync(state, { recursive: true });
      const succeed = machineRootsExec(() => ({ programData: data, programFiles: files }));
      let reads = 0;
      const exec: ToolExec = (argv, stdin, env, cwd) => {
        const value = argv.includes("/v") ? argv[argv.indexOf("/v") + 1] ?? "" : "";
        if (value === "ProgramFilesDir" || value === "ProgramData" || value === "SystemRoot") {
          reads += 1;
          // The first query fails and stops that read. A later read in the same
          // doctor run would succeed.
          if (reads === 1) return { status: 1, stdout: "", stderr: "registry failed\n" };
          return succeed(argv, stdin, env, cwd);
        }
        return { status: 1, stdout: "", stderr: "" };
      };
      const out: string[] = [];
      const err: string[] = [];
      const code = await runCli(["doctor"], {
        elevated: () => false,
        env: {
          VERAX_STATE_DIR: state,
          ProgramData: data,
          ProgramFiles: files,
        },
        exec,
        stdout: { write: (s) => out.push(String(s)) },
        stderr: { write: (s) => err.push(String(s)) },
      });
      const text = `${out.join("")}${err.join("")}`;
      assert.notEqual(code, 0, text);
      assert.match(text, /fail\tinstall-root\t/);
      assert.match(text, /could not be read/);
      assert.equal(reads, 1, "a later read in the same doctor run must reuse the recorded failure");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("R20-3 success text escapes a quote inside the token path", () => {
    const win = successText("win32", {
      codeDir: "C:\\Program Files\\Verax",
      stateDir: "C:\\ProgramData\\Verax\\state",
      tokenPath: "C:\\ProgramData\\Verax\\agent-token\\O'Brien\\agent.token",
      port: 8787,
    });
    assert.ok(win.includes("$(Get-Content -Raw 'C:\\ProgramData\\Verax\\agent-token\\O''Brien\\agent.token')"));
    const posix = successText("linux", {
      codeDir: "/opt/verax",
      stateDir: "/var/lib/verax",
      tokenPath: "/home/o'brien/.verax/agent.token",
      port: 8787,
    });
    assert.ok(posix.includes("$(cat '/home/o'\\''brien/.verax/agent.token')"));
  });
});
