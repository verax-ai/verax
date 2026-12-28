// R14-10 and R14-11. On 202e358 each `it` fails.

import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { freePorts } from "./loopback-ports.ts";
import { desktopAncestorDaclHook, privateTempDir } from "./private-temp.ts";

import {
  bodyReadyLine,
  desktopMode,
  issuerJwksPinPath,
  issuerReadyLine,
  panelReadyLine,
  runDesktop,
  type DesktopSpawnName,
} from "../packages/body/src/desktop.ts";

function nodeEval(code: string): ChildProcess {
  return spawn(process.execPath, ["-e", code], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
}

function hold(line: string): ChildProcess {
  return nodeEval(`process.stderr.write(${JSON.stringify(`${line}\n`)}); setInterval(() => {}, 1e9);`);
}

function modeOf(dir: string): number {
  return lstatSync(dir).mode & 0o777;
}

function writeLock(dir: string, pid: number, port?: number): void {
  const body: { pid: number; startedAt: number; token: string; port?: number } = {
    pid,
    // A live holder writes its lock after it started.
    startedAt: Date.now(),
    token: "t",
  };
  if (port !== undefined) body.port = port;
  writeFileSync(join(dir, "ledger.lock"), `${JSON.stringify(body)}\n`, "utf8");
}

/** Run far enough that the state directory and the browser profile both exist. Returns what it said on stderr. */
async function driveDesktop(stateDir: string, restrictOwner?: (dir: string) => void): Promise<string> {
  let said = "";
  const [issuerPort, bodyPort, panelPort] = (await freePorts(3)) as [number, number, number];
  const jwks = JSON.stringify({ keys: [{ kty: "EC", kid: "verax-dev", alg: "ES256" }] });
  await runDesktop(
    { stateDir, issuerPort, bodyPort, panelPort, browser: "fake-browser.mjs" },
    (text) => (said += text),
    {
      readyMs: 2_000,
      ...desktopAncestorDaclHook(),
      ...(restrictOwner ? { restrictOwner } : {}),
      spawn: (name: DesktopSpawnName) => {
        if (name === "issuer") {
          const dir = join(stateDir, "dev-issuer");
          mkdirSync(dir, { recursive: true });
          if (process.platform !== "win32") chmodSync(dir, 0o700);
          writeFileSync(issuerJwksPinPath(stateDir), `${jwks}\n`, { mode: 0o600 });
          writeFileSync(join(stateDir, "dev-token"), "fresh-token\n", { mode: 0o600 });
          return hold(issuerReadyLine(issuerPort));
        }
        if (name === "body") return hold(bodyReadyLine(bodyPort));
        if (name === "panel") return hold(`  Local:   ${panelReadyLine(panelPort)}/`);
        return nodeEval("process.exit(0)");
      },
    },
  );
  return said;
}

describe("attack R14b", () => {
  it("R14-10 attaches only when the lock port and the listener pid are the same", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r14b-lock-"));
    const port = 8787;
    try {
      writeLock(dir, process.pid);
      assert.deepEqual(await desktopMode(dir, port, () => process.pid), {
        error: "desktop-body-locked",
        pid: process.pid,
        lockPort: null,
      });

      writeLock(dir, process.pid, port + 1);
      assert.deepEqual(await desktopMode(dir, port, () => process.pid), {
        error: "desktop-body-locked",
        pid: process.pid,
        lockPort: port + 1,
      });

      writeLock(dir, process.pid, port);
      assert.deepEqual(await desktopMode(dir, port, () => process.pid + 1), {
        error: "desktop-body-locked",
        pid: process.pid,
        lockPort: port,
      });

      assert.deepEqual(await desktopMode(dir, port, () => process.pid), {
        mode: "attach",
        pid: process.pid,
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R14-11 leaves the state directory and the browser profile owner-only", async () => {
    if (process.platform === "win32") {
      const stateDir = privateTempDir("verax-r14b-acl-");
      const seen: string[] = [];
      try {
        const said = await driveDesktop(stateDir, (dir) => seen.push(dir));
        assert.deepEqual(seen, [stateDir, join(stateDir, "browser-profile")], said);
      } finally {
        rmSync(stateDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      }
      return;
    }

    // realpath: macOS tmpdir() is under the /var link, which the desktop refuses.
    const parent = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-r14b-new-")));
    chmodSync(parent, 0o700);
    const created = join(parent, "state");
    const loose = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-r14b-loose-")));
    chmodSync(loose, 0o755);
    const profile = join(loose, "browser-profile");
    mkdirSync(profile);
    chmodSync(profile, 0o755);
    try {
      await driveDesktop(created);
      assert.equal(modeOf(created), 0o700);
      assert.equal(modeOf(join(created, "browser-profile")), 0o700);

      await driveDesktop(loose);
      assert.equal(modeOf(loose), 0o700);
      assert.equal(modeOf(profile), 0o700);
    } finally {
      rmSync(parent, { recursive: true, force: true });
      rmSync(loose, { recursive: true, force: true });
    }
  });
});
