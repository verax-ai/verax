import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { desktopChildLastLines, runDesktop, type DesktopSpawnName } from "../packages/body/src/desktop.ts";
import { bind, freePorts, release, V4 } from "./loopback-ports.ts";
import { privateTempDir } from "./private-temp.ts";
import { giveKeys } from "./ledger-keys.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("a part that stops says why", () => {
  it("a body whose port is taken ends with one line and code 1, and leaves no lock", async () => {
    const dir = privateTempDir("verax-port-taken-");
    const other = await bind(0, V4);
    const { port } = other.address() as AddressInfo;
    try {
      // The runner's signing observer needs its own names.
      const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^VERAX_(?!SIGNING_OBSERVE)/.test(name)));
      const child = spawn(process.execPath, ["--experimental-strip-types", join(root, "packages", "body", "src", "main.ts")], {
        cwd: root,
        env: {
          ...env,
          VERAX_ISSUER: "https://issuer.example",
          VERAX_JWKS_URL: "https://issuer.example/jwks",
          VERAX_AUDIENCE: "verax",
          VERAX_STATE_DIR: dir,
          VERAX_POLICY_FILE: join(root, "packages", "proxy", "policy", "default.json"),
          VERAX_BIND: `${V4}:${port}`,
          NODE_NO_WARNINGS: "1",
        },
        stdio: ["ignore", "ignore", "pipe"],
        windowsHide: true,
      });
      let said = "";
      child.stderr.on("data", (chunk) => (said += String(chunk)));
      const timer = setTimeout(() => child.kill(), 60_000);
      const code = await new Promise<number | null>((resolve) => child.once("close", resolve));
      clearTimeout(timer);
      assert.equal(code, 1, said);
      assert.equal(said.trim().split("\n").at(-1), `${V4}:${port} is in use by another program (EADDRINUSE)`);
      assert.doesNotMatch(said, /\n\s+at /, said);
      assert.equal(existsSync(join(dir, "ledger.lock")), false);
    } finally {
      await release(other);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Windows has no such signal: a stop there ends the process at once.
  for (const during of ["the start", "its first line"]) {
    it(`a body that is told to stop during ${during} closes what it opened and leaves no lock`, { skip: process.platform === "win32" }, async () => {
      const dir = privateTempDir("verax-stop-early-");
      let child: ReturnType<typeof spawn> | undefined;
      let told = false;
      const stop = (at: string) => {
        if (told || at !== during) return;
        told = true; // A second signal ends the process at once.
        child?.kill("SIGTERM");
      };
      // The start waits for the answer of its downstream, so the stop comes in the middle of it.
      const downstream = createServer(async (req, res) => {
        stop("the start");
        let body = "";
        for await (const chunk of req) body += String(chunk);
        const { id, method } = JSON.parse(body || "{}") as { id?: number; method?: string };
        if (id === undefined) return void res.writeHead(req.method === "POST" ? 202 : 405).end();
        const result = method === "tools/list" ? { tools: [] } : { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "child", version: "0" } };
        setTimeout(() => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id, result })), 100);
      });
      await new Promise<void>((resolve) => downstream.listen(0, V4, resolve));
      try {
        const file = join(dir, "downstream.json");
        writeFileSync(file, JSON.stringify({ prefix: "kb", url: `http://${V4}:${(downstream.address() as AddressInfo).port}/mcp`, unauthenticated: "acknowledged" }));
        const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^VERAX_(?!SIGNING_OBSERVE)/.test(name)));
        const body = spawn(process.execPath, ["--experimental-strip-types", join(root, "packages", "body", "src", "main.ts")], {
          cwd: root,
          env: {
            ...env,
            VERAX_ISSUER: "https://issuer.example",
            VERAX_JWKS_URL: "https://issuer.example/jwks",
            VERAX_AUDIENCE: "verax",
            VERAX_STATE_DIR: join(dir, "state"),
            VERAX_POLICY_FILE: join(root, "packages", "proxy", "policy", "default.json"),
            VERAX_BIND: `${V4}:0`,
            VERAX_DOWNSTREAM: file,
            NODE_NO_WARNINGS: "1",
          },
          stdio: ["ignore", "ignore", "pipe"],
        });
        child = body;
        let said = "";
        body.stderr.on("data", (chunk) => {
          said += String(chunk);
          if (said.includes("listening ")) stop("its first line");
        });
        const timer = setTimeout(() => body.kill("SIGKILL"), 60_000);
        const ended = await new Promise((resolve) => body.once("close", (code, signal) => resolve({ code, signal })));
        clearTimeout(timer);
        assert.deepEqual(ended, { code: 0, signal: null }, said);
        assert.equal(existsSync(join(dir, "state", "decisions.jsonl")) || existsSync(join(dir, "state", "keys")), true, said);
        assert.equal(existsSync(join(dir, "state", "ledger.lock")), false, said);
      } finally {
        downstream.closeAllConnections();
        await new Promise((resolve) => downstream.close(resolve));
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  it("a body whose disk is full at the start ends with one line and code 1, and cuts nothing", async () => {
    const dir = privateTempDir("verax-disk-full-");
    const half = '{"claims":{"decision":"al';
    try {
      writeFileSync(join(dir, "decisions.jsonl"), half, { mode: 0o600 });
      giveKeys(dir);
      // The copy of a half line is the first thing such a start writes to the ledger's files.
      const full = `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
        const open = fs.openSync;
        fs.openSync = (path, ...rest) => {
          if (!String(path).endsWith(".torn")) return open(path, ...rest);
          throw Object.assign(new Error("ENOSPC: no space left on device, open"), { code: "ENOSPC" });
        };
        syncBuiltinESMExports();`;
      const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^VERAX_(?!SIGNING_OBSERVE)/.test(name)));
      const child = spawn(process.execPath, ["--import", `data:text/javascript,${encodeURIComponent(full)}`, "--experimental-strip-types", join(root, "packages", "body", "src", "main.ts")], {
        cwd: root,
        env: {
          ...env,
          VERAX_ISSUER: "https://issuer.example",
          VERAX_JWKS_URL: "https://issuer.example/jwks",
          VERAX_AUDIENCE: "verax",
          VERAX_STATE_DIR: dir,
          VERAX_POLICY_FILE: join(root, "packages", "proxy", "policy", "default.json"),
          VERAX_BIND: `${V4}:0`,
          NODE_NO_WARNINGS: "1",
        },
        stdio: ["ignore", "ignore", "pipe"],
        windowsHide: true,
      });
      let said = "";
      child.stderr.on("data", (chunk) => (said += String(chunk)));
      const timer = setTimeout(() => child.kill(), 60_000);
      const code = await new Promise<number | null>((resolve) => child.once("close", resolve));
      clearTimeout(timer);
      assert.equal(code, 1, said);
      assert.equal(said.trim().split("\n").at(-1), `ENOSPC: no space left on device, open; free some space, and the body can start (VERAX_STATE_DIR is ${dir})`);
      assert.doesNotMatch(said, /\n\s+at /, said);
      assert.equal(readFileSync(join(dir, "decisions.jsonl"), "utf8"), half);
      assert.equal(existsSync(join(dir, "ledger.lock")), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verax desktop repeats the last lines of the part that stopped, and no token", async () => {
    const dir = privateTempDir("verax-last-lines-");
    const said: string[] = [];
    const [issuerPort, bodyPort, panelPort] = (await freePorts(3)) as [number, number, number];
    const stops =
      "console.log('Bearer eyJhbGciOi.eyJzdWIi.c2ln'); console.error('the disk is full'); process.exitCode = 1";
    try {
      const code = await runDesktop({ stateDir: dir, issuerPort, bodyPort, panelPort }, (line) => said.push(line), {
        readyMs: 20_000,
        spawn: (_name: DesktopSpawnName) =>
          spawn(process.execPath, ["-e", stops], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }),
      });
      assert.equal(code, 1);
      const text = said.join("");
      assert.match(text, /^desktop-child-exited:issuer$/m);
      assert.match(text, /^ {2}issuer: the disk is full$/m);
      assert.match(text, /^ {2}issuer: Bearer \[token\]$/m);
      assert.doesNotMatch(text, /eyJ/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps eight lines at most, each of one screen line, with nothing a terminal obeys", () => {
    const many = Array.from({ length: 20 }, (_, i) => `line ${i}`).join("\r\n");
    const kept = [12, 13, 14, 15, 16, 17, 18, 19].map((i) => `  body: line ${i}`);
    assert.deepEqual(desktopChildLastLines("body", many).trimEnd().split("\n"), kept);
    const odd = desktopChildLastLines("panel", `\u001b[2J${"x".repeat(1000)}\n\n`);
    assert.equal(odd.includes("\u001b"), false);
    assert.ok(odd.length < 320, String(odd.length));
    assert.equal(desktopChildLastLines("panel", ""), "");
  });
});
