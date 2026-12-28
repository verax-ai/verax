/**
 * What the panel tells a person who has no agent on the body yet: the address
 * and the token's file, as the setup command wrote them down. The text made
 * of the two is run here in real shells, and the address is called with the
 * token the file holds.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

import { localMcpUrl } from "../packages/body/src/audit-handlers.ts";
import { loadConfig } from "../packages/body/src/config.ts";
import { connectText } from "../packages/body/src/connect-text.ts";
import { loadEnvFile, runInitLocal, type InitLocalOpts } from "../packages/body/src/init-local.ts";
import { successText } from "../packages/body/src/install.ts";
import { listen, operatorDoorOf, operatorPanelOf } from "../packages/body/src/server.ts";
import { freePort, V4 } from "./loopback-ports.ts";
import { call, save, session, type Seat } from "./panel-seat.ts";
import { mintSoftwarePasskey } from "./software-passkey.ts";

const drop = (dir: string): void => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

describe("connecting an agent", () => {
  let home = "";
  before(() => {
    home = mkdtempSync(join(tmpdir(), "verax-panel-connect-"));
  });
  after(() => drop(home));

  /** `verax init --local`, in this process: only the command itself refuses a shell with administrator rights. */
  async function init(name: string, port: number, opts: InitLocalOpts = {}): Promise<{ dir: string; env: NodeJS.ProcessEnv; out: string }> {
    const dir = join(home, name);
    let out = "";
    let err = "";
    const code = await runInitLocal(
      ["--local", dir, "--port", String(port)],
      { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((err += s), true) } } as never,
      opts,
    );
    assert.equal(code, 0, err);
    const env: NodeJS.ProcessEnv = {};
    assert.deepEqual(loadEnvFile(join(dir, "verax.env"), env), { ok: true });
    return { dir, env, out };
  }

  it("C1 the commands give the client the address and what is in the file, whatever its name", () => {
    const url = "http://127.0.0.1:8787/mcp";
    const wanted = ["mcp", "add", "--transport", "http", "verax", url, "--header", "Authorization: Bearer the-token"];
    const show = (command: string, args: string[]) => spawnSync(command, args, { encoding: "utf8", windowsHide: true });
    let ran = 0;
    for (const name of ["plain", "O'Brien $(exit 3) `x`", "Emek\u2019in \u2018dosyas\u0131\u201a\u201b"]) {
      const dir = join(home, name);
      mkdirSync(dir);
      const file = join(dir, "agent.token");
      writeFileSync(file, "the-token");
      const text = connectText(url, file);
      assert.ok(!JSON.stringify(text).includes("the-token"));
      assert.deepEqual(JSON.parse(text.json), { mcpServers: { verax: { url, headers: { Authorization: "Bearer <token from your issuer>" } } } });

      const sh = show("bash", ["-c", `claude() { printf '%s\\n' "$@"; }\n${text.sh}`]);
      if (sh.error === undefined) {
        assert.deepEqual(sh.stdout.trimEnd().split("\n"), wanted, `sh, ${name}: ${sh.stderr}`);
        ran += 1;
      }
      // The script goes in as a file with a mark that says it is UTF-8, as PowerShell 5 needs to be told.
      const script = join(home, "show.ps1");
      writeFileSync(script, `\ufefffunction claude { $args | ForEach-Object { [Console]::Out.WriteLine($_) } }\n${text.powershell}\n`);
      const ps = show(process.platform === "win32" ? "powershell" : "pwsh", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script]);
      if (ps.error === undefined) {
        assert.deepEqual(ps.stdout.trimEnd().split(/\r?\n/), wanted, `PowerShell, ${name}: ${ps.stderr}`);
        ran += 1;
      }
    }
    assert.ok(ran >= 3, "no shell to run them in");
  });

  it("C2 the address is told only when the body listens there and its tokens are made for it", () => {
    const at = (address: string, port = 8787) => ({ address, port, family: address.includes(":") ? "IPv6" : "IPv4" });
    const here = "http://127.0.0.1:8787";
    for (const [listening, audience, url] of [
      [at("127.0.0.1"), here, `${here}/mcp`],
      [at("127.0.0.1"), `${here}/`, `${here}/mcp`],
      [at("127.0.0.1"), `${here}/mcp`, `${here}/mcp`],
      [at("127.0.0.1"), `${here}/mcp/`, `${here}/mcp`],
      [at("::1"), "http://[::1]:8787", "http://[::1]:8787/mcp"],
      [at("::1"), here, null],
      [at("127.0.0.1"), "http://[::1]:8787", null],
      [at("127.0.0.1"), "http://localhost:8787", null],
      [at("127.0.0.1"), "https://127.0.0.1:8787", null],
      [at("127.0.0.1"), `${here}//`, null],
      [at("127.0.0.1"), `${here}/other`, null],
      [at("127.0.0.1"), `${here}/mcp?x=1`, null],
      [at("127.0.0.1", 8788), here, null],
      [at("127.0.0.1"), "https://body.example.test", null],
      [at("127.0.0.2"), "http://127.0.0.2:8787", null],
      [at("0.0.0.0"), "http://0.0.0.0:8787", null],
      [at("192.0.2.1"), "http://192.0.2.1:8787", null],
      [null, here, null],
      ["a-pipe", here, null],
    ] as const) {
      assert.equal(localMcpUrl(listening, audience), url, `${JSON.stringify(listening)} for ${audience}`);
    }
  });

  it("C3 a body set up by `verax init --local` tells the panel where it is, and an agent gets in with that", async () => {
    const [port, panelPort] = [await freePort(), await freePort()];
    const made = await init("local", port);
    const token = join(made.dir, "local-issuer", "agent.token");
    assert.deepEqual([made.env.VERAX_LOCAL, made.env.VERAX_INSTALLED, made.env.VERAX_AGENT_TOKEN_FILE], ["1", undefined, token]);
    const loaded = loadConfig({
      ...made.env,
      VERAX_OPERATOR_PANEL_PORT: String(panelPort),
      VERAX_OPERATOR_DOOR: "https://door.example.test",
      VERAX_OPERATOR_BIND: `${V4}:${await freePort()}`,
    });
    assert.ok(loaded.ok, JSON.stringify(loaded));
    const passkey = mintSoftwarePasskey();
    save(made.dir, passkey, "panel");
    const phone = mintSoftwarePasskey();
    save(made.dir, phone);
    const server = await listen(loaded.value);
    try {
      const seat = (listener: ReturnType<typeof operatorPanelOf>, at: { origin: string; rpID: string }): Seat => ({
        port: (listener!.address() as AddressInfo).port,
        origin: at.origin,
        rpID: at.rpID,
      });
      const panel = seat(operatorPanelOf(server), loaded.value.operatorPanel!);
      const health = await call(panel, "GET", "/api/health", { token: await session(panel, passkey) });
      const url = `http://127.0.0.1:${port}/mcp`;
      assert.deepEqual([health.status, health.body.mode, health.body.connect], [200, "local", { mcpUrl: url, tokenFile: token }]);
      const secret = readFileSync(token, "utf8").trim();
      assert.ok(secret.length > 40 && !JSON.stringify(health.body).includes(secret));

      const listed = await fetch(url, {
        method: "POST",
        headers: { authorization: `Bearer ${secret}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(listed.status, 200);
      assert.match(await listed.text(), /memory\.get/);

      // Neither of the other listeners says where the token is.
      const door = seat(operatorDoorOf(server), loaded.value.operatorDoor!);
      assert.equal((await call(door, "GET", "/api/health", { token: await session(door, phone) })).status, 404);
      const open = await (await fetch(`http://127.0.0.1:${port}/healthz`, { headers: { authorization: `Bearer ${secret}` } })).text();
      assert.ok(!open.includes("agent.token") && !open.includes("connect"), open);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("C4 an installed body names the place the token is moved to, and none when that is not known", async () => {
    const port = await freePort();
    const moved = join(home, "the-user", ".verax", "agent.token");
    const made = await init("installed", port, { quiet: true, installed: true, displayTokenPath: moved });
    assert.deepEqual([made.env.VERAX_LOCAL, made.env.VERAX_INSTALLED, made.env.VERAX_AGENT_TOKEN_FILE], [undefined, "1", moved]);
    // Only named: the token is still written where the installer takes it from.
    assert.ok(existsSync(join(made.dir, "local-issuer", "agent.token")) && !existsSync(moved));
    const unknown = await init("unknown", port, { quiet: true, installed: true, displayTokenPath: "" });
    assert.equal(unknown!.env.VERAX_AGENT_TOKEN_FILE, undefined);
    assert.ok(!readFileSync(join(unknown!.dir, "verax.env"), "utf8").includes("AGENT_TOKEN"));

    const read = (env: NodeJS.ProcessEnv) => {
      const loaded = loadConfig({ ...made.env, VERAX_INSTALLED: undefined, VERAX_AGENT_TOKEN_FILE: undefined, ...env });
      assert.ok(loaded.ok);
      return [loaded.value.installed, loaded.value.local, loaded.value.agentTokenFile];
    };
    assert.deepEqual(read({}), [false, false, null]);
    assert.deepEqual(read({ VERAX_AGENT_TOKEN_FILE: "  " }), [false, false, null]);
    assert.deepEqual(read({ VERAX_LOCAL: "1", VERAX_AGENT_TOKEN_FILE: moved }), [false, true, moved]);
    assert.deepEqual(read({ VERAX_LOCAL: "yes" }), [false, false, null]);
  });

  it("C5 both setup commands print the text the panel makes", async () => {
    const made = await init("printed", 18787);
    if (made) {
      const text = connectText("http://127.0.0.1:18787/mcp", join(made.dir, "local-issuer", "agent.token").replaceAll("\\", "/"));
      for (const part of [`Claude Code (sh):\n${text.sh}\n`, `Claude Code (PowerShell):\n${text.powershell}\n`, `mcp.json:\n${text.json}\n`]) {
        assert.ok(made.out.includes(part), made.out);
      }
    }
    const info = { codeDir: "/opt/verax", stateDir: "/var/lib/verax", tokenPath: "/home/o'brien/.verax/agent.token", port: 8787 };
    const text = connectText("http://127.0.0.1:8787/mcp", info.tokenPath);
    for (const [platform, command] of [["linux", text.sh], ["darwin", text.sh], ["win32", text.powershell]] as const) {
      assert.ok(successText(platform, info).includes(`Claude Code:\n${command}\n\nCursor / generic mcp.json:\n${text.json}\n`), platform);
    }
  });
});
