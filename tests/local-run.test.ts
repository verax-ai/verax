/**
 * `verax install` in a person's own account and `verax panel`: what is
 * written, what is left alone, and what the person is told. The person is a
 * stream that types and reads; the body, its files and its listeners are real.
 */
import { strict as assert } from "node:assert";
import { fork, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, createPrivateKey } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { decodeJwt, decodeProtectedHeader, exportPKCS8, generateKeyPair, importPKCS8, SignJWT } from "jose";

import { runCli } from "../packages/body/src/cli.ts";
import { runInitLocal } from "../packages/body/src/init-local.ts";
import { closedNode, posixRootOwnedLine, windowsInvokingSid } from "../packages/body/src/install.ts";
import { choosePorts, parseLocalFlags, typed, type LocalFlags } from "../packages/body/src/local-run.ts";
import { localDir, readLocalState, wholeSetup, type LocalSetup } from "../packages/body/src/local-state.ts";
import { makePanelIdentity, panelRecordText, signPanelIdentity, type PanelRecord } from "../packages/body/src/panel-identity.ts";
import { careForToken } from "../packages/body/src/local-token.ts";
import { browserOpener } from "../packages/body/src/open-browser.ts";
import { credentialsPath, readCredentials, removeCredential } from "../packages/body/src/operator-credentials.ts";
import { pairingPath } from "../packages/body/src/operator-pairing.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { CTRL_C, CTRL_D, ENTER, sit, type Person } from "./local-person.ts";
import { bind, freePort, release, V4, V6, noV6 } from "./loopback-ports.ts";
import { call, panelAt, save, signIn, type Seat } from "./panel-seat.ts";
import { mintSoftwarePasskey, registerWithSoftwarePasskey, type SoftwarePasskey } from "./software-passkey.ts";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "packages", "body", "src", "cli.ts");
const root = mkdtempSync(join(tmpdir(), "verax-local-run-"));
const drop = (dir: string): void => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
after(() => drop(root));

let homes = 0;
const newHome = (name = "home"): string => {
  const home = join(root, `${name}-${(homes += 1)}`);
  mkdirSync(home);
  return home;
};

// The start loads the setup's env file into the process. No test may lean on the one before.
const before = { ...process.env };
afterEach(() => {
  for (const name of Object.keys(process.env)) if (!(name in before)) delete process.env[name];
  Object.assign(process.env, before);
});

// The runner listens for the same signals in this process and ends its tests on one. It is not to hear these.
type Signal = "SIGINT" | "SIGTERM" | "SIGHUP";
let others: Set<unknown>;
beforeEach(() => {
  others = new Set((["SIGINT", "SIGTERM", "SIGHUP"] as const).flatMap((name) => process.rawListeners(name)));
});
const send = (signal: Signal): void => {
  const own = process.rawListeners(signal).filter((listener) => !others.has(listener));
  assert.ok(own.length > 0, `nobody listens for ${signal}`);
  for (const listener of own) (listener as (name: Signal) => void).call(process, signal);
};

const ports = async (): Promise<{ port: number; panelPort: number }> => {
  const port = await freePort();
  return { port, panelPort: await freePort(port) };
};

const seatAt = (port: number): Seat => {
  const { origin, rpID } = panelAt(port);
  return { port, origin, rpID };
};

async function enroll(seat: Seat, code: string, passkey: SoftwarePasskey): Promise<number> {
  const options = await call(seat, "POST", "/api/enroll/options", { body: { code } });
  if (options.status !== 200) return options.status;
  const response = registerWithSoftwarePasskey(passkey, { challenge: options.body.challenge as string, rpID: seat.rpID, origin: seat.origin });
  return (await call(seat, "POST", "/api/enroll", { body: { code, response } })).status;
}

const tokenOf = (home: string): string => join(localDir(home), "local-issuer", "agent.token");

/** An agent's call of a tool, which the ledger then has a decision for. */
async function agentCalls(port: number, token: string): Promise<number> {
  const answer = await fetch(`http://${V4}:${port}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "memory.get", arguments: { key: "notes" } } }),
  });
  await answer.text();
  return answer.status;
}

/** Every file below `dir` with its bytes, and every directory and link. */
function everything(dir: string): Record<string, string> {
  const found: Record<string, string> = {};
  if (!existsSync(dir)) return found;
  for (const name of readdirSync(dir, { recursive: true, encoding: "utf8" }).sort()) {
    const path = join(dir, name);
    const stat = lstatSync(path);
    found[name] = stat.isFile() ? createHash("sha256").update(readFileSync(path)).digest("hex") : stat.isDirectory() ? "directory" : "link";
  }
  return found;
}

async function verifies(dir: string): Promise<void> {
  let said = "";
  assert.equal(await runVerify([dir], (s) => (said += `${s}\n`)), 0, said);
}

async function once(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ port: number; close: () => Promise<void> }> {
  const port = await freePort();
  const server = createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, V4, () => resolve());
  });
  return {
    port,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

function identityPanel(privateKeyPem: string) {
  const key = createPrivateKey(privateKeyPem);
  return (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      if (req.method !== "POST" || req.url !== "/api/identity") {
        res.writeHead(404).end();
        return;
      }
      try {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce?: unknown };
        const origin = typeof req.headers.origin === "string" ? req.headers.origin : "";
        if (typeof posted.nonce !== "string" || origin === "") {
          res.writeHead(400).end();
          return;
        }
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ signature: signPanelIdentity(key, posted.nonce, origin) }));
      } catch {
        res.writeHead(400).end();
      }
    });
  };
}

function writeRecord(path: string, record: PanelRecord): void {
  writeFileSync(path, panelRecordText(record));
}

/** A setup made ahead of the test, never started. */
async function setUp(home: string, at: { port: number; panelPort: number }, more: string[] = []): Promise<LocalSetup> {
  let said = "";
  const quiet = { write: (s: string) => (said += s) };
  mkdirSync(dirname(localDir(home)), { recursive: true });
  const args = ["--local", localDir(home), "--port", `${at.port}`, "--panel-port", `${at.panelPort}`, ...more];
  assert.equal(await runInitLocal(args, { stdout: quiet, stderr: quiet }, { quiet: true }), 0, said);
  const setup = wholeSetup(localDir(home));
  assert.ok(typeof setup !== "string", String(setup));
  return setup;
}

/** Ctrl+C, and what is left behind: no lock, and a ledger that reads back. */
async function leaves(person: Person, home: string): Promise<void> {
  person.press(CTRL_C);
  assert.equal(await person.exit, 0, person.shown());
  assert.ok(!existsSync(join(localDir(home), "ledger.lock")), "the lock was left");
}

describe("Verax in a person's own account", () => {
  it("L1 L2 one command, one Enter, one code: the panel is open, and tomorrow the same command goes on", { timeout: 180_000 }, async () => {
    const home = newHome();
    const dir = localDir(home);
    const at = await ports();
    const person = sit(home, "install", at);
    await person.sees("Press Enter to go on");
    assert.ok(!existsSync(join(home, ".verax")), "something was written before the answer");
    assert.ok(person.shown().includes(dir), person.shown());
    person.press(ENTER);
    const code = (await person.sees(/Code: +(\d{8})\n/))[1]!;
    assert.deepEqual(person.opened, [at.panelPort]);
    assert.ok(!person.shown().includes("earlier code"), person.shown());
    assert.ok(person.shown().includes(`http://localhost:${at.panelPort}/`));
    assert.equal((await fetch(`http://${V4}:${at.port}/healthz`)).status, 200);
    for (const name of Object.keys(everything(dir))) {
      const path = join(dir, name);
      if (lstatSync(path).isFile()) assert.ok(!readFileSync(path, "utf8").includes(code), `${name} has the code`);
    }

    const seat = seatAt(at.panelPort);
    const [lost, mine] = [mintSoftwarePasskey(), mintSoftwarePasskey()];
    // The code goes into the browser. Typed here it says so, and is still good.
    person.press(`${code}${ENTER}`);
    await person.sees("The code goes into the panel, in the browser");
    assert.equal(await enroll(seat, code, lost), 200);
    assert.equal((await signIn(seat, lost)).status, 200);
    person.press(ENTER);
    await person.sees(`Panel:    http://localhost:${at.panelPort}/`, 2);
    assert.equal(person.opened.length, 2, "Enter opens the panel again once there is a passkey");
    assert.equal(person.shown().match(/Code: /g)?.length, 1);
    // A second passkey, and the first one removed: the rows stay for the ledger's sake.
    person.press(`"Code"${ENTER}`);
    const another = (await person.sees(/Code: +(\d{8})\n/, 2))[1]!;
    assert.equal(person.opened.length, 2);
    assert.equal(await enroll(seat, another, mine), 200);
    assert.equal(removeCredential(dir, lost.id), "removed");
    assert.deepEqual(readCredentials(dir, "panel").map((row) => row.id), [mine.id]);
    const token = readFileSync(tokenOf(home), "utf8");
    assert.equal(await agentCalls(at.port, token), 200);
    await leaves(person, home);
    await verifies(dir);

    const kept = everything(dir);
    for (const command of ["install", "panel"] as const) {
      const again = sit(home, command, command === "install" ? { port: at.port } : {});
      await again.sees("To open the panel again");
      assert.ok(!/Code:|Press Enter to go on/.test(again.shown()), again.shown());
      assert.deepEqual(again.opened, [at.panelPort]);
      assert.equal((await signIn(seat, mine)).status, 200);
      assert.equal(await agentCalls(at.port, token), 200);
      await leaves(again, home);
    }
    const now = everything(dir);
    for (const [name, hash] of Object.entries(kept)) {
      if (/\.pem$|jwks\.json$|agent\.token$|verax\.env$|policy\.json$/.test(name)) assert.equal(now[name], hash, `${name} changed`);
    }
    await verifies(dir);
  });

  it("L1b Enter before there is a passkey gives a new code, and the earlier one is spent", { timeout: 60_000 }, async () => {
    const home = newHome();
    const at = await ports();
    const person = sit(home, "install", at);
    await person.sees("Press Enter to go on");
    person.press(ENTER);
    const first = (await person.sees(/Code: +(\d{8})\n/))[1]!;
    person.press(ENTER);
    const second = (await person.sees(/Code: +(\d{8})\n/, 2))[1]!;
    assert.equal((await person.sees("The earlier code no longer works")).length, 1);
    assert.notEqual(first, second);
    const passkey = mintSoftwarePasskey();
    assert.equal(await enroll(seatAt(at.panelPort), first, passkey), 403);
    assert.equal(await enroll(seatAt(at.panelPort), second, passkey), 200);
    assert.equal(await agentCalls(at.port, readFileSync(tokenOf(home), "utf8")), 200);
    // The end of the input is not the end of the body.
    person.press(CTRL_D);
    await new Promise((next) => setTimeout(next, 300));
    assert.equal((await fetch(`http://${V4}:${at.port}/healthz`)).status, 200);
    send("SIGTERM");
    assert.equal(await person.exit, 0);
    await verifies(localDir(home));
  });

  it("L3 a second window opens the panel that is there, and waits for one that is coming or going", { timeout: 120_000 }, async () => {
    const home = newHome();
    const dir = localDir(home);
    const at = await ports();
    const first = sit(home, "install", at);
    await first.sees("Press Enter to go on");
    first.press(ENTER);
    await first.sees(/Code: +\d{8}/);
    const lock = join(dir, "ledger.lock");
    const holder = JSON.parse(readFileSync(lock, "utf8")) as Record<string, unknown>;
    assert.deepEqual([holder.port, holder.panelPort], [at.port, at.panelPort]);

    const second = sit(home, "panel");
    assert.equal(await second.exit, 0, second.shown());
    assert.deepEqual(second.opened, [at.panelPort]);
    assert.match(second.shown(), new RegExp(`already running, in another window \\(process ${process.pid}\\)`));
    assert.ok(!/Code: /.test(second.shown()));
    // The code may have run out in the other window: this one says what makes the next.
    const typed = second.shown().split(/\r?\n/).filter((line) => line.includes("operator enroll"));
    assert.equal(typed.length, 1, second.shown());
    assert.ok(typed[0]!.includes(" --panel --state ") && typed[0]!.includes(dir), typed[0]);
    assert.equal(JSON.parse(readFileSync(lock, "utf8")).token, holder.token);
    const other = sit(home, "install", { port: at.port + 1 });
    assert.equal(await other.exit, 78);
    assert.match(other.shown(), /--port is for a new setup/);
    assert.deepEqual(other.opened, []);

    // Still starting: the lock is held and names no port yet.
    writeFileSync(lock, `${JSON.stringify({ ...holder, port: undefined, panelPort: undefined })}\n`);
    const never = sit(home, "panel", {}, { waits: { unfinishedMs: 0, portlessMs: 0, stepMs: 10 } });
    assert.equal(await never.exit, 78);
    assert.match(never.shown(), /has not finished/);
    const early = sit(home, "panel");
    await new Promise((next) => setTimeout(next, 300));
    assert.deepEqual(early.opened, []);
    writeFileSync(lock, `${JSON.stringify(holder)}\n`);
    assert.equal(await early.exit, 0);
    assert.deepEqual(early.opened, [at.panelPort]);

    // Stopping, with a request that is still on its way: the ports are gone from the lock at once.
    const slow = request({ host: V4, port: at.panelPort, method: "POST", path: "/api/signin/options", headers: { host: `localhost:${at.panelPort}`, origin: `http://localhost:${at.panelPort}`, "content-length": 10 } });
    slow.on("error", () => {});
    slow.write("{");
    await new Promise((next) => setTimeout(next, 200));
    first.press(CTRL_C);
    await first.sees("Verax is stopping");
    const closing = JSON.parse(readFileSync(lock, "utf8")) as Record<string, unknown>;
    assert.deepEqual([closing.token, closing.port, closing.panelPort], [holder.token, undefined, undefined]);
    const next = sit(home, "panel");
    assert.equal(await first.exit, 0);
    await next.sees(/Code: +\d{8}/);
    assert.ok(!next.shown().includes("already running"), next.shown());
    await leaves(next, home);
    slow.destroy();
  });

  it("L5 any other answer writes nothing", async () => {
    for (const keys of [`no${ENTER}`, `yes${ENTER}`, CTRL_C, CTRL_D]) {
      const home = newHome();
      const person = sit(home);
      await person.sees("Press Enter to go on");
      person.press(keys);
      assert.equal(await person.exit, 1, JSON.stringify(keys));
      assert.deepEqual([readdirSync(home), person.opened], [[], []]);
    }
    const home = newHome();
    const panel = sit(home, "panel");
    assert.equal(await panel.exit, 78);
    assert.match(panel.shown(), /not set up in your account.*verax install/);
    assert.deepEqual(readdirSync(home), []);
  });

  it("L6d the two ports are never the same one, whichever of them was named", async () => {
    const free = await choosePorts({});
    assert.ok(typeof free !== "string");
    // Each is the first one the other would have taken.
    const byPort = await choosePorts({ port: free.panelPort });
    const byPanel = await choosePorts({ panelPort: free.port });
    assert.ok(typeof byPort !== "string" && typeof byPanel !== "string");
    assert.ok(byPort.port === free.panelPort && byPort.panelPort > byPort.port, JSON.stringify(byPort));
    assert.ok(byPanel.panelPort === free.port && byPanel.port > byPanel.panelPort, JSON.stringify(byPanel));
  });

  it("L6 a new setup takes ports that are free, and a port that was named is taken or refused", { timeout: 60_000 }, async () => {
    const held = [await bind(8787, V4).catch(() => null), await bind(8790, V4).catch(() => null)];
    try {
      const home = newHome();
      const person = sit(home);
      await person.sees("Press Enter to go on");
      person.press(ENTER);
      await person.sees(/Code: +\d{8}/);
      const setup = wholeSetup(localDir(home));
      assert.ok(typeof setup !== "string");
      assert.ok(setup.port > 8787 && setup.panelPort > 8790 && setup.port !== setup.panelPort, JSON.stringify(setup));
      const token = readFileSync(setup.tokenFile, "utf8");
      const claims = decodeJwt(token);
      assert.equal(claims.aud, `http://${V4}:${setup.port}`);
      assert.equal(claims.exp! - claims.iat!, 90 * 86_400);
      assert.equal(await agentCalls(setup.port, token), 200);
      await leaves(person, home);

      const busy = await bind(0, V4);
      const { port } = busy.address() as { port: number };
      for (const flags of [{ port }, { panelPort: port }]) {
        const refused = sit(newHome(), "install", flags);
        await refused.sees("Press Enter to go on");
        refused.press(ENTER);
        assert.equal(await refused.exit, 78);
        assert.ok(refused.shown().includes(`port-busy:${port}`));
      }
      // The setup has its port already, and another program took it since. The command it names gives it another.
      const spare = await freePort(port);
      for (const mine of [{ port, panelPort: spare }, { port: spare, panelPort: port }]) {
        const later = newHome("later on");
        const dir = localDir(later);
        await setUp(later, mine);
        const passkey = mintSoftwarePasskey();
        save(dir, passkey, "panel");
        const taken = sit(later);
        assert.equal(await taken.exit, 78, taken.shown());
        assert.ok(taken.shown().includes(`Port ${port} is in use by another program. Close that program`), taken.shown());
        assert.ok(!existsSync(join(dir, "ledger.lock")));
        const [, newPort, newPanelPort] = /init --local .* --force --port (\d+) --panel-port (\d+)\n/.exec(taken.shown())!.map(Number);
        assert.deepEqual([newPort === mine.port, newPanelPort === mine.panelPort], [mine.port !== port, mine.panelPort !== port]);
        assert.ok(taken.shown().includes(`Lines that you added to ${join(dir, "verax.env")} are lost: copy them first`), taken.shown());
        await setUp(later, { port: newPort!, panelPort: newPanelPort! }, ["--force"]);
        const moved = sit(later);
        await moved.sees("To open the panel again");
        assert.equal((await signIn(seatAt(newPanelPort!), passkey)).status, 200);
        assert.equal(await agentCalls(newPort!, readFileSync(tokenOf(later), "utf8")), 200);
        await leaves(moved, later);
        await verifies(dir);
      }
      await release(busy);
    } finally {
      for (const server of held) if (server) await release(server);
    }
  });

  it("L6b the panel's port has to be free on [::1] too", { skip: noV6 }, async () => {
    const port = await freePort();
    const held = await bind(port, V6);
    const person = sit(newHome(), "install", { panelPort: port });
    await person.sees("Press Enter to go on");
    person.press(ENTER);
    assert.equal(await person.exit, 78);
    assert.ok(person.shown().includes(`port-busy:${port}`));
    await release(held);
  });

  it("L6c the flags of the protected install are not taken for a setup in this account", () => {
    assert.deepEqual(parseLocalFlags([]), {});
    assert.deepEqual(parseLocalFlags(["--port", "9000", "--panel-port", "9001", "--days", "7"]), { port: 9000, panelPort: 9001, days: 7 });
    assert.deepEqual(parseLocalFlags(["--panel-port", "8787"]), { panelPort: 8787 }, "8787 is free for the panel when no port is named");
    for (const argv of [["--force"], ["--from-tarballs", "x"], ["--operator-door", "https://a.example"], ["--port", "9000", "--force"], ["extra"]]) {
      assert.equal(parseLocalFlags(argv), null, argv.join(" "));
    }
    for (const argv of [["--port"], ["--port", "80"], ["--port", "x"], ["--days", "0"], ["--days", "91"], ["--panel-port", "80"], ["--panel-port", ""], ["--port", "9000", "--panel-port", "9000"]]) {
      const parsed = parseLocalFlags(argv);
      assert.ok(parsed !== null && "error" in parsed, argv.join(" "));
      assert.ok(!parsed.error.includes("VERAX_"), parsed.error);
    }
    assert.equal(typed("panel", "/usr/lib/node_modules/@verax-ai/body/dist/cli.js"), "verax panel");
    for (const entry of ["C:\\Users\\a\\AppData\\Local\\npm-cache\\_npx\\12ab\\node_modules\\@verax-ai\\body\\dist\\cli.js", "/home/a/.npm/_npx/12ab/node_modules/.bin/verax"]) {
      assert.equal(typed("install", entry), "npx @verax-ai/body install");
    }
  });

  it("L4 where no person sits at a terminal the two commands write nothing", { timeout: 60_000 }, async (t) => {
    const home = newHome();
    const env = { ...process.env, HOME: home, USERPROFILE: home };
    for (const [args, said] of [
      [["install"], "verax install needs an elevated shell (Administrator / root)\n"],
      [["install", "--port", "9000"], "verax install needs an elevated shell (Administrator / root)\n"],
      [["panel"], "verax panel needs a terminal: it shows a one-time code there\n"],
      [["panel", "--port"], "flag-unknown:--port\n"],
    ] as const) {
      const ran = spawnSync(process.execPath, ["--experimental-strip-types", cli, ...args], { env, encoding: "utf8", windowsHide: true, input: "\n" });
      if (/the verax code at .+ can be changed by/.test(ran.stderr)) return t.skip("run elevated, the command stops at the sources of this checkout");
      assert.deepEqual([ran.status, ran.stderr, ran.stdout], [args[0] === "install" ? 77 : 78, said, ""], args.join(" "));
    }
    assert.ok(!existsSync(join(home, ".verax")));
  });

  it("L4b at a terminal the command line says what it does not do, and where the own setup is", async () => {
    const home = newHome();
    const own = [process.stdin, process.stdout].map((stream) => [stream, Object.getOwnPropertyDescriptor(stream, "isTTY")] as const);
    const ask = async (argv: string[], elevated: boolean, trusted = true, tty = true): Promise<[number, string]> => {
      for (const [stream] of own) Object.defineProperty(stream, "isTTY", { value: tty, configurable: true });
      let said = "";
      const hooks = { elevated: () => elevated, codeProbe: () => !trusted, execPathProbe: () => false, execArgv: [], stdout: { write: () => true }, stderr: { write: (s: string) => ((said += s), true) } };
      return [await runCli(argv, hooks), said];
    };
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    // The runner of the suite sets one, and an elevated command refuses to run with any.
    const nodeOptions = process.env.NODE_OPTIONS;
    delete process.env.NODE_OPTIONS;
    try {
      assert.deepEqual(await ask(["panel", "--port"], false), [78, "flag-unknown:--port\n"]);
      assert.deepEqual(await ask(["panel"], true), [78, "verax panel runs in your own account: type it in a window that is not elevated\n"]);
      assert.deepEqual(await ask(["install", "--port", "80"], false), [78, "--port wants an integer from 1024 to 65535\n"]);
      const other = "To set Verax up in your own account instead, type verax install in a window that is not elevated.";
      const refused = await ask(["install"], true, false);
      assert.deepEqual([refused[0], refused[1].trimEnd().split("\n").at(-1)], [78, other]);
      assert.ok(!(await ask(["approve"], true, false))[1].includes(other));
      const [code, plain] = await ask(["uninstall"], false);
      assert.ok(code !== 0 && !plain.includes(".verax"), plain);
      mkdirSync(localDir(home), { recursive: true });
      assert.deepEqual(await ask(["uninstall"], false), [code, `${plain}The setup in your own account is in ${localDir(home)}. To remove it and its records, close its window and delete that directory.\n`]);
      assert.deepEqual(await ask(["uninstall"], false, true, false), [code, plain]);
      assert.deepEqual(readdirSync(localDir(home)), []);
    } finally {
      if (nodeOptions !== undefined) process.env.NODE_OPTIONS = nodeOptions;
      for (const [stream, was] of own) {
        if (was) Object.defineProperty(stream, "isTTY", was);
        else delete (stream as { isTTY?: boolean }).isTTY;
      }
    }
  });

  it("L7 a setup that is not whole is named and not one byte of it changes", { timeout: 120_000 }, async () => {
    const good = newHome("whole");
    const at = await ports();
    const setup = await setUp(good, at);
    save(setup.dir, mintSoftwarePasskey(), "panel");
    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    const strange = await exportPKCS8(privateKey);
    const edit = (path: string, change: (text: string) => string) => writeFileSync(path, change(readFileSync(path, "utf8")));
    const issuer = (dir: string, name: string): string => join(dir, "local-issuer", name);
    const env = (dir: string): string => join(dir, "verax.env");
    const swapForDirectory = (path: string): void => {
      rmSync(path);
      mkdirSync(path);
    };
    const cases: Record<string, [(dir: string) => void, RegExp]> = {
      "only the directory": [(dir) => { drop(dir); mkdirSync(dir); }, /local-issuer is missing/],
      "no key": [(dir) => rmSync(issuer(dir, "key.pem")), /key\.pem is missing/],
      "no public key": [(dir) => rmSync(issuer(dir, "jwks.json")), /jwks\.json is missing/],
      "no token": [(dir) => rmSync(issuer(dir, "agent.token")), /agent\.token is missing/],
      "a policy with a slip in it": [(dir) => writeFileSync(join(dir, "policy.json"), '{"version": 1,'), /policy\.json cannot be read: .*JSON/],
      "no env file": [(dir) => rmSync(env(dir)), /verax\.env is missing/],
      "no policy": [(dir) => rmSync(join(dir, "policy.json")), /policy\.json is missing/],
      "another policy": [(dir) => edit(env(dir), (t) => t.replace(/VERAX_POLICY_FILE=.*/, `VERAX_POLICY_FILE=${join(root, "open.json")}`)), /VERAX_POLICY_FILE points at another place/],
      "the token is a directory": [(dir) => swapForDirectory(issuer(dir, "agent.token")), /agent\.token is not a file/],
      "a line of something else": [(dir) => edit(env(dir), (t) => `${t}PATH=/tmp\n`), /env file refuses PATH/],
      "a setting without its sign": [(dir) => edit(env(dir), (t) => `# a note\n\n${t}VERAX_RETAIN_INPUTS all\n`), /verax\.env: line \d+ is not a setting/],
      "no address": [(dir) => edit(env(dir), (t) => t.replace(/VERAX_BIND=.*\n/, "").replace(/(VERAX_AUDIENCE=.*:)\d+/, "$18787")), /VERAX_BIND and VERAX_AUDIENCE/],
      "a port with a letter in it": [(dir) => edit(env(dir), (t) => t.replace(/(VERAX_BIND=.*:).*/, "$187B7").replace(/(VERAX_AUDIENCE=.*:)\d+/, "$18787")), /VERAX_BIND and VERAX_AUDIENCE/],
      "a port only an administrator can open": [(dir) => edit(env(dir), (t) => t.replace(/(VERAX_BIND=.*:|VERAX_AUDIENCE=.*:)\d+/g, "$11023")), /VERAX_BIND and VERAX_AUDIENCE/],
      "a port that is none": [(dir) => edit(env(dir), (t) => t.replace(/(VERAX_BIND=.*:|VERAX_AUDIENCE=.*:)\d+/g, "$165536")), /VERAX_BIND and VERAX_AUDIENCE/],
      "no panel port": [(dir) => edit(env(dir), (t) => t.replace(/VERAX_OPERATOR_PANEL_PORT=.*\n/, "")), /names no port for the panel; add a line VERAX_OPERATOR_PANEL_PORT=8790/],
      "a panel port that is none": [(dir) => edit(env(dir), (t) => t.replace(/(VERAX_OPERATOR_PANEL_PORT=).*/, "$180")), /VERAX_OPERATOR_PANEL_PORT/],
      "another directory": [(dir) => edit(env(dir), (t) => t.replace(/VERAX_STATE_DIR=.*/, `VERAX_STATE_DIR=${root}`)), /VERAX_STATE_DIR points at another place/],
      "another audience": [(dir) => edit(env(dir), (t) => t.replace(/(VERAX_AUDIENCE=.*:)\d+/, "$11")), /VERAX_BIND and VERAX_AUDIENCE/],
      "every address": [(dir) => edit(env(dir), (t) => t.replace(/VERAX_BIND=127\.0\.0\.1/, "VERAX_BIND=0.0.0.0")), /needs a loopback bind/],
      "not a local setup": [(dir) => edit(env(dir), (t) => t.replace("VERAX_LOCAL=1\n", "")), /not one of a setup in your own account|VERAX_/],
      "another key": [(dir) => writeFileSync(issuer(dir, "key.pem"), strange), /are not one key/],
      "a key that is none": [(dir) => writeFileSync(issuer(dir, "key.pem"), "x"), /are not one key/],
      "passkeys that do not parse": [(dir) => writeFileSync(credentialsPath(dir), "{"), /passkey that cannot be read/],
      "one passkey that cannot be read": [
        (dir) => edit(credentialsPath(dir), (t) => JSON.stringify({ credentials: [...JSON.parse(t).credentials, { id: "x" }] })),
        /passkey that cannot be read/,
      ],
      "a lock that cannot be understood": [(dir) => writeFileSync(join(dir, "ledger.lock"), "{"), /ledger\.lock cannot be understood/],
    };
    for (const [name, [spoil, said]] of Object.entries(cases)) {
      const home = newHome();
      cpSync(join(good, ".verax"), join(home, ".verax"), { recursive: true });
      const dir = localDir(home);
      if (existsSync(env(dir))) edit(env(dir), (t) => t.replaceAll(setup.dir, dir));
      assert.ok(typeof wholeSetup(dir) !== "string", `${name}: ${String(wholeSetup(dir))}`);
      spoil(dir);
      const kept = everything(dir);
      for (const command of ["install", "panel"] as const) {
        const person = sit(home, command);
        assert.equal(await person.exit, 78, `${name}: ${person.shown()}`);
        assert.match(person.shown(), said, name);
        assert.match(person.shown(), /Nothing was changed/);
        assert.deepEqual(person.opened, []);
      }
      assert.deepEqual(everything(dir), kept, name);
    }
  });

  it("L7c a body that does not start says why, and leaves no lock", { timeout: 60_000 }, async () => {
    const home = newHome();
    const setup = await setUp(home, await ports());
    writeFileSync(join(setup.dir, "ledger-manifest.json"), "{");
    const person = sit(home);
    assert.equal(await person.exit, 78);
    assert.match(person.shown(), /Verax could not start: ledger-manifest-corrupt.*\nThe files of this setup are in .*local\.\n/);
    assert.deepEqual([existsSync(join(setup.dir, "ledger.lock")), person.opened], [false, []]);
  });

  it("L7d a code that cannot be written is said, and the body goes on", { timeout: 60_000 }, async () => {
    const home = newHome();
    const at = await ports();
    const setup = await setUp(home, at);
    mkdirSync(join(pairingPath(setup.dir), "in-the-way"), { recursive: true });
    const person = sit(home);
    await person.sees("A code for the panel could not be written: ");
    assert.equal(await agentCalls(at.port, readFileSync(setup.tokenFile, "utf8")), 200);
    person.press(ENTER);
    await person.sees("A code for the panel could not be written: ", 2);
    drop(pairingPath(setup.dir));
    person.press(`code${ENTER}`);
    const code = (await person.sees(/Code: +(\d{8})\n/))[1]!;
    assert.ok(!person.shown().includes("earlier code"), person.shown());
    assert.equal(await enroll(seatAt(at.panelPort), code, mintSoftwarePasskey()), 200);
    await leaves(person, home);
    await verifies(setup.dir);
  });

  it("L7b a directory reached through a link is not one of this account's", async (t) => {
    const good = newHome("linked");
    await setUp(good, await ports());
    const home = newHome();
    mkdirSync(join(home, ".verax"));
    try {
      symlinkSync(localDir(good), localDir(home), process.platform === "win32" ? "junction" : "dir");
    } catch {
      return t.skip("no links here");
    }
    const kept = everything(localDir(good));
    const person = sit(home);
    assert.equal(await person.exit, 78);
    assert.match(person.shown(), /is a symbolic link/);
    assert.deepEqual(everything(localDir(good)), kept);
  });

  it("L8 beside a protected install the recorded panel is opened, and a missing record is 78", async () => {
    const made = makePanelIdentity();
    const panel = await once(identityPanel(made.privateKeyPem));
    const panelPort = panel.port;
    const code = join(newHome("program-files"), "Verax");
    mkdirSync(code);
    const recordPath = join(code, "panel.json");
    const state = join(code, "state");
    mkdirSync(state);
    const record: PanelRecord = { origin: `http://localhost:${panel.port}`, publicKey: made.publicKey, version: 1 };
    writeRecord(recordPath, record);
    const empty = newHome();
    const beside = newHome();
    await setUp(beside, await ports());
    const kept = everything(beside);
    const deps = { protectedDir: () => code, panelRecord: () => recordPath, stateDir: () => state };
    try {
      for (const [home, both] of [[empty, false], [beside, true]] as const) {
        for (const command of ["install", "panel"] as const) {
          const person = sit(home, command, {}, deps);
          assert.equal(await person.exit, 0, person.shown());
          assert.ok(person.shown().includes(`http://localhost:${panelPort}/`), person.shown());
          assert.deepEqual(person.opened, [panelPort]);
          assert.equal(person.shown().includes(localDir(home)), both, person.shown());
        }
      }
      rmSync(recordPath);
      for (const command of ["install", "panel"] as const) {
        const person = sit(empty, command, {}, deps);
        assert.equal(await person.exit, 78, person.shown());
        assert.deepEqual(person.opened, []);
      }
    } finally {
      await panel.close();
    }
    assert.deepEqual([readdirSync(empty), everything(beside)], [[], kept]);
  });

  it("finds the install where this Windows machine keeps programs and data", { skip: process.platform !== "win32" }, async () => {
    const sid = windowsInvokingSid();
    assert.ok(sid);
    const root = realpathSync.native(newHome("machine"));
    const machine = { programFiles: join(root, "Programs"), programData: join(root, "Data") };
    const records = join(machine.programData, "Verax", "agent-token", sid);
    mkdirSync(join(machine.programFiles, "Verax"), { recursive: true });
    mkdirSync(records, { recursive: true });
    const made = makePanelIdentity();
    const panel = await once(identityPanel(made.privateKeyPem));
    writeRecord(join(records, "panel.json"), { origin: `http://localhost:${panel.port}`, publicKey: made.publicKey, version: 1 });
    const kept = { ProgramFiles: process.env.ProgramFiles, ProgramData: process.env.ProgramData };
    process.env.ProgramFiles = machine.programFiles;
    process.env.ProgramData = machine.programData;
    try {
      const person = sit(newHome(), "panel", {}, { protectedDir: undefined, machineRoots: () => machine });
      assert.equal(await person.exit, 0, person.shown());
      assert.deepEqual(person.opened, [panel.port]);
      assert.ok(person.shown().includes(join(machine.programData, "Verax", "state")), person.shown());
    } finally {
      Object.assign(process.env, kept);
      await panel.close();
    }
  });

  it("the line for an administrator names the Node this machine has, and both when it has neither", () => {
    const [own, system] = [`/opt/verax-node/node-v${process.versions.node}-linux-${process.arch}/bin/node`, "/usr/bin/node"];
    const cli = "/opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js";
    const line = (...there: string[]): string => posixRootOwnedLine("linux", "approve", (path) => there.includes(path), null);
    // The Node that runs this comes first when it is root's: the others may be too old, or not there.
    const run = (node: string): string => posixRootOwnedLine("linux", "approve", () => true, node);
    assert.equal(run("/usr/local/lib/nodejs/bin/node"), `sudo /usr/local/lib/nodejs/bin/node ${cli} approve`);
    assert.equal(run("/opt/my node/bin/node"), `sudo '/opt/my node/bin/node' ${cli} approve`);
    assert.equal(line(own), `sudo ${own} ${cli} approve`);
    assert.equal(line(system), `sudo ${system} ${cli} approve`);
    assert.equal(line(own, system), `sudo ${own} ${cli} approve`);
    assert.equal(line(), `sudo ${own} ${cli} approve or sudo ${system} ${cli} approve`);
    assert.ok(posixRootOwnedLine("darwin", "approve", () => false, null).includes(`-darwin-${process.arch}/bin/node`));
  });

  it("the Node that runs this is named only when root alone can change it", () => {
    // Not a place that a machine has: a link there would be followed.
    const node = "/opt/node-of-this-test/bin/node";
    const at = (odd: Record<string, { uid?: number; mode?: number }>) => (path: string) => ({ uid: 0, mode: 0o40755, ...odd[path] });
    assert.equal(closedNode("linux", node, at({})), node);
    for (const path of [node, "/opt/node-of-this-test/bin", "/opt", "/"]) {
      assert.equal(closedNode("linux", node, at({ [path]: { uid: 1000 } })), null, path);
      assert.equal(closedNode("linux", node, at({ [path]: { mode: 0o40775 } })), null, path);
      assert.equal(closedNode("linux", node, at({ [path]: { mode: 0o41777 } })), null, path);
    }
    assert.equal(closedNode("linux", node, () => assert.fail("ENOENT")), null);
  });

  it("C1 the recorded panel is opened only when the identity holds, and the own setup is left alone", { timeout: 120_000 }, async (t) => {
    const made = makePanelIdentity();
    const other = makePanelIdentity();
    const answering = await once(identityPanel(made.privateKeyPem));
    const answeringPort = answering.port;
    const stranger = await once((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true }));
    });
    const silent = await freePort();
    const code = join(newHome("program-files"), "Verax");
    mkdirSync(code);
    const recordPath = join(code, "panel.json");
    const state = join(code, "state");
    mkdirSync(state);
    const good: PanelRecord = { origin: `http://localhost:${answeringPort}`, publicKey: made.publicKey, version: 1 };
    const beside = {
      protectedDir: () => code,
      panelRecord: () => recordPath,
      stateDir: () => state,
    };
    const empty = newHome();
    const owned = newHome();
    await setUp(owned, await ports());
    const keptOwned = everything(owned);
    const untouched = (): void => {
      assert.deepEqual(readdirSync(empty), []);
      assert.deepEqual(everything(owned), keptOwned);
      assert.ok(!existsSync(join(empty, ".verax")));
    };
    try {
      writeRecord(recordPath, good);
      for (const command of ["install", "panel"] as const) {
        const person = sit(empty, command, {}, beside);
        assert.equal(await person.exit, 0, person.shown());
        assert.ok(person.shown().includes(`http://localhost:${answeringPort}/`), person.shown());
        assert.ok(person.shown().includes("five minutes"), person.shown());
        assert.ok(person.shown().includes(state), person.shown());
        // One command, on a line of its own, to copy as it stands.
        const typed = person.shown().split(/\r?\n/).filter((line) => line.includes("operator enroll"));
        assert.equal(typed.length, 1, person.shown());
        assert.match(typed[0] ?? "", /^ +(sudo |& ").*operator enroll --panel --state \S/);
        assert.equal(person.shown().includes("<the state"), false, person.shown());
        assert.equal(person.shown().includes("<this"), false, person.shown());
        assert.deepEqual(person.opened, [answeringPort]);
      }
      untouched();

      const failedOpen: number[] = [];
      const opener = sit(empty, "panel", {}, { ...beside, open: async (port) => (failedOpen.push(port), false) });
      assert.equal(await opener.exit, 0, opener.shown());
      assert.ok(opener.shown().includes(`http://localhost:${answeringPort}/`), opener.shown());
      assert.deepEqual(failedOpen, [answeringPort]);
      untouched();

      const refuseOpen = async (home: string, command: "install" | "panel", flags: LocalFlags, extra: Record<string, unknown> = {}) => {
        const opened: number[] = [];
        const person = sit(home, command, flags, { ...beside, open: async (port) => (opened.push(port), true), ...extra });
        const exit = await person.exit;
        return { person, exit, opened };
      };

      rmSync(recordPath);
      {
        const { person, exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78, person.shown());
        assert.deepEqual(opened, []);
        assert.match(person.shown(), /shut|another account|administrator/i);
      }
      writeFileSync(recordPath, "{");
      {
        const { exit, opened } = await refuseOpen(empty, "install", {});
        assert.equal(exit, 78);
        assert.deepEqual(opened, []);
      }
      writeFileSync(recordPath, `${"x".repeat(4 * 1024 + 1)}\n`);
      {
        const { exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78);
        assert.deepEqual(opened, []);
      }
      rmSync(recordPath);
      mkdirSync(recordPath);
      {
        const { exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78);
        assert.deepEqual(opened, []);
      }
      rmSync(recordPath, { recursive: true });
      writeRecord(join(code, "real.json"), good);
      let linked = true;
      try {
        symlinkSync(join(code, "real.json"), recordPath);
      } catch {
        linked = false;
        t.diagnostic("no links here");
      }
      if (linked) {
        const { exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78);
        assert.deepEqual(opened, []);
      }
      if (existsSync(recordPath)) rmSync(recordPath);

      writeRecord(recordPath, { origin: `http://localhost:${silent}`, publicKey: made.publicKey, version: 1 });
      {
        const { person, exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78, person.shown());
        assert.deepEqual(opened, []);
        assert.match(person.shown(), /not answering/i);
        // Nothing is there to type a code into.
        assert.doesNotMatch(person.shown(), /new code|operator enroll/);
      }

      writeRecord(recordPath, { origin: `http://localhost:${stranger.port}`, publicKey: made.publicKey, version: 1 });
      {
        const { person, exit, opened } = await refuseOpen(empty, "install", {});
        assert.equal(exit, 78, person.shown());
        assert.deepEqual(opened, []);
        assert.match(person.shown(), /not the panel/i);
        assert.doesNotMatch(person.shown(), /new code|operator enroll/);
      }

      writeRecord(recordPath, { origin: `http://localhost:${answeringPort}`, publicKey: other.publicKey, version: 1 });
      {
        const { exit, opened } = await refuseOpen(empty, "panel", {});
        assert.equal(exit, 78);
        assert.deepEqual(opened, []);
      }

      writeRecord(recordPath, good);
      for (const flags of [{ port: 9000 }, { panelPort: 9001 }, { days: 7 }] as LocalFlags[]) {
        const { person, exit, opened } = await refuseOpen(empty, "install", flags);
        assert.equal(exit, 78, person.shown());
        assert.deepEqual(opened, []);
        assert.match(person.shown(), /new setup|unchanged/i);
      }

      {
        const { person, exit, opened } = await refuseOpen(owned, "panel", {});
        assert.equal(exit, 0, person.shown());
        assert.deepEqual(opened, [answeringPort]);
        assert.ok(person.shown().includes(localDir(owned)), person.shown());
        assert.ok(person.shown().includes("left as it is"), person.shown());
      }

      {
        const home = newHome();
        const env = { ...process.env, HOME: home, USERPROFILE: home };
        for (const [args, status, said] of [
          [["install"], 77, "verax install needs an elevated shell (Administrator / root)\n"],
          [["panel"], 78, "verax panel needs a terminal: it shows a one-time code there\n"],
        ] as const) {
          const ran = spawnSync(process.execPath, ["--experimental-strip-types", cli, ...args], { env, encoding: "utf8", windowsHide: true, input: "\n" });
          if (/the verax code at .+ can be changed by/.test(ran.stderr)) {
            t.skip("run elevated, the command stops at the sources of this checkout");
            return;
          }
          assert.deepEqual([ran.status, ran.stderr, ran.stdout], [status, said, ""], args.join(" "));
        }
        assert.ok(!existsSync(join(home, ".verax")));
      }
      untouched();
    } finally {
      await answering.close();
      await stranger.close();
    }
  });

  it("L9 each way to stop closes the ledger, and a closed window does not wait for a client", { timeout: 60_000 }, async () => {
    const home = newHome();
    const at = await ports();
    await setUp(home, at);
    const answered: string[] = [];
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
      const listeners = process.listenerCount(signal);
      const person = sit(home);
      await person.sees(/Code: +\d{8}/);
      const token = readFileSync(tokenOf(home), "utf8");
      // Two clients that say a body is coming and then send one byte of it.
      const slow = signal !== "SIGHUP" ? [] : [
        { port: at.panelPort, path: "/api/enroll/options", headers: { host: `localhost:${at.panelPort}`, origin: `http://localhost:${at.panelPort}` } },
        { port: at.port, path: "/mcp", headers: { authorization: `Bearer ${token}`, accept: "application/json, text/event-stream" } },
      ].map(({ port, path, headers }) => {
        const client = request({ host: V4, port, method: "POST", path, headers: { ...headers, "content-type": "application/json", "content-length": 10 } });
        client.on("error", () => {});
        client.on("response", (answer) => answered.push(`${path} ${answer.statusCode}`));
        client.write("{");
        return client;
      });
      assert.equal(await agentCalls(at.port, token), 200);
      await new Promise((next) => setTimeout(next, 100));
      assert.deepEqual(answered, [], "answered before the whole request was there");
      const from = performance.now();
      if (signal === "SIGHUP") person.closeWindow();
      send(signal);
      assert.equal(await person.exit, 0);
      if (signal === "SIGHUP") assert.ok(performance.now() - from < 3_000, `${Math.round(performance.now() - from)} ms`);
      assert.equal(process.listenerCount(signal), listeners, "a second one has to end the process");
      assert.ok(!existsSync(join(localDir(home), "ledger.lock")));
      for (const client of slow) client.destroy();
    }
    await verifies(localDir(home));
  });

  const children = new Set<ChildProcess>();
  after(() => {
    for (const each of children) each.kill("SIGKILL");
  });
  const child = (home: string, command: "install" | "panel", flags: LocalFlags): { process: ChildProcess; said: Promise<{ code: number; shown: string; opened: number[] }> } => {
    const running = fork(join(here, "local-person.ts"), [home, command, JSON.stringify(flags)], { execArgv: ["--experimental-strip-types"], stdio: ["ignore", "ignore", "inherit", "ipc"] });
    children.add(running);
    return { process: running, said: new Promise((resolve) => running.once("message", (said) => resolve(said as never))) };
  };
  const listening = async (port: number, by?: ReturnType<typeof child>): Promise<void> => {
    let gone = "";
    void by?.said.then(({ code, shown }) => (gone = `it ended with ${code}: ${shown}`));
    for (const until = performance.now() + 60_000; ; ) {
      const up = await fetch(`http://${V4}:${port}/healthz`).then((answer) => answer.ok, () => false);
      if (up) return;
      assert.ok(gone === "" && performance.now() < until, `nothing answers at ${port}; ${gone}`);
      await new Promise((next) => setTimeout(next, 100));
    }
  };

  it("L9b the lock of a process that was killed is cleared, and a lock that stands still only by a typed yes", { timeout: 180_000 }, async () => {
    const home = newHome();
    const dir = localDir(home);
    const at = await ports();
    await setUp(home, at);
    const killed = child(home, "panel", {});
    await listening(at.port, killed);
    assert.equal(await agentCalls(at.port, readFileSync(tokenOf(home), "utf8")), 200);
    const gone = new Promise((resolve) => killed.process.once("exit", resolve));
    killed.process.kill("SIGKILL");
    await gone;
    const lock = join(dir, "ledger.lock");
    assert.ok(existsSync(lock));
    const from = performance.now();
    const person = sit(home);
    await person.sees(/Code: +\d{8}/);
    // A lock is watched for five beats of two seconds. The person waits for that once.
    const took = Math.round(performance.now() - from);
    assert.ok(took >= 9_000 && took < 19_000, `${took} ms`);
    assert.match(person.shown(), /Looking whether Verax is running/);
    await leaves(person, home);

    // A lock that names a process which lives, and that nobody touches.
    const still = `${JSON.stringify({ pid: process.ppid, startedAt: Date.now(), token: "0".repeat(32), beatMs: 20 })}\n`;
    writeFileSync(lock, still);
    for (const keys of [ENTER, `y${ENTER}`, `no${ENTER}`, CTRL_C, CTRL_D]) {
      const asked = sit(home, "panel");
      await asked.sees("type yes");
      asked.press(keys);
      assert.equal(await asked.exit, 78);
      assert.equal(readFileSync(lock, "utf8"), still, JSON.stringify(keys));
    }
    // The answer is about the lock that was shown. Another start took its own meanwhile.
    const late = sit(home, "panel");
    await late.sees("type yes");
    const newer = still.replace("0".repeat(32), "1".repeat(32));
    writeFileSync(lock, newer);
    late.press(`yes${ENTER}`);
    await late.sees("type yes", 2);
    assert.equal(readFileSync(lock, "utf8"), newer);
    late.press(`yes${ENTER}`);
    await late.sees(/Code: +\d{8}/);
    const removed = readFileSync(join(dir, "unlocks.jsonl"), "utf8").trim().split("\n").map((row) => JSON.parse(row) as Record<string, unknown>);
    assert.deepEqual([removed.at(-1)!.reason, removed.at(-1)!.removedPid], ["not-beating", process.ppid]);
    await leaves(late, home);
    await verifies(dir);
  });

  it("L10 the agent's token is renewed near its end, by the same key and for the same length", { timeout: 60_000 }, async () => {
    const home = newHome();
    const setup = await setUp(home, await ports());
    const first = readFileSync(setup.tokenFile, "utf8");
    const { iat, exp, jti, ...same } = decodeJwt(first);
    const HOUR = 3_600;
    const at = async (secondsLeft: number, end = exp!): Promise<Awaited<ReturnType<typeof careForToken>>> => careForToken(setup, (end - secondsLeft) * 1000);
    assert.deepEqual(await at(7 * 24 * HOUR + HOUR), { did: "kept" });
    assert.equal(readFileSync(setup.tokenFile, "utf8"), first);
    const care = await at(7 * 24 * HOUR - HOUR);
    const second = readFileSync(setup.tokenFile, "utf8");
    const { iat: iat2, exp: exp2, jti: jti2, ...same2 } = decodeJwt(second);
    assert.deepEqual([care, same2, decodeProtectedHeader(second)], [{ did: "renewed", untilMs: exp2! * 1000 }, same, decodeProtectedHeader(first)]);
    assert.equal(exp2! - iat2!, exp! - iat!);
    assert.notEqual(jti2, jti);
    assert.equal((await at(-86_400, exp2!)).did, "renewed", "one that has ended is renewed too");
    if (process.platform === "win32") {
      const rights = (path: string): string => {
        const ran = spawnSync("icacls", [path], { encoding: "utf8" });
        assert.equal(ran.status, 0, ran.stderr);
        return ran.stdout.replace(path, "").replace(/\s+/g, " ");
      };
      assert.equal(rights(setup.tokenFile), rights(join(setup.dir, "local-issuer", "key.pem")));
    } else {
      assert.equal(lstatSync(setup.tokenFile).mode & 0o777, 0o600);
    }
    assert.deepEqual(readdirSync(dirname(setup.tokenFile)).sort(), ["agent.token", "jwks.json", "key.pem"]);

    // What was made for one day goes on being made for one day.
    const shortHome = newHome();
    const day = await setUp(shortHome, await ports(), ["--days", "1"]);
    const made = decodeJwt(readFileSync(day.tokenFile, "utf8"));
    assert.equal((await careForToken(day)).did, "kept");
    assert.equal((await careForToken(day, (made.exp! - 11 * HOUR) * 1000)).did, "renewed");
    const again = decodeJwt(readFileSync(day.tokenFile, "utf8"));
    assert.equal(again.exp! - again.iat!, 24 * HOUR);
  });

  it("L10b a token that was taken back, or that this setup did not make, is left as it is", { timeout: 60_000 }, async () => {
    const setup = await setUp(newHome(), await ports());
    const good = readFileSync(setup.tokenFile, "utf8");
    const claims = decodeJwt(good);
    const header = decodeProtectedHeader(good) as { alg: string; kid: string };
    const soon = (claims.exp! - 3_600) * 1000;
    const { privateKey: strange } = await generateKeyPair("ES256");
    const own = await importPKCS8(readFileSync(join(setup.dir, "local-issuer", "key.pem"), "utf8"), "ES256");
    const sign = (change: Record<string, unknown>, key = own, head: Record<string, unknown> = {}) =>
      new SignJWT({ ...claims, ...change }).setProtectedHeader({ ...header, ...head }).sign(key);
    for (const [name, text] of Object.entries({
      "another key": await sign({}, strange),
      "another kid": await sign({}, own, { kid: "x" }),
      "a wider scope": await sign({ scope: "verax:read verax:memory verax:operator" }),
      "another subject": await sign({ sub: "someone" }),
      "another audience": await sign({ aud: "http://127.0.0.1:1" }),
      "no jti": await sign({ jti: undefined }),
      "no end": await sign({ exp: undefined }),
      "a word": "hello",
      nothing: "",
    })) {
      writeFileSync(setup.tokenFile, text);
      assert.deepEqual(await careForToken(setup, soon), { did: "unknown" }, name);
      assert.equal(readFileSync(setup.tokenFile, "utf8"), text, name);
    }
    writeFileSync(setup.tokenFile, good);
    const revoked = join(setup.dir, "revoked-jti.jsonl");
    writeFileSync(revoked, `${JSON.stringify({ jti: claims.jti, atMs: 1 })}\n`);
    assert.deepEqual(await careForToken(setup, soon), { did: "revoked" });
    writeFileSync(revoked, "{\n");
    assert.deepEqual(await careForToken(setup, soon), { did: "revocation-unreadable" });
    assert.equal(readFileSync(setup.tokenFile, "utf8"), good);
  });

  it("L10c the person is told what became of the token, and the body runs", { timeout: 60_000 }, async () => {
    const home = newHome();
    const setup = await setUp(home, await ports());
    const good = readFileSync(setup.tokenFile, "utf8");
    const claims = decodeJwt(good);
    const own = await importPKCS8(readFileSync(join(setup.dir, "local-issuer", "key.pem"), "utf8"), "ES256");
    const now = Math.floor(Date.now() / 1000);
    const old = await new SignJWT({ ...claims, iat: now - 80 * 86_400, exp: now + 86_400 }).setProtectedHeader(decodeProtectedHeader(good) as { alg: string }).sign(own);
    const run = async (): Promise<string> => {
      const person = sit(home);
      await person.sees(/Code: +\d{8}/);
      const status = await agentCalls(setup.port, readFileSync(setup.tokenFile, "utf8"));
      await leaves(person, home);
      return `${status} ${person.shown()}`;
    };
    writeFileSync(setup.tokenFile, old);
    assert.match(await run(), /^200 [^]*A new one is in place, good until \d{4}-\d\d-\d\d\./);
    assert.notEqual(readFileSync(setup.tokenFile, "utf8"), old);
    assert.doesNotMatch(await run(), /token/, "nothing to say");
    writeFileSync(setup.tokenFile, "hello");
    assert.match(await run(), /^401 [^]*is not a token that this setup made/);
    writeFileSync(setup.tokenFile, good);
    const revoked = join(setup.dir, "revoked-jti.jsonl");
    writeFileSync(revoked, `${JSON.stringify({ jti: claims.jti, atMs: 1 })}\n`);
    assert.match(await run(), /^401 [^]*was taken back[^]*init --local .* --force --port \d+ --panel-port \d+/);
    writeFileSync(revoked, "{\n");
    const said = await run();
    assert.match(said, /^401 [^]*revoked-jti\.jsonl has a line that cannot be read/);
    assert.ok(!said.includes("--force"), said);
  });

  it("L11b an answer given after another window has set it up opens that one", { timeout: 60_000 }, async () => {
    for (const named of [true, false]) {
      const home = newHome();
      const at = await ports();
      const [late, first] = [sit(home, "install", named ? at : {}), sit(home, "install", at)];
      await late.sees("Press Enter to go on");
      await first.sees("Press Enter to go on");
      first.press(ENTER);
      await first.sees(/Code: +\d{8}/);
      late.press(ENTER);
      assert.equal(await late.exit, 0, late.shown());
      assert.deepEqual(late.opened, [at.panelPort]);
      await leaves(first, home);
    }
  });

  it("L11 of two first starts at one moment one sets up and the other opens it", { timeout: 300_000 }, async () => {
    for (let turn = 0; turn < 6; turn += 1) {
      const home = newHome();
      const named = turn % 2 === 0 ? await ports() : {};
      const two = [child(home, "install", named), child(home, "install", named)];
      for (const each of two) each.process.send(ENTER);
      const first = await Promise.race(two.map((each) => each.said));
      assert.equal(first.code, 0, first.shown);
      assert.match(first.shown, /already running/);
      const at = wholeSetup(localDir(home));
      assert.ok(typeof at !== "string", String(at));
      assert.deepEqual(first.opened, [at.panelPort]);
      await listening(at.port);
      const token = readFileSync(tokenOf(home), "utf8");
      assert.equal(await agentCalls(at.port, token), 200, "the token on disk is not the running body's");
      for (const each of two) if (each.process.connected) each.process.send(CTRL_C);
      const said = await Promise.all(two.map((each) => each.said));
      assert.deepEqual(said.map((each) => each.code), [0, 0], JSON.stringify(said));
      assert.equal(said.filter((each) => each.shown.includes("already running")).length, 1);
      await verifies(localDir(home));
    }
  });

  it("L14 L15 a home with blanks, quotes and Turkish letters works, and another setup's settings in the shell do not reach it", { timeout: 60_000 }, async () => {
    const home = newHome("Emek Can Do\u011fru's \u0130\u015fi");
    const at = await ports();
    process.env.VERAX_RECORD_PUBKEY_PIN = "00".repeat(32);
    process.env.VERAX_MEMORY_HEAD_DIR = join(root, "elsewhere");
    process.env.VERAX_POLICY_FILE = join(root, "none.json");
    const person = sit(home, "install", at);
    await person.sees("Press Enter to go on");
    person.press(ENTER);
    await person.sees(/Code: +\d{8}/);
    assert.ok(person.shown().includes(localDir(home)), person.shown());
    assert.equal(await agentCalls(at.port, readFileSync(tokenOf(home), "utf8")), 200);
    await leaves(person, home);
    await verifies(localDir(home));
    assert.ok(!existsSync(join(root, "elsewhere")));
  });

  it("L12 the browser is the system's own program, given one address", () => {
    const url = "http://localhost:8790/";
    const windows = browserOpener(8790, "win32", { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" });
    if (process.platform === "win32") assert.match(windows!.command, /^[A-Z]:\\.*\\System32\\rundll32\.exe$/i);
    assert.deepEqual(windows?.args, ["url.dll,FileProtocolHandler", url]);
    assert.deepEqual(browserOpener(8790, "darwin", {}), { command: "/usr/bin/open", args: [url] });
    for (const display of [{ DISPLAY: ":0" }, { WAYLAND_DISPLAY: "wayland-0" }]) {
      assert.deepEqual(browserOpener(8790, "linux", display), { command: "/usr/bin/xdg-open", args: [url] });
      assert.equal(browserOpener(8790, "linux", { ...display, SSH_CONNECTION: "a b c d" }), null);
    }
    assert.equal(browserOpener(8790, "linux", {}), null);
    assert.equal(browserOpener(8790, "darwin", { SSH_CONNECTION: "a b c d" }), null);
    for (const port of [0, -1, 1.5, 65_536, NaN, "8790 & calc" as never]) assert.throws(() => browserOpener(port, "darwin", {}), /panel-port/);
  });

  it("L3b what a lock says is read again after it was seen to be held", async () => {
    const home = newHome();
    const setup = await setUp(home, await ports());
    const lock = join(setup.dir, "ledger.lock");
    const row = { pid: process.pid, startedAt: Date.now(), token: "2".repeat(32), beatMs: 400 };
    writeFileSync(lock, `${JSON.stringify({ ...row, port: setup.port, panelPort: setup.panelPort })}\n`);
    // Another process takes the ports out while this one is watching for a beat.
    const script = "setTimeout(() => require('node:fs').writeFileSync(process.argv[1], process.argv[2]), 300)";
    const taker = spawn(process.execPath, ["-e", script, lock, `${JSON.stringify(row)}\n`], { stdio: "ignore", windowsHide: true });
    await new Promise((resolve) => taker.once("spawn", resolve));
    assert.deepEqual(readLocalState(setup.dir), { at: "running", setup, pid: process.pid });
  });
});
