/**
 * An operator door on `http://localhost:<port>` is where its origin says, on
 * both loopback addresses, and is one door: a session, a spent challenge and a
 * dead pairing code on one address are the same on the other.
 */
import { strict as assert } from "node:assert";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { connect, createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { exportJWK, generateKeyPair } from "jose";

import { loadConfig, readOperatorDoor, type OperatorDoorConfig } from "../packages/body/src/config.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { runInitLocal } from "../packages/body/src/init-local.ts";
import { runInstall } from "../packages/body/src/install.ts";
import { ipv6LoopbackPortFree, noIpv6Loopback } from "../packages/body/src/loopback.ts";
import { openOperatorDoor } from "../packages/body/src/operator-door.ts";
import { beginPairing } from "../packages/body/src/operator-pairing.ts";
import { listen, operatorDoorOf } from "../packages/body/src/server.ts";
import { bind, freePort, noV6, release, V4, V6 } from "./loopback-ports.ts";
import { approvePolicyFile, AUDIENCE, ISSUER, openBody } from "./operator-door-fixture.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey } from "./software-passkey.ts";

const doorAt = (port: number): OperatorDoorConfig => {
  const read = readOperatorDoor({ VERAX_OPERATOR_DOOR: `http://localhost:${port}` });
  assert.ok(read.ok && read.value);
  return read.value;
};

type Answer = { status: number; body: Record<string, unknown> };

function call(address: string, port: number, method: string, path: string, opts: { token?: string; body?: unknown; host?: string } = {}): Promise<Answer> {
  const text = opts.body === undefined ? "" : JSON.stringify(opts.body);
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: address,
        port,
        method,
        path,
        headers: {
          host: opts.host ?? `localhost:${port}`,
          ...(method === "POST" ? { origin: `http://localhost:${port}` } : {}),
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
          ...(text === "" ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, body: raw.startsWith("{") ? (JSON.parse(raw) as Record<string, unknown>) : {} });
        });
      },
    );
    req.once("error", reject);
    req.end(text);
  });
}

/** Stands in for the `[::1]` socket and fails its bind with `code`, once `before` has run. */
const failing = (code: string, before: () => Promise<void> = async () => undefined) => (): Server => {
  const server = createServer();
  server.listen = (() => {
    void before().then(() => server.emit("error", Object.assign(new Error(`listen ${code}`), { code })));
    return server;
  }) as Server["listen"];
  return server;
};

/** A state directory, and a way to start a body on it with its door on `doorPort`. */
async function bodyAt(doorPort: number) {
  const stateDir = mkdtempSync(join(tmpdir(), "verax-door-localhost-"));
  const { publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwksFile = join(stateDir, "jwks.json");
  writeFileSync(jwksFile, JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "local-1", alg: "ES256", use: "sig" }] }));
  const start = (mainPort: number) =>
    listen({
      issuer: ISSUER,
      jwksUrl: "",
      jwksFile,
      audience: AUDIENCE,
      stateDir,
      bindHost: V4,
      bindPort: mainPort,
      policyFile: approvePolicyFile(stateDir),
      tlsTerminated: false,
      operatorDoor: doorAt(doorPort),
    });
  return { stateDir, start };
}

async function stderrOf<T>(run: () => Promise<T>): Promise<{ value: T; err: string }> {
  const lines: string[] = [];
  const write = process.stderr.write;
  process.stderr.write = ((chunk: string) => (lines.push(String(chunk)), true)) as typeof process.stderr.write;
  try {
    return { value: await run(), err: lines.join("") };
  } finally {
    process.stderr.write = write;
  }
}

describe("operator door on http://localhost", () => {
  it("L1 listens on the port its origin names", () => {
    assert.deepEqual(readOperatorDoor({ VERAX_OPERATOR_DOOR: "http://localhost:18788" }), {
      ok: true,
      value: { origin: "http://localhost:18788", rpID: "localhost", bindHost: V4, bindPort: 18788, bothLoopbacks: true },
    });
    for (const bound of ["127.0.0.1:18788", "localhost:18788", "[::1]:18788"]) {
      const read = readOperatorDoor({ VERAX_OPERATOR_DOOR: "http://localhost:18788", VERAX_OPERATOR_BIND: bound });
      assert.deepEqual(read, { ok: true, value: doorAt(18788) }, bound);
    }
    for (const edge of [1024, 65535]) assert.equal(doorAt(edge).bindPort, edge);
  });

  it("L2 refuses an origin with no usable port, and a bind that names another one", () => {
    for (const port of ["", ":", ":0", ":80", ":1023", ":65536", ":018788", ":abc", ":8788x", ":1e4", ":-8788", ":18788.5", ":NaN"]) {
      const origin = `http://localhost${port}`;
      const read = readOperatorDoor({ VERAX_OPERATOR_DOOR: origin });
      assert.equal(read.ok, false, origin);
      assert.match(read.ok ? "" : read.reason, /needs a port from 1024 to 65535, such as http:\/\/localhost:8788/, origin);
    }
    for (const origin of ["http://localhost:18788/", "http://LOCALHOST:18788", "http://localhost.:18788", "http://127.0.0.1:18788", "http://localhost:18788@example.test"]) {
      assert.equal(readOperatorDoor({ VERAX_OPERATOR_DOOR: origin }).ok, false, origin);
    }
    // 8787 is what an unreadable port used to fall back to, so it must not pass for the origin's own.
    for (const bound of ["127.0.0.1:18789", "127.0.0.1", "localhost", "127.0.0.1:", "127.0.0.1:x", "127.0.0.1:8787x"]) {
      const read = readOperatorDoor({ VERAX_OPERATOR_DOOR: "http://localhost:8787", VERAX_OPERATOR_BIND: bound });
      assert.match(read.ok ? "accepted" : read.reason, /VERAX_OPERATOR_BIND does not name port 8787/, bound);
    }
    const wide = readOperatorDoor({ VERAX_OPERATOR_DOOR: "http://localhost:18788", VERAX_OPERATOR_BIND: "0.0.0.0:18788" });
    assert.match(wide.ok ? "accepted" : wide.reason, /loopback address/);
  });

  it("L2b verax doctor gives the reason the body would be refused for", () => {
    const env = {
      VERAX_ISSUER: ISSUER,
      VERAX_JWKS_URL: `${ISSUER}/jwks.json`,
      VERAX_AUDIENCE: AUDIENCE,
      VERAX_STATE_DIR: join(tmpdir(), "verax-door-localhost-none"),
      VERAX_POLICY_FILE: join("packages", "proxy", "policy", "default.json"),
    };
    const bind = (over: NodeJS.ProcessEnv) =>
      runDoctor({ ...env, ...over }, ["node", "cli.ts", "doctor"]).find((check) => check.id === "bind");
    assert.equal(bind({ VERAX_OPERATOR_DOOR: "http://localhost:18788" })?.level, "ok");
    for (const over of [
      { VERAX_OPERATOR_DOOR: "http://localhost:18788.5" },
      { VERAX_OPERATOR_DOOR: "http://localhost:18788", VERAX_OPERATOR_BIND: "127.0.0.1:18789" },
    ]) {
      const loaded = loadConfig({ ...env, ...over });
      assert.deepEqual(bind(over), { id: "bind", level: "fail", detail: loaded.ok ? "accepted" : loaded.reason });
    }
  });

  it("L3 init and install write nothing when the door's own port is the body's", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-door-localhost-init-"));
    try {
      const { value, err } = await stderrOf(async () =>
        runInitLocal(["--local", join(parent, "state"), "--port", "18790", "--operator-door", "http://localhost:18790"]),
      );
      assert.notEqual(value, 0);
      assert.match(err, /--operator-door listens on 18790, which --port has taken/);
      assert.deepEqual(readdirSync(parent), []);

      const said: string[] = [];
      let ran = 0;
      const code = await runInstall(["install", "--port", "18790", "--operator-door", "http://localhost:18790"], {
        platform: "win32",
        env: { ProgramData: join(parent, "data"), ProgramFiles: join(parent, "files"), USERPROFILE: join(parent, "user") },
        elevated: () => true,
        codeProbe: () => false,
        exec: () => {
          ran += 1;
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => said.push(line) } },
      } as never);
      assert.notEqual(code, 0);
      assert.match(said.join(""), /--operator-door listens on 18790, which --port has taken/);
      assert.equal(ran, 0);
      assert.deepEqual(readdirSync(parent), []);
    } finally {
      rmSync(parent, { recursive: true, force: true });
    }
  });

  it("L4 is one door on both addresses: the session, the spent challenge and the dead code are shared", { skip: noV6 }, async () => {
    const passkey = mintSoftwarePasskey();
    const port = await freePort();
    const body = await openBody(passkey, doorAt(port));
    try {
      const options = await call(V4, port, "POST", "/api/signin/options");
      assert.equal(options.status, 200);
      const assertion = assertWithSoftwarePasskey(passkey, {
        challenge: options.body.challenge as string,
        rpID: "localhost",
        origin: `http://localhost:${port}`,
      });
      const signedIn = await call(V6, port, "POST", "/api/signin", { body: { assertion } });
      assert.equal(signedIn.status, 200);
      const token = signedIn.body.token as string;
      for (const address of [V4, V6]) {
        assert.equal((await call(address, port, "GET", "/api/waiting", { token })).status, 200, address);
        assert.equal((await call(address, port, "GET", "/api/waiting")).status, 401, address);
        // A new signature with a higher counter over the challenge already used: only the challenge is wrong with it.
        const fresh = assertWithSoftwarePasskey(passkey, {
          challenge: options.body.challenge as string,
          rpID: "localhost",
          origin: `http://localhost:${port}`,
        });
        const spent = await call(address, port, "POST", "/api/signin", { body: { assertion: fresh } });
        assert.deepEqual([spent.status, spent.body], [403, { error: "signin-refused" }], address);
        assert.equal((await call(address, port, "GET", "/", { host: `[::1]:${port}` })).status, 200, address);
        assert.equal((await call(address, port, "GET", "/", { host: `other.example:${port}` })).status, 400, address);
      }

      const code = beginPairing(body.stateDir);
      const typed = typeof code === "string" ? code : (code as { code: string }).code;
      const wrong = typed === "00000000" ? "00000001" : "00000000";
      for (const address of [V4, V6, V4, V6, V4]) {
        assert.equal((await call(address, port, "POST", "/api/enroll/options", { body: { code: wrong } })).status, 403);
      }
      for (const address of [V6, V4]) {
        assert.equal((await call(address, port, "POST", "/api/enroll/options", { body: { code: typed } })).status, 403, address);
      }

      assert.equal((await call(V6, port, "POST", "/api/signout", { token })).status, 200);
      assert.equal((await call(V4, port, "GET", "/api/waiting", { token })).status, 401);
    } finally {
      await body.close();
    }
    for (const address of [V4, V6]) await release(await bind(port, address));
  });

  it("L5 does not open while either address is someone else's, and lets go of the one it took", { skip: noV6 }, async () => {
    for (const [taken, other] of [[V6, V4], [V4, V6]] as const) {
      const port = await freePort();
      const squatter = await bind(port, taken);
      try {
        await assert.rejects(openBody(null, doorAt(port)), /EADDRINUSE/, taken);
        await release(await bind(port, other));
      } finally {
        await release(squatter);
      }
    }
  });

  it("L6 goes on with 127.0.0.1 alone only where there is no IPv6 loopback", async () => {
    const open = (port: number, code: string, before?: () => Promise<void>) =>
      openOperatorDoor({ door: doorAt(port), stateDir: tmpdir(), services: {} as never, ipv6Listener: failing(code, before) });
    for (const code of ["EADDRNOTAVAIL", "EAFNOSUPPORT"]) {
      const port = await freePort();
      const { value: door, err } = await stderrOf(() => open(port, code));
      assert.equal(err, "verax-door: this host has no IPv6 loopback; the door holds 127.0.0.1 only\n");
      assert.equal((await call(V4, port, "GET", "/")).status, 200);
      await new Promise<void>((resolve) => door.close(() => resolve()));
    }
    for (const code of ["EADDRINUSE", "EACCES"]) {
      const port = await freePort();
      // A caller connected to 127.0.0.1 and saying nothing must not keep the refused start waiting.
      let caller: Socket | undefined;
      const connected = async (): Promise<void> => {
        caller = connect({ port, host: V4 });
        caller.on("error", () => undefined);
        caller.resume();
        await new Promise<void>((resolve) => caller!.once("connect", () => setTimeout(resolve, 50)));
      };
      const began = Date.now();
      await assert.rejects(open(port, code, connected), new RegExp(code));
      assert.ok(Date.now() - began < 3_000, `${code}: the refused start waited for the caller`);
      caller?.destroy();
      await release(await bind(port, V4));
    }
    assert.equal(noIpv6Loopback(undefined), false);
  });

  it("L7 a door behind HTTPS keeps its one socket", { skip: noV6 }, async () => {
    const port = await freePort();
    const read = readOperatorDoor({ VERAX_OPERATOR_DOOR: "https://approve.example.com", VERAX_OPERATOR_BIND: `127.0.0.1:${port}` });
    assert.ok(read.ok && read.value);
    assert.equal("bothLoopbacks" in read.value, false);
    const body = await openBody(null, read.value);
    try {
      assert.equal((await call(V4, port, "GET", "/")).status, 200);
      await release(await bind(port, V6));
    } finally {
      await body.close();
    }
  });

  it("L8 a start the main port stops frees both, and closing waits for a request on [::1] before the ledger lock goes", { skip: noV6 }, async () => {
    const mainSquatter = await bind(0, V4);
    const port = await freePort();
    const { stateDir, start } = await bodyAt(port);
    const lock = join(stateDir, "ledger.lock");
    try {
      await assert.rejects(start((mainSquatter.address() as AddressInfo).port), /EADDRINUSE/);
      for (const address of [V4, V6]) await release(await bind(port, address));

      const server = await start(0);
      assert.notEqual(operatorDoorOf(server), null);
      const body = JSON.stringify({ code: "00000000" });
      const slow = connect({ port, host: V6 });
      let seen = "";
      const says = (text: string) =>
        new Promise<void>((resolve, reject) => {
          const look = (): void => void (seen.includes(text) && resolve());
          slow.on("data", look);
          slow.once("close", () => reject(new Error(`closed before "${text}": ${seen}`)));
          look();
        });
      slow.on("error", () => undefined);
      slow.on("data", (chunk: Buffer) => (seen += chunk.toString("utf8")));
      slow.write(
        `POST /api/enroll/options HTTP/1.1\r\nHost: localhost:${port}\r\nOrigin: http://localhost:${port}\r\n` +
          `Content-Type: application/json\r\nContent-Length: ${body.length}\r\nExpect: 100-continue\r\n\r\n`,
      );
      // Node says this as it hands the request over, so the handler is now waiting for the body.
      await says("100 Continue");
      slow.write(body.slice(0, 5));
      let finished = false;
      const closed = new Promise<void>((resolve) => server.close(() => ((finished = true), resolve())));
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.equal(finished, false, "closed while a request on [::1] was being read");
      assert.equal(existsSync(lock), true, "the ledger lock went first");
      slow.write(body.slice(5));
      await says("pairing-refused");
      await closed;
      assert.equal(existsSync(lock), false);
      for (const address of [V4, V6]) await release(await bind(port, address));
    } finally {
      await release(mainSquatter);
      rmSync(stateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("L9 a caller who connects to [::1] and says nothing does not hold a close for good", { skip: noV6 }, async () => {
    const port = await freePort();
    const { stateDir, start } = await bodyAt(port);
    try {
      const server = await start(0);
      const silent = connect({ port, host: V6 });
      silent.on("error", () => undefined);
      silent.resume();
      const gone = new Promise<void>((resolve) => silent.once("close", () => resolve()));
      await new Promise<void>((resolve, reject) => {
        silent.once("connect", () => resolve());
        silent.once("close", () => reject(new Error("closed before it connected")));
      });
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await gone;
    } finally {
      rmSync(stateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("L10 install takes no step while [::1] alone is taken on the door's port", { skip: noV6 }, async () => {
    const port = await freePort();
    const main = await freePort(port);
    const squatter = await bind(port, V6);
    const err: string[] = [];
    const ran: string[] = [];
    try {
      assert.equal(await ipv6LoopbackPortFree(port), false);
      const code = await runInstall(["install", "--port", String(main), "--operator-door", `http://localhost:${port}`], {
        platform: "win32",
        env: { ProgramData: "C:\\ProgramData", ProgramFiles: join(tmpdir(), "no-verax-here"), USERPROFILE: "C:\\Users\\operator" },
        elevated: () => true,
        codeProbe: () => false,
        exec: (argv: string[]) => {
          ran.push(argv.join(" "));
          return { status: 0, stdout: "", stderr: "" };
        },
        io: { stdout: { write: () => undefined }, stderr: { write: (line: string) => err.push(line) } },
      } as never);
      assert.notEqual(code, 0);
      assert.match(err.join(""), new RegExp(`^port-busy:${port}$`, "m"));
      // It asks whether the service of Verax holds the port, and takes no step.
      assert.deepEqual(ran.filter((line) => !line.includes("GetTask('Verax Body')")), []);
    } finally {
      await release(squatter);
    }
    assert.equal(await ipv6LoopbackPortFree(port), true);
  });
});
