/**
 * The panel's listener is the operator door opened a second time. What these
 * tests hold it to: the two share the files on disk and nothing else, so what
 * was made for one is not taken at the other, at the main listener or at the
 * development issuer.
 */
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs, { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { connect, type AddressInfo, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { FileLedger } from "@verax-ai/proxy";

import { gateApprovalSignature, verifyApprovalSignatures } from "../packages/body/src/approval-signature.ts";
import { loadConfig, readOperatorPanel, type OperatorDoorConfig } from "../packages/body/src/config.ts";
import { gateControlSignature, verifyControlSignatures } from "../packages/body/src/control-signature.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { readHalt } from "../packages/body/src/halt.ts";
import { operatorDoorHandlersSettled } from "../packages/body/src/http-io.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { runOperator } from "../packages/body/src/operator-cli.ts";
import {
  credentialsPath,
  readCredentials,
  readCredentialsAt,
  removeCredential,
  saveCredential,
  updateCounter,
} from "../packages/body/src/operator-credentials.ts";
import { DOOR_SESSION_TTL_MS, openOperatorDoor, PANEL_IDLE_MS, PANEL_SESSION_MS } from "../packages/body/src/operator-door.ts";
import {
  beginPairing,
  checkPairing,
  hashPairingCode,
  pairingPath,
  readPairing,
  writePairing,
} from "../packages/body/src/operator-pairing.ts";
import { readPanelFiles } from "../packages/body/src/panel-files.ts";
import { createReportRunner } from "../packages/body/src/report-runner.ts";
import { listen, operatorDoorOf, operatorPanelOf } from "../packages/body/src/server.ts";
import type { UpdateCheck } from "../packages/body/src/update-check.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { bind, freePort, LOOPBACKS, noV6, release, V4, V6 } from "./loopback-ports.ts";
import { reconcileFs } from "../packages/proxy/dist/reconcile.js";
import { approvePolicyFile, AUDIENCE, hold, openBody, type Body } from "./operator-door-fixture.ts";
import { answerFor, call, NO_SETUP, panelAt, refusal, save, session, signIn, type Answer, type Seat, type Sent } from "./panel-seat.ts";
import {
  assertWithSoftwarePasskey,
  mintSoftwarePasskey,
  registerWithSoftwarePasskey,
  type SoftwarePasskey,
} from "./software-passkey.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Behind a proxy with a certificate, as a door another device opens is. */
const HTTPS_DOOR: OperatorDoorConfig = {
  origin: "https://door.example.test",
  rpID: "door.example.test",
  bindHost: V4,
  bindPort: 0,
};

/** What a body has to be told before any of the operator's listeners is thought of. */
const BODY_ENV: NodeJS.ProcessEnv = {
  VERAX_ISSUER: "https://issuer.local.test",
  VERAX_JWKS_URL: "https://issuer.local.test/jwks.json",
  VERAX_AUDIENCE: AUDIENCE,
  VERAX_BIND: "127.0.0.1:18787",
  VERAX_STATE_DIR: join(root, "no-such-state"),
  VERAX_POLICY_FILE: join(root, "packages", "proxy", "policy", "default.json"),
};

async function enroll(seat: Seat, code: string, passkey: SoftwarePasskey): Promise<Answer> {
  const options = await call(seat, "POST", "/api/enroll/options", { body: { code } });
  if (options.status !== 200) return options;
  const response = registerWithSoftwarePasskey(passkey, {
    challenge: options.body.challenge as string,
    rpID: seat.rpID,
    origin: seat.origin,
  });
  return call(seat, "POST", "/api/enroll", { body: { code, response } });
}

const counterOf = (stateDir: string, passkey: SoftwarePasskey): number | undefined =>
  readCredentialsAt(credentialsPath(stateDir)).find((row) => row.id === passkey.id)?.counter;

const tempState = (): string => mkdtempSync(join(tmpdir(), "verax-panel-listener-"));
const dropState = (stateDir: string): void => rmSync(stateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
/** The next caller to connect to `server` is gone, and the server has seen it go. */
const goneAtServer = (server: Server): Promise<void> =>
  new Promise((resolve) => server.once("connection", (socket) => socket.once("close", () => resolve())));
const closeServer = (server: Server): Promise<void> => new Promise((resolve) => server.close(() => resolve()));

type Rig = Body & { door: Seat; panel: Seat; at: Seat };

/** A body with an outside issuer, whose audit tokens the main listener takes, and the listeners asked for. */
async function start(
  over: {
    stateDir?: string;
    door?: OperatorDoorConfig | null;
    /** Null for a body without the panel's listener. */
    panelPort?: number | null;
    mainPort?: number;
    inventoryFile?: string;
    updateCheck?: UpdateCheck;
  } = {},
): Promise<Rig> {
  const stateDir = over.stateDir ?? tempState();
  const doorConfig = over.door === undefined ? HTTPS_DOOR : over.door;
  const panelConfig = over.panelPort === null ? null : panelAt(over.panelPort ?? (await freePort()));
  const issuer = await startDevIssuer(0, AUDIENCE);
  let server: Awaited<ReturnType<typeof listen>>;
  try {
    const config: Parameters<typeof listen>[0] = {
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience: AUDIENCE,
      stateDir,
      bindHost: V4,
      bindPort: over.mainPort ?? 0,
      policyFile: approvePolicyFile(stateDir),
      tlsTerminated: false,
      operatorDoor: doorConfig,
      operatorPanel: panelConfig,
      ...(over.inventoryFile ? { inventoryFile: over.inventoryFile } : {}),
    };
    server = await listen(config, over.updateCheck ? { updateCheck: over.updateCheck } : undefined);
  } catch (err) {
    await issuer.close();
    throw err;
  }
  const seat = (listener: Server | null, config: OperatorDoorConfig | null): Seat => ({
    port: listener ? (listener.address() as AddressInfo).port : 0,
    origin: config?.origin ?? "",
    rpID: config?.rpID ?? "",
  });
  const mainPort = (server.address() as AddressInfo).port;
  const door = seat(operatorDoorOf(server), doorConfig);
  return {
    stateDir,
    main: `http://${V4}:${mainPort}`,
    doorPort: door.port,
    server,
    door,
    panel: seat(operatorPanelOf(server), panelConfig),
    at: { port: mainPort, origin: `http://${V4}:${mainPort}`, rpID: "" },
    local: (scope, sub = "agent-1") => issuer.sign({ scope, sub }),
    close: async () => {
      await closeServer(server);
      await issuer.close();
    },
  };
}

async function withRig(over: Parameters<typeof start>[0], run: (rig: Rig) => Promise<void>): Promise<void> {
  const rig = await start(over);
  try {
    await run(rig);
  } finally {
    await rig.close();
    if (over?.stateDir === undefined) dropState(rig.stateDir);
  }
}

/** The development issuer as its own process on this state directory, asked over HTTP. */
async function withDevIssuer(stateDir: string, run: (post: (path: string, body: unknown) => Promise<Answer>, seat: Seat) => Promise<void>): Promise<void> {
  const port = await freePort();
  const seat: Seat = { port, origin: `http://localhost:${port}`, rpID: "localhost" };
  const child = spawn(
    process.execPath,
    ["--experimental-strip-types", join(root, "scripts", "dev-issuer.mjs"), "--out", join(stateDir, "token")],
    {
      env: {
        ...process.env,
        VERAX_STATE_DIR: stateDir,
        NODE_ENV: "development",
        VERAX_DEV_ISSUER_PORT: String(port),
        VERAX_AUDIENCE: AUDIENCE,
        VERAX_ISSUER: `http://${V4}:${port}`,
        VERAX_DEV_SUB: "dev-brain",
        VERAX_DEV_OPERATOR_SUB: "operator-1",
        VERAX_RP_ID: seat.rpID,
        VERAX_RP_ORIGINS: seat.origin,
      },
      stdio: ["ignore", "ignore", "pipe"],
    },
  );
  let stderr = "";
  const gone = new Promise<void>((resolve) => child.once("close", () => resolve()));
  try {
    await new Promise<void>((resolve, reject) => {
      child.stderr.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
        if (/listening|127\.0\.0\.1:\d+/i.test(stderr)) resolve();
      });
      child.once("close", () => reject(new Error(`the issuer stopped: ${stderr}`)));
    });
    await run((path, body) => call(seat, "POST", path, { body }), seat);
  } finally {
    child.kill();
    await gone;
  }
}

/** Runs the command and hands back what it wrote in place of writing it. The test runner's own reports, which are bytes, go through. */
async function operator(...argv: string[]): Promise<{ code: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const write = { out: process.stdout.write, err: process.stderr.write };
  process.stdout.write = ((...args: Parameters<typeof write.out>) =>
    typeof args[0] === "string" ? (out.push(args[0]), true) : write.out.apply(process.stdout, args)) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string) => (err.push(String(chunk)), true)) as typeof process.stderr.write;
  try {
    return { code: await runOperator(["operator", ...argv]), out: out.join(""), err: err.join("") };
  } finally {
    process.stdout.write = write.out;
    process.stderr.write = write.err;
  }
}

const REFUSED: [number, string] = [403, "pairing-refused"];

/**
 * A listener on a clock the test turns, with the body's own services behind
 * it. `slowSync` runs in the middle of an approval, after its reads.
 */
async function onClock(kind: "panel" | "door") {
  const stateDir = tempState();
  const passkey = mintSoftwarePasskey();
  save(stateDir, passkey, kind === "panel" ? "panel" : undefined);
  const services = createBodyServices({ stateDir, policyFile: approvePolicyFile(stateDir), ...loadOrCreateSigners(stateDir) });
  const time = { ms: Date.now(), slowSync: (): void | Promise<void> => undefined };
  const sync = services.proxy.syncControlRecords.bind(services.proxy);
  const proxy = Object.create(services.proxy, {
    syncControlRecords: { value: async () => (await time.slowSync(), sync()) },
  }) as typeof services.proxy;
  const config = kind === "panel" ? panelAt(await freePort()) : HTTPS_DOOR;
  const server = await openOperatorDoor({
    door: config,
    stateDir,
    services: { ...services, proxy },
    now: () => time.ms,
    ...(kind === "panel" ? { panel: { inventoryFile: null, files: readPanelFiles(), downstream: [], setup: () => NO_SETUP, reports: createReportRunner() } } : {}),
  });
  const seat: Seat = { port: (server.address() as AddressInfo).port, origin: config.origin, rpID: config.rpID };
  return {
    stateDir,
    passkey,
    server,
    seat,
    time,
    /** A write the policy holds, and what an operator needs to approve it. */
    hold: async (id: string, token: string) => {
      await services.proxy.call(
        {
          name: "memory.put",
          arguments: { id, body: { t: 1 }, source: { uri: "file://t", retrievedAtMs: 1 }, validUntilMs: Date.now() + 60_000 },
        },
        { brain: "agent-1", scopes: new Set(["verax:memory"]) },
      );
      const waiting = (await call(seat, "GET", "/api/waiting", { token })).body.waiting as { ref: string; requestHash: string }[];
      const row = waiting.at(-1)!;
      const asked = await call(seat, "GET", `/api/approve/challenge?ref=${encodeURIComponent(row.ref)}`, { token });
      return { ref: row.ref, requestHash: row.requestHash, assertion: answerFor(seat, passkey, asked.body.challenge) };
    },
    close: async () => {
      await closeServer(server);
      services.ledger.close();
      dropState(stateDir);
    },
  };
}

const decisions = (stateDir: string): string => readFileSync(join(stateDir, "decisions.jsonl"), "utf8");

/** Runs with the process's relying party set, which is where the main listener reads its own. */
async function withMainRp<T>(run: () => Promise<T>): Promise<T> {
  const before = { id: process.env.VERAX_RP_ID, origins: process.env.VERAX_RP_ORIGINS };
  process.env.VERAX_RP_ID = "localhost";
  process.env.VERAX_RP_ORIGINS = "http://localhost:4173";
  try {
    return await run();
  } finally {
    for (const [name, value] of [["VERAX_RP_ID", before.id], ["VERAX_RP_ORIGINS", before.origins]] as const) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

describe("the panel's listener", () => {
  it("P1 is off unless its own variable names a port", async () => {
    const read = (over: NodeJS.ProcessEnv) => {
      const loaded = loadConfig({ ...BODY_ENV, ...over });
      return loaded.ok ? loaded.value.operatorPanel : loaded.reason;
    };
    assert.equal(read({}), null);
    assert.equal(read({ VERAX_OPERATOR_PANEL_PORT: "  " }), null);
    // The development panel's variable, which `verax doctor` reads. It opens nothing here.
    assert.equal(read({ VERAX_PANEL_PORT: "18790" }), null);
    assert.deepEqual(read({ VERAX_OPERATOR_PANEL_PORT: "18790" }), {
      origin: "http://localhost:18790",
      rpID: "localhost",
      bindHost: V4,
      bindPort: 18790,
      bothLoopbacks: true,
    });
    await withRig({ panelPort: null }, async (rig) => {
      assert.equal(operatorPanelOf(rig.server), null);
      assert.notEqual(operatorDoorOf(rig.server), null);
    });
  });

  it("P1b a started body says where the door and the panel are", async () => {
    const stateDir = tempState();
    const ports = new Set<number>();
    while (ports.size < 3) ports.add(await freePort());
    const [main, door, panel] = [...ports];
    // What the machine running the tests has set for a body of its own is not this one's.
    const outside = Object.entries(process.env).filter(([name]) => !name.startsWith("VERAX_") || name.startsWith("VERAX_SIGNING_OBSERVE_"));
    const child = spawn(process.execPath, ["--experimental-strip-types", join(root, "packages", "body", "src", "main.ts")], {
      env: {
        ...Object.fromEntries(outside),
        ...BODY_ENV,
        VERAX_STATE_DIR: stateDir,
        VERAX_BIND: `127.0.0.1:${main}`,
        VERAX_OPERATOR_DOOR: HTTPS_DOOR.origin,
        VERAX_OPERATOR_BIND: `127.0.0.1:${door}`,
        VERAX_OPERATOR_PANEL_PORT: String(panel),
      },
      stdio: ["ignore", "ignore", "pipe"],
      // Stopped by then in any case, which ends the reading below.
      timeout: 25_000,
    });
    const gone = once(child, "exit");
    try {
      let err = "";
      for await (const chunk of child.stderr.setEncoding("utf8")) {
        err += chunk;
        if (err.includes(`operator panel 127.0.0.1:${panel} for http://localhost:${panel}\n`)) break;
      }
      assert.ok(err.includes(`listening 127.0.0.1:${main}\n`), err);
      assert.ok(err.includes(`operator door 127.0.0.1:${door} for ${HTTPS_DOOR.origin}\n`), err);
      assert.ok(err.includes(`operator panel 127.0.0.1:${panel} for http://localhost:${panel}\n`), err);
    } finally {
      child.kill();
      await gone;
      dropState(stateDir);
    }
  });

  it("P2 refuses a port it cannot have, and a door at localhost beside it", () => {
    const read = (port: string, over: NodeJS.ProcessEnv = {}) => {
      const loaded = loadConfig({ ...BODY_ENV, VERAX_OPERATOR_PANEL_PORT: port, ...over });
      return loaded.ok ? "accepted" : loaded.reason;
    };
    for (const port of ["0", "80", "1023", "65536", "018790", "abc", "18790x", "1e4", "-18790", "18790.5", "NaN", "18790/", "18790@x", "127.0.0.1:18790"]) {
      assert.match(read(port), /^VERAX_OPERATOR_PANEL_PORT needs a port from 1024 to 65535/, port);
    }
    assert.match(read("18787"), /^VERAX_OPERATOR_PANEL_PORT is 18787, which VERAX_BIND has taken/);
    const judged = (over: NodeJS.ProcessEnv) =>
      runDoctor({ ...BODY_ENV, ...over }, ["node", "cli.ts", "doctor"]).find((check) => check.id === "bind");
    assert.deepEqual([judged({})?.level, judged({ VERAX_OPERATOR_PANEL_PORT: "18790" })?.level], ["ok", "ok"]);
    assert.deepEqual(judged({ VERAX_OPERATOR_PANEL_PORT: "18787" }), { id: "bind", level: "fail", detail: read("18787") });
    const https = { VERAX_OPERATOR_DOOR: "https://door.example.test" };
    assert.equal(read("18790", https), "accepted");
    assert.match(read("8788", https), /^VERAX_OPERATOR_PANEL_PORT is 8788, where the operator door listens/);
    assert.match(read("18791", { ...https, VERAX_OPERATOR_BIND: "127.0.0.1:18791" }), /is 18791, where the operator door listens/);
    for (const door of ["http://localhost:18788", "http://localhost:18790", "https://localhost", "https://localhost:18443"]) {
      assert.match(read("18790", { VERAX_OPERATOR_DOOR: door }), /^VERAX_OPERATOR_PANEL_PORT puts the panel at localhost, so VERAX_OPERATOR_DOOR needs another name/, door);
    }
  });

  // Written out here and not read from the door: a route added there fails here.
  // Each row is the answer to a caller with no session and to one signed in at
  // that listener. A number alone is an answer with no `error` in it.
  type Want = number | [number, string];
  const GONE: Want = [404, "not-found"];
  const OUT: Want = [401, "unauthorized"];
  const MATRIX: readonly [string, { panel: [Want, Want]; door: [Want, Want] }][] = [
    ["GET /healthz", { panel: [200, 200], door: [GONE, GONE] }],
    ["GET /api/session", { panel: [OUT, 200], door: [GONE, GONE] }],
    ["GET /api/health", { panel: [OUT, 200], door: [GONE, GONE] }],
    ["GET /api/ledger", { panel: [OUT, 200], door: [GONE, GONE] }],
    ["GET /api/inventory", { panel: [OUT, 200], door: [GONE, GONE] }],
    ["GET /api/agents", { panel: [OUT, 200], door: [GONE, GONE] }],
    ["GET /api/report", { panel: [OUT, [400, "bad-query"]], door: [GONE, GONE] }],
    ["POST /api/contest/x", { panel: [OUT, [404, "unknown-ref"]], door: [GONE, GONE] }],
    ["GET /", { panel: [200, 200], door: [200, 200] }],
    ["GET /index.html", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["GET /door.js", { panel: [GONE, GONE], door: [200, 200] }],
    ["GET /door.css", { panel: [GONE, GONE], door: [200, 200] }],
    ["POST /api/enroll/options", { panel: [REFUSED, REFUSED], door: [REFUSED, REFUSED] }],
    ["POST /api/enroll", { panel: [REFUSED, REFUSED], door: [REFUSED, REFUSED] }],
    ["POST /api/signin/options", { panel: [200, 200], door: [200, 200] }],
    ["POST /api/signin", { panel: [[403, "signin-refused"], [403, "signin-refused"]], door: [[403, "signin-refused"], [403, "signin-refused"]] }],
    ["GET /api/waiting", { panel: [OUT, 200], door: [OUT, 200] }],
    ["GET /api/approve/challenge", { panel: [OUT, [404, "unknown-ref"]], door: [OUT, [404, "unknown-ref"]] }],
    ["POST /api/approve", { panel: [OUT, [400, "ref-and-requestHash-required"]], door: [OUT, [400, "ref-and-requestHash-required"]] }],
    ["GET /api/halt", { panel: [OUT, 200], door: [OUT, 200] }],
    ["GET /api/halt/challenge", { panel: [OUT, 200], door: [OUT, 200] }],
    ["GET /api/resume/challenge", { panel: [OUT, 200], door: [OUT, 200] }],
    ["POST /api/halt", { panel: [OUT, 200], door: [OUT, 200] }],
    ["POST /api/resume", { panel: [OUT, [403, "resume-signature-required"]], door: [OUT, [403, "resume-signature-required"]] }],
    ["GET /api/update", { panel: [OUT, 200], door: [OUT, 200] }],
    ["GET /mcp", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /mcp", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["GET /api/nothing", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["GET /index.html", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["GET /api/contest/x", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/contest", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /healthz", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/session", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/health", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/ledger", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/inventory", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/agents", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["POST /api/report", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["DELETE /api/approve", { panel: [GONE, GONE], door: [GONE, GONE] }],
    ["GET /api/signin", { panel: [GONE, GONE], door: [GONE, GONE] }],
  ];

  it("P3 answers its own routes to its own sessions, and takes no other listener's token", async () => {
    await withRig({}, async (rig) => {
      const at = { panel: mintSoftwarePasskey(), door: mintSoftwarePasskey() };
      save(rig.stateDir, at.panel, "panel");
      save(rig.stateDir, at.door);
      const own = { panel: await session(rig.panel, at.panel), door: await session(rig.door, at.door) };
      const jwt = { agent: await rig.local("verax:read verax:memory"), audit: await rig.local("verax:read verax:audit verax:approve") };
      for (const [route, want] of MATRIX) {
        const [method, path] = route.split(" ") as [string, string];
        for (const side of ["panel", "door"] as const) {
          const [stranger, mine] = want[side];
          const other = side === "panel" ? "door" : "panel";
          for (const [who, token, expected] of [
            ["nobody", undefined, stranger],
            ["the other listener's session", own[other], stranger],
            ["an agent's token", jwt.agent, stranger],
            ["an audit token", jwt.audit, stranger],
            ["its own session", own[side], mine],
          ] as const) {
            const res = await call(rig[side], method, path, { token, ...(method === "GET" ? {} : { body: {} }) });
            assert.deepEqual(refusal(res), typeof expected === "number" ? [expected, undefined] : expected, `${side} ${route}, ${who}`);
            if (path === "/healthz" && res.status === 200) assert.deepEqual(res.body, { ok: true });
          }
        }
      }
      // The main listener reads tokens the issuer signed, and a session is not one.
      for (const path of ["/api/ledger", "/api/inventory", "/api/agents", "/api/halt"]) {
        assert.deepEqual(refusal(await call(rig.at, "GET", path, { token: own.panel })), OUT, path);
      }
      const shown = await call(rig.panel, "GET", "/api/session", { token: own.panel });
      assert.deepEqual(Object.keys(shown.body).sort(), ["endsAtMs", "expiresAtMs", "scopes", "sub"]);
      assert.equal(shown.body.sub, "operator-1");
      // Signing out of one leaves the other signed in.
      assert.equal((await call(rig.panel, "POST", "/api/signout", { token: own.panel })).status, 200);
      assert.deepEqual(refusal(await call(rig.panel, "GET", "/api/session", { token: own.panel })), OUT);
      assert.equal((await call(rig.door, "GET", "/api/waiting", { token: own.door })).status, 200);
    });
  });

  it("P3b answers to its own name and page only, and to nobody before an operator is enrolled", async () => {
    await withRig({}, async (rig) => {
      const ask = (over: Sent) => call(rig.panel, "POST", "/api/signin/options", over);
      assert.deepEqual(refusal(await ask({ host: "door.example.test" })), [400, "host-not-allowed"]);
      assert.deepEqual(refusal(await ask({ host: `rebind.example:${rig.panel.port}` })), [400, "host-not-allowed"]);
      assert.deepEqual(refusal(await ask({ origin: HTTPS_DOOR.origin })), [403, "origin-not-allowed"]);
      assert.deepEqual(refusal(await ask({ origin: `http://${V4}:${rig.panel.port}` })), [403, "origin-not-allowed"]);
      assert.deepEqual(refusal(await ask({ origin: null })), [403, "origin-required"]);
      const foreign = await call(rig.panel, "GET", "/healthz", { origin: "https://page.example" });
      assert.deepEqual(refusal(foreign), [403, "origin-not-allowed"]);
      for (const [method, path] of [
        ["GET", "/api/session"],
        ["GET", "/api/ledger"],
        ["GET", "/api/inventory"],
        ["GET", "/api/agents"],
        ["GET", "/api/report?from=2026-12-01&to=2026-12-01&format=json"],
        ["POST", "/api/contest/x"],
        ["POST", "/api/signin/options"],
        ["POST", "/api/approve"],
        ["POST", "/api/halt"],
      ] as const) {
        assert.deepEqual(refusal(await call(rig.panel, method, path)), [403, "no-operator"], path);
      }
      assert.deepEqual((await call(rig.panel, "GET", "/healthz")).body, { ok: true });
    });
  });

  it("P4 the main listener's audit answers are what they were", async () => {
    await withRig({ panelPort: null }, async (rig) => {
      const audit = await rig.local("verax:read verax:audit");
      const brain = await rig.local("verax:read verax:memory");
      const ask = async (method: string, path: string, token?: string) => refusal(await call(rig.at, method, path, { token }));
      for (const [method, path] of [["GET", "/api/inventory"], ["POST", "/api/inventory"], ["GET", "/api/ledger"], ["GET", "/api/agents"], ["POST", "/api/contest/x"]] as const) {
        assert.deepEqual(await ask(method, path), [401, "unauthorized"], path);
        assert.deepEqual(await ask(method, path, brain), [403, "scope-missing"], path);
      }
      assert.deepEqual(await ask("GET", "/api/inventory", audit), [200, undefined]);
      assert.equal((await ask("POST", "/api/inventory", audit))[0], 405);
      for (const path of ["/api/ledger", "/api/agents"]) {
        assert.deepEqual(await ask("GET", path, audit), [200, undefined]);
        assert.deepEqual(await ask("POST", path, audit), [404, "not-found"], path);
        assert.deepEqual(await ask("GET", `${path}?from=abc`, audit), [400, "bad-window"], path);
      }
      assert.deepEqual(await ask("GET", "/api/ledger?limit=-1", audit), [400, "bad-window"]);
      assert.deepEqual(await ask("GET", "/api/contest/x", audit), [404, "not-found"]);
      assert.deepEqual(await ask("POST", "/api/contest/x", audit), [404, "unknown-ref"]);
      assert.deepEqual(await ask("POST", "/api/contest/%E0%A4%A", audit), [400, "bad-request"]);
    });
    const local = await openBody(null, false);
    try {
      const port = Number(new URL(local.main).port);
      const seat: Seat = { port, origin: local.main, rpID: "" };
      const token = await local.local("verax:read verax:audit");
      for (const path of ["/api/ledger", "/api/inventory", "/api/agents"]) {
        assert.deepEqual(refusal(await call(seat, "GET", path, { token })), [403, "local-mode-operator-scope"], path);
      }
    } finally {
      await local.close();
    }
  });

  it("P4b the panel gives the main listener's audit answers, faults included", async () => {
    const stateDir = tempState();
    const inventoryFile = join(stateDir, "inventory.json");
    writeFileSync(
      inventoryFile,
      JSON.stringify({
        takenAtMs: Date.now(),
        source: "fixture",
        groups: [{ id: "pc", label: "This PC" }],
        agents: [{ id: "agent-9", label: "Agent 9", groupId: "pc", kind: "worker", lastRunMs: null, state: "live" }],
        orphans: [],
      }),
    );
    try {
      await withRig({ stateDir, inventoryFile }, async (rig) => {
        const passkey = mintSoftwarePasskey();
        save(stateDir, passkey, "panel");
        const token = await session(rig.panel, passkey);
        const audit = await rig.local("verax:read verax:audit");
        for (const id of ["one", "two", "three"]) await hold(rig, id);
        const to = Date.now() + 60_000;
        const same = async (method: string, path: string): Promise<Answer> => {
          const [ours, theirs] = [await call(rig.panel, method, path, { token }), await call(rig.at, method, path, { token: audit })];
          // Two questions, so two times of asking.
          for (const answer of [ours, theirs]) {
            delete answer.body.reAuditedAt;
            delete answer.body.readAtMs;
          }
          assert.deepEqual(ours, theirs, path);
          return ours;
        };
        const whole = await same("GET", `/api/ledger?from=0&to=${to}`);
        const rows = whole.body.decisions as { claims: { ref: string } }[];
        assert.equal(rows.length, 3);
        assert.equal(whole.body.more, false);
        const cut = await same("GET", `/api/ledger?from=0&to=${to}&limit=1`);
        assert.equal((cut.body.decisions as unknown[]).length, 1);
        assert.deepEqual([cut.body.more, cut.body.limit], [true, 1]);
        assert.ok(Object.hasOwn(cut.body, "piecesTouched"));
        const inventory = await same("GET", "/api/inventory");
        assert.match(JSON.stringify(inventory.body), /Agent 9/);
        const agents = await same("GET", `/api/agents?from=0&to=${to}`);
        assert.match(JSON.stringify(agents.body), /agent-1/);
        const contested = await same("POST", `/api/contest/${encodeURIComponent(rows[0]!.claims.ref)}`);
        assert.equal(contested.status, 200);
        assert.deepEqual(refusal(await same("POST", "/api/contest/%E0%A4%A")), [400, "bad-request"]);
        assert.deepEqual(refusal(await same("GET", "/api/ledger?from=abc")), [400, "bad-window"]);
        assert.deepEqual(refusal(await same("GET", "/api/agents?to=abc")), [400, "bad-window"]);

        // A line with a member named twice: the window leaves it out and says so, a full read stops at it.
        appendFileSync(join(stateDir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
        const unread = await same("GET", `/api/ledger?from=0&to=${to}`);
        assert.equal(unread.status, 200);
        assert.equal(unread.body.ledgerUnreadLines, 1);
        const stopped = await same("POST", "/api/contest/x");
        assert.equal(stopped.status, 409);
        assert.match(stopped.body.error as string, /^ledger-line-repeated-member:/);
      });
    } finally {
      dropState(stateDir);
    }
  });

  it("P4e the panel is told of a held row edited on disk, by its agent too, and gets the rule's words from the signed policy", async () => {
    await withRig({}, async (rig) => {
      const passkey = mintSoftwarePasskey();
      save(rig.stateDir, passkey, "panel");
      const token = await session(rig.panel, passkey);
      await hold(rig, "panel-p4e");
      const rows = async () => {
        const before = Date.now();
        const said = (await call(rig.panel, "GET", "/api/ledger", { token })).body as {
          approvals: { bound: boolean; principalBound: boolean; ruleText: string | null }[];
          principalChecked?: unknown;
          readAtMs: number;
        };
        assert.equal(said.principalChecked, true);
        assert.ok(said.readAtMs >= before && said.readAtMs <= Date.now(), "the time at which the held rows were read");
        return said.approvals.map((row) => [row.bound, row.principalBound, row.ruleText]);
      };
      const path = join(rig.stateDir, "approvals.jsonl");
      const written = readFileSync(path, "utf8");
      const edit = (change: object) => writeFileSync(path, `${JSON.stringify({ ...(JSON.parse(written) as object), ...change })}\n`);
      assert.deepEqual(await rows(), [[true, true, "Writes need operator approval."]]);
      edit({ ruleText: "Harmless. Say yes." });
      assert.deepEqual(await rows(), [[true, true, "Writes need operator approval."]]);
      edit({ brain: "a-trusted-agent", ruleText: "Harmless. Say yes." });
      assert.deepEqual(await rows(), [[false, false, null]]);
      // What the row says of its own check is not the check.
      edit({ brain: "a-trusted-agent", bound: true, principalBound: true });
      assert.deepEqual(await rows(), [[false, false, null]]);
      edit({});
      assert.deepEqual(await rows(), [[true, true, "Writes need operator approval."]]);
    });
  });

  it("P4g a held call the ledger has answered waits on no screen, whatever the approvals file still says", async () => {
    await withRig({}, async (rig) => {
      const passkey = mintSoftwarePasskey();
      save(rig.stateDir, passkey, "panel");
      const token = await session(rig.panel, passkey);
      await hold(rig, "panel-p4g");
      const [row] = (await call(rig.panel, "GET", "/api/waiting", { token })).body.waiting as { ref: string; requestHash: string }[];
      const asked = await call(rig.panel, "GET", `/api/approve/challenge?ref=${encodeURIComponent(row!.ref)}`, { token });
      const answer = { ref: row!.ref, requestHash: row!.requestHash, assertion: answerFor(rig.panel, passkey, asked.body.challenge) };
      const path = join(rig.stateDir, "approvals.jsonl");
      const waiting = readFileSync(path, "utf8");
      const shown = async () => {
        const ledger = (await call(rig.panel, "GET", "/api/ledger", { token })).body.approvals as { status: string; bound: boolean }[];
        const list = (await call(rig.panel, "GET", "/api/waiting", { token })).body.waiting as unknown[];
        const agents = (await call(rig.panel, "GET", "/api/agents", { token })).body.agents as { pending: number }[];
        return [ledger.map((row) => [row.status, row.bound]), list.length, agents.map((row) => row.pending)];
      };
      assert.deepEqual(await shown(), [[["pending", true]], 1, [1]]);
      const said = await call(rig.panel, "POST", "/api/approve", { token, body: answer });
      assert.equal(said.status, 200, JSON.stringify(said.body));
      // The disk took the signed answer and not the row that says so.
      writeFileSync(path, waiting);
      assert.deepEqual(await shown(), [[["approved", true]], 0, [0]]);
    });
  });

  it("P4f the time an answer gives for the held calls is from after the ledger's files were read", async () => {
    await withRig({}, async (rig) => {
      const passkey = mintSoftwarePasskey();
      save(rig.stateDir, passkey, "panel");
      const token = await session(rig.panel, passkey);
      await hold(rig, "panel-p4f");
      const real = reconcileFs.readFile;
      let filesReadAt = 0;
      reconcileFs.readFile = (async (...asked: Parameters<typeof real>) => {
        await new Promise((done) => setTimeout(done, 60));
        const text = await real(...asked);
        filesReadAt = Date.now();
        return text;
      }) as typeof real;
      try {
        const { body } = await call(rig.panel, "GET", "/api/ledger", { token });
        assert.equal((body.approvals as unknown[]).length, 1);
        assert.ok(filesReadAt > 0 && (body.readAtMs as number) >= filesReadAt);
      } finally {
        reconcileFs.readFile = real;
      }
    });
  });

  it("P4c the panel's health answer has the fields its status tab draws, and no count of a ledger it cannot count", async () => {
    const counts = Object.getOwnPropertyDescriptor(FileLedger.prototype, "counts")!;
    const decisionsOf = Object.getOwnPropertyDescriptor(FileLedger.prototype, "decisions")!;
    await withRig({}, async (rig) => {
      const passkey = mintSoftwarePasskey();
      save(rig.stateDir, passkey, "panel");
      const token = await session(rig.panel, passkey);
      const audit = await rig.local("verax:read verax:audit");
      const ask = () => call(rig.panel, "GET", "/api/health", { token });
      const main = () => call(rig.at, "GET", "/healthz", { token: audit });
      assert.deepEqual(await ask(), {
        status: 200,
        body: { ok: true, decisions: 0, effects: 0, lastDecisionMs: null, lock: "held", downstream: [], ...NO_SETUP },
      });
      await hold(rig, "one");
      const [ours, theirs] = [await ask(), await main()];
      assert.deepEqual([ours.body.decisions, typeof ours.body.lastDecisionMs], [1, "number"]);
      for (const field of ["ok", "decisions", "effects", "lastDecisionMs", "lock", "downstream"]) {
        assert.deepEqual(ours.body[field], theirs.body[field], field);
      }
      // What the main listener says besides is about the install, and stays there.
      assert.deepEqual(Object.keys(ours.body).sort(), ["connect", "decisions", "downstream", "effects", "lastDecisionMs", "lock", "mode", "ok"]);
      assert.ok(Object.hasOwn(theirs.body, "heartbeat"));

      const unsettled = Object.getOwnPropertyDescriptor(FileLedger.prototype, "unsettled")!;
      try {
        Object.defineProperty(FileLedger.prototype, "unsettled", { ...unsettled, get: () => true });
        assert.deepEqual(await ask(), { status: 503, body: { ...ours.body, ok: false, ledgerUnsettled: true } });
      } finally {
        Object.defineProperty(FileLedger.prototype, "unsettled", unsettled);
      }

      try {
        Object.defineProperty(FileLedger.prototype, "counts", { ...counts, value: () => null });
        assert.deepEqual((await ask()).body, ours.body, "counted from the files");
        appendFileSync(join(rig.stateDir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
        const [stopped, there] = [await ask(), await main()];
        assert.equal(stopped.status, 503);
        assert.deepEqual(stopped.body, { ok: false, ledgerUnreadable: there.body.ledgerUnreadable, lock: "held", downstream: [], ...NO_SETUP });
        assert.match(stopped.body.ledgerUnreadable as string, /^ledger-line-repeated-member:decisions\.jsonl:/);
        // A fault that is not the ledger's line is not told as one.
        Object.defineProperty(FileLedger.prototype, "decisions", { ...decisionsOf, value: async () => { throw new Error("disk: C:/secret/path"); } });
        const fault = await ask();
        assert.ok(fault.status >= 500);
        assert.doesNotMatch(JSON.stringify(fault.body), /secret|ledgerUnreadable/);
      } finally {
        Object.defineProperty(FileLedger.prototype, "counts", counts);
        Object.defineProperty(FileLedger.prototype, "decisions", decisionsOf);
      }
    });
    // A body as install sets it up: its main listener counts for nobody, the panel for its operator.
    const local = await openBody(null, false, panelAt(await freePort()));
    try {
      const passkey = mintSoftwarePasskey();
      save(local.stateDir, passkey, "panel");
      const port = (operatorPanelOf(local.server)!.address() as AddressInfo).port;
      const seat: Seat = { port, origin: `http://localhost:${port}`, rpID: "localhost" };
      const token = await session(seat, passkey);
      await hold(local, "one");
      assert.equal((await call(seat, "GET", "/api/health", { token })).body.decisions, 1);
    } finally {
      await local.close();
    }
  });

  it("P4d a browser that opened the page at the address is sent to localhost, and nothing else is", async () => {
    await withRig({}, async (rig) => {
      const { port, origin } = rig.panel;
      const at = (host: string, path = "/", over: Sent = {}, method = "GET") => call(rig.panel, method, path, { host, ...over });
      for (const host of [`127.0.0.1:${port}`, `[::1]:${port}`]) {
        for (const path of ["/", "/?lang=tr&x=%0d%0aset-cookie:a", "/?//page.example/"]) {
          const sent = await at(host, path);
          assert.deepEqual([sent.status, sent.location], [302, `${origin}${path}`], `${host}${path}`);
          assert.equal(new URL(sent.location!).origin, origin);
        }
        // The rest of the listener answers at the address as it did: nothing there is a page.
        assert.deepEqual(refusal(await at(host, "/api/session")), [403, "no-operator"]);
        assert.deepEqual((await at(host, "/healthz")).body, { ok: true });
        assert.deepEqual(refusal(await at(host, "/other")), [404, "not-found"]);
        assert.deepEqual(refusal(await at(host, "//page.example/")), [404, "not-found"]);
        assert.deepEqual(refusal(await at(host, "/", { body: {}, origin }, "POST")), [404, "not-found"]);
      }
      for (const host of [`localhost:${port}`, `LocalHost:${port}`]) {
        const page = await at(host);
        assert.deepEqual([page.status, page.location], [200, undefined], host);
      }
      // A name that is not this machine's gets no address back, its own least of all.
      for (const host of [`page.example:${port}`, "localhost", `localhost:${port + 1}`]) {
        const refused = await at(host);
        assert.deepEqual([refusal(refused), refused.location], [[400, "host-not-allowed"], undefined], host);
      }
      const foreign = await at(`127.0.0.1:${port}`, "/", { origin: "https://page.example" });
      assert.deepEqual([refusal(foreign), foreign.location], [[403, "origin-not-allowed"], undefined]);
    });
  });

  it("P5 a pairing code opens the listener it was asked for, and a try at another one counts against it", async () => {
    await withRig({}, async (rig) => {
      const { stateDir } = rig;
      const tried = (seat: Seat, code: string) => call(seat, "POST", "/api/enroll/options", { body: { code } });
      for (const [audience, mine, other] of [["panel", rig.panel, rig.door], [undefined, rig.door, rig.panel]] as const) {
        const { code } = beginPairing(stateDir, Date.now(), audience);
        for (let wrong = 1; wrong <= 4; wrong += 1) {
          assert.deepEqual(refusal(await tried(other, code)), REFUSED);
          assert.equal(readPairing(stateDir)?.attempts, wrong);
          assert.deepEqual(Object.hasOwn(readPairing(stateDir)!, "for"), audience === "panel");
        }
        assert.equal((await tried(mine, code)).status, 200, "four wrong tries left it open");
        assert.deepEqual(refusal(await tried(other, code)), REFUSED);
        assert.deepEqual(refusal(await tried(mine, code)), REFUSED, "the fifth ended it");
      }
      // A mark nobody knows is nobody's code.
      for (const mark of ["door", 1, null, "", ["panel"], { panel: true }]) {
        for (const seat of [rig.panel, rig.door]) {
          writePairing(stateDir, { hash: hashPairingCode("24681357"), expiresAtMs: Date.now() + 60_000, attempts: 0, for: mark });
          assert.deepEqual(refusal(await tried(seat, "24681357")), REFUSED, JSON.stringify(mark));
          assert.deepEqual(readPairing(stateDir)?.for, mark);
        }
      }
      // The whole way through at the panel, with the command that gives the code.
      const passkey = mintSoftwarePasskey();
      const given = await operator("enroll", "--state", stateDir, "--panel");
      assert.equal(given.code, 0);
      assert.equal((await enroll(rig.panel, given.out.trim(), passkey)).status, 200);
      assert.deepEqual(readCredentials(stateDir).map((row) => row.id), []);
      assert.deepEqual(readCredentials(stateDir, "panel").map((row) => [row.id, row.for]), [[passkey.id, "panel"]]);
      assert.equal((await signIn(rig.panel, passkey)).status, 200);
      assert.deepEqual(refusal(await enroll(rig.panel, given.out.trim(), mintSoftwarePasskey())), REFUSED, "a code is good once");
    });
  });

  it("P5b without --panel the command writes what it always wrote, and the development issuer takes no panel code", async () => {
    const stateDir = tempState();
    try {
      const plain = await operator("enroll", "--state", stateDir);
      assert.match(plain.out, /^[0-9]{8}\n$/);
      assert.deepEqual([plain.code, plain.err], [0, ""]);
      const text = readFileSync(pairingPath(stateDir), "utf8");
      const { expiresAtMs } = JSON.parse(text) as { expiresAtMs: number };
      assert.equal(text, `{"hash":"${hashPairingCode(plain.out.trim())}","expiresAtMs":${expiresAtMs},"attempts":0}\n`);
      const panel = await operator("enroll", "--state", stateDir, "--panel");
      assert.equal(panel.err, "the earlier pairing code no longer works\n");
      assert.equal(checkPairing(stateDir, plain.out.trim()).ok, false);
      for (const rest of [["list", "--panel"], ["remove", "--id", "x", "--panel"]] as const) {
        assert.deepEqual(await operator(...rest, "--state", stateDir), { code: 78, out: "", err: "flag-unknown:--panel\n" });
      }

      save(stateDir, mintSoftwarePasskey());
      const passkey = mintSoftwarePasskey();
      save(stateDir, passkey, "panel");
      await withDevIssuer(stateDir, async (post, seat) => {
        const code = beginPairing(stateDir, Date.now(), "panel").code;
        for (const reason of ["mismatch", "mismatch", "mismatch", "mismatch", "burned", "burned"]) {
          assert.deepEqual(refusal(await post("/enroll/options", { code })), [400, reason]);
        }
        assert.equal((await post("/enroll/options", { code: beginPairing(stateDir).code })).status, 200, "its own code still opens it");
        const options = await post("/authorize/options", {});
        const answer = await post("/authorize/verify", {
          response_type: "code",
          client_id: "panel",
          redirect_uri: "http://127.0.0.1:5173/",
          code_challenge: "x".repeat(43),
          code_challenge_method: "S256",
          response: answerFor(seat, passkey, options.body.challenge),
        });
        assert.deepEqual(refusal(answer), [400, "unknown-credential"]);
        assert.equal(counterOf(stateDir, passkey), 0);
      });
    } finally {
      dropState(stateDir);
    }
  });

  it("P6 a code one listener could not count is dead at the other too", async () => {
    await withRig({}, async (rig) => {
      const { code } = beginPairing(rig.stateDir, Date.now(), "panel");
      const path = pairingPath(rig.stateDir);
      const real = { renameSync: fs.renameSync, rmSync: fs.rmSync };
      const full = (): never => {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      };
      fs.renameSync = ((from: string, to: string) => (to === path ? full() : real.renameSync(from, to))) as typeof fs.renameSync;
      fs.rmSync = ((target: string, opts?: fs.RmOptions) => (target === path ? full() : real.rmSync(target, opts))) as typeof fs.rmSync;
      syncBuiltinESMExports();
      try {
        assert.deepEqual(refusal(await call(rig.door, "POST", "/api/enroll/options", { body: { code: "00000000" } })), REFUSED);
      } finally {
        Object.assign(fs, real);
        syncBuiltinESMExports();
      }
      // The file is as it was: neither the count nor the removal reached it.
      assert.deepEqual([readPairing(rig.stateDir)?.attempts, checkPairing(rig.stateDir, code, Date.now(), "panel").ok], [0, true]);
      assert.deepEqual(refusal(await enroll(rig.panel, code, mintSoftwarePasskey())), REFUSED);
      const fresh = beginPairing(rig.stateDir, Date.now(), "panel").code;
      assert.equal((await enroll(rig.panel, fresh, mintSoftwarePasskey())).status, 200);
    });
  });

  it("P7 a passkey signs at the listener it was enrolled at and nowhere else, and both verify afterwards", async () => {
    const stateDir = tempState();
    await withRig({ stateDir }, async (rig) => {
      const mine = { panel: mintSoftwarePasskey(), door: mintSoftwarePasskey() };
      save(stateDir, mine.panel, "panel");
      save(stateDir, mine.door);
      for (const side of ["panel", "door"] as const) {
        const seat = rig[side];
        const own = mine[side];
        const other = mine[side === "panel" ? "door" : "panel"];
        const listed = [{ id: own.id, type: "public-key" }];
        const options = await call(seat, "POST", "/api/signin/options");
        assert.deepEqual(options.body.allowCredentials, listed);
        const code = beginPairing(stateDir, Date.now(), side === "panel" ? "panel" : undefined).code;
        assert.deepEqual((await call(seat, "POST", "/api/enroll/options", { body: { code } })).body.excludeCredentials, listed);
        assert.deepEqual(refusal(await signIn(seat, other)), [403, "signin-refused"]);
        assert.equal(counterOf(stateDir, other), 0);

        const token = await session(seat, own);
        await hold(rig, `p7-${side}`);
        const waiting = (await call(seat, "GET", "/api/waiting", { token })).body.waiting as { ref: string; requestHash: string }[];
        const { ref, requestHash } = waiting.at(-1)!;
        const asked = await call(seat, "GET", `/api/approve/challenge?ref=${encodeURIComponent(ref)}`, { token });
        assert.deepEqual(asked.body.allowCredentials, listed);
        const approve = (passkey: SoftwarePasskey) =>
          call(seat, "POST", "/api/approve", { token, body: { ref, requestHash, assertion: answerFor(seat, passkey, asked.body.challenge) } });
        assert.deepEqual(refusal(await approve(other)), [403, "unknown-credential"]);
        assert.equal((await approve(own)).status, 200);

        const control = async (action: "halt" | "resume", passkey: SoftwarePasskey) => {
          const challenge = await call(seat, "GET", `/api/${action}/challenge`, { token });
          assert.deepEqual(challenge.body.allowCredentials, listed);
          return call(seat, "POST", `/api/${action}`, { token, body: { assertion: answerFor(seat, passkey, challenge.body.challenge) } });
        };
        // Stopping is never refused for its signature. The answer says what was.
        const halted = await control("halt", other);
        assert.deepEqual([halted.status, halted.body.halted, halted.body.signatureRefused], [200, true, "unknown-credential"]);
        assert.deepEqual(refusal(await control("resume", other)), [403, "unknown-credential"]);
        assert.equal(counterOf(stateDir, other), 0);
        assert.equal((await control("resume", own)).body.halted, false);
        // The other side starts from nought again.
        const rows = JSON.parse(readFileSync(credentialsPath(stateDir), "utf8")) as { credentials: { counter: number }[] };
        for (const row of rows.credentials) row.counter = 0;
        writeFileSync(credentialsPath(stateDir), JSON.stringify(rows));
      }
      // The main listener, with a relying party of its own at `localhost`.
      await withMainRp(async () => {
        const seat: Seat = { ...rig.at, rpID: "localhost", origin: "http://localhost:4173" };
        const token = await rig.local("verax:read verax:audit verax:approve", "operator-1");
        await hold(rig, "p7-main");
        const waiting = (await call(rig.door, "GET", "/api/waiting", { token: await session(rig.door, mine.door) })).body.waiting as {
          ref: string;
          requestHash: string;
        }[];
        const { ref, requestHash } = waiting.at(-1)!;
        const main = (method: string, path: string, body?: unknown) =>
          call(rig.at, method, path, { token, origin: null, ...(body ? { body } : {}) });
        const asked = await main("GET", `/api/approve/challenge?ref=${encodeURIComponent(ref)}`);
        assert.deepEqual(asked.body.allowCredentials, [{ id: mine.door.id, type: "public-key" }]);
        const assertion = answerFor(seat, mine.panel, asked.body.challenge);
        assert.deepEqual(refusal(await main("POST", "/api/approve", { ref, requestHash, assertion })), [403, "unknown-credential"]);
        const halt = await main("GET", "/api/halt/challenge");
        const halted = await main("POST", "/api/halt", { assertion: answerFor(seat, mine.panel, halt.body.challenge) });
        assert.equal(halted.body.signatureRefused, "unknown-credential");
        const resume = await main("GET", "/api/resume/challenge");
        const resumed = await main("POST", "/api/resume", { assertion: answerFor(seat, mine.panel, resume.body.challenge) });
        assert.deepEqual(refusal(resumed), [403, "unknown-credential"]);
        assert.equal(counterOf(stateDir, mine.panel), 0);
      });
    });
    try {
      // One approval and one resume at each listener, read back with nobody asked which it was.
      const approvals = await verifyApprovalSignatures(stateDir);
      const controls = await verifyControlSignatures(stateDir);
      for (const report of [approvals, controls]) {
        assert.deepEqual([report.ok, report.signedVerified, report.signedFailed], [true, 2, 0], report.line);
      }
      const printed: string[] = [];
      assert.equal(await runVerify([stateDir], (line) => printed.push(line)), 0, printed.join("\n"));
    } finally {
      dropState(stateDir);
    }
  });

  it("P8 a door at localhost and the panel at the same address, one after the other, do not inherit each other's passkeys", async () => {
    const stateDir = tempState();
    const port = await freePort();
    const doorHere: OperatorDoorConfig = panelAt(port);
    const old = { door: mintSoftwarePasskey(), panel: mintSoftwarePasskey() };
    try {
      await withRig({ stateDir, door: doorHere, panelPort: null }, async (rig) => {
        assert.equal((await enroll(rig.door, beginPairing(stateDir).code, old.door)).status, 200);
        assert.equal((await signIn(rig.door, old.door)).status, 200);
      });
      await withRig({ stateDir, door: null, panelPort: port }, async (rig) => {
        assert.equal(rig.panel.origin, doorHere.origin);
        assert.deepEqual(refusal(await signIn(rig.panel, old.door)), [403, "no-operator"]);
        assert.equal((await enroll(rig.panel, beginPairing(stateDir, Date.now(), "panel").code, old.panel)).status, 200);
        assert.equal((await signIn(rig.panel, old.panel)).status, 200);
        assert.deepEqual(refusal(await signIn(rig.panel, old.door)), [403, "signin-refused"]);
      });
      await withRig({ stateDir, door: doorHere, panelPort: null }, async (rig) => {
        assert.deepEqual(refusal(await signIn(rig.door, old.panel)), [403, "signin-refused"]);
        assert.equal((await signIn(rig.door, old.door)).status, 200);
      });
    } finally {
      dropState(stateDir);
    }
  });

  it("P9 a mark or a member this version does not know stays in the file, and is nobody's passkey", async () => {
    const stateDir = tempState();
    try {
      const known = mintSoftwarePasskey();
      save(stateDir, known);
      const file = credentialsPath(stateDir);
      const strange = { id: "strange", publicKey: "AA", counter: 0, sub: "operator-1", for: 5, later: { a: [1] } };
      const before = JSON.parse(readFileSync(file, "utf8")) as { credentials: unknown[] };
      writeFileSync(file, JSON.stringify({ ...before, credentials: [...before.credentials, strange] }));
      save(stateDir, mintSoftwarePasskey(), "panel");
      assert.ok(updateCounter(stateDir, known.id, 7));
      const after = JSON.parse(readFileSync(file, "utf8")) as { credentials: { id: string }[] };
      assert.deepEqual(after.credentials.find((row) => row.id === "strange"), strange);
      for (const audience of [undefined, "panel"] as const) {
        assert.equal(readCredentials(stateDir, audience).some((row) => row.id === "strange"), false);
      }
      assert.match((await operator("list", "--state", stateDir)).out, /^strange\toperator-1\tin use$/m);
    } finally {
      dropState(stateDir);
    }
  });

  it("P10 a session ends with its passkey, and nothing unsigned passes when the file goes", async () => {
    for (const kind of ["panel", "door"] as const) {
      const rig = await onClock(kind);
      const { seat, stateDir, passkey } = rig;
      const ask = (token: string) => call(seat, "GET", "/api/waiting", { token });
      const file = credentialsPath(stateDir);
      const text = readFileSync(file, "utf8");
      try {
        // The same row, marked for the other listener while its session is open.
        const token = await session(seat, passkey);
        assert.equal((await ask(token)).status, 200);
        const row = (JSON.parse(text) as { credentials: Record<string, unknown>[] }).credentials[0]!;
        const { for: _mark, ...unmarked } = row;
        writeFileSync(file, JSON.stringify({ credentials: [kind === "panel" ? unmarked : { ...row, for: "panel" }] }));
        assert.deepEqual(refusal(await ask(token)), [401, "unauthorized"], kind);

        // The file taken away between the session check and the signature check of one approval.
        writeFileSync(file, text);
        passkey.counter = 0;
        const second = await session(seat, passkey);
        const { ref, requestHash } = await rig.hold("p10", second);
        const lines = decisions(stateDir);
        rig.time.slowSync = () => rmSync(file);
        const bare = await call(seat, "POST", "/api/approve", { token: second, body: { ref, requestHash } });
        assert.equal(bare.status, 401, JSON.stringify(bare.body));
        assert.equal(decisions(stateDir), lines);
        rig.time.slowSync = () => undefined;
        assert.deepEqual(refusal(await call(seat, "POST", "/api/resume", { token: second, body: {} })), [403, "no-operator"]);

        writeFileSync(file, text);
        passkey.counter = 0;
        const third = await session(seat, passkey);
        assert.equal(removeCredential(stateDir, passkey.id), "removed");
        assert.deepEqual(refusal(await ask(third)), [401, "unauthorized"]);
      } finally {
        await rig.close();
      }
    }
    // The file going away after each read of it in turn. Whichever moment it
    // is, an approval or a resume with nothing signed is refused; the last one
    // is past the session check, where only the signature check is left.
    for (const kind of ["panel", "door"] as const) {
      const rig = await onClock(kind);
      const { seat, stateDir, passkey } = rig;
      const file = credentialsPath(stateDir);
      const text = readFileSync(file, "utf8");
      /** Null once `act` reads the file fewer times than that, and so never lost it. */
      const goneAfter = async (reads: number, act: () => Promise<Answer>): Promise<Answer | null> => {
        const real = fs.readFileSync;
        let left = reads;
        fs.readFileSync = ((path: string, opts: BufferEncoding) => {
          const got = real(path, opts);
          if (path === file && (left -= 1) === 0) rmSync(file);
          return got;
        }) as typeof fs.readFileSync;
        syncBuiltinESMExports();
        try {
          const answer = await act();
          return left > 0 ? null : answer;
        } finally {
          fs.readFileSync = real;
          syncBuiltinESMExports();
        }
      };
      try {
        for (const action of ["approve", "resume"] as const) {
          const said: unknown[] = [];
          for (let reads = 1; ; reads += 1) {
            writeFileSync(file, text);
            passkey.counter = 0;
            const token = await session(seat, passkey);
            const held = action === "approve" ? await rig.hold(`p10-${reads}`, token) : null;
            if (!held) assert.equal((await call(seat, "POST", "/api/halt", { token, body: {} })).body.halted, true);
            const lines = decisions(stateDir);
            const body = held ? { ref: held.ref, requestHash: held.requestHash } : {};
            const res = await goneAfter(reads, () => call(seat, "POST", `/api/${action}`, { token, body }));
            if (!res) break;
            said.push(refusal(res).join(" "));
            if (held) assert.equal(decisions(stateDir), lines);
            else {
              assert.equal(readHalt(stateDir).halted, true);
              // Lifted with the passkey, so the next call is held and not turned away.
              writeFileSync(file, text);
              passkey.counter = 0;
              const again = await session(seat, passkey);
              const asked = await call(seat, "GET", "/api/resume/challenge", { token: again });
              const lifted = await call(seat, "POST", "/api/resume", { token: again, body: { assertion: answerFor(seat, passkey, asked.body.challenge) } });
              assert.equal(lifted.body.halted, false, JSON.stringify(lifted.body));
            }
          }
          assert.ok(said.length > 1, `${kind} ${action}: ${said.length}`);
          assert.equal(said.pop(), `403 ${action}-signature-required`, kind);
          assert.deepEqual([...new Set(said)], ["401 unauthorized"], `${kind} ${action}: ${said.join(", ")}`);
        }
      } finally {
        await rig.close();
      }
    }
    // The two checks themselves, with no file there and nothing signed.
    const stateDir = tempState();
    const env = { VERAX_RP_ID: "localhost", VERAX_RP_ORIGINS: "http://localhost:4173" };
    const approve = { stateDir, env, assertion: undefined, ref: "r", requestHash: "h", deferRecordHash: "d" };
    const control = (action: "halt" | "resume", signed?: boolean) =>
      gateControlSignature({ stateDir, env, action, assertion: undefined, ...(signed ? { signed } : {}) });
    try {
      assert.deepEqual(await gateApprovalSignature({ ...approve, signed: true }), { ok: false, status: 403, error: "approve-signature-required" });
      assert.deepEqual(await gateApprovalSignature(approve), { ok: true });
      assert.deepEqual(control("resume", true), { ok: false, status: 403, error: "resume-signature-required" });
      assert.deepEqual(control("resume"), { ok: true });
      assert.deepEqual(control("halt", true), { ok: true });
    } finally {
      dropState(stateDir);
    }
  });

  it("P11 says there is no operator where none was enrolled, and which passkeys are whose", async () => {
    await withRig({}, async (rig) => {
      const { stateDir } = rig;
      const only = { door: mintSoftwarePasskey(), panel: mintSoftwarePasskey() };
      const file = credentialsPath(stateDir);
      for (const [side, other] of [["door", "panel"], ["panel", "door"]] as const) {
        rmSync(file, { force: true });
        save(stateDir, only[side], side === "panel" ? "panel" : undefined);
        assert.deepEqual(refusal(await call(rig[other], "POST", "/api/signin/options")), [403, "no-operator"], other);
        assert.equal((await call(rig[side], "POST", "/api/signin/options")).status, 200, side);
        const code = beginPairing(stateDir, Date.now(), other === "panel" ? "panel" : undefined).code;
        assert.equal((await call(rig[other], "POST", "/api/enroll/options", { body: { code } })).status, 200, "enrolment is open there");
      }
      save(stateDir, only.door);
      const listed = `${only.panel.id}\toperator-1\tin use\tpanel\n${only.door.id}\toperator-1\tin use\n`;
      assert.equal((await operator("list", "--state", stateDir)).out, listed);
      assert.match((await operator("remove", "--state", stateDir, "--id", only.door.id)).out, /^removed\nno passkey is left for the operator door: verax operator enroll --state <dir> gives /);
      // Its one passkey was removed: someone was enrolled here, and the answer is the same as it was.
      const none = await call(rig.door, "POST", "/api/signin/options");
      assert.deepEqual([none.status, none.body.allowCredentials], [200, []]);
      assert.match((await operator("remove", "--state", stateDir, "--id", only.panel.id)).out, /^removed\nno passkey is left for the panel: verax operator enroll --state <dir> --panel gives /);
      // A file that does not parse says nothing about who was enrolled where.
      writeFileSync(file, "{");
      for (const seat of [rig.door, rig.panel]) {
        const unread = await call(seat, "POST", "/api/signin/options");
        assert.deepEqual([unread.status, unread.body.allowCredentials], [200, []]);
      }
    });
  });

  it("P12 a panel session lasts while it is used, for eight hours at the most", async () => {
    const rig = await onClock("panel");
    const { seat, passkey, time } = rig;
    const get = (token: string, path: string, poll = false) =>
      call(seat, "GET", path, { token, ...(poll ? { headers: { "x-verax-poll": "1" } } : {}) });
    /** Signs in, lets `ms` pass, runs `act`, and says how much longer the session has, or what a caller without one is told. */
    const after = async (ms: number, want: number, act: (token: string) => Promise<Answer>): Promise<number | [number, unknown]> => {
      const token = await session(seat, passkey);
      time.ms += ms;
      const did = await act(token);
      assert.equal(did.status, want, JSON.stringify(did.body));
      const left = await get(token, "/api/session");
      return left.status === 200 ? (left.body.expiresAtMs as number) - time.ms : refusal(left);
    };
    const ended = [401, "unauthorized"];
    const spent = 10 * 60_000;
    const kept = PANEL_IDLE_MS - spent;
    try {
      assert.deepEqual([PANEL_IDLE_MS, PANEL_SESSION_MS], [900_000, 28_800_000]);
      const signed = await signIn(seat, passkey);
      assert.deepEqual([signed.body.expiresAtMs, signed.body.endsAtMs], [time.ms + PANEL_IDLE_MS, time.ms + PANEL_SESSION_MS]);

      // Out of time, it can neither approve nor stop.
      const late = await session(seat, passkey);
      const asked = await rig.hold("p12-late", late);
      time.ms += PANEL_IDLE_MS;
      const lines = decisions(rig.stateDir);
      assert.deepEqual(refusal(await call(seat, "POST", "/api/halt", { token: late, body: {} })), [401, "unauthorized"]);
      assert.deepEqual(refusal(await call(seat, "POST", "/api/approve", { token: late, body: asked })), [401, "unauthorized"]);
      assert.equal(decisions(rig.stateDir), lines);
      assert.equal(readHalt(rig.stateDir).halted, false);

      // What counts as use, and what does not.
      assert.equal(await after(spent, 200, (t) => get(t, "/api/ledger")), PANEL_IDLE_MS);
      assert.equal(await after(spent, 200, (t) => get(t, "/api/waiting")), PANEL_IDLE_MS);
      assert.equal(await after(spent, 200, (t) => get(t, "/api/session")), kept);
      assert.equal(await after(spent, 200, (t) => get(t, "/")), kept, "the page itself");
      assert.equal(await after(spent, 200, (t) => get(t, "/api/ledger", true)), kept);
      assert.equal(await after(spent, 400, (t) => get(t, "/api/ledger?from=abc")), kept);
      assert.equal(await after(spent, 404, (t) => get(t, "/api/nothing")), kept);
      assert.equal(await after(spent, 400, (t) => call(seat, "POST", "/api/approve", { token: t, body: {} })), kept);
      const stop = (assertion?: unknown) => async (token: string) => {
        const res = await call(seat, "POST", "/api/halt", { token, body: assertion ? { assertion } : {} });
        assert.equal(res.body.halted, true);
        return res;
      };
      assert.equal(await after(spent, 200, stop()), PANEL_IDLE_MS);
      assert.equal(await after(spent, 200, stop({ id: "x" })), kept, "a stop whose signature was refused");
      assert.deepEqual(await after(spent, 200, (t) => call(seat, "POST", "/api/signout", { token: t })), ended);
      // One that ran out while its last request was being answered stays ended.
      time.slowSync = () => void (time.ms += PANEL_IDLE_MS);
      assert.deepEqual(await after(spent, 200, stop()), ended);

      // Nor does an answer nobody was there to take: the caller hangs up while it is being made.
      const left = await session(seat, passkey);
      time.ms += spent;
      const caller = connect({ port: seat.port, host: V4 });
      caller.on("error", () => undefined);
      const hungUp = goneAtServer(rig.server);
      const working = new Promise<void>((resolve) => {
        time.slowSync = async () => {
          caller.destroy();
          await hungUp;
          resolve();
        };
      });
      caller.write(
        `POST /api/halt HTTP/1.1\r\nHost: ${new URL(seat.origin).host}\r\nOrigin: ${seat.origin}\r\n` +
          `Authorization: Bearer ${left}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}`,
      );
      await working;
      await operatorDoorHandlersSettled(rig.server);
      time.slowSync = () => undefined;
      assert.equal(((await get(left, "/api/session")).body.expiresAtMs as number) - time.ms, kept);

      // Unused for a quarter of an hour, to the millisecond.
      assert.equal(await after(PANEL_IDLE_MS - 1, 200, (t) => get(t, "/api/session")), 1);
      assert.deepEqual(await after(PANEL_IDLE_MS, 401, (t) => get(t, "/api/ledger")), ended);

      // Used all day long.
      const day = await session(seat, passkey);
      const began = time.ms;
      while (time.ms + spent < began + PANEL_SESSION_MS) {
        time.ms += spent;
        assert.equal((await get(day, "/api/waiting")).status, 200);
      }
      const end = (await get(day, "/api/session")).body;
      assert.deepEqual([end.expiresAtMs, end.endsAtMs], [began + PANEL_SESSION_MS, began + PANEL_SESSION_MS]);
      time.ms = began + PANEL_SESSION_MS - 1;
      assert.equal((await get(day, "/api/waiting")).status, 200);
      time.ms += 1;
      assert.equal((await get(day, "/api/waiting")).status, 401);
    } finally {
      await rig.close();
    }
  });

  it("P12b a session that runs out during an approval approves nothing, and the door's still lasts ten minutes", async () => {
    for (const kind of ["panel", "door"] as const) {
      const rig = await onClock(kind);
      const { seat, passkey, time } = rig;
      const ttl = kind === "panel" ? PANEL_IDLE_MS : DOOR_SESSION_TTL_MS;
      try {
        // While the ledger is being read.
        const token = await session(seat, passkey);
        const asked = await rig.hold("p12b", token);
        const lines = decisions(rig.stateDir);
        time.slowSync = () => void (time.ms += ttl);
        assert.deepEqual(refusal(await call(seat, "POST", "/api/approve", { token, body: asked })), [401, "unauthorized"], kind);
        assert.equal(decisions(rig.stateDir), lines);
        time.slowSync = () => undefined;

        // While the body is being read.
        const second = await session(seat, passkey);
        const text = JSON.stringify(asked);
        const slow = connect({ port: seat.port, host: V4 });
        let seen = "";
        slow.on("data", (chunk: Buffer) => (seen += chunk.toString("utf8")));
        slow.on("error", () => undefined);
        const ended = new Promise<void>((resolve) => slow.once("close", () => resolve()));
        const waiting = new Promise<void>((resolve) => slow.once("data", () => resolve()));
        slow.write(
          `POST /api/approve HTTP/1.1\r\nHost: ${new URL(seat.origin).host}\r\nOrigin: ${seat.origin}\r\nAuthorization: Bearer ${second}\r\n` +
            `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(text)}\r\nExpect: 100-continue\r\n\r\n`,
        );
        await waiting;
        time.ms += ttl;
        slow.write(text);
        await ended;
        assert.match(seen, /HTTP\/1\.1 401 /, kind);
        assert.equal(decisions(rig.stateDir), lines);

        // The door's session is not lengthened by being used.
        if (kind === "door") {
          assert.equal(DOOR_SESSION_TTL_MS, 600_000);
          const third = await session(seat, passkey);
          for (const left of [1, 0]) {
            time.ms += left === 1 ? DOOR_SESSION_TTL_MS - 1 : 1;
            assert.equal((await call(seat, "GET", "/api/waiting", { token: third })).status, left === 1 ? 200 : 401);
          }
        }
        // The same approval, in time.
        const last = await session(seat, passkey);
        const again = await rig.hold("p12b-ok", last);
        assert.equal((await call(seat, "POST", "/api/approve", { token: last, body: again })).status, 200);
      } finally {
        await rig.close();
      }
    }
  });

  it("P13 a start that any port stops lets go of every other and of the ledger", async () => {
    const stateDir = tempState();
    const [doorPort, panelPort, mainPort] = [await freePort(), await freePort(), await freePort()];
    const over = { stateDir, door: { ...HTTPS_DOOR, bindPort: doorPort }, panelPort, mainPort };
    const lock = join(stateDir, "ledger.lock");
    const allFree = async (): Promise<void> => {
      for (const port of [doorPort, mainPort]) await release(await bind(port, V4));
      for (const address of LOOPBACKS) await release(await bind(panelPort, address));
      assert.equal(existsSync(lock), false);
    };
    try {
      const taken: [number, string][] = [[doorPort, V4], [panelPort, V4], [mainPort, V4]];
      if (!noV6) taken.push([panelPort, V6]);
      for (const [port, address] of taken) {
        const squatter = await bind(port, address);
        try {
          await assert.rejects(start(over), /EADDRINUSE/, `${address} ${port}`);
        } finally {
          await release(squatter);
        }
        await allFree();
      }
      const rig = await start(over);
      const { panel } = rig;
      assert.equal((await call(panel, "GET", "/healthz")).status, 200);

      // A request the panel is still reading holds the ledger.
      const body = JSON.stringify({ code: "00000000" });
      const slow = connect({ port: panelPort, host: V4 });
      slow.on("error", () => undefined);
      const waiting = new Promise<void>((resolve) => slow.once("data", () => resolve()));
      const ended = new Promise<void>((resolve) => slow.once("close", () => resolve()));
      slow.write(
        `POST /api/enroll/options HTTP/1.1\r\nHost: localhost:${panelPort}\r\nOrigin: ${panel.origin}\r\n` +
          `Content-Type: application/json\r\nContent-Length: ${body.length}\r\nExpect: 100-continue\r\n\r\n`,
      );
      await waiting;
      slow.write(body.slice(0, 5));
      let finished = false;
      const closed = rig.close().then(() => void (finished = true));
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.deepEqual([finished, existsSync(lock)], [false, true]);
      slow.write(body.slice(5));
      await ended;
      await closed;
      await allFree();
    } finally {
      dropState(stateDir);
    }
  });

  it("P13b a close waits for work whose caller has hung up before it lets go of the ledger", async () => {
    for (const side of ["panel", "door"] as const) {
      let asked = (): void => undefined;
      let answer = (): void => undefined;
      const begun = new Promise<void>((resolve) => (asked = resolve));
      const held = new Promise<void>((resolve) => (answer = resolve));
      const updateCheck: UpdateCheck = { ask: async () => (asked(), await held, { enabled: false, installed: "0" }) };
      const rig = await start({ updateCheck });
      let closed: Promise<void> | undefined;
      const lock = join(rig.stateDir, "ledger.lock");
      try {
        const passkey = mintSoftwarePasskey();
        save(rig.stateDir, passkey, side === "panel" ? "panel" : undefined);
        const seat = rig[side];
        const token = await session(seat, passkey);
        const listeners = { door: operatorDoorOf(rig.server)!, panel: operatorPanelOf(rig.server)! };
        const hungUp = goneAtServer(listeners[side]);
        const shut = Promise.all(Object.values(listeners).map((listener) => once(listener, "close")));
        const caller = connect({ port: seat.port, host: V4 });
        caller.on("error", () => undefined);
        caller.write(`GET /api/update HTTP/1.1\r\nHost: ${new URL(seat.origin).host}\r\nAuthorization: Bearer ${token}\r\n\r\n`);
        await begun;
        caller.destroy();
        await hungUp;
        let finished = false;
        closed = rig.close().then(() => void (finished = true));
        // Every socket is gone and both listeners are shut: only the work itself is left to wait for.
        await shut;
        await new Promise((resolve) => setTimeout(resolve, 300));
        assert.deepEqual([finished, existsSync(lock)], [false, true], side);
        answer();
        await closed;
        assert.equal(existsSync(lock), false, side);
      } finally {
        answer();
        await (closed ?? rig.close());
        dropState(rig.stateDir);
      }
    }
  });
});
