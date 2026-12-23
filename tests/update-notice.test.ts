import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { exportJWK, generateKeyPair } from "jose";

import { bodyVersion } from "../packages/body/src/body-version.ts";
import { saveCredential } from "../packages/body/src/operator-credentials.ts";
import { listen, operatorDoorOf } from "../packages/body/src/server.ts";
import { createUpdateCheck, type UpdateFetch } from "../packages/body/src/update-check.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { AUDIENCE, DOOR_HOST, DOOR_ORIGIN, ISSUER, RP_ID } from "./operator-door-fixture.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey } from "./software-passkey.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** Newer than any version this tree can carry, so a release does not change the answer. */
const NEWER = "999.0.0";

function countingFetch(latest = NEWER): { fetch: UpdateFetch; calls: () => number } {
  let calls = 0;
  return {
    fetch: async () => {
      calls += 1;
      return jsonResponse({ latest });
    },
    calls: () => calls,
  };
}

type DoorAnswer = { status: number; body: Record<string, unknown> };

function doorCall(
  port: number,
  method: string,
  path: string,
  opts: { token?: string; body?: unknown } = {},
): Promise<DoorAnswer> {
  const text = opts.body === undefined ? "" : JSON.stringify(opts.body);
  const origin = method === "POST" ? DOOR_ORIGIN : null;
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: {
          host: DOOR_HOST,
          ...(origin === null ? {} : { origin }),
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
          ...(text === "" ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          let body: Record<string, unknown> = {};
          try {
            body = raw === "" ? {} : (JSON.parse(raw) as Record<string, unknown>);
          } catch {
            body = { raw };
          }
          resolve({ status: res.statusCode ?? 0, body });
        });
      },
    );
    req.once("error", reject);
    req.end(text);
  });
}

async function signInDoor(port: number, passkey: ReturnType<typeof mintSoftwarePasskey>): Promise<string> {
  const options = await doorCall(port, "POST", "/api/signin/options");
  assert.equal(options.status, 200);
  const assertion = assertWithSoftwarePasskey(passkey, {
    challenge: options.body.challenge as string,
    rpID: RP_ID,
    origin: DOOR_ORIGIN,
  });
  const signed = await doorCall(port, "POST", "/api/signin", { body: { assertion } });
  assert.equal(signed.status, 200);
  return signed.body.token as string;
}

async function withAuditBody(
  opts: {
    env?: NodeJS.ProcessEnv;
    fetch?: UpdateFetch;
    door?: boolean;
    passkey?: ReturnType<typeof mintSoftwarePasskey> | null;
  },
  fn: (ctx: {
    base: string;
    stateDir: string;
    doorPort: number;
    sign: (scope: string, over?: { jti?: string; expSkewSec?: number }) => Promise<string>;
    issuer: Awaited<ReturnType<typeof startDevIssuer>>;
    calls: () => number;
  }) => Promise<void>,
): Promise<void> {
  const stateDir = mkdtempSync(join(tmpdir(), "verax-update-http-"));
  if (opts.passkey) {
    saveCredential(stateDir, {
      id: opts.passkey.id,
      publicKey: isoBase64URL.fromBuffer(opts.passkey.publicKeyCose.slice()),
      counter: 0,
      sub: "operator-1",
    });
  }
  const audience = "http://127.0.0.1/verax-test";
  const issuer = await startDevIssuer(0, audience);
  const counted = countingFetch();
  const fetchFn = opts.fetch ?? counted.fetch;
  const check = createUpdateCheck({
    env: opts.env ?? {},
    fetch: fetchFn,
    installed: () => bodyVersion(),
  });
  let server: Server | undefined;
  try {
    server = await listen(
      {
        issuer: issuer.issuer,
        jwksUrl: issuer.jwksUrl,
        audience,
        stateDir,
        bindHost: "127.0.0.1",
        bindPort: 0,
        policyFile,
        tlsTerminated: false,
        operatorDoor: opts.door
          ? { origin: DOOR_ORIGIN, rpID: RP_ID, bindHost: "127.0.0.1", bindPort: 0 }
          : null,
      },
      { updateCheck: check },
    );
    const port = (server.address() as { port: number }).port;
    const door = operatorDoorOf(server);
    await fn({
      base: `http://127.0.0.1:${port}`,
      stateDir,
      doorPort: door ? (door.address() as { port: number }).port : 0,
      sign: (scope, over) => issuer.sign({ scope, ...over }),
      issuer,
      calls: counted.calls,
    });
  } finally {
    const opened = server;
    if (opened) {
      await new Promise<void>((resolve, reject) => {
        opened.close((err) => (err ? reject(err) : resolve()));
      });
    }
    await issuer.close();
  }
}

async function withLocalDoor(
  opts: {
    env?: NodeJS.ProcessEnv;
    fetch?: UpdateFetch;
    passkey: ReturnType<typeof mintSoftwarePasskey> | null;
  },
  fn: (ctx: {
    base: string;
    doorPort: number;
    local: (scope: string) => Promise<string>;
    calls: () => number;
  }) => Promise<void>,
): Promise<void> {
  const stateDir = mkdtempSync(join(tmpdir(), "verax-update-local-"));
  if (opts.passkey) {
    saveCredential(stateDir, {
      id: opts.passkey.id,
      publicKey: isoBase64URL.fromBuffer(opts.passkey.publicKeyCose.slice()),
      counter: 0,
      sub: "operator-1",
    });
  }
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwksFile = join(stateDir, "jwks.json");
  writeFileSync(
    jwksFile,
    JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "local-1", alg: "ES256", use: "sig" }] }),
  );
  const counted = countingFetch();
  const check = createUpdateCheck({
    env: opts.env ?? {},
    fetch: opts.fetch ?? counted.fetch,
    installed: () => bodyVersion(),
  });
  const { SignJWT } = await import("jose");
  let server: Server | undefined;
  try {
    server = await listen(
      {
        issuer: ISSUER,
        jwksUrl: "",
        jwksFile,
        audience: AUDIENCE,
        stateDir,
        bindHost: "127.0.0.1",
        bindPort: 0,
        policyFile,
        tlsTerminated: false,
        operatorDoor: { origin: DOOR_ORIGIN, rpID: RP_ID, bindHost: "127.0.0.1", bindPort: 0 },
      },
      { updateCheck: check },
    );
    const door = operatorDoorOf(server);
    assert.ok(door);
    await fn({
      base: `http://127.0.0.1:${(server.address() as { port: number }).port}`,
      doorPort: (door.address() as { port: number }).port,
      local: (scope) =>
        new SignJWT({ scope })
          .setProtectedHeader({ alg: "ES256", kid: "local-1" })
          .setIssuer(ISSUER)
          .setAudience(AUDIENCE)
          .setSubject("agent-1")
          .setIssuedAt()
          .setExpirationTime("5m")
          .setJti(`local-${Math.random().toString(16).slice(2)}`)
          .sign(privateKey),
      calls: counted.calls,
    });
  } finally {
    const opened = server;
    if (opened) {
      await new Promise<void>((resolve, reject) => {
        opened.close((err) => (err ? reject(err) : resolve()));
      });
    }
  }
}

describe("GET /api/update on the main listener", () => {
  it("no bearer is 401", async () => {
    await withAuditBody({}, async ({ base }) => {
      const res = await fetch(`${base}/api/update`);
      assert.equal(res.status, 401);
    });
  });

  it("a revoked jti is 401", async () => {
    await withAuditBody({}, async ({ base, sign, issuer, stateDir }) => {
      const token = await sign("verax:read verax:audit", { jti: "update-revoked" });
      await issuer.revoke("update-revoked", stateDir);
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 401);
    });
  });

  it("a stale bearer is 401", async () => {
    await withAuditBody({}, async ({ base, sign }) => {
      const token = await sign("verax:read verax:audit", { expSkewSec: -30, jti: "update-stale" });
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 401);
    });
  });

  it("no verax:audit is 403", async () => {
    await withAuditBody({}, async ({ base, sign }) => {
      const token = await sign("verax:read");
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 403);
    });
  });

  it("local mode answers as /api/agents does", async () => {
    await withLocalDoor({ passkey: mintSoftwarePasskey() }, async ({ base, local }) => {
      const token = await local("verax:read verax:audit");
      const agents = await fetch(`${base}/api/agents`, { headers: { authorization: `Bearer ${token}` } });
      const update = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(agents.status, 403);
      assert.equal(update.status, agents.status);
      const agentsBody = await agents.json();
      const updateBody = await update.json();
      assert.deepEqual(updateBody, agentsBody);
    });
  });

  it("an authorized POST is 405", async () => {
    await withAuditBody({}, async ({ base, sign }) => {
      const token = await sign("verax:read verax:audit");
      const res = await fetch(`${base}/api/update`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(res.status, 405);
    });
  });

  it("off: 200 with enabled false and installed, and no fetch", async () => {
    const counted = countingFetch();
    await withAuditBody({ env: {}, fetch: counted.fetch }, async ({ base, sign }) => {
      const token = await sign("verax:read verax:audit");
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 200);
      const body = (await res.json()) as Record<string, unknown>;
      assert.deepEqual(body, { enabled: false, installed: bodyVersion() });
      assert.equal(counted.calls(), 0);
    });
  });

  it("on: 200 with the full shape", async () => {
    await withAuditBody({ env: { VERAX_UPDATE_CHECK: "1" } }, async ({ base, sign }) => {
      const token = await sign("verax:read verax:audit");
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 200);
      const body = (await res.json()) as Record<string, unknown>;
      assert.equal(body.enabled, true);
      assert.equal(body.installed, bodyVersion());
      assert.equal(body.result, "ok");
      assert.equal(typeof body.checkedAt, "string");
      assert.equal(body.latest, NEWER);
      assert.equal(body.updateAvailable, true);
      assert.equal("url" in body, false);
    });
  });
});

describe("GET /api/update on the operator door", () => {
  it("with an enrolled operator and no session is 401", async () => {
    const passkey = mintSoftwarePasskey();
    await withLocalDoor({ passkey }, async ({ doorPort }) => {
      const res = await doorCall(doorPort, "GET", "/api/update");
      assert.equal(res.status, 401);
    });
  });

  it("with no enrolled operator is 403 no-operator", async () => {
    await withLocalDoor({ passkey: null }, async ({ doorPort }) => {
      const res = await doorCall(doorPort, "GET", "/api/update");
      assert.equal(res.status, 403);
      assert.deepEqual(res.body, { error: "no-operator" });
    });
  });

  it("POST /api/update is 404", async () => {
    const passkey = mintSoftwarePasskey();
    await withLocalDoor({ passkey }, async ({ doorPort }) => {
      const token = await signInDoor(doorPort, passkey);
      const res = await doorCall(doorPort, "POST", "/api/update", { token, body: {} });
      assert.equal(res.status, 404);
    });
  });

  it("with a session, off and on answers", async () => {
    const passkey = mintSoftwarePasskey();
    const countedOff = countingFetch();
    await withLocalDoor({ passkey, env: {}, fetch: countedOff.fetch }, async ({ doorPort }) => {
      const token = await signInDoor(doorPort, passkey);
      const res = await doorCall(doorPort, "GET", "/api/update", { token });
      assert.equal(res.status, 200);
      assert.deepEqual(res.body, { enabled: false, installed: bodyVersion() });
      assert.equal(countedOff.calls(), 0);
    });
    await withLocalDoor({ passkey, env: { VERAX_UPDATE_CHECK: "1" } }, async ({ doorPort }) => {
      const token = await signInDoor(doorPort, passkey);
      const res = await doorCall(doorPort, "GET", "/api/update", { token });
      assert.equal(res.status, 200);
      assert.equal(res.body.enabled, true);
      assert.equal(res.body.result, "ok");
      assert.equal(res.body.latest, NEWER);
    });
  });
});

describe("shared update-check instance", () => {
  it("an authorized GET on the main listener and a session GET on the door share one fetch", async () => {
    const passkey = mintSoftwarePasskey();
    const counted = countingFetch();
    await withAuditBody(
      { env: { VERAX_UPDATE_CHECK: "1" }, fetch: counted.fetch, door: true, passkey },
      async ({ base, doorPort, sign }) => {
        const token = await sign("verax:read verax:audit");
        const main = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
        assert.equal(main.status, 200);
        const mainBody = (await main.json()) as Record<string, unknown>;
        const session = await signInDoor(doorPort, passkey);
        const door = await doorCall(doorPort, "GET", "/api/update", { token: session });
        assert.equal(door.status, 200);
        assert.equal(door.body.latest, mainBody.latest);
        assert.equal(door.body.checkedAt, mainBody.checkedAt);
        assert.equal(typeof mainBody.latest, "string");
        assert.equal(typeof mainBody.checkedAt, "string");
        assert.equal(counted.calls(), 1);
      },
    );
  });

  it("no request is sent at start, and none before the first ask", async () => {
    const counted = countingFetch();
    await withAuditBody({ env: { VERAX_UPDATE_CHECK: "1" }, fetch: counted.fetch }, async ({ base, sign }) => {
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal(counted.calls(), 0);
      const health = await fetch(`${base}/healthz`);
      assert.equal(health.status, 200);
      assert.equal(counted.calls(), 0);
      const token = await sign("verax:read verax:audit");
      const res = await fetch(`${base}/api/update`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.status, 200);
      assert.equal(counted.calls(), 1);
    });
  });
});
