import { strict as assert } from "node:assert";
import { generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { canonical } from "@cedulon/core";

import { startBody } from "../packages/body/src/main.ts";
import {
  askPanelIdentity,
  PANEL_IDENTITY_FILE,
  PANEL_IDENTITY_TYPE,
  panelIdentityBytes,
  panelRecordText,
  readPanelRecord,
  type PanelRecord,
} from "../packages/body/src/panel-identity.ts";
import { listen, operatorDoorOf, operatorPanelOf } from "../packages/body/src/server.ts";
import { freePort, noV6, V4, V6 } from "./loopback-ports.ts";
import { panelAt } from "./panel-seat.ts";
import { approvePolicyFile, AUDIENCE, ISSUER } from "./operator-door-fixture.ts";
import { exportJWK, generateKeyPair } from "jose";

function pair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" }) as { kty: string; crv: string; x: string };
  return { publicKey, privateKey, jwk: { kty: "OKP" as const, crv: "Ed25519" as const, x: jwk.x } };
}

function recordOf(port: number, jwk: PanelRecord["publicKey"]): PanelRecord {
  return { origin: `http://localhost:${port}`, publicKey: jwk, version: 1 };
}

function writeRecord(dir: string, body: unknown): string {
  const path = join(dir, "panel.json");
  writeFileSync(path, typeof body === "string" ? body : `${JSON.stringify(body)}\n`);
  return path;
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

describe("panel identity record", () => {
  it("reads a well-formed record and refuses a directory, a link, and a bad document", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-panel-record-"));
    try {
      const { jwk } = pair();
      const good = recordOf(18790, jwk);
      const path = writeRecord(dir, good);
      assert.deepEqual(readPanelRecord(path), good);

      const asDir = join(dir, "as-dir");
      mkdirSync(asDir);
      assert.equal(readPanelRecord(asDir), null);

      const linked = join(dir, "linked.json");
      let made = true;
      try {
        symlinkSync(path, linked);
      } catch {
        // Creating a symlink can need a privilege this account does not have.
        made = false;
      }
      if (made) assert.equal(readPanelRecord(linked), null);

      assert.equal(readPanelRecord(writeRecord(dir, "{")), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, extra: 1 })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, version: 2 })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, version: "1" })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, origin: "https://localhost:18790" })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, origin: "http://127.0.0.1:18790" })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, origin: "http://localhost" })), null);
      assert.equal(readPanelRecord(writeRecord(dir, { ...good, publicKey: { ...jwk, d: "AAAA" } })), null);
      writeFileSync(path, `${"x".repeat(4097)}`);
      assert.equal(readPanelRecord(path), null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("takes no yes from 127.0.0.1 while something else answers at [::1], where a browser may go", { skip: noV6 }, async () => {
    const { privateKey, jwk } = pair();
    const signer = (key: KeyObject) => (req: IncomingMessage, res: ServerResponse): void => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const { nonce } = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const signature = sign(null, panelIdentityBytes({ nonce, origin: String(req.headers.origin) }), key).toString("base64url");
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ signature }));
      });
    };
    const port = await freePort();
    const panel = createServer(signer(privateKey));
    await new Promise<void>((resolve) => panel.listen(port, V4, resolve));
    const record = recordOf(port, jwk);
    try {
      // Nobody at [::1], as on a host without one.
      assert.equal(await askPanelIdentity(record), "yes");
      const answers: [string, (req: IncomingMessage, res: ServerResponse) => void, string][] = [
        ["a page of its own", (_req, res) => void res.writeHead(200).end("<title>Verax</title>"), "other"],
        ["another key", signer(pair().privateKey), "other"],
        ["a caller kept waiting", () => {}, "other"],
        ["a cut line", (req) => void req.socket.destroy(), "other"],
        ["the panel itself", signer(privateKey), "yes"],
      ];
      for (const [who, handler, want] of answers) {
        const beside = createServer(handler);
        await new Promise<void>((resolve) => beside.listen({ port, host: V6, ipv6Only: true }, resolve));
        try {
          assert.equal(await askPanelIdentity(record), want, who);
        } finally {
          await new Promise<void>((resolve) => {
            beside.close(() => resolve());
            beside.closeAllConnections();
          });
        }
      }
    } finally {
      panel.close();
      panel.closeAllConnections();
    }
    // [::1] alone is no panel either.
    const alone = createServer(signer(privateKey));
    await new Promise<void>((resolve) => alone.listen({ port, host: V6, ipv6Only: true }, resolve));
    try {
      assert.equal(await askPanelIdentity(record), "silent");
    } finally {
      alone.close();
      alone.closeAllConnections();
    }
  });

  it("signs the canonical identity document and writes a record with no secret", () => {
    const { publicKey, privateKey, jwk } = pair();
    const nonce = Buffer.alloc(32, 7).toString("base64url");
    const origin = "http://localhost:18790";
    const bytes = panelIdentityBytes({ nonce, origin });
    assert.equal(bytes.toString("utf8"), canonical({ nonce, origin, type: PANEL_IDENTITY_TYPE }));
    const signature = sign(null, bytes, privateKey);
    assert.equal(verify(null, bytes, publicKey, signature), true);
    const text = panelRecordText(recordOf(18790, jwk));
    assert.equal(text.includes('"d"'), false);
    assert.match(text, /"version":1/);
  });
});

describe("askPanelIdentity", () => {
  it("answers yes for this key and this origin, and other for every other answer", async () => {
    const mine = pair();
    const theirs = pair();
    const nonceSeen: string[] = [];
    const honest = await once((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        nonceSeen.push(posted.nonce);
        const origin = `http://localhost:${(honest as { port: number }).port}`;
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), mine.privateKey).toString("base64url");
        res.writeHead(200, { "content-type": "application/json", connection: "close" });
        res.end(JSON.stringify({ signature }));
      });
    });
    try {
      const record = recordOf(honest.port, mine.jwk);
      assert.equal(await askPanelIdentity(record), "yes");
      assert.equal(nonceSeen[0]?.length, 43);
    } finally {
      await honest.close();
    }

    const otherKey = await once((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const origin = `http://localhost:${otherKey.port}`;
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), theirs.privateKey).toString("base64url");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ signature }));
      });
    });
    try {
      assert.equal(await askPanelIdentity(recordOf(otherKey.port, mine.jwk)), "other");
    } finally {
      await otherKey.close();
    }

    const otherOrigin = await once((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin: "http://localhost:1" }), mine.privateKey).toString(
          "base64url",
        );
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ signature }));
      });
    });
    try {
      assert.equal(await askPanelIdentity(recordOf(otherOrigin.port, mine.jwk)), "other");
    } finally {
      await otherOrigin.close();
    }

    let stale = "";
    const replay = await once((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const origin = `http://localhost:${replay.port}`;
        const use = stale === "" ? posted.nonce : stale;
        stale = posted.nonce;
        const signature = sign(null, panelIdentityBytes({ nonce: use, origin }), mine.privateKey).toString("base64url");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ signature }));
      });
    });
    try {
      const record = recordOf(replay.port, mine.jwk);
      assert.equal(await askPanelIdentity(record), "yes");
      assert.equal(await askPanelIdentity(record), "other");
    } finally {
      await replay.close();
    }

    const okTrue = await once((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    try {
      assert.equal(await askPanelIdentity(recordOf(okTrue.port, mine.jwk)), "other");
    } finally {
      await okTrue.close();
    }

    // Signed as it should be, and longer than any answer of the panel.
    const huge = await once((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin: `http://localhost:${huge.port}` }), mine.privateKey).toString("base64url");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ signature, more: "a".repeat(5000) }));
      });
    });
    try {
      assert.equal(await askPanelIdentity(recordOf(huge.port, mine.jwk)), "other");
    } finally {
      await huge.close();
    }

    const redirect = await once((_req, res) => {
      res.writeHead(302, { location: "http://127.0.0.1:9/" });
      res.end();
    });
    try {
      assert.equal(await askPanelIdentity(recordOf(redirect.port, mine.jwk)), "other");
    } finally {
      await redirect.close();
    }

    const hung = await once(() => {
      // Hold the connection open and never answer.
    });
    try {
      const started = Date.now();
      assert.equal(await askPanelIdentity(recordOf(hung.port, mine.jwk)), "other");
      assert.ok(Date.now() - started < 5_000);
    } finally {
      await hung.close();
    }

    // An answer cut off in the middle has no end of its own to wait for.
    const cut = await once((_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": "100" });
      res.write("{");
      setTimeout(() => res.destroy(), 20);
    });
    try {
      const late = new Promise<string>((resolve) => setTimeout(() => resolve("never"), 5_000).unref());
      assert.equal(await Promise.race([askPanelIdentity(recordOf(cut.port, mine.jwk)), late]), "other");
    } finally {
      await cut.close();
    }

    const silentPort = await freePort();
    assert.equal(await askPanelIdentity(recordOf(silentPort, mine.jwk)), "silent");
  });
});

async function bodyWith(opts: { key?: string; panel: boolean; door?: boolean }): Promise<{
  dir: string;
  close: () => Promise<void>;
  panelPort: number;
  doorPort: number;
  publicKey: ReturnType<typeof pair>["publicKey"];
}> {
  const dir = mkdtempSync(join(tmpdir(), "verax-panel-id-"));
  const keys = pair();
  if (opts.key !== undefined) writeFileSync(join(dir, PANEL_IDENTITY_FILE), opts.key);
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwksFile = join(dir, "jwks.json");
  writeFileSync(jwksFile, JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "local-1", alg: "ES256", use: "sig" }] }));
  const panelPort = opts.panel ? await freePort() : 0;
  const doorPort = opts.door ? await freePort() : 0;
  const server = await listen({
    issuer: ISSUER,
    jwksUrl: "",
    jwksFile,
    audience: AUDIENCE,
    stateDir: dir,
    bindHost: V4,
    bindPort: 0,
    policyFile: approvePolicyFile(dir),
    tlsTerminated: false,
    operatorDoor: opts.door
      ? { origin: `http://localhost:${doorPort}`, rpID: "localhost", bindHost: V4, bindPort: doorPort, bothLoopbacks: true }
      : null,
    operatorPanel: opts.panel ? panelAt(panelPort) : null,
  });
  const panel = operatorPanelOf(server);
  const door = operatorDoorOf(server);
  return {
    dir,
    publicKey: keys.publicKey,
    panelPort: panel ? (panel.address() as { port: number }).port : 0,
    doorPort: door ? (door.address() as { port: number }).port : 0,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    },
  };
}

function postIdentity(
  port: number,
  origin: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: string; connection: string | undefined }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: V4,
        port,
        method: "POST",
        path: "/api/identity",
        headers: {
          host: `localhost:${port}`,
          origin,
          "content-type": "application/json",
          ...headers,
        },
      },
      (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
            connection: res.headers.connection,
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
}

describe("POST /api/identity", () => {
  it("signs on the panel when the key is there, and is not found otherwise", async () => {
    const pem = pair();
    const keyed = await bodyWith({ key: String(pem.privateKey.export({ type: "pkcs8", format: "pem" })), panel: true });
    try {
      const origin = `http://localhost:${keyed.panelPort}`;
      const nonce = Buffer.alloc(32, 3).toString("base64url");
      const answered = await postIdentity(keyed.panelPort, origin, { nonce });
      assert.equal(answered.status, 200, answered.body);
      assert.equal(answered.connection, "close");
      const signature = (JSON.parse(answered.body) as { signature: string }).signature;
      assert.equal(verify(null, panelIdentityBytes({ nonce, origin }), pem.publicKey, Buffer.from(signature, "base64url")), true);

      assert.equal((await postIdentity(keyed.panelPort, origin, { nonce: "short" })).status, 400);
      assert.equal((await postIdentity(keyed.panelPort, origin, { nonce: `${"a".repeat(44)}` })).status, 400);
      assert.equal((await postIdentity(keyed.panelPort, origin, { nonce, extra: 1 })).status, 400);
      assert.equal((await postIdentity(keyed.panelPort, origin, { nonce }, { origin: "http://localhost:1" })).status, 403);
    } finally {
      await keyed.close();
    }

    const bare = await bodyWith({ panel: true });
    try {
      assert.equal((await postIdentity(bare.panelPort, `http://localhost:${bare.panelPort}`, { nonce: Buffer.alloc(32, 1).toString("base64url") })).status, 404);
    } finally {
      await bare.close();
    }

    const door = await bodyWith({
      key: String(pem.privateKey.export({ type: "pkcs8", format: "pem" })),
      panel: false,
      door: true,
    });
    try {
      assert.equal(
        (await postIdentity(door.doorPort, `http://localhost:${door.doorPort}`, { nonce: Buffer.alloc(32, 1).toString("base64url") })).status,
        404,
      );
    } finally {
      await door.close();
    }
  });

  it("a body whose identity key is not Ed25519 does not start, and names the file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-panel-badkey-"));
    try {
      const { publicKey } = await generateKeyPair("ES256", { extractable: true });
      writeFileSync(join(dir, "jwks.json"), JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "local-1", alg: "ES256", use: "sig" }] }));
      approvePolicyFile(dir);
      writeFileSync(join(dir, PANEL_IDENTITY_FILE), "not a key\n");
      const port = await freePort();
      const panel = await freePort();
      const started = await startBody(
        {
          VERAX_ISSUER: ISSUER,
          VERAX_JWKS_FILE: join(dir, "jwks.json"),
          VERAX_AUDIENCE: AUDIENCE,
          VERAX_STATE_DIR: dir,
          VERAX_POLICY_FILE: join(dir, "approve-policy.json"),
          VERAX_BIND: `127.0.0.1:${port}`,
          VERAX_OPERATOR_PANEL_PORT: String(panel),
        },
        [],
      );
      assert.equal(started.ok, false);
      if (!started.ok) {
        assert.equal(started.code, 78);
        assert.match(started.reason, new RegExp(PANEL_IDENTITY_FILE));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
