/**
 * HTTP service: one instance serves one RFC 9162 log. Without an ML-DSA-87
 * key it serves `POST /register` with `{"capsule_id": "<64 lowercase hex>"}`
 * over a SHA-256 log; with one it serves `POST /register-sha512` with
 * `{"capsule_id": "<128 lowercase hex>"}` over a SHA-512 log and answers with
 * a paired Ed25519 + ML-DSA-87 COSE receipt. The token file maps digests to
 * owner ids; the store never holds a token.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

import {
  anchorEntryHash,
  anchorEntryHashSha512,
  mlDsa87Supported,
  verifySha512ReceiptPair,
} from "@verax-ai/proxy";

import { bearerToken, ownerForToken } from "./auth.ts";
import { MLDSA87_RUNTIME_UNSUPPORTED, type ServiceConfig } from "./config.ts";
import { MerkleLog } from "./merkle.ts";
import { RateLimiter } from "./rate.ts";
import { issueReceipt, issueReceiptPair, type IssuedReceiptPair } from "./receipt.ts";
import {
  openStore,
  openStoreSha512,
  StoreUnavailableError,
  type OpenStore,
  type OpenStoreOpts,
  type StoreRow,
} from "./store.ts";
import { acquireStoreLock, type StoreLock } from "./store-lock.ts";

const MAX_BODY = 4 * 1024;
const CAPSULE = /^[0-9a-f]{64}$/;
const CAPSULE_SHA512 = /^[0-9a-f]{128}$/;

export type AppendRow = (path: string, row: StoreRow) => void;

export type RunningService = {
  server: Server;
  log: MerkleLog;
  config: ServiceConfig;
  url: string;
  publicKeyPem: string;
  mlDsa87PublicKeyPem?: string;
  close: () => Promise<void>;
};

type StartOptions = NonNullable<Parameters<typeof startService>[1]>;

type RouteProfile = {
  readonly path: string;
  readonly capsulePattern: RegExp;
  readonly entryHash: (capsuleId: string) => string;
  readonly openStore: (path: string, opts?: OpenStoreOpts) => OpenStore;
  readonly answer: (log: MerkleLog, leafIndex: number, entryHash: string) => Record<string, unknown>;
  readonly mlDsa87PublicKeyPem?: string;
};

function send(res: ServerResponse, status: number, body?: unknown): void {
  if (body === undefined) {
    res.writeHead(status).end();
    return;
  }
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json" }).end(text);
}

/** Answer and close the connection so the client cannot keep streaming. */
function sendAndClose(
  res: ServerResponse,
  status: number,
  body: unknown,
  after?: (socketDestroyed: boolean) => void,
): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    connection: "close",
  });
  const socket = res.socket;
  res.end(text, () => {
    socket?.destroy();
    after?.(socket?.destroyed === true);
  });
}

/** Early refusal before a body is consumed: always ends the TCP connection. */
function refuseEarly(
  res: ServerResponse,
  status: number,
  body: unknown,
  after?: (socketDestroyed: boolean) => void,
): void {
  sendAndClose(res, status, body, after);
}

// Body bound: this timer. On expiry the handler answers 408
// {"error":"request-timeout"} through sendAndClose and closes the socket.
// Node's requestTimeout and the connection idle timer only tear the socket
// down (the client sees a hang-up), so they are not a substitute for a stalled
// body after auth. Destroying the request here would duplicate that close and
// is not held by any test.
function readBody(req: IncomingMessage, max: number, timeoutMs: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error("body-timeout"));
    }, timeoutMs);
    const ok = (buf: Buffer): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(buf);
    };
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      size += chunk.length;
      if (size > max) {
        fail(new Error("body-too-large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      ok(Buffer.concat(chunks));
    });
    req.on("error", (err) => {
      fail(err);
    });
  });
}

function contentTypeOk(header: string | undefined): boolean {
  if (!header) return false;
  const base = header.split(";")[0]!.trim().toLowerCase();
  return base === "application/json";
}

export async function startService(
  config: ServiceConfig,
  options?: {
    appendRow?: AppendRow;
    lockBeatMs?: number;
    openStore?: OpenStoreOpts;
    /** Test-only: after auth and the first lock check, before the body is read. */
    afterAuthBeforeBody?: () => void | Promise<void>;
    /** Test-only: called after sendAndClose finishes its end callback. */
    afterSendAndClose?: (socketDestroyed: boolean) => void;
    /**
     * Test-only: body read timer in milliseconds. Defaults to
     * `config.requestTimeoutMs`. Use a value far from `requestTimeout` /
     * `headersTimeout` so each bound can be held alone.
     */
    bodyTimeoutMs?: number;
    /**
     * Test-only: connection idle timer in milliseconds. Defaults to
     * `config.headersTimeoutMs`. Keep Node's `headersTimeout` larger in tests
     * so only `socket.setTimeout` holds the slow-header cut.
     */
    connectionIdleTimeoutMs?: number;
    /** Test-only: substitute for `issueReceiptPair` during the start-up self-check. */
    issueStartReceiptPair?: typeof issueReceiptPair;
    /** Test-only: substitute for `issueReceiptPair` when answering `/register-sha512`. */
    issueReceiptPair?: typeof issueReceiptPair;
    /** Test-only: substitute for `createServer`. */
    createServer?: () => Server;
    /** Test-only: wraps `store.close()` during shutdown and start rollback. */
    closeStore?: (close: () => void) => void;
    /** Test-only: wraps `lock.release()` during shutdown and start rollback. */
    releaseLock?: (release: () => void) => void;
  },
): Promise<RunningService> {
  const mlDsa87Key = config.mlDsa87Key;
  if (mlDsa87Key !== undefined) {
    if (!mlDsa87Supported()) {
      throw new Error(MLDSA87_RUNTIME_UNSUPPORTED);
    }
    const startIssuer = options?.issueStartReceiptPair ?? issueReceiptPair;
    const probeLog = new MerkleLog("sha512");
    const probeEntry = Buffer.alloc(64);
    probeLog.append({ entry: probeEntry, ownerId: "startup-check", atMs: 0 });
    let issued: IssuedReceiptPair;
    try {
      issued = startIssuer(probeLog, 0, {
        ed25519PrivateKeyPem: config.privateKeyPem,
        mlDsa87PrivateKeyPem: mlDsa87Key.privateKeyPem,
      });
    } catch {
      throw new Error("signing keys cannot issue a verified SHA-512 receipt pair");
    }
    const verified = verifySha512ReceiptPair(
      { receipt: issued.receipt, pqReceipt: issued.pqReceipt },
      probeEntry,
      {
        ed25519PublicKeyPem: config.publicKeyPem,
        mlDsa87PublicKeyPem: mlDsa87Key.publicKeyPem,
      },
    );
    if (!verified.ok || verified.treeSize !== 1 || verified.leafIndex !== 0) {
      throw new Error("signing keys cannot issue a verified SHA-512 receipt pair");
    }
  }

  const requestPairIssuer = options?.issueReceiptPair ?? issueReceiptPair;
  const profile: RouteProfile =
    mlDsa87Key !== undefined
      ? {
          path: "/register-sha512",
          capsulePattern: CAPSULE_SHA512,
          entryHash: (capsuleId) => anchorEntryHashSha512(capsuleId),
          openStore: openStoreSha512,
          mlDsa87PublicKeyPem: mlDsa87Key.publicKeyPem,
          answer: (treeLog, leafIndex, entryHash) => {
            const issued = requestPairIssuer(treeLog, leafIndex, {
              ed25519PrivateKeyPem: config.privateKeyPem,
              mlDsa87PrivateKeyPem: mlDsa87Key.privateKeyPem,
            });
            return {
              receipt_b64: issued.receipt.toString("base64"),
              pq_receipt_b64: issued.pqReceipt.toString("base64"),
              entry_hash: entryHash,
              leaf_index: issued.leafIndex,
              tree_size: issued.treeSize,
            };
          },
        }
      : {
          path: "/register",
          capsulePattern: CAPSULE,
          entryHash: (capsuleId) => anchorEntryHash(capsuleId, "register"),
          openStore,
          answer: (treeLog, leafIndex, entryHash) => {
            const issued = issueReceipt(treeLog, leafIndex, config.privateKeyPem);
            return {
              receipt_b64: issued.receipt.toString("base64"),
              entry_hash: entryHash,
              leaf_index: issued.leafIndex,
              tree_size: issued.treeSize,
            };
          },
        };

  // Made before the lock and the store are taken, so a failure here holds neither.
  const server = options?.createServer ? options.createServer() : createServer();
  let lock: StoreLock;
  try {
    lock = acquireStoreLock(config.storePath, { lockBeatMs: options?.lockBeatMs });
  } catch (err) {
    throw new Error(err instanceof Error ? err.message : String(err));
  }
  const releaseLock = (): void => {
    if (options?.releaseLock) {
      options.releaseLock(() => lock.release());
    } else {
      lock.release();
    }
  };
  let store: OpenStore;
  try {
    store = profile.openStore(config.storePath, options?.openStore);
  } catch (err) {
    try {
      releaseLock();
    } catch {
      // Keep the store-open error as the reported failure.
    }
    throw new Error(err instanceof Error ? err.message : String(err));
  }
  const closeStore = (): void => {
    if (options?.closeStore) {
      options.closeStore(() => store.close());
    } else {
      store.close();
    }
  };
  try {
    return await serve({ config, options, profile, server, lock, store, closeStore, releaseLock });
  } catch (err) {
    // Whatever stopped the start is reported; each step below is tried.
    try {
      if (server.listening) server.close();
    } catch {
      // Still close the store and release the lock.
    }
    try {
      closeStore();
    } catch {
      // Still release the lock.
    }
    try {
      releaseLock();
    } catch {
      // The start error is reported.
    }
    throw err;
  }
}

/** Serves an open store on `server`. When it throws, `startService` gives everything back. */
async function serve(held: {
  config: ServiceConfig;
  options: StartOptions | undefined;
  profile: RouteProfile;
  server: Server;
  lock: StoreLock;
  store: OpenStore;
  closeStore: () => void;
  releaseLock: () => void;
}): Promise<RunningService> {
  const { config, options, profile, server, lock, store, closeStore, releaseLock } = held;
  const log: MerkleLog = store.log;
  const rate = new RateLimiter(config.ratePerMinute);
  const writeRow = options?.appendRow ?? ((_path: string, row: StoreRow) => store.append(row));
  // stillHeld() already latches lost on the lock; every authenticated path
  // checks it (and sets storeUnavailable). A separate onLost → storeUnavailable
  // latch cannot fail alone, so it is not registered.
  let storeUnavailable = false;
  const afterAuthBeforeBody = options?.afterAuthBeforeBody;
  const afterSendAndClose = options?.afterSendAndClose;
  const bodyTimeoutMs = options?.bodyTimeoutMs ?? config.requestTimeoutMs;
  const connectionIdleTimeoutMs = options?.connectionIdleTimeoutMs ?? config.headersTimeoutMs;

  server.on("request", (req, res) => {
    void handle(req, res);
  });
  // headersTimeout must be set for requestTimeout to take effect under Node's
  // connections checker (default headersTimeout is 60s and then a short
  // requestTimeout does not cut). Partial-header clients are still cut by the
  // connection socket timer below — headersTimeout alone does not hold that
  // path under these intervals. Slow bodies after auth are held by readBody.
  server.headersTimeout = config.headersTimeoutMs;
  server.requestTimeout = config.requestTimeoutMs;
  server.keepAliveTimeout = config.keepAliveTimeoutMs;
  server.maxConnections = config.maxConnections;
  // Present on Node's HTTP server; not yet in the published type definitions.
  (server as Server & { connectionsCheckingInterval: number }).connectionsCheckingInterval = Math.max(
    50,
    Math.min(1_000, Math.floor(config.headersTimeoutMs / 2)),
  );
  // Connection-level timer: cuts sockets that never finish headers.
  // Node's headersTimeout can emit "Request timeout" on the same bound and on
  // this platform sometimes closes the server socket without the client seeing
  // a cut inside the test window — keep headersTimeout larger in the slow-header
  // test and arm this idle timer alone via connectionIdleTimeoutMs.
  server.on("connection", (socket) => {
    socket.setTimeout(connectionIdleTimeoutMs);
    socket.once("timeout", () => {
      socket.destroy();
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      if (req.method !== "POST" || req.url !== profile.path) {
        refuseEarly(res, 404, { error: "not-found" });
        return;
      }
      const token = bearerToken(req.headers.authorization);
      if (token === null) {
        refuseEarly(res, 401, { error: "unauthorized" });
        return;
      }
      const ownerId = ownerForToken(token, config.tokens);
      if (ownerId === null) {
        refuseEarly(res, 401, { error: "unauthorized" });
        return;
      }
      if (storeUnavailable || !lock.stillHeld()) {
        storeUnavailable = true;
        refuseEarly(res, 503, { error: "store-unavailable" });
        return;
      }
      if (!contentTypeOk(req.headers["content-type"])) {
        // 415 would be more precise; keep 400 for the existing client contract.
        refuseEarly(res, 400, { error: "bad-content-type" });
        return;
      }
      if (afterAuthBeforeBody) await afterAuthBeforeBody();
      let body: Buffer;
      try {
        body = await readBody(req, MAX_BODY, bodyTimeoutMs);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "";
        if (msg === "body-too-large") {
          sendAndClose(res, 413, { error: "body-too-large" }, afterSendAndClose);
        } else if (msg === "body-timeout") {
          sendAndClose(res, 408, { error: "request-timeout" }, afterSendAndClose);
        } else {
          sendAndClose(res, 400, { error: "bad-body" }, afterSendAndClose);
        }
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.toString("utf8"));
      } catch {
        send(res, 400, { error: "bad-json" });
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        send(res, 400, { error: "bad-body" });
        return;
      }
      const capsuleId = (parsed as { capsule_id?: unknown }).capsule_id;
      if (typeof capsuleId !== "string" || !profile.capsulePattern.test(capsuleId)) {
        send(res, 400, { error: "bad-capsule-id" });
        return;
      }
      if (rate.overLimit(ownerId)) {
        send(res, 429, { error: "rate-limited" });
        return;
      }

      // Re-check after the body: another request may have latched the store, or
      // the lock may have been lost while this request was reading.
      if (storeUnavailable || !lock.stillHeld()) {
        storeUnavailable = true;
        send(res, 503, { error: "store-unavailable" });
        return;
      }

      const entryHash = profile.entryHash(capsuleId);
      let leafIndex = log.findLeaf(ownerId, entryHash);
      if (leafIndex < 0) {
        const atMs = Date.now();
        try {
          writeRow(config.storePath, { leaf_hash: entryHash, owner_id: ownerId, at_ms: atMs });
        } catch (err) {
          storeUnavailable = true;
          if (err instanceof StoreUnavailableError) {
            send(res, 503, { error: "store-unavailable" });
          } else {
            send(res, 500, { error: "internal" });
          }
          return;
        }
        leafIndex = log.append({
          entry: Buffer.from(entryHash, "hex"),
          ownerId,
          atMs,
        });
      }
      // Before any signature: path must still name the open store, for new and
      // existing leaves (existing leaves never call append, so its check alone
      // would miss a removed or replaced path). Identity may latch; the check
      // below is the second moment after the body.
      try {
        store.assertPathIdentity();
      } catch (err) {
        storeUnavailable = true;
        if (!(err instanceof StoreUnavailableError)) {
          send(res, 500, { error: "internal" });
          return;
        }
      }
      if (storeUnavailable || !lock.stillHeld()) {
        storeUnavailable = true;
        send(res, 503, { error: "store-unavailable" });
        return;
      }
      rate.record(ownerId);
      send(res, 200, profile.answer(log, leafIndex, entryHash));
    } catch {
      if (!res.headersSent) send(res, 500, { error: "internal" });
    }
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("bind failed");
  const url = `http://${config.host}:${addr.port}`;

  return {
    server,
    log,
    config,
    url,
    publicKeyPem: config.publicKeyPem,
    ...(profile.mlDsa87PublicKeyPem !== undefined ? { mlDsa87PublicKeyPem: profile.mlDsa87PublicKeyPem } : {}),
    close: () =>
      new Promise((resolve, reject) => {
        server.close((serverErr) => {
          let firstErr: unknown = serverErr;
          try {
            closeStore();
          } catch (err) {
            if (firstErr === undefined) firstErr = err;
          }
          try {
            releaseLock();
          } catch (err) {
            if (firstErr === undefined) firstErr = err;
          }
          if (firstErr !== undefined) reject(firstErr);
          else resolve();
        });
      }),
  };
}
