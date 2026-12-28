import { strict as assert } from "node:assert";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { ledgerOpen } from "@verax-ai/proxy";

import { loadOrCreateSigners } from "../src/keys.ts";
import { listen, operatorDoorOf } from "../src/server.ts";
import { createBodyServices } from "../src/wiring.ts";
import { startDevIssuer } from "../../../tests/issuer-helper.ts";

function allowPolicyFile(dir: string): string {
  const path = join(dir, "allow-policy.json");
  writeFileSync(
    path,
    JSON.stringify({
      version: 1,
      default: "deny",
      rules: [
        {
          id: "get-allow",
          tool: "memory.get",
          requires: ["verax:read"],
          text: "Reads are allowed.",
        },
      ],
    }),
    "utf8",
  );
  return path;
}

describe("server shutdown", () => {
  it("does not drop the ledger lock until the operator door has finished its connection", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-shutdown-door-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: allowPolicyFile(stateDir),
      tlsTerminated: false,
      operatorDoor: { origin: "http://127.0.0.1", rpID: "127.0.0.1", bindHost: "127.0.0.1", bindPort: 0 },
    });
    const door = operatorDoorOf(server);
    assert.ok(door);
    const doorPort = (door.address() as AddressInfo).port;
    const accepted = new Promise<Socket>((resolve) => door.once("connection", resolve));
    const socket = connect(doorPort, "127.0.0.1");
    const lock = join(stateDir, "ledger.lock");
    let finished = false;
    try {
      await new Promise<void>((resolve, reject) => {
        socket.once("connect", () => resolve());
        socket.once("error", reject);
      });
      // Half of a request: from Node 26 on, a close ends a connection on which nothing has come yet.
      socket.write("POST /api/enroll/options HTTP/1.1\r\nHost: 127.0.0.1\r\n");
      const held = await accepted;
      while (held.bytesRead === 0) await new Promise((resolve) => setTimeout(resolve, 5));
      const closed = new Promise<void>((resolve) => {
        server.close(() => {
          finished = true;
          resolve();
        });
      });
      await new Promise((resolve) => setTimeout(resolve, 200));
      assert.equal(finished, false, "shutdown finished while the operator door still had a connection");
      assert.equal(existsSync(lock), true, "ledger lock removed before the operator door drained");
      socket.end();
      socket.destroy();
      await closed;
      assert.equal(finished, true);
      assert.equal(existsSync(lock), false);
    } finally {
      socket.destroy();
      if (!finished) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      await issuer.close();
    }
  });

  it("an idle shutdown removes the ledger lock and then runs the close callback", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-shutdown-idle-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: allowPolicyFile(stateDir),
      tlsTerminated: false,
    });
    const lock = join(stateDir, "ledger.lock");
    assert.equal(existsSync(lock), true);
    try {
      let callbackSawLock = true;
      await new Promise<void>((resolve) => {
        server.close(() => {
          callbackSawLock = existsSync(lock);
          resolve();
        });
      });
      assert.equal(callbackSawLock, false, "close callback ran before the ledger lock was removed");
      assert.equal(existsSync(lock), false);
    } finally {
      await issuer.close();
    }
  });

  it("a disconnected in-flight approval agrees with the ledger and does not write after the lock is gone", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-shutdown-approval-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: approvePolicyFile(stateDir),
      tlsTerminated: false,
    });
    const port = (server.address() as AddressInfo).port;
    const lock = join(stateDir, "ledger.lock");
    const held = gate();
    let lockAtWrite = false;
    const orig = ledgerOpen.open;
    ledgerOpen.open = (async (...args: Parameters<typeof orig>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("approvals.jsonl")) {
        held.entered();
        await held.block;
        lockAtWrite = existsSync(lock);
      }
      return orig(...args);
    }) as typeof orig;
    const brain = await issuer.sign({ scope: "verax:memory" });
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "memory.put",
        arguments: {
          id: "n1",
          body: { t: 1 },
          source: { uri: "file://t", retrievedAtMs: 1 },
          validUntilMs: Date.now() + 60_000,
          _ref: "shut-1",
        },
      },
    });
    const req = httpRequest({
      host: "127.0.0.1",
      port,
      method: "POST",
      path: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${brain}`,
        "content-length": Buffer.byteLength(body),
      },
    });
    req.on("error", () => undefined);
    req.end(body);
    let finished = false;
    try {
      await held.opened;
      req.destroy();
      const closed = new Promise<void>((resolve) => {
        server.close(() => {
          finished = true;
          resolve();
        });
      });
      const winner = await Promise.race([
        closed.then(() => "closed" as const),
        new Promise<"held">((resolve) => setTimeout(() => resolve("held"), 500)),
      ]);
      assert.equal(winner, "held", "shutdown finished while the approval write was still held");
      assert.equal(existsSync(lock), true, "ledger lock removed before the approval write landed");
      held.release();
      await closed;
      assert.equal(lockAtWrite, true, "approval write proceeded after the lock was gone");
      const decisions = readFileSync(join(stateDir, "decisions.jsonl"), "utf8");
      const approvals = readFileSync(join(stateDir, "approvals.jsonl"), "utf8");
      assert.match(decisions, /defer/);
      assert.match(approvals, /"status":"pending"/);
      assert.equal(approvals.includes("shut-1"), true);
      assert.equal(decisions.includes("shut-1"), true);
      assert.equal(existsSync(lock), false);
    } finally {
      ledgerOpen.open = orig;
      held.release();
      if (!finished) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      await issuer.close();
    }
  });

  it("an idle server close lets a new body put memory on the same directory", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-shutdown-reopen-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const policyFile = memoryPutPolicyFile(stateDir);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
    let reopened: ReturnType<typeof createBodyServices> | undefined;
    try {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
      const keys = loadOrCreateSigners(stateDir);
      reopened = createBodyServices({
        stateDir,
        policyFile,
        recordSigner: keys.recordSigner,
        effectSigner: keys.effectSigner,
      });
      const put = await reopened.proxy.call(
        {
          name: "memory.put",
          arguments: {
            id: "note-reopen",
            body: { t: 1 },
            source: { uri: "file://t", retrievedAtMs: 1 },
            validUntilMs: Date.now() + 86_400_000,
          },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      const text = put.content[0]?.type === "text" ? put.content[0].text : "";
      assert.equal(put.isError, false, text);
      const parsed = JSON.parse(text) as { ok?: boolean; id?: string };
      assert.equal(parsed.ok, true, text);
      assert.equal(parsed.id, "note-reopen");
    } finally {
      await reopened?.ledger.close();
      await issuer.close();
    }
  });

  it("a connection that starts a handler after the first wait still holds the lock until its write lands", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-shutdown-late-handler-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: approvePolicyFile(stateDir),
      tlsTerminated: false,
    });
    const port = (server.address() as AddressInfo).port;
    const lock = join(stateDir, "ledger.lock");
    const writeHeld = gate();
    let lockAtWrite = false;
    const origOpen = ledgerOpen.open;
    ledgerOpen.open = (async (...args: Parameters<typeof origOpen>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("approvals.jsonl")) {
        writeHeld.entered();
        await writeHeld.block;
        lockAtWrite = existsSync(lock);
      }
      return origOpen(...args);
    }) as typeof origOpen;
    const jwksHeld = gate();
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("/.well-known/jwks.json")) {
        jwksHeld.entered();
        await jwksHeld.block;
      }
      return origFetch(input, init);
    }) as typeof fetch;
    const brain = await issuer.sign({ scope: "verax:memory" });
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "memory.put",
        arguments: {
          id: "n-late",
          body: { t: 1 },
          source: { uri: "file://t", retrievedAtMs: 1 },
          validUntilMs: Date.now() + 60_000,
          _ref: "shut-late",
        },
      },
    });
    const socket = connect(port, "127.0.0.1");
    socket.on("error", () => undefined);
    let finished = false;
    try {
      await new Promise<void>((resolve, reject) => {
        socket.once("connect", () => resolve());
        socket.once("error", reject);
      });
      // Headers are incomplete, so no handler is tracked yet. The socket is
      // not idle: close does not drop it, and the handler wait sees an empty set.
      socket.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n`);
      await new Promise((resolve) => setTimeout(resolve, 50));
      const closed = new Promise<void>((resolve) => {
        server.close(() => {
          finished = true;
          resolve();
        });
      });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(finished, false, "shutdown finished before the request headers were complete");
      assert.equal(existsSync(lock), true, "ledger lock removed before the late handler started");
      const rest =
        "content-type: application/json\r\n" +
        "accept: application/json, text/event-stream\r\n" +
        `authorization: Bearer ${brain}\r\n` +
        `content-length: ${Buffer.byteLength(body)}\r\n` +
        "\r\n" +
        body;
      socket.write(rest);
      const sawHandler = await Promise.race([
        jwksHeld.opened.then(() => "held" as const),
        closed.then(() => "closed" as const),
        new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 2000)),
      ]);
      assert.equal(sawHandler, "held", `handler did not start after the first wait (${sawHandler})`);
      socket.destroy();
      // The handler has started and has not reached the ledger. The client is
      // gone. A wait that already finished does not cover this handler.
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(finished, false, "shutdown finished after the client dropped and before the handler's write");
      assert.equal(existsSync(lock), true, "ledger lock removed after the client dropped and before the handler's write");
      jwksHeld.release();
      const started = await Promise.race([
        writeHeld.opened.then(() => "writing" as const),
        closed.then(() => "closed" as const),
        new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 2000)),
      ]);
      assert.equal(started, "writing", `handler did not reach the approval write before shutdown ended (${started})`);
      const winner = await Promise.race([
        closed.then(() => "closed" as const),
        new Promise<"held">((resolve) => setTimeout(() => resolve("held"), 500)),
      ]);
      assert.equal(winner, "held", "shutdown finished while the late approval write was still held");
      assert.equal(existsSync(lock), true, "ledger lock removed before the late approval write landed");
      writeHeld.release();
      await closed;
      assert.equal(lockAtWrite, true, "approval write proceeded after the lock was gone");
      const approvals = readFileSync(join(stateDir, "approvals.jsonl"), "utf8");
      assert.equal(approvals.includes("shut-late"), true);
      assert.equal(existsSync(lock), false);
    } finally {
      globalThis.fetch = origFetch;
      ledgerOpen.open = origOpen;
      jwksHeld.release();
      writeHeld.release();
      socket.destroy();
      if (!finished) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      await issuer.close();
    }
  });
});

function memoryPutPolicyFile(dir: string): string {
  const path = join(dir, "put-policy.json");
  writeFileSync(
    path,
    JSON.stringify({
      version: 1,
      default: "deny",
      rules: [
        {
          id: "put-allow",
          tool: "memory.put",
          requires: ["verax:memory"],
          text: "Writes are allowed.",
        },
      ],
    }),
    "utf8",
  );
  return path;
}

function approvePolicyFile(dir: string): string {
  const path = join(dir, "approve-policy.json");
  writeFileSync(
    path,
    JSON.stringify({
      version: 1,
      default: "deny",
      approvalTtlMs: 86_400_000,
      rules: [
        {
          id: "put-approve",
          tool: "memory.put",
          requires: ["verax:memory"],
          mode: "approve",
          text: "Writes need operator approval.",
        },
      ],
    }),
    "utf8",
  );
  return path;
}

function gate(): { entered: () => void; release: () => void; opened: Promise<void>; block: Promise<void> } {
  let entered!: () => void;
  let release!: () => void;
  let openedOnce = false;
  const opened = new Promise<void>((resolve) => {
    entered = () => {
      if (openedOnce) return;
      openedOnce = true;
      resolve();
    };
  });
  let released = false;
  const block = new Promise<void>((resolve) => {
    release = () => {
      if (released) return;
      released = true;
      resolve();
    };
  });
  return { entered, release, opened, block };
}
