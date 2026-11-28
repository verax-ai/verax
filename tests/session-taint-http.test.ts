import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";

function policyFile(dir: string): string {
  const path = join(dir, "policy.json");
  writeFileSync(
    path,
    JSON.stringify({
      version: 1,
      default: "deny",
      egress: ["mail.example"],
      rules: [
        {
          id: "message-read",
          tool: "message.read",
          requires: ["verax:read"],
          text: "Reading the inbox needs the read scope.",
        },
        {
          id: "message-send",
          tool: "message.send",
          requires: ["verax:act"],
          text: "Sending a message needs the act scope.",
          egress: true,
        },
      ],
    }),
    "utf8",
  );
  return path;
}

async function call(base: string, token: string, name: string, args: Record<string, unknown>): Promise<string> {
  const res = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    }),
  });
  return res.text();
}

describe("session taint over HTTP", () => {
  it("holds message.send after message.read on the same token, and not on a fresh token", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-taint-http-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: policyFile(stateDir),
      tlsTerminated: false,
    });
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const tainted = await issuer.sign({ jti: "http-tok-1", scope: "verax:read verax:act" });
      const read = await call(base, tainted, "message.read", {});
      assert.match(read, /\[\]/);
      assert.doesNotMatch(read, /deferred:approval-required:/);
      const held = await call(base, tainted, "message.send", { to: "a@mail.example", text: "hi" });
      assert.match(held, /deferred:approval-required:/);
      const fresh = await issuer.sign({ jti: "http-tok-2", scope: "verax:read verax:act" });
      const sent = await call(base, fresh, "message.send", { to: "a@mail.example", text: "hi" });
      assert.doesNotMatch(sent, /deferred:approval-required:/);
      assert.match(sent, /\\"queued\\":true/);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await issuer.close();
    }
  });

  it("holds a 257-character jti and a jti with a tab", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-taint-http-jti-"));
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: policyFile(stateDir),
      tlsTerminated: false,
    });
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const failures: string[] = [];
      for (const jti of ["h".repeat(257), "tab\there"]) {
        const token = await issuer.sign({ jti, scope: "verax:read verax:act" });
        const first = await call(base, token, "message.send", { to: "a@mail.example", text: "hi" });
        const read = await call(base, token, "message.read", {});
        const held = await call(base, token, "message.send", { to: "a@mail.example", text: "again" });
        if (
          !/\\"queued\\":true/.test(first) ||
          /deferred:approval-required:/.test(first) ||
          !/\[\]/.test(read) ||
          /deferred:approval-required:/.test(read) ||
          !/deferred:approval-required:/.test(held) ||
          /\\"queued\\":true/.test(held)
        ) {
          failures.push(`${JSON.stringify(jti)} first=${first} read=${read} send=${held}`);
        }
      }
      assert.deepEqual(failures, []);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await issuer.close();
    }
  });
});
