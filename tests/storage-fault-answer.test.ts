/**
 * The text of a system error names the file: `EBUSY: resource busy or locked, open 'C:\Users\...'`. Up to 0.13.1
 * an agent whose call met one was told where the state of the body is, and whose account the body runs in.
 */
import { strict as assert } from "node:assert";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { after, before, describe, it } from "node:test";

import { activeCanaryValue, addCanary } from "@verax-ai/proxy";
import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { privateTempDir } from "./private-temp.ts";

const audience = "http://127.0.0.1/verax-test";
const POLICY = {
  version: 2,
  default: "deny",
  canary: "deny",
  egress: ["b.example"],
  resultClasses: { tckn: "mask" },
  rules: [
    { id: "get", tool: "memory.get", requires: ["verax:read"], mode: "allow", text: "Reads are allowed." },
    { id: "send", tool: "message.send", requires: ["verax:read"], mode: "allow", egress: true, text: "Messages are allowed." },
  ],
};

describe("a call that meets a fault of the disk", () => {
  const home = privateTempDir("verax-storage-fault-");
  const stateDir = join(home, "state-of-the-body");
  let issuer: Awaited<ReturnType<typeof startDevIssuer>>;
  let server: Awaited<ReturnType<typeof listen>>;
  let port = 0;
  before(async () => {
    mkdirSync(stateDir, { mode: 0o700 });
    writeFileSync(join(home, "policy.json"), JSON.stringify(POLICY));
    issuer = await startDevIssuer(0, audience);
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: join(home, "policy.json"),
      tlsTerminated: false,
    });
    port = (server.address() as { port: number }).port;
  });
  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await issuer.close();
    rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  const call = async (name: string, args: Record<string, unknown>, scope: string): Promise<{ status: number; text: string; said: string }> => {
    const real = process.stderr.write;
    let said = "";
    process.stderr.write = ((text: string) => {
      said += text;
      return true;
    }) as typeof process.stderr.write;
    try {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${await issuer.sign({ scope })}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      return { status: res.status, text: await res.text(), said };
    } finally {
      process.stderr.write = real;
    }
  };

  it("is answered with the code of the fault, and stderr has the whole of it", async () => {
    // A file where the directory should be: the same fault for every account and on every system.
    const copies = join(stateDir, "evidence-copy");
    writeFileSync(copies, "");
    const { status, text, said } = await call("memory.get", { id: "a" }, "verax:read");
    rmSync(copies);
    assert.equal(status, 200, text);
    assert.match(text, /"error":\{"code":-32603,"message":"storage-fault:[A-Z]+"\}/);
    assert.ok(!text.includes("evidence-copy") && !text.includes(basename(stateDir)), text);
    assert.match(said, /^verax: a call failed on the disk: E[A-Z]+: .*evidence-copy/m);
    // The next call finds the disk well.
    assert.match((await call("memory.get", { id: "a" }, "verax:read")).text, /not-found/);
  });

  it("is answered the same way when a tool of the body met it, also where results are masked", async () => {
    const tenants = join(stateDir, "tenants");
    writeFileSync(tenants, "");
    const { text, said } = await call("message.send", { to: "a@b.example", text: "hello" }, "verax:read");
    rmSync(tenants);
    assert.match(text, /"error":\{"code":-32603,"message":"storage-fault:[A-Z]+"\}/);
    assert.ok(!text.includes("tenants") && !text.includes(basename(stateDir)), text);
    assert.match(said, /^verax: a call failed on the disk: E[A-Z]+: .*tenants/m);
  });

  it("names no file either when the finding of a canary cannot be written", async () => {
    const { id } = addCanary(stateDir, { label: "trap" });
    const incidents = join(stateDir, "incidents");
    writeFileSync(incidents, "");
    const { text, said } = await call("message.send", { to: "a@b.example", text: activeCanaryValue(stateDir, id) }, "verax:read");
    rmSync(incidents);
    assert.match(text, /"error":\{"code":-32603,"message":"canary-unrecorded"\}/);
    assert.ok(!text.includes("incidents") && !text.includes(basename(stateDir)), text);
    assert.match(said, /canary finding write failed: E[A-Z]+: .*incidents/);
  });
});
