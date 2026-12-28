import assert from "node:assert/strict";
import { mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer, type DevIssuer } from "./issuer-helper.ts";

const AUDIENCE = "http://127.0.0.1/verax-tenant-claim";

/**
 * `tenant` and `org` separate the customers of one issuer. A value that is not text cannot enter the tenant key. Left out
 * in silence, two customers with the same subject share one memory and one inbox, so the token is refused.
 */
describe("the claim that names the customer", () => {
  let issuer: DevIssuer;
  let server: Awaited<ReturnType<typeof listen>>;
  let port = 0;
  const stateDir = mkdtempSync(join(tmpdir(), "verax-tenant-claim-"));

  before(async () => {
    issuer = await startDevIssuer(0, AUDIENCE);
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience: AUDIENCE,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: "packages/proxy/policy/default.json",
      tlsTerminated: false,
    } as Parameters<typeof listen>[0]);
    port = (server.address() as { port: number }).port;
  });
  after(async () => {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await issuer.close();
  });

  const ask = async (claims: Record<string, unknown>, name: string, args: unknown): Promise<{ status: number; text: string }> => {
    const bearer = await issuer.sign({ scope: "verax:read verax:memory", ...claims } as Parameters<DevIssuer["sign"]>[0]);
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${bearer}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    return { status: res.status, text: await res.text() };
  };
  const put = (claims: Record<string, unknown>, id: string) =>
    ask(claims, "memory.put", { id, body: `kept by ${id}`, source: { kind: "user" }, validUntilMs: Date.now() + 3_600_000 });

  for (const [what, claims] of [
    ["a number", { tenant: 42 }],
    ["a list", { tenant: ["a"] }],
    ["an object", { tenant: { id: "a" } }],
    ["true", { tenant: true }],
    ["an org that is a number", { org: 7 }],
  ] as const) {
    test(`a token whose claim is ${what} is refused, and the answer names the claim`, async () => {
      const claim = Object.keys(claims)[0];
      const said = await put(claims, "n1");
      assert.equal(said.status, 401, said.text);
      assert.deepEqual(JSON.parse(said.text), { error: `${claim}-claim-not-text` });
    });
  }

  test("two customers whose names are text keep apart, and no name is no customer", async () => {
    assert.equal((await put({ tenant: "42" }, "of-42")).status, 200);
    assert.match((await ask({ tenant: "42" }, "memory.get", { id: "of-42" })).text, /kept by of-42/);
    assert.doesNotMatch((await ask({ tenant: "43" }, "memory.get", { id: "of-42" })).text, /kept by of-42/);
    assert.doesNotMatch((await ask({}, "memory.get", { id: "of-42" })).text, /kept by of-42/);
    assert.equal((await put({}, "of-nobody")).status, 200);
    assert.match((await ask({}, "memory.get", { id: "of-nobody" })).text, /kept by of-nobody/);
  });

  test("with both claims the tenant decides, so an org of another kind does not matter", async () => {
    assert.equal((await put({ tenant: "a", org: { id: 1 } }, "of-a")).status, 200);
    assert.match((await ask({ tenant: "a", org: "b" }, "memory.get", { id: "of-a" })).text, /kept by of-a/);
  });

  test("a refused token leaves no directory behind", async () => {
    const kept = (): string[] => readdirSync(join(stateDir, "tenants")).sort();
    // A subject of its own: left out in silence, its claim would open a directory no other test has opened.
    const sub = "never-kept";
    assert.equal((await put({ sub: "kept" }, "of-kept")).status, 200);
    const before = kept();
    for (const claims of [{ tenant: 42 }, { tenant: ["a"] }, { org: 7 }, { tenant: "", org: 7 }]) {
      assert.equal((await put({ sub, ...claims }, "n2")).status, 401, JSON.stringify(claims));
    }
    assert.deepEqual(kept(), before);
    assert.equal((await put({ sub }, "n3")).status, 200);
    assert.equal(kept().length, before.length + 1);
  });

  test("null and an empty text name no customer", async () => {
    assert.equal((await put({ sub: "plain" }, "of-plain")).status, 200);
    for (const claims of [{ tenant: null }, { tenant: "" }, { org: null }, { tenant: null, org: "" }]) {
      assert.match((await ask({ sub: "plain", ...claims }, "memory.get", { id: "of-plain" })).text, /kept by of-plain/, JSON.stringify(claims));
    }
  });
});
