// A batch is let in by one look at its bearer and at the disk, and its calls then
// wait for each other. What changes while they wait has to reach the ones still waiting.

import assert from "node:assert/strict";
import { appendFileSync, chmodSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { diskProbe } from "@verax-ai/proxy";

import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";

const policyFile = join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "proxy", "policy", "default.json");
const audience = "http://127.0.0.1/verax-test";
const CALLS = 60;

type Answer = { id: number; result?: { isError?: boolean; content: { text?: string }[] } };
type Row = { claims: { decision: string; reasonCode: string } };

describe("calls that wait behind others", () => {
  let issuer: Awaited<ReturnType<typeof startDevIssuer>>;
  let stateDir: string;
  let server: Awaited<ReturnType<typeof listen>>;
  let url: string;

  before(async () => {
    issuer = await startDevIssuer(0, audience);
    stateDir = mkdtempSync(join(tmpdir(), "verax-queued-"));
    if (process.platform !== "win32") chmodSync(stateDir, 0o700);
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
    url = `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await issuer.close();
    rmSync(stateDir, { recursive: true, force: true });
  });

  const decisions = (): Row[] => {
    const file = join(stateDir, "decisions.jsonl");
    if (!existsSync(file)) return [];
    return readFileSync(file, "utf8").split("\n").slice(0, -1).map((line) => JSON.parse(line) as Row);
  };

  const post = (token: string, body: unknown) =>
    fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
    });

  const put = (id: number, name: string) => ({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name: "memory.put", arguments: { id: name, body: `text of ${name}`, source: { kind: "test", ref: name }, validUntilMs: Date.now() + 600_000 } },
  });

  /** Sends a batch and runs `change` as soon as its first call is decided. */
  async function whileWaiting(token: string, kind: string, change: () => void): Promise<{ status: number; ran: number; refusals: Set<string> }> {
    const had = decisions().length;
    const answer = post(token, Array.from({ length: CALLS }, (_, n) => put(n, `${kind}-${n}`)));
    for (const until = Date.now() + 10_000; decisions().length === had; ) {
      assert.ok(Date.now() < until, "no call was decided");
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    change();
    const res = await answer;
    const body = await res.text();
    const rows = res.status === 200 ? (JSON.parse(body) as Answer[]) : [];
    const refusals = new Set(rows.filter((row) => row.result?.isError).map((row) => (row.result!.content[0]?.text ?? "").split(":")[1] ?? ""));
    return { status: res.status, ran: rows.filter((row) => row.result?.isError !== true).length, refusals };
  }

  const last = async (kind: string): Promise<string> => {
    const token = await issuer.sign({ scope: "verax:read verax:memory" });
    const res = await post(token, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "memory.get", arguments: { id: `${kind}-${CALLS - 1}` } },
    });
    return res.text();
  };

  it("a token that is revoked while its calls wait runs none of the rest", async () => {
    const token = await issuer.sign({ scope: "verax:read verax:memory" });
    const { jti } = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as { jti: string };
    const got = await whileWaiting(token, "revoked", () => {
      appendFileSync(join(stateDir, "revoked-jti.jsonl"), `${JSON.stringify({ jti })}\n`);
    });
    assert.equal(got.status, 200);
    assert.ok(got.ran >= 1 && got.ran < CALLS / 2, `${got.ran} of ${CALLS} ran`);
    assert.deepEqual([...got.refusals], ["bearer-revoked"]);
    assert.doesNotMatch(await last("revoked"), /text of/);
    assert.equal(decisions().filter((row) => row.claims.decision === "deny" && row.claims.reasonCode === "bearer-revoked").length, CALLS - got.ran);
  });

  it("a token that runs out while its calls wait runs none of the rest", async () => {
    const token = await issuer.sign({ scope: "verax:read verax:memory" });
    const { now } = Date;
    try {
      const got = await whileWaiting(token, "expired", () => {
        Date.now = () => now() + 601_000;
      });
      assert.equal(got.status, 200);
      assert.ok(got.ran >= 1 && got.ran < CALLS / 2, `${got.ran} of ${CALLS} ran`);
      assert.deepEqual([...got.refusals], ["bearer-expired"]);
    } finally {
      Date.now = now;
    }
    assert.doesNotMatch(await last("expired"), /text of/);
  });

  it("a disk that fills up while calls wait runs none of the rest", async () => {
    const { freeBytes } = diskProbe;
    const token = await issuer.sign({ scope: "verax:read verax:memory" });
    try {
      const got = await whileWaiting(token, "full", () => {
        diskProbe.freeBytes = (dir) => (dir === stateDir ? 0 : freeBytes(dir));
      });
      assert.equal(got.status, 200);
      assert.ok(got.ran >= 1 && got.ran < CALLS / 2, `${got.ran} of ${CALLS} ran`);
      assert.deepEqual([...got.refusals], ["ledger-disk-low"]);
    } finally {
      diskProbe.freeBytes = freeBytes;
    }
    assert.doesNotMatch(await last("full"), /text of/);
  });
});
