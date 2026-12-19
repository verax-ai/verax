import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server as HttpServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { openDownstream, parseDownstreamDocument } from "../packages/body/src/downstream.ts";
import { CLOSE_GRACE_MS, listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";

/**
 * The stdio attach cannot reach the servers this is actually for: a live
 * Conarium or Tugra runs behind a URL, and the local stdio Conarium holds a
 * single-writer audit lock that a body spawning its own copy would collide
 * with. This file covers the HTTP transport: same document, same prefixing,
 * same gate, different way in.
 */

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = join(root, "tests", "fixtures", "downstream-http-child.mjs");

const LOOKUP_POLICY = JSON.stringify({
  version: 1,
  default: "deny",
  rules: [
    {
      id: "kb-lookup",
      tool: "kb.lookup",
      requires: ["verax:read"],
      text: "Calling the downstream lookup needs the read scope.",
    },
  ],
});

const cocuklar: ChildProcess[] = [];

after(() => {
  for (const c of cocuklar) c.kill();
});

/** Starts the fixture child and waits for the URL it prints. */
async function cocukBaslat(env: Record<string, string> = {}): Promise<string> {
  const child = spawn(process.execPath, [fixture], {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  cocuklar.push(child);
  return await new Promise<string>((resolve, reject) => {
    const zamanAsimi = setTimeout(() => reject(new Error("çocuk URL yazmadı")), 20_000);
    let tampon = "";
    child.stdout?.on("data", (d: Buffer) => {
      tampon += d.toString("utf8");
      const m = /url=(\S+)/.exec(tampon);
      if (m) {
        clearTimeout(zamanAsimi);
        resolve(m[1]!);
      }
    });
    child.once("error", reject);
  });
}

async function rpc(
  url: string,
  token: string,
  method: string,
  params: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return (await res.json().catch(() => null)) as Record<string, unknown> | null;
}

async function withBody(
  downstream: unknown,
  fn: (ctx: { mcp: string; stateDir: string; token: () => Promise<string>; closeBody: () => Promise<void> }) => Promise<void>,
): Promise<void> {
  const stateDir = mkdtempSync(join(tmpdir(), "verax-http-down-"));
  const policyFile = join(stateDir, "policy.json");
  writeFileSync(policyFile, `${LOOKUP_POLICY}\n`, "utf8");
  const downstreamFile = join(stateDir, "downstream.json");
  writeFileSync(downstreamFile, `${JSON.stringify(downstream)}\n`, "utf8");
  const audience = "http://127.0.0.1/verax-test";
  const issuer = await startDevIssuer(0, audience);
  const server = await listen({
    issuer: issuer.issuer,
    jwksUrl: issuer.jwksUrl,
    audience,
    stateDir,
    bindHost: "127.0.0.1",
    bindPort: 0,
    policyFile,
    tlsTerminated: false,
    downstreamFile,
  });
  const port = (server.address() as { port: number }).port;
  // The body's own close, started at most once; a test may start it itself.
  let closed: Promise<void> | undefined;
  const closeBody = (): Promise<void> => {
    closed ??= new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    return closed;
  };
  try {
    await fn({
      mcp: `http://127.0.0.1:${port}/mcp`,
      stateDir,
      token: () => issuer.sign({ scope: "verax:read" }),
      closeBody,
    });
  } finally {
    await closeBody();
    await issuer.close();
  }
}

describe("downstream over HTTP", { timeout: 60_000 }, () => {
  it("attaches a child named by url and publishes its tool under the prefix", async () => {
    const url = await cocukBaslat();
    await withBody({ prefix: "kb", url, unauthenticated: "acknowledged" }, async ({ mcp, token }) => {
      const listed = await rpc(mcp, await token(), "tools/list", {});
      const tools = ((listed?.result as { tools?: { name: string; description?: string }[] })?.tools ?? []);
      const names = tools.map((t) => t.name);
      assert.ok(names.includes("kb.lookup"), names.join(","));
      assert.match(tools.find((t) => t.name === "kb.lookup")?.description ?? "", /found/i);
    });
  });

  it("forwards a call through the gate and records it under the prefixed name", async () => {
    const url = await cocukBaslat();
    await withBody({ prefix: "kb", url, unauthenticated: "acknowledged" }, async ({ mcp, stateDir, token }) => {
      const called = await rpc(mcp, await token(), "tools/call", {
        name: "kb.lookup",
        arguments: { q: "fatura-2026-09" },
      });
      const result = called?.result as { isError?: boolean; content?: { text?: string }[] };
      assert.equal(result?.isError, false, JSON.stringify(called));
      const text = (result?.content ?? []).map((c) => c.text ?? "").join("");
      assert.match(text, /"found":true/);
      assert.match(text, /fatura-2026-09/);

      const { readFileSync } = await import("node:fs");
      const decisions = readFileSync(join(stateDir, "decisions.jsonl"), "utf8");
      assert.match(decisions, /"subject":"kb\.lookup"/);
      const effects = readFileSync(join(stateDir, "effects.jsonl"), "utf8");
      assert.match(effects, /"effectClass":"kb\.lookup"/);
    });
  });

  it("a call still waiting on the child when close starts keeps its result past the close grace", async () => {
    const url = await cocukBaslat();
    await withBody({ prefix: "kb", url, unauthenticated: "acknowledged" }, async ({ mcp, stateDir, token, closeBody }) => {
      // The child answers after the close grace has ended the body's connections.
      const call = rpc(mcp, await token(), "tools/call", {
        name: "kb.lookup",
        arguments: { q: "late", delayMs: CLOSE_GRACE_MS + 1_500 },
      }).catch(() => null);
      await new Promise((resolve) => setTimeout(resolve, 500));
      await closeBody();
      await call;
      const { readFileSync } = await import("node:fs");
      const effects = readFileSync(join(stateDir, "effects.jsonl"), "utf8");
      assert.match(effects, /"effectClass":"kb\.lookup"/);
      assert.doesNotMatch(effects, /"effectClass":"kb\.lookup:threw"/);
    });
  });

  it("sends the operator's headers to the child, and the body's own token never goes", async () => {
    const url = await cocukBaslat({ VERAX_CHILD_TOKEN: "cocuk-anahtari" });
    await withBody(
      { prefix: "kb", url, headers: { Authorization: "Bearer cocuk-anahtari" } },
      async ({ mcp, token }) => {
        const called = await rpc(mcp, await token(), "tools/call", {
          name: "kb.lookup",
          arguments: { q: "yetkili" },
        });
        const result = called?.result as { isError?: boolean; content?: { text?: string }[] };
        assert.equal(result?.isError, false, JSON.stringify(called));
        assert.match((result?.content ?? []).map((c) => c.text ?? "").join(""), /"found":true/);
      },
    );
  });

  it("a child that wants a header the document does not carry cannot attach", async () => {
    const url = await cocukBaslat({ VERAX_CHILD_TOKEN: "baska-anahtar" });
    const stateDir = mkdtempSync(join(tmpdir(), "verax-http-down-401-"));
    const policyFile = join(stateDir, "policy.json");
    writeFileSync(policyFile, `${LOOKUP_POLICY}\n`, "utf8");
    const downstreamFile = join(stateDir, "downstream.json");
    writeFileSync(downstreamFile, `${JSON.stringify({ prefix: "kb", url })}\n`, "utf8");
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    let started: Awaited<ReturnType<typeof listen>> | null = null;
    try {
      await assert.rejects(async () => {
        started = await listen({
          issuer: issuer.issuer,
          jwksUrl: issuer.jwksUrl,
          audience,
          stateDir,
          bindHost: "127.0.0.1",
          bindPort: 0,
          policyFile,
          tlsTerminated: false,
          downstreamFile,
        });
      }, /downstream-attach-failed:kb:/);
    } finally {
      if (started !== null) {
        await new Promise<void>((resolve) => {
          (started as unknown as { close: (cb: () => void) => void }).close(() => resolve());
        });
      }
      await issuer.close();
    }
  });

  it("the document must name exactly one way in: url or command, never both or neither", () => {
    assert.throws(
      () => parseDownstreamDocument(JSON.stringify({ prefix: "kb", url: "http://x/mcp", command: "node" })),
      /downstream-transport-ambiguous/,
    );
    assert.throws(() => parseDownstreamDocument(JSON.stringify({ prefix: "kb" })), /downstream-transport-missing/);
    assert.throws(
      () => parseDownstreamDocument(JSON.stringify({ prefix: "kb", url: "ftp://x/mcp" })),
      /downstream-url-invalid/,
    );
    const spec = parseDownstreamDocument(JSON.stringify({ prefix: "kb", url: "https://x.example/mcp" }))[0]!;
    assert.equal(spec.url, "https://x.example/mcp");
    assert.equal(spec.command, undefined);
  });

  it("a 302 to another host is refused and that host is never contacted", async () => {
    const yonlendirilen: HttpServer[] = [];
    let hedefIstek = 0;
    const hedef = createServer((_req, res) => {
      hedefIstek += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
    yonlendirilen.push(hedef);
    await new Promise<void>((r) => hedef.listen(0, "127.0.0.1", () => r()));
    const hedefPort = (hedef.address() as { port: number }).port;

    const kacis = createServer((_req, res) => {
      res.writeHead(302, { Location: `http://127.0.0.1:${hedefPort}/mcp` });
      res.end();
    });
    yonlendirilen.push(kacis);
    await new Promise<void>((r) => kacis.listen(0, "127.0.0.1", () => r()));
    const kacisUrl = `http://127.0.0.1:${(kacis.address() as { port: number }).port}/mcp`;

    try {
      await assert.rejects(
        () => openDownstream({ prefix: "kacis", url: kacisUrl, timeoutMs: 5000 }),
        "302 child was accepted",
      );
      assert.equal(hedefIstek, 0, `redirect target was contacted ${hedefIstek} time(s)`);
    } finally {
      for (const s of yonlendirilen) await new Promise<void>((r) => s.close(() => r()));
    }
  });
});
