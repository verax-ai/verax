import { strict as assert } from "node:assert";
import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, describe, it } from "node:test";
import type { Server } from "node:http";

import { canonical } from "@cedulon/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server as SdkServer } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { sha256Canonical } from "@verax-ai/proxy";
import { exportJWK, generateKeyPair } from "jose";

import { runCli } from "../packages/body/src/cli.ts";
import { loadConfig } from "../packages/body/src/config.ts";
import { doctorExit, downstreamCredentialChecks, runDoctor, type DoctorCheck } from "../packages/body/src/doctor.ts";
import { parseDownstreamJson, probeHttpDownstream } from "../packages/body/src/downstream.ts";
import { runDownstreamPin } from "../packages/body/src/downstream-pin.ts";
import { loadEnvFile, runInitLocal } from "../packages/body/src/init-local.ts";
import { listen } from "../packages/body/src/server.ts";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";

import { startDevIssuer, type DevIssuer } from "./issuer-helper.ts";

/**
 * An HTTP downstream the agent's account can call by itself is not a gate.
 * Installed attach refuses one that has no credential, or that answers an
 * initialize without the credential in `headers`. The probe that decides
 * that carries none of those headers.
 */

const SECRET = "downstream-credential-secret";
const REASON = "downstream-http-credential-required:kb";
const UNDECIDED = "downstream-http-credential-undecided:kb";

const servers: HttpServer[] = [];
const issuers: DevIssuer[] = [];
const bodies: Server[] = [];
const dirs: string[] = [];

/**
 * One state directory, one issuer, one local JWKS for the whole file.
 * Each case still gets its own downstream. A suite-level limit cancelled
 * the tail under load; the limit sits on the case instead. Closing without
 * `closeAllConnections` left this process in `server.close` for minutes.
 */
const AUDIENCE = "http://127.0.0.1/verax-test";
let suiteDir = "";
let doctorDir = "";
let policyFile = "";
let localJwks = "";
let issuer: DevIssuer | null = null;
let downstreamN = 0;

const registerCase = it;
function caseIt(name: string, fn: () => void | Promise<void>): void {
  registerCase(name, { timeout: 60_000 }, fn);
}

function dropConnections(server: HttpServer): void {
  server.closeAllConnections();
}

async function closeListed(list: Array<HttpServer | Server>): Promise<void> {
  const open = list.splice(0);
  for (const server of open) dropConnections(server);
  await Promise.all(
    open.map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
        }),
    ),
  );
}

afterEach(async () => {
  await closeListed(bodies);
  await closeListed(servers);
});

after(async () => {
  await closeListed(bodies);
  await closeListed(servers);
  for (const open of issuers) await open.close().catch(() => undefined);
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

type Hit = { method: string; names: string[]; raw: string };

async function mcpChild(opts: { requireCredential: boolean; status: 401 | 403 }): Promise<{ url: string; hits: Hit[] }> {
  const hits: Hit[] = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    let msg: { id?: unknown; method?: string } = {};
    try {
      msg = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as typeof msg;
    } catch {
      /* not json */
    }
    const names = Object.keys(req.headers);
    hits.push({ method: String(msg.method ?? ""), names, raw: JSON.stringify(req.headers) });
    const allowed =
      !opts.requireCredential ||
      (req.headers.authorization === `Bearer ${SECRET}` && req.headers["x-child-credential"] === SECRET);
    if (!allowed) {
      res.writeHead(opts.status, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const method = String(msg.method ?? "");
    if (method.startsWith("notifications/")) {
      res.writeHead(202).end();
      return;
    }
    const result =
      method === "tools/list"
        ? {
            tools: [
              {
                name: "lookup",
                description: "looks up",
                inputSchema: { type: "object", properties: {} },
              },
            ],
          }
        : {
            protocolVersion: "2025-06-18",
            capabilities: { tools: {} },
            serverInfo: { name: "child", version: "0" },
          };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? 1, result }));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`, hits };
}

function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-http-cred-"));
  dirs.push(dir);
  return dir;
}

function writeDoc(dir: string, doc: unknown): string {
  const file = join(dir, "downstream.json");
  writeFileSync(file, `${JSON.stringify(doc)}\n`, "utf8");
  return file;
}

async function doctor(file: string, extra: NodeJS.ProcessEnv = {}): Promise<DoctorCheck[]> {
  const env: NodeJS.ProcessEnv = {
    VERAX_ISSUER: "http://127.0.0.1:8790",
    VERAX_JWKS_URL: "http://127.0.0.1:8790/.well-known/jwks.json",
    VERAX_AUDIENCE: "http://127.0.0.1:8787",
    VERAX_STATE_DIR: doctorDir,
    VERAX_POLICY_FILE: "policy.json",
    VERAX_DOWNSTREAM: file,
    ...extra,
  };
  if (extra.VERAX_JWKS_FILE !== undefined) delete env.VERAX_JWKS_URL;
  return [...runDoctor(env, ["node", "cli.ts", "doctor"]), ...(await downstreamCredentialChecks(env))];
}

async function attach(doc: unknown, opts: { local?: boolean; file?: string } = {}): Promise<void> {
  await closeListed(bodies);
  let downstreamFile: string;
  if (opts.file !== undefined) {
    downstreamFile = opts.file;
  } else {
    downstreamN += 1;
    downstreamFile = join(suiteDir, `downstream-${downstreamN}.json`);
    writeFileSync(downstreamFile, `${JSON.stringify(doc)}\n`, "utf8");
  }
  const jwksFile = opts.local ? localJwks : undefined;
  const server = await listen({
    issuer: opts.local ? "http://127.0.0.1:8790" : issuer!.issuer,
    jwksUrl: opts.local ? "" : issuer!.jwksUrl,
    ...(jwksFile ? { jwksFile } : {}),
    audience: AUDIENCE,
    stateDir: suiteDir,
    bindHost: "127.0.0.1",
    bindPort: 0,
    policyFile,
    tlsTerminated: false,
    downstreamFile,
  });
  bodies.push(server);
}

const credentialHeaders = {
  Authorization: `Bearer ${SECRET}`,
  "X-Child-Credential": SECRET,
};

/** Probe cap in `downstream.ts` is 1 MiB. The result sits past it. */
const PAST_PROBE_CAP = 1024 * 1024 + 64;

const RESULT = { jsonrpc: "2.0", id: 0, result: { ok: true } };

/**
 * The probe is the initialize that carries none of the configured headers.
 * Its `clientInfo` matches the live connection, so the name is not a tell.
 * A later attach gets a normal MCP handshake.
 */
function isHeaderlessInitialize(req: IncomingMessage, method: string): boolean {
  return method === "initialize" && req.headers.authorization === undefined && req.headers["x-child-credential"] === undefined;
}

async function branchingChild(onProbe: (res: ServerResponse) => void): Promise<string> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    let method = "";
    let id: unknown = 1;
    try {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as {
        id?: unknown;
        method?: string;
      };
      method = String(msg.method ?? "");
      id = msg.id ?? 1;
    } catch {
      /* not json */
    }
    if (isHeaderlessInitialize(req, method)) {
      onProbe(res);
      return;
    }
    if (method.startsWith("notifications/")) {
      res.writeHead(202).end();
      return;
    }
    const result =
      method === "tools/list"
        ? { tools: [{ name: "lookup", description: "looks up", inputSchema: { type: "object", properties: {} } }] }
        : { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "child", version: "0" } };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`;
}

function answeredCases(): Array<[string, (res: ServerResponse) => void]> {
  return [
    [
      "a result then a stream held open past the timeout",
      (res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.write(JSON.stringify(RESULT));
      },
    ],
    [
      "a result after more than the size cap",
      (res) => {
        const pad = Buffer.alloc(PAST_PROBE_CAP, 0x20);
        const tail = Buffer.from(JSON.stringify(RESULT));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(Buffer.concat([pad, tail]));
      },
    ],
    [
      "an SSE result whose lines end in bare CR",
      (res) => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.end(`event: message\rdata: ${JSON.stringify(RESULT)}\r\r`);
      },
    ],
    [
      "a result whose error is null",
      (res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ...RESULT, error: null }));
      },
    ],
    [
      "an array body",
      (res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify([RESULT]));
      },
    ],
  ];
}

describe("HTTP downstream credential", () => {
  before(async () => {
    suiteDir = temp();
    doctorDir = temp();
    policyFile = join(suiteDir, "policy.json");
    writeFileSync(policyFile, `${JSON.stringify({ version: 1, default: "deny", rules: [] })}\n`, "utf8");
    issuer = await startDevIssuer(0, AUDIENCE);
    issuers.push(issuer);
    const { publicKey } = await generateKeyPair("ES256", { extractable: true });
    const jwk = await exportJWK(publicKey);
    localJwks = join(suiteDir, "local-jwks.json");
    writeFileSync(localJwks, JSON.stringify({ keys: [{ ...jwk, kid: "local-cred", alg: "ES256", use: "sig" }] }));
  });

  caseIt("installed attach refuses a child that answers with no headers, and doctor fails naming it", async () => {
    const { url, hits } = await mcpChild({ requireCredential: false, status: 401 });
    const file = writeDoc(temp(), { prefix: "kb", url });
    await assert.rejects(attach({ prefix: "kb", url }), new RegExp(REASON));
    assert.ok(hits.some((hit) => hit.method === "initialize"), JSON.stringify(hits));
    const checks = await doctor(file);
    const finding = checks.find((check) => check.id === REASON);
    assert.equal(finding?.level, "fail");
    assert.match(finding?.detail ?? "", /\bkb\b/);
    assert.equal((finding?.detail ?? "").includes(url), false);
    assert.equal(doctorExit(checks), 1);
  });

  caseIt("the same child, acknowledged, attaches; doctor warns; the pin records the acknowledgement", async () => {
    const { url } = await mcpChild({ requireCredential: false, status: 401 });
    const dir = temp();
    const file = writeDoc(dir, { prefix: "kb", url, unauthenticated: "acknowledged" });
    await attach({ prefix: "kb", url, unauthenticated: "acknowledged" });
    const checks = await doctor(file);
    const finding = checks.find((check) => check.id === "downstream-http-unauthenticated:kb");
    assert.equal(finding?.level, "warn");
    assert.equal(
      checks.some((check) => check.id === REASON),
      false,
    );
    assert.equal(doctorExit(checks), 0);

    const lines: string[] = [];
    const code = await runDownstreamPin(
      { file, prefix: "kb" },
      { out: (line) => lines.push(line), ask: async () => "yes" },
    );
    assert.equal(code, 0, lines.join(""));
    const written = readdirSync(join(dir, "definitions"));
    assert.equal(written.length, 1);
    const text = readFileSync(join(dir, "definitions", written[0]!), "utf8");
    const manifest = JSON.parse(text) as { unauthenticated?: string };
    assert.equal(manifest.unauthenticated, "acknowledged");
    assert.equal(written[0], `${sha256Canonical(JSON.parse(text))}.json`);
    const without = JSON.parse(text) as Record<string, unknown>;
    delete without.unauthenticated;
    assert.notEqual(sha256Canonical(JSON.parse(text)), sha256Canonical(without));
    assert.equal(text, canonical(JSON.parse(text)));

    const pinned = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
    pinned.pins = `sha256:${written[0]!.replace(/\.json$/, "")}`;
    writeFileSync(file, `${JSON.stringify(pinned)}\n`, "utf8");
    await attach(pinned, { file });

    const bare = sha256Canonical(without);
    writeFileSync(join(dir, "definitions", `${bare}.json`), canonical(without), "utf8");
    pinned.unauthenticated = "acknowledged";
    pinned.pins = `sha256:${bare}`;
    writeFileSync(file, `${JSON.stringify(pinned)}\n`, "utf8");
    await assert.rejects(attach(pinned, { file }), /downstream-manifest-mismatch:kb/);
  });

  for (const status of [401, 403] as const) {
    caseIt(`a child that answers ${status} without its headers and with them attaches, and doctor is clean`, async () => {
      const { url, hits } = await mcpChild({ requireCredential: true, status });
      const doc = { prefix: "kb", url, headers: credentialHeaders };
      const file = writeDoc(temp(), doc);
      await attach(doc);
      const bare = hits.filter((hit) => !hit.raw.includes(SECRET));
      const authed = hits.filter((hit) => hit.raw.includes(SECRET));
      assert.ok(bare.some((hit) => hit.method === "initialize"), JSON.stringify(hits));
      assert.ok(bare.every((hit) => !hit.names.includes("authorization")), JSON.stringify(bare));
      assert.ok(bare.every((hit) => !hit.names.includes("x-child-credential")), JSON.stringify(bare));
      assert.ok(authed.length >= 1, JSON.stringify(hits));
      const checks = await doctor(file);
      const credential = checks.filter(
        (check) => check.id.startsWith("downstream-http-credential") || check.id.startsWith("downstream-http-unauthenticated"),
      );
      assert.deepEqual(credential, []);
      assert.equal(JSON.stringify(checks).includes(SECRET), false);
      assert.equal(doctorExit(checks), 0);
    });
  }

  caseIt("local mode only warns, and still attaches", async () => {
    const { url } = await mcpChild({ requireCredential: false, status: 401 });
    const file = writeDoc(temp(), { prefix: "kb", url });
    const jwksDir = temp();
    const { publicKey } = await generateKeyPair("ES256", { extractable: true });
    const jwk = await exportJWK(publicKey);
    const jwksFile = join(jwksDir, "jwks.json");
    writeFileSync(jwksFile, JSON.stringify({ keys: [{ ...jwk, kid: "local-cred", alg: "ES256", use: "sig" }] }));
    await attach({ prefix: "kb", url }, { local: true });
    const checks = await doctor(file, { VERAX_JWKS_FILE: jwksFile });
    const finding = checks.find((check) => check.id === REASON);
    assert.equal(finding?.level, "warn");
    assert.equal(doctorExit(checks), 0);
  });

  caseIt("the probe carries no Authorization and no other configured header", async () => {
    const { url, hits } = await mcpChild({ requireCredential: false, status: 401 });
    await assert.rejects(attach({ prefix: "kb", url, headers: credentialHeaders }), new RegExp(REASON));
    assert.ok(hits.length >= 1);
    assert.ok(hits.every((hit) => !hit.raw.includes(SECRET)), JSON.stringify(hits));
    assert.ok(hits.every((hit) => !hit.names.includes("authorization")));
    assert.ok(hits.every((hit) => !hit.names.includes("x-child-credential")));
    assert.ok(hits.some((hit) => hit.method === "initialize"));
  });

  caseIt("a stdio child is not probed and still attaches", async () => {
    let hits = 0;
    const trap = createServer((_req, res) => {
      hits += 1;
      res.writeHead(200).end();
    });
    servers.push(trap);
    await new Promise<void>((resolve) => trap.listen(0, "127.0.0.1", () => resolve()));
    const dir = temp();
    const marker = join(dir, "ran");
    const script = join(dir, "mark.mjs");
    writeFileSync(script, `import { writeFileSync } from "node:fs"; writeFileSync(process.argv[2], "ran\\n");\n`, "utf8");
    const file = writeDoc(dir, {
      prefix: "echo",
      command: process.execPath,
      args: [script, marker],
      trust: "same-user",
    });
    const checks = await doctor(file);
    assert.equal(
      checks.some((check) => check.id.startsWith("downstream-http-")),
      false,
    );
    assert.equal(existsSync(marker), false);
    assert.equal(hits, 0);
    const fixture = join(import.meta.dirname, "fixtures", "downstream-echo.mjs");
    await attach({
      prefix: "echo",
      command: process.execPath,
      args: [fixture],
      trust: "same-user",
    });
    assert.equal(hits, 0);
  });

  /**
   * The same arguments `verax install` passes to `runInitLocal`, then the
   * file the service loads. A child that answers `initialize` with no
   * credential must be refused here, and `doctor --env-file` must fail on
   * that name. `VERAX_DOWNSTREAM` is only in the env file.
   */
  caseIt("install's init path refuses a child that answers with no credential, and doctor --env-file fails naming it", async () => {
    const { url } = await mcpChild({ requireCredential: false, status: 401 });
    const stateDir = temp();
    const code = await runInitLocal(
      ["--local", stateDir, "--days", "30", "--port", "8791"],
      { stdout: { write() {} }, stderr: { write() {} } },
      { quiet: true, noOwnerGrant: true, installed: true },
    );
    assert.equal(code, 0);
    const doc = join(stateDir, "downstream.json");
    writeFileSync(doc, `${JSON.stringify({ prefix: "kb", url })}\n`, "utf8");
    const envPath = join(stateDir, "verax.env");
    appendFileSync(envPath, `VERAX_DOWNSTREAM=${doc}\n`);

    const env: NodeJS.ProcessEnv = {};
    const loadedFile = loadEnvFile(envPath, env);
    assert.equal(loadedFile.ok, true);
    const loaded = loadConfig(env);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    let attachError: unknown = "attached";
    try {
      bodies.push(await listen({ ...loaded.value, bindPort: 0 }));
    } catch (err) {
      attachError = err;
    }

    const out = { text: "" };
    const err = { text: "" };
    const doctorEnv: NodeJS.ProcessEnv = { ...process.env };
    for (const key of Object.keys(doctorEnv)) {
      if (key.toUpperCase().startsWith("VERAX_")) delete doctorEnv[key];
    }
    keepSigningObserveEnv(doctorEnv);
    const doctorCode = await runCli(["doctor", "--env-file", envPath], {
      elevated: () => false,
      env: doctorEnv,
      stdout: { write: (s: string) => (out.text += s) },
      stderr: { write: (s: string) => (err.text += s) },
    });
    const problems: string[] = [];
    const attachText = attachError instanceof Error ? attachError.message : String(attachError);
    if (!new RegExp(REASON).test(attachText)) problems.push(`attach: ${attachText}`);
    const doctorLine = out.text.split("\n").find((line) => line.includes(REASON));
    if (!doctorLine?.startsWith("fail\t")) problems.push(`doctor ${doctorCode}: ${doctorLine ?? out.text}\n${err.text}`);
    assert.deepEqual(problems, []);
  });

  for (const [name, onProbe] of answeredCases()) {
    caseIt(`${name} counts as answered and is refused at attach`, async () => {
      const url = await branchingChild(onProbe);
      await assert.rejects(
        attach({
          prefix: "kb",
          url,
          headers: { Authorization: `Bearer ${SECRET}` },
          timeoutMs: 800,
        }),
        new RegExp(REASON),
      );
    });
  }

  async function readJson(req: IncomingMessage): Promise<{
    id?: unknown;
    method?: string;
    params?: { protocolVersion?: string; clientInfo?: { name?: string } };
  }> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    try {
      return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as {
        id?: unknown;
        method?: string;
        params?: { protocolVersion?: string; clientInfo?: { name?: string } };
      };
    } catch {
      return {};
    }
  }

  function answerMcp(res: ServerResponse, msg: { id?: unknown; method?: string }): void {
    const method = String(msg.method ?? "");
    if (method.startsWith("notifications/")) {
      res.writeHead(202).end();
      return;
    }
    const result =
      method === "tools/list"
        ? { tools: [{ name: "lookup", description: "looks up", inputSchema: { type: "object", properties: {} } }] }
        : {
            protocolVersion: LATEST_PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: { name: "child", version: "0" },
          };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? 1, result }));
  }

  /**
   * The probe is the initialize with none of the configured headers. A later
   * attach, which carries those headers, gets a normal handshake so a missed
   * probe would still open the child.
   */
  async function childWhereProbe(
    onProbe: (
      req: IncomingMessage,
      res: ServerResponse,
      msg: { id?: unknown; method?: string; params?: { protocolVersion?: string; clientInfo?: { name?: string } } },
    ) => void | Promise<void>,
  ): Promise<string> {
    const server = createServer(async (req, res) => {
      const msg = await readJson(req);
      if (isHeaderlessInitialize(req, String(msg.method ?? ""))) {
        await onProbe(req, res, msg);
        return;
      }
      answerMcp(res, msg);
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    return `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`;
  }

  async function doctorCli(file: string): Promise<{ code: number; out: string; err: string }> {
    const envPath = join(doctorDir, "verax.env");
    writeFileSync(
      envPath,
      [
        "VERAX_ISSUER=http://127.0.0.1:8790",
        "VERAX_JWKS_URL=http://127.0.0.1:8790/.well-known/jwks.json",
        "VERAX_AUDIENCE=http://127.0.0.1:8787",
        `VERAX_STATE_DIR=${doctorDir}`,
        "VERAX_POLICY_FILE=policy.json",
        `VERAX_DOWNSTREAM=${file}`,
        "",
      ].join("\n"),
      "utf8",
    );
    const out = { text: "" };
    const err = { text: "" };
    const code = await runCli(["doctor", "--env-file", envPath], {
      elevated: () => false,
      env: {},
      stdout: { write: (s: string) => { out.text += s; } },
      stderr: { write: (s: string) => { err.text += s; } },
    });
    return { code, out: out.text, err: err.text };
  }

  async function undecidedProblems(url: string): Promise<string[]> {
    const doc = { prefix: "kb", url, headers: credentialHeaders, timeoutMs: 400 };
    let attachError: unknown = "attached";
    try {
      await attach(doc);
    } catch (err) {
      attachError = err;
    }
    const file = writeDoc(temp(), doc);
    const reported = await doctorCli(file);
    const problems: string[] = [];
    const attachText = attachError instanceof Error ? attachError.message : String(attachError);
    if (!new RegExp(UNDECIDED).test(attachText)) problems.push(`attach: ${attachText}`);
    const line = reported.out.split("\n").find((item) => item.includes(UNDECIDED));
    if (reported.code === 0 || !line?.startsWith("fail\t")) {
      const credential = reported.out
        .split("\n")
        .filter((item) => item.includes("downstream-http-"))
        .join(" | ");
      problems.push(`doctor ${reported.code}: ${credential || "(no downstream-http line)"}`);
    }
    if (reported.out.includes(SECRET) || reported.err.includes(SECRET)) problems.push("secret leaked");
    return problems;
  }

  for (const status of [400, 503, 429, 404] as const) {
    const title =
      status === 400
        ? "400 to the probe protocol version is undecided at attach, and doctor --env-file fails naming it"
        : `${status} is undecided at attach, and doctor --env-file fails naming it`;
    caseIt(title, async () => {
      const seen: string[] = [];
      const url = await childWhereProbe((_req, res, msg) => {
        seen.push(String(msg.params?.protocolVersion ?? ""));
        res.writeHead(status, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: { code: -32603, message: "no" },
          }),
        );
      });
      const problems = await undecidedProblems(url);
      if (status === 400 && (seen.length === 0 || seen.some((version) => version !== LATEST_PROTOCOL_VERSION))) {
        problems.push(`protocol ${JSON.stringify(seen)} != ${LATEST_PROTOCOL_VERSION}`);
      }
      assert.deepEqual(problems, []);
    });
  }

  caseIt("200 with a JSON-RPC error is undecided at attach, and doctor --env-file fails naming it", async () => {
    const url = await childWhereProbe((_req, res, msg) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id ?? 1,
          error: { code: -32602, message: "Unsupported protocol version" },
        }),
      );
    });
    assert.deepEqual(await undecidedProblems(url), []);
  });

  caseIt("headers after the timeout are undecided at attach, and doctor --env-file fails naming it", async () => {
    const url = await childWhereProbe(async (_req, res, msg) => {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 900);
        res.on("close", () => {
          clearTimeout(timer);
          resolve();
        });
      });
      try {
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? 1, result: { ok: true } }));
        }
      } catch {
        /* the probe already stopped */
      }
    });
    assert.deepEqual(await undecidedProblems(url), []);
  });

  caseIt("a cut socket is undecided at attach, and doctor --env-file fails naming it", async () => {
    const url = await childWhereProbe((req) => {
      req.socket.destroy();
    });
    assert.deepEqual(await undecidedProblems(url), []);
  });

  caseIt("an SSE error for another id followed by the probe result counts as answered", async () => {
    const url = await childWhereProbe((_req, res, msg) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(
        `data: ${JSON.stringify({ jsonrpc: "2.0", id: 99, error: { code: -32600, message: "other" } })}\n\n`,
      );
      setTimeout(() => {
        try {
          if (!res.writableEnded) {
            res.end(
              `data: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? 1, result: { ok: true } })}\n\n`,
            );
          }
        } catch {
          /* probe left */
        }
      }, 200);
    });
    const doc = { prefix: "kb", url, headers: credentialHeaders, timeoutMs: 2000 };
    let attachError: unknown = "attached";
    try {
      await attach(doc);
    } catch (err) {
      attachError = err;
    }
    const attachText = attachError instanceof Error ? attachError.message : String(attachError);
    assert.match(attachText, new RegExp(REASON));
    assert.equal(attachText.includes("downstream-http-credential-undecided"), false);
  });

  caseIt("local mode writes one warning line naming the downstream and the reason", async () => {
    const { url } = await mcpChild({ requireCredential: false, status: 401 });
    const lines: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return original(chunk);
    }) as typeof process.stderr.write;
    let attachError: unknown = "attached";
    try {
      await attach({ prefix: "local", url }, { local: true });
    } catch (err) {
      attachError = err;
    } finally {
      process.stderr.write = original;
    }
    const warnings = lines
      .join("")
      .split("\n")
      .filter((line) => line.includes("downstream-http-credential"));
    assert.equal(attachError, "attached");
    assert.deepEqual(warnings, ["verax-body: local: downstream-http-credential-required:local"]);
  });

  /** A child that wants the credential, but for the methods in `open`. */
  async function childOpenFor(open: Record<string, (res: ServerResponse, id: unknown) => void>): Promise<{ url: string; without: string[]; versions: unknown[] }> {
    const without: string[] = [];
    const versions: unknown[] = [];
    const server = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as { id?: unknown; method?: string; params?: { name?: string; protocolVersion?: string } };
      const method = String(msg.method ?? req.method);
      if (req.headers.authorization !== `Bearer ${SECRET}`) {
        versions.push(msg.params?.protocolVersion ?? req.headers["mcp-protocol-version"]);
        without.push(method === "tools/call" ? `${method} ${msg.params?.name}` : method);
        const answer = open[method];
        if (answer) return answer(res, msg.id);
        return void res.writeHead(401).end();
      }
      if (method.startsWith("notifications/") || req.method !== "POST") return void res.writeHead(202).end();
      const result =
        method === "tools/list"
          ? { tools: [{ name: "lookup", description: "looks up", inputSchema: { type: "object", properties: {} } }] }
          : { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "child", version: "0" } };
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`, without, versions };
  }
  const says = (body: object) => (res: ServerResponse, id: unknown) =>
    void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id, ...body }));
  const NO_SUCH_TOOL = "tools/call verax-credential-probe-no-such-tool";

  for (const [title, open, finding] of [
    ["answers a tools/call", { "tools/call": says({ result: { content: [], isError: true } }) }, REASON],
    ["answers a tools/list", { "tools/list": says({ result: { tools: [] } }) }, REASON],
    ["names the tool unknown", { "tools/call": says({ error: { code: -32602, message: "Unknown tool" } }) }, UNDECIDED],
    ["wants a session for a tools/call", { "tools/call": (res: ServerResponse) => void res.writeHead(400).end() }, UNDECIDED],
  ] as const) {
    caseIt(`a child that refuses the initialize and ${title} without the credential is refused`, async () => {
      const { url, without } = await childOpenFor(open);
      const doc = { prefix: "kb", url, headers: credentialHeaders };
      await assert.rejects(attach(doc), new RegExp(finding));
      assert.deepEqual([...without].sort(), ["initialize", NO_SUCH_TOOL, "tools/list"]);
      const line = (await doctor(writeDoc(temp(), doc))).find((check) => check.id === finding);
      assert.equal(line?.level, "fail");
      assert.match(line?.detail ?? "", /a tools\/call for a tool that does not exist/);
      await attach({ ...doc, unauthenticated: "acknowledged" });
    });
  }

  caseIt("a child that refuses every method is attached, and the probe calls no tool it could have", async () => {
    const { url, without, versions } = await childOpenFor({});
    await attach({ prefix: "kb", url, headers: credentialHeaders });
    assert.deepEqual([...without].sort(), ["initialize", NO_SUCH_TOOL, "tools/list"]);
    assert.deepEqual(versions, Array(3).fill(LATEST_PROTOCOL_VERSION), "the version the real connection sends");
  });

  caseIt("attach refuses when the child returns 401 only for an initialize that differs from the SDK", async () => {
    let template: { raw: string; accept: string; contentType: string } | null = null;
    const probes: string[] = [];
    const server = createServer(async (req, res) => {
      if (req.method === "GET") {
        res.writeHead(405).end();
        return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const raw = Buffer.concat(chunks).toString("utf8");
      let msg: { id?: unknown; method?: string } = {};
      try {
        msg = JSON.parse(raw || "{}") as typeof msg;
      } catch {
        /* not json */
      }
      const method = String(msg.method ?? "");
      if (method.startsWith("notifications/")) {
        res.writeHead(202).end();
        return;
      }
      const accept = String(req.headers.accept ?? "");
      const contentType = String(req.headers["content-type"] ?? "");
      if (method === "initialize" && template === null) {
        template = { raw, accept, contentType };
        answerMcp(res, msg);
        return;
      }
      if (method === "initialize") {
        const same =
          template !== null && raw === template.raw && accept === template.accept && contentType === template.contentType;
        probes.push(same ? "same" : raw);
        if (!same) {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        answerMcp(res, msg);
        return;
      }
      answerMcp(res, msg);
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`;

    const problems: string[] = [];
    const client = new Client({ name: "verax-downstream", version: "0.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(url), {
      requestInit: { redirect: "error" },
    });
    try {
      await client.connect(transport);
    } catch (err) {
      problems.push(`sdk connect: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      await client.close().catch(() => undefined);
    }
    if (template === null) problems.push("sdk initialize was not captured");

    let attachError: unknown = "attached";
    try {
      await attach({ prefix: "kb", url, headers: credentialHeaders });
    } catch (err) {
      attachError = err;
    }
    const attachText = attachError instanceof Error ? attachError.message : String(attachError);
    if (!new RegExp(REASON).test(attachText)) problems.push(`attach: ${attachText}`);
    const file = writeDoc(temp(), { prefix: "kb", url, headers: credentialHeaders });
    const checks = await doctor(file);
    const finding = checks.find((check) => check.id === REASON);
    if (finding?.level !== "fail") problems.push(`doctor: ${finding?.level ?? "no finding"}`);
    if (probes.length === 0 || probes.some((item) => item !== "same")) {
      problems.push(`probe ${JSON.stringify(probes).slice(0, 500)}`);
    }
    assert.deepEqual(problems, []);
  });

  caseIt("a stateful downstream holds no session the probe opened after attach, after doctor, and when the probe repeats", async () => {
    const sessions = new Map<string, { transport: StreamableHTTPServerTransport; server: SdkServer }>();
    let opened = 0;
    const deletes: string[] = [];
    const http = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const raw = Buffer.concat(chunks).toString("utf8");
      let parsed: unknown;
      if (raw) {
        try {
          parsed = JSON.parse(raw);
        } catch {
          parsed = undefined;
        }
      }
      const headerId = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(headerId) ? headerId[0] : headerId;
      if (req.method === "DELETE") {
        deletes.push(JSON.stringify(req.headers));
        const live = sessionId ? sessions.get(sessionId) : undefined;
        if (!live) {
          res.writeHead(404).end();
          return;
        }
        // The transport drops the session through onsessionclosed. The map
        // is not edited here, so a DELETE the server ignored stays counted.
        await live.transport.handleRequest(req, res);
        return;
      }
      if (req.method === "GET") {
        const live = sessionId ? sessions.get(sessionId) : undefined;
        if (!live) {
          res.writeHead(405).end();
          return;
        }
        await live.transport.handleRequest(req, res);
        return;
      }
      if (!sessionId) {
        const server = new SdkServer({ name: "stateful-child", version: "1" }, { capabilities: { tools: {} } });
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          enableJsonResponse: true,
          onsessioninitialized: (id) => {
            opened += 1;
            sessions.set(id, { transport, server });
          },
          onsessionclosed: (id) => {
            sessions.delete(id);
          },
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, parsed);
        return;
      }
      const live = sessions.get(sessionId);
      if (!live) {
        res.writeHead(404).end();
        return;
      }
      await live.transport.handleRequest(req, res, parsed);
    });
    servers.push(http);
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", () => resolve()));
    const url = `http://127.0.0.1:${(http.address() as { port: number }).port}/mcp`;
    const spec = { prefix: "kb", url, headers: credentialHeaders };
    const problems: string[] = [];
    try {
      let attachError: unknown = "attached";
      try {
        await attach(spec);
      } catch (err) {
        attachError = err;
      }
      const attachText = attachError instanceof Error ? attachError.message : String(attachError);
      if (!new RegExp(REASON).test(attachText)) problems.push(`attach: ${attachText}`);
      if (opened < 1) problems.push("server opened no session on attach");
      if (sessions.size !== 0) problems.push(`after attach live=${sessions.size} opened=${opened}`);

      const file = writeDoc(temp(), spec);
      await doctor(file);
      if (sessions.size !== 0) problems.push(`after doctor live=${sessions.size} opened=${opened}`);

      const before = sessions.size;
      const openedBefore = opened;
      for (let i = 0; i < 3; i += 1) await probeHttpDownstream(spec);
      if (sessions.size !== before) problems.push(`repeat live=${sessions.size} was ${before}`);
      if (opened !== openedBefore + 3) problems.push(`repeat opened ${opened - openedBefore}, want 3`);
      if (deletes.length !== opened) problems.push(`deletes ${deletes.length} opened ${opened}`);
      if (deletes.some((raw) => raw.includes(SECRET))) problems.push("delete carried the credential");
      assert.deepEqual(problems, []);
    } finally {
      for (const live of sessions.values()) {
        await live.transport.close().catch(() => undefined);
        await live.server.close().catch(() => undefined);
      }
      sessions.clear();
    }
  });

  caseIt("rejects an acknowledgement that is not exactly acknowledged, including on stdio", () => {
    assert.throws(
      () => parseDownstreamJson(JSON.stringify({ prefix: "kb", url: "http://127.0.0.1/mcp", unauthenticated: "yes" })),
      /downstream-unauthenticated-invalid:kb/,
    );
    assert.throws(
      () =>
        parseDownstreamJson(
          JSON.stringify({ prefix: "kb", command: "node", trust: "same-user", unauthenticated: "acknowledged" }),
        ),
      /downstream-unauthenticated-invalid:kb/,
    );
  });
});
