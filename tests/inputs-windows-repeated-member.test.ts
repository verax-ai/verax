/**
 * The inputs log stops at a JSON line that repeats a member name. Window
 * readers leave that line out and count it. Callers answer by what they do
 * with the stop. Clean files keep today's answers.
 */
import { strict as assert } from "node:assert";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import { agentsWindow } from "../packages/body/src/agents.ts";
import { runApprove } from "../packages/body/src/approve-cli.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { listen } from "../packages/body/src/server.ts";
import { enqueueApprovalCommand } from "../packages/proxy/src/approvals.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { CheckedInputsLog, FileInputsLog, inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, LedgerRepeatedMemberError, ledgerFs } from "../packages/proxy/src/ledger.ts";
import { LEGACY_PIECE_ID } from "../packages/proxy/src/ledger-manifest.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { DecisionInputs, LedgerEffect } from "../packages/proxy/src/types.ts";
import { ledgerFs as distLedgerFs } from "../packages/proxy/dist/ledger.js";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "../packages/proxy/tests/helpers.ts";
import { startDevIssuer } from "./issuer-helper.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

const APPROVE_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
    {
      id: "memory-get",
      tool: "memory.get",
      requires: ["verax:read"],
      text: "Reading memory needs the read scope.",
    },
    {
      id: "audit-explain",
      tool: "audit.explain",
      requires: ["verax:read"],
      text: "Reading an explanation needs the read scope.",
    },
  ],
} as const;

const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
};

const memoryPrincipal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const readPrincipal = { brain: "brain-1", scopes: new Set(["verax:read"]) };

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];

const BASE_MS = 1_700_000_000_000;
const WINDOW_SLACK_MS = 60_000;

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3b1c-${label}-`));
}

function poisonOf(kind: Kind): string {
  if (kind === "plain") return `{"ref":"a","ref":"b"}`;
  if (kind === "escaped") return `{"ref":"a","\\u0072ef":"b"}`;
  return `{"wrap":{"ref":"a","ref":"b"}}`;
}

function nextLine(text: string): number {
  if (text === "") return 1;
  const parts = text.split("\n");
  return text.endsWith("\n") ? parts.length : parts.length + 1;
}

function appendPoison(file: string, kind: Kind): number {
  const prev = existsSync(file) ? readFileSync(file, "utf8") : "";
  const line = nextLine(prev);
  appendFileSync(file, `${poisonOf(kind)}\n`);
  return line;
}

function inputsName(rel: string, line: number): string {
  return `inputs-line-repeated-member:${rel}:${line}`;
}

function isNamedStop(err: unknown, expected: string): boolean {
  return err instanceof LedgerRepeatedMemberError && err.message === expected;
}

function writeApprovePolicy(dir: string): string {
  const file = join(dir, "approve.json");
  writeFileSync(file, `${JSON.stringify(APPROVE_POLICY)}\n`);
  return file;
}

function sampleInputs(ref: string): DecisionInputs {
  return {
    principal: { brain: "brain-1", scopes: ["verax:read"] },
    inputs: [{ id: ref, versionHash: "00".repeat(32), validFromMs: 0, validUntilMs: 9_000_000_000_000 }],
  };
}

function jsonl(path: string): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as unknown);
}

function lastDecision(dir: string): SignedDecisionRecord {
  const line = readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .split("\n")
    .filter((row) => row !== "")
    .at(-1);
  return JSON.parse(line!) as SignedDecisionRecord;
}

async function withHeartbeat<T>(fn: () => Promise<T>): Promise<T> {
  const saved = process.env.VERAX_HEARTBEAT_EVERY_MS;
  process.env.VERAX_HEARTBEAT_EVERY_MS = "600000";
  try {
    return await fn();
  } finally {
    if (saved === undefined) delete process.env.VERAX_HEARTBEAT_EVERY_MS;
    else process.env.VERAX_HEARTBEAT_EVERY_MS = saved;
  }
}

async function withBody(
  stateDir: string,
  file: string,
  fn: (port: number, issuer: Awaited<ReturnType<typeof startDevIssuer>>) => Promise<void>,
): Promise<void> {
  await withHeartbeat(async () => {
    const audience = "http://127.0.0.1/verax-b3b1c";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: file,
      tlsTerminated: false,
    });
    try {
      const port = (server.address() as { port: number }).port;
      await fn(port, issuer);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
      await issuer.close();
    }
  });
}

async function postJson(
  port: number,
  path: string,
  token: string,
  body: unknown,
  method = "POST",
): Promise<{ status: number; json: Record<string, unknown> | null; text: string }> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token}`,
    },
    ...(method === "GET" ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = text === "" ? null : (JSON.parse(text) as Record<string, unknown>);
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}

function toolText(json: Record<string, unknown> | null): string {
  const result = json?.result as { content?: { text?: string }[]; isError?: boolean } | undefined;
  return (result?.content ?? []).map((part) => part.text ?? "").join("");
}

function toolIsError(json: Record<string, unknown> | null): boolean {
  const result = json?.result as { isError?: boolean } | undefined;
  return result?.isError === true;
}

function record(i: number, prev: string | null): SignedDecisionRecord {
  return {
    claims: {
      decider: "verax-proxy",
      subject: "memory.get",
      requestHash: "00".repeat(32),
      policyHash: "00".repeat(32),
      inputsHash: sha256Canonical(sampleInputs(`r-${i}`)),
      decision: "allow",
      reasonCode: "allow",
      ref: `r-${i}`,
      effectClass: "memory.get",
      effectHash: "11".repeat(32),
      timestampMs: BASE_MS + i * 1000,
      nonce: `n-${i}`,
      prevRecordHash: prev,
    },
    publicKeyPem: "-----BEGIN PUBLIC KEY-----\nM\n-----END PUBLIC KEY-----\n",
    encoding: "cose",
    coseHex: i.toString(16).padStart(128, "0"),
  };
}

function insertLines(path: string, at: number, extra: readonly string[]): void {
  const lines = readFileSync(path, "utf8").split("\n");
  const kept = lines.at(-1) === "" ? lines.slice(0, -1) : lines;
  kept.splice(at, 0, ...extra);
  writeFileSync(path, `${kept.join("\n")}\n`);
}

function jsonlRows<T>(path: string): T[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as T);
}

function lineByteRange(path: string, lineText: string): { start: number; end: number } {
  const buf = readFileSync(path);
  const needle = Buffer.from(lineText, "utf8");
  const start = buf.indexOf(needle);
  assert.notEqual(start, -1, `missing line in ${path}`);
  let end = start + needle.length;
  if (buf[end] === 0x0a) end += 1;
  return { start, end };
}

function readsOverlap(
  reads: readonly { start: number; end: number }[],
  line: { start: number; end: number },
): boolean {
  return reads.some((read) => read.start < line.end && read.end > line.start);
}

function firstCompleteLineRange(path: string, mid: number): { start: number; end: number } {
  const buf = readFileSync(path);
  const size = buf.length;
  let start = 0;
  if (mid > 0) {
    if (buf[mid - 1] === 0x0a) {
      start = mid;
    } else {
      const nl = buf.indexOf(0x0a, mid);
      assert.notEqual(nl, -1, `no complete line after ${mid} in ${path}`);
      start = nl + 1;
    }
  }
  const nl = buf.indexOf(0x0a, start);
  return { start, end: nl === -1 ? size : nl + 1 };
}

function a998d3eDecisionsWindow(
  dir: string,
  fromMs: number,
  toMs: number,
  limit?: number,
): { rows: SignedDecisionRecord[]; more: boolean; piecesTouched: string[] } {
  const inWindow = jsonlRows<SignedDecisionRecord>(join(dir, "decisions.jsonl")).filter((row) => {
    const ts = row.claims.timestampMs;
    return ts >= fromMs && ts < toMs;
  });
  const max = limit === undefined ? inWindow.length : Math.max(0, Math.floor(limit));
  const more = inWindow.length > max;
  const rows = more ? inWindow.slice(inWindow.length - max) : inWindow;
  return { rows, more, piecesTouched: [LEGACY_PIECE_ID] };
}

function a998d3eEffectsWindow(dir: string, fromMs: number, toMs: number): LedgerEffect[] {
  return jsonlRows<LedgerEffect>(join(dir, "effects.jsonl")).filter((effect) => {
    const ts = effect.row.timestampMs;
    return ts >= fromMs && ts < toMs;
  });
}

async function holdPut(dir: string, ref: string): Promise<void> {
  const signers = loadOrCreateSigners(dir);
  const ledger = new FileLedger(dir);
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
      recordSigner: signers.recordSigner,
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => ref,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(putCall, memoryPrincipal);
  } finally {
    await ledger.close();
  }
}

describe("the inputs log and the window readers at a repeated member name", { concurrency: 1 }, () => {
  it("get, getMatching and readIndex stop; a clean file reads as today; CheckedInputsLog leaves the line out", async () => {
    const cleanDir = tempDir("inputs-clean");
    const clean = new FileInputsLog(cleanDir);
    const row = sampleInputs("r-clean");
    await clean.append("r-clean", row);
    const hash = sha256Canonical(row);
    assert.deepEqual(await clean.get("r-clean"), row);
    assert.deepEqual(await clean.getMatching("r-clean", hash), row);
    assert.deepEqual((await clean.readIndex()).get(`${hash}:r-clean`), row);

    for (const kind of KINDS) {
      const dir = tempDir(`inputs-${kind}`);
      const log = new FileInputsLog(dir);
      await log.append("r-1", sampleInputs("r-1"));
      const line = appendPoison(join(dir, "inputs.jsonl"), kind);
      const expected = inputsName("inputs.jsonl", line);
      await assert.rejects(() => log.get("r-1"), (err: unknown) => isNamedStop(err, expected));
      await assert.rejects(
        () => log.getMatching("r-1", sha256Canonical(sampleInputs("r-1"))),
        (err: unknown) => isNamedStop(err, expected),
      );
      await assert.rejects(() => log.readIndex(), (err: unknown) => isNamedStop(err, expected));

      const checked = new CheckedInputsLog(() => [join(dir, "inputs.jsonl")]);
      assert.deepEqual(await checked.get("r-1"), sampleInputs("r-1"));
      assert.equal(checked.unreadLines(), 1);
    }
  });

  it("audit.explain answers the name after the ownership checks and signs it as the ordinary effect", async () => {
    const dir = tempDir("tool");
    await withBody(dir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read verax:memory" });
      const wrote = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.get", arguments: { id: "missing" } },
      });
      assert.equal(wrote.status, 200, wrote.text);
      const ref = lastDecision(dir).claims.ref;
      assert.ok(typeof ref === "string");
      const clean = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "audit.explain", arguments: { ref } },
      });
      assert.equal(clean.status, 200, clean.text);
      assert.equal(toolIsError(clean.json), false);

      const orig = distLedgerFs.readFile;
      let line = 0;
      distLedgerFs.readFile = (async (path: Parameters<typeof orig>[0], enc?: Parameters<typeof orig>[1]) => {
        const name = String(path).replaceAll("\\", "/");
        if (line === 0 && name.endsWith("/inputs.jsonl")) {
          line = appendPoison(join(dir, "inputs.jsonl"), "escaped");
        }
        return orig(path, enc as "utf8");
      }) as typeof orig;
      try {
        const beforeEffects = jsonl(join(dir, "effects.jsonl")).length;
        const answer = await postJson(port, "/mcp", token, {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "audit.explain", arguments: { ref } },
        });
        const expected = inputsName("inputs.jsonl", line);
        assert.equal(answer.status, 200, answer.text);
        assert.equal(toolIsError(answer.json), true);
        const parsed = JSON.parse(toolText(answer.json)) as { error?: string; finding?: unknown };
        assert.equal(parsed.error, expected);
        assert.equal(parsed.finding, undefined);
        const effect = jsonl(join(dir, "effects.jsonl")).at(-1) as {
          row: { effectClass: string };
          receipt?: unknown;
          attestation?: unknown;
          resultHash?: string;
        };
        assert.equal(jsonl(join(dir, "effects.jsonl")).length, beforeEffects + 1);
        assert.equal(effect.row.effectClass, "audit.explain");
        assert.ok(effect.receipt);
        assert.ok(effect.attestation);
        const hashed = {
          content: [{ type: "text", text: JSON.stringify({ error: expected }) }],
          isError: true,
        };
        assert.equal(effect.resultHash, sha256Canonical(hashed));
      } finally {
        distLedgerFs.readFile = orig;
      }
    });
  });

  it("the tenant guard still answers tenant-mismatch for a line the ownership checks read", async () => {
    const dir = tempDir("tenant");
    await withBody(dir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read verax:memory" });
      const wrote = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.get", arguments: { id: "missing" } },
      });
      assert.equal(wrote.status, 200, wrote.text);
      const ref = lastDecision(dir).claims.ref;
      assert.ok(typeof ref === "string");
      appendPoison(join(dir, "inputs.jsonl"), "plain");
      const answer = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "audit.explain", arguments: { ref } },
      });
      assert.equal(answer.status, 200, answer.text);
      assert.equal(toolIsError(answer.json), true);
      assert.equal(toolText(answer.json), JSON.stringify({ error: "not-found" }));
      assert.equal(toolText(answer.json).includes("inputs-line-repeated-member:"), false);
      const deny = lastDecision(dir);
      assert.equal(deny.claims.decision, "deny");
      assert.equal(deny.claims.reasonCode, "tenant-mismatch");
      assert.equal(deny.claims.subject, "audit.explain");
      assert.equal(verifyDecisionRecord(deny, deny.publicKeyPem), true);
    });
  });

  it("POST /api/contest answers 409 with the name", async () => {
    const dir = tempDir("http");
    await withBody(dir, policyFile, async (port, issuer) => {
      const writer = await issuer.sign({ scope: "verax:read verax:memory" });
      const audit = await issuer.sign({ scope: "verax:audit" });
      const wrote = await postJson(port, "/mcp", writer, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.get", arguments: { id: "missing" } },
      });
      assert.equal(wrote.status, 200, wrote.text);
      const ref = lastDecision(dir).claims.ref;
      assert.ok(typeof ref === "string");
      const clean = await postJson(port, `/api/contest/${encodeURIComponent(ref)}`, audit, {});
      assert.equal(clean.status, 200, clean.text);

      const line = appendPoison(join(dir, "inputs.jsonl"), "nested");
      const answer = await postJson(port, `/api/contest/${encodeURIComponent(ref)}`, audit, {});
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, inputsName("inputs.jsonl", line));
    });
  });

  it("approve-cli exits 1 and prints the name", async () => {
    const cleanDir = tempDir("cli-clean");
    await holdPut(cleanDir, "d-cli");
    let cleanOut = "";
    let cleanErr = "";
    const cleanCode = await runApprove(
      ["approve", "--from-script", cleanDir, "d-cli"],
      (s) => {
        cleanErr += s;
      },
      (s) => {
        cleanOut += s;
      },
      undefined,
      { elevated: () => false },
    );
    assert.equal(cleanCode, 0, cleanErr);
    assert.match(cleanOut, /^approved:/);

    const dir = tempDir("cli-poison");
    await holdPut(dir, "d-poison");
    const orig = distLedgerFs.readFile;
    let line = 0;
    distLedgerFs.readFile = (async (path: Parameters<typeof orig>[0], enc?: Parameters<typeof orig>[1]) => {
      const name = String(path).replaceAll("\\", "/");
      if (line === 0 && name.endsWith("/inputs.jsonl")) {
        line = appendPoison(join(dir, "inputs.jsonl"), "plain");
      }
      return orig(path, enc as "utf8");
    }) as typeof orig;
    let out = "";
    let err = "";
    try {
      const code = await runApprove(
        ["approve", "--from-script", dir, "d-poison"],
        (s) => {
          err += s;
        },
        (s) => {
          out += s;
        },
        undefined,
        { elevated: () => false },
      );
      assert.equal(code, 1, `${out}\n${err}`);
      assert.match(err, new RegExp(inputsName("inputs.jsonl", line)));
      assert.equal(out, "");
    } finally {
      distLedgerFs.readFile = orig;
    }
  });

  it("verax explain leaves the inputs line out and counts it", async () => {
    const dir = tempDir("explain");
    await holdPut(dir, "d-explain");
    const cleanOut: string[] = [];
    const cleanCode = await runExplain([dir, "d-explain"], { write: (s) => cleanOut.push(s) }, { write: () => undefined });
    assert.equal(cleanCode, 0, cleanOut.join(""));
    assert.equal(cleanOut.join("").includes("unread-lines:"), false);

    appendPoison(join(dir, "inputs.jsonl"), "plain");
    const poisonedOut: string[] = [];
    const poisonedErr: string[] = [];
    const poisonedCode = await runExplain(
      [dir, "d-explain"],
      { write: (s) => poisonedOut.push(s) },
      { write: (s) => poisonedErr.push(s) },
    );
    const text = `${poisonedOut.join("")}${poisonedErr.join("")}`;
    assert.equal(poisonedCode, 1, text);
    assert.match(text, /unread-lines: 1/);
    assert.equal(text.includes("inputs-line-repeated-member:"), false);
    assert.equal(
      poisonedOut.join("").split("\n").find((row) => row.startsWith("decision:")),
      cleanOut.join("").split("\n").find((row) => row.startsWith("decision:")),
    );
  });

  it("/api/ledger and /api/agents leave window lines out and name the ledger count", async () => {
    const dir = tempDir("windows");
    await withBody(dir, policyFile, async (port, issuer) => {
      const writer = await issuer.sign({ scope: "verax:read verax:memory" });
      const audit = await issuer.sign({ scope: "verax:audit" });
      const wrote = await postJson(port, "/mcp", writer, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.get", arguments: { id: "missing" } },
      });
      assert.equal(wrote.status, 200, wrote.text);
      const cleanLedger = await postJson(port, "/api/ledger?from=0&to=9999999999999", audit, {}, "GET");
      assert.equal(cleanLedger.status, 200, cleanLedger.text);
      assert.equal(cleanLedger.json?.ledgerUnreadLines, undefined);
      const cleanAgents = await postJson(port, "/api/agents?from=0&to=9999999999999", audit, {}, "GET");
      assert.equal(cleanAgents.status, 200, cleanAgents.text);
      assert.equal(cleanAgents.json?.ledgerUnreadLines, undefined);
      const cleanDecisionCount = (cleanLedger.json?.decisions as unknown[]).length;
      const cleanEffectCount = (cleanLedger.json?.effects as unknown[]).length;
      const cleanApprovals = cleanLedger.json?.unreadLines;
      const cleanAgentApprovals = cleanAgents.json?.unreadLines;
      const cleanAgentRows = cleanAgents.json?.agents;

      appendPoison(join(dir, "decisions.jsonl"), "plain");
      appendPoison(join(dir, "effects.jsonl"), "escaped");
      const ledger = await postJson(port, "/api/ledger?from=0&to=9999999999999", audit, {}, "GET");
      assert.equal(ledger.status, 200, ledger.text);
      assert.equal(ledger.json?.ledgerUnreadLines, 2);
      assert.equal((ledger.json?.decisions as unknown[]).length, cleanDecisionCount);
      assert.equal((ledger.json?.effects as unknown[]).length, cleanEffectCount);
      assert.equal(ledger.json?.unreadLines, cleanApprovals);

      const agents = await postJson(port, "/api/agents?from=0&to=9999999999999", audit, {}, "GET");
      assert.equal(agents.status, 200, agents.text);
      assert.equal(agents.json?.ledgerUnreadLines, 1);
      assert.equal(agents.json?.unreadLines, cleanAgentApprovals);
      assert.deepEqual(agents.json?.agents, cleanAgentRows);
    });
  });

  it("clean files keep the a998d3e window answers; a repeated-member line is left out and counted apart", async () => {
    const n = 40;
    const dir = tempDir("window-shape");
    const ledger = new FileLedger(dir);
    const inputs = inputsLogFor(ledger);
    try {
      for (let i = 0; i < n; i += 1) {
        await inputs.append(`r-${i}`, sampleInputs(`r-${i}`));
        await ledger.appendDecisionChained((prev) => record(i, prev));
        await ledger.appendEffect(
          {
            ref: `r-${i}`,
            effectHash: "11".repeat(32),
            effectClass: "memory.get",
            timestampMs: BASE_MS + i * 1000,
          },
          "self",
        );
      }
      const from = BASE_MS + 5 * 1000;
      const to = BASE_MS + 25 * 1000;
      const expectedDecisions = a998d3eDecisionsWindow(dir, from, to);
      const expectedLimited = a998d3eDecisionsWindow(dir, from, to, 7);
      const expectedEffects = a998d3eEffectsWindow(dir, from, to);
      const decisions = await ledger.decisionsWindow(from, to);
      const limited = await ledger.decisionsWindow(from, to, 7);
      const effects = await ledger.effectsWindow(from, to);
      assert.equal(Array.isArray(effects), true);
      assert.equal(effects.length, expectedEffects.length);
      assert.deepEqual(effects, expectedEffects);
      assert.deepEqual(decisions, expectedDecisions);
      assert.deepEqual(limited, expectedLimited);
      assert.equal("unread" in decisions, false);
      assert.equal("unread" in limited, false);
      const countedDecisions = await ledger.decisionsWindowUnread(from, to);
      const countedEffects = await ledger.effectsWindowUnread(from, to);
      assert.equal(countedDecisions.unread, 0);
      assert.equal(countedEffects.unread, 0);
      assert.deepEqual(countedDecisions.rows, expectedDecisions.rows);
      assert.deepEqual(countedEffects.rows, expectedEffects);

      appendPoison(join(dir, "decisions.jsonl"), "plain");
      appendPoison(join(dir, "effects.jsonl"), "escaped");
      const afterTo = BASE_MS + n * 1000;
      const afterDecisions = await ledger.decisionsWindow(from, afterTo);
      const afterEffects = await ledger.effectsWindow(from, afterTo);
      const afterCountedDecisions = await ledger.decisionsWindowUnread(from, afterTo);
      const afterCountedEffects = await ledger.effectsWindowUnread(from, afterTo);
      assert.equal(Array.isArray(afterEffects), true);
      assert.equal("unread" in afterDecisions, false);
      assert.deepEqual(
        afterDecisions.rows.map((row) => row.claims.ref),
        Array.from({ length: n - 5 }, (_, k) => `r-${5 + k}`),
      );
      assert.equal(
        afterDecisions.rows.some((row) => row.claims.ref === "a" || row.claims.ref === "b"),
        false,
      );
      assert.equal(afterEffects.length, n - 5);
      assert.equal(
        afterEffects.some((effect) => effect.row.ref === "a" || effect.row.ref === "b"),
        false,
      );
      assert.equal(afterCountedDecisions.unread, 1);
      assert.equal(afterCountedEffects.unread, 1);
      assert.deepEqual(afterCountedDecisions.rows, afterDecisions.rows);
      assert.deepEqual(afterCountedEffects.rows, afterEffects);
    } finally {
      await ledger.close();
    }
  });

  it("the timestamp seek passes over a repeated-member line and the counts match the tail-only path", async () => {
    const n = 240;
    const seekDir = tempDir("seek");
    const tailDir = tempDir("tail");
    const build = async (dir: string): Promise<FileLedger> => {
      const ledger = new FileLedger(dir);
      const inputs = inputsLogFor(ledger);
      for (let i = 0; i < n; i += 1) {
        await inputs.append(`r-${i}`, sampleInputs(`r-${i}`));
        await ledger.appendDecisionChained((prev) => record(i, prev));
        await ledger.appendEffect(
          {
            ref: `r-${i}`,
            effectHash: "11".repeat(32),
            effectClass: "memory.get",
            timestampMs: BASE_MS + i * 1000,
          },
          "self",
        );
      }
      return ledger;
    };

    const seekLedger = await build(seekDir);
    const tailLedger = await build(tailDir);
    try {
      const poisonDecision = poisonOf("plain");
      const poisonEffect = poisonOf("escaped");
      const at = 121;
      insertLines(join(seekDir, "decisions.jsonl"), at, [poisonDecision]);
      insertLines(join(seekDir, "effects.jsonl"), at, [poisonEffect]);
      insertLines(join(tailDir, "decisions.jsonl"), at, [poisonDecision]);
      insertLines(join(tailDir, "effects.jsonl"), at, [poisonEffect]);

      const from = BASE_MS + 80 * 1000;
      const to = BASE_MS + 130 * 1000;
      const lastMs = BASE_MS + (n - 1) * 1000;
      assert.equal(to + WINDOW_SLACK_MS < lastMs, true);

      const decisionsPath = join(seekDir, "decisions.jsonl");
      const effectsPath = join(seekDir, "effects.jsonl");
      const decisionLine = lineByteRange(decisionsPath, poisonDecision);
      const effectLine = lineByteRange(effectsPath, poisonEffect);
      const measureCall = async <T>(
        path: string,
        run: () => Promise<T>,
      ): Promise<{ value: T; opens: number; seekReads: { start: number; end: number }[] }> => {
        const origOpen = ledgerFs.open.bind(ledgerFs);
        let opens = 0;
        const seekReads: { start: number; end: number }[] = [];
        ledgerFs.open = (async (opened: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
          const fh = await origOpen(opened, ...(rest as []));
          if (String(opened) === path) {
            opens += 1;
            if (opens === 1) {
              const origRead = fh.read.bind(fh);
              fh.read = (async (...args: unknown[]) => {
                const position = typeof args[3] === "number" ? args[3] : 0;
                const out = await (origRead as (...inner: unknown[]) => Promise<{ bytesRead: number }>)(...args);
                seekReads.push({ start: position, end: position + out.bytesRead });
                return out;
              }) as typeof fh.read;
            }
          }
          return fh;
        }) as typeof ledgerFs.open;
        try {
          return { value: await run(), opens, seekReads };
        } finally {
          ledgerFs.open = origOpen;
        }
      };
      const assertSeekReadLine = (
        path: string,
        line: { start: number; end: number },
        call: { opens: number; seekReads: { start: number; end: number }[] },
        label: string,
      ): void => {
        assert.equal(call.opens, 2, `${label} opens ${call.opens}`);
        const size = readFileSync(path).length;
        const mid = Math.floor(size / 2);
        const first = call.seekReads[0];
        assert.ok(first, `${label} seek read missing`);
        assert.equal(first.start, mid > 0 ? mid - 1 : 0, `${label} seek first read ${first.start}`);
        const processed = firstCompleteLineRange(path, first.start + (mid > 0 ? 1 : 0));
        assert.equal(
          processed.start,
          line.start,
          `${label} first line ${processed.start}-${processed.end} != ${line.start}-${line.end}`,
        );
        assert.equal(
          processed.end,
          line.end,
          `${label} first line ${processed.start}-${processed.end} != ${line.start}-${line.end}`,
        );
        assert.equal(
          readsOverlap(call.seekReads, processed),
          true,
          `${label} seek reads ${JSON.stringify(call.seekReads)} miss line ${processed.start}-${processed.end}`,
        );
      };
      const seekDecisionCall = await measureCall(decisionsPath, () => seekLedger.decisionsWindow(from, to));
      const seekEffectCall = await measureCall(effectsPath, () => seekLedger.effectsWindow(from, to));
      const seekCountedDecisionCall = await measureCall(decisionsPath, () =>
        seekLedger.decisionsWindowUnread(from, to),
      );
      const seekCountedEffectCall = await measureCall(effectsPath, () => seekLedger.effectsWindowUnread(from, to));
      const seekWindow = seekDecisionCall.value;
      const seekEffects = seekEffectCall.value;
      const seekCountedDecisions = seekCountedDecisionCall.value;
      const seekCountedEffects = seekCountedEffectCall.value;
      assertSeekReadLine(decisionsPath, decisionLine, seekDecisionCall, "decision window");
      assertSeekReadLine(effectsPath, effectLine, seekEffectCall, "effect window");
      assertSeekReadLine(decisionsPath, decisionLine, seekCountedDecisionCall, "counted decision window");
      assertSeekReadLine(effectsPath, effectLine, seekCountedEffectCall, "counted effect window");
      assert.equal(Array.isArray(seekEffects), true);
      assert.equal("unread" in seekWindow, false);
      assert.equal(seekCountedDecisions.unread, 1);
      assert.equal(seekCountedEffects.unread, 1);
      assert.equal(
        seekWindow.rows.some((row) => row.claims.ref === "a" || row.claims.ref === "b"),
        false,
      );

      const tailTo = lastMs;
      assert.equal(tailTo + WINDOW_SLACK_MS < lastMs, false);
      const tailWindow = await tailLedger.decisionsWindow(from, tailTo);
      const tailEffects = await tailLedger.effectsWindow(from, tailTo);
      const tailCountedDecisions = await tailLedger.decisionsWindowUnread(from, tailTo);
      const tailCountedEffects = await tailLedger.effectsWindowUnread(from, tailTo);
      assert.equal(tailCountedDecisions.unread, 1);
      assert.equal(tailCountedEffects.unread, 1);
      assert.equal(Array.isArray(tailEffects), true);

      const seekRefs = seekWindow.rows.map((row) => row.claims.ref);
      const tailRefsInSeekWindow = tailWindow.rows
        .filter((row) => row.claims.timestampMs < to)
        .map((row) => row.claims.ref);
      assert.deepEqual(seekRefs, tailRefsInSeekWindow);
    } finally {
      await seekLedger.close();
      await tailLedger.close();
    }
  });

  it("an inputs read error in the approval queue poisons the command and the queue goes on", async () => {
    const dir = tempDir("queue");
    const policy = loadPolicy(JSON.stringify(APPROVE_POLICY));
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: queuedNonce(["hold-a", "hold-b", "after-1", "after-2", "after-3"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call({ ...putCall, arguments: { ...putCall.arguments, _ref: "hold-a" } }, memoryPrincipal);
      await proxy.call({ ...putCall, arguments: { ...putCall.arguments, id: "n2", _ref: "hold-b" } }, memoryPrincipal);
      const line = appendPoison(join(dir, "inputs.jsonl"), "plain");
      enqueueApprovalCommand(dir, { ref: "hold-a", approverId: "op", atMs: Date.now(), via: "cli-script" });
      enqueueApprovalCommand(dir, { ref: "hold-b", approverId: "op", atMs: Date.now(), via: "cli-script" });
      const after = await proxy.call(
        { name: "memory.get", arguments: { id: "missing" } },
        readPrincipal,
      );
      assert.equal(after.isError, false);
      const poisonPath = join(dir, "approval-commands.poison.jsonl");
      assert.equal(existsSync(poisonPath), true);
      const poisoned = jsonl(poisonPath) as { line: string; error: string }[];
      assert.equal(poisoned.length, 2);
      assert.equal(poisoned[0]?.error, inputsName("inputs.jsonl", line));
      assert.equal(poisoned[1]?.error, inputsName("inputs.jsonl", line));
      assert.equal(poisoned[0]?.line.includes("hold-a"), true);
      assert.equal(poisoned[1]?.line.includes("hold-b"), true);
      const appliedPath = join(dir, "approval-commands.applied.jsonl");
      const applied = existsSync(appliedPath) ? jsonl(appliedPath) : [];
      assert.equal(
        applied.some((row) => (row as { ref?: string }).ref === "hold-a" || (row as { ref?: string }).ref === "hold-b"),
        false,
      );
    } finally {
      await ledger.close();
    }
  });

  it("agentsWindow reports the ledger window count beside the approval count", async () => {
    const dir = tempDir("agents-unit");
    writeFileSync(join(dir, "approvals.jsonl"), "");
    const answer = await agentsWindow({
      ledger: {
        decisionsWindowUnread: async () => ({ rows: [], more: false, piecesTouched: [], unread: 3 }),
      } as never,
      stateDir: dir,
      inventoryFile: null,
      fromMs: 0,
      toMs: 1,
    });
    assert.equal(answer.ledgerUnreadLines, 3);
    assert.equal(answer.unreadLines, undefined);
  });
});
