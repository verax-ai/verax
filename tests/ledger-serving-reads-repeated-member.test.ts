/**
 * A ledger that is already open stops a full read when a line repeats a
 * member name. The answer is that line's name. A clean file still parses.
 */
import { strict as assert } from "node:assert";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
  cpSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { request } from "node:http";

import { runApprove } from "../packages/body/src/approve-cli.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { listen } from "../packages/body/src/server.ts";
import { DOOR_HOST, DOOR_ORIGIN, openBody } from "./operator-door-fixture.ts";
import { mintSoftwarePasskey, assertWithSoftwarePasskey } from "./software-passkey.ts";
import { approvePending, signedApprovalDispatch, type ApprovalRow } from "../packages/proxy/src/approvals.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { ledgerLineVerdict } from "../packages/proxy/src/ledger-lines.ts";
import {
  FileLedger,
  LedgerRepeatedMemberError,
  MemoryLedger,
  hasPrimaryEffect,
  lookupDecisionByRef,
  lookupByRequest,
} from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { Ledger, Principal } from "../packages/proxy/src/types.ts";
import { FileLedger as DistFileLedger } from "@verax-ai/proxy";
import { ledgerFs as distLedgerFs } from "../packages/proxy/dist/ledger.js";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "../packages/proxy/tests/helpers.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { giveKeys } from "./ledger-keys.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");
const policy = loadPolicy(readFileSync(policyFile, "utf8"));
const validFull = join(root, "test-vectors", "v1", "valid-full", "ledger");

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];

const readPrincipal: Principal = { brain: "brain-1", scopes: new Set(["verax:read"]) };
const memoryPrincipal: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const sessionPrincipal: Principal = {
  brain: "brain-1",
  scopes: new Set(["verax:memory"]),
  iss: "http://issuer.test",
  jti: "sess-1",
};

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3b1-${label}-`));
}

function copyLedger(label: string): string {
  const dir = tempDir(label);
  cpSync(validFull, dir, { recursive: true });
  return dir;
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

function nameOf(rel: string, line: number): string {
  return `ledger-line-repeated-member:${rel}:${line}`;
}

function usedLines(file: string): string[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line !== "" && ledgerLineVerdict(line) === "use");
}

function usedCount(dir: string): { decisions: number; effects: number } {
  return {
    decisions: usedLines(join(dir, "decisions.jsonl")).length,
    effects: usedLines(join(dir, "effects.jsonl")).length,
  };
}

type Snap = Map<string, Buffer>;

function snapshot(dir: string): Snap {
  const out: Snap = new Map();
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      const path = join(current, name);
      const rel = relative(dir, path).replaceAll("\\", "/");
      if (statSync(path).isDirectory()) walk(path);
      else out.set(rel, readFileSync(path));
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}

function changedNames(before: Snap, after: Snap): string[] {
  const names = new Set([...before.keys(), ...after.keys()]);
  const changed: string[] = [];
  for (const name of names) {
    const left = before.get(name);
    const right = after.get(name);
    if (!left || !right || !left.equals(right)) changed.push(name);
  }
  return changed.sort();
}

function manifestText(): string {
  return `${JSON.stringify({
    version: 1,
    countedAtMs: [],
    pieces: [
      {
        id: "a",
        decisions: "pieces/a/decisions.jsonl",
        effects: "pieces/a/effects.jsonl",
        inputs: "pieces/a/inputs.jsonl",
        n: 0,
        effectN: 0,
        firstMs: null,
        lastMs: null,
        lastHash: null,
        closed: true,
      },
      {
        id: "b",
        decisions: "pieces/b/decisions.jsonl",
        effects: "pieces/b/effects.jsonl",
        inputs: "pieces/b/inputs.jsonl",
        n: 0,
        effectN: 0,
        firstMs: null,
        lastMs: null,
        lastHash: null,
        closed: false,
      },
    ],
  })}\n`;
}

function pieceDir(): string {
  const dir = tempDir("piece");
  for (const id of ["a", "b"]) {
    mkdirSync(join(dir, "pieces", id), { recursive: true });
    for (const name of ["decisions.jsonl", "effects.jsonl", "inputs.jsonl"]) {
      writeFileSync(join(dir, "pieces", id, name), "");
    }
  }
  writeFileSync(join(dir, "ledger-manifest.json"), manifestText());
  return dir;
}

function holdPolicy(ttl: number, labels: boolean): ReturnType<typeof loadPolicy> {
  return loadPolicy(
    JSON.stringify({
      version: 1,
      default: "deny",
      approvalTtlMs: ttl,
      ...(labels ? { toolLabels: { "memory.put": ["reads-untrusted"] } } : {}),
      rules: [
        {
          id: "memory-put-approve",
          tool: "memory.put",
          requires: ["verax:memory"],
          mode: "approve",
          text: "Writes need operator approval.",
        },
      ],
    }),
  );
}

const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
};

function pendingRow(ref: string): ApprovalRow {
  return {
    ref,
    requestHash: "h",
    subject: "memory.put",
    args: {},
    ruleId: null,
    ruleText: null,
    inputsSummary: { count: 0, ids: [] },
    expiresAtMs: 99_999,
    status: "pending",
    brain: "brain-1",
  };
}

function isName(err: unknown, expected: string): boolean {
  return err instanceof LedgerRepeatedMemberError && err.message === expected;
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
  giveKeys(stateDir);
  await withHeartbeat(async () => {
    const audience = "http://127.0.0.1/verax-b3b1";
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

type DoorAnswer = { status: number; body: Record<string, unknown> };

function doorCall(
  port: number,
  method: string,
  path: string,
  opts: { token?: string; body?: unknown } = {},
): Promise<DoorAnswer> {
  const text = opts.body === undefined ? "" : JSON.stringify(opts.body);
  const origin = method === "POST" ? DOOR_ORIGIN : null;
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: {
          host: DOOR_HOST,
          ...(origin === null ? {} : { origin }),
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
          ...(text === "" ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk as Buffer));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          let body: Record<string, unknown> = {};
          try {
            body = raw === "" ? {} : (JSON.parse(raw) as Record<string, unknown>);
          } catch {
            body = { raw };
          }
          resolve({ status: res.statusCode ?? 0, body });
        });
      },
    );
    req.once("error", reject);
    req.end(text);
  });
}

describe("a serving ledger read stops on a repeated member", { concurrency: 1 }, () => {
  it("stops decisions and effects, including a closed piece, and leaves a clean file and a memory ledger", async () => {
    const cleanDir = copyLedger("clean");
    const clean = new FileLedger(cleanDir);
    try {
      const decisions = await clean.decisions();
      const effects = await clean.effects();
      assert.equal(decisions.length, usedLines(join(cleanDir, "decisions.jsonl")).length);
      assert.equal(effects.length, usedLines(join(cleanDir, "effects.jsonl")).length);
      assert.equal(decisions.at(-1)?.claims.ref, JSON.parse(usedLines(join(cleanDir, "decisions.jsonl")).at(-1)!).claims.ref);
    } finally {
      clean.close();
    }

    const memory = new MemoryLedger();
    assert.deepEqual(await memory.decisions(), []);
    assert.deepEqual(await memory.effects(), []);

    const failures: string[] = [];
    for (const kind of KINDS) {
      for (const which of ["decisions.jsonl", "effects.jsonl"] as const) {
        const dir = copyLedger(`${kind}-${which}`);
        const ledger = new FileLedger(dir);
        try {
          const line = appendPoison(join(dir, which), kind);
          const expected = nameOf(which, line);
          const read = which === "decisions.jsonl" ? ledger.decisions() : ledger.effects();
          await read.then(
            () => failures.push(`${kind} ${which}: returned a value`),
            (err: unknown) => {
              if (!isName(err, expected)) failures.push(`${kind} ${which}: ${err instanceof Error ? err.message : String(err)}`);
            },
          );
        } catch (err) {
          failures.push(`${kind} ${which}: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
          ledger.close();
        }
      }
    }
    assert.deepEqual(failures, [], failures.join("\n"));

    const pieces = pieceDir();
    const opened = new FileLedger(pieces);
    try {
      const decisionLine = appendPoison(join(pieces, "pieces", "a", "decisions.jsonl"), "plain");
      const effectLine = appendPoison(join(pieces, "pieces", "b", "effects.jsonl"), "nested");
      await assert.rejects(
        () => opened.decisions(),
        (err: unknown) => isName(err, nameOf("pieces/a/decisions.jsonl", decisionLine)),
      );
      await assert.rejects(
        () => opened.effects(),
        (err: unknown) => isName(err, nameOf("pieces/b/effects.jsonl", effectLine)),
      );
    } finally {
      opened.close();
    }

    const extractDir = copyLedger("extract");
    const extract = new FileLedger(extractDir);
    try {
      appendPoison(join(extractDir, "effects.jsonl"), "escaped");
      const before = snapshot(extractDir);
      await assert.rejects(
        () => extract.exportExtract({ startMs: 0, endMs: 1 }, EFFECT_SIGNER),
        (err: unknown) => err instanceof LedgerRepeatedMemberError && err.message.startsWith("ledger-line-repeated-member:effects.jsonl:"),
      );
      assert.deepEqual(changedNames(before, snapshot(extractDir)), []);
    } finally {
      extract.close();
    }
  });

  it("full-read fallbacks throw the name and do not append", async () => {
    const thrown = new LedgerRepeatedMemberError("ledger-line-repeated-member:decisions.jsonl:4");
    const bare = {
      decisions: async () => {
        throw thrown;
      },
      effects: async () => {
        throw new LedgerRepeatedMemberError("ledger-line-repeated-member:effects.jsonl:2");
      },
      signingProfile: () => ({ name: "classic", digest: () => "", identity: () => "", hashHex: 64 }),
      appendDecisionChained: async () => {
        throw new Error("signed");
      },
      appendEffect: async () => {
        throw new Error("signed");
      },
      lastDecisionHash: async () => null,
      exportExtract: async () => {
        throw new Error("signed");
      },
    } as unknown as Ledger;
    await assert.rejects(() => lookupDecisionByRef(bare, "d1"), (err: unknown) => isName(err, thrown.message));
    await assert.rejects(
      () => lookupByRequest(bare, "spend-reauth-required", "hash"),
      (err: unknown) => isName(err, thrown.message),
    );
    await assert.rejects(
      () => hasPrimaryEffect(bare, "d1"),
      (err: unknown) => err instanceof LedgerRepeatedMemberError && err.message === "ledger-line-repeated-member:effects.jsonl:2",
    );
    await assert.rejects(
      () => signedApprovalDispatch(bare, { append: async () => {}, get: async () => null }, "d1", { requestHash: "h" }),
      (err: unknown) => isName(err, thrown.message),
    );

    const indexed = {
      ...bare,
      lookupByRef: () => ({
        ref: "d1",
        requestHash: "h",
        decision: "defer" as const,
        reasonCode: "approval-required",
        subject: "memory.put",
        policyHash: "p",
        timestampMs: 1,
        inputsHash: "abc",
      }),
    } as unknown as Ledger;
    await assert.rejects(
      () =>
        approvePending({
          ledger: indexed,
          now: () => 1,
          nonce: () => "n",
          ref: "d1",
          approverId: "op",
          via: "cli",
          policyHash: "p",
          approvals: {
            append: async () => {},
            get: async () => pendingRow("d1"),
            listPending: async () => [],
            listAll: async () => [],
            updateStatus: async () => {},
          },
          inputsLog: { append: async () => {}, get: async () => null },
        }),
      (err: unknown) => isName(err, thrown.message),
    );
  });

  it("audit.explain stops before the decision when the decision file repeats a member", async () => {
    const dir = copyLedger("before");
    await withBody(dir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read" });
      const line = appendPoison(join(dir, "decisions.jsonl"), "plain");
      const expected = nameOf("decisions.jsonl", line);
      const before = snapshot(dir);
      const beforeUsed = usedCount(dir);
      const answer = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "audit.explain", arguments: { ref: "r1" } },
      });
      const changed = changedNames(before, snapshot(dir)).filter((name) => name !== "ledger.lock" && name !== "heartbeat.json");
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, expected);
      assert.deepEqual(usedCount(dir), beforeUsed);
      assert.deepEqual(changed, []);
    });
  });

  it("memory.get still records when the decision file repeats a member", async () => {
    const dir = copyLedger("continue");
    await withBody(dir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read verax:memory" });
      appendPoison(join(dir, "decisions.jsonl"), "plain");
      const before = usedCount(dir);
      const answer = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.get", arguments: { id: "missing" } },
      });
      assert.equal(answer.status, 200, answer.text);
      assert.equal(answer.json?.error, undefined);
      assert.equal(usedCount(dir).decisions, before.decisions + 1);
    });
  });

  it("audit.explain keeps the signed decision and signs the error as the ordinary effect", async () => {
    const dir = copyLedger("inside");
    const cleanDir = copyLedger("inside-clean");
    let cleanNames: string[] = [];
    await withBody(cleanDir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read" });
      const before = snapshot(cleanDir);
      const answer = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "audit.explain", arguments: { ref: "" } },
      });
      assert.equal(answer.status, 200, answer.text);
      assert.equal(toolIsError(answer.json), true);
      cleanNames = changedNames(before, snapshot(cleanDir)).filter((name) => name !== "ledger.lock");
    });
    await withBody(dir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read" });
      const line = appendPoison(join(dir, "effects.jsonl"), "escaped");
      const expected = nameOf("effects.jsonl", line);
      const before = snapshot(dir);
      const beforeUsed = usedCount(dir);
      const answer = await postJson(port, "/mcp", token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "audit.explain", arguments: { ref: "r1" } },
      });
      assert.equal(answer.status, 200, answer.text);
      assert.equal(toolIsError(answer.json), true);
      const parsed = JSON.parse(toolText(answer.json)) as { error?: string; finding?: unknown };
      assert.equal(parsed.error, expected);
      assert.equal(parsed.finding, undefined);
      assert.equal(usedCount(dir).decisions, beforeUsed.decisions + 1);
      assert.equal(usedCount(dir).effects, beforeUsed.effects + 1);
      const effect = JSON.parse(usedLines(join(dir, "effects.jsonl")).at(-1)!) as {
        row: { effectClass: string };
        receipt?: unknown;
        attestation?: unknown;
        resultHash?: string;
      };
      assert.equal(effect.row.effectClass, "audit.explain");
      assert.ok(effect.receipt);
      assert.ok(effect.attestation);
      const hashed = {
        content: [{ type: "text", text: JSON.stringify({ error: expected }) }],
        isError: true,
      };
      assert.equal(effect.resultHash, sha256Canonical(hashed));
      const names = changedNames(before, snapshot(dir)).filter((name) => name !== "ledger.lock");
      assert.deepEqual(names, cleanNames);
    });
  });

  it("a completed call stops on the effect read and signs nothing more", async () => {
    const dir = tempDir("replay");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 1_000,
        nonce: queuedNonce(["g1", "g2"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const first = await proxy.call({ name: "memory.get", arguments: { id: "a" } }, readPrincipal);
      assert.equal(first.isError, false);
      const before = usedCount(dir);
      const line = appendPoison(join(dir, "effects.jsonl"), "plain");
      await assert.rejects(
        () => proxy.call({ name: "memory.get", arguments: { id: "a", _ref: "g1" } }, readPrincipal),
        (err: unknown) => isName(err, nameOf("effects.jsonl", line)),
      );
      assert.deepEqual(usedCount(dir), before);
    } finally {
      ledger.close();
    }
  });

  it("an approved retry signs that it was taken up and its effect, then the decision read stops and signs nothing more", async () => {
    const dir = tempDir("after");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let now = 1_000;
    try {
      const proxy = createProxy({
        policy: holdPolicy(86_400_000, true),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => now,
        nonce: queuedNonce(["hold-1", "unused"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, sessionPrincipal);
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const approved = await approvePending({
        ledger,
        now: () => now,
        nonce: () => "allow-1",
        ref: "hold-1",
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const before = usedCount(dir);
      const line = appendPoison(join(dir, "decisions.jsonl"), "nested");
      const orig = ledger.decisions.bind(ledger);
      let atThrow: { decisions: number; effects: number } | null = null;
      ledger.decisions = async () => {
        try {
          return await orig();
        } catch (err) {
          atThrow = usedCount(dir);
          throw err;
        }
      };
      await assert.rejects(
        () => proxy.call({ name: putCall.name, arguments: { ...putCall.arguments, _ref: "hold-1" } }, sessionPrincipal),
        (err: unknown) => isName(err, nameOf("decisions.jsonl", line)),
      );
      assert.equal(usedCount(dir).decisions, before.decisions + 1);
      assert.equal(usedCount(dir).effects, before.effects + 1);
      assert.deepEqual(atThrow, usedCount(dir));
      const effect = JSON.parse(usedLines(join(dir, "effects.jsonl")).at(-1)!) as {
        row: { ref: string; effectClass: string };
        receipt?: unknown;
        attestation?: unknown;
      };
      assert.equal(effect.row.ref, "allow-1");
      assert.equal(effect.row.effectClass, "memory.put");
      assert.ok(effect.receipt);
      assert.ok(effect.attestation);
    } finally {
      ledger.close();
    }
  });

  it("a hold marked expired stops before a second expired decision is signed", async () => {
    const dir = tempDir("expired");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let now = 1_000;
    try {
      const proxy = createProxy({
        policy: holdPolicy(1_000, false),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => now,
        nonce: queuedNonce(["hold-1", "should-not-sign"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, memoryPrincipal);
      await proxy.approvals.updateStatus("hold-1", "expired");
      now = 5_000;
      const before = usedCount(dir);
      const line = appendPoison(join(dir, "decisions.jsonl"), "plain");
      await assert.rejects(
        () => proxy.call({ name: putCall.name, arguments: { ...putCall.arguments, _ref: "hold-1" } }, memoryPrincipal),
        (err: unknown) => isName(err, nameOf("decisions.jsonl", line)),
      );
      assert.deepEqual(usedCount(dir), before);
    } finally {
      ledger.close();
    }
  });

  it("a hold with no ambiguousHold index reads the decision file and signs nothing", async () => {
    const dir = tempDir("hold");
    const real = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const ledger = new Proxy(real, {
      get(target, prop, receiver) {
        if (prop === "ambiguousHold") return undefined;
        const value = Reflect.get(target, prop, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as FileLedger;
    let now = 1_000;
    try {
      const proxy = createProxy({
        policy: holdPolicy(86_400_000, false),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => now,
        nonce: queuedNonce(["hold-1", "should-not-sign"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, memoryPrincipal);
      const defer = (await real.decisions()).find((row) => row.claims.ref === "hold-1");
      assert.ok(defer);
      const approved = await approvePending({
        ledger: real,
        now: () => now,
        nonce: () => "allow-1",
        ref: "hold-1",
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const before = usedCount(dir);
      const line = appendPoison(join(dir, "decisions.jsonl"), "plain");
      await assert.rejects(
        () => proxy.call({ name: putCall.name, arguments: { ...putCall.arguments, _ref: "hold-1" } }, memoryPrincipal),
        (err: unknown) => isName(err, nameOf("decisions.jsonl", line)),
      );
      assert.deepEqual(usedCount(dir), before);
    } finally {
      real.close();
    }
  });

  it("contest and approve routes answer 409 with the name and sign nothing", async () => {
    const contestDir = copyLedger("contest");
    await withBody(contestDir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:read verax:audit" });
      const lines = usedLines(join(contestDir, "decisions.jsonl"));
      const ref = (JSON.parse(lines[0]!) as { claims: { ref: string } }).claims.ref;
      const ask = () =>
        postJson(port, `/api/contest/${encodeURIComponent(ref)}`, token, {}, "POST");
      const first = await ask();
      const second = await ask();
      const strip = (body: Record<string, unknown> | null): string => {
        const copy = { ...(body ?? {}) };
        delete copy.reAuditedAt;
        return JSON.stringify(copy);
      };
      assert.equal(first.status, 200, first.text);
      assert.equal(second.status, 200, second.text);
      assert.equal(strip(first.json), strip(second.json));
      const line = appendPoison(join(contestDir, "decisions.jsonl"), "plain");
      const before = snapshot(contestDir);
      const answer = await ask();
      const changed = changedNames(before, snapshot(contestDir)).filter(
        (name) => name !== "ledger.lock" && name !== "heartbeat.json",
      );
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, nameOf("decisions.jsonl", line));
      assert.deepEqual(changed, []);
    });

    const challengeDir = tempDir("challenge");
    await withBody(challengeDir, policyFile, async (port, issuer) => {
      const token = await issuer.sign({ scope: "verax:approve" });
      const clean = await postJson(port, "/api/approve/challenge?ref=missing", token, undefined, "GET");
      assert.equal(clean.status, 404, clean.text);
      assert.equal(clean.json?.error, "unknown-ref");
      const line = appendPoison(join(challengeDir, "decisions.jsonl"), "escaped");
      const before = usedCount(challengeDir);
      const answer = await postJson(port, "/api/approve/challenge?ref=missing", token, undefined, "GET");
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, nameOf("decisions.jsonl", line));
      assert.deepEqual(usedCount(challengeDir), before);
    });
  });

  it("POST /api/approve approves a clean hold and stops before the allow when a line repeats", async () => {
    const approveFile = join(tempDir("policy"), "approve.json");
    writeFileSync(
      approveFile,
      JSON.stringify({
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
        ],
      }),
    );
    const cleanDir = tempDir("approve-clean");
    await withBody(cleanDir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = JSON.parse(usedLines(join(cleanDir, "approvals.jsonl")).at(-1)!) as {
        ref: string;
        requestHash: string;
      };
      const before = usedCount(cleanDir);
      const approved = await postJson(
        port,
        "/api/approve",
        await issuer.sign({ scope: "verax:approve" }),
        { ref: row.ref, requestHash: row.requestHash },
      );
      assert.equal(approved.status, 200, approved.text);
      assert.equal(typeof approved.json?.allowRef, "string");
      assert.equal(usedCount(cleanDir).decisions, before.decisions + 1);
    });

    const poisonDir = tempDir("approve-poison");
    await withBody(poisonDir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = JSON.parse(usedLines(join(poisonDir, "approvals.jsonl")).at(-1)!) as {
        ref: string;
        requestHash: string;
      };
      const line = appendPoison(join(poisonDir, "decisions.jsonl"), "nested");
      const before = usedCount(poisonDir);
      const answer = await postJson(
        port,
        "/api/approve",
        await issuer.sign({ scope: "verax:approve" }),
        { ref: row.ref, requestHash: row.requestHash },
      );
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, nameOf("decisions.jsonl", line));
      assert.deepEqual(usedCount(poisonDir), before);
    });
  });

  it("/healthz keeps cached counts and the fallback names the line", async () => {
    const dir = tempDir("health");
    await withBody(dir, policyFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:read verax:memory" });
      const put = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "memory.put",
          arguments: {
            id: "a",
            body: { t: 1 },
            source: { uri: "file://t", retrievedAtMs: 1 },
            validUntilMs: Date.now() + 60_000,
          },
        },
      });
      assert.equal(put.status, 200, put.text);
      const audit = await issuer.sign({ scope: "verax:read verax:audit" });
      const cached = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { authorization: `Bearer ${audit}` },
      });
      assert.equal(cached.status, 200);
      const cachedBody = (await cached.json()) as { ok?: boolean; decisions?: number; ledgerUnreadable?: string };
      assert.equal(cachedBody.ok, true);
      assert.equal(cachedBody.decisions, usedLines(join(dir, "decisions.jsonl")).length);
      assert.equal(cachedBody.ledgerUnreadable, undefined);

      const line = appendPoison(join(dir, "decisions.jsonl"), "plain");
      const expected = nameOf("decisions.jsonl", line);
      const still = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { authorization: `Bearer ${audit}` },
      });
      assert.equal(still.status, 200);
      const stillBody = (await still.json()) as { ok?: boolean; decisions?: number; ledgerUnreadable?: string };
      assert.equal(stillBody.ok, true);
      assert.equal(stillBody.decisions, cachedBody.decisions);
      assert.equal(stillBody.ledgerUnreadable, undefined);

      const proto = DistFileLedger.prototype as unknown as { counts: () => unknown };
      const orig = proto.counts;
      proto.counts = () => null;
      try {
        const fallback = await fetch(`http://127.0.0.1:${port}/healthz`, {
          headers: { authorization: `Bearer ${audit}` },
        });
        assert.equal(fallback.status, 503);
        const body = (await fallback.json()) as {
          ok?: boolean;
          ledgerUnreadable?: string;
          decisions?: number;
          effects?: number;
        };
        assert.equal(body.ok, false);
        assert.equal(body.ledgerUnreadable, expected);
        assert.equal(body.decisions, undefined);
        assert.equal(body.effects, undefined);
      } finally {
        proto.counts = orig;
      }
    });

    const fresh = tempDir("health-fresh");
    await withBody(fresh, policyFile, async (port, issuer) => {
      const audit = await issuer.sign({ scope: "verax:read verax:audit" });
      const proto = DistFileLedger.prototype as unknown as { counts: () => unknown };
      const orig = proto.counts;
      proto.counts = () => null;
      try {
        const res = await fetch(`http://127.0.0.1:${port}/healthz`, {
          headers: { authorization: `Bearer ${audit}` },
        });
        assert.equal(res.status, 200);
        const body = (await res.json()) as {
          ok?: boolean;
          decisions?: number;
          effects?: number;
          lastDecisionMs?: number | null;
          activeDecisions?: number;
          ledgerUnreadable?: string;
        };
        assert.equal(body.ok, true);
        assert.equal(body.decisions, 0);
        assert.equal(body.effects, 0);
        assert.equal(body.lastDecisionMs, null);
        assert.equal(body.activeDecisions, undefined);
        assert.equal(body.ledgerUnreadable, undefined);
      } finally {
        proto.counts = orig;
      }
    });
  });

  it("/healthz is 503 once a line that did not reach the disk could not be taken out again", async () => {
    const dir = tempDir("health-unsettled");
    await withBody(dir, policyFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:read verax:memory verax:audit" });
      const call = (id: number) =>
        postJson(port, "/mcp", brain, { jsonrpc: "2.0", id, method: "tools/call", params: { name: "memory.get", arguments: { id: "none" } } });
      const health = async () => {
        const res = await fetch(`http://127.0.0.1:${port}/healthz`, { headers: { authorization: `Bearer ${brain}` } });
        const { ok, decisions, ledgerUnsettled, ledgerUnreadable } = (await res.json()) as Record<string, unknown>;
        return [res.status, ok, decisions, ledgerUnsettled, ledgerUnreadable];
      };
      assert.equal((await call(1)).status, 200);
      const [, , decisions] = await health();
      assert.deepEqual(await health(), [200, true, decisions, undefined, undefined]);

      const real = distLedgerFs.open;
      distLedgerFs.open = (async (path: string, flags: string) => {
        if (!String(path).endsWith("decisions.jsonl")) return real(path, flags);
        if (flags === "r+") throw Object.assign(new Error("busy"), { code: "EBUSY" });
        const fh = await real(path, flags);
        if (flags === "a") fh.sync = () => Promise.reject(new Error("input/output error"));
        return fh;
      }) as typeof real;
      const failed = await call(2);
      distLedgerFs.open = real;
      assert.ok(failed.status !== 200 || failed.json?.error !== undefined || toolIsError(failed.json), failed.text);
      assert.deepEqual(await health(), [503, false, decisions, true, undefined]);
      const refused = await call(3);
      assert.ok(refused.status !== 200 || refused.json?.error !== undefined || toolIsError(refused.json), refused.text);
      assert.deepEqual(await health(), [503, false, decisions, true, undefined]);
    });
  });

  it("verax explain leaves the line out and counts it", async () => {
    const dir = copyLedger("explain");
    const lines = usedLines(join(dir, "decisions.jsonl"));
    const ref = (JSON.parse(lines[0]!) as { claims: { ref: string } }).claims.ref;
    const out: string[] = [];
    const err: string[] = [];
    const sink = (buf: string[]) => ({ write: (s: string) => void buf.push(s) });
    const cleanCode = await runExplain([dir, ref], sink(out), sink(err));
    const cleanText = out.join("");
    assert.equal(cleanCode, 0, `${cleanText}\n${err.join("")}`);
    assert.equal(cleanText.includes("ledger-line-repeated-member:"), false);
    const decisionLine = cleanText.split("\n").find((row) => row.startsWith("decision:"));
    const reasonLine = cleanText.split("\n").find((row) => row.startsWith("reason:"));

    const decisionPoison = appendPoison(join(dir, "decisions.jsonl"), "plain");
    const poisonedOut: string[] = [];
    const poisonedErr: string[] = [];
    const poisonedCode = await runExplain([dir, ref], sink(poisonedOut), sink(poisonedErr));
    const poisonedText = `${poisonedOut.join("")}${poisonedErr.join("")}`;
    assert.equal(poisonedCode, 1, poisonedText);
    assert.equal(poisonedText.includes("ledger-line-repeated-member:"), false);
    assert.match(poisonedText, new RegExp(`unread-lines: ${1}`));
    assert.equal(
      poisonedOut.join("").split("\n").find((row) => row.startsWith("decision:")),
      decisionLine,
    );
    assert.equal(
      poisonedOut.join("").split("\n").find((row) => row.startsWith("reason:")),
      reasonLine,
    );
    assert.equal(decisionPoison > 0, true);

    const effectDir = copyLedger("explain-effect");
    const effectRef = (JSON.parse(usedLines(join(effectDir, "decisions.jsonl"))[0]!) as { claims: { ref: string } }).claims.ref;
    const effectClean: string[] = [];
    assert.equal(await runExplain([effectDir, effectRef], sink(effectClean), sink([])), 0);
    appendPoison(join(effectDir, "effects.jsonl"), "nested");
    const effectOut: string[] = [];
    const effectErr: string[] = [];
    const effectCode = await runExplain([effectDir, effectRef], sink(effectOut), sink(effectErr));
    const effectText = `${effectOut.join("")}${effectErr.join("")}`;
    assert.equal(effectCode, 1, effectText);
    assert.equal(effectText.includes("ledger-line-repeated-member:"), false);
    assert.match(effectText, /unread-lines: 1/);
    assert.equal(
      effectOut.join("").split("\n").find((row) => row.startsWith("decision:")),
      effectClean.join("").split("\n").find((row) => row.startsWith("decision:")),
    );
  });

  it("verax approve exits 1 and prints the name", async () => {
    const cleanDir = tempDir("cli-clean");
    const signers = loadOrCreateSigners(cleanDir);
    const ledger = new FileLedger(cleanDir, { recordSigner: signers.recordSigner });
    try {
      const proxy = createProxy({
        policy: holdPolicy(86_400_000, false),
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.now(),
        nonce: () => "d-cli",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(putCall, memoryPrincipal);
    } finally {
      ledger.close();
    }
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

    const dir = pieceDir();
    writeFileSync(
      join(dir, "approvals.jsonl"),
      `${JSON.stringify({ ...pendingRow("d1"), ref: "d1" })}\n`,
    );
    const probe = new FileLedger(dir);
    probe.close();
    giveKeys(dir);
    const line = appendPoison(join(dir, "pieces", "a", "decisions.jsonl"), "plain");
    const expected = nameOf("pieces/a/decisions.jsonl", line);
    let out = "";
    let err = "";
    const code = await runApprove(
      ["approve", "--from-script", dir, "d1"],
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
    assert.match(err, new RegExp(`approve-failed:${expected.replaceAll("/", "\\/")}`));
    assert.equal(readFileSync(join(dir, "pieces", "b", "decisions.jsonl"), "utf8"), "");
  });

  it("the operator door answers 409 with the name", async () => {
    const passkey = mintSoftwarePasskey();
    const body = await openBody(passkey, true);
    try {
      const options = await doorCall(body.doorPort, "POST", "/api/signin/options");
      assert.equal(options.status, 200, JSON.stringify(options.body));
      const assertion = assertWithSoftwarePasskey(passkey, {
        challenge: options.body.challenge as string,
        rpID: "localhost",
        origin: DOOR_ORIGIN,
      });
      const signed = await doorCall(body.doorPort, "POST", "/api/signin", { body: { assertion } });
      assert.equal(signed.status, 200, JSON.stringify(signed.body));
      const token = signed.body.token as string;
      const clean = await doorCall(body.doorPort, "GET", "/api/approve/challenge?ref=missing", { token });
      assert.equal(clean.status, 404, JSON.stringify(clean.body));
      assert.equal(clean.body.error, "unknown-ref");
      const line = appendPoison(join(body.stateDir, "decisions.jsonl"), "plain");
      const answer = await doorCall(body.doorPort, "GET", "/api/approve/challenge?ref=missing", { token });
      assert.equal(answer.status, 409, JSON.stringify(answer.body));
      assert.equal(answer.body.error, nameOf("decisions.jsonl", line));
    } finally {
      await body.close();
    }
  });
});
