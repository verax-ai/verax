/**
 * Readers that leave out a ledger line with a repeated member name: a path
 * that signs or writes keeps its bytes, a reporting path counts the line,
 * and a large file is read without a deep call stack. The tenant deny is the
 * fail-closed gate; its test lives in ledger-readers-repeated-name.test.ts.
 */
import { strict as assert } from "node:assert";
import { request } from "node:http";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { approvalDispatchHash } from "../packages/proxy/src/approvals.ts";
import { anchorsPath, readAnchors } from "../packages/proxy/src/anchors.ts";
import { explain } from "../packages/proxy/src/explain.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { loadDecisionRefsFromDir, loadReconcileLedgerFromDir } from "../packages/proxy/src/reconcile.ts";
import { EFFECT_SIGNER, queuedNonce, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";
import { agentsWindow } from "../packages/body/src/agents.ts";
import { pendingAnchors } from "../packages/body/src/anchor-cli.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { runExplain, recordRefs } from "../packages/body/src/explain-cli.ts";
import { listen } from "../packages/body/src/server.ts";
import { auditExplain } from "../packages/body/src/tools/audit.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { DOOR_HOST, DOOR_ORIGIN, openBody, RP_ID } from "./operator-door-fixture.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey } from "./software-passkey.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");
const policy = loadPolicy(readFileSync(policyFile, "utf8"));
const validFull = join(root, "test-vectors", "v1", "valid-full", "ledger");
const goldenEffects = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden", "effects.jsonl");

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-readers-${label}-`));
}

function fileLines(path: string): string[] {
  return readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
}

function writeLines(path: string, lines: readonly string[]): void {
  writeFileSync(path, lines.map((line) => `${line}\n`).join(""));
}

function copyLedger(label: string): string {
  const dir = tempDir(label);
  cpSync(validFull, dir, { recursive: true });
  return dir;
}

/** A pending approval, and a later line whose last value approves it. */
function approvalPair(ref: string): { pending: string; repeated: string; requestHash: string } {
  const row = {
    ref,
    requestHash: "",
    subject: "memory.put",
    args: { id: "n" },
    ruleId: null,
    ruleText: null,
    inputsSummary: { count: 0, ids: [] as string[] },
    expiresAtMs: Date.now() + 86_400_000,
    status: "pending" as const,
    brain: "agent-a",
    createdAtMs: 1,
  };
  row.requestHash = approvalDispatchHash(row);
  const pending = JSON.stringify(row);
  const approved = JSON.stringify({ ...row, status: "approved", approvedAtMs: 2 });
  return { pending, repeated: `{"status":"expired",${approved.slice(1)}`, requestHash: row.requestHash };
}

function doorCall(
  port: number,
  method: string,
  path: string,
  opts: { token?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown> }> {
  const text = opts.body === undefined ? "" : JSON.stringify(opts.body);
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: {
          host: DOOR_HOST,
          ...(method === "POST" ? { origin: DOOR_ORIGIN } : {}),
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
          ...(text === "" ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, body: raw === "" ? {} : (JSON.parse(raw) as Record<string, unknown>) });
        });
      },
    );
    req.once("error", reject);
    req.end(text);
  });
}

describe("ledger readers: signed paths, views, large files", () => {
  it("audit.explain stops before findings when a checkpoint line repeats a member", async () => {
    const intact = copyLedger("hash-intact");
    const repeated = copyLedger("hash-repeated");
    const line = fileLines(join(intact, "checkpoints.jsonl"))[0]!;
    // The last coseHex is the line's own, so a parser that kept the last value would keep the checkpoint.
    writeLines(join(repeated, "checkpoints.jsonl"), [`{"coseHex":"aa",${line.slice(1)}`]);
    const ref = (JSON.parse(fileLines(join(intact, "decisions.jsonl"))[2]!) as { claims: { ref: string } }).claims.ref;
    const cliOut: string[] = [];
    const cli = { write: (s: string) => void cliOut.push(s) };
    const cliCode = await runExplain([repeated, ref], cli, cli);
    assert.equal(cliCode, 1, cliOut.join(""));
    assert.match(cliOut.join(""), /unread-lines: 1/);
    assert.doesNotMatch(cliOut.join(""), /checkpoint-line-repeated-member/);
    const stop = "checkpoint-line-repeated-member:checkpoints.jsonl:1";
    const principal = { brain: "agent-1", scopes: new Set(["verax:read"]) };
    const ledger = new FileLedger(repeated, { recordSigner: RECORD_SIGNER });
    try {
      await assert.rejects(
        () => explain(ledger, ref),
        (err: unknown) => err instanceof Error && err.message === stop,
      );
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(1_700_000_000_000, 10),
        nonce: queuedNonce(["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"]),
        inner: (call) => auditExplain(call, ledger),
      });
      const result = await proxy.call({ name: "audit.explain", arguments: { ref } }, principal);
      assert.equal(result.isError, true, result.content[0]?.text);
      const answer = JSON.parse(result.content[0]?.text ?? "") as { error?: string; finding?: unknown };
      assert.equal(answer.error, stop);
      assert.equal(answer.finding, undefined);
      const { effectReceipt, ...signedAnswer } = result;
      assert.equal(effectReceipt, undefined);
      const effects = await ledger.effects();
      const row = [...effects].reverse().find((e) => e.row.effectClass === "audit.explain");
      assert.ok(row?.resultHash, "the error answer was not signed");
      assert.equal(row.resultHash, sha256Canonical(signedAnswer));
      assert.equal(row.row.effectClass, "audit.explain");
    } finally {
      ledger.close();
    }
    const clean = new FileLedger(intact, { recordSigner: RECORD_SIGNER });
    try {
      const shown = await explain(clean, ref);
      assert.equal(shown.unreadLines, undefined);
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger: clean,
        now: tickingNow(1_700_000_000_000, 10),
        nonce: queuedNonce(["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"]),
        inner: (call) => auditExplain(call, clean),
      });
      const result = await proxy.call({ name: "audit.explain", arguments: { ref } }, principal);
      assert.equal(result.isError, false, result.content[0]?.text);
    } finally {
      clean.close();
    }
  });

  it("explain names a ref that sits on a left-out line and keeps the unread count", async () => {
    const dir = copyLedger("explain-left");
    const path = join(dir, "decisions.jsonl");
    const lines = fileLines(path);
    const ref = (JSON.parse(lines[0]!) as { claims: { ref: string } }).claims.ref;
    // The same member twice, so the line is left out, and the ref is still on it.
    lines[0] = `{"ref":${JSON.stringify(ref)},"ref":"other",${lines[0]!.slice(1)}`;
    writeLines(path, lines);
    const out: string[] = [];
    const sink = { write: (s: string) => void out.push(s) };
    const code = await runExplain([dir, ref], sink, sink);
    const text = out.join("");
    assert.equal(code, 1, text);
    assert.match(text, new RegExp(`ref ${ref} left out`));
    assert.match(text, /unread-lines: 1/);
    assert.doesNotMatch(text, /unknown ref/);
  });

  it("the ref on a left-out line is read as JSON: spacing and escapes are found, a nested ref is not", async () => {
    assert.deepEqual(recordRefs('{"ref" : "a","ref":"b","x":1}'), ["a", "b"]);
    assert.deepEqual(recordRefs('{"claims":{"ref":"c"},"claims":{"ref":"d"}}'), ["c", "d"]);
    assert.deepEqual(recordRefs('{"row" : {"r\\u0065f":"e"}}'), ["e"]);
    assert.deepEqual(recordRefs('{"r\\u0065f":"a","x":{"ref":"n"}}'), ["a"]);
    assert.deepEqual(recordRefs('{"x":{"ref":"n"},"y":["ref","n"],"claims":{"x":{"ref":"n"}}}'), []);
    assert.deepEqual(recordRefs("not json"), []);
    // A line cut inside claims or row still names the ref it completed there.
    assert.deepEqual(recordRefs('{"claims":{"ref":"R","x":0,"x":1,"note":"abc'), ["R"]);
    assert.deepEqual(recordRefs('{"row":{"ref":"R","note":"ab\\'), ["R"]);
    for (const [label, build] of [
      ["spaced", (ref: string, rest: string) => `{"ref" : ${JSON.stringify(ref)},"ref":"other",${rest}`],
      ["escaped", (ref: string, rest: string) => `{"r\\u0065f":${JSON.stringify(ref)},"ref":"other",${rest}`],
    ] as const) {
      const dir = copyLedger(`explain-${label}`);
      const path = join(dir, "decisions.jsonl");
      const lines = fileLines(path);
      const ref = (JSON.parse(lines[0]!) as { claims: { ref: string } }).claims.ref;
      lines[0] = build(ref, lines[0]!.slice(1));
      writeLines(path, lines);
      const out: string[] = [];
      const sink = { write: (s: string) => void out.push(s) };
      const code = await runExplain([dir, ref], sink, sink);
      const text = out.join("");
      assert.equal(code, 1, text);
      assert.match(text, new RegExp(`ref ${ref} left out`), label);
      assert.match(text, /unread-lines: 1/, label);
    }
    // The ref sits only inside a nested value of a left-out line: not named as left out, and the count stays.
    const dir = copyLedger("explain-nested");
    const path = join(dir, "decisions.jsonl");
    const lines = fileLines(path);
    const ref = (JSON.parse(lines[0]!) as { claims: { ref: string } }).claims.ref;
    const nestedOnly = `${ref}-nested-only`;
    lines[1] = `{"x":{"ref":${JSON.stringify(nestedOnly)}},"x":1,${lines[1]!.slice(1)}`;
    writeLines(path, lines);
    const out: string[] = [];
    const sink = { write: (s: string) => void out.push(s) };
    // The asked ref is the one written in the unrelated nested object, so a reader that matched it there would say left out.
    await runExplain([dir, nestedOnly], sink, sink);
    const text = out.join("");
    assert.doesNotMatch(text, /left out/);
    assert.match(text, /unknown ref/);
    assert.match(text, /unread-lines: 1/);
  });

  it("reconcile reads 150000 decision lines without spreading them", () => {
    const dir = tempDir("wide");
    const n = 150_000;
    const parts = new Array<string>(n);
    for (let i = 0; i < n; i += 1) parts[i] = `{"claims":{"ref":"${i}"}}`;
    writeFileSync(join(dir, "decisions.jsonl"), `${parts.join("\n")}\n`);
    assert.equal(loadDecisionRefsFromDir(dir).size, n);
    assert.equal(loadReconcileLedgerFromDir(dir).decisionRefs.size, n);
  });

  it("doctor fails an anchor line verify refuses for a repeated member name", async () => {
    const dir = tempDir("doctor-anchor");
    const coseHex = (JSON.parse(fileLines(goldenEffects)[0]!) as { attestation: { coseHex: string } }).attestation.coseHex;
    writeLines(join(dir, "checkpoints.jsonl"), [JSON.stringify({ claims: { treeSize: 1 }, coseHex })]);
    const hash = pendingAnchors(dir, "svc").pending[0]!;
    const row = {
      v: 1,
      route: "register",
      service: "svc",
      checkpointHash: hash,
      entryHash: "b".repeat(64),
      leafIndex: 0,
      treeSize: 1,
      receiptB64: "AA==",
      atMs: 1,
    };
    writeLines(anchorsPath(dir), [`{"service":"other",${JSON.stringify(row).slice(1)}`]);
    writeFileSync(
      join(dir, "witness.listen.json"),
      `${JSON.stringify({ pid: process.ppid, port: 1, token: "t", publicKeyPem: "pem", startedAt: 1, anchorService: "svc" })}\n`,
    );
    // verify reads anchors with this check. An empty directory returns before
    // that read, so the check is called here the way verify calls it.
    const refused = readAnchors(dir, { checkLines: true });
    assert.ok(
      refused.problems.some((p) => p.includes("json-duplicate-key:") && p.includes("checkpoint-anchors.jsonl")),
      refused.problems.join("; "),
    );
    const anchor = runDoctor({ VERAX_STATE_DIR: dir }, []).find((c) => c.id === "anchor");
    assert.ok(anchor, JSON.stringify(runDoctor({ VERAX_STATE_DIR: dir }, [])));
    assert.equal(anchor.level, "fail");
    assert.match(anchor.detail, /json-duplicate-key/);
    assert.deepEqual(pendingAnchors(dir, "svc").problems, [
      "anchor-line-repeated-member:checkpoint-anchors.jsonl:1",
    ]);
  });

  it("approval views leave out a repeated-member line and count it", async () => {
    const pair = approvalPair("hold-1");
    const agentsDir = tempDir("agents-view");
    writeLines(join(agentsDir, "approvals.jsonl"), [pair.pending, pair.repeated]);
    const agents = await agentsWindow({
      ledger: { decisionsWindowUnread: async () => ({ rows: [], unread: 0 }) } as never,
      stateDir: agentsDir,
      inventoryFile: null,
      fromMs: 0,
      toMs: 1,
    });
    assert.equal(agents.unreadLines, 1);
    assert.equal(agents.agents.find((row) => row.brain === "agent-a")?.pending, 1);

    const stateDir = tempDir("ledger-view");
    const audience = "http://127.0.0.1/verax-readers-views";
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
    });
    const port = (server.address() as { port: number }).port;
    try {
      writeLines(join(stateDir, "approvals.jsonl"), [pair.pending, pair.repeated]);
      writeLines(join(stateDir, "decisions.jsonl"), [
        JSON.stringify({ claims: { ref: "hold-1", requestHash: pair.requestHash } }),
      ]);
      const token = await issuer.sign({ scope: "verax:read verax:audit" });
      const res = await fetch(`http://127.0.0.1:${port}/api/ledger?from=0&to=9999999999999`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as { approvals: { ref: string; status: string }[]; unreadLines?: number };
      assert.equal(body.unreadLines, 1);
      assert.deepEqual(
        body.approvals.map((row) => row.status),
        ["pending"],
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await issuer.close();
    }

    const passkey = mintSoftwarePasskey();
    const door = await openBody(passkey, true);
    try {
      const options = await doorCall(door.doorPort, "POST", "/api/signin/options");
      assert.equal(options.status, 200, JSON.stringify(options.body));
      const assertion = assertWithSoftwarePasskey(passkey, {
        challenge: options.body.challenge as string,
        rpID: RP_ID,
        origin: DOOR_ORIGIN,
      });
      const signedIn = await doorCall(door.doorPort, "POST", "/api/signin", { body: { assertion } });
      assert.equal(signedIn.status, 200, JSON.stringify(signedIn.body));
      writeLines(join(door.stateDir, "approvals.jsonl"), [pair.pending, pair.repeated]);
      writeLines(join(door.stateDir, "decisions.jsonl"), [
        JSON.stringify({ claims: { ref: "hold-1", requestHash: pair.requestHash } }),
      ]);
      const waiting = await doorCall(door.doorPort, "GET", "/api/waiting", { token: signedIn.body.token as string });
      assert.equal(waiting.status, 200, JSON.stringify(waiting.body));
      assert.equal(waiting.body.unreadLines, 1);
      assert.deepEqual(
        (waiting.body.waiting as { ref: string }[]).map((row) => row.ref),
        ["hold-1"],
      );
    } finally {
      await door.close();
    }
  });

  it("a left-out revocation line refuses every token and names the error", async () => {
    const stateDir = tempDir("revoke-name");
    const audience = "http://127.0.0.1/verax-readers-revoke";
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
    });
    const port = (server.address() as { port: number }).port;
    const lines: string[] = [];
    const write = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      const list = join(stateDir, "revoked-jti.jsonl");
      writeFileSync(list, '{"jti":"kept","jti":"gone"}\n');
      const token = await issuer.sign({ jti: "kept", scope: "verax:read" });
      const other = await issuer.sign({ jti: "other", scope: "verax:read" });
      const call = async (bearer: string) => {
        const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: `Bearer ${bearer}`,
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        const text = await res.text();
        return { status: res.status, body: JSON.parse(text) as { error?: string } };
      };
      const first = await call(token);
      const second = await call(other);
      assert.equal(first.status, 401);
      assert.equal(first.body.error, "revocation-unreadable");
      assert.equal(second.status, 401);
      assert.equal(second.body.error, "revocation-unreadable");
      assert.ok(lines.some((line) => line.includes("verax: revocation-unreadable")));
      // Cut off in the middle, as a power loss leaves it, or not a row at all.
      for (const text of ['{"jti":"gone","atMs":1}\n{"jti":"ke', "null\n", "\0\0\0\0"]) {
        writeFileSync(list, text);
        for (const bearer of [token, other]) {
          const cut = await call(bearer);
          assert.deepEqual([cut.status, cut.body.error], [401, "revocation-unreadable"], JSON.stringify(text));
        }
      }
    } finally {
      process.stderr.write = write;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await issuer.close();
    }
  });
});
