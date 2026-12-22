/**
 * The approvals log and the approval command queue stop at a JSON line that
 * repeats a member name. The open refuses that log. A command line is
 * poisoned and not applied. Reporting readers still leave the line out and
 * count it. Clean files keep today's answers.
 */
import { strict as assert } from "node:assert";
import { createServer, request, type Server } from "node:http";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { agentsWindow } from "../packages/body/src/agents.ts";
import { writeAlarmOutbox } from "../packages/body/src/alarm-outbox.ts";
import { runApprove } from "../packages/body/src/approve-cli.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { listen } from "../packages/body/src/server.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import {
  drainApprovalCommands,
  FileApprovalsLog,
  loadApprovalLinesFromDir,
  loadApprovalsFromDir,
  type ApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { loadReconcileLedgerFromDir } from "../packages/proxy/src/reconcile.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { DOOR_HOST, DOOR_ORIGIN, hold, openBody } from "./operator-door-fixture.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey } from "./software-passkey.ts";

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
  ],
} as const;

const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
};

const memoryPrincipal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const readPrincipal = { brain: "brain-1", scopes: new Set(["verax:read"]) };

type Kind = "plain" | "escaped" | "nested";

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3b1b-${label}-`));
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

function approvalsName(line: number): string {
  return `approvals-line-repeated-member:approvals.jsonl:${line}`;
}

function commandsName(line: number): string {
  return `approval-commands-line-repeated-member:approval-commands.jsonl:${line}`;
}

function isNamedStop(err: unknown, expected: string): boolean {
  return err instanceof Error && err.message === expected;
}

function usedDecisionCount(dir: string): number {
  const path = join(dir, "decisions.jsonl");
  if (!existsSync(path)) return 0;
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "").length;
}

function jsonl(path: string): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as unknown);
}

function lastApproval(dir: string): { ref: string; requestHash: string } {
  const line = readFileSync(join(dir, "approvals.jsonl"), "utf8")
    .split("\n")
    .filter((row) => row !== "")
    .at(-1);
  return JSON.parse(line!) as { ref: string; requestHash: string };
}

async function receiver(): Promise<{
  url: string;
  attempts: () => number;
  close: () => Promise<void>;
}> {
  let attempts = 0;
  const server: Server = createServer((_req, res) => {
    attempts += 1;
    res.writeHead(500).end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}/alarm`,
    attempts: () => attempts,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function waitMs(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function writeApprovePolicy(dir: string): string {
  const file = join(dir, "approve.json");
  writeFileSync(file, `${JSON.stringify(APPROVE_POLICY)}\n`);
  return file;
}

async function withBody(
  stateDir: string,
  file: string,
  fn: (port: number, issuer: Awaited<ReturnType<typeof startDevIssuer>>) => Promise<void>,
): Promise<void> {
  const audience = "http://127.0.0.1/verax-b3b1b";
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
}

async function postJson(
  port: number,
  path: string,
  token: string,
  body: unknown,
): Promise<{ status: number; json: Record<string, unknown> | null; text: string }> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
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

function doorCall(
  port: number,
  method: string,
  path: string,
  opts: { token?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown> }> {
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
    ledger.close();
  }
}

describe("the approvals log and the approval command queue stop on a repeated member", { concurrency: 1 }, () => {
  it("the open stops, releases the lock and the alarm delivery, and the same directory opens after the line is fixed", async () => {
    const cleanDir = tempDir("open-clean");
    const cleanPolicy = writeApprovePolicy(cleanDir);
    const cleanSigners = loadOrCreateSigners(cleanDir);
    const opened = createBodyServices({
      stateDir: cleanDir,
      policyFile: cleanPolicy,
      recordSigner: cleanSigners.recordSigner,
      effectSigner: cleanSigners.effectSigner,
    });
    await opened.stopAlarms();
    opened.ledger.close();

    const dir = tempDir("open-poison");
    const file = writeApprovePolicy(dir);
    const signers = loadOrCreateSigners(dir);
    writeFileSync(join(dir, "approvals.jsonl"), `${poisonOf("plain")}\n`);
    const hook = await receiver();
    writeAlarmOutbox(dir, {
      payload: { eventId: "11111111-1111-4111-8111-111111111111" },
      sig: "pending",
    });
    try {
      assert.throws(
        () =>
          createBodyServices({
            stateDir: dir,
            policyFile: file,
            recordSigner: signers.recordSigner,
            effectSigner: signers.effectSigner,
            alarmWebhookUrl: hook.url,
            alarmRetryMs: 100,
          }),
        (err: unknown) => isNamedStop(err, approvalsName(1)),
      );
      assert.equal(existsSync(join(dir, "ledger.lock")), false, "the refused open left ledger.lock behind");
      await waitMs(80);
      const afterStop = hook.attempts();
      await waitMs(350);
      assert.equal(hook.attempts(), afterStop, "alarm delivery kept running after the refused open");

      writeFileSync(join(dir, "approvals.jsonl"), "");
      const again = createBodyServices({
        stateDir: dir,
        policyFile: file,
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        alarmWebhookUrl: hook.url,
        alarmRetryMs: 100,
      });
      await again.stopAlarms();
      again.ledger.close();
    } finally {
      await hook.close();
    }
  });

  it("FileApprovalsLog and loadApprovalsFromDir stop before a caller gets a value; a clean file still parses", async () => {
    const clean = tempDir("read-clean");
    const row = {
      ref: "a1",
      status: "pending",
      subject: "memory.put",
      requestHash: "h",
      args: {},
      ruleId: null,
      ruleText: null,
      inputsSummary: { count: 0, ids: [] },
      expiresAtMs: 9,
      brain: "brain-1",
    };
    writeFileSync(join(clean, "approvals.jsonl"), `${JSON.stringify(row)}\n`);
    assert.equal(loadApprovalsFromDir(clean)[0]?.status, "pending");
    assert.equal((await new FileApprovalsLog(clean).get("a1"))?.status, "pending");

    for (const kind of ["plain", "escaped", "nested"] as const) {
      const dir = tempDir(`read-${kind}`);
      writeFileSync(join(dir, "approvals.jsonl"), `${JSON.stringify(row)}\n${poisonOf(kind)}\n`);
      const expected = approvalsName(2);
      assert.throws(() => loadApprovalsFromDir(dir), (err: unknown) => isNamedStop(err, expected));
      assert.throws(() => new FileApprovalsLog(dir), (err: unknown) => isNamedStop(err, expected));
    }
  });

  it("a repeated-member command is poisoned with the name, never applied, and the next command is applied", async () => {
    const dir = tempDir("queue");
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir);
    try {
      const ids = ["hold-a", "hold-b", "allow-b", "get-1"];
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(APPROVE_POLICY)),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.now(),
        nonce: () => ids.shift() ?? `extra-${Date.now()}`,
        inner: async (call) => {
          if (call.name === "memory.get") {
            return { content: [{ type: "text", text: JSON.stringify({ error: "not-found" }) }], isError: true };
          }
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      await proxy.call({ ...putCall, arguments: { ...putCall.arguments, id: "a" } }, memoryPrincipal);
      await proxy.call({ ...putCall, arguments: { ...putCall.arguments, id: "b" } }, memoryPrincipal);
      const before = usedDecisionCount(dir);
      const poison = poisonOf("plain");
      const valid: ApprovalCommand = { ref: "hold-b", approverId: "op", atMs: 1, via: "cli-script" };
      writeFileSync(join(dir, "approval-commands.jsonl"), `${poison}\n${JSON.stringify(valid)}\n`);
      const seen: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          seen.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(seen, ["hold-b"]);
      const spyPoison = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ line: string; error: string }>;
      assert.equal(spyPoison.length, 1);
      assert.equal(spyPoison[0]?.line, poison);
      assert.equal(spyPoison[0]?.error, commandsName(1));
      const spyApplied = jsonl(join(dir, "approval-commands.applied.jsonl")) as ApprovalCommand[];
      assert.equal(spyApplied.length, 1);
      assert.equal(spyApplied[0]?.ref, "hold-b");
      assert.equal(spyApplied.some((row) => JSON.stringify(row) === poison), false);

      writeFileSync(join(dir, "approval-commands.jsonl"), `${poison}\n${JSON.stringify(valid)}\n`);
      const current = await proxy.call({ name: "memory.get", arguments: { id: "missing" } }, readPrincipal);
      assert.equal(current.isError, true);
      const poisonAfter = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ line: string; error: string }>;
      assert.equal(poisonAfter.length, 2);
      assert.equal(poisonAfter[1]?.line, poison);
      assert.equal(poisonAfter[1]?.error, commandsName(1));
      const appliedRows = jsonl(join(dir, "approval-commands.applied.jsonl")) as ApprovalCommand[];
      assert.equal(appliedRows.length, 2);
      assert.equal(appliedRows[1]?.ref, "hold-b");
      assert.equal(
        appliedRows.some((row) => (row as { ref?: string }).ref === "a" || (row as { ref?: string }).ref === "b"),
        false,
      );
      const approvals = loadApprovalsFromDir(dir);
      assert.equal(approvals.find((row) => row.ref === "hold-a")?.status, "pending");
      assert.equal(approvals.find((row) => row.ref === "hold-b")?.status, "approved");
      assert.equal(typeof approvals.find((row) => row.ref === "hold-b")?.allowRef, "string");
      const decisions = (await ledger.decisions()).map((row) => row.claims);
      assert.equal(
        decisions.some((row) => row.decision === "allow" && row.reasonCode === "approved-by-operator"),
        true,
      );
      assert.equal(
        decisions.filter((row) => row.decision === "allow" && row.reasonCode === "approved-by-operator").length,
        1,
      );
      assert.equal(usedDecisionCount(dir) > before, true);
      const allowRef = approvals.find((row) => row.ref === "hold-b")?.allowRef;
      assert.equal(decisions.some((row) => row.ref === allowRef && row.decision === "allow"), true);
      assert.equal(
        decisions.some(
          (row) => row.decision === "allow" && row.reasonCode === "approved-by-operator" && row.ref !== allowRef,
        ),
        false,
      );
    } finally {
      ledger.close();
    }
  });

  it("POST /api/approve answers 409 with the name on the server and on the operator door", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy"));
    const cleanDir = tempDir("http-clean");
    await withBody(cleanDir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(cleanDir);
      const approved = await postJson(port, "/api/approve", await issuer.sign({ scope: "verax:approve" }), {
        ref: row.ref,
        requestHash: row.requestHash,
      });
      assert.equal(approved.status, 200, approved.text);
      assert.equal(typeof approved.json?.allowRef, "string");
    });

    const poisonDir = tempDir("http-poison");
    await withBody(poisonDir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(poisonDir);
      const line = appendPoison(join(poisonDir, "approvals.jsonl"), "escaped");
      const before = usedDecisionCount(poisonDir);
      const answer = await postJson(port, "/api/approve", await issuer.sign({ scope: "verax:approve" }), {
        ref: row.ref,
        requestHash: row.requestHash,
      });
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, approvalsName(line));
      assert.equal(usedDecisionCount(poisonDir), before);
    });

    const passkey = mintSoftwarePasskey();
    const door = await openBody(passkey, true);
    try {
      const options = await doorCall(door.doorPort, "POST", "/api/signin/options");
      assert.equal(options.status, 200, JSON.stringify(options.body));
      const signAssertion = assertWithSoftwarePasskey(passkey, {
        challenge: options.body.challenge as string,
        rpID: "localhost",
        origin: DOOR_ORIGIN,
      });
      const signed = await doorCall(door.doorPort, "POST", "/api/signin", { body: { assertion: signAssertion } });
      assert.equal(signed.status, 200, JSON.stringify(signed.body));
      const token = signed.body.token as string;
      await hold(door, "door-clean");
      const waitingClean = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      assert.equal(waitingClean.status, 200, JSON.stringify(waitingClean.body));
      const pendingClean = (waitingClean.body.waiting as Array<{ ref: string; requestHash: string }>)[0];
      assert.ok(pendingClean);
      const challenge = await doorCall(
        door.doorPort,
        "GET",
        `/api/approve/challenge?ref=${encodeURIComponent(pendingClean.ref)}`,
        { token },
      );
      assert.equal(challenge.status, 200, JSON.stringify(challenge.body));
      const cleanApprove = await doorCall(door.doorPort, "POST", "/api/approve", {
        token,
        body: {
          ref: pendingClean.ref,
          requestHash: pendingClean.requestHash,
          assertion: assertWithSoftwarePasskey(passkey, {
            challenge: challenge.body.challenge as string,
            rpID: "localhost",
            origin: DOOR_ORIGIN,
          }),
        },
      });
      assert.equal(cleanApprove.status, 200, JSON.stringify(cleanApprove.body));

      await hold(door, "door-poison");
      const waitingPoison = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      const pendingPoison = (waitingPoison.body.waiting as Array<{ ref: string; requestHash: string }>)[0];
      assert.ok(pendingPoison);
      const line = appendPoison(join(door.stateDir, "approvals.jsonl"), "nested");
      const before = usedDecisionCount(door.stateDir);
      const refused = await doorCall(door.doorPort, "POST", "/api/approve", {
        token,
        body: { ref: pendingPoison.ref, requestHash: pendingPoison.requestHash },
      });
      assert.equal(refused.status, 409, JSON.stringify(refused.body));
      assert.equal(refused.body.error, approvalsName(line));
      assert.equal(usedDecisionCount(door.stateDir), before);
    } finally {
      await door.close();
    }
  });

  it("approve-cli exits 1 and prints the name through both readings", async () => {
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

    const firstDir = tempDir("cli-first");
    await holdPut(firstDir, "d-first");
    const firstLine = appendPoison(join(firstDir, "approvals.jsonl"), "plain");
    let firstOut = "";
    let firstErr = "";
    const firstCode = await runApprove(
      ["approve", "--from-script", firstDir, "d-first"],
      (s) => {
        firstErr += s;
      },
      (s) => {
        firstOut += s;
      },
      undefined,
      { elevated: () => false },
    );
    assert.equal(firstCode, 1, `${firstOut}\n${firstErr}`);
    assert.match(firstErr, new RegExp(approvalsName(firstLine)));
    assert.equal(firstOut, "");

    const secondDir = tempDir("cli-second");
    await holdPut(secondDir, "d-second");
    let secondOut = "";
    let secondErr = "";
    const secondCode = await runApprove(
      ["approve", secondDir, "d-second"],
      (s) => {
        secondErr += s;
      },
      (s) => {
        secondOut += s;
      },
      {
        isTTY: true,
        ask: async () => {
          appendPoison(join(secondDir, "approvals.jsonl"), "escaped");
          return "yes";
        },
      },
      { elevated: () => false },
    );
    assert.equal(secondCode, 1, `${secondOut}\n${secondErr}`);
    assert.match(secondErr, /approvals-line-repeated-member:approvals\.jsonl:/);
    const still = readFileSync(join(secondDir, "approvals.jsonl"), "utf8");
    assert.match(still, /"ref":"d-second"/);
    assert.equal(still.includes('"status":"approved"'), false);
  });

  it("verax explain counts an unreadable approval line; reporting readers still leave it out and count it", async () => {
    const dir = tempDir("explain");
    await holdPut(dir, "d-explain");
    const cleanOut: string[] = [];
    const cleanCode = await runExplain([dir, "d-explain"], { write: (s) => cleanOut.push(s) }, { write: () => undefined });
    assert.equal(cleanCode, 0, cleanOut.join(""));
    assert.equal(cleanOut.join("").includes("unread-lines:"), false);

    appendPoison(join(dir, "approvals.jsonl"), "plain");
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
    assert.equal(text.includes("approvals-line-repeated-member:"), false);
    assert.equal(
      poisonedOut.join("").split("\n").find((row) => row.startsWith("decision:")),
      cleanOut.join("").split("\n").find((row) => row.startsWith("decision:")),
    );

    const report = loadApprovalLinesFromDir(dir);
    assert.equal(report.unread, 1);
    assert.equal(report.rows.some((row) => row.ref === "d-explain"), true);
    const reconcile = loadReconcileLedgerFromDir(dir, { approvals: true });
    assert.equal(reconcile.unreadLines >= 1, true);
    const agents = await agentsWindow({
      ledger: { decisionsWindowUnread: async () => ({ rows: [], unread: 0 }) } as never,
      stateDir: dir,
      inventoryFile: null,
      fromMs: 0,
      toMs: 1,
    });
    assert.equal(agents.unreadLines, 1);
  });
});
