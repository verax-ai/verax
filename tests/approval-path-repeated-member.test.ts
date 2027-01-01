/**
 * The approval path's loaders leave out a JSON line that repeats a member
 * name. Approving stops with a named error. Listing treats a row whose
 * binding cannot be read as unbound. The command drain keeps the rest of a
 * work file when the poison write fails, and two drains do not share one
 * processing file. Clean files answer as they did.
 */
import { strict as assert } from "node:assert";
import fs, { appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { runApprove } from "../packages/body/src/approve-cli.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { listen } from "../packages/body/src/server.ts";
import {
  approvalFs,
  approvalsLogFor,
  approvePending,
  drainApprovalCommands,
  loadApprovalsFromDir,
  type ApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { boundOnDisk } from "../packages/body/src/approval-bound.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import {
  loadDecisionRequestHashesFromDir,
  loadEffectsFromDir,
  loadSignedForwardedHashesFromDir,
} from "../packages/proxy/src/reconcile.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { DOOR_HOST, DOOR_ORIGIN, hold, openBody } from "./operator-door-fixture.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey } from "./software-passkey.ts";
import { request } from "node:http";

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
  ],
} as const;

const putCall = {
  name: "memory.put",
  arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
};

const memoryPrincipal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };

const FORWARD_POLICY = {
  version: 2,
  default: "deny",
  approvalTtlMs: 86_400_000,
  dataClasses: { email: "mask" },
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
} as const;

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3b2b-${label}-`));
}

function writeApprovePolicy(dir: string): string {
  const file = join(dir, "approve.json");
  writeFileSync(file, `${JSON.stringify(APPROVE_POLICY)}\n`);
  return file;
}

function fileLines(path: string): string[] {
  return readFileSync(path, "utf8").split("\n");
}

function writeKeepingNewlines(path: string, lines: readonly string[]): void {
  writeFileSync(path, lines.join("\n"));
}

async function holdPut(dir: string, ref: string, policy: unknown = APPROVE_POLICY): Promise<void> {
  const signers = loadOrCreateSigners(dir);
  const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
  try {
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify(policy)),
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

function unusedPid(): number {
  for (let pid = 900_000; pid < 950_000; pid += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return pid;
    }
  }
  throw new Error("no-unused-pid");
}

async function drainHeld(
  dir: string,
  apply: (cmd: ApprovalCommand) => Promise<void>,
): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    await drainApprovalCommands(dir, apply, ledger);
  } finally {
    await ledger.close();
  }
}

/** While `run` runs, nothing can be noted in the file of the lines that hold no command. */
async function whilePoisonFails(dir: string, run: () => Promise<void>): Promise<void> {
  const { openSync } = fs;
  Object.assign(fs, {
    openSync: (...args: Parameters<typeof openSync>) => {
      if (args[0] === join(dir, "approval-commands.poison.jsonl")) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
      return openSync(...args);
    },
  });
  syncBuiltinESMExports();
  try {
    await run();
  } finally {
    Object.assign(fs, { openSync });
    syncBuiltinESMExports();
  }
}

function drainFiles(dir: string): string[] {
  return readdirSync(dir).filter((name) => name.startsWith("approval-commands.drain-") && !name.endsWith(".owner"));
}

function workFiles(dir: string): string[] {
  return readdirSync(dir).filter(
    (name) =>
      !name.endsWith(".owner") &&
      (name.startsWith("approval-commands.processing-") || name.startsWith("approval-commands.drain-")),
  );
}

function pendingStatus(dir: string, ref: string): string | undefined {
  return loadApprovalsFromDir(dir).find((row) => row.ref === ref)?.status;
}

async function triggerDrain(port: number, token: string): Promise<void> {
  await postJson(port, "/mcp", token, {
    jsonrpc: "2.0",
    id: 99,
    method: "tools/call",
    params: { name: "memory.get", arguments: { id: "n1" } },
  });
}

function poisonDecisionRequestHash(dir: string): { line: number; ref: string; clean: string } {
  const path = join(dir, "decisions.jsonl");
  const lines = fileLines(path);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "") continue;
    const row = JSON.parse(line) as { claims?: { decision?: string; ref?: string; requestHash?: string } };
    if (row.claims?.decision !== "defer" || typeof row.claims.ref !== "string" || typeof row.claims.requestHash !== "string") {
      continue;
    }
    const hash = row.claims.requestHash;
    const poisoned = line.replace(`"requestHash":"${hash}"`, `"requestHash":"junk","requestHash":"${hash}"`);
    assert.notEqual(poisoned, line);
    lines[i] = poisoned;
    writeKeepingNewlines(path, lines);
    return { line: i + 1, ref: row.claims.ref, clean: line };
  }
  throw new Error("defer-missing");
}

function poisonInputsLastValue(dir: string, ref: string): number {
  const path = join(dir, "inputs.jsonl");
  const lines = fileLines(path);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "") continue;
    const row = JSON.parse(line) as { ref?: string; inputs?: unknown };
    if (row.ref !== ref || row.inputs === undefined) continue;
    lines[i] = `{"ref":"${ref}","inputs":{"junk":true},"inputs":${JSON.stringify(row.inputs)}}`;
    writeKeepingNewlines(path, lines);
    return i + 1;
  }
  throw new Error("inputs-missing");
}

function lastApproval(dir: string): { ref: string; requestHash: string } {
  const line = readFileSync(join(dir, "approvals.jsonl"), "utf8")
    .split("\n")
    .filter((row) => row !== "")
    .at(-1);
  return JSON.parse(line!) as { ref: string; requestHash: string };
}

function decisionName(line: number): string {
  return `ledger-line-repeated-member:decisions.jsonl:${line}`;
}

function inputsName(line: number): string {
  return `inputs-line-repeated-member:inputs.jsonl:${line}`;
}

async function withBody(
  stateDir: string,
  file: string,
  fn: (port: number, issuer: Awaited<ReturnType<typeof startDevIssuer>>) => Promise<void>,
): Promise<void> {
  const audience = "http://127.0.0.1/verax-b3b2b";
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

async function doorToken(door: Awaited<ReturnType<typeof openBody>>, passkey: ReturnType<typeof mintSoftwarePasskey>): Promise<string> {
  const options = await doorCall(door.doorPort, "POST", "/api/signin/options");
  assert.equal(options.status, 200, JSON.stringify(options.body));
  const signAssertion = assertWithSoftwarePasskey(passkey, {
    challenge: options.body.challenge as string,
    rpID: "localhost",
    origin: DOOR_ORIGIN,
  });
  const signed = await doorCall(door.doorPort, "POST", "/api/signin", { body: { assertion: signAssertion } });
  assert.equal(signed.status, 200, JSON.stringify(signed.body));
  return signed.body.token as string;
}

function processingFiles(dir: string): string[] {
  return readdirSync(dir).filter((name) => name.startsWith("approval-commands.processing-") && !name.endsWith(".owner"));
}

function jsonl(path: string): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as unknown);
}

describe("the approval path at a repeated member name", { concurrency: 1 }, () => {
  it("a clean decision still binds, and the loaders keep today's maps", async () => {
    const dir = tempDir("clean-loaders");
    await holdPut(dir, "d-clean", FORWARD_POLICY);
    const hashes = await loadDecisionRequestHashesFromDir(dir);
    assert.equal(typeof hashes.get("d-clean"), "string");
    const forwarded = await loadSignedForwardedHashesFromDir(dir);
    const forwardedHash = forwarded.get("d-clean");
    assert.equal(typeof forwardedHash, "string");
    assert.notEqual(forwardedHash, "");
    const inputs = readFileSync(join(dir, "inputs.jsonl"), "utf8");
    assert.match(inputs, new RegExp(`"forwardedHash":"${forwardedHash}"`));
    const row = loadApprovalsFromDir(dir).find((item) => item.ref === "d-clean");
    assert.ok(row);
    assert.equal(row.dataClasses?.forwardedHash, forwardedHash);
    assert.equal((await boundOnDisk(dir))(row), true);
  });

  it("a decision line whose requestHash repeats is left out of the loaders", async () => {
    const dir = tempDir("decision-loaders");
    await holdPut(dir, "d-dec");
    poisonDecisionRequestHash(dir);
    assert.equal((await loadDecisionRequestHashesFromDir(dir)).has("d-dec"), false);
    assert.equal((await loadSignedForwardedHashesFromDir(dir)).has("d-dec"), false);
    assert.equal((await loadSignedForwardedHashesFromDir(dir)).get("d-dec"), undefined);
  });

  it("interactive approve stops with the decision name, and a later clean line for the same ref does not let it through", async () => {
    const dir = tempDir("decision-cli");
    await holdPut(dir, "d-cli");
    const poisoned = poisonDecisionRequestHash(dir);
    const expected = decisionName(poisoned.line);
    let err = "";
    let out = "";
    const code = await runApprove(
      ["approve", dir, "d-cli"],
      (s) => {
        err += s;
      },
      (s) => {
        out += s;
      },
      { isTTY: true, ask: async () => "yes" },
      { elevated: () => false },
    );
    assert.equal(code, 1, `${out}\n${err}`);
    assert.match(err, new RegExp(`approve-failed:${expected}`));
    assert.equal(out.includes("approved:"), false);

    appendFileSync(join(dir, "decisions.jsonl"), `${poisoned.clean}\n`);
    let err2 = "";
    const code2 = await runApprove(
      ["approve", dir, "d-cli"],
      (s) => {
        err2 += s;
      },
      () => undefined,
      { isTTY: true, ask: async () => "yes" },
      { elevated: () => false },
    );
    assert.equal(code2, 1, err2);
    assert.match(err2, new RegExp(`approve-failed:${expected}`));
  });

  it("POST /api/approve answers 409 with the decision name, and the lists still answer", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy-dec"));
    const dir = tempDir("decision-http");
    await withBody(dir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(dir);
      const poisoned = poisonDecisionRequestHash(dir);
      const expected = decisionName(poisoned.line);
      const answer = await postJson(port, "/api/approve", await issuer.sign({ scope: "verax:approve" }), {
        ref: row.ref,
        requestHash: row.requestHash,
      });
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, expected);

      const ledger = await postJson(port, "/api/ledger?from=0&to=9999999999999", await issuer.sign({ scope: "verax:audit" }), {}, "GET");
      assert.equal(ledger.status, 200, ledger.text);
      const approvals = ledger.json?.approvals as Array<{ ref: string; bound?: boolean; amount?: unknown; currency?: unknown; payee?: unknown }>;
      const listed = approvals.find((item) => item.ref === row.ref);
      assert.ok(listed);
      assert.equal(listed.bound, false);
      assert.equal("amount" in listed, false);
      assert.equal("currency" in listed, false);
      assert.equal("payee" in listed, false);
    });

    const passkey = mintSoftwarePasskey();
    const door = await openBody(passkey, true);
    try {
      const token = await doorToken(door, passkey);
      await hold(door, "door-dec");
      const waitingClean = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      assert.equal(waitingClean.status, 200, JSON.stringify(waitingClean.body));
      const pending = (waitingClean.body.waiting as Array<{ ref: string; requestHash: string }>)[0];
      assert.ok(pending);
      const poisoned = poisonDecisionRequestHash(door.stateDir);
      const waiting = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      assert.equal(waiting.status, 200, JSON.stringify(waiting.body));
      const refs = (waiting.body.waiting as Array<{ ref: string }>).map((item) => item.ref);
      assert.equal(refs.includes(pending.ref), false);
      const refused = await doorCall(door.doorPort, "POST", "/api/approve", {
        token,
        body: { ref: pending.ref, requestHash: pending.requestHash },
      });
      assert.equal(refused.status, 409, JSON.stringify(refused.body));
      assert.equal(refused.body.error, decisionName(poisoned.line));
    } finally {
      await door.close();
    }
  });

  it("an inputs line whose last value hashes to the decision stops approve and leaves the lists unbound", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy-in"));
    const cliDir = tempDir("inputs-cli");
    await holdPut(cliDir, "d-in");
    const cliLine = poisonInputsLastValue(cliDir, "d-in");
    let err = "";
    const code = await runApprove(
      ["approve", cliDir, "d-in"],
      (s) => {
        err += s;
      },
      () => undefined,
      { isTTY: true, ask: async () => "yes" },
      { elevated: () => false },
    );
    assert.equal(code, 1, err);
    assert.match(err, new RegExp(`approve-failed:${inputsName(cliLine)}`));

    const dir = tempDir("inputs-http");
    await withBody(dir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(dir);
      const line = poisonInputsLastValue(dir, row.ref);
      const answer = await postJson(port, "/api/approve", await issuer.sign({ scope: "verax:approve" }), {
        ref: row.ref,
        requestHash: row.requestHash,
      });
      assert.equal(answer.status, 409, answer.text);
      assert.equal(answer.json?.error, inputsName(line));
      const ledger = await postJson(port, "/api/ledger?from=0&to=9999999999999", await issuer.sign({ scope: "verax:audit" }), {}, "GET");
      assert.equal(ledger.status, 200, ledger.text);
      const approvals = ledger.json?.approvals as Array<{ ref: string; bound?: boolean }>;
      const listed = approvals.find((item) => item.ref === row.ref);
      assert.ok(listed);
      assert.equal(listed.bound, false);
    });

    const passkey = mintSoftwarePasskey();
    const door = await openBody(passkey, true);
    try {
      const token = await doorToken(door, passkey);
      await hold(door, "door-in");
      const waitingClean = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      const pending = (waitingClean.body.waiting as Array<{ ref: string; requestHash: string }>)[0];
      assert.ok(pending);
      poisonInputsLastValue(door.stateDir, pending.ref);
      const waiting = await doorCall(door.doorPort, "GET", "/api/waiting", { token });
      assert.equal(waiting.status, 200, JSON.stringify(waiting.body));
      const refs = (waiting.body.waiting as Array<{ ref: string }>).map((item) => item.ref);
      assert.equal(refs.includes(pending.ref), false);
    } finally {
      await door.close();
    }
  });

  it("loadEffectsFromDir leaves out a repeated member, including an escaped repetition", () => {
    const dir = tempDir("effects");
    const clean = {
      row: { ref: "e1", effectHash: "h", effectClass: "memory.put", timestampMs: 1, actor: "brain-1" },
    };
    writeFileSync(join(dir, "effects.jsonl"), `${JSON.stringify(clean)}\n`);
    assert.equal(loadEffectsFromDir(dir).length, 1);
    writeFileSync(
      join(dir, "effects.jsonl"),
      `${JSON.stringify(clean)}\n{"ref":"junk","\\u0072ef":"e2","row":{"ref":"e2"}}\n`,
    );
    const rows = loadEffectsFromDir(dir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]?.row.ref, "e1");
  });

  it("when the poison write fails the rest of the work file stays, and the next drain finishes it", async () => {
    const dir = tempDir("drain-rest");
    const first: ApprovalCommand = { ref: "a", approverId: "op", atMs: 1, via: "cli" };
    const bad = `{"ref":"x","ref":"y"}`;
    const later: ApprovalCommand = { ref: "b", approverId: "op", atMs: 2, via: "cli" };
    writeFileSync(
      join(dir, "approval-commands.jsonl"),
      `${JSON.stringify(first)}\n${bad}\n${JSON.stringify(later)}\n`,
    );
    const applied: string[] = [];
    await assert.rejects(
      whilePoisonFails(dir, () =>
        drainHeld(dir, async (cmd) => {
          applied.push(cmd.ref);
        }),
      ),
      /EIO/,
    );
    assert.deepEqual(applied, ["a"]);
    const appliedRows = existsSync(join(dir, "approval-commands.applied.jsonl"))
      ? (jsonl(join(dir, "approval-commands.applied.jsonl")) as ApprovalCommand[])
      : [];
    assert.equal(appliedRows.length, 1);
    assert.equal(appliedRows[0]?.ref, "a");
    const left = processingFiles(dir);
    assert.equal(left.length, 1);
    const rest = readFileSync(join(dir, left[0]!), "utf8")
      .split("\n")
      .filter((line) => line !== "");
    assert.equal(rest[0], bad);
    const laterRow = JSON.parse(rest[1]!) as ApprovalCommand;
    assert.equal(laterRow.ref, later.ref);
    assert.equal(laterRow.approverId, later.approverId);

    const appliedAgain: string[] = [];
    await drainHeld(dir, async (cmd) => {
      appliedAgain.push(cmd.ref);
    });
    assert.deepEqual(appliedAgain, ["b"]);
    assert.deepEqual(applied, ["a"]);
    const poison = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ line: string }>;
    assert.equal(poison.length, 1);
    assert.equal(poison[0]?.line, bad);
    const appliedAfter = jsonl(join(dir, "approval-commands.applied.jsonl")) as ApprovalCommand[];
    assert.equal(appliedAfter.filter((row) => row.ref === "a").length, 1);
    assert.equal(appliedAfter.filter((row) => row.ref === "b").length, 1);
    assert.equal(processingFiles(dir).length, 0);
  });

  it("two drains started together apply each command of one processing file once", async () => {
    const dir = tempDir("drain-two");
    const one: ApprovalCommand = { ref: "one", approverId: "op", atMs: 1 };
    const two: ApprovalCommand = { ref: "two", approverId: "op", atMs: 2 };
    writeFileSync(
      join(dir, "approval-commands.processing-1-1"),
      `${JSON.stringify(one)}\n${JSON.stringify(two)}\n`,
    );
    const applied: string[] = [];
    const apply = async (cmd: ApprovalCommand): Promise<void> => {
      applied.push(cmd.ref);
      await new Promise((resolve) => setTimeout(resolve, 30));
    };
    const ledger = new FileLedger(dir);
    try {
      await Promise.all([drainApprovalCommands(dir, apply, ledger), drainApprovalCommands(dir, apply, ledger)]);
    } finally {
      await ledger.close();
    }
    assert.deepEqual([...applied].sort(), ["one", "two"]);
    assert.equal(applied.filter((ref) => ref === "one").length, 1);
    assert.equal(applied.filter((ref) => ref === "two").length, 1);
  });

  it("a drain file named for a dead process is handled once by the next drain", async () => {
    const dir = tempDir("drain-dead");
    const one: ApprovalCommand = { ref: "one", approverId: "op", atMs: 1 };
    const two: ApprovalCommand = { ref: "two", approverId: "op", atMs: 2 };
    writeFileSync(
      join(dir, `approval-commands.drain-${unusedPid()}-deadbeefdeadbeef`),
      `${JSON.stringify(one)}\n${JSON.stringify(two)}\n`,
    );
    const applied: string[] = [];
    await drainHeld(dir, async (cmd) => {
      applied.push(cmd.ref);
    });
    assert.deepEqual(applied, ["one", "two"]);
    assert.equal(applied.filter((ref) => ref === "one").length, 1);
    assert.equal(applied.filter((ref) => ref === "two").length, 1);
    assert.equal(drainFiles(dir).length, 0);
    assert.equal(processingFiles(dir).length, 0);
  });

  it("a drain file named for the running test process is not taken", async () => {
    const dir = tempDir("drain-live");
    const one: ApprovalCommand = { ref: "held", approverId: "op", atMs: 1 };
    const name = `approval-commands.drain-${process.pid}-cafebabecafebabe`;
    writeFileSync(join(dir, name), `${JSON.stringify(one)}\n`);
    const applied: string[] = [];
    await drainHeld(dir, async (cmd) => {
      applied.push(cmd.ref);
    });
    assert.deepEqual(applied, []);
    assert.equal(existsSync(join(dir, name)), true);
    assert.equal(readFileSync(join(dir, name), "utf8"), `${JSON.stringify(one)}\n`);
  });

  it("a putBack that fails writes one stderr line and keeps the file", async () => {
    const dir = tempDir("drain-putback");
    const first: ApprovalCommand = { ref: "a", approverId: "op", atMs: 1, via: "cli" };
    const bad = `{"ref":"x","ref":"y"}`;
    const later: ApprovalCommand = { ref: "b", approverId: "op", atMs: 2, via: "cli" };
    writeFileSync(
      join(dir, "approval-commands.processing-1-1"),
      `${JSON.stringify(first)}\n${bad}\n${JSON.stringify(later)}\n`,
    );
    const origRename = approvalFs.renameSync;
    approvalFs.renameSync = ((from: Parameters<typeof renameSync>[0], to: Parameters<typeof renameSync>[1]) => {
      if (String(from).includes("approval-commands.drain-") && String(to).includes("approval-commands.processing-")) {
        const err = new Error("put-back-blocked") as NodeJS.ErrnoException;
        err.code = "EPERM";
        throw err;
      }
      return origRename(from, to);
    }) as typeof approvalFs.renameSync;
    const chunks: string[] = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      chunks.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    const applied: string[] = [];
    const ledger = new FileLedger(dir);
    try {
      await assert.rejects(
        whilePoisonFails(dir, () =>
          drainApprovalCommands(
            dir,
            async (cmd) => {
              applied.push(cmd.ref);
            },
            ledger,
          ),
        ),
        /EIO/,
      );
    } finally {
      approvalFs.renameSync = origRename;
      process.stderr.write = origWrite;
    }
    assert.deepEqual(applied, ["a"]);
    const lines = chunks
      .join("")
      .split("\n")
      .filter((line) => line.includes("verax-drain:") && line.includes("put-back"));
    assert.equal(lines.length, 1, chunks.join(""));
    const kept = workFiles(dir);
    assert.equal(kept.length, 1, kept.join(","));
    const rest = readFileSync(join(dir, kept[0]!), "utf8")
      .split("\n")
      .filter((line) => line !== "");
    assert.equal(
      rest.some((line) => {
        try {
          return (JSON.parse(line) as ApprovalCommand).ref === later.ref;
        } catch {
          return false;
        }
      }),
      true,
    );
    const appliedAgain: string[] = [];
    try {
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          appliedAgain.push(cmd.ref);
        },
        ledger,
      );
    } finally {
      await ledger.close();
    }
    assert.equal(appliedAgain.includes("b"), true);
  });

  it("a remainder write that fails keeps the original work file", async () => {
    const dir = tempDir("drain-keep");
    const first: ApprovalCommand = {
      ref: "a",
      approverId: "op",
      atMs: 1,
      via: "cli",
      id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    const bad = `{"ref":"x","ref":"y"}`;
    const later: ApprovalCommand = {
      ref: "b",
      approverId: "op",
      atMs: 2,
      via: "cli",
      id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    const original = `${JSON.stringify(first)}\n${bad}\n${JSON.stringify(later)}\n`;
    writeFileSync(join(dir, "approval-commands.processing-1-1"), original);
    const origWriteAtomic = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("remainder-write");
    };
    const applied: string[] = [];
    try {
      await assert.rejects(
        whilePoisonFails(dir, () =>
          drainHeld(dir, async (cmd) => {
            applied.push(cmd.ref);
          }),
        ),
        /remainder-write/,
      );
    } finally {
      approvalFs.writeFileAtomic = origWriteAtomic;
    }
    assert.deepEqual(applied, ["a"]);
    const left = processingFiles(dir);
    assert.equal(left.length, 1, readdirSync(dir).join(","));
    assert.equal(readFileSync(join(dir, left[0]!), "utf8"), original);
  });

  it("with the body running, a decision line rewritten after --from-script queued is poisoned and a clean queue still approves", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy-drain-script"));
    const dir = tempDir("drain-script");
    await withBody(dir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const heldBad = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(heldBad.status, 200, heldBad.text);
      const badRow = lastApproval(dir);
      const heldClean = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "memory.put", arguments: { ...putCall.arguments, id: "n2" } },
      });
      assert.equal(heldClean.status, 200, heldClean.text);
      const cleanRow = loadApprovalsFromDir(dir).find((row) => row.ref !== badRow.ref);
      assert.ok(cleanRow);
      let queuedClean = "";
      const cleanCode = await runApprove(
        ["approve", "--from-script", dir, cleanRow.ref],
        () => undefined,
        (s) => {
          queuedClean += s;
        },
        undefined,
        { elevated: () => false },
      );
      assert.equal(cleanCode, 0, queuedClean);
      await triggerDrain(port, brain);
      assert.equal(pendingStatus(dir, cleanRow.ref), "approved");
      let queued = "";
      const queuedCode = await runApprove(
        ["approve", "--from-script", dir, badRow.ref],
        () => undefined,
        (s) => {
          queued += s;
        },
        undefined,
        { elevated: () => false },
      );
      assert.equal(queuedCode, 0, queued);
      assert.match(queued, /approve-queued/);
      const poisoned = poisonDecisionRequestHash(dir);
      await triggerDrain(port, brain);
      const poison = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ error: string }>;
      assert.equal(poison.some((row) => row.error.includes(decisionName(poisoned.line))), true, JSON.stringify(poison));
      assert.equal(pendingStatus(dir, badRow.ref), "pending");
      assert.equal(pendingStatus(dir, cleanRow.ref), "approved");
    });
  });

  it("with the body running, a decision line rewritten after a locked-ledger queue is poisoned", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy-drain-lock"));
    const dir = tempDir("drain-lock");
    await withBody(dir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(dir);
      let queued = "";
      const queuedCode = await runApprove(
        ["approve", dir, row.ref],
        () => undefined,
        (s) => {
          queued += s;
        },
        { isTTY: true, ask: async () => "yes" },
        { elevated: () => false },
      );
      assert.equal(queuedCode, 0, queued);
      assert.match(queued, /approve-queued/);
      const poisoned = poisonDecisionRequestHash(dir);
      await triggerDrain(port, brain);
      const poison = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ error: string }>;
      assert.equal(poison.some((item) => item.error.includes(decisionName(poisoned.line))), true, JSON.stringify(poison));
      assert.equal(pendingStatus(dir, row.ref), "pending");
    });
  });

  it("with the body running, an inputs line rewritten after the command is queued is poisoned", async () => {
    const approveFile = writeApprovePolicy(tempDir("policy-drain-in"));
    const dir = tempDir("drain-in");
    await withBody(dir, approveFile, async (port, issuer) => {
      const brain = await issuer.sign({ scope: "verax:memory" });
      const held = await postJson(port, "/mcp", brain, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "memory.put", arguments: putCall.arguments },
      });
      assert.equal(held.status, 200, held.text);
      const row = lastApproval(dir);
      let queued = "";
      const queuedCode = await runApprove(
        ["approve", "--from-script", dir, row.ref],
        () => undefined,
        (s) => {
          queued += s;
        },
        undefined,
        { elevated: () => false },
      );
      assert.equal(queuedCode, 0, queued);
      const line = poisonInputsLastValue(dir, row.ref);
      await triggerDrain(port, brain);
      const poison = jsonl(join(dir, "approval-commands.poison.jsonl")) as Array<{ error: string }>;
      assert.equal(poison.some((item) => item.error.includes(inputsName(line))), true, JSON.stringify(poison));
      assert.equal(pendingStatus(dir, row.ref), "pending");
    });
  });

  it("unlocked --from-script and an open-ledger approvePending stop on a repeated decision member", async () => {
    const scriptDir = tempDir("script-open");
    await holdPut(scriptDir, "d-script");
    const poisoned = poisonDecisionRequestHash(scriptDir);
    let err = "";
    const code = await runApprove(
      ["approve", "--from-script", scriptDir, "d-script"],
      (s) => {
        err += s;
      },
      () => undefined,
      undefined,
      { elevated: () => false },
    );
    assert.equal(code, 1, err);
    assert.match(err, new RegExp(`approve-failed:${decisionName(poisoned.line)}`));

    const dir = tempDir("pending-open");
    await holdPut(dir, "d-pending");
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    try {
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "d-pending" && row.claims.decision === "defer");
      assert.ok(defer);
      poisonDecisionRequestHash(dir);
      await assert.rejects(
        () =>
          approvePending({
            ledger,
            now: () => Date.now(),
            nonce: () => "allow-pending",
            ref: "d-pending",
            approverId: "op",
            via: "cli",
            policyHash: defer.claims.policyHash,
            approvals: approvalsLogFor(ledger),
          }),
        (thrown: unknown) => thrown instanceof Error && thrown.message.startsWith("ledger-line-repeated-member:decisions.jsonl:"),
      );
      assert.equal(pendingStatus(dir, "d-pending"), "pending");
    } finally {
      ledger.close();
    }
  });
});

describe("halt-history mismatch still names a repeated member", { concurrency: 1 }, () => {
  it("the mismatch record is written and the skip line appears once over two syncs", async () => {
    const dir = tempDir("halt-mismatch");
    writeFileSync(join(dir, "halted"), "");
    writeFileSync(join(dir, "halt-history.jsonl"), `${JSON.stringify({ action: "halt", atMs: 1, by: "op", via: "cli" })}\n`);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let n = 0;
    const proxy = createProxy({
      policy: loadPolicy({
        version: 1,
        default: "deny",
        rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "read" }],
      }),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(1_700_000_000_000, 10),
      nonce: () => `m-${++n}`,
      inner: async () => ({ content: [{ type: "text" as const, text: "ok" }], isError: false }),
    });
    const chunks: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      chunks.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      await proxy.syncControlRecords();
      writeFileSync(
        join(dir, "halt-history.jsonl"),
        `${JSON.stringify({ action: "halt", atMs: 9, by: "op", via: "cli" })}\n{"action":"halt","atMs":2,"by":"op","by":"forged","via":"cli"}\n`,
      );
      await proxy.syncControlRecords();
      const reasons = (await ledger.decisions()).map((row) => row.claims.reasonCode);
      assert.equal(reasons.includes("halt-history-mismatch"), true);
      const skips = chunks
        .join("")
        .split("\n")
        .filter((line) => line.includes("halt-history skipped"));
      assert.deepEqual(skips, ["verax-proxy: halt-history skipped halt-history.jsonl:2"]);
      await proxy.syncControlRecords();
      const skipsAgain = chunks
        .join("")
        .split("\n")
        .filter((line) => line.includes("halt-history skipped"));
      assert.equal(skipsAgain.length, 1);
    } finally {
      process.stderr.write = orig;
      ledger.close();
    }
  });
});
