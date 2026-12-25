/**
 * The halt history, the revocation list, the taint-clear file and the alarm
 * history and outbox leave out a JSON line or document that repeats a member
 * name. Leaving it out never lets through what a clean file would refuse.
 * Clean files answer as they did.
 */
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { canonical } from "@cedulon/core";

import {
  ALARM_HISTORY,
  ALARM_OUTBOX_DIR,
  hasAlarmDelivery,
  hasAlarmOutbox,
  listAlarmOutbox,
  writeAlarmOutbox,
} from "../packages/body/src/alarm-outbox.ts";
import { historyTail, readHalt } from "../packages/body/src/halt.ts";
import { beginPairing } from "../packages/body/src/operator-pairing.ts";
import { revocationRefusal } from "../packages/body/src/revoke.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { DecisionInputs, Principal, ToolResult } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";
import { assertWithSoftwarePasskey, mintSoftwarePasskey, registerWithSoftwarePasskey } from "./software-passkey.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const issuerScript = join(root, "scripts", "dev-issuer.mjs");
const LISTENING = /dev-issuer listening on http:\/\/127\.0\.0\.1:(\d+)\//;

const haltPolicy = loadPolicy({
  version: 1,
  default: "deny",
  rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "read" }],
});

const taintPolicy = loadPolicy({
  version: 1,
  default: "deny",
  egress: ["mail.example"],
  rules: [
    {
      id: "message-read",
      tool: "message.read",
      requires: ["verax:read"],
      text: "Reading the inbox needs the read scope.",
    },
    {
      id: "message-send",
      tool: "message.send",
      requires: ["verax:act"],
      text: "Sending a message needs the act scope.",
      egress: true,
    },
  ],
});

const actor: Principal = { brain: "brain-1", scopes: new Set(["verax:act", "verax:read"]), jti: "s1" };

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3b2a-${label}-`));
}

function writeLines(path: string, lines: readonly string[]): void {
  writeFileSync(path, lines.map((line) => `${line}\n`).join(""));
}

function captureStderr(): { lines: () => string[]; restore: () => void } {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  return {
    lines: () =>
      chunks
        .join("")
        .split("\n")
        .filter((line) => line !== ""),
    restore: () => {
      process.stderr.write = orig;
    },
  };
}

function inputsFor(dir: string, ref: string): DecisionInputs {
  let found: DecisionInputs | undefined;
  for (const line of readFileSync(join(dir, "inputs.jsonl"), "utf8").split("\n")) {
    if (line === "") continue;
    const row = JSON.parse(line) as { ref?: string; inputs?: DecisionInputs };
    if (row.ref === ref && row.inputs) found = row.inputs;
  }
  if (!found) throw new Error(`inputs-missing:${ref}`);
  return found;
}

function openHaltProxy(dir: string) {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  let n = 0;
  const proxy = createProxy({
    policy: haltPolicy,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: tickingNow(1_700_000_000_000, 10),
    nonce: () => `h-${++n}`,
    inner: async () => ({ content: [{ type: "text" as const, text: "ok" }], isError: false }),
  });
  return { ledger, proxy };
}

async function controlRows(ledger: FileLedger, dir: string) {
  const out: Array<{ subject: string; action: string; by: string; via: string; line: number }> = [];
  for (const d of await ledger.decisions()) {
    if (d.claims.subject !== "verax.halt" && d.claims.subject !== "verax.resume") continue;
    const row = inputsFor(dir, d.claims.ref ?? "").control;
    assert.ok(row);
    out.push({
      subject: d.claims.subject ?? "",
      action: row.action,
      by: row.by,
      via: row.via,
      line: row.line,
    });
  }
  return out;
}

async function revokeRows(ledger: FileLedger, dir: string) {
  const out: Array<{ reason: string; jti: string; action: string }> = [];
  for (const d of await ledger.decisions()) {
    if (d.claims.subject !== "verax.revoke") continue;
    const row = inputsFor(dir, d.claims.ref ?? "").revoke;
    assert.ok(row);
    out.push({ reason: d.claims.reasonCode ?? "", jti: row.jti, action: row.action });
  }
  return out;
}

function jwtJti(token: string): string {
  const part = token.split(".")[1] ?? "";
  const payload = JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as { jti?: string };
  return typeof payload.jti === "string" ? payload.jti : "";
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("free-port")));
        return;
      }
      const port = addr.port;
      server.close(() => resolve(port));
    });
    server.once("error", reject);
  });
}

async function mintOperatorToken(origin: string, passkey: ReturnType<typeof mintSoftwarePasskey>): Promise<string> {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const redirect = "http://127.0.0.1:5173/";
  const signOpt = await fetch(`${origin}/authorize/options`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  const signOptions = (await signOpt.json()) as { challenge?: string };
  assert.equal(signOpt.status, 200);
  assert.ok(signOptions.challenge);
  const assertion = assertWithSoftwarePasskey(passkey, {
    challenge: signOptions.challenge,
    rpID: "localhost",
    origin,
  });
  const signedIn = await fetch(`${origin}/authorize/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      response: assertion,
      response_type: "code",
      client_id: "verax-panel",
      redirect_uri: redirect,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "st",
    }),
  });
  const signedBody = (await signedIn.json()) as { location?: string; error?: string };
  assert.equal(signedIn.status, 200, signedBody.error);
  assert.ok(signedBody.location);
  const authCode = new URL(signedBody.location).searchParams.get("code");
  assert.ok(authCode);
  const tokenRes = await fetch(`${origin}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: authCode,
      redirect_uri: redirect,
      code_verifier: verifier,
      client_id: "verax-panel",
    }),
  });
  const tokenBody = (await tokenRes.json()) as { access_token?: string };
  assert.equal(tokenRes.status, 200);
  assert.ok(tokenBody.access_token);
  return tokenBody.access_token;
}

describe("state logs leave out a repeated member name", () => {
  it("control sync skips a repeated halt line, warns once, and still copies a later resume", async () => {
    const dir = tempDir("halt-sync");
    writeFileSync(join(dir, "halted"), "");
    writeLines(join(dir, "halt-history.jsonl"), [
      JSON.stringify({ action: "halt", atMs: 1, by: "op", via: "cli" }),
      '{"action":"halt","atMs":2,"by":"op","by":"forged","via":"cli"}',
    ]);
    const { ledger, proxy } = openHaltProxy(dir);
    const cap = captureStderr();
    try {
      await proxy.syncControlRecords();
      const first = await controlRows(ledger, dir);
      assert.equal(
        first.some((row) => row.by === "forged"),
        false,
      );
      assert.deepEqual(
        first.map((row) => [row.action, row.by, row.via]),
        [["halt", "op", "cli"]],
      );
      const skips = cap.lines().filter((line) => line.includes("halt-history skipped"));
      assert.deepEqual(skips, ["verax-proxy: halt-history skipped halt-history.jsonl:2"]);
      appendFileSync(
        join(dir, "halt-history.jsonl"),
        `${JSON.stringify({ action: "resume", atMs: 3, by: "op", via: "cli" })}\n`,
      );
      rmSync(join(dir, "halted"), { force: true });
      await proxy.syncControlRecords();
      const second = await controlRows(ledger, dir);
      assert.deepEqual(
        second.map((row) => [row.action, row.by]),
        [
          ["halt", "op"],
          ["resume", "op"],
        ],
      );
      assert.equal(cap.lines().filter((line) => line.includes("halt-history skipped")).length, 1);
    } finally {
      cap.restore();
      ledger.close();
    }
  });

  it("control sync lastAction reads the clean halt, so a repeated halt/resume writes no file halt", async () => {
    const dir = tempDir("halt-last");
    writeFileSync(join(dir, "halted"), "");
    writeLines(join(dir, "halt-history.jsonl"), [
      JSON.stringify({ action: "halt", atMs: 1, by: "op", via: "cli" }),
      '{"action":"halt","action":"resume","atMs":3,"by":"op","via":"cli"}',
    ]);
    const { ledger, proxy } = openHaltProxy(dir);
    try {
      await proxy.syncControlRecords();
      const rows = await controlRows(ledger, dir);
      assert.equal(
        rows.some((row) => row.via === "file"),
        false,
      );
      assert.deepEqual(
        rows.map((row) => [row.action, row.by, row.via, row.line]),
        [["halt", "op", "cli", 0]],
      );
    } finally {
      ledger.close();
    }
  });

  it("body halt: a repeated resume/halt line says nothing about who halted", () => {
    const dir = tempDir("halt-body");
    writeFileSync(join(dir, "halted"), "");
    writeLines(join(dir, "halt-history.jsonl"), [
      JSON.stringify({ action: "halt", atMs: 1, by: "a", via: "cli" }),
      '{"action":"resume","action":"halt","atMs":5,"by":"op","via":"cli"}',
    ]);
    assert.deepEqual(readHalt(dir), {
      halted: true,
      since: { action: "halt", atMs: 1, by: "a", via: "cli" },
    });
  });

  it("revoke sync leaves a repeated jti line out, writes no unrevoke, and the body refuses every token", async () => {
    const dir = tempDir("revoke");
    writeLines(join(dir, "revoked-jti.jsonl"), [JSON.stringify({ jti: "A" })]);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let n = 0;
    const proxy = createProxy({
      policy: haltPolicy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(1_700_000_000_000, 10),
      nonce: () => `r-${++n}`,
      inner: async () => ({ content: [{ type: "text" as const, text: "ok" }], isError: false }),
    });
    const cap = captureStderr();
    try {
      await proxy.syncControlRecords();
      assert.deepEqual(await revokeRows(ledger, dir), [{ reason: "token-revoked", jti: "A", action: "revoke" }]);
      writeLines(join(dir, "revoked-jti.jsonl"), ['{"jti":"A","jti":"B"}']);
      await proxy.syncControlRecords();
      assert.deepEqual(await revokeRows(ledger, dir), [{ reason: "token-revoked", jti: "A", action: "revoke" }]);
      const skips = cap.lines().filter((line) => line.includes("revoke skipped"));
      assert.deepEqual(skips, ["verax-proxy: revoke skipped revoked-jti.jsonl:1"]);
      assert.equal(revocationRefusal(dir, "A"), "revocation-unreadable");
      assert.equal(revocationRefusal(dir, "Z"), "revocation-unreadable");
      appendFileSync(join(dir, "revoked-jti.jsonl"), `${JSON.stringify({ jti: "C" })}\n`);
      await proxy.syncControlRecords();
      assert.deepEqual(
        (await revokeRows(ledger, dir)).map((row) => [row.action, row.jti]),
        [
          ["revoke", "A"],
          ["revoke", "C"],
        ],
      );
      assert.equal(cap.lines().filter((line) => line.includes("revoke skipped")).length, 1);
      writeLines(join(dir, "revoked-jti.jsonl"), [JSON.stringify({ jti: "A" }), JSON.stringify({ jti: "C" })]);
      await proxy.syncControlRecords();
      assert.equal((await revokeRows(ledger, dir)).length, 2);
      writeLines(join(dir, "revoked-jti.jsonl"), [JSON.stringify({ jti: "C" })]);
      await proxy.syncControlRecords();
      assert.deepEqual(
        (await revokeRows(ledger, dir)).map((row) => [row.action, row.jti]),
        [
          ["revoke", "A"],
          ["revoke", "C"],
          ["unrevoke", "A"],
        ],
      );
    } finally {
      cap.restore();
      ledger.close();
    }
  });

  it("a revoke line that names no token refuses every token, and nothing is recorded as let in again", async () => {
    const dir = tempDir("revoke-nameless");
    const file = join(dir, "revoked-jti.jsonl");
    writeLines(file, [JSON.stringify({ jti: "A" })]);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let n = 0;
    const proxy = createProxy({
      policy: haltPolicy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(1_700_000_000_000, 10),
      nonce: () => `n-${++n}`,
      inner: async () => ({ content: [{ type: "text" as const, text: "ok" }], isError: false }),
    });
    const cap = captureStderr();
    try {
      await proxy.syncControlRecords();
      // The name of the member mistyped, or the token alone: each was meant to take A back.
      for (const line of ['{"jit":"A"}', '{"Jti":"A"}', '"A"', '["A"]', "5", "null", "{}", '{"jti":["A"]}', '{"jti":""}', '{"jti":null}']) {
        writeLines(file, [line]);
        assert.equal(revocationRefusal(dir, "A"), "revocation-unreadable", line);
        assert.equal(revocationRefusal(dir, "Z"), "revocation-unreadable", line);
        await proxy.syncControlRecords();
        assert.deepEqual(await revokeRows(ledger, dir), [{ reason: "token-revoked", jti: "A", action: "revoke" }], line);
      }
      assert.equal(cap.lines().filter((line) => line.includes("revoke skipped revoked-jti.jsonl:1")).length, 10);
      writeFileSync(file, `\n${JSON.stringify({ jti: "A" })}\r\n \n`);
      assert.equal(revocationRefusal(dir, "A"), "revoked");
      assert.equal(revocationRefusal(dir, "Z"), null, "an empty line names nobody and hides nobody");
    } finally {
      cap.restore();
      ledger.close();
    }
  });

  it("taint clear: a repeated session line clears nothing; a later clean line still clears", async () => {
    const dir = tempDir("taint");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const seen: string[] = [];
    let n = 0;
    const proxy = createProxy({
      policy: taintPolicy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(1_700_000_000_000, 10),
      nonce: () => `t-${++n}`,
      inner: async (call) => {
        seen.push(call.name);
        return { content: [{ type: "text", text: "ok" }], isError: false } satisfies ToolResult;
      },
    });
    const s1: Principal = { ...actor, jti: "s1" };
    const s2: Principal = { ...actor, jti: "s2" };
    const s3: Principal = { ...actor, jti: "s3" };
    const readCall = { name: "message.read", arguments: {} };
    const cap = captureStderr();
    try {
      await proxy.call(readCall, s1);
      await proxy.call(readCall, s2);
      await proxy.call(readCall, s3);
      writeLines(join(dir, "taint-clear.jsonl"), [
        '{"session":"s1","session":"s2","by":"op","atMs":1}',
        JSON.stringify({ session: "s3", by: "op", via: "cli", atMs: 2 }),
      ]);
      const send1 = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-s1" } },
        s1,
      );
      const send2 = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-s2" } },
        s2,
      );
      const send3 = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-s3" } },
        s3,
      );
      assert.match(send1.content[0]?.text ?? "", /deferred:approval-required:send-s1/);
      assert.match(send2.content[0]?.text ?? "", /deferred:approval-required:send-s2/);
      assert.equal(send3.isError, false);
      assert.equal(send3.content[0]?.text, "ok");
      const rec1 = (await ledger.decisions()).find((d) => d.claims.ref === "send-s1");
      const rec2 = (await ledger.decisions()).find((d) => d.claims.ref === "send-s2");
      assert.equal(rec1?.claims.reasonCode, "session-tainted");
      assert.equal(rec2?.claims.reasonCode, "session-tainted");
      const clears: string[] = [];
      for (const d of await ledger.decisions()) {
        if (d.claims.reasonCode !== "taint-cleared") continue;
        const session = inputsFor(dir, d.claims.ref ?? "").taintClear?.session;
        if (typeof session === "string") clears.push(session);
      }
      assert.deepEqual(clears, ["s3"]);
      const skips = cap.lines().filter((line) => line.includes("taint-clear skipped"));
      assert.deepEqual(skips, ["verax-proxy: taint-clear skipped taint-clear.jsonl:1"]);
      assert.deepEqual(seen, ["message.read", "message.read", "message.read", "message.send"]);
    } finally {
      cap.restore();
      ledger.close();
    }
  });

  it("alarm history and outbox: a repeated member is not a delivery and not a readable envelope", () => {
    const dir = tempDir("alarm");
    const x = "0f0e0d0c-0b0a-4908-8706-050403020100";
    const y = "1f0e0d0c-0b0a-4908-8706-050403020101";
    writeAlarmOutbox(dir, { payload: { eventId: x }, sig: "sig-x" });
    writeLines(join(dir, ALARM_HISTORY), [`{"eventId":"junk","eventId":"${x}"}`]);
    assert.deepEqual(
      listAlarmOutbox(dir).map((row) => row.payload.eventId),
      [x],
    );
    assert.equal(hasAlarmDelivery(dir, x), false);
    writeLines(join(dir, ALARM_HISTORY), [
      `{"eventId":"junk","eventId":"${x}"}`,
      JSON.stringify({ eventId: x, deliveredAtMs: 1 }),
    ]);
    assert.deepEqual(listAlarmOutbox(dir), []);
    assert.equal(hasAlarmDelivery(dir, x), true);
    writeFileSync(
      join(dir, ALARM_OUTBOX_DIR, `${y}.json`),
      `{"payload":{"eventId":"junk","eventId":"${y}"},"sig":"sig-y"}\n`,
    );
    assert.equal(
      listAlarmOutbox(dir).some((row) => row.payload.eventId === y),
      false,
    );
    assert.equal(hasAlarmOutbox(dir, y), false);
  });

  it("dev issuer refuses every bearer while the revocation list holds a repeated member", { timeout: 60_000 }, async () => {
    const stateDir = tempDir("issuer");
    const port = await freePort();
    const origin = `http://127.0.0.1:${port}`;
    const child = spawn(process.execPath, ["--experimental-strip-types", issuerScript, "--out", join(stateDir, "token")], {
      env: {
        ...process.env,
        VERAX_STATE_DIR: stateDir,
        NODE_ENV: "development",
        VERAX_DEV_ISSUER_PORT: String(port),
        VERAX_RP_ID: "localhost",
        VERAX_RP_ORIGINS: origin,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    const closed = new Promise<number>((resolve) => {
      child.once("close", (code) => resolve(code ?? 1));
    });
    try {
      const until = Date.now() + 8_000;
      let bound = "";
      while (Date.now() < until) {
        const match = LISTENING.exec(stderr);
        if (match) {
          bound = match[1] ?? "";
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      assert.equal(bound, String(port), `issuer did not start: ${stderr}`);
      const { code } = beginPairing(stateDir);
      const passkey = mintSoftwarePasskey();
      const opt = await fetch(`${origin}/enroll/options`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code }),
      });
      const options = (await opt.json()) as { challenge?: string; error?: string };
      assert.equal(opt.status, 200, options.error);
      assert.ok(options.challenge);
      const registered = registerWithSoftwarePasskey(passkey, {
        challenge: options.challenge,
        rpID: "localhost",
        origin,
      });
      const enrolled = await fetch(`${origin}/enroll/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code, response: registered }),
      });
      assert.equal(enrolled.status, 200, await enrolled.text());
      const named = await mintOperatorToken(origin, passkey);
      const other = await mintOperatorToken(origin, passkey);
      const namedJti = jwtJti(named);
      const otherJti = jwtJti(other);
      assert.equal(namedJti !== "" && otherJti !== "" && namedJti !== otherJti, true);
      for (const line of [`{"jit":"${namedJti}"}`, `["${namedJti}"]`, "null", "{torn"]) {
        writeFileSync(join(stateDir, "revoked-jti.jsonl"), `${line}\n`);
        const refused = await fetch(`${origin}/revoke`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${other}` },
          body: JSON.stringify({ jti: "should-not-write" }),
        });
        assert.equal(refused.status, 401, line);
      }
      writeFileSync(join(stateDir, "revoked-jti.jsonl"), `{"jti":"other","jti":"${namedJti}"}\n`);
      const namedRevoke = await fetch(`${origin}/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${named}` },
        body: JSON.stringify({ jti: "should-not-write" }),
      });
      assert.equal(namedRevoke.status, 401, await namedRevoke.text());
      const otherRevoke = await fetch(`${origin}/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${other}` },
        body: JSON.stringify({ jti: "should-not-write" }),
      });
      assert.equal(otherRevoke.status, 401, await otherRevoke.text());
      writeFileSync(join(stateDir, "revoked-jti.jsonl"), "");
      const served = await fetch(`${origin}/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${other}` },
        body: JSON.stringify({ jti: "clean-again" }),
      });
      assert.equal(served.status, 200, await served.text());
    } finally {
      child.kill("SIGTERM");
      await closed;
    }
  });

  it("an escaped repeated jti is left out the same way", async () => {
    const dir = tempDir("escaped");
    writeLines(join(dir, "revoked-jti.jsonl"), [JSON.stringify({ jti: "A" })]);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let n = 0;
    const proxy = createProxy({
      policy: haltPolicy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(1_700_000_000_000, 10),
      nonce: () => `e-${++n}`,
      inner: async () => ({ content: [{ type: "text" as const, text: "ok" }], isError: false }),
    });
    try {
      await proxy.syncControlRecords();
      writeLines(join(dir, "revoked-jti.jsonl"), ['{"\\u006a\\u0074\\u0069":"A","jti":"B"}']);
      await proxy.syncControlRecords();
      assert.deepEqual(
        (await revokeRows(ledger, dir)).map((row) => [row.action, row.jti]),
        [["revoke", "A"]],
      );
      assert.equal(revocationRefusal(dir, "A"), "revocation-unreadable");
      assert.equal(revocationRefusal(dir, "B"), "revocation-unreadable");
    } finally {
      ledger.close();
    }
  });

  it("historyTail still hashes the raw newest line", () => {
    const dir = tempDir("tail");
    const line = '{"action":"resume","action":"halt","atMs":5,"by":"op","via":"cli"}';
    writeLines(join(dir, "halt-history.jsonl"), [line]);
    assert.equal(historyTail(dir), createHash("sha256").update(canonical(line), "utf8").digest("hex"));
  });
});
