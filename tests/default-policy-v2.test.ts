import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { hostname, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verifyDecisionRecord } from "@cedulon/core";
import { tenantKey } from "@verax-ai/proxy";

import { policyFileRefusal } from "../packages/body/src/config.ts";
import { doctorExit, policyVersionChecks, runDoctor } from "../packages/body/src/doctor.ts";
import { runInitLocal, type InitIo } from "../packages/body/src/init-local.ts";
import { shippedPolicyPath } from "../packages/body/src/shipped-policy.ts";
import { memoryGet, memoryPut } from "../packages/body/src/tools/memory.ts";
import { messageRead } from "../packages/body/src/tools/message.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileLedger, MemoryLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { Principal, ToolCall } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, queuedNonce, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";

// The shipped default is version 2 for a directory that has no policy yet.
// A policy file already on disk is copied nowhere: init and the install
// upgrade path both leave those bytes alone. A call through a shipped rule
// forwards a fake TCKN and IBAN as labels, and the signed decision carries
// the counts and the hash.

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const shippedPath = join(root, "packages", "proxy", "policy", "default.json");

const TCKN = "10000000146";
const EMAIL = "ayse.yilmaz@example.com";
const IBAN = "TR33 0006 1005 1978 6457 8413 26";
/** 13 digits, Luhn-valid. memory.put must keep this number a number. */
const LUHN_MS = 1735689600005;

const NOTE_ARGS = {
  email: "mask",
  "entity-email": "mask",
  phone: "mask",
  tckn: "mask",
  ssn: "mask",
  iban: "mask",
  mrz: "mask",
  name: "mask",
};
const INBOX_RESULT = {
  email: "mask",
  "entity-email": "mask",
  card: "mask",
  ssn: "mask",
  iban: "mask",
  mrz: "mask",
  name: "mask",
};

type ShippedRule = {
  id: string;
  tool: string;
  requires: string[];
  text: string;
  dataClasses: Record<string, string>;
  resultClasses: Record<string, string>;
};

type ShippedDoc = {
  version: number;
  default: string;
  rules: ShippedRule[];
};

function shippedDoc(): ShippedDoc {
  return JSON.parse(readFileSync(shippedPath, "utf8")) as ShippedDoc;
}

function rule(doc: ShippedDoc, tool: string): ShippedRule {
  const found = doc.rules.find((item) => item.tool === tool);
  assert.ok(found, tool);
  return found;
}

function withoutFields(spec: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!spec) return undefined;
  const rest = { ...spec };
  delete rest.fields;
  return rest;
}

function sink(): { io: InitIo; text: () => { out: string; err: string } } {
  let out = "";
  let err = "";
  return {
    io: {
      stdout: { write(s: string) { out += s; return true; } },
      stderr: { write(s: string) { err += s; return true; } },
    },
    text: () => ({ out, err }),
  };
}

describe("the shipped default policy is version 2", () => {
  it("each shipped rule keeps its tool, scope and text, and masks personal-data classes", () => {
    const doc = shippedDoc();
    assert.equal(doc.version, 2);
    assert.equal(doc.default, "deny");
    assert.deepEqual(
      doc.rules.map((item) => [item.id, item.tool, item.requires, item.text]),
      [
        ["memory-get", "memory.get", ["verax:read"], "Reading memory needs the read scope."],
        ["memory-put", "memory.put", ["verax:memory"], "Writing memory needs the memory scope."],
        ["audit-explain", "audit.explain", ["verax:read"], "Reading an explanation needs the read scope."],
        ["message-read", "message.read", ["verax:read"], "Reading the inbox needs the read scope."],
      ],
    );
    assert.equal(rule(doc, "memory.get").dataClasses, undefined);
    assert.equal(rule(doc, "memory.get").resultClasses, undefined);
    assert.deepEqual(withoutFields(rule(doc, "memory.put").dataClasses as Record<string, unknown>), NOTE_ARGS);
    assert.deepEqual((rule(doc, "memory.put").dataClasses as { fields?: unknown }).fields, ["body"]);
    assert.equal(Object.hasOwn(rule(doc, "memory.put").dataClasses, "card"), false);
    assert.equal(rule(doc, "memory.put").resultClasses, undefined);
    assert.equal(rule(doc, "audit.explain").dataClasses, undefined);
    assert.equal(rule(doc, "audit.explain").resultClasses, undefined);
    assert.equal(rule(doc, "message.read").dataClasses, undefined);
    assert.deepEqual(withoutFields(rule(doc, "message.read").resultClasses as Record<string, unknown>), INBOX_RESULT);
    assert.deepEqual((rule(doc, "message.read").resultClasses as { fields?: unknown }).fields, ["text"]);
    assert.equal(loadPolicy(doc).hash.length, 64);
  });

  it("a fresh init --local writes that file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-fresh-"));
    try {
      const s = sink();
      const code = await runInitLocal(["--local", dir], s.io, { quiet: true, noOwnerGrant: true });
      assert.equal(code, 0, s.text().err);
      const via = shippedPolicyPath();
      assert.ok(via);
      assert.equal(resolve(via), resolve(shippedPath));
      const written = readFileSync(join(dir, "policy.json"));
      assert.deepEqual(written, readFileSync(shippedPath));
      const doc = JSON.parse(written.toString("utf8")) as ShippedDoc;
      assert.equal(doc.version, 2);
      assert.equal(rule(doc, "memory.put").dataClasses.tckn, "mask");
      assert.equal(rule(doc, "memory.put").dataClasses.iban, "mask");
      assert.equal(rule(doc, "message.read").resultClasses.iban, "mask");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("init and the install upgrade path leave an existing policy byte for byte", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-keep-"));
    try {
      const policy = join(dir, "policy.json");
      const bytes = Buffer.from(
        '{"version":1,"default":"deny","rules":[{"id":"kept","tool":"memory.get","requires":["verax:read"],"text":"kept-byte-for-byte"}]}\n',
        "utf8",
      );
      writeFileSync(policy, bytes);
      const s = sink();
      const first = await runInitLocal(["--local", dir], s.io, { quiet: true, noOwnerGrant: true });
      assert.equal(first, 0, s.text().err);
      assert.deepEqual(readFileSync(policy), bytes);

      const again = sink();
      const second = await runInitLocal(["--local", dir, "--force"], again.io, {
        quiet: true,
        noOwnerGrant: true,
        installed: true,
      });
      assert.equal(second, 0, again.text().err);
      assert.deepEqual(readFileSync(policy), bytes);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a shipped rule forwards a fake TCKN and IBAN masked, and the decision keeps the counts and the hash", async () => {
    const policy = loadPolicy(shippedDoc());
    const received: ToolCall[] = [];
    const ledger = new MemoryLedger();
    const proxy = createProxy({
      policy,
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: queuedNonce(["r-shipped"]),
      inner: async (call) => {
        received.push(structuredClone({ name: call.name, arguments: call.arguments }));
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const args = {
      id: "note-1",
      body: { text: `loopback ${TCKN} ${IBAN}` },
      validUntilMs: LUHN_MS,
    };
    const principal: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const result = await proxy.call({ name: "memory.put", arguments: args }, principal);
    assert.equal(result.isError, false, result.content[0]?.text);
    assert.equal(received.length, 1);
    const sent = JSON.stringify(received[0]);
    assert.equal(sent.includes(TCKN), false, sent);
    assert.equal(sent.includes("1978 6457"), false, sent);
    assert.equal(received[0]?.arguments.validUntilMs, LUHN_MS);

    const [rec] = await ledger.decisions();
    assert.ok(rec);
    assert.equal(rec.claims.decision, "allow");
    assert.equal(verifyDecisionRecord(rec, RECORD_SIGNER.publicKeyPem), true);
    const inputs = await proxy.inputsLog.get(rec.claims.ref ?? "");
    const masked = inputs?.dataClasses?.masked;
    assert.ok(masked);
    assert.equal(masked.tckn, 1);
    assert.equal(masked.iban, 1);
    assert.equal(inputs?.dataClasses?.forwardedHash, sha256Canonical(received[0]!));
    assert.equal(rec.claims.inputsHash, sha256Canonical(inputs));
    const logged = JSON.stringify({ claims: rec.claims, inputs });
    assert.equal(logged.includes(TCKN), false, logged);
    assert.equal(logged.includes("1978 6457"), false, logged);
  });
});

describe("verax doctor on the policy version", () => {
  it("warns on version 1, says nothing on version 2, and does not change the exit code", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-doctor-"));
    try {
      const v1 = join(dir, "v1.json");
      const v2 = join(dir, "v2.json");
      writeFileSync(v1, JSON.stringify({ version: 1, default: "deny", rules: [] }));
      writeFileSync(v2, readFileSync(shippedPath));
      const onV1 = runDoctor({ VERAX_STATE_DIR: dir, VERAX_POLICY_FILE: v1 }, []);
      const warn = onV1.find((check) => check.id === "policy-version");
      assert.ok(warn);
      assert.equal(warn.level, "warn");
      assert.match(warn.detail, /version 1/);
      assert.match(warn.detail, /masks nothing/);
      assert.match(warn.detail, /Data classes on arguments and results/);
      assert.match(warn.detail, /UPGRADING\.md/);
      assert.equal(
        doctorExit(onV1),
        doctorExit(onV1.filter((check) => check.id !== "policy-version")),
      );

      const onV2 = runDoctor({ VERAX_STATE_DIR: dir, VERAX_POLICY_FILE: v2 }, []);
      assert.equal(onV2.find((check) => check.id === "policy-version"), undefined);

      const missing = runDoctor({ VERAX_STATE_DIR: dir, VERAX_POLICY_FILE: join(dir, "absent.json") }, []);
      assert.equal(missing.find((check) => check.id === "policy-version"), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 0 on a healthy configuration with a version 2 policy", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-doctor-ok-"));
    try {
      const policy = join(dir, "policy.json");
      writeFileSync(policy, readFileSync(shippedPath));
      const checks = runDoctor(
        {
          VERAX_ISSUER: "http://127.0.0.1:8790",
          VERAX_JWKS_URL: "http://127.0.0.1:8790/.well-known/jwks.json",
          VERAX_AUDIENCE: "http://127.0.0.1:8787",
          VERAX_STATE_DIR: dir,
          VERAX_POLICY_FILE: policy,
        },
        ["node", "cli.ts", "doctor"],
      );
      assert.equal(checks.find((check) => check.id === "policy-version"), undefined);
      assert.equal(checks.some((check) => check.level === "fail"), false, JSON.stringify(checks.filter((c) => c.level === "fail")));
      assert.equal(doctorExit(checks), 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a pipe used as the policy path does not hang and does not warn", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-doctor-pipe-"));
    const pipe = `\\\\.\\pipe\\verax-policy-v2-pipe-${process.pid}-${Date.now()}`;
    // The parent holds the pipe. spawnSync blocks this event loop, so a read
    // in the child waits on an accept that never runs. stat does not.
    const server = createServer((socket) => {
      socket.resume();
    });
    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(pipe, () => resolve());
      });
      const doctorUrl = pathToFileURL(join(root, "packages", "body", "src", "doctor.ts")).href;
      const script = [
        `import { policyVersionChecks } from ${JSON.stringify(doctorUrl)};`,
        "const checks = policyVersionChecks({ VERAX_STATE_DIR: process.env.VERAX_STATE_DIR, VERAX_POLICY_FILE: process.env.VERAX_POLICY_FILE });",
        "process.stdout.write(checks.some((check) => check.id === 'policy-version') ? 'warned' : 'silent');",
      ].join("\n");
      const child = spawnSync(
        process.execPath,
        ["--experimental-strip-types", "--input-type=module", "-e", script],
        {
          cwd: root,
          encoding: "utf8",
          timeout: 4_000,
          env: { ...process.env, VERAX_STATE_DIR: dir, VERAX_POLICY_FILE: pipe },
        },
      );
      const childError = child.error as NodeJS.ErrnoException | undefined;
      assert.notEqual(childError?.code, "ETIMEDOUT", `${child.stdout ?? ""} ${child.stderr ?? ""}`);
      assert.equal(child.status, 0, child.stderr ?? "");
      assert.equal(child.stdout, "silent");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a Windows named-pipe path is refused before it is read", () => {
    const name = `verax-absent-${process.pid}`;
    const host = hostname();
    const paths = [
      `\\\\.\\pipe\\${name}`,
      `\\\\.\\PIPE\\${name}`,
      `\\\\?\\pipe\\${name}`,
      `//./pipe/${name}`,
      `//?/pipe/${name}`,
      `\\\\.\\pipe/${name}`,
      `\\\\.\\pipe\\${name}.`,
      `\\\\.\\pipe.\\${name}`,
      `//./Pipe/${name}...`,
      `\\\\localhost\\pipe\\${name}`,
      `\\\\127.0.0.1\\pipe\\${name}`,
      `\\\\${host}\\pipe\\${name}`,
      `\\\\?\\GLOBALROOT\\Device\\NamedPipe\\${name}`,
      `\\\\.\\GLOBALROOT\\Device\\NamedPipe\\${name}`,
      `\\\\?\\UNC\\localhost\\pipe\\${name}`,
      `\\\\.\\\\pipe\\${name}`,
      // Documented as wider than the pipe share: a folder named pipe on a file share.
      `\\\\fileserver\\share\\pipe\\${name}.json`,
    ];
    for (const pipe of paths) {
      assert.equal(
        policyFileRefusal(pipe, { checkReadable: false }),
        `VERAX_POLICY_FILE is not a regular file: ${pipe}`,
        pipe,
      );
    }
    assert.equal(
      policyFileRefusal(`\\\\?\\C:\\no-such-verax-policy-${process.pid}.json`, { checkReadable: false }),
      null,
    );
    // A folder on a drive is a folder, whatever it is called.
    for (const file of [
      `\\\\?\\C:\\no-such-verax-${process.pid}\\pipe\\policy.json`,
      `\\\\?\\C:\\no-such-verax-${process.pid}\\GLOBALROOT\\policy.json`,
      `\\\\.\\C:\\no-such-verax-${process.pid}\\pipe\\policy.json`,
      `//?/c:/no-such-verax-${process.pid}/Pipe/policy.json`,
    ]) {
      assert.equal(policyFileRefusal(file, { checkReadable: false }), null, file);
    }
    // `\\.\` paths are normalized by Windows: `..` can leave the drive for the pipe namespace.
    const escape = `\\\\.\\C:\\..\\pipe\\${name}`;
    assert.equal(policyFileRefusal(escape, { checkReadable: false }), `VERAX_POLICY_FILE is not a regular file: ${escape}`);
  });

  it("runDoctor does not wait on a policy pipe when downstream is set", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-doctor-fifo-"));
    const downstream = join(dir, "downstream.json");
    writeFileSync(downstream, JSON.stringify({ prefix: "child", url: "http://127.0.0.1:9/mcp" }));
    let pipe = "";
    let server: ReturnType<typeof createServer> | undefined;
    try {
      if (process.platform === "win32") {
        pipe = `\\\\.\\pipe\\verax-policy-v2-pipe-${process.pid}-${Date.now()}`;
        server = createServer((socket) => {
          socket.resume();
        });
        await new Promise<void>((resolve, reject) => {
          server!.once("error", reject);
          server!.listen(pipe, () => resolve());
        });
      } else {
        pipe = join(dir, "policy.fifo");
        const made = spawnSync("mkfifo", [pipe], { encoding: "utf8" });
        assert.equal(made.status, 0, made.stderr ?? "");
      }
      const doctorUrl = pathToFileURL(join(root, "packages", "body", "src", "doctor.ts")).href;
      const script = [
        `import { runDoctor } from ${JSON.stringify(doctorUrl)};`,
        "const checks = runDoctor({",
        "  VERAX_STATE_DIR: process.env.VERAX_STATE_DIR,",
        "  VERAX_POLICY_FILE: process.env.VERAX_POLICY_FILE,",
        "  VERAX_DOWNSTREAM: process.env.VERAX_DOWNSTREAM,",
        "}, []);",
        "const doc = checks.find((check) => check.id === 'downstream-document');",
        "process.stdout.write(doc && doc.level === 'ok' ? 'done' : 'bad');",
      ].join("\n");
      const child = spawnSync(
        process.execPath,
        ["--experimental-strip-types", "--input-type=module", "-e", script],
        {
          cwd: root,
          encoding: "utf8",
          timeout: 4_000,
          env: {
            ...process.env,
            VERAX_STATE_DIR: dir,
            VERAX_POLICY_FILE: pipe,
            VERAX_DOWNSTREAM: downstream,
          },
        },
      );
      const childError = child.error as NodeJS.ErrnoException | undefined;
      assert.notEqual(childError?.code, "ETIMEDOUT", `${child.stdout ?? ""} ${child.stderr ?? ""}`);
      assert.equal(child.status, 0, child.stderr ?? "");
      assert.equal(child.stdout, "done");
    } finally {
      const listening = server;
      if (listening) await new Promise<void>((resolve) => listening.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    }
  });
});

describe("the field, number and result wording", () => {
  it("UPGRADING, STATUS and the data-classes note match the field, number and result rules", () => {
    const upgrading = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const design = readFileSync(join(root, "docs", "design", "data-classes.md"), "utf8");
    assert.match(upgrading, /data-class-number:/);
    assert.match(upgrading, /data-class-unlisted-field:/);
    assert.match(upgrading, /one line at a time/);
    assert.match(upgrading, /withheld:result-unlisted-field:/);
    assert.match(status, /adds no further record/);
    assert.doesNotMatch(status, /each gated result leaves its own chained signed decision/);
    assert.match(design, /data-class-number:/);
    assert.match(design, /data-class-unlisted-field:/);
    assert.match(design, /string line/);
    assert.match(upgrading, /result-class-number:/);
    assert.match(upgrading, /data-class-unlisted-field:#/);
    assert.match(upgrading, /result-unlisted-field:#/);
    assert.match(upgrading, /result-depth:64/);
    assert.match(upgrading, /token it was written as/);
    assert.match(upgrading, /name the class only, with no position/);
    assert.match(upgrading, /\\\\\.\\pipe\\/);
    assert.match(upgrading, /until the line is removed/);
    assert.doesNotMatch(upgrading, /verax-unlisted-field-v1/);
    assert.match(status, /data-class-unlisted-field:#/);
    assert.match(status, /result-depth:64/);
    assert.match(status, /token it was written as/);
    assert.match(status, /limit only, with no position/);
    assert.doesNotMatch(status, /This holds for every class the policy masks or blocks/);
    assert.match(status, /result-class-number:/);
    assert.doesNotMatch(status, /verax-unlisted-field-v1/);
    assert.match(design, /result-class-number:/);
    assert.match(design, /data-class-unlisted-field:#/);
    assert.match(design, /token it was\s+written as/);
    assert.match(design, /JSON\.rawJSON\(context\.source\)/);
    assert.match(design, /result-depth/);
    assert.doesNotMatch(design, /verax-unlisted-field-v1/);
    assert.match(design, /until the line is removed/);
  });
});

const READ_NOW = 6_000_000_000;

describe("a shipped rule on the real tools", () => {
  const principal: Principal = {
    brain: "brain-1",
    iss: "http://127.0.0.1:8790",
    scopes: new Set(["verax:memory", "verax:read"]),
  };

  it("memory.put keeps a non-matching id, source and times, and masks only the note", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-mem-"));
    try {
      const policy = loadPolicy(shippedDoc());
      const ledger = new MemoryLedger();
      const id = "note-1";
      const from = 100_000_000;
      const until = 8_000_000_000_000;
      const n = 42;
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["r-mem"]),
        inner: async (call) => memoryPut(call, stateDir, principal),
      });
      const put = await proxy.call(
        {
          name: "memory.put",
          arguments: {
            id,
            source: { ref: "src-1" },
            validFromMs: from,
            validUntilMs: until,
            body: { text: `loopback ${TCKN} ${IBAN}`, n },
          },
        },
        principal,
      );
      assert.equal(put.isError, false, put.content[0]?.text);
      const got = await memoryGet(
        { name: "memory.get", arguments: { id } },
        stateDir,
        () => READ_NOW,
        principal,
      );
      assert.equal(got.isError, false, got.content[0]?.text);
      const stored = JSON.parse(got.content[0]?.text ?? "") as {
        id: string;
        validFromMs: number;
        validUntilMs: number;
        source: { ref: string };
        body: { text: string; n: number };
      };
      assert.equal(stored.id, id);
      assert.strictEqual(stored.validFromMs, from);
      assert.strictEqual(stored.validUntilMs, until);
      assert.equal(stored.source.ref, "src-1");
      assert.strictEqual(stored.body.n, n);
      assert.equal(typeof stored.body.n, "number");
      assert.equal(stored.body.text.includes(TCKN), false, stored.body.text);
      assert.equal(stored.body.text.includes("1978 6457"), false, stored.body.text);
      const [rec] = await ledger.decisions();
      assert.ok(rec);
      const inputs = await proxy.inputsLog.get(rec.claims.ref ?? "");
      assert.equal(rec.claims.inputsHash, sha256Canonical(inputs));
      assert.equal(inputs?.dataClasses?.masked?.tckn, 1);
      assert.equal(inputs?.dataClasses?.masked?.iban, 1);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("message.read stays JSON and keeps ref after masking", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-inbox-"));
    try {
      const row = {
        ref: TCKN,
        id: "5551234567",
        text: `loopback ${TCKN} ${IBAN}`,
      };
      const dir = join(stateDir, "tenants", tenantKey(principal));
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "inbox.jsonl"), `${JSON.stringify(row)}\n`);
      const proxy = createProxy({
        policy: loadPolicy(shippedDoc()),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger: new MemoryLedger(),
        now: tickingNow(),
        nonce: queuedNonce(["r-inbox", "r-inbox-result"]),
        inner: async (call) => messageRead(call, stateDir, principal),
      });
      const res = await proxy.call({ name: "message.read", arguments: {} }, principal);
      assert.equal(res.isError, false, res.content[0]?.text);
      const parsed = JSON.parse(res.content[0]?.text ?? "") as { ref: string; id: string; text: string }[];
      assert.equal(parsed[0]?.ref, TCKN);
      assert.equal(parsed[0]?.id, "5551234567");
      assert.equal(parsed[0]?.text.includes(TCKN), false);
      assert.equal(parsed[0]?.text.includes("1978 6457"), false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("message.read sends each stored number as written, through the shipped gate", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-inbox-num-"));
    try {
      const dir = join(stateDir, "tenants", tenantKey(principal));
      mkdirSync(dir, { recursive: true });
      // Stored as text: JSON.stringify would already have changed these numbers.
      writeFileSync(
        join(dir, "inbox.jsonl"),
        `{"ref":"row-1","text":"mail ayse.yilmaz@example.com","big":9007199254740993,"neg":-0,"exp":3E+2,"huge":1e400}\n`,
      );
      const proxy = createProxy({
        policy: loadPolicy(shippedDoc()),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger: new MemoryLedger(),
        now: tickingNow(),
        nonce: queuedNonce(["r-num", "r-num-result"]),
        inner: async (call) => messageRead(call, stateDir, principal),
      });
      const res = await proxy.call({ name: "message.read", arguments: {} }, principal);
      const text = res.content[0]?.text ?? "";
      assert.equal(res.isError, false, text);
      for (const token of ["9007199254740993", ":-0,", "3E+2", "1e400"]) {
        assert.equal(text.includes(token), true, `${token} missing from ${text}`);
      }
      assert.equal(text.includes("null"), false, text);
      assert.equal(text.includes("ayse.yilmaz@example.com"), false, text);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("message.read with a row nested 80 or 3000 deep is withheld at depth 64, not thrown", async () => {
    for (const depth of [80, 3_000]) {
      const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-inbox-deep-"));
      try {
        const dir = join(stateDir, "tenants", tenantKey(principal));
        mkdirSync(dir, { recursive: true });
        const deep = "[".repeat(depth) + '"ayse.yilmaz@example.com"' + "]".repeat(depth);
        writeFileSync(join(dir, "inbox.jsonl"), `{"ref":"row-1","text":"hi","x":${deep}}\n`);
        const ledger = new MemoryLedger();
        const proxy = createProxy({
          policy: loadPolicy(shippedDoc()),
          recordSigner: RECORD_SIGNER,
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: tickingNow(),
          nonce: queuedNonce([`r-deep-${depth}`, `r-deep-${depth}-result`]),
          inner: async (call) => messageRead(call, stateDir, principal),
        });
        const res = await proxy.call({ name: "message.read", arguments: {} }, principal);
        const text = res.content[0]?.text ?? "";
        assert.equal(res.isError, true, `${depth}: ${text.slice(0, 120)}`);
        assert.match(text, /^withheld:result-depth:64:/, `${depth}: ${text.slice(0, 120)}`);
        const reasons = (await ledger.decisions()).map((rec) => rec.claims.reasonCode);
        assert.ok(reasons.includes("result-depth"), `${depth}: ${JSON.stringify(reasons)}`);
      } finally {
        rmSync(stateDir, { recursive: true, force: true });
      }
    }
  });

  it("a message.read line over the scan cap stays JSON when the text field fits", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-inbox-long-"));
    try {
      const doc = shippedDoc() as ShippedDoc & { scanCharCap?: number };
      doc.scanCharCap = 64;
      const row = { ref: TCKN, id: "5551234567", text: "hello", pad: "x".repeat(40), extra: "y".repeat(40) };
      const dir = join(stateDir, "tenants", tenantKey(principal));
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "inbox.jsonl"), `${JSON.stringify(row)}\n`);
      const proxy = createProxy({
        policy: loadPolicy(doc),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger: new MemoryLedger(),
        now: tickingNow(),
        nonce: queuedNonce(["r-inbox-long"]),
        inner: async (call) => messageRead(call, stateDir, principal),
      });
      const res = await proxy.call({ name: "message.read", arguments: {} }, principal);
      assert.equal(res.isError, false, res.content[0]?.text);
      const parsed = JSON.parse(res.content[0]?.text ?? "") as { ref: string; id: string; text: string }[];
      assert.equal(parsed[0]?.ref, TCKN);
      assert.equal(parsed[0]?.id, "5551234567");
      assert.equal(parsed[0]?.text, "hello");
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("a message.read text field over the scan cap is an error that names the limit", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-inbox-cap-"));
    try {
      const doc = shippedDoc() as ShippedDoc & { scanCharCap?: number };
      doc.scanCharCap = 64;
      const row = { ref: TCKN, text: "y".repeat(80) };
      const dir = join(stateDir, "tenants", tenantKey(principal));
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "inbox.jsonl"), `${JSON.stringify(row)}\n`);
      const ledger = new MemoryLedger();
      const proxy = createProxy({
        policy: loadPolicy(doc),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["r-inbox-cap", "r-inbox-cap-result"]),
        inner: async (call) => messageRead(call, stateDir, principal),
      });
      const res = await proxy.call({ name: "message.read", arguments: {} }, principal);
      assert.equal(res.isError, true);
      assert.match(res.content[0]?.text ?? "", /^withheld:scanCharCap:64:/);
      assert.notEqual(res.content[0]?.text, "[MASKED_PII]");
      const deny = (await ledger.decisions()).find((rec) => rec.claims.reasonCode === "result-scan-cap");
      assert.ok(deny);
      assert.equal(deny.claims.decision, "deny");
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("a mask class in memory.put id never reaches the signed memory-commits record", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-pol-id-"));
    try {
      const policy = loadPolicy(
        JSON.stringify({
          version: 2,
          default: "deny",
          rules: [
            {
              id: "memory-put",
              tool: "memory.put",
              requires: ["verax:memory"],
              text: "Writing memory needs the memory scope.",
              dataClasses: { fields: ["body"], tckn: "mask" },
            },
          ],
        }),
      );
      const ledger = new MemoryLedger();
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["r-id"]),
        inner: async (call) => memoryPut(call, stateDir, principal),
      });
      const put = await proxy.call(
        {
          name: "memory.put",
          arguments: { id: TCKN, source: { ref: "src-1" }, validUntilMs: 10, body: "plain" },
        },
        principal,
      );
      assert.equal(put.isError, true, put.content[0]?.text);
      assert.match(put.content[0]?.text ?? "", /^denied:data-class-unlisted-field:#1:tckn:/);
      assert.equal(put.content[0]?.text?.includes(TCKN), false);
      const [rec] = await ledger.decisions();
      assert.equal(rec?.claims.decision, "deny");
      assert.equal(rec?.claims.reasonCode, "data-class-unlisted-field:#1:tckn");
      assert.equal(verifyDecisionRecord(rec!, RECORD_SIGNER.publicKeyPem), true);
      const commits = join(stateDir, "memory-commits.jsonl");
      const disk = existsSync(commits) ? readFileSync(commits, "utf8") : "";
      assert.equal(disk.includes(TCKN), false, disk);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("an approval file stays free of a mask class outside the listed fields", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-pol-approve-"));
    const ledger = new FileLedger(dir);
    try {
      const policy = loadPolicy(
        JSON.stringify({
          version: 2,
          default: "deny",
          rules: [
            {
              id: "memory-put",
              tool: "memory.put",
              requires: ["verax:memory"],
              mode: "approve",
              text: "Writing memory needs approval.",
              dataClasses: { fields: ["body"], email: "mask" },
            },
          ],
        }),
      );
      let ran = 0;
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["r-ap"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text" as const, text: "ok" }], isError: false };
        },
      });
      const out = await proxy.call(
        {
          name: "memory.put",
          arguments: {
            id: "note-1",
            source: { tags: [EMAIL], nest: { [EMAIL]: "k" } },
            validUntilMs: 10,
            body: "plain",
          },
        },
        principal,
      );
      assert.equal(ran, 0);
      assert.match(out.content[0]?.text ?? "", /^denied:data-class-unlisted-field:#2:email:/);
      assert.equal(out.content[0]?.text?.includes(EMAIL), false);
      assert.equal(out.content[0]?.text?.includes("source"), false);
      const approvals = join(dir, "approvals.jsonl");
      const disk = existsSync(approvals) ? readFileSync(approvals, "utf8") : "";
      assert.equal(disk.includes(EMAIL), false, disk);
    } finally {
      ledger.close();
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  });
});
