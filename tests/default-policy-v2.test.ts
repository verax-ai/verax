import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { verifyDecisionRecord } from "@cedulon/core";

import { doctorExit, runDoctor } from "../packages/body/src/doctor.ts";
import { runInitLocal, type InitIo } from "../packages/body/src/init-local.ts";
import { shippedPolicyPath } from "../packages/body/src/shipped-policy.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { MemoryLedger } from "../packages/proxy/src/ledger.ts";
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
    assert.deepEqual(rule(doc, "memory.put").dataClasses, NOTE_ARGS);
    assert.equal(Object.hasOwn(rule(doc, "memory.put").dataClasses, "card"), false);
    assert.equal(rule(doc, "memory.put").resultClasses, undefined);
    assert.equal(rule(doc, "audit.explain").dataClasses, undefined);
    assert.equal(rule(doc, "audit.explain").resultClasses, undefined);
    assert.equal(rule(doc, "message.read").dataClasses, undefined);
    assert.deepEqual(rule(doc, "message.read").resultClasses, INBOX_RESULT);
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
});
