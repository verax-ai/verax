// A signed record covers what a call asked and what it returned by a digest. Where no digest could be
// taken, the call threw: before its record was written, or after a signed allow and with no effect,
// which leaves a ledger that never verifies again.

import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

import { addCanary, ARGUMENTS_TOO_DEEP, CALL_UNRECORDABLE, createProxy, FileLedger, loadPolicy, MAX_NESTING, sha256Canonical, verifyLedger } from "@verax-ai/proxy";

import { haltBody } from "../packages/body/src/halt.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";

const pems = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
};
const LONE = "cut \ud83d";
const agent = { brain: "agent-a", scopes: new Set(["verax:read", "verax:memory", "verax:act"]) };
const lists = (depth: number): unknown => JSON.parse(`${"[".repeat(depth)}0${"]".repeat(depth)}`);
const objects = (depth: number): unknown => JSON.parse(`${'{"a":'.repeat(depth)}0${"}".repeat(depth)}`);
const note = { id: "n1", source: { uri: "note://a", retrievedAtMs: 1 }, validFromMs: 0, validUntilMs: 4_102_444_800_000 };
const rule = (tool: string, scope: string) => ({ id: tool.replace(".", "-"), tool, requires: [scope], mode: "allow", text: "An agent may do this." });
const rules = [rule("memory.put", "verax:memory"), rule("memory.get", "verax:read"), rule("message.read", "verax:read"), rule("audit.explain", "verax:read")];

type Claims = { ref: string; decision: string; subject: string; reasonCode: string; requestHash: string };
type Answer = { content: { text?: string }[]; isError?: boolean };
const said = (answer: Answer) => answer.content[0]?.text ?? "";
const linesOf = <T>(stateDir: string, file: string): T[] =>
  readFileSync(join(stateDir, file), "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as T);
const claimsOf = (stateDir: string) => linesOf<{ claims: Claims }>(stateDir, "decisions.jsonl").map((row) => row.claims);
type Effect = { row: { ref: string; effectClass: string }; resultHash: string };

/** Every allow has its effect now, not only within the time verify gives a call to finish. */
async function assertWhole(stateDir: string, what: string): Promise<void> {
  const allows = claimsOf(stateDir).filter((claims) => claims.decision === "allow");
  if (allows.length > 0) {
    const effects = new Set(linesOf<Effect>(stateDir, "effects.jsonl").map((effect) => effect.row.ref));
    assert.deepEqual(allows.filter((claims) => !effects.has(claims.ref)).map((claims) => claims.subject), [], `${what}: an allow without its effect`);
  }
  assert.deepEqual((await verifyLedger(stateDir)).problems, [], what);
}

describe("a call or an answer that no signed record can cover", () => {
  let base: string;
  let n = 0;
  before(() => {
    base = mkdtempSync(join(tmpdir(), "verax-unrecordable-"));
  });
  after(() => rmSync(base, { recursive: true, force: true }));

  const fresh = () => {
    const stateDir = join(base, `state-${(n += 1)}`);
    mkdirSync(stateDir, { mode: 0o700 });
    return stateDir;
  };
  const open = (extra: Record<string, unknown> = {}) => {
    const stateDir = fresh();
    const policyFile = join(base, `policy-${n}.json`);
    writeFileSync(policyFile, JSON.stringify({ version: 1, default: "deny", rules, ...extra }));
    const keys = pems();
    return { stateDir, services: createBodyServices({ stateDir, policyFile, recordSigner: keys, effectSigner: keys }) };
  };

  it("refuses arguments nested past the limit with a signed record, for every tool and at every depth", async () => {
    for (const depth of [MAX_NESTING, 700, 1_500, 2_000, 5_000, 50_000]) {
      const { stateDir, services } = open();
      try {
        for (const nested of [lists(depth), objects(depth)]) {
          const calls: [string, Record<string, unknown>][] = [
            ["memory.put", { ...note, body: nested }],
            ["memory.put", { ...note, body: {}, source: { ...note.source, more: nested } }],
            ["memory.get", { id: "n1", more: nested }],
            ["memory.get", { id: "n1", _ref: nested }],
            ["memory.get", { id: "n1", _inputs: [{ id: "n1", versionHash: "h", source: { more: nested } }] }],
            ["audit.explain", { ref: nested }],
            ["no.such.tool", { more: nested }],
          ];
          for (const [name, args] of calls) {
            const answer = await services.proxy.call({ name, arguments: args }, agent);
            assert.match(said(answer), new RegExp(`^denied:${ARGUMENTS_TOO_DEEP}:`), `${name} ${depth}`);
          }
        }
        assert.match(said(await services.proxy.call({ name: "memory.put", arguments: { ...note, body: {} } }, agent)), /versionHash/);
      } finally {
        await services.ledger.close();
      }
      const claims = claimsOf(stateDir);
      assert.equal(claims.length, 15);
      assert.equal(claims[0]!.subject, "memory.put");
      assert.equal(claims[0]!.requestHash, sha256Canonical({ name: "memory.put", tooDeep: true }));
      await assertWhole(stateDir, String(depth));
    }
  });

  it("takes arguments up to the limit as before", async () => {
    const { stateDir, services } = open();
    try {
      // The value sits one level down in the arguments.
      for (const [i, nested] of [lists(MAX_NESTING - 2), objects(MAX_NESTING - 2)].entries()) {
        const args = { ...note, id: `deep-${i}`, body: { nested } };
        assert.match(said(await services.proxy.call({ name: "memory.put", arguments: args }, agent)), /versionHash/);
        const got = JSON.parse(said(await services.proxy.call({ name: "memory.get", arguments: { id: `deep-${i}` } }, agent)));
        assert.deepEqual(got.body, { nested });
      }
    } finally {
      await services.ledger.close();
    }
    await assertWhole(stateDir, "at the limit");
  });

  it("refuses a value that has no canonical form, and a tool name that has none, with a signed record", async () => {
    const { stateDir, services } = open();
    const calls: [name: string, args: unknown, subject: string, reasonCode?: string][] = [
      ["memory.put", { ...note, body: { text: LONE } }, "memory.put"],
      ["memory.put", { ...note, body: { [LONE]: 1 } }, "memory.put"],
      ["memory.put", { ...note, body: { n: JSON.parse("1e400") } }, "memory.put"],
      ["memory.get", { id: LONE }, "memory.get"],
      ["memory.get", { id: "n1", _inputs: [{ id: "n1", versionHash: "h", source: { more: LONE } }] }, "memory.get"],
      ["memory.get", null, "memory.get"],
      [LONE, {}, CALL_UNRECORDABLE],
      [LONE, { more: lists(3_000) }, CALL_UNRECORDABLE, ARGUMENTS_TOO_DEEP],
    ];
    try {
      for (const [name, args, , reasonCode = CALL_UNRECORDABLE] of calls) {
        const answer = await services.proxy.call({ name, arguments: args as Record<string, unknown> }, agent);
        assert.match(said(answer), new RegExp(`^denied:${reasonCode}:`));
      }
    } finally {
      await services.ledger.close();
    }
    const claims = claimsOf(stateDir);
    assert.deepEqual(claims.map((row) => row.subject), calls.map((call) => call[2]));
    assert.equal(claims[0]!.requestHash, sha256Canonical({ name: "memory.put", unrecordable: true }));
    await assertWhole(stateDir, "no canonical form");
  });

  it("keeps the word of a refusal that comes before it", async () => {
    const { stateDir, services } = open({ canary: "deny" });
    try {
      const calls = [{ more: lists(3_000) }, { more: LONE }, { _inputs: [{ id: "n1", versionHash: "h", source: { more: LONE } }] }];
      for (const args of calls) {
        assert.match(said(await services.proxy.call({ name: "memory.get", arguments: args }, agent, () => "token-revoked")), /^denied:token-revoked:/);
      }
      const { value } = addCanary(stateDir, {});
      for (const args of calls) {
        assert.match(said(await services.proxy.call({ name: "memory.get", arguments: { ...args, value } }, agent)), /^denied:canary-exfiltration:/);
      }
      haltBody(stateDir, "operator-1", "cli", Date.now());
      for (const args of calls) {
        assert.match(said(await services.proxy.call({ name: "memory.get", arguments: args }, agent)), /^denied:halted:/);
      }
    } finally {
      await services.ledger.close();
    }
    const recorded = claimsOf(stateDir).filter((row) => row.decision === "deny").map((row) => row.reasonCode);
    for (const word of ["token-revoked", "canary-exfiltration", "halted"]) assert.equal(recorded.filter((code) => code === word).length, 3, word);
    assert.equal(recorded.length, 9);
    await assertWhole(stateDir, "an earlier refusal");
  });

  const answering = (inner: () => unknown) => {
    const stateDir = fresh();
    const keys = pems();
    const ledger = new FileLedger(stateDir, { recordSigner: keys });
    let refs = 0;
    const proxy = createProxy({
      policy: loadPolicy(JSON.stringify({ version: 1, default: "deny", rules })),
      effectSigner: keys,
      ledger,
      now: () => Date.now(),
      nonce: () => `ref-${(refs += 1)}`,
      inner: async () => (await inner()) as never,
    });
    return { stateDir, ledger, ask: () => proxy.call({ name: "message.read", arguments: {} }, agent) as Promise<Answer> };
  };
  const text = (value: string, more: Record<string, unknown> = {}) => ({ content: [{ type: "text", text: value }], ...more });

  it("records the effect of a tool whose answer has no canonical form, and signs the answer that is given", async () => {
    const answers: [string, unknown, unknown][] = [
      ["half a character", text(LONE), text("cut \ufffd")],
      ["in a name", text("ok", { structuredContent: { [LONE]: LONE } }), text("ok", { structuredContent: { "cut \ufffd": "cut \ufffd" } })],
      ["a number past the range", text("ok", { structuredContent: { n: JSON.parse("1e400") } }), text("ok", { structuredContent: { n: null } })],
      ["a member without a value", text("ok", { structuredContent: undefined }), text("ok")],
    ];
    for (const [what, given, wanted] of answers) {
      const { stateDir, ledger, ask } = answering(() => given);
      try {
        assert.deepEqual(await ask(), wanted, what);
      } finally {
        await ledger.close();
      }
      const [effect] = linesOf<Effect>(stateDir, "effects.jsonl");
      assert.equal(effect!.row.effectClass, "message.read", what);
      assert.equal(effect!.resultHash, sha256Canonical(wanted), what);
      await assertWhole(stateDir, what);
    }
  });

  it("withholds an answer that cannot be repaired, and still records that the tool ran", async () => {
    for (const [what, given] of [
      ["too deep", text("ok", { structuredContent: { more: lists(20_000) } })],
      ["nothing", undefined],
      ["null", null],
      ["no content", { ok: true }],
    ] as [string, unknown][]) {
      const { stateDir, ledger, ask } = answering(() => given);
      let answer: Answer;
      try {
        answer = await ask();
      } finally {
        await ledger.close();
      }
      assert.equal(answer.isError, true, what);
      assert.match(said(answer), /^result-unrecordable:/, what);
      const [effect] = linesOf<Effect>(stateDir, "effects.jsonl");
      assert.equal(effect!.row.effectClass, "message.read", what);
      assert.equal(effect!.resultHash, sha256Canonical(answer), what);
      await assertWhole(stateDir, what);
    }
  });

  it("records the effect of a tool that throws words with no canonical form", async () => {
    const { stateDir, ledger, ask } = answering(() => {
      throw new Error(LONE);
    });
    try {
      await assert.rejects(ask(), { message: LONE });
    } finally {
      await ledger.close();
    }
    const [effect] = linesOf<Effect>(stateDir, "effects.jsonl");
    assert.equal(effect!.row.effectClass, "message.read:threw");
    assert.equal(effect!.resultHash, sha256Canonical({ name: "Error", message: "cut \ufffd" }));
    await assertWhole(stateDir, "thrown");
  });
});
