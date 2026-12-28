// Both rows of a halt and of a resume are written by the gate itself. A process
// that ends between the two leaves an allow without an effect, and no caller
// comes back for it: five minutes later `verify` names it, for good. The next
// start writes the row that is missing, word for word as it would have been.
// Every other allow stays as it is.
import assert from "node:assert/strict";
import { appendFileSync, cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, describe, it } from "node:test";

import { approvePending } from "../src/approvals.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { appendTaintClearLine } from "../src/session-taint.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const home = mkdtempSync(join(tmpdir(), "verax-cut-"));
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
const newDir = () => mkdtempSync(join(home, `${(made += 1)}-`));

const realOpen = ledgerFs.open;
const healed = (): void => {
  ledgerFs.open = realOpen;
};
afterEach(healed);
/** From the next effect row on the disk takes no line. */
function endsBeforeTheEffect(): void {
  let ended = false;
  ledgerFs.open = (async (file: string, flags: string) => {
    ended ||= flags === "a" && /[\\/]effects\.jsonl$/.test(file);
    if (ended) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
    return realOpen(file, flags);
  }) as typeof realOpen;
}

const POLICY = loadPolicy({
  version: 1,
  default: "deny",
  egress: ["mail.example"],
  rules: [
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads are allowed." },
    { id: "read", tool: "message.read", requires: ["verax:read"], text: "Reading the inbox is allowed." },
    { id: "send", tool: "message.send", requires: ["verax:read"], text: "Sending is allowed.", egress: true },
    {
      id: "pay",
      tool: "spend",
      requires: ["verax:read"],
      mode: "approve",
      text: "A payment waits for the operator.",
      spend: { currency: "TRY", maxAmountMinor: 5_000, payees: ["shop"], dailyMaxMinor: 6_000 },
    },
  ],
});
const PAYMENT = { amountMinor: 1_000, currency: "TRY", payee: "shop", reference: "r", _ref: "pay" };
const START = 1_700_000_000_000;

function body(dir: string, from: number) {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  let at = from;
  let nonce = 0;
  const now = () => (at += 1);
  const proxy = createProxy({
    policy: POLICY,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now,
    nonce: () => `n-${from - START}-${(nonce += 1)}`,
    inner: async () => ({ content: [{ type: "text", text: "done" }], isError: false }),
  });
  const call = async (name: string, args: Record<string, unknown> = {}): Promise<string> => {
    const { content } = await proxy.call({ name, arguments: args }, { brain: "owner", jti: "tok", scopes: new Set(["verax:read"]) });
    return content.map((part) => ("text" in part ? part.text : part.type)).join();
  };
  const approve = () =>
    approvePending({
      ledger, now, nonce: () => "allow-pay", ref: "pay", approverId: "op", via: "cli", policyHash: POLICY.hash, approvals: proxy.approvals, inputsLog: proxy.inputsLog,
    });
  return { ledger, proxy, call, approve };
}
type Body = ReturnType<typeof body>;

/** What standard error says while `run` runs comes back with it. */
async function heard<T>(run: () => Promise<T>): Promise<{ got: T; said: string }> {
  const real = process.stderr.write;
  let said = "";
  process.stderr.write = ((text: string) => {
    said += text;
    return true;
  }) as typeof process.stderr.write;
  try {
    return { got: await run(), said };
  } finally {
    process.stderr.write = real;
  }
}

/** Runs `last` in a body that ends right before its effect row, and gives the directory it leaves. */
async function cutOff(first: (w: Body, dir: string) => Promise<unknown>, last: (w: Body, dir: string) => Promise<unknown>): Promise<string> {
  const dir = newDir();
  const w = body(dir, START);
  await first(w, dir);
  endsBeforeTheEffect();
  await heard(() => last(w, dir).catch(() => undefined));
  const left = newDir();
  cpSync(dir, left, { recursive: true, filter: (from) => !from.endsWith("ledger.lock") });
  healed();
  await w.ledger.close();
  return left;
}

const linesOf = (dir: string, file: string): string[] => readFileSync(join(dir, file), "utf8").split("\n").filter((line) => line !== "");
/** What is wrong with a ledger, an allow without an effect row included, however new it is. */
async function problemsOf(dir: string): Promise<string[]> {
  const { problems, effectsDeferred } = await verifyLedger(dir, { boundaryAllowanceMs: 0 });
  return [...problems, ...effectsDeferred.map((ref) => `no effect row yet ${ref}`)];
}
const historyLine = (action: "halt" | "resume", atMs: number): string => `${JSON.stringify({ action, atMs, by: "op", via: "cli" })}\n`;
/** As `verax halt` and `verax resume` leave them. */
function halt(dir: string): void {
  writeFileSync(join(dir, "halted"), "{}\n");
  appendFileSync(join(dir, "halt-history.jsonl"), historyLine("halt", START + 100));
}
function resume(dir: string): void {
  rmSync(join(dir, "halted"));
  appendFileSync(join(dir, "halt-history.jsonl"), historyLine("resume", START + 200));
}

const sync = (w: Body) => w.proxy.syncControlRecords();
const send = (w: Body, more = {}) => w.call("message.send", { to: "a@mail.example", text: "hi", ...more });
const clear = (dir: string, atMs = START + 50) => appendTaintClearLine(dir, { session: "tok", by: "op", atMs });
type Act = (w: Body, dir: string) => Promise<unknown>;
const nothing: Act = async () => undefined;
const read: Act = (w) => w.call("message.read");

describe("a body that ended between the two rows of", () => {
  for (const [what, before, act] of [
    ["a halt", nothing, (w, dir) => (halt(dir), sync(w))],
    ["a resume", (w, dir) => (halt(dir), sync(w)), (w, dir) => (resume(dir), sync(w))],
  ] as [string, Act, Act][]) {
    it(`${what} has the row it left out written by the next start, as it would have been`, async () => {
      const left = await cutOff(before, act);
      assert.equal((await problemsOf(left)).length, 1, "the row is not there");

      const whole = newDir();
      const w = body(whole, START);
      await before(w, whole);
      await act(w, whole);
      await w.ledger.close();

      for (const start of [1, 2]) {
        const next = body(left, START + start * 600_000);
        await sync(next);
        await next.ledger.close();
        assert.deepEqual(linesOf(left, "effects.jsonl"), linesOf(whole, "effects.jsonl"), `start ${start}`);
        assert.deepEqual(await problemsOf(left), [], `start ${start}`);
      }
    });
  }
});

describe("a body that ended between the allow and the effect row of", () => {
  for (const [what, first, act, then] of [
    ["a call leaves open what its tool did", nothing, (w) => w.call("memory.get", { id: "a" }), async () => undefined],
    [
      "an approved payment leaves it unauthorized",
      (w) => w.call("spend", PAYMENT),
      (w) => w.approve(),
      async (w) => assert.match(await w.call("spend", PAYMENT), /^denied:spend-reauth-required:/),
    ],
    [
      "a cleared taint leaves the session tainted, until the operator clears it again",
      (w) => w.call("message.read"),
      (w, dir) => (clear(dir), send(w)),
      async (w, dir) => {
        assert.match(await send(w, { _ref: "held" }), /^deferred:approval-required:held/);
        clear(dir, START + 60_050);
        assert.equal(await send(w), "done");
      },
    ],
  ] as [string, Act, Act, Act][]) {
    it(what, async () => {
      const dir = await cutOff(first, act);
      const [open, ...more] = await problemsOf(dir);
      assert.deepEqual([open?.startsWith("no effect row yet "), more], [true, []]);
      const rows = () => (existsSync(join(dir, "effects.jsonl")) ? linesOf(dir, "effects.jsonl") : []);
      const before = rows();
      const next = body(dir, START + 60_000);
      await sync(next);
      assert.deepEqual(rows(), before);
      await then(next, dir);
      await next.ledger.close();
      const ref = open!.slice("no effect row yet ".length);
      assert.match((await problemsOf(dir)).join(), new RegExp(`^(decision-without-effect|no effect row yet) ${ref}$`));
    });
  }
});

describe("a disk that refuses the effect row of a halt while the body goes on", () => {
  it("gets that row once: the one that is owed is not written a second time", async () => {
    const dir = newDir();
    const w = body(dir, START);
    halt(dir);
    let left = 2;
    ledgerFs.open = (async (file: string, flags: string) => {
      if (flags === "a" && /[\\/]effects\.jsonl$/.test(file) && (left -= 1) >= 0) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
      return realOpen(file, flags);
    }) as typeof realOpen;
    await heard(async () => {
      for (let i = 0; i < 4; i += 1) await w.proxy.syncControlRecords();
    });
    resume(dir);
    await w.proxy.syncControlRecords();
    assert.equal(await w.call("memory.get", { id: "a" }), "done");
    assert.deepEqual((await w.ledger.effects()).map(({ row }) => row.effectClass), ["verax.control", "verax.control", "memory.get"]);
    await w.ledger.close();
    assert.deepEqual(await problemsOf(dir), []);
  });
});
