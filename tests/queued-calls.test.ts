// A batch is let in by one look at its bearer, and its calls then wait for each other: for their
// turn to be decided, and once more for the turn of their tenant's items. What ends while they
// wait has to reach the ones still waiting.

import assert from "node:assert/strict";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { diskProbe, FileLedger, tenantKey, verifyLedger } from "@verax-ai/proxy";

import { haltBody } from "../packages/body/src/halt.ts";
import { MemoryStore } from "../packages/body/src/memory-store.ts";
import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";

const policyFile = join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "proxy", "policy", "default.json");
const audience = "http://127.0.0.1/verax-test";
const CALLS = 12;

type Answer = { id: number; error?: unknown; result?: { isError?: boolean; content: { text?: string }[] } };

describe("calls that wait behind others", () => {
  let issuer: Awaited<ReturnType<typeof startDevIssuer>>;
  let stateDir: string;
  let server: Awaited<ReturnType<typeof listen>>;

  before(async () => {
    issuer = await startDevIssuer(0, audience);
    stateDir = mkdtempSync(join(tmpdir(), "verax-queued-"));
    if (process.platform !== "win32") chmodSync(stateDir, 0o700);
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await issuer.close();
    rmSync(stateDir, { recursive: true, force: true });
  });

  const rows = <T>(name: string): T[] => {
    const file = join(stateDir, name);
    if (!existsSync(file)) return [];
    return readFileSync(file, "utf8").split("\n").slice(0, -1).map((line) => JSON.parse(line) as T);
  };
  /** What the calls left in the ledger since `from`, without the records of the revocation and the halt. */
  const since = (from: { decisions: number; effects: number }) => ({
    decisions: rows<{ claims: { decision: string; reasonCode: string; effectClass?: string } }>("decisions.jsonl")
      .slice(from.decisions)
      .filter(({ claims }) => claims.effectClass !== "verax.control")
      .map(({ claims }) => `${claims.decision}/${claims.reasonCode}`),
    effects: rows<{ row: { effectClass: string } }>("effects.jsonl").slice(from.effects).map(({ row }) => row.effectClass).filter((name) => name !== "verax.control"),
  });
  const counts = () => ({ decisions: rows("decisions.jsonl").length, effects: rows("effects.jsonl").length });
  const times = (n: number, word: string): string[] => Array.from({ length: n }, () => word);

  async function until(what: string, holds: () => boolean): Promise<void> {
    for (const end = performance.now() + 30_000; !holds(); ) {
      assert.ok(performance.now() < end, what);
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
  }

  /** `more` gives the arguments of a call something of their own. Without it each call is about its own item. */
  async function send(token: string, kind: string, calls = CALLS, more?: () => Record<string, unknown>): Promise<{ status: number; answers: string[] }> {
    const res = await fetch(`http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(
        Array.from({ length: calls }, (_, id) => ({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: {
            name: "memory.put",
            arguments: { id: `${kind}-${id}`, body: "x", source: { kind: "test" }, validUntilMs: 4_102_444_800_000, ...more?.() },
          },
        })),
      ),
    });
    const text = await res.text();
    if (res.status !== 200) return { status: res.status, answers: [] };
    const got = (JSON.parse(text) as Answer[]).sort((a, b) => a.id - b.id);
    assert.deepEqual(got.map(({ id }) => id), Array.from({ length: calls }, (_, id) => id), "each call has its answer");
    return {
      status: res.status,
      answers: got.map(({ error, result }) => {
        assert.ok(result && error === undefined, JSON.stringify(error));
        const said = result.content[0]?.text ?? "";
        return result.isError ? said.split(":").slice(0, 2).join(":") : "ran";
      }),
    };
  }

  /** Holds the first call at its decision until every call waits behind it, then runs `change` and lets go. */
  async function whileUndecided(token: string, kind: string, change: () => void, settled = () => true) {
    const { appendDecisionChained } = FileLedger.prototype;
    const { freeBytes } = diskProbe;
    let looks = 0;
    let letGo = (): void => {};
    const held = new Promise<void>((resolve) => (letGo = resolve));
    diskProbe.freeBytes = (dir) => {
      looks += 1;
      return freeBytes(dir);
    };
    FileLedger.prototype.appendDecisionChained = async function (this: FileLedger, ...args) {
      await held;
      return appendDecisionChained.apply(this, args);
    } as typeof appendDecisionChained;
    try {
      const sent = send(token, kind);
      // One look for each call before it waits, and one for the first when its turn has come.
      await until("the calls did not all come to wait", () => looks >= CALLS + 1);
      diskProbe.freeBytes = freeBytes;
      change();
      letGo();
      const got = await sent;
      await until("the calls did not all end", settled);
      return got;
    } finally {
      letGo();
      FileLedger.prototype.appendDecisionChained = appendDecisionChained;
      diskProbe.freeBytes = freeBytes;
    }
  }

  /** Holds the items of the tenant until every call has come to them, then runs `change` and lets go. */
  async function whileAllowed(
    kind: string,
    change: () => void,
    sending: () => ReturnType<typeof send>,
    arrived = (from: ReturnType<typeof counts>) => since(from).decisions.length === CALLS,
  ) {
    const from = counts();
    let letGo = (): void => {};
    const held = new Promise<void>((resolve) => (letGo = resolve));
    const tenant = tenantKey({ brain: "brain-1", iss: issuer.issuer });
    const holding = MemoryStore.prototype.withTenantLock.call({ stateDir } as MemoryStore, tenant, () => held);
    try {
      const sent = sending();
      await until(`the calls did not all arrive: ${kind}`, () => arrived(from));
      change();
      letGo();
      return await sent;
    } finally {
      letGo();
      await holding;
    }
  }

  const revoke = (token: string) => () => {
    const { jti } = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as { jti: string };
    appendFileSync(join(stateDir, "revoked-jti.jsonl"), `${JSON.stringify({ jti })}\n`);
  };
  const written = (kind: string) => rows<{ payload: { id: string } }>("memory-commits.jsonl").filter(({ payload }) => payload.id.startsWith(kind)).length;

  it("lets a batch run whose token holds", async () => {
    const from = counts();
    assert.deepEqual(await send(await issuer.sign(), "plain"), { status: 200, answers: times(CALLS, "ran") });
    assert.deepEqual(since(from), { decisions: times(CALLS, "allow/allow"), effects: times(CALLS, "memory.put") });
    assert.equal(written("plain"), CALLS);
  });

  it("runs no call of a token that is revoked while they wait to be decided", async () => {
    const from = counts();
    const token = await issuer.sign();
    const got = await whileUndecided(token, "revoked", revoke(token));
    assert.deepEqual(got, { status: 200, answers: times(CALLS, "denied:bearer-revoked") });
    const { decisions, effects } = since(from);
    // The first had its allow under way. It did not run either, and its row says so.
    assert.deepEqual(effects, ["memory.put:halted"]);
    assert.deepEqual(decisions, ["allow/allow", ...times(CALLS - 1, "deny/bearer-revoked")]);
    assert.equal(written("revoked"), 0);
  });

  it("runs no call of a token that runs out while they wait to be decided", async () => {
    const from = counts();
    const { now } = Date;
    try {
      const got = await whileUndecided(await issuer.sign(), "expired", () => {
        Date.now = () => now() + 601_000;
      });
      assert.deepEqual(got, { status: 200, answers: times(CALLS, "denied:bearer-expired") });
    } finally {
      Date.now = now;
    }
    assert.deepEqual(since(from), { decisions: ["allow/allow", ...times(CALLS - 1, "deny/bearer-expired")], effects: ["memory.put:halted"] });
    assert.equal(written("expired"), 0);
  });

  it("runs no further call when the disk fills up while they wait", async () => {
    const from = counts();
    const { freeBytes } = diskProbe;
    let full = false;
    diskProbe.freeBytes = (dir) => (full && dir === stateDir ? 0 : freeBytes(dir));
    try {
      const got = await whileUndecided(await issuer.sign(), "full", () => {
        full = true;
      });
      assert.deepEqual(got, { status: 200, answers: ["ran", ...times(CALLS - 1, "denied:ledger-disk-low")] });
    } finally {
      diskProbe.freeBytes = freeBytes;
    }
    assert.deepEqual(since(from), { decisions: ["allow/allow", ...times(CALLS - 1, "deny/ledger-disk-low")], effects: ["memory.put"] });
    assert.equal(written("full"), 1);
  });

  it("answers 507 when neither the refusal of a revoked token nor its count can be written", async () => {
    const from = counts();
    const token = await issuer.sign();
    const metrics = join(stateDir, "metrics.json");
    rmSync(metrics, { force: true });
    mkdirSync(metrics);
    let refused = 0;
    try {
      const got = await whileUndecided(
        token,
        "unwritten",
        () => {
          revoke(token)();
          FileLedger.prototype.appendDecisionChained = async () => {
            refused += 1;
            throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
          };
        },
        () => refused === CALLS - 1,
      );
      assert.deepEqual(got, { status: 507, answers: [] });
    } finally {
      rmSync(metrics, { recursive: true });
    }
    assert.deepEqual(since(from), { decisions: ["allow/allow"], effects: ["memory.put:halted"] });
    assert.equal(written("unwritten"), 0);
  });

  it("tells a retry that waited for a call which then did not run that it did not run", async () => {
    const token = await issuer.sign();
    const from = counts();
    const { freeBytes } = diskProbe;
    let looks = 0;
    diskProbe.freeBytes = (dir) => {
      looks += 1;
      return freeBytes(dir);
    };
    try {
      // Two looks for each: the second call has had its turn too, and waits for the first.
      const got = await whileAllowed(
        "retry",
        revoke(token),
        () => send(token, "retry", 2, () => ({ id: "retry", _ref: "retry-1" })),
        () => looks >= 4 && since(from).decisions.length === 1,
      );
      assert.deepEqual(got, { status: 200, answers: ["denied:bearer-revoked", "denied:not-run-halted"] });
    } finally {
      diskProbe.freeBytes = freeBytes;
    }
    assert.deepEqual(since(from), { decisions: ["allow/allow"], effects: ["memory.put:halted"] });
    assert.equal(written("retry"), 0);
  });

  it("runs no allowed call that still waits for its tenant's items when its token is revoked or the body is halted", async () => {
    const token = await issuer.sign();
    for (const [kind, word, change] of [
      ["late", "bearer-revoked", revoke(token)],
      ["halt", "halted", () => void haltBody(stateDir, "tester", "cli")],
    ] as const) {
      const from = counts();
      const caller = kind === "late" ? token : await issuer.sign();
      const got = await whileAllowed(kind, change, () => send(caller, kind));
      assert.deepEqual(got, { status: 200, answers: times(CALLS, `denied:${word}`) }, kind);
      assert.deepEqual(since(from).effects, times(CALLS, "memory.put:halted"), kind);
      assert.equal(written(kind), 0, kind);
    }
  });

  it("leaves a ledger that verifies", async () => {
    const { ok, problems } = await verifyLedger(stateDir);
    assert.deepEqual({ ok, problems }, { ok: true, problems: [] });
  });
});
