/**
 * The lock file is read before every write. When it cannot be read, nothing is known about whose it is: the write is
 * refused, and the ledger is not lost.
 */
import { strict as assert } from "node:assert";
import fs, { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { FileLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const dirs: string[] = [];
const newDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "verax-lock-unread-"));
  dirs.push(dir);
  return dir;
};
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
});

const policy = loadPolicy({ version: 1, default: "deny", rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reading needs the read scope." }] });
const caller = { brain: "brain-1", scopes: new Set(["verax:read"]) };

/** While `run` runs, `broken` says for each read of the lock file, counted from 0, which error it meets. Gives how many there were. */
async function whileUnread(dir: string, broken: (n: number) => string | null, run: () => unknown): Promise<number> {
  const lock = join(dir, "ledger.lock");
  const real = fs.readFileSync;
  let n = 0;
  fs.readFileSync = ((path: unknown, ...rest: unknown[]) => {
    const code = path === lock ? broken(n++) : null;
    if (code !== null) throw Object.assign(new Error(`${code}: open '${lock}'`), { code });
    return (real as (...args: unknown[]) => unknown)(path, ...rest);
  }) as typeof fs.readFileSync;
  syncBuiltinESMExports();
  try {
    await run();
  } finally {
    fs.readFileSync = real;
    syncBuiltinESMExports();
  }
  return n;
}

function body(dir: string) {
  let ref = 0;
  const clock = { now: 1_800_000_000_000 };
  const ran: string[] = [];
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  const proxy = createProxy({
    policy,
    ledger,
    effectSigner: EFFECT_SIGNER,
    now: () => clock.now,
    nonce: () => `r-${(ref += 1)}`,
    inner: async (_call, _principal, allowRef) => {
      ran.push(allowRef!);
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
  const call = async (): Promise<string> => {
    try {
      return (await proxy.call({ name: "memory.get", arguments: { id: "a" } }, caller)).content[0]?.text ?? "";
    } catch (err) {
      return (err as Error).message;
    }
  };
  return { ledger, clock, ran, call };
}

const verified = async (dir: string): Promise<string[]> =>
  (await verifyLedger(dir, { publicKeyPem: RECORD_SIGNER.publicKeyPem, effectPublicKeyPem: EFFECT_SIGNER.publicKeyPem })).problems;

describe("a lock file that cannot be read", () => {
  it("costs one call at most, at whichever read it happens, and no call its effect row", async () => {
    const whole = body(newDir());
    assert.equal(await whole.call(), "ok");
    const reads = await whileUnread(whole.ledger.dir, () => null, async () => assert.equal(await whole.call(), "ok"));
    await whole.ledger.close();
    assert.ok(reads > 5, `${reads}`);
    for (let at = 0; at < reads; at += 1) {
      const dir = newDir();
      const { ledger, clock, ran, call } = body(dir);
      assert.equal(await call(), "ok");
      const answers: string[] = [];
      await whileUnread(dir, (n) => (n === at ? "EMFILE" : null), async () => answers.push(await call()));
      // Older than the five minutes for which a missing effect row may still be on its way.
      clock.now += 600_000;
      assert.equal(await call(), "ok", `read ${at}: ${answers.join()}`);
      await ledger.close();
      assert.deepEqual(await verified(dir), [], `read ${at}: ${answers.join()}`);
      const rows = (await ledger.effects()).filter((effect) => effect.row.effectClass === "memory.get").map((effect) => effect.row.ref);
      assert.deepEqual(rows, ran, `read ${at}`);
    }
  });

  it("is waited for when another program has it open", async () => {
    const dir = newDir();
    const { ledger, call } = body(dir);
    await whileUnread(dir, (n) => (n < 3 ? "EBUSY" : null), async () => assert.equal(await call(), "ok"));
    await ledger.close();
    assert.deepEqual(await verified(dir), []);
  });

  it("is left where it is at the end, since it may be another's", async () => {
    const dir = newDir();
    const { ledger, call } = body(dir);
    assert.equal(await call(), "ok");
    await whileUnread(dir, () => "EIO", () => ledger.close());
    assert.ok(existsSync(join(dir, "ledger.lock")));
  });

  it("is not said to be held, nor to be free", async () => {
    const dir = newDir();
    const { ledger } = body(dir);
    await whileUnread(dir, () => "EIO", () => assert.equal(ledger.lockStatus(), "unknown"));
    assert.equal(ledger.lockStatus(), "held");
    await ledger.close();
  });
});

describe("a lock", () => {
  const ends: [string, (lock: string, mine: string) => void][] = [
    ["that names another", (lock, mine) => writeFileSync(lock, mine.replace(/"token":"[^"]+"/, '"token":"another"'))],
    ["that is gone", (lock) => rmSync(lock)],
    ["that is no lock", (lock) => writeFileSync(lock, "{")],
  ];
  for (const [what, change] of ends) {
    it(`${what} ends the ledger for good`, async () => {
      const dir = newDir();
      const { ledger, call } = body(dir);
      assert.equal(await call(), "ok");
      const lock = join(dir, "ledger.lock");
      const mine = fs.readFileSync(lock, "utf8");
      change(lock, mine);
      assert.equal(await call(), "ledger-lost-lock");
      writeFileSync(lock, mine);
      assert.equal(await call(), "ledger-lost-lock");
      await ledger.close();
    });
  }
});
