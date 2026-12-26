/**
 * Three files say by being there that something is closed: the halt switch, the revoked tokens and the operator's
 * passkeys. When the disk cannot say whether one is there, it is taken to be. And no file is written anew, and no call
 * run again, because the disk could not say that there was one before.
 */
import { strict as assert } from "node:assert";
import fs, { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { gateApprovalSignature } from "../packages/body/src/approval-signature.ts";
import { gateControlSignature } from "../packages/body/src/control-signature.ts";
import {
  credentialsPath,
  credentialsReadable,
  findCredential,
  removeCredential,
  saveCredential,
  updateCounter,
  type StoredCredential,
} from "../packages/body/src/operator-credentials.ts";
import { haltBody, haltShown, resumeBody, runResume } from "../packages/body/src/halt.ts";
import { runInitLocal } from "../packages/body/src/init-local.ts";
import { foreignFileRefusal, secondNameRefusal } from "../packages/body/src/install.ts";
import { resolveHeadDir } from "../packages/body/src/keys.ts";
import { memoryHeadPath, openMemoryStoreSync } from "../packages/body/src/memory-store.ts";
import { beginPairing, checkPairing, consumePairing, pairingPath } from "../packages/body/src/operator-pairing.ts";
import { revocationRefusal } from "../packages/body/src/revoke.ts";
import { markEnded, markStarted, startedWithoutEnd } from "../packages/proxy/src/in-flight-log.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { clearProcessHalted, markProcessHalted } from "../packages/proxy/src/process-halt.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const dirs: string[] = [];
const newDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "verax-unseen-"));
  dirs.push(dir);
  return dir;
};
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
});

/** While `run` runs, the disk fails the first `times` looks at `path`. */
async function unseen<T>(path: string, run: () => T | Promise<T>, code = "EIO", times = Infinity): Promise<T> {
  const open = fs as unknown as Record<string, (path: unknown, ...rest: unknown[]) => unknown>;
  const real = { existsSync: open.existsSync!, lstatSync: open.lstatSync!, readFileSync: open.readFileSync!, statSync: open.statSync! };
  let looks = 0;
  const failing = (look: (path: unknown, ...rest: unknown[]) => unknown) => (at: unknown, ...rest: unknown[]) => {
    if (at === path && ++looks <= times) throw Object.assign(new Error(`${code}: '${path}'`), { code });
    return look(at, ...rest);
  };
  open.existsSync = (at) => !(at === path && looks < times) && real.existsSync(at);
  open.lstatSync = failing(real.lstatSync);
  open.readFileSync = failing(real.readFileSync);
  open.statSync = failing(real.statSync);
  syncBuiltinESMExports();
  try {
    return await run();
  } finally {
    Object.assign(open, real);
    syncBuiltinESMExports();
  }
}

/** A proxy with a ledger of its own in `dir`. `call` reads an item and gives the text of the answer. */
function proxyOn(dir: string, pieceMaxRows = 100) {
  const ran: string[] = [];
  let ref = 0;
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
  const proxy = createProxy({
    policy: loadPolicy({ version: 1, default: "deny", rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reading needs the read scope." }] }),
    ledger,
    effectSigner: EFFECT_SIGNER,
    now: () => 1_800_000_000_000 + ref,
    nonce: () => `r-${(ref += 1)}`,
    inner: async (call) => {
      ran.push(call.name);
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
  const call = async (): Promise<string> =>
    (await proxy.call({ name: "memory.get", arguments: { id: "a" } }, { brain: "brain-1", scopes: new Set(["verax:read"]) })).content[0]?.text ?? "";
  return { call, ledger, ran };
}

describe("whoever asks whether the body is halted", () => {
  it("is told what the gate does, and why when no switch is seen", async () => {
    const dir = newDir();
    const file = join(dir, "halted");
    assert.deepEqual(haltShown(dir), { halted: false });
    assert.deepEqual(await unseen(file, () => haltShown(dir)), { halted: true, switch: "unreadable" });
    // Nothing is resumed that is not seen, and nobody is told that it was, or that there was nothing to resume.
    assert.deepEqual(await unseen(file, () => resumeBody(dir, "op", "http")), { halted: true, switch: "unreadable" });
    writeFileSync(join(dir, "decisions.jsonl"), "");
    const said: string[] = [];
    assert.equal(await unseen(file, () => runResume(dir, (text) => said.push(text))), 1);
    assert.match(said.join(""), /^resume-failed: switch-unreadable/);
    // A folder in the place of the switch: the halt is in this process alone.
    mkdirSync(file);
    markProcessHalted(dir);
    try {
      assert.deepEqual(haltShown(dir), { halted: true, switch: "unwritten" });
    } finally {
      clearProcessHalted(dir);
      rmSync(file, { recursive: true });
    }
    writeFileSync(file, "");
    assert.deepEqual(haltShown(dir), { halted: true });
  });
});

describe("a file that closes something and cannot be looked at", () => {
  it("is a halt: no tool runs, and it runs again once the disk can say that there is none", async () => {
    const dir = newDir();
    const { call, ledger, ran } = proxyOn(dir);
    const halted = join(dir, "halted");
    const said: string[] = [];
    const write = process.stderr.write;
    process.stderr.write = ((text: string) => said.push(text) > 0) as typeof process.stderr.write;
    try {
      assert.equal(await call(), "ok");
      await unseen(halted, async () => {
        assert.match(await call(), /^denied:halted:/);
        assert.match(await call(), /^denied:halted:/);
      });
      assert.equal(ran.length, 1);
      assert.equal(await call(), "ok");
      assert.match(await unseen(halted, call), /^denied:halted:/);
    } finally {
      process.stderr.write = write;
    }
    const once = `verax-proxy: ${halted} cannot be looked at (EIO): no tool runs until it can\n`;
    assert.deepEqual(said, [once, once]);
    await ledger.close();
  });

  it("is no halt and no resume in the signed records, which are of what was seen", async () => {
    const dir = newDir();
    const { call, ledger } = proxyOn(dir);
    const halted = join(dir, "halted");
    const signed = (): string[] =>
      readFileSync(join(dir, "decisions.jsonl"), "utf8")
        .split("\n")
        .filter((line) => line !== "")
        .map((line) => (JSON.parse(line) as { claims: { subject: string } }).claims.subject)
        .filter((subject) => subject.startsWith("verax."));
    assert.match(await unseen(halted, call), /^denied:halted:/);
    assert.deepEqual([await call(), signed()], ["ok", []]);
    haltBody(dir, "operator", "cli");
    for (const ask of [call, () => unseen(halted, call), () => unseen(halted, call), call]) {
      assert.match(await ask(), /^denied:halted:/);
      assert.deepEqual(signed(), ["verax.halt"]);
    }
    rmSync(halted);
    assert.deepEqual([await call(), signed()], ["ok", ["verax.halt", "verax.resume"]]);
    await ledger.close();
  });

  it("is a revocation of every token", async () => {
    const dir = newDir();
    assert.equal(revocationRefusal(dir, "token-1"), null);
    const list = join(dir, "revoked-jti.jsonl");
    assert.equal(await unseen(list, () => revocationRefusal(dir, "token-1")), "revocation-unreadable");
    writeFileSync(list, `${JSON.stringify({ jti: "token-2" })}\n`);
    assert.deepEqual([revocationRefusal(dir, "token-1"), revocationRefusal(dir, "token-2")], [null, "revoked"]);
    // Another program has it open for a moment.
    assert.equal(await unseen(list, () => revocationRefusal(dir, "token-1"), "EBUSY", 3), null);
    assert.equal(await unseen(list, () => revocationRefusal(dir, "token-2"), "EBUSY", 3), "revoked");
  });

  it("is a passkey: nothing is approved or resumed without a signature", async () => {
    const dir = newDir();
    const env = { VERAX_RP_ID: "localhost", VERAX_RP_ORIGINS: "http://localhost:8787" };
    const approve = () => gateApprovalSignature({ stateDir: dir, env, assertion: undefined, ref: "r-1", requestHash: "h", deferRecordHash: "d" });
    const resume = () => gateControlSignature({ stateDir: dir, env, action: "resume", assertion: undefined });
    assert.deepEqual([await approve(), resume()], [{ ok: true }, { ok: true }]);
    const refused = await unseen(credentialsPath(dir), async () => [await approve(), resume()]);
    assert.deepEqual(refused, [
      { ok: false, status: 403, error: "approve-signature-required" },
      { ok: false, status: 403, error: "resume-signature-required" },
    ]);
  });
});

describe("a file that is there and cannot be looked at", () => {
  it("keeps its rows when the ledger goes on in the next piece", async () => {
    // The first piece is full with its second decision. The effect of that call is in the next one.
    for (const [name, rows] of [["decisions.jsonl", 2], ["effects.jsonl", 1], ["inputs.jsonl", 2], ["evidence-copy/decisions.jsonl", 2], ["evidence-copy/effects.jsonl", 1]] as const) {
      const dir = newDir();
      const { call, ledger } = proxyOn(dir, 2);
      const path = join(dir, name);
      const { existsSync } = fs;
      Object.assign(fs, { existsSync: (at: string) => at !== path && existsSync(at) });
      syncBuiltinESMExports();
      try {
        for (let n = 0; n < 3; n += 1) assert.equal(await call(), "ok");
      } finally {
        Object.assign(fs, { existsSync });
        syncBuiltinESMExports();
        await ledger.close();
      }
      assert.equal(existsSync(join(dir, "pieces")), true, "the ledger went on in the next piece");
      assert.equal(readFileSync(path, "utf8").split("\n").length - 1, rows, name);
    }
  });

  it("is a call that may have started, so nothing runs it again", async () => {
    const dir = newDir();
    assert.equal(startedWithoutEnd(dir, "r-1"), false);
    assert.equal(markStarted(dir, "r-1", "spend"), true);
    const mark = join(dir, "in-flight", readdirSync(join(dir, "in-flight"))[0]!);
    assert.deepEqual([startedWithoutEnd(dir, "r-1"), await unseen(mark, () => startedWithoutEnd(dir, "r-1"))], [true, true]);
    markEnded(dir, "r-1");
    assert.equal(startedWithoutEnd(dir, "r-1"), false);
  });

  it("is no reason to sign a new head for the memory", async () => {
    const dir = newDir();
    const open = () => openMemoryStoreSync({ stateDir: dir, ...RECORD_SIGNER });
    await open().put({ tenantKey: "t", id: "a", body: 1, source: 1, validFromMs: 1, validUntilMs: 2, putRef: "r-1", quotaBytes: 1_000 });
    const head = memoryHeadPath(dir, resolveHeadDir(dir));
    const before = readFileSync(head, "utf8");
    rmSync(join(dir, "memory-commits.jsonl"));
    assert.equal((await unseen(head, open)).historyUnavailable, true);
    assert.equal(readFileSync(head, "utf8"), before);
    assert.equal(open().historyUnavailable, true);
  });

  it("is an enrolment code that is spent like any other", async () => {
    const dir = newDir();
    const { code } = beginPairing(dir);
    assert.deepEqual(checkPairing(dir, code), { ok: true });
    await unseen(pairingPath(dir), () => consumePairing(dir));
    assert.deepEqual(checkPairing(dir, code), { ok: false, reason: "burned" });
  });

  it("is a policy that a setup does not write over with the one it ships", async () => {
    const setUp = (dir: string) => runInitLocal(["--local", dir], { stdout: { write: () => true }, stderr: { write: () => true } }, { quiet: true, noOwnerGrant: true });
    const dir = newDir();
    const file = join(dir, "policy.json");
    writeFileSync(file, "the operator's own");
    await assert.rejects(unseen(file, () => setUp(dir)), /EIO/);
    assert.deepEqual([readFileSync(file, "utf8"), readdirSync(dir)], ["the operator's own", ["policy.json"]]);
    // A link to a place that is not there now, such as a volume that is not mounted yet.
    const linked = newDir();
    symlinkSync(join(linked, "later"), join(linked, "policy.json"), "junction");
    assert.equal(await setUp(linked), 0);
    assert.equal(lstatSync(join(linked, "policy.json")).isSymbolicLink(), true);
  });

  it("is not passed over where an uninstall or an upgrade asks whose files these are", async () => {
    const dir = newDir();
    assert.equal(foreignFileRefusal(dir, dir), null);
    writeFileSync(join(dir, "rules.json"), "the administrator's own");
    assert.match(foreignFileRefusal(dir, dir) ?? "", /rules\.json is not of the install/);
    assert.equal(await unseen(dir, () => foreignFileRefusal(dir, dir)), `refusing: ${dir} could not be read`);
    await assert.rejects(unseen(dir, () => secondNameRefusal(dir)), /EIO/);
    const gone = join(dir, "gone");
    assert.deepEqual([foreignFileRefusal(gone, gone), secondNameRefusal(gone)], [null, null]);
  });
});

describe("passkeys that cannot be read", () => {
  const key = (id: string): StoredCredential => ({ id, publicKey: `key of ${id}`, counter: 1, sub: "operator-1" });
  const enrolled = (): { dir: string; file: string; text: () => string } => {
    const dir = newDir();
    assert.deepEqual([saveCredential(dir, key("one")), saveCredential(dir, key("two"))], [true, true]);
    return { dir, file: credentialsPath(dir), text: () => readFileSync(credentialsPath(dir), "utf8") };
  };

  it("are not written over by the next one, nor by a use of one", async () => {
    const { dir, file, text } = enrolled();
    const before = text();
    await unseen(file, () => {
      assert.throws(() => saveCredential(dir, key("three")), /EIO/);
      assert.throws(() => updateCounter(dir, "one", 2), /EIO/);
    });
    assert.equal(text(), before);
  });

  it("are waited for while another program has the file open", async () => {
    const { dir, file, text } = enrolled();
    assert.equal(await unseen(file, () => saveCredential(dir, key("three")), "EBUSY", 3), true);
    assert.equal(await unseen(file, () => updateCounter(dir, "one", 2), "EPERM", 3), true);
    assert.equal((await unseen(file, () => findCredential(dir, "two"), "EPERM", 3))?.publicKey, "key of two");
    assert.deepEqual(JSON.parse(text()), { credentials: [{ ...key("one"), counter: 2 }, key("two"), key("three")] });
  });

  it("are not said to be none, nor one of them to be unknown", async () => {
    const { dir, file } = enrolled();
    await unseen(file, () => {
      assert.equal(credentialsReadable(dir), false);
      assert.throws(() => removeCredential(dir, "one"), /EIO/);
    });
    assert.deepEqual([credentialsReadable(dir), removeCredential(dir, "one"), credentialsReadable(newDir())], [true, "removed", true]);
  });
});
