/**
 * Three files say by being there that something is closed: the halt switch, the revoked tokens and the operator's
 * passkeys. When the disk cannot say whether one is there, it is taken to be. And no file is written anew, and no call
 * run again, because the disk could not say that there was one before.
 */
import { strict as assert } from "node:assert";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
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
import { memoryHeadPath, openMemoryStoreSync, reheadMemoryFromChain } from "../packages/body/src/memory-store.ts";
import { beginPairing, checkPairing, consumePairing, pairingPath } from "../packages/body/src/operator-pairing.ts";
import { makePanelIdentity, panelRecordText } from "../packages/body/src/panel-identity.ts";
import { revocationRefusal } from "../packages/body/src/revoke.ts";
import { markEnded, markStarted, startedWithoutEnd } from "../packages/proxy/src/in-flight-log.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { clearProcessHalted, isProxyHalted, markProcessHalted } from "../packages/proxy/src/process-halt.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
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

/** While `run` runs, the disk fails `times` looks at `path`, from look number `first` on. */
/** The list of an install that put nothing into its code directory. */
const LIST = `${"0".repeat(64)}  package.json\n`;

async function unseen<T>(path: string, run: () => T | Promise<T>, code = "EIO", times = Infinity, first = 1): Promise<T> {
  const open = fs as unknown as Record<string, (path: unknown, ...rest: unknown[]) => unknown>;
  const real = { existsSync: open.existsSync!, lstatSync: open.lstatSync!, readdirSync: open.readdirSync!, readFileSync: open.readFileSync!, statSync: open.statSync! };
  let looks = 0;
  const failing = (look: (path: unknown, ...rest: unknown[]) => unknown) => (at: unknown, ...rest: unknown[]) => {
    if (at === path && ++looks >= first && looks < first + times) throw Object.assign(new Error(`${code}: '${path}'`), { code });
    return look(at, ...rest);
  };
  open.existsSync = (at) => !(at === path && looks + 1 >= first && looks + 1 < first + times) && real.existsSync(at);
  open.lstatSync = failing(real.lstatSync);
  open.readdirSync = failing(real.readdirSync);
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

/** What the signed records say about halts and resumes, in their order. */
const signedControls = (dir: string): string[] =>
  readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => (JSON.parse(line) as { claims: { subject: string } }).claims.subject)
    .filter((subject) => subject.startsWith("verax."));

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

  it("is told of a switch that the question itself wrote", () => {
    const dir = newDir();
    // The disk was full when the halt came, and is not any more.
    markProcessHalted(dir);
    assert.deepEqual(haltShown(dir), { halted: true });
    assert.deepEqual(readdirSync(dir), ["halted"]);
  });

  it("is told the truth by a halt and by a resume, whichever look at the switch fails", async () => {
    for (let first = 1; first <= 8; first += 1) {
      const dir = newDir();
      const file = join(dir, "halted");
      writeFileSync(join(dir, "decisions.jsonl"), "");
      const lines = (): string[] =>
        readFileSync(join(dir, "halt-history.jsonl"), "utf8").split("\n").filter((line) => line !== "").map((line) => (JSON.parse(line) as { action: string }).action);
      const halted = await unseen(file, () => haltBody(dir, "op", "cli"), "EIO", 1, first);
      assert.equal(halted.halted, true, `halt, look ${first}`);
      assert.equal(isProxyHalted(dir), true, `halt, look ${first}`);
      assert.deepEqual(lines(), ["halt"], `halt, look ${first}`);
      const said: string[] = [];
      const code = await unseen(file, () => runResume(dir, (text) => said.push(text)), "EIO", 1, first);
      const open = !isProxyHalted(dir);
      assert.equal(code, open ? 0 : 1, `resume, look ${first}: ${said.join("")}`);
      assert.match(said.join(""), open ? /^resumed\n$/ : /^resume-failed: switch-unreadable/, `resume, look ${first}`);
      assert.deepEqual(lines(), open ? ["halt", "resume"] : ["halt"], `resume, look ${first}`);
    }
  });

  it("is told by a resume that cannot remove the switch that it failed, and the signed records end with the halt", async () => {
    const dir = newDir();
    const { call, ledger } = proxyOn(dir);
    haltBody(dir, "op", "cli");
    const { unlinkSync } = fs;
    const said: string[] = [];
    Object.assign(fs, {
      unlinkSync: (path: string) => {
        if (path === join(dir, "halted")) throw Object.assign(new Error("EROFS: read-only file system, unlink"), { code: "EROFS" });
        unlinkSync(path);
      },
    });
    syncBuiltinESMExports();
    try {
      assert.equal(runResume(dir, (text) => said.push(text)), 1);
    } finally {
      Object.assign(fs, { unlinkSync });
      syncBuiltinESMExports();
    }
    assert.deepEqual(said, ["resume-failed: EROFS: read-only file system, unlink\n"]);
    assert.match(await call(), /^denied:halted:/);
    assert.deepEqual(signedControls(dir), ["verax.halt", "verax.resume", "verax.halt"]);
    assert.equal(runResume(dir, (text) => said.push(text)), 0);
    assert.deepEqual([await call(), signedControls(dir).at(-1)], ["ok", "verax.resume"]);
    await ledger.close();
    const { ok, problems } = await verifyLedger(dir);
    assert.deepEqual([ok, problems], [true, []]);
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
    const signed = () => signedControls(dir);
    assert.match(await unseen(halted, call), /^denied:halted:/);
    assert.deepEqual([await call(), signed()], ["ok", []]);
    haltBody(dir, "operator", "cli");
    for (const ask of [call, () => unseen(halted, call), () => unseen(halted, call), call]) {
      assert.match(await ask(), /^denied:halted:/);
      assert.deepEqual(signed(), ["verax.halt"]);
    }
    rmSync(halted);
    assert.deepEqual([await call(), signed()], ["ok", ["verax.halt", "verax.resume"]]);
    // The switch comes back, and nobody wrote a line for it: the last signed word is again what the gate does.
    writeFileSync(halted, "");
    for (const _ of [1, 2]) {
      assert.match(await call(), /^denied:halted:/);
      assert.deepEqual(signed(), ["verax.halt", "verax.resume", "verax.halt"]);
    }
    // A folder in its place is no switch, for the gate and for the record.
    rmSync(halted);
    mkdirSync(halted);
    assert.deepEqual([await call(), signed()], ["ok", ["verax.halt", "verax.resume", "verax.halt", "verax.resume"]]);
    assert.deepEqual([await call(), signed().length], ["ok", 4]);
    await ledger.close();
    const { ok, problems } = await verifyLedger(dir);
    assert.deepEqual([ok, problems], [true, []]);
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

  it("is no memory without commits, to an open or to the command that signs a new head", async () => {
    const dir = newDir();
    const open = () => openMemoryStoreSync({ stateDir: dir, ...RECORD_SIGNER });
    const rehead = () => reheadMemoryFromChain({ stateDir: dir, ...RECORD_SIGNER });
    await open().put({ tenantKey: "t", id: "a", body: 1, source: 1, validFromMs: 1, validUntilMs: 2, putRef: "r-1", quotaBytes: 1_000 });
    const commits = join(dir, "memory-commits.jsonl");
    const head = memoryHeadPath(dir, resolveHeadDir(dir));
    const before = readFileSync(head, "utf8");
    assert.deepEqual(await unseen(commits, rehead), { ok: false });
    assert.equal(readFileSync(head, "utf8"), before);
    rmSync(head);
    assert.equal((await unseen(commits, open)).historyUnavailable, true);
    assert.equal(existsSync(head), false);
    const signed = rehead();
    assert.equal(signed.ok && signed.seq, 1);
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
    writeFileSync(join(dir, "rules.json"), "the administrator's own");
    // Without the install's list nothing can be told: an uninstall keeps the whole directory then.
    assert.equal(foreignFileRefusal(dir), null);
    writeFileSync(join(dir, "MANIFEST.sha256"), LIST);
    assert.match(foreignFileRefusal(dir) ?? "", /rules\.json is not of the install/);
    assert.equal(await unseen(join(dir, "MANIFEST.sha256"), () => foreignFileRefusal(dir)), `refusing: ${join(dir, "MANIFEST.sha256")} could not be read. Run the same command again, and if that does not help, move it away first`);
    // Moved away, the directory would be without the list that says what in it is of the install.
    assert.equal(await unseen(dir, () => foreignFileRefusal(dir)), `refusing: ${dir} could not be read (EIO). Run the same command again`);
    const below = join(dir, "below");
    mkdirSync(below);
    assert.equal(await unseen(below, () => foreignFileRefusal(dir)), `refusing: ${below} could not be read. Run the same command again, and if that does not help, move it away first`);
    rmSync(below, { recursive: true });
    await assert.rejects(unseen(dir, () => secondNameRefusal(dir)), /EIO/);
    const gone = join(dir, "gone");
    assert.deepEqual([foreignFileRefusal(gone), secondNameRefusal(gone)], [null, null]);
  });

  const panelRecord = panelRecordText({ origin: "http://localhost:8790", publicKey: makePanelIdentity().publicKey, version: 1 });

  it("is a panel.json that is no record of the panel: releases up to 0.13.1 wrote none", () => {
    const dir = newDir();
    const file = join(dir, "panel.json");
    writeFileSync(join(dir, "MANIFEST.sha256"), LIST);
    for (const text of ["", "{}\n", '{"origin":"http://localhost:8790","version":1}\n', '{"dashboards":["agents"]}\n']) {
      writeFileSync(file, text);
      for (const platform of ["linux", "darwin"] as const) assert.match(foreignFileRefusal(dir, platform) ?? "", /panel\.json is not of the install/, text);
    }
    writeFileSync(file, panelRecord);
    for (const platform of ["linux", "darwin"] as const) assert.equal(foreignFileRefusal(dir, platform), null);
  });

  it("is the install's own by its name only where an install of that platform puts it", () => {
    const staging = `.install-tmp-${"0a".repeat(16)}`;
    const own = {
      win32: ["MANIFEST.sha256"],
      linux: ["MANIFEST.sha256", "install.json", "panel.json"],
      darwin: ["MANIFEST.sha256", "panel.json"],
    };
    const names = [...new Set(Object.values(own).flat()), `${staging}/file`];
    for (const [platform, ours] of Object.entries(own)) {
      for (const name of names) {
        const code = join(newDir(), "code");
        const staged = name.includes("/file");
        // The temporary name is the one that every release wrote it under.
        for (const [file, whose] of [[name, true], [`${name}.12.00ff00ff00ff00ff.tmp`, true], [`${name}.12.0a.tmp`, staged]] as const) {
          mkdirSync(dirname(join(code, file)), { recursive: true });
          writeFileSync(join(code, "MANIFEST.sha256"), LIST);
          const own = name === "panel.json" ? panelRecord : name === "install.json" ? JSON.stringify({ version: "0.13.1", codeDir: code }) : "";
          if (file !== "MANIFEST.sha256") writeFileSync(join(code, file), own);
          const said = foreignFileRefusal(code, platform as NodeJS.Platform);
          assert.equal(said === null, whose && ours.includes(name), `${platform} ${file}: ${said}`);
          if (own !== "" && file === name) {
            // One that is empty, or was cut short, says nothing of an install.
            for (const text of ["", own.slice(0, own.length / 2)]) {
              writeFileSync(join(code, file), text);
              assert.match(foreignFileRefusal(code, platform as NodeJS.Platform) ?? "", /is not of the install/, `${platform} ${file}: ${text}`);
            }
          }
          rmSync(join(code, file));
        }
      }
    }
  });

  /** What the check says of a file that is there for two looks and then goes as `goes` has it. */
  const brief = (goes: (file: string, dir: string) => void): string | null => {
    const dir = newDir();
    const file = join(dir, "MANIFEST.SHA256.tmp");
    writeFileSync(join(dir, "MANIFEST.sha256"), LIST);
    writeFileSync(file, "");
    const real = fs.lstatSync;
    let looks = 0;
    const lstatSync = (at: string, how?: fs.StatSyncOptions) => {
      if (at === file && (looks += 1) === 3) goes(file, dir);
      return real(at, how);
    };
    Object.assign(fs, { lstatSync });
    syncBuiltinESMExports();
    try {
      return foreignFileRefusal(dir);
    } finally {
      Object.assign(fs, { lstatSync: real });
      syncBuiltinESMExports();
      assert.equal(looks, 3);
    }
  };

  it("is no file that a scanner puts there and takes away again", () => {
    assert.equal(brief((file) => fs.unlinkSync(file)), null);
  });

  it("is one that got its real name in the meantime, as an editor saves it", () => {
    assert.match(brief((file, dir) => fs.renameSync(file, join(dir, "rules.json"))) ?? "", /rules\.json is not of the install/);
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
