/**
 * A disk that is full while a file is made for the first time. What the start could not finish must
 * not keep the next one out, once there is space.
 */
import assert from "node:assert/strict";
import { createHash, createPublicKey } from "node:crypto";
import fs, { appendFileSync, copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { copyDefinition } from "../packages/body/src/definitions.ts";
import { readStartSummary, recordBodyStart } from "../packages/body/src/heartbeat.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { persistPolicySnapshot } from "../packages/body/src/policy-store.ts";
import { loadOrCreateWitnessExtractKeys, loadOrCreateWitnessKeys } from "../packages/body/src/witness.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { privateTempDir } from "./private-temp.ts";

const home = privateTempDir("verax-full-disk-files-");
after(() => rmSync(home, { recursive: true, force: true }));

/** The disk takes `writes` whole writes, then half of one, then nothing more. */
function onDiskFor<T>(writes: number, run: () => T): T {
  const real = fs.writeFileSync;
  let left = writes;
  fs.writeFileSync = ((file: fs.PathOrFileDescriptor, data: string | Uint8Array, options?: fs.WriteFileOptions) => {
    left -= 1;
    if (left >= 0) return real(file, data, options);
    const bytes = Buffer.from(data as string);
    real(file, left === -1 ? bytes.subarray(0, bytes.length / 2) : "", options);
    throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  }) as typeof fs.writeFileSync;
  syncBuiltinESMExports();
  try {
    return run();
  } finally {
    fs.writeFileSync = real;
    syncBuiltinESMExports();
  }
}
const full = { code: "ENOSPC" };

const names = ["record.private.pem", "record.public.pem", "effect.private.pem", "effect.public.pem"] as const;

type Fault = { at: number; other?: () => void; full?: "once" | "from-here"; links?: false };

/**
 * Runs `run` and stops it just before its file operation number `at`: there `other` runs to its end, as
 * if this process had stood still for longer than anybody waits, and the disk can be full. False when
 * `run` has fewer operations.
 */
function stoppedAt({ at, other, full: noSpace, links }: Fault, run: () => void): boolean {
  const calls = ["writeFileSync", "linkSync", "rmSync", "unlinkSync", "renameSync"] as const;
  const real = Object.fromEntries(calls.map((name) => [name, fs[name]])) as Record<string, (...args: unknown[]) => unknown>;
  const patched = fs as unknown as Record<string, unknown>;
  const now = performance.now;
  let count = 0;
  let inOther = false;
  for (const name of calls) {
    patched[name] = (...args: unknown[]) => {
      const no = inOther ? -1 : count++;
      if (no === at && other) {
        inOther = true;
        let hours = 0;
        performance.now = () => (hours += 3_600_000);
        try {
          other();
        } finally {
          inOther = false;
        }
      }
      if (!["rmSync", "unlinkSync"].includes(name) && ((noSpace === "once" && no === at) || (noSpace === "from-here" && no >= at))) {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      }
      if (name === "linkSync" && links === false) throw Object.assign(new Error("EPERM: operation not permitted, link"), { code: "EPERM" });
      return real[name]!(...args);
    };
  }
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    Object.assign(fs, real);
    performance.now = now;
    syncBuiltinESMExports();
  }
  return count > at;
}

describe("a file that a full disk cut short", () => {
  it("a set of keys is made whole or not at all, also in a directory of its own", () => {
    for (let writes = 0; writes < 4; writes += 1) {
      const state = join(home, `state-${writes}`);
      const own = join(home, `keys-${writes}`);
      assert.throws(() => onDiskFor(writes, () => loadOrCreateSigners(state, own)), full);
      assert.deepEqual(readdirSync(own), [], `after ${writes} files`);
      const made = loadOrCreateSigners(state, own);
      assert.deepEqual(loadOrCreateSigners(state, own), made);
    }
    for (let writes = 0; writes < 2; writes += 1) {
      const state = join(home, `witness-${writes}`);
      assert.throws(() => onDiskFor(writes, () => loadOrCreateWitnessKeys(state)), full);
      assert.deepEqual(readdirSync(join(state, "keys")), [], `after ${writes} files`);
      assert.deepEqual(loadOrCreateWitnessKeys(state), loadOrCreateWitnessKeys(state));
    }
  });

  it("two first starts end with one whole set of keys, wherever one of them stands still or finds the disk full", () => {
    const kinds = {
      body: { files: names, load: (dir: string) => loadOrCreateSigners(dir), keys: (dir: string) => join(dir, "keys") },
      own: { files: names, load: (dir: string) => loadOrCreateSigners(join(dir, "state"), join(dir, "own")), keys: (dir: string) => join(dir, "own") },
      witness: { files: ["witness.private.pem", "witness.public.pem"], load: (dir: string) => loadOrCreateWitnessKeys(dir), keys: (dir: string) => join(dir, "keys") },
    };
    let places = 0;
    for (const [kind, { files, load, keys }] of Object.entries(kinds)) {
      for (const links of [undefined, false] as const) {
        for (const full of [undefined, "once"] as const) {
          for (let at = 0, more = true; more; at += 1) {
            const dir = join(home, `two-${(places += 1)}`);
            const where = `${kind}, links ${links}, full ${full}, before operation ${at}`;
            let first: unknown;
            let second: unknown;
            more = stoppedAt(
              {
                at,
                links,
                full,
                other: () => {
                  try {
                    second = load(dir);
                  } catch (err) {
                    // Files that are not whole yet, where nobody but their maker finishes them.
                    assert.match((err as Error).message, /keys-partial/, where);
                    assert.notEqual(kind, "body", where);
                  }
                },
              },
              () => {
                try {
                  first = load(dir);
                } catch (err) {
                  assert.ok(full, `${where}: ${(err as Error).message}`);
                  assert.equal((err as { code?: string }).code, "ENOSPC", where);
                }
              },
            );
            const there = readdirSync(keys(dir)).sort();
            if (kind !== "body" && links === false && full && there.length < files.length) {
              // Without links the files take space a second time. What is short of a file is refused, never mixed.
              assert.throws(() => load(dir), /keys-partial/, where);
              assert.ok(there.every((name) => files.includes(name as (typeof names)[number])), where);
              continue;
            }
            assert.deepEqual(there, [...files].sort(), where);
            const held = load(dir);
            for (const got of [first, second]) if (got !== undefined) assert.deepEqual(got, held, where);
            assert.ok(first ?? second, where);
            for (let pair = 0; pair < files.length; pair += 2) {
              const [priv, pub] = [0, 1].map((k) => readFileSync(join(keys(dir), files[pair + k]!), "utf8"));
              assert.equal(createPublicKey(priv!).export({ type: "spki", format: "pem" }), pub, where);
            }
          }
        }
      }
    }
    assert.ok(places > 100, String(places));
  });

  it("a start that finds the first files of one that was ended adds none of another set to them", () => {
    const theirs = join(home, "ended");
    loadOrCreateSigners(theirs);
    for (let left = 1; left < names.length; left += 1) {
      const dir = join(home, `ended-${left}`);
      // Its own files are written, and none has its name yet.
      const other = (): void => {
        for (const name of names.slice(0, left)) copyFileSync(join(theirs, "keys", name), join(dir, "keys", name));
      };
      stoppedAt({ at: names.length, other }, () => loadOrCreateSigners(dir));
      const [record, , effect] = names.map((name) => readFileSync(join(dir, "keys", name), "utf8"));
      const { recordSigner, effectSigner } = loadOrCreateSigners(dir);
      assert.equal(record, readFileSync(join(theirs, "keys", names[0]), "utf8"));
      for (const [priv, signer] of [[record, recordSigner], [effect, effectSigner]] as const) {
        assert.equal(createPublicKey(priv!).export({ type: "spki", format: "pem" }), signer.publicKeyPem, `${left} files`);
      }
    }
  });

  it("a body starts on what a first start left, wherever its disk was full", () => {
    for (let at = 0, more = true; more; at += 1) {
      const dir = join(home, `from-${at}`);
      more = stoppedAt({ at, full: "from-here" }, () => {
        try {
          loadOrCreateSigners(dir);
        } catch (err) {
          assert.equal((err as { code?: string }).code, "ENOSPC", String(at));
        }
      });
      const now = performance.now;
      let hours = 0;
      performance.now = () => (hours += 3_600_000);
      try {
        const made = loadOrCreateSigners(dir);
        assert.deepEqual(loadOrCreateSigners(dir), made, String(at));
      } finally {
        performance.now = now;
      }
    }
  });

  it("a rule snapshot that was cut short is written again, and one that says something else stays", () => {
    const state = join(home, "rules");
    const document = JSON.parse(readFileSync(new URL("../packages/proxy/policy/default.json", import.meta.url), "utf8")) as { rules: { text?: string }[] };
    document.rules[0]!.text = "Sözlük";
    const { hash } = loadPolicy(document);
    const path = join(state, "policies", `${hash}.json`);
    assert.throws(() => onDiskFor(0, () => persistPolicySnapshot(state, hash, document)), full);
    persistPolicySnapshot(state, hash, document);
    const whole = readFileSync(path, "utf8");
    const inLetter = Buffer.from(whole).indexOf("ö") + 1;
    for (const cut of ["", whole.slice(0, 40), Buffer.from(whole).subarray(0, inLetter)]) {
      writeFileSync(path, cut);
      persistPolicySnapshot(state, hash, document);
      assert.equal(readFileSync(path, "utf8"), whole);
    }
    for (const other of ["not json", `{"x":${whole.slice(0, 40)}`]) {
      writeFileSync(path, other);
      assert.throws(() => persistPolicySnapshot(state, hash, document));
      assert.equal(readFileSync(path, "utf8"), other);
    }
    // The same rules in another spelling.
    writeFileSync(path, JSON.stringify(document, null, 2));
    persistPolicySnapshot(state, hash, document);
    assert.equal(readFileSync(path, "utf8"), JSON.stringify(document, null, 2));
  });

  it("a ledger lock that a full disk cut short is gone, and the full disk is what is told", async () => {
    const state = join(home, "lock");
    mkdirSync(state, { mode: 0o700 });
    assert.throws(() => onDiskFor(0, () => new FileLedger(state)), full);
    assert.equal(readdirSync(state).includes("ledger.lock"), false);
    const real = fs.unlinkSync;
    let asked = 0;
    fs.unlinkSync = () => {
      asked += 1;
      throw Object.assign(new Error("EBUSY: resource busy or locked, unlink"), { code: "EBUSY" });
    };
    try {
      assert.throws(() => onDiskFor(0, () => new FileLedger(state)), full);
    } finally {
      fs.unlinkSync = real;
      syncBuiltinESMExports();
    }
    // Once: a moment later another body can have taken that lock away and made its own.
    assert.equal(asked, 1);
    rmSync(join(state, "ledger.lock"));
    await new FileLedger(state).close();
  });

  it("keys that do not belong together sign nothing", () => {
    const [one, two] = ["pair-one", "pair-two"].map((name) => join(home, name));
    for (const load of [loadOrCreateSigners, loadOrCreateWitnessKeys, (dir: string) => loadOrCreateWitnessExtractKeys(dir, "", {})]) {
      load(one!);
      load(two!);
    }
    const kinds = {
      effect: loadOrCreateSigners,
      witness: loadOrCreateWitnessKeys,
      "witness-extract": (dir: string) => loadOrCreateWitnessExtractKeys(dir, "", {}),
    };
    for (const [which, load] of Object.entries(kinds)) {
      const file = join(one!, "keys", `${which}.private.pem`);
      const own = readFileSync(file);
      for (const other of [readFileSync(join(two!, "keys", `${which}.private.pem`)), Buffer.from("no key")]) {
        writeFileSync(file, other);
        assert.throws(() => load(one!), { message: `${which}-public-key-mismatch`, code: 78 });
        assert.deepEqual(readFileSync(file), other);
      }
      writeFileSync(file, own);
      load(one!);
    }
  });

  it("the copy of a downstream manifest is finished, and one with other bytes is still refused", () => {
    const state = join(home, "manifest");
    const bytes = Buffer.from(JSON.stringify({ tools: [{ name: "lookup", description: "sözlük" }] }));
    const digest = createHash("sha256").update(bytes).digest("hex");
    mkdirSync(join(home, "definitions"));
    writeFileSync(join(home, "definitions", `${digest}.json`), bytes);
    const copy = join(state, "definitions", `${digest}.json`);
    assert.throws(() => onDiskFor(0, () => copyDefinition(state, home, digest)), full);
    assert.deepEqual(readdirSync(join(state, "definitions")), []);
    copyDefinition(state, home, digest);
    assert.deepEqual(readFileSync(copy), bytes);
    writeFileSync(copy, bytes.subarray(0, 20)); // As 0.13.1 could leave it.
    copyDefinition(state, home, digest);
    assert.deepEqual(readFileSync(copy), bytes);
    for (const other of [Buffer.concat([bytes, Buffer.from(" ")]), Buffer.from('{"tools":[]}')]) {
      writeFileSync(copy, other);
      assert.throws(() => copyDefinition(state, home, digest), new RegExp(`downstream-manifest-conflict:${digest}`));
      assert.deepEqual(readFileSync(copy), other);
    }
  });

  it("a start row that was cut short is kept beside the file, and the rows after it verify", async () => {
    const state = join(home, "starts");
    const { recordSigner } = loadOrCreateSigners(state);
    const path = join(state, "starts.jsonl");
    recordBodyStart(state, 1_000, recordSigner);
    const [first] = readFileSync(path, "utf8").split("\n");
    appendFileSync(path, first!.slice(0, 60));
    const ledger = new FileLedger(state);
    try {
      recordBodyStart(state, 2_000, recordSigner);
    } finally {
      await ledger.close();
    }
    const summary = readStartSummary(state, recordSigner.publicKeyPem, "pinned");
    assert.deepEqual(summary.problems, []);
    assert.equal(summary.signedVerified, 2);
    assert.equal(readFileSync(`${path}.torn`, "utf8"), `${first!.slice(0, 60)}\n`);
  });
});
