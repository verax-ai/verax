/**
 * A disk that is full while a file is made for the first time. What the start could not finish must
 * not keep the next one out, once there is space.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, { appendFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { copyDefinition } from "../packages/body/src/definitions.ts";
import { readStartSummary, recordBodyStart } from "../packages/body/src/heartbeat.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { loadOrCreateWitnessKeys } from "../packages/body/src/witness.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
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

/** Runs `other` once, right after the first `call` that `at` picks, and gives what `then` makes of it. */
function rightAfter<T>(call: "openSync" | "closeSync", at: (arg: unknown) => boolean, other: () => void, run: () => T): T {
  const real = fs[call] as (...args: unknown[]) => unknown;
  let done = false;
  (fs as unknown as Record<string, unknown>)[call] = (...args: unknown[]) => {
    const out = real(...args);
    if (!done && at(args[0])) {
      done = true;
      other();
    }
    return out;
  };
  syncBuiltinESMExports();
  try {
    return run();
  } finally {
    (fs as unknown as Record<string, unknown>)[call] = real;
    syncBuiltinESMExports();
    assert.ok(done, `${call} was never asked there`);
  }
}

const names = ["record.private.pem", "record.public.pem", "effect.private.pem", "effect.public.pem"] as const;

/** Runs `other` once, just before the first file is written. */
function onceBefore<T>(other: () => void, run: () => T): T {
  const real = fs.writeFileSync;
  fs.writeFileSync = ((...args: Parameters<typeof real>) => {
    fs.writeFileSync = real;
    syncBuiltinESMExports();
    other();
    return real(...args);
  }) as typeof fs.writeFileSync;
  syncBuiltinESMExports();
  return run();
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

  it("a start that stands still for longer than another one waits takes no key of that one away", () => {
    const inHand = (state: string) => names.map((name) => readFileSync(join(state, "keys", name), "utf8"));
    // Its first key is there, and the other start finishes the set.
    const late = join(home, "late");
    let other: ReturnType<typeof loadOrCreateSigners> | undefined;
    const own = rightAfter("closeSync", () => true, () => (other = loadOrCreateSigners(late)), () => loadOrCreateSigners(late));
    assert.deepEqual(own, other);
    assert.deepEqual(loadOrCreateSigners(late), other);
    // Its first file is there and empty, the other start makes a set of its own, and then the disk is full.
    const empty = join(home, "empty");
    let before: string[] = [];
    assert.throws(
      () =>
        rightAfter(
          "openSync",
          (path) => String(path).endsWith(names[0]),
          () => {
            loadOrCreateSigners(empty);
            before = inHand(empty);
          },
          () => onDiskFor(3 + 4, () => loadOrCreateSigners(empty)),
        ),
      full,
    );
    assert.deepEqual(inHand(empty), before);
    assert.deepEqual(readdirSync(join(empty, "keys")).sort(), [...names].sort());
    // Two witnesses: the second one has its pair before the first one makes a file.
    const witness = join(home, "witness-two");
    let theirs: ReturnType<typeof loadOrCreateWitnessKeys> | undefined;
    const mine = onceBefore(() => (theirs = loadOrCreateWitnessKeys(witness)), () => loadOrCreateWitnessKeys(witness));
    assert.deepEqual(mine, theirs);
    assert.deepEqual(readdirSync(join(witness, "keys")).sort(), ["witness.private.pem", "witness.public.pem"]);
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
