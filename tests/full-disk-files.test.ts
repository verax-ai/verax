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
