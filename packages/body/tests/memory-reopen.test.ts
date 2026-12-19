import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { drainMemoryWrites, openMemoryStoreSync, stopMemoryWrites } from "../src/memory-store.ts";

function testKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function putBody(id: string, putRef: string) {
  return {
    tenantKey: "tenant-a",
    id,
    body: { t: 1 },
    source: { uri: "file://t", retrievedAtMs: 1 },
    validFromMs: 0,
    validUntilMs: 9_999_999_999,
    putRef,
    quotaBytes: 1_000_000,
  };
}

describe("memory directory can be written again after close drains", () => {
  it("a new store on the same directory puts, and the store that was closed does not", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-memory-reopen-"));
    const keys = testKeys();
    const first = openMemoryStoreSync({ stateDir: dir, ...keys });
    const opened = await first.put(putBody("note-1", "put-1"));
    assert.equal(opened.ok, true);

    stopMemoryWrites(dir);
    await drainMemoryWrites(dir);

    const second = openMemoryStoreSync({ stateDir: dir, ...keys });
    const again = await second.put(putBody("note-2", "put-2"));
    assert.equal(again.ok, true, "a new store could not write a directory whose close had already drained");

    await assert.rejects(first.put(putBody("note-3", "put-3")), (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.equal(err.message, "ledger-closed");
      return true;
    });
  });
});
