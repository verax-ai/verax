// The last line of memory-commits.jsonl when its write was cut: a power cut, a full disk, a killed body.
import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { describe, it } from "node:test";

import { MEMORY_COMMITS_FILE, memoryHeadPath, openMemoryStoreSync } from "../packages/body/src/memory-store.ts";

const TENANT = "t".repeat(16);
const IDS = ["n1", "n2", "n3"];

type Store = ReturnType<typeof openMemoryStoreSync>;

function put(store: Store, id: string) {
  return store.put({
    tenantKey: TENANT,
    id,
    body: { fact: `fact-${id}` },
    source: { uri: `file://${id}`, retrievedAtMs: 1 },
    validFromMs: 0,
    validUntilMs: 4_102_444_800_000,
    putRef: `ref-${id}`,
    quotaBytes: 1_000_000,
  });
}

function served(store: Store): string[] {
  return IDS.filter((id) => store.verifiedRead(TENANT, id).kind === "ok");
}

/** Three commits, and the two files as they were after the second and after the third. */
async function three(name: string) {
  const root = mkdtempSync(join(tmpdir(), `verax-torn-${name}-`));
  const stateDir = join(root, "state");
  const headDir = join(root, "head");
  mkdirSync(stateDir);
  mkdirSync(headDir);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const opts = {
    stateDir,
    headDir,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
  const commits = join(stateDir, MEMORY_COMMITS_FILE);
  const head = memoryHeadPath(stateDir, headDir);
  const store = openMemoryStoreSync(opts);
  const chain: Buffer[] = [Buffer.alloc(0)];
  const heads: Buffer[] = [readFileSync(head)];
  for (const id of IDS) {
    assert.equal((await put(store, id)).ok, true);
    chain.push(readFileSync(commits));
    heads.push(readFileSync(head));
  }
  return { root, opts, commits, head, chain, heads, torn: `${commits}.torn`, last: chain[3]!.subarray(chain[2]!.length) };
}

function quiet<T>(fn: () => T): { value: T; err: string } {
  const real = process.stderr.write.bind(process.stderr);
  let err = "";
  process.stderr.write = ((s: string | Uint8Array) => {
    err += String(s);
    return true;
  }) as typeof process.stderr.write;
  try {
    return { value: fn(), err };
  } finally {
    process.stderr.write = real;
  }
}

describe("memory commits: a last line that was never finished", () => {
  it("wherever the write stopped, the acknowledged commits are served and the bytes are kept", async () => {
    const s = await three("cut");
    try {
      const end = s.last.length - 1;
      const cuts = [1, 2, end - 2, end - 1, end];
      for (let cut = 30; cut < end - 2; cut += 40) cuts.push(cut);
      for (const cut of cuts) {
        const half = s.last.subarray(0, cut);
        const whole = cut === end;
        writeFileSync(s.commits, Buffer.concat([s.chain[2]!, half]));
        writeFileSync(s.head, s.heads[2]!);
        rmSync(s.torn, { force: true });
        const { value: store, err } = quiet(() => openMemoryStoreSync(s.opts));
        assert.equal(store.historyUnavailable, false, `cut at ${cut}`);
        assert.equal(store.memoryHead()?.seq, whole ? 3 : 2, `cut at ${cut}`);
        assert.deepEqual(readFileSync(s.commits), s.chain[whole ? 3 : 2], `cut at ${cut}`);
        assert.equal(existsSync(s.torn), !whole, `cut at ${cut}`);
        if (!whole) assert.deepEqual(readFileSync(s.torn), Buffer.concat([half, Buffer.from("\n")]), `cut at ${cut}`);
        assert.equal(/never finished; it was moved to memory-commits\.jsonl\.torn/.test(err), !whole, `cut at ${cut}: ${err}`);
      }
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("the put that was cut can be made again, and a restart serves all", async () => {
    const s = await three("again");
    try {
      writeFileSync(s.commits, Buffer.concat([s.chain[2]!, s.last.subarray(0, 40)]));
      writeFileSync(s.head, s.heads[2]!);
      const { value: store } = quiet(() => openMemoryStoreSync(s.opts));
      assert.deepEqual(served(store), ["n1", "n2"]);
      assert.equal((await put(store, "n3")).ok, true);
      const { value: again, err } = quiet(() => openMemoryStoreSync(s.opts));
      assert.equal(again.historyUnavailable, false);
      assert.deepEqual(served(again), IDS);
      assert.equal(err, "");
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("a line that lacks only its newline gets it, so the next commit is a line of its own", async () => {
    const s = await three("newline");
    try {
      writeFileSync(s.commits, s.chain[2]!.subarray(0, s.chain[2]!.length - 1));
      writeFileSync(s.head, s.heads[2]!);
      const store = openMemoryStoreSync(s.opts);
      assert.equal(store.historyUnavailable, false);
      assert.equal((await put(store, "n3")).ok, true);
      const again = openMemoryStoreSync(s.opts);
      assert.equal(again.historyUnavailable, false, "the next start reads the chain");
      assert.deepEqual(served(again), IDS);
      assert.equal(existsSync(s.torn), false);
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("memory stays closed, and no byte is moved, when the signed head does not confirm the lines before it", async () => {
    const s = await three("closed");
    try {
      const half = s.last.subarray(0, 40);
      const other = Buffer.from(s.last.toString("utf8").trimEnd().replace(/"sig":"./, (m) => `"sig":"${m.endsWith("A") ? "B" : "A"}`));
      const cases: Array<[string, Buffer, Buffer | null]> = [
        ["the head names the cut line", Buffer.concat([s.chain[2]!, half]), s.heads[3]!],
        ["a line before it is gone", Buffer.concat([s.chain[1]!, half]), s.heads[2]!],
        ["a damaged line with its newline", Buffer.concat([s.chain[2]!, half, Buffer.from("\n")]), s.heads[2]!],
        ["a whole line with another signature", Buffer.concat([s.chain[2]!, other]), s.heads[2]!],
        ["no head", Buffer.concat([s.chain[2]!, half]), null],
        ["no head and no line before it", half, null],
        ["a head that is not signed", Buffer.concat([s.chain[2]!, half]), Buffer.from("{}")],
      ];
      for (const [name, chain, head] of cases) {
        writeFileSync(s.commits, chain);
        if (head === null) rmSync(s.head, { force: true });
        else writeFileSync(s.head, head);
        const { value: store } = quiet(() => openMemoryStoreSync(s.opts));
        assert.equal(store.historyUnavailable, true, name);
        assert.deepEqual(readFileSync(s.commits), chain, name);
        assert.equal(existsSync(s.torn), false, name);
        assert.equal(existsSync(s.head), head !== null, name);
      }
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("memory stays closed when the bytes cannot be kept", async () => {
    const s = await three("full");
    try {
      const chain = Buffer.concat([s.chain[2]!, s.last.subarray(0, 40)]);
      writeFileSync(s.commits, chain);
      writeFileSync(s.head, s.heads[2]!);
      mkdirSync(s.torn);
      const { value: store, err } = quiet(() => openMemoryStoreSync(s.opts));
      assert.equal(store.historyUnavailable, true);
      assert.deepEqual(readFileSync(s.commits), chain);
      assert.match(err, /memory-commits\.jsonl could not be settled/);
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("memory stays closed when the end of the file could not be looked at, even if the chain can be read after that", async () => {
    const s = await three("read");
    const real = fs.readSync;
    try {
      const chain = s.chain[2]!.subarray(0, s.chain[2]!.length - 1);
      writeFileSync(s.commits, chain);
      writeFileSync(s.head, s.heads[2]!);
      let refused = 0;
      fs.readSync = ((fd: number, into: Buffer, offset: number, length: number, position: number | null) => {
        // Only the look at the end names a place in the file.
        if (typeof position === "number") {
          refused += 1;
          throw Object.assign(new Error("EIO"), { code: "EIO" });
        }
        return real(fd, into, offset, length, position);
      }) as typeof real;
      syncBuiltinESMExports();
      const store = openMemoryStoreSync(s.opts);
      assert.equal(refused, 1);
      assert.equal(store.historyUnavailable, true);
      assert.equal((await put(store, "n3")).ok, false);
      fs.readSync = real;
      syncBuiltinESMExports();
      assert.deepEqual(readFileSync(s.commits), chain);
      assert.deepEqual(served(openMemoryStoreSync(s.opts)), ["n1", "n2"]);
    } finally {
      fs.readSync = real;
      syncBuiltinESMExports();
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("a cut line of any length is moved whole, also when it is longer than one read", async () => {
    const s = await three("long");
    try {
      for (const length of [1, 65_535, 65_536, 65_537, 200_000]) {
        const torn = Buffer.concat([s.last.subarray(0, 40), Buffer.alloc(length, "x")]).subarray(0, length);
        writeFileSync(s.commits, Buffer.concat([s.chain[2]!, torn]));
        writeFileSync(s.head, s.heads[2]!);
        rmSync(`${s.commits}.torn`, { force: true });
        assert.deepEqual(served(quiet(() => openMemoryStoreSync(s.opts)).value), ["n1", "n2"], String(length));
        assert.ok(readFileSync(s.commits).equals(s.chain[2]!), String(length));
        assert.ok(readFileSync(`${s.commits}.torn`).equals(Buffer.concat([torn, Buffer.from("\n")])), String(length));
      }
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("nothing is cut from a file that has grown since it was looked at", async () => {
    const s = await three("grown");
    const real = fs.openSync;
    try {
      const torn = Buffer.concat([s.chain[2]!, s.last.subarray(0, 40)]);
      writeFileSync(s.commits, torn);
      writeFileSync(s.head, s.heads[2]!);
      let grown = false;
      fs.openSync = ((...asked: Parameters<typeof real>) => {
        if (String(asked[0]) === `${s.commits}.torn` && !grown) {
          grown = true;
          appendFileSync(s.commits, "more");
        }
        return real(...asked);
      }) as typeof real;
      syncBuiltinESMExports();
      const { value: store, err } = quiet(() => openMemoryStoreSync(s.opts));
      assert.equal(store.historyUnavailable, true);
      assert.match(err, /could not be settled \(its length changed\); memory stays closed\n$/);
      assert.ok(readFileSync(s.commits).equals(Buffer.concat([torn, Buffer.from("more")])));
    } finally {
      fs.openSync = real;
      syncBuiltinESMExports();
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("the bytes and the name of the new file are on the disk before the line is cut", async () => {
    const s = await three("order");
    const real = { openSync: fs.openSync, fsyncSync: fs.fsyncSync, ftruncateSync: fs.ftruncateSync };
    try {
      writeFileSync(s.commits, Buffer.concat([s.chain[2]!, s.last.subarray(0, 40)]));
      writeFileSync(s.head, s.heads[2]!);
      const names = new Map<number, string>();
      const did: string[] = [];
      fs.openSync = ((...asked: Parameters<typeof real.openSync>) => {
        const fd = real.openSync(...asked);
        names.set(fd, basename(String(asked[0])));
        return fd;
      }) as typeof fs.openSync;
      fs.fsyncSync = (fd) => {
        did.push(`sync ${names.get(fd)}`);
        real.fsyncSync(fd);
      };
      fs.ftruncateSync = ((fd: number, len?: number) => {
        did.push(`cut ${names.get(fd)}`);
        real.ftruncateSync(fd, len);
      }) as typeof fs.ftruncateSync;
      syncBuiltinESMExports();
      quiet(() => openMemoryStoreSync(s.opts));
      const inOrder = ["sync memory-commits.jsonl.torn", "sync state", "cut memory-commits.jsonl", "sync memory-commits.jsonl"];
      // The new file is synced once more there, under the name that it has now.
      if (process.platform === "win32") inOrder.splice(1, 0, "sync memory-commits.jsonl.torn");
      assert.deepEqual(did, inOrder);
    } finally {
      Object.assign(fs, real);
      syncBuiltinESMExports();
      rmSync(s.root, { recursive: true, force: true });
    }
  });

  it("the bytes do not follow a link to another file", { skip: process.platform === "win32" && "a link needs an administrator" }, async () => {
    const s = await three("link");
    try {
      const other = join(s.root, "other");
      writeFileSync(other, "mine\n");
      symlinkSync(other, s.torn);
      writeFileSync(s.commits, Buffer.concat([s.chain[2]!, s.last.subarray(0, 40)]));
      writeFileSync(s.head, s.heads[2]!);
      const { value: store, err } = quiet(() => openMemoryStoreSync(s.opts));
      assert.equal(store.historyUnavailable, true);
      assert.equal(readFileSync(other, "utf8"), "mine\n");
      assert.match(err, /could not be settled \(ELOOP\)/);
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  });
});
