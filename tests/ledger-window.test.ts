// GET /api/ledger?from&to answers a time window of the ledger. Measured on
// 17 Sep 2026 with 100k decisions, the 24-hour window cost 1.5 s: the body
// read the whole of decisions.jsonl, effects.jsonl and inputs.jsonl and
// filtered in memory, so a window of 3% of the rows cost 40% of reading them
// all. The files are append-only; the window is at the end.
//
// This guard builds a ledger of 1200 decisions, asks for the last ten, and
// checks two things through the ledgerFs seam of the built proxy: none of
// the three files is read whole, and the bytes read stay near one chunk per
// file. It also checks the answer against what a full read would filter to,
// and that `limit` cuts the window from the newest end and says so. The same
// is asked by place, as the panel asks: `before=end`, `older`, `newer`, `after`.

import { strict as assert } from "node:assert";
import { appendFileSync, mkdtempSync, statSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";


import { handleLedger } from "../packages/body/src/audit-handlers.ts";
import { listen } from "../packages/body/src/server.ts";
import { ledgerFs as builtLedgerFs } from "../packages/proxy/dist/ledger.js";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileLedger, ledgerFs } from "../packages/proxy/src/ledger.ts";
import { readLedgerManifest } from "../packages/proxy/src/ledger-manifest.ts";
import type { DecisionClaims } from "../packages/proxy/src/signing-profile.ts";
import type { DecisionInputs } from "../packages/proxy/src/types.ts";
import { RECORD_SIGNER, appendTestRecord } from "../packages/proxy/tests/helpers.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { giveKeys } from "./ledger-keys.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");
const N = 1200;
const BASE_MS = 1_700_000_000_000;
const tsOf = (i: number) => BASE_MS + i * 1000;
const refOf = (i: number) => `w-${i}`;

function inputsOf(i: number): DecisionInputs {
  return {
    principal: { brain: "fixture", scopes: ["verax:read"] },
    inputs: [{ id: `k${i}`, versionHash: "00".repeat(32), validFromMs: 0, validUntilMs: 9_000_000_000_000 }],
  };
}

function record(i: number): DecisionClaims {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: "00".repeat(32),
    policyHash: "00".repeat(32),
    inputsHash: sha256Canonical(inputsOf(i)),
    decision: "allow",
    reasonCode: "allow",
    ref: refOf(i),
    effectClass: "memory.get",
    effectHash: "11".repeat(32),
    timestampMs: tsOf(i),
    nonce: `n-${i}`,
  };
}

/** A ledger of N decisions, one inputs row each, an effect for every even one. Written without fsync. */
async function buildLedger(dir: string): Promise<void> {
  const realOpen = ledgerFs.open;
  ledgerFs.open = (async (path: string, flags: string) => {
    const fh = await open(path, flags);
    return { write: (data: string) => fh.write(data), sync: async () => undefined, close: () => fh.close() };
  }) as unknown as typeof open;
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    for (let i = 0; i < N; i += 1) {
      await appendTestRecord(ledger, record(i), inputsOf(i));
      if (i % 2 === 0) {
        await ledger.appendEffect({ ref: refOf(i), effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: tsOf(i) + 5 });
      }
    }
  } finally {
    ledger.close();
    ledgerFs.open = realOpen;
  }
}

type LedgerAnswer = {
  decisions: { claims: { ref: string } }[];
  effects: { row: { ref: string } }[];
  inputs: Record<string, unknown>;
  more?: boolean;
  limit?: number;
  older?: string | null;
  newer?: string;
  gap?: boolean;
};

describe("api/ledger window", () => {
  it("answers the window from the end of the files, and limit cuts it from the newest end", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-window-"));
    await buildLedger(stateDir);
    giveKeys(stateDir);
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
    const bodyPort = (server.address() as { port: number }).port;
    const origOpen = builtLedgerFs.open;
    const origRead = builtLedgerFs.readFile;
    const ledgerFile = (path: unknown): string | null => {
      const name = String(path).split(/[\\/]/).pop() ?? "";
      return name === "decisions.jsonl" || name === "effects.jsonl" || name === "inputs.jsonl" ? name : null;
    };
    let bytesRead = 0;
    const wholeReads: string[] = [];
    builtLedgerFs.open = (async (...args: unknown[]) => {
      const fh = await (origOpen as (...a: unknown[]) => ReturnType<typeof open>)(...args);
      if (ledgerFile(args[0])) {
        const read = fh.read.bind(fh);
        (fh as { read: unknown }).read = async (...readArgs: unknown[]) => {
          const out = await (read as (...a: unknown[]) => Promise<{ bytesRead: number }>)(...readArgs);
          bytesRead += out.bytesRead;
          return out;
        };
      }
      return fh;
    }) as typeof builtLedgerFs.open;
    builtLedgerFs.readFile = (async (...args: unknown[]) => {
      const name = ledgerFile(args[0]);
      if (name) wholeReads.push(name);
      return (origRead as (...a: unknown[]) => Promise<unknown>)(...args);
    }) as typeof builtLedgerFs.readFile;
    try {
      const audit = await issuer.sign({ scope: "verax:read verax:audit" });
      const ask = async (query: string): Promise<LedgerAnswer> => {
        const res = await fetch(`http://127.0.0.1:${bodyPort}/api/ledger?${query}`, {
          headers: { authorization: `Bearer ${audit}` },
        });
        assert.equal(res.status, 200);
        return (await res.json()) as LedgerAnswer;
      };

      // The last ten decisions by time.
      const tail = await ask(`from=${tsOf(N - 10)}&to=9999999999999`);
      assert.deepEqual(
        tail.decisions.map((d) => d.claims.ref),
        Array.from({ length: 10 }, (_, k) => refOf(N - 10 + k)),
      );
      assert.deepEqual(
        tail.effects.map((e) => e.row.ref),
        Array.from({ length: 10 }, (_, k) => N - 10 + k).filter((i) => i % 2 === 0).map(refOf),
      );
      assert.deepEqual(Object.keys(tail.inputs).sort(), Array.from({ length: 10 }, (_, k) => refOf(N - 10 + k)).sort());

      const fileBytes = ["decisions.jsonl", "effects.jsonl", "inputs.jsonl"]
        .map((n) => statSync(join(stateDir, n)).size)
        .reduce((a, b) => a + b, 0);
      assert.ok(fileBytes > 600 * 1024, `fixture too small to prove anything: ${fileBytes} bytes`);
      assert.deepEqual(wholeReads, [], `a ledger file was read whole: ${wholeReads.join(", ")}`);
      // The reader steps 64 KiB at a time; ten rows need one step per file,
      // two when the oldest of them straddles a step.
      assert.ok(bytesRead <= 6 * 64 * 1024, `read ${bytesRead} bytes for ten rows out of ${fileBytes}`);
      assert.equal(tail.more, false);

      // limit takes the newest rows and says there are more.
      const limited = await ask(`from=0&to=9999999999999&limit=5`);
      assert.deepEqual(
        limited.decisions.map((d) => d.claims.ref),
        Array.from({ length: 5 }, (_, k) => refOf(N - 5 + k)),
      );
      assert.deepEqual(limited.effects.map((e) => e.row.ref), [refOf(N - 4), refOf(N - 2)]);
      assert.equal(limited.more, true);

      // By place: the newest page, the one above it, and nothing new since.
      bytesRead = 0;
      const page = await ask("before=end&limit=5");
      assert.deepEqual(page.decisions, limited.decisions);
      assert.deepEqual(page.effects, limited.effects);
      assert.deepEqual(Object.keys(page.inputs).sort(), Object.keys(limited.inputs).sort());
      assert.deepEqual([page.limit, "more" in page, "gap" in page], [5, false, false]);
      const above = await ask(`before=${encodeURIComponent(page.older!)}&limit=5`);
      assert.deepEqual(above.decisions.map((d) => d.claims.ref), Array.from({ length: 5 }, (_, k) => refOf(N - 10 + k)));
      assert.deepEqual([typeof above.older, "newer" in above], ["string", false]);
      const since = await ask(`after=${encodeURIComponent(page.newer!)}&limit=5`);
      assert.deepEqual([since.decisions, since.effects, since.inputs, since.newer, "gap" in since], [[], [], {}, page.newer, false]);
      const elsewhere = await ask("after=another:1:1&limit=5");
      assert.deepEqual([elsewhere.decisions, elsewhere.gap], [page.decisions, true]);
      assert.ok(bytesRead <= 20 * 64 * 1024, `read ${bytesRead} bytes for four pages of five out of ${fileBytes}`);
      assert.deepEqual(wholeReads, []);
      for (const [query, error] of [
        ["before=another:1", "bad-place"],
        [`before=legacy:3`, "bad-place"],
        ["before=", "bad-place"],
        ["before=end&after=legacy:0:0", "bad-window"],
        ["before=end&from=0", "bad-window"],
        ["after=legacy:0:0&to=9", "bad-window"],
        ["before=end&limit=-1", "bad-window"],
      ]) {
        const res = await fetch(`http://127.0.0.1:${bodyPort}/api/ledger?${query}`, { headers: { authorization: `Bearer ${audit}` } });
        assert.deepEqual([res.status, await res.json()], [400, { error }], query);
      }
      const brain = await issuer.sign({ scope: "verax:read" });
      const refused = await fetch(`http://127.0.0.1:${bodyPort}/api/ledger?before=end`, { headers: { authorization: `Bearer ${brain}` } });
      assert.equal(refused.status, 403);

      // Unbounded from=0 used to mean every row; the default cap is the next test.
    } finally {
      builtLedgerFs.open = origOpen;
      builtLedgerFs.readFile = origRead;
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await issuer.close();
    }
  });

  it("gives the effects of the rows a limit left, when the first of them is stamped after the next", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-window-order-"));
    const ledger = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER });
    try {
      for (const [i, at] of [0, 105, 100, 200].entries()) {
        await appendTestRecord(ledger, { ...record(i), timestampMs: BASE_MS + at }, inputsOf(i));
        await ledger.appendEffect({ ref: refOf(i), effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: BASE_MS + at });
      }
      const said: unknown[] = [];
      const res = { writeHead: () => undefined, end: (bytes: string) => said.push(JSON.parse(bytes)) };
      const url = new URL("http://body.test/api/ledger?from=0&limit=3");
      const services = { ledger, policyHash: "00".repeat(32), policyDocument: {} };
      await handleLedger({ res, url, services, stateDir } as unknown as Parameters<typeof handleLedger>[0]);
      const answer = said[0] as LedgerAnswer;
      assert.deepEqual([answer.effects.map((e) => e.row.ref), answer.more], [[refOf(1), refOf(2), refOf(3)], true]);
    } finally {
      ledger.close();
    }
  });

  it("gives the effect of each row it returns, whenever the call ended and whatever the clock said then", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-window-late-"));
    const ledger = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 2 });
    try {
      const end = (i: number, at: number) => ledger.appendEffect({ ref: refOf(i), effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: BASE_MS + at });
      for (const [i, at] of [0, 10_000].entries()) await appendTestRecord(ledger, { ...record(i), timestampMs: BASE_MS + at }, inputsOf(i));
      // The clock went back while the second call ran, and the first ended two pieces later.
      await end(1, 6_000);
      for (const [i, at] of [[2, 20_000], [3, 30_000], [4, 40_000]] as const) await appendTestRecord(ledger, { ...record(i), timestampMs: BASE_MS + at }, inputsOf(i));
      await end(0, 45_000);
      const ask = async (query: string): Promise<LedgerAnswer> => {
        const said: LedgerAnswer[] = [];
        const res = { writeHead: () => undefined, end: (bytes: string) => said.push(JSON.parse(bytes) as LedgerAnswer) };
        const services = { ledger, policyHash: "00".repeat(32), policyDocument: {} };
        await handleLedger({ res, url: new URL(`http://body.test/api/ledger?${query}`), services, stateDir } as unknown as Parameters<typeof handleLedger>[0]);
        return said[0]!;
      };
      const both = `from=${BASE_MS}&to=${BASE_MS + 10_001}`;
      assert.deepEqual((await ask(both)).effects.map((e) => e.row.ref).sort(), [refOf(0), refOf(1)]);
      const cut = await ask(`${both}&limit=1`);
      assert.deepEqual([cut.decisions.map((d) => d.claims.ref), cut.effects.map((e) => e.row.ref), cut.more], [[refOf(1)], [refOf(1)], true]);

      // The newest row's effect stands outside the window. It is looked for from that row's piece on, not from the first.
      const open_ = ledgerFs.open;
      const read: string[] = [];
      ledgerFs.open = (async (path: string, flags: string) => (read.push(String(path)), open_(path, flags))) as typeof open_;
      try {
        await end(4, 60_000);
        read.length = 0;
        const last = await ask(`from=${BASE_MS}&to=${BASE_MS + 50_000}&limit=1`);
        assert.deepEqual([last.decisions.map((d) => d.claims.ref), last.effects.map((e) => e.row.ref).sort()], [[refOf(4)], [refOf(0), refOf(4)]]);
        const pieces = readLedgerManifest(stateDir)!.pieces.map((piece) => join(stateDir, piece.effects));
        assert.deepEqual([pieces.length, read.includes(pieces[1]!), read.includes(pieces[2]!)], [3, false, true]);
      } finally {
        ledgerFs.open = open_;
      }
    } finally {
      ledger.close();
    }
  });

  it("counts a line it leaves out once, though two reads meet it", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-window-once-"));
    const ledger = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER });
    try {
      for (const i of [0, 1]) await appendTestRecord(ledger, { ...record(i), timestampMs: BASE_MS + i }, inputsOf(i));
      const end = (i: number, at: number) => ledger.appendEffect({ ref: refOf(i), effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: BASE_MS + at });
      await end(0, 2);
      appendFileSync(join(stateDir, "effects.jsonl"), '{"row":{"ref":"x"},"row":{"ref":"y"}}\n');
      await end(1, 900);
      const window = await ledger.decisionsWindowUnread(BASE_MS, BASE_MS + 10);
      const effects = await ledger.effectsWindowUnread(BASE_MS, BASE_MS + 10, window);
      assert.deepEqual([effects.rows.map((e) => e.row.ref), effects.unread], [[refOf(0), refOf(1)], 1]);
      assert.equal((await ledger.effectsWindowUnread(BASE_MS, BASE_MS + 10)).unread, 1);
    } finally {
      ledger.close();
    }
  });

  it("2: a from/to window that crosses a close at 30 returns both pieces and more", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-window-rot-"));
    const realOpen = ledgerFs.open;
    ledgerFs.open = (async (path: string, flags: string) => {
      const fh = await open(path, flags);
      return { write: (data: string) => fh.write(data), sync: async () => undefined, close: () => fh.close() };
    }) as unknown as typeof open;
    const writer = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 30 });
    try {
      for (let i = 0; i < 60; i += 1) {
        await appendTestRecord(writer, record(i), inputsOf(i));
      }
    } finally {
      writer.close();
      ledgerFs.open = realOpen;
    }
    giveKeys(stateDir);
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
    const bodyPort = (server.address() as { port: number }).port;
    try {
      const audit = await issuer.sign({ scope: "verax:read verax:audit" });
      const res = await fetch(
        `http://127.0.0.1:${bodyPort}/api/ledger?from=${tsOf(20)}&to=${tsOf(41)}&limit=15`,
        { headers: { authorization: `Bearer ${audit}` } },
      );
      assert.equal(res.status, 200);
      const body = (await res.json()) as LedgerAnswer & { piecesTouched?: string[] };
      // Rows 26..29 are in the closed piece, 30..40 in the open one.
      assert.deepEqual(
        body.decisions.map((d) => d.claims.ref),
        Array.from({ length: 15 }, (_, k) => refOf(26 + k)),
      );
      assert.equal(body.more, true);
      assert.ok(body.piecesTouched && body.piecesTouched.length >= 2, `piecesTouched=${JSON.stringify(body.piecesTouched)}`);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await issuer.close();
    }
  });

  it("an omitted limit returns the newest 1000 rows and a huge limit clips to 5000", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-ledger-limit-"));
    await buildLedger(stateDir);
    giveKeys(stateDir);
    const audience = "http://127.0.0.1/verax-test";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
    });
    const bodyPort = (server.address() as { port: number }).port;
    try {
      const audit = await issuer.sign({ scope: "verax:read verax:audit" });
      const ask = async (query: string): Promise<LedgerAnswer> => {
        const res = await fetch(`http://127.0.0.1:${bodyPort}/api/ledger?${query}`, {
          headers: { authorization: `Bearer ${audit}` },
        });
        assert.equal(res.status, 200);
        return (await res.json()) as LedgerAnswer;
      };

      const all = await ask(`from=0&to=${Number.MAX_SAFE_INTEGER}`);
      assert.equal(all.decisions.length, 1000);
      assert.equal(all.more, true);
      assert.equal(all.limit, 1000);
      assert.deepEqual(
        all.decisions.map((d) => d.claims.ref),
        Array.from({ length: 1000 }, (_, k) => refOf(N - 1000 + k)),
      );

      const clipped = await ask(`from=0&to=${Number.MAX_SAFE_INTEGER}&limit=99999`);
      assert.equal(clipped.limit, 5000);
      assert.equal(clipped.decisions.length, N);
      assert.equal(clipped.more, false);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await issuer.close();
    }
  });
});
