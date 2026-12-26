import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import fs, { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { createProxy, FileLedger, listPieceFiles, loadPolicy } from "@verax-ai/proxy";

import { createBodyServices } from "../src/wiring.ts";
import { runDoctor } from "../src/doctor.ts";

const policyFile = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "proxy", "policy", "default.json");

function testKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function envFor(dir: string): NodeJS.ProcessEnv {
  return {
    VERAX_ISSUER: "http://127.0.0.1:8790",
    VERAX_JWKS_URL: "http://127.0.0.1:8790/.well-known/jwks.json",
    VERAX_AUDIENCE: "http://127.0.0.1:8787",
    VERAX_STATE_DIR: dir,
    VERAX_POLICY_FILE: policyFile,
    VERAX_HEARTBEAT_MAX_MS: "60000",
  };
}

async function putOnce(dir: string, ref: string) {
  const keys = testKeys();
  const services = createBodyServices({
    stateDir: dir,
    policyFile,
    recordSigner: keys,
    effectSigner: keys,
    now: () => 9_000,
    nonce: () => ref,
  });
  const allowed = await services.proxy.call(
    {
      name: "memory.put",
      arguments: {
        id: `note-${ref}`,
        body: { t: 1 },
        source: { uri: "file://t", retrievedAtMs: 1 },
        validUntilMs: 9_999,
      },
    },
    { brain: "brain-1", scopes: new Set(["verax:memory"]) },
  );
  assert.equal(allowed.isError, false);
  services.ledger.close();
}

describe("evidence copy and heartbeat", () => {
  it("mirrors the decision line and doctor sees a live heartbeat", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-copy-ok-"));
    await putOnce(dir, "copy-1");
    assert.equal(existsSync(join(dir, "evidence-copy", "decisions.jsonl")), true);
    const src = readFileSync(join(dir, "decisions.jsonl"), "utf8");
    const copy = readFileSync(join(dir, "evidence-copy", "decisions.jsonl"), "utf8");
    assert.equal(copy, src);
    const hb = JSON.parse(readFileSync(join(dir, "heartbeat.json"), "utf8")) as {
      lastDecisionN?: number;
    };
    assert.equal(hb.lastDecisionN, 1);
    const checks = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]);
    const pulse = checks.find((c) => c.id === "heartbeat");
    assert.equal(pulse?.level, "ok");
    const mirror = checks.find((c) => c.id === "evidence-copy");
    assert.equal(mirror?.level, "ok");
  });

  it("a stale heartbeat is spoken as silent by verax doctor", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-copy-silent-"));
    await putOnce(dir, "copy-2");
    writeFileSync(
      join(dir, "heartbeat.json"),
      `${JSON.stringify({ atMs: 1, pid: 1, lastDecisionN: 1, lastEffectN: 1 })}\n`,
      { encoding: "utf8" },
    );
    const checks = runDoctor({ ...envFor(dir), VERAX_HEARTBEAT_MAX_MS: "50" }, ["node", "cli.ts", "doctor"]);
    const pulse = checks.find((c) => c.id === "heartbeat");
    assert.equal(pulse?.level, "fail");
    assert.match(pulse?.detail ?? "", /silent/);
  });

  it("a short or corrupt copy is visible", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-copy-lag-"));
    await putOnce(dir, "copy-3");
    writeFileSync(join(dir, "evidence-copy", "decisions.jsonl"), "", { encoding: "utf8" });
    const lag = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");
    assert.equal(lag?.level, "fail");
    assert.match(lag?.detail ?? "", /stale|behind|short/);
    writeFileSync(join(dir, "evidence-copy", "decisions.jsonl"), "{not-json\n", { encoding: "utf8" });
    const bad = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");
    assert.equal(bad?.level, "fail");
    assert.match(bad?.detail ?? "", /corrupt/);
  });

  it("an effects copy that falls behind is visible too, not only decisions", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-copy-effects-"));
    await putOnce(dir, "copy-4");
    // Half the evidence is the effect rows; a mirror that drops them silently is
    // the same silence this section exists to break.
    writeFileSync(join(dir, "evidence-copy", "effects.jsonl"), "", { encoding: "utf8" });
    const lag = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");
    assert.equal(lag?.level, "fail", JSON.stringify(lag));
    assert.match(lag?.detail ?? "", /effect/);

    writeFileSync(join(dir, "evidence-copy", "effects.jsonl"), "{not-json\n", { encoding: "utf8" });
    const bad2 = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");
    assert.equal(bad2?.level, "fail");
    assert.match(bad2?.detail ?? "", /corrupt/);
  });

  it("7: a truncated closed-piece copy fails even when the other piece matches", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-copy-piece-"));
    const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 2 });
    try {
      await putOn(ledger, "p1");
      await putOn(ledger, "p2");
      await putOn(ledger, "p3");
      await putOn(ledger, "p4");
    } finally {
      ledger.close();
    }
    const pieces = listPieceFiles(dir);
    const closed = pieces.find((p) => p.id === "legacy");
    const open = pieces.find((p) => p.id !== "legacy");
    assert.ok(closed && open);
    writeFileSync(closed!.copyDecisions, "", { encoding: "utf8" });
    const lag = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");
    assert.equal(lag?.level, "fail", JSON.stringify(lag));
    assert.match(lag?.detail ?? "", /legacy|stale|behind/);
  });

  describe("a copy that is short when the ledger is opened again", () => {
    const FILES = ["decisions.jsonl", "effects.jsonl"] as const;
    const read = (path: string) => (existsSync(path) ? readFileSync(path, "utf8") : null);
    const mirror = (dir: string) => runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "evidence-copy");

    /** Three calls on a ledger; then `change` has the text of each copy, and the ledger is opened again. */
    async function reopened(change: (copy: string, file: string) => string | null, spoil = (_dir: string): void => {}) {
      const dir = mkdtempSync(join(tmpdir(), "verax-copy-short-"));
      const keys = testKeys();
      const ledger = new FileLedger(dir, { recordSigner: keys });
      for (const ref of ["c1", "c2", "c3"]) await putOn(ledger, ref);
      await ledger.close();
      const copyOf = (file: string) => join(dir, "evidence-copy", file);
      spoil(dir);
      const left = FILES.map((file) => {
        const text = change(readFileSync(copyOf(file), "utf8"), file);
        if (text === null) unlinkSync(copyOf(file));
        else writeFileSync(copyOf(file), text);
        return text;
      });
      if (left.every((text) => text === null)) rmdirSync(join(dir, "evidence-copy"));
      const said: string[] = [];
      const write = process.stderr.write;
      process.stderr.write = ((text: string) => said.push(String(text)) > 0) as typeof process.stderr.write;
      try {
        const again = new FileLedger(dir, { recordSigner: keys });
        await again.close();
      } finally {
        process.stderr.write = write;
      }
      return {
        level: mirror(dir)?.level,
        whole: FILES.map((file) => read(copyOf(file)) === readFileSync(join(dir, file), "utf8")),
        asLeft: FILES.map((file, i) => read(copyOf(file)) === left[i]),
        said: said.filter((line) => line.includes("evidence-copy")),
      };
    }

    // A process that ends between a line and its copy leaves this.
    it("gets the lines it lacks, and the operator is told", async () => {
      for (const [change, lines, half] of [
        [(copy: string) => copy.slice(0, copy.lastIndexOf("\n", copy.length - 2) + 1), 1, false],
        [(copy: string) => copy.slice(0, copy.length - 40), 1, true],
        [() => "", 3, false],
        [() => null, 3, false],
      ] as const) {
        const { level, whole, said } = await reopened(change);
        assert.deepEqual([level, whole], ["ok", [true, true]], String(change));
        const told = said.map((line) => /evidence-copy.(\w+)\.jsonl (was never finished|lacked \d+ line)/.exec(line)?.slice(1).join(" "));
        const ends = half ? ["decisions was never finished", "effects was never finished"] : [];
        assert.deepEqual(told, [...ends, `decisions lacked ${lines} line`, `effects lacked ${lines} line`], said.join(""));
      }
    });

    it("gets the lines it lacks also behind a gap, as an end of 0.13.1 left it", async () => {
      const { level, whole, said } = await reopened((copy) => copy.split("\n").filter((_, at) => at !== 1).join("\n"));
      assert.deepEqual([level, whole, said.length], ["ok", [true, true], 2], said.join(""));
    });

    it("is left as it is when it has a line that is not in the file, so that doctor names it", async () => {
      for (const change of [
        (copy: string) => copy.slice(0, copy.lastIndexOf("\n", copy.length - 2) + 1).replace("c1", "x1"),
        (copy: string) => `${copy}${copy.split("\n")[0]}\n`,
      ]) {
        const { level, whole, asLeft, said } = await reopened(change);
        assert.deepEqual([level, whole, asLeft], ["fail", [false, false], [true, true]]);
        assert.deepEqual(said.map((line) => /(\w+)\.jsonl is not a copy of \1\.jsonl; it gets no more lines until the next start\n$/.exec(line)?.[1]), ["decisions", "effects"]);
      }
    });

    it("gets no line of a file that cannot be read", async () => {
      const first = (copy: string) => copy.slice(0, copy.indexOf("\n") + 1);
      const { whole, asLeft } = await reopened(first, (dir) => {
        const path = join(dir, "decisions.jsonl");
        const [one, two, ...rest] = readFileSync(path, "utf8").split("\n");
        writeFileSync(path, [one, two!.slice(0, 50), ...rest].join("\n"));
      });
      assert.deepEqual([whole, asLeft], [[false, true], [true, false]]);
    });

    it("gets them also when its piece is closed, unless the file has not the rows that it was closed with", async () => {
      const same = (text: string) => text;
      const cut = (text: string) => text.slice(0, text.lastIndexOf("\n", text.length - 2) + 1);
      for (const [change, source, whole] of [
        [cut, same, true],
        [(text: string) => text.slice(0, text.length - 40), same, true],
        [cut, (text: string) => `${text}${text.split("\n")[0]}\n`, false],
        // A reader passes over an empty line, so it is no row too many.
        [cut, (text: string) => `${text}\n`, true],
        [() => null, same, false],
      ] as const) {
        const dir = mkdtempSync(join(tmpdir(), "verax-copy-closed-"));
        const opts = { recordSigner: testKeys(), pieceMaxRows: 2 };
        const ledger = new FileLedger(dir, opts);
        for (const ref of ["c1", "c2", "c3"]) await putOn(ledger, ref);
        await ledger.close();
        const { decisions, effects, copyDecisions, copyEffects } = listPieceFiles(dir)[0]!;
        const left = [copyDecisions, copyEffects].map((path) => {
          const text = change(readFileSync(path, "utf8"));
          if (text === null) unlinkSync(path);
          else writeFileSync(path, text);
          return text;
        });
        for (const path of [decisions, effects]) writeFileSync(path, source(readFileSync(path, "utf8")));
        await new FileLedger(dir, opts).close();
        assert.deepEqual([copyDecisions, copyEffects].map(read), whole ? [decisions, effects].map(read) : left, `${change} ${source}`);
      }
    });

    it("gets those of many closed pieces while the lock is seen to beat", async () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-copy-beat-"));
      const opts = { recordSigner: testKeys(), pieceMaxRows: 1 };
      const ledger = new FileLedger(dir, opts);
      for (const ref of ["c1", "c2", "c3", "c4"]) await putOn(ledger, ref);
      await ledger.close();
      const closed = listPieceFiles(dir).slice(0, 4);
      for (const { copyDecisions } of closed) writeFileSync(copyDecisions, "");
      const real = fs.utimesSync;
      const write = process.stderr.write;
      const seen: string[] = [];
      Object.assign(fs, {
        utimesSync: (at: string, ...rest: unknown[]) => {
          if (String(at).endsWith("ledger.lock")) seen.push("beat");
          return (real as (...all: unknown[]) => unknown)(at, ...rest);
        },
      });
      process.stderr.write = ((text: string) => seen.push(String(text).includes("lacked") ? "completed" : "said") > 0) as typeof process.stderr.write;
      syncBuiltinESMExports();
      try {
        await new FileLedger(dir, opts).close();
      } finally {
        Object.assign(fs, { utimesSync: real });
        process.stderr.write = write;
        syncBuiltinESMExports();
      }
      assert.deepEqual(closed.map(({ copyDecisions }) => read(copyDecisions)), closed.map(({ decisions }) => read(decisions)));
      const from = seen.indexOf("completed");
      assert.deepEqual(seen.slice(from, seen.lastIndexOf("completed") + 1), ["completed", "beat", "completed", "beat", "completed", "beat", "completed"]);
    });

    it("is not written to when nothing is missing", async () => {
      const same = await reopened((copy) => copy);
      assert.deepEqual(same, { level: "ok", whole: [true, true], asLeft: [true, true], said: [] });
    });
  });

  it("ledger-index is ok when the index names every decision", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-index-ok-"));
    const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 50 });
    try {
      await putOn(ledger, "i1");
      await putOn(ledger, "i2");
    } finally {
      ledger.close();
    }
    const idx = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "ledger-index");
    assert.equal(idx?.level, "ok", JSON.stringify(idx));
    assert.match(idx?.detail ?? "", /index names \d+ of \d+ decisions/);
  });

  it("ledger-index fails when decisions exist and the index file is missing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-index-missing-"));
    const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 50 });
    try {
      await putOn(ledger, "m1");
      await putOn(ledger, "m2");
    } finally {
      ledger.close();
    }
    // The next open rebuilds it; a running body holds them in memory.
    unlinkSync(join(dir, "index.jsonl"));
    const idx = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "ledger-index");
    assert.equal(idx?.level, "fail", JSON.stringify(idx));
    assert.match(idx?.detail ?? "", /index names 0 of 2 decisions/);
  });

  it("ledger-index fails when a decision line is dropped from the index", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-index-short-"));
    const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 50 });
    try {
      await putOn(ledger, "s1");
      await putOn(ledger, "s2");
    } finally {
      ledger.close();
    }
    const indexFile = join(dir, "index.jsonl");
    const lines = readFileSync(indexFile, "utf8").split("\n").filter((l) => l !== "");
    const drop = lines.findIndex((l) => {
      const row = JSON.parse(l) as { kind?: string };
      return row.kind === "allow" || row.kind === "deny" || row.kind === "defer";
    });
    assert.ok(drop >= 0);
    lines.splice(drop, 1);
    writeFileSync(indexFile, `${lines.join("\n")}\n`);
    const idx = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "ledger-index");
    assert.equal(idx?.level, "fail", JSON.stringify(idx));
    assert.match(idx?.detail ?? "", /of \d+/);
  });

  it("ledger-index fails when an index row names a piece the manifest does not", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-index-ghost-"));
    const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 50 });
    try {
      await putOn(ledger, "g1");
      await putOn(ledger, "g2");
    } finally {
      ledger.close();
    }
    const indexFile = join(dir, "index.jsonl");
    const lines = readFileSync(indexFile, "utf8").split("\n").filter((l) => l !== "");
    const edited = lines.map((l, i) => {
      if (i !== 0) return l;
      const row = JSON.parse(l) as Record<string, unknown>;
      return JSON.stringify({ ...row, piece: "ghost" });
    });
    writeFileSync(indexFile, `${edited.join("\n")}\n`);
    const idx = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).find((c) => c.id === "ledger-index");
    assert.equal(idx?.level, "fail", JSON.stringify(idx));
  });
});

async function putOn(ledger: FileLedger, ref: string): Promise<void> {
  const keys = testKeys();
  const policy = loadPolicy(readFileSync(policyFile, "utf8"));
  const proxy = createProxy({
    policy,
    effectSigner: keys,
    ledger,
    now: () => 9_000,
    nonce: () => ref,
    inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
  });
  const allowed = await proxy.call(
    {
      name: "memory.put",
      arguments: {
        id: `note-${ref}`,
        body: { t: 1 },
        source: { uri: "file://t", retrievedAtMs: 1 },
        validUntilMs: 9_999,
      },
    },
    { brain: "brain-1", scopes: new Set(["verax:memory"]) },
  );
  assert.equal(allowed.isError, false);
}
