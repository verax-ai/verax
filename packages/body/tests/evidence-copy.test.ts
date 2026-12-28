import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import fs, { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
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

/** A process that does not run, found the way doctor.test.ts finds one. */
function deadPid(): number {
  for (let pid = 1_000_000; pid < 1_000_200; pid += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return pid;
    }
  }
  throw new Error("no-dead-pid");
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
        kept: FILES.map((file) => read(`${copyOf(file)}.torn`) ?? ""),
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
        const told = said.map((line) => /evidence-copy.(\w+)\.jsonl (are no rows|lacked \d+ line)/.exec(line)?.slice(1).join(" "));
        const each = (name: string) => [...(half ? [`${name} are no rows`] : []), `${name} lacked ${lines} line`];
        assert.deepEqual(told, [...each("decisions"), ...each("effects")], said.join(""));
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

    it("has a last line that only lost its end, and keeps the bytes that a power cut left behind its rows", async () => {
      const lastRow = (copy: string) => copy.lastIndexOf("\n", copy.length - 2) + 1;
      for (const [change, torn, told] of [
        [(copy: string) => copy.slice(0, -1), /^$/, []],
        [(copy: string) => copy.split("\n").slice(1).join("\n").slice(0, -1), /^$/, ["lacked 1 line"]],
        [(copy: string) => `${copy}${"\0".repeat(30)}`, /^\0{30}\n$/, ["are no rows"]],
        // As long as its file, and still not the same.
        [(copy: string) => copy.slice(0, lastRow(copy)).padEnd(copy.length, "\0"), /^\0+\n$/, ["are no rows", "lacked 1 line"]],
      ] as const) {
        const cut: string[] = [];
        const { truncateSync } = fs;
        fs.truncateSync = ((path: string, size: number) => (cut.push(path), truncateSync(path, size))) as typeof fs.truncateSync;
        syncBuiltinESMExports();
        const { level, whole, kept, said } = await reopened(change).finally(() => {
          Object.assign(fs, { truncateSync });
          syncBuiltinESMExports();
        });
        assert.deepEqual([level, whole], ["ok", [true, true]], String(change));
        // A row that lacks nothing but its end stays where it is.
        if (told.length === 0) assert.deepEqual(cut, []);
        for (const text of kept) assert.match(text, torn, String(change));
        assert.deepEqual(said.map((line) => /are no rows|lacked \d+ line/.exec(line)?.[0]), [...told, ...told], said.join(""));
      }
    });

    it("gets them also when its piece is closed, unless the file lacks rows that it was closed with", async () => {
      const same = (text: string) => text;
      const cut = (text: string) => text.slice(0, text.lastIndexOf("\n", text.length - 2) + 1);
      for (const [change, source, whole] of [
        [cut, same, true],
        [(text: string) => text.slice(0, text.length - 40), same, true],
        // Up to 0.13.1 a row whose copy failed was not counted, and its piece was closed with a number too low.
        [cut, (text: string) => `${text}${text.split("\n")[0]}\n`, true],
        // A reader passes over an empty line, so it is no row too many.
        [cut, (text: string) => `${text}\n`, true],
        [(text: string) => cut(cut(text)), cut, false],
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
      assert.deepEqual(same, { level: "ok", whole: [true, true], asLeft: [true, true], kept: ["", ""], said: [] });
    });
  });

  describe("beside a body at work", () => {
    type Frame = Map<string, string>;
    const steps = ["writeSync", "writeFileSync", "appendFileSync", "renameSync", "truncateSync", "ftruncateSync", "unlinkSync", "mkdirSync"] as const;
    const real = { readFileSync, statSync: fs.statSync, ...Object.fromEntries(steps.map((name) => [name, fs[name]])) } as Pick<
      typeof fs,
      "readFileSync" | "statSync" | (typeof steps)[number]
    >;
    const restore = (): void => {
      Object.assign(fs, real);
      syncBuiltinESMExports();
    };

    const frameOf = (dir: string): Frame => {
      const frame: Frame = new Map();
      for (const one of readdirSync(dir, { recursive: true, withFileTypes: true })) {
        if (one.isFile()) frame.set(join(one.parentPath, one.name).slice(dir.length + 1), real.readFileSync(join(one.parentPath, one.name), "utf8"));
      }
      return frame;
    };

    /** The files of a ledger after every step on the disk that it takes, and after every whole call. */
    async function frames(refs: readonly string[], pieceMaxRows: number, fromItsStart = false): Promise<{ steps: Frame[]; calls: Frame[] }> {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-frames-"));
      const seen: Frame[] = [];
      const calls: Frame[] = [];
      const look = (): void => {
        const frame = frameOf(dir);
        // Another process holds it: this one is doctor.
        if (frame.has("ledger.lock")) frame.set("ledger.lock", JSON.stringify({ pid: process.ppid, startedAt: 1 }));
        seen.push(frame);
      };
      const watch = (): void => {
        for (const name of steps) {
          Object.assign(fs, { [name]: (...all: unknown[]) => {
            const done = (real[name] as (...all: unknown[]) => unknown)(...all);
            look();
            return done;
          } });
        }
        syncBuiltinESMExports();
      };
      if (fromItsStart) {
        look();
        watch();
      }
      const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows });
      try {
        if (!fromItsStart) {
          await putOn(ledger, "before");
          watch();
        }
        for (const ref of refs) {
          await putOn(ledger, ref);
          calls.push(seen.at(-1)!);
        }
      } finally {
        restore();
        ledger.close();
      }
      return { steps: seen, calls };
    }
    // Two pieces, and the change from one to the other.
    const twoPieces = () => frames(["one", "two", "three", "four"], 3);

    /** Doctor, started at one of the frames: with every file that it reads the body goes on by one. */
    function doctorFrom(all: readonly Frame[], start: number, broken: (path: string, text: string) => string = (_, text) => text) {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-at-work-"));
      let at = start;
      let looks = 0;
      const lay = (frame: Frame, before: Frame): void => {
        for (const path of before.keys()) if (!frame.has(path)) real.unlinkSync(join(dir, path));
        for (const [path, text] of frame) {
          if (before.get(path) === text) continue;
          real.mkdirSync(dirname(join(dir, path)), { recursive: true });
          real.writeFileSync(join(dir, path), broken(path, text));
        }
      };
      lay(all[at]!, new Map());
      fs.readFileSync = ((path: string, how: BufferEncoding) => {
        try {
          return real.readFileSync(path, how);
        } finally {
          if (path === join(dir, "heartbeat.json")) looks += 1;
          if (`${path}`.startsWith(dir) && at + 1 < all.length) lay(all[at + 1]!, all[at++]!);
        }
      }) as typeof fs.readFileSync;
      syncBuiltinESMExports();
      try {
        const checks = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).filter(({ id }) => ["ledger-manifest", "ledger-index", "evidence-copy", "heartbeat"].includes(id));
        return { checks, looks };
      } finally {
        restore();
      }
    }

    it("a row that is being written is no fault, whenever doctor looks", async () => {
      const { steps: all } = await twoPieces();
      assert.ok(all.length > 30, `${all.length} steps`);
      const needed: number[] = [];
      for (let start = 0; start < all.length; start += 1) {
        const { checks, looks } = doctorFrom(all, start);
        assert.deepEqual(checks.map(({ id, level }) => [id, level]), [["ledger-index", "ok"], ["heartbeat", "ok"], ["evidence-copy", "ok"]], `from step ${start} of ${all.length}`);
        needed.push(looks);
      }
      assert.ok(Math.max(...needed) <= 3, `looks needed: ${needed.join(" ")}`);
    });

    it("a body that starts while doctor looks is no fault", async () => {
      const { steps: all } = await frames(["one"], 3, true);
      assert.equal(all[0]!.size, 0);
      // One that was killed left its lock.
      const killed = JSON.stringify({ pid: deadPid(), startedAt: 1 });
      for (const nothing of [new Map(), new Map([["ledger.lock", killed]])]) {
        // It is there after one read of nothing, or after some, and by then anywhere in its first call.
        for (const reads of [1, 2, 3, 4, 5, 6, 7]) {
          for (let at = 1; at < all.length; at += 1) {
            const { checks } = doctorFrom([...Array<Frame>(reads).fill(nothing), ...all.slice(at)], 0);
            assert.deepEqual(checks.filter(({ level }) => level !== "ok"), [], `${reads} reads of ${nothing.size} file(s), then from step ${at} of ${all.length}`);
          }
        }
      }
    });

    it("a body that starts and ends while doctor looks is no fault", async () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-life-"));
      const recordSigner = testKeys();
      const life = async (...refs: string[]): Promise<Frame> => {
        const ledger = new FileLedger(dir, { recordSigner, pieceMaxRows: 3 });
        for (const ref of refs) await putOn(ledger, ref);
        await ledger.close();
        return frameOf(dir);
      };
      const before = await life("one", "two");
      const after = await life("three", "four");
      assert.ok(!before.has("ledger.lock") && !after.has("ledger.lock"));
      assert.notEqual(before.get("ledger-manifest.json"), after.get("ledger-manifest.json"));
      for (let reads = 1; reads <= 14; reads += 1) {
        const { checks } = doctorFrom([...Array<Frame>(reads).fill(before), after], 0);
        assert.deepEqual(checks.filter(({ level }) => level !== "ok"), [], `${reads} reads`);
      }
    });

    /** Doctor, and what happens right behind its `nth` look at a file: at the text, or at size and time. */
    function doctorWhile(dir: string, look: "readFileSync" | "statSync", path: string, nth: number, happens: () => void) {
      let n = 0;
      Object.assign(fs, {
        [look]: (...args: unknown[]) => {
          const found = (real[look] as (...args: unknown[]) => unknown)(...args);
          if (args[0] === path && (n += 1) === nth) happens();
          return found;
        },
      });
      syncBuiltinESMExports();
      try {
        return runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]);
      } finally {
        restore();
      }
    }

    it("it looks again when a body was there at the beginning, or wrote any file meanwhile", async () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-again-"));
      const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 2 });
      for (const ref of ["one", "two", "three"]) await putOn(ledger, ref);
      await ledger.close();
      const copy = join(dir, "evidence-copy", "decisions.jsonl");
      const whole = readFileSync(copy, "utf8");
      const faults = (checks: ReturnType<typeof runDoctor>): string[] =>
        checks.filter(({ id, level }) => level === "fail" && ["ledger-manifest", "ledger-index", "evidence-copy", "ledger-lock"].includes(id)).map(({ detail }) => detail);
      // The copy gets its lines right after doctor read it, and nobody is there any more. One other file was written, with
      // what it had.
      for (const name of ["ledger-manifest.json", "index.jsonl", "heartbeat.json"]) {
        writeFileSync(copy, "");
        const seen = doctorWhile(dir, "readFileSync", copy, 1, () => {
          real.writeFileSync(copy, whole);
          real.writeFileSync(join(dir, name), real.readFileSync(join(dir, name)));
        });
        assert.deepEqual(faults(seen), [], name);
      }
      // A body that is there when doctor begins, and ends when it has looked at all.
      const lock = join(dir, "ledger.lock");
      writeFileSync(copy, "");
      writeFileSync(lock, JSON.stringify({ pid: process.ppid, startedAt: 1 }));
      const seen = doctorWhile(dir, "statSync", join(dir, "heartbeat.json"), 2, () => {
        real.writeFileSync(copy, whole);
        real.unlinkSync(lock);
      });
      assert.deepEqual(faults(seen), []);
      assert.ok(!existsSync(lock));
      // And one that goes while doctor watches whether its lock moves.
      writeFileSync(lock, JSON.stringify({ pid: process.ppid, startedAt: 1, beatMs: 20 }));
      const gone = doctorWhile(dir, "statSync", lock, 1, () => real.unlinkSync(lock));
      assert.deepEqual(gone.filter(({ id }) => id === "ledger-lock"), []);
      // Without any of that, what is wrong is told.
      writeFileSync(copy, "");
      assert.match(faults(doctorWhile(dir, "readFileSync", copy, 1, () => {})).join(), /^evidence copy is stale on piece legacy: it has 0 of 2 decision line/);
    });

    it("a lock that goes, or is only being made, while doctor looks is no fault, and one that stays unreadable is", async () => {
      const held = JSON.stringify({ pid: process.ppid, startedAt: 1 });
      const alive = [["warn", `ledger.lock is held by live pid ${process.ppid}`]] as const;
      for (const [first, then, said, at] of [
        [held, undefined, [], 1],
        ["", held, alive, 1],
        // Whoever makes it can be kept from the rest of that for a good while by a machine that has much to do.
        ["", held, alive, 40],
        ["", "", [["fail", "ledger.lock is unreadable"]], 1],
      ] as const) {
        const dir = mkdtempSync(join(tmpdir(), "verax-doctor-lock-"));
        await putOnce(dir, "one");
        const lock = join(dir, "ledger.lock");
        writeFileSync(lock, first);
        let reads = 0;
        fs.readFileSync = ((path: string, how: BufferEncoding) => {
          if (path !== lock) return real.readFileSync(path, how);
          reads += 1;
          if (reads === at && then === undefined) real.unlinkSync(lock);
          const text = real.readFileSync(path, how);
          if (reads === at && then !== undefined) real.writeFileSync(lock, then);
          return text;
        }) as typeof fs.readFileSync;
        syncBuiltinESMExports();
        let checks: ReturnType<typeof runDoctor>;
        try {
          checks = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]);
        } finally {
          restore();
        }
        assert.deepEqual(checks.filter(({ id }) => id === "ledger-lock").map(({ level, detail }) => [level, detail]), said);
      }
    });

    it("each fault is told, also beside another, and none that is not there", async () => {
      const place = async (): Promise<{ dir: string; read: (name: string) => string; write: (name: string, text: string) => void }> => {
        const dir = mkdtempSync(join(tmpdir(), "verax-doctor-faults-"));
        const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 2 });
        for (const ref of ["one", "two", "three"]) await putOn(ledger, ref);
        await ledger.close();
        return { dir, read: (name) => readFileSync(join(dir, name), "utf8"), write: (name, text) => writeFileSync(join(dir, name), text) };
      };
      const told = (dir: string): string[] =>
        runDoctor(envFor(dir), ["node", "cli.ts", "doctor"])
          .filter(({ id, level }) => level === "fail" && ["ledger-index", "evidence-copy", "ledger-lines"].includes(id))
          .map(({ id, detail }) => `${id}: ${detail}`);

      // The ledger has no decision any more, and the index names one.
      const none = mkdtempSync(join(tmpdir(), "verax-doctor-none-"));
      await putOnce(none, "one");
      for (const name of ["decisions.jsonl", join("evidence-copy", "decisions.jsonl")]) writeFileSync(join(none, name), "");
      assert.match(told(none)[0] ?? "", /^ledger-index: index names 1 of 0 decisions/);

      // The effects of a closed piece are gone, and so is their copy.
      const lost = await place();
      for (const name of ["effects.jsonl", join("evidence-copy", "effects.jsonl")]) unlinkSync(join(lost.dir, name));
      assert.deepEqual(told(lost.dir), ["ledger-index: piece legacy has 0 effect line(s), the manifest says 1"]);
      unlinkSync(join(lost.dir, "index.jsonl"));
      assert.deepEqual(told(lost.dir), [
        "ledger-index: piece legacy has 0 effect line(s), the manifest says 1",
        "ledger-index: index names 0 of 3 decisions; the next open rebuilds it, a running body holds them in memory",
      ]);

      // One line that is no JSON is one fault, in a closed piece and in the open one. The lines behind it are counted.
      for (const nth of [0, 1]) {
        const torn = await place();
        const { id, decisions } = listPieceFiles(torn.dir)[nth]!;
        writeFileSync(decisions, readFileSync(decisions, "utf8").replace("{", "}"));
        assert.deepEqual(told(torn.dir), [`evidence-copy: source decisions.jsonl on piece ${id} is corrupt`]);
      }
      // Half a line at the end of the open piece is no decision that the index lacks.
      const half = await place();
      const open = listPieceFiles(half.dir)[1]!;
      writeFileSync(open.decisions, `${readFileSync(open.decisions, "utf8")}{"half`);
      assert.deepEqual(told(half.dir), [`evidence-copy: source decisions.jsonl on piece ${open.id} is corrupt`]);

      // What is wrong with the index is told also when the pieces cannot be compared with it.
      const both = await place();
      both.write("decisions.jsonl", both.read("decisions.jsonl").split("\n").slice(1).join("\n"));
      both.write("index.jsonl", both.read("index.jsonl").replace('"legacy"', '"nowhere"'));
      assert.deepEqual(told(both.dir).filter((line) => line.startsWith("ledger-index")), [
        "ledger-index: piece legacy has 1 decision line(s), the manifest says 2",
        "ledger-index: index names piece nowhere that the manifest does not",
      ]);
    });

    it("one look is enough when whole rows come between any two reads", async () => {
      // A body that never rests leaves no quiet moment to wait for.
      const { calls } = await frames(Array.from({ length: 24 }, (_, n) => `row-${n}`), 50);
      for (let start = 0; start < 6; start += 1) {
        const { checks, looks } = doctorFrom(calls, start);
        assert.deepEqual([...checks.map(({ level }) => level), looks], ["ok", "ok", "ok", 1], JSON.stringify(checks));
      }
      // Nor is there one in a body that has only just begun, and has no index yet.
      for (const reads of [1, 2, 3]) {
        const { checks, looks } = doctorFrom([...Array<Frame>(reads).fill(new Map()), ...calls], 0);
        assert.deepEqual([...checks.map(({ level }) => level), looks], ["ok", "ok", "ok", 1], `${reads}: ${JSON.stringify(checks)}`);
      }
    });

    for (const [what, file, broken, id, said] of [
      ["a copy that lacks a line", "evidence-copy/decisions.jsonl", (text: string) => text.slice(text.indexOf("\n") + 1), "evidence-copy", /evidence copy is stale on piece legacy: it has 2 of 3 decision line/],
      ["a copy with another row", "evidence-copy/decisions.jsonl", (text: string) => text.replace('"allow"', '"deny"'), "evidence-copy", /piece legacy has as many decision lines as its source, and they do not say the same/],
      ["a piece that lacks a line", "decisions.jsonl", (text: string) => text.slice(text.indexOf("\n") + 1), "evidence-copy", /source is shorter than its evidence copy on piece legacy/],
      ["an index that lacks a line", "index.jsonl", (text: string) => text.slice(text.indexOf("\n") + 1), "ledger-index", /index names 4 of 5 decisions/],
    ] as const) {
      it(`${what} is told`, async () => {
        const { steps: all } = await twoPieces();
        const { checks } = doctorFrom(all, all.length - 12, (path, text) => (path.replaceAll("\\", "/") === file ? broken(text) : text));
        const one = checks.find((check) => check.id === id);
        assert.equal(one?.level, "fail", JSON.stringify(checks));
        assert.match(one?.detail ?? "", said);
      });
    }

    it("a piece that cannot be read at one of the two looks is told as that, and not as one without lines", async () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-unread-once-"));
      const ledger = new FileLedger(dir, { recordSigner: testKeys(), pieceMaxRows: 2 });
      for (const ref of ["one", "two", "three"]) await putOn(ledger, ref);
      ledger.close();
      const copy = join(dir, "evidence-copy", "decisions.jsonl");
      const whole = readFileSync(copy, "utf8");
      // The copy lacks a line. Whatever cannot be read, that must not come out as well.
      writeFileSync(copy, whole.slice(0, whole.indexOf("\n") + 1));
      const known = Object.fromEntries(runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]).map(({ id, detail }) => [id, detail]));
      assert.match(known["evidence-copy"] ?? "", /is stale on piece legacy: it has 1 of 2 decision line/);
      for (const { file, nth } of ["decisions.jsonl", "effects.jsonl"].flatMap((file) => [[1], [2], [1, 2]].map((nth) => ({ file, nth })))) {
        let n = 0;
        fs.readFileSync = ((path: string, how: BufferEncoding) => {
          if (path === join(dir, file) && nth.includes((n += 1))) throw Object.assign(new Error("EBUSY"), { code: "EBUSY" });
          return real.readFileSync(path, how);
        }) as typeof fs.readFileSync;
        syncBuiltinESMExports();
        let checks: ReturnType<typeof runDoctor>;
        try {
          checks = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]);
        } finally {
          restore();
        }
        assert.ok(n >= nth[0]!, `read ${n} times`);
        for (const id of ["ledger-index", "evidence-copy"]) {
          const { level, detail } = checks.find((check) => check.id === id)!;
          // The index names decisions: that the effects could not be read says nothing of it.
          const said = id === "ledger-index" && file === "effects.jsonl" ? ["ok", "index names 3 of 3 decisions"] : ["fail", `source ${file} on piece legacy could not be read (EBUSY)`];
          assert.deepEqual([level, detail], said, `${id}, look ${nth}`);
        }
      }
    });

    it("a file that cannot be read is told as that, and the other checks are made", async () => {
      const dir = mkdtempSync(join(tmpdir(), "verax-doctor-unread-"));
      await putOnce(dir, "unread");
      for (const [file, id, said] of [
        ["index.jsonl", "ledger-index", /index\.jsonl could not be read \(EACCES\)/],
        ["decisions.jsonl", "evidence-copy", /source decisions\.jsonl on piece legacy could not be read \(EACCES\)/],
        [join("evidence-copy", "effects.jsonl"), "evidence-copy", /evidence-copy piece legacy effects\.jsonl could not be read \(EACCES\)/],
      ] as const) {
        fs.readFileSync = ((path: string, how: BufferEncoding) => {
          if (path === join(dir, file)) throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
          return real.readFileSync(path, how);
        }) as typeof fs.readFileSync;
        syncBuiltinESMExports();
        try {
          const checks = runDoctor(envFor(dir), ["node", "cli.ts", "doctor"]);
          const one = checks.find((check) => check.id === id);
          assert.equal(one?.level, "fail", JSON.stringify(checks));
          assert.match(one?.detail ?? "", said);
          assert.equal(checks.find((check) => check.id === "heartbeat")?.level, "ok");
        } finally {
          restore();
        }
      }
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
