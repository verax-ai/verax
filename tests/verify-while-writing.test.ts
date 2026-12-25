/**
 * `verax verify` and `verax report` are run beside a body that goes on
 * writing. What they say of a ledger that grows while they read it is what
 * they say of it standing still at one moment of that time.
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { buildCheckpointClaims, checkpointHash, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import { MerkleLog } from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt } from "../packages/anchor-service/src/receipt.ts";
import { buildPeriodReport } from "../packages/body/src/report-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { anchorEntryHash, appendAnchor } from "../packages/proxy/src/anchors.ts";
import { checkpointsPath, readCheckpointFile } from "../packages/proxy/src/checkpoints.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { withLedgerCut, type LedgerCut } from "../packages/proxy/src/ledger-cut.ts";
import { readLedgerLines, readLines } from "../packages/proxy/src/ledger-lines.ts";
import { listPieceFiles } from "../packages/proxy/src/ledger-manifest.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { readLedgerAtOneMoment, verifyLedger, type LedgerMoment, type VerifyOptions, type VerifyResult } from "../packages/proxy/src/verify-ledger.ts";

const DAY = Date.parse("2026-12-01T00:00:00Z");
const pem = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
};

/** Every file of the directory as it stood at one moment, without the two that say a body is running. */
type State = Map<string, Buffer>;

function stateOf(dir: string): State {
  const out: State = new Map();
  for (const entry of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || entry.name.startsWith("ledger.lock") || entry.name === "heartbeat.json") continue;
    const path = join(entry.parentPath, entry.name);
    out.set(relative(dir, path), fs.readFileSync(path));
  }
  return out;
}

/** What `put` left in the directory. */
let there: State = new Map();

const startsWith = (bytes: Buffer, first: Buffer) => bytes.length >= first.length && bytes.subarray(0, first.length).equals(first);

/**
 * A new file takes the name, as when the body writes its manifest. False when
 * the reader has the old one open just then: Windows refuses that, and the
 * body tries again.
 */
function replace(path: string, bytes: Buffer): boolean {
  fs.writeFileSync(`${path}.new`, bytes);
  try {
    fs.renameSync(`${path}.new`, path);
    return true;
  } catch (err) {
    fs.rmSync(`${path}.new`);
    if (!["EPERM", "EACCES", "EBUSY"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
    return false;
  }
}

/**
 * Makes the directory hold `state`, the way a body writes: what grew is
 * appended to, what shrank is cut, the rest is replaced. False, with nothing
 * changed, when a file could not be replaced now.
 */
function put(dir: string, state: State): boolean {
  const changed = [...state].filter(([rel, bytes]) => !there.get(rel)?.equals(bytes));
  const inPlace = ([rel, bytes]: [string, Buffer]) => {
    const old = there.get(rel);
    return old !== undefined && (startsWith(bytes, old) || startsWith(old, bytes));
  };
  const replaced = changed.filter((file) => there.has(file[0]) && !inPlace(file));
  for (const [rel, bytes] of replaced) if (!replace(join(dir, rel), bytes)) return false;
  for (const rel of there.keys()) if (!state.has(rel)) fs.rmSync(join(dir, rel));
  for (const [rel, bytes] of changed) {
    const path = join(dir, rel);
    const old = there.get(rel);
    if (old === undefined) {
      fs.mkdirSync(join(path, ".."), { recursive: true });
      fs.writeFileSync(path, bytes);
    } else if (startsWith(bytes, old)) fs.appendFileSync(path, bytes.subarray(old.length));
    else if (startsWith(old, bytes)) fs.truncateSync(path, bytes.length);
  }
  there = state;
  return true;
}

const LOOKS = ["readFileSync", "openSync", "existsSync", "lstatSync", "statSync"] as const;
/** What is asked of a file that is open. Its path is the one it was opened by. */
const OPEN_LOOKS = ["fstatSync", "readSync", "closeSync"] as const;
type Look = (typeof LOOKS)[number] | (typeof OPEN_LOOKS)[number];
type Real = (...args: unknown[]) => unknown;

type Seen = (name: Look, path: string, look: () => unknown) => unknown;

/** Runs `read` with every look it takes at a path answered by `answer`. */
async function watching<T>(answer: Seen, read: () => Promise<T>, names: readonly Look[] = LOOKS): Promise<T> {
  const real = Object.fromEntries(names.map((name) => [name, fs[name]])) as Record<Look, Real>;
  const openedBy = new Map<unknown, string>();
  let busy = false;
  for (const name of names) {
    (fs as unknown as Record<string, Real>)[name] = (...args) => {
      const path = openedBy.get(args[0]) ?? String(args[0]);
      const look = () => {
        const got = real[name](...args);
        if (name === "openSync") openedBy.set(got, path);
        return got;
      };
      if (busy) return look();
      busy = true;
      try {
        return answer(name, path, look);
      } finally {
        busy = false;
      }
    };
  }
  syncBuiltinESMExports();
  try {
    return await read();
  } finally {
    Object.assign(fs, real);
    syncBuiltinESMExports();
  }
}

/**
 * Runs `read` on `steps[0]`. Right after its `at`-th look at a file the
 * directory becomes `steps[1]`, after the next look `steps[2]`, and so on.
 * Says how many looks there were, and which step the directory was at in the
 * end. `seen` can answer a look in another way.
 */
async function growing<T>(
  dir: string,
  steps: readonly State[],
  at: number,
  read: () => Promise<T>,
  seen: Seen = (_name, _path, look) => look(),
): Promise<{ said: T; looks: number; step: number }> {
  assert.ok(put(dir, steps[0]!), "the first state could not be put there");
  let looks = 0;
  let step = 0;
  const said = await watching((name, path, look) => {
    try {
      return seen(name, path, look);
    } finally {
      if (path.startsWith(dir)) {
        looks += 1;
        const next = at > 0 && looks >= at ? steps[step + 1] : undefined;
        if (next && put(dir, next)) step += 1;
      }
    }
  }, read);
  return { said, looks, step };
}

/** A disk that does not say which file it is. */
const placeless: Seen = (name, _path, look) => {
  const got = look();
  return name === "lstatSync" || name === "statSync" ? Object.assign(got as object, { ino: typeof (got as fs.BigIntStats).ino === "bigint" ? 0n : 0 }) : got;
};

/** The same bytes with the last line of `rel` cut in half: a line that is being written, or that a crash left. */
function halfWritten(state: State, rel: string): State {
  const bytes = state.get(rel)!;
  const start = bytes.lastIndexOf(0x0a, bytes.length - 2) + 1;
  return new Map(state).set(rel, bytes.subarray(0, start + Math.floor((bytes.length - start) / 2)));
}

describe("a ledger that grows while it is read", () => {
  // The real name: on macOS the temporary directory is reached through a link, and a path read from there has the other one.
  const home = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "verax-verify-live-")));
  const dir = join(home, "read");
  const states: State[] = [];
  const [record, effect, witness, service] = [pem(), pem(), pem(), pem()];

  before(async () => {
    fs.mkdirSync(dir);
    const live = join(home, "live");
    fs.mkdirSync(live, { mode: 0o700 });
    const ledger = new FileLedger(live, { recordSigner: record, pieceMaxRows: 5 });
    let clock = DAY;
    let n = 0;
    const proxy = createProxy({
      policy: loadPolicy({
        version: 2,
        default: "deny",
        approvalTtlMs: 86_400_000,
        resultClasses: { tckn: "mask" },
        rules: [
          { id: "get", tool: "memory.get", requires: [], mode: "allow", text: "Reads are allowed." },
          { id: "put", tool: "memory.put", requires: [], mode: "approve", text: "Writes need operator approval." },
        ],
      }),
      effectSigner: effect,
      ledger,
      now: () => (clock += 1_000),
      nonce: () => `call-${(n += 1)}`,
      inner: async (call) => {
        if (call.arguments?.id === "midway") states.push(stateOf(live));
        // A masked number makes the result a record of its own, which names the effect before it.
        return { content: [{ type: "text", text: call.arguments?.id === "person" ? "10000000146" : "ok" }], isError: false };
      },
    });
    const call = async (name: string, args: Record<string, unknown> = { id: `k-${n}` }) => {
      await proxy.call({ name, arguments: args }, { brain: "brain-1", scopes: new Set(["verax:memory"]) });
    };
    let prev: string | null = null;
    let epoch = 0;
    let startMs = DAY;
    const checkpoint = () => {
      const rows = listPieceFiles(live).flatMap((piece) =>
        fs.readFileSync(piece.decisions, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as SignedDecisionRecord),
      );
      const endMs = clock + 1;
      const inWindow = rows.filter((row) => row.claims.timestampMs >= startMs && row.claims.timestampMs < endMs);
      const claims = buildCheckpointClaims(epoch, inWindow, startMs, endMs, prev, totalsFromDecisionRecords, (row) => decisionRecordHash(row));
      const signed = signCheckpoint(claims, witness.privateKeyPem, witness.publicKeyPem);
      fs.appendFileSync(checkpointsPath(live), `${JSON.stringify(signed)}\n`);
      prev = checkpointHash(signed);
      epoch += 1;
      startMs = endMs;
    };
    const log = new MerkleLog();
    const anchor = () => {
      const entryHash = anchorEntryHash(prev!, "register");
      const leaf = log.append({ ownerId: "owner", entry: Buffer.from(entryHash, "hex"), atMs: clock });
      const { receipt, treeSize, leafIndex } = issueReceipt(log, leaf, service.privateKeyPem);
      appendAnchor(live, {
        v: 1, checkpointHash: prev!, service: "https://anchor.example", route: "register", entryHash, leafIndex, treeSize,
        receiptB64: receipt.toString("base64"), atMs: clock,
      });
    };
    try {
      for (const step of [
        async () => {
          await call("memory.get");
          await call("no.such.tool");
        },
        async () => {
          checkpoint();
          anchor();
        },
        () => call("memory.get", { id: "midway" }),
        () => call("memory.get", { id: "person" }),
        async () => checkpoint(),
        async () => anchor(),
        () => call("memory.put", { id: "n", body: "x", source: { kind: "t" }, validUntilMs: DAY * 2 }),
        async () => {
          for (let i = 0; i < 7; i += 1) await call("memory.get");
          checkpoint();
          anchor();
        },
      ]) {
        await step();
        states.push(stateOf(live));
      }
    } finally {
      await ledger.close();
    }
    const text = (state: State, rel: string) => state.get(rel)?.toString("utf8") ?? "";
    assert.equal(states.length, 9);
    assert.equal(states[0]!.has("checkpoints.jsonl"), false, "the first state holds a checkpoint already");
    assert.equal(states[0]!.has("ledger-manifest.json"), false, "the ledger closed a piece before the first state");
    assert.ok(states.at(-1)!.has("ledger-manifest.json"), "the ledger never closed a piece");
    assert.equal(text(states[2]!, "effects.jsonl"), text(states[1]!, "effects.jsonl"), "the state inside a call holds its effect");
    assert.match([...states.at(-1)!.values()].join(""), /"resultOf":"call-/, "no result has a record of its own");
  });

  after(() => fs.rmSync(home, { recursive: true, force: true }));

  const plain: VerifyOptions = {};
  const pinned: VerifyOptions = {
    publicKeyPem: record.publicKeyPem,
    effectPublicKeyPem: effect.publicKeyPem,
    checkpointPublicKeyPem: witness.publicKeyPem,
    anchorPublicKeyPem: service.publicKeyPem,
  };
  /** What `read` says of each state standing still. */
  const standing = async <T>(of: readonly State[], read: () => Promise<T>) => {
    const said: T[] = [];
    for (const state of of) said.push((await growing(dir, [state], 0, read)).said);
    return said;
  };
  const known = new Map<VerifyOptions, VerifyResult[]>();
  /** What verify says of each state standing still. */
  const still = async (options: VerifyOptions) => {
    if (!known.has(options)) known.set(options, await standing(states, () => verifyLedger(dir, options)));
    return known.get(options)!;
  };
  const sameAsOne = (said: unknown, of: readonly unknown[], when: string) => {
    if (of.some((one) => JSON.stringify(one) === JSON.stringify(said))) return;
    assert.deepEqual(said, of.at(-1), `like none of the ${of.length} moments: ${when}`);
  };

  it("every moment of it verifies, also the one inside a call", async () => {
    for (const options of [plain, pinned]) {
      for (const [i, said] of (await still(options)).entries()) assert.deepEqual([said.ok, said.problems], [true, []], `state ${i}`);
    }
  });

  for (const [name, options, first] of [
    ["one step at every look, from inside a call on", plain, 2],
    ["one step at every look, with every key pinned", pinned, 4],
  ] as const) {
    it(`verify says what it says of one moment: ${name}`, async () => {
      const moments = (await still(options)).slice(first);
      const read = () => verifyLedger(dir, options);
      const { looks } = await growing(dir, [states[first]!], 0, read);
      assert.ok(looks > 30, `only ${looks} moments to try`);
      for (let at = 1; at <= looks; at += 1) {
        const run = await growing(dir, states.slice(first), at, read);
        assert.ok(run.step > 0, `nothing was written after look ${at}`);
        // A moment that had not come when the reader was done is not one it can speak of.
        sameAsOne(run.said, moments.slice(0, run.step + 1), `grown from look ${at} on`);
      }
    });
  }

  it("verify says what it says of one moment: all of it at once", async () => {
    // A ledger older than the index gets one when a body opens it.
    const noIndex = new Map([...states[0]!].filter(([rel]) => rel !== "index.jsonl"));
    for (const [from, to] of [[noIndex, states[0]!], [states[0]!, states[3]!]] as const) {
      const moments: VerifyResult[] = [];
      for (const state of [from, to]) moments.push((await growing(dir, [state], 0, () => verifyLedger(dir, {}))).said);
      assert.deepEqual(moments.map((said) => said.problems), [[], []]);
      const { looks } = await growing(dir, [from], 0, () => verifyLedger(dir, {}));
      for (let at = 1; at <= looks; at += 1) {
        const run = await growing(dir, [from, to], at, () => verifyLedger(dir, {}));
        assert.equal(run.step, 1, `nothing was written after look ${at}`);
        sameAsOne(run.said, moments, `grown after look ${at}`);
      }
    }
  });

  it("a file the manifest names and the directory lacks is still named", async () => {
    const lacking = new Map(states.at(-1)!);
    const effects = [...lacking.keys()].find((rel) => rel.startsWith("pieces") && rel.endsWith("effects.jsonl"))!;
    lacking.delete(effects);
    const { said } = await growing(dir, [lacking], 0, () => verifyLedger(dir, {}));
    assert.ok(said.problems.includes(`missing piece: ${effects.replaceAll("\\", "/")}`), said.problems.join("\n"));
  });

  it("a line that is being written is waited for, and one that stays half written is named", async () => {
    const whole = states[3]!;
    assert.equal(whole.has("ledger-manifest.json"), false);
    const moments = await still(plain);
    for (const rel of ["decisions.jsonl", "effects.jsonl", "inputs.jsonl", "index.jsonl", "checkpoints.jsonl", "checkpoint-anchors.jsonl"]) {
      const half = halfWritten(whole, rel);
      // The rest of the line comes after the half was seen: its last byte is the first thing opened.
      let opened = false;
      put(dir, half);
      const said = await watching((name, path, look) => {
        const got = look();
        if (!opened && name === "openSync" && path === join(dir, rel)) opened = put(dir, whole);
        return got;
      }, () => verifyLedger(dir, {}));
      assert.ok(opened, `${rel} was never opened`);
      sameAsOne(said, [moments[3]], `${rel} got the rest of its line`);
      const torn = await growing(dir, [half], 0, () => verifyLedger(dir, {}));
      // The index is derived from the other files, and its half line is left out without a word.
      assert.equal(torn.said.ok, rel === "index.jsonl", `${rel} with half a line`);
    }
  });

  it("a line that is being written is waited for also when another one took its time before it", async () => {
    const whole = states[3]!;
    const rows = whole.get("effects.jsonl")!;
    const lastRow = rows.lastIndexOf(0x0a, rows.length - 2) + 1;
    assert.ok(lastRow > 0, "one effect is not enough for this");
    const before = halfWritten(new Map(whole).set("effects.jsonl", rows.subarray(0, lastRow)), "index.jsonl");
    const between = halfWritten(whole, "effects.jsonl");
    const reads: readonly (readonly [string, () => Promise<unknown>])[] = [["verify", () => command()], ["report", report]];
    for (const [name, read] of reads) {
      const moment = (await growing(dir, [whole], 0, read)).said;
      put(dir, before);
      let first = 0;
      let second = 0;
      const said = await watching((what, path, look) => {
        const got = look();
        // The half line of the index is finished after as many looks at it as one half line gets.
        if (what === "openSync" && path === join(dir, "index.jsonl") && (first += 1) === 20) put(dir, between);
        if (what === "openSync" && path === join(dir, "effects.jsonl") && first >= 20 && (second += 1) === 1) put(dir, whole);
        return got;
      }, read);
      assert.deepEqual(said, moment, name);
      assert.ok(first > 20 && second > 1, `${name}: ${first}, ${second}`);
    }
  });

  const reportOf = (at: string) => buildPeriodReport(at, "2026-12-01", "2026-12-01", DAY, DAY + 86_400_000);
  const report = () => reportOf(dir);
  /** The whole command, with the signatures and the start rows it reads after the ledger. */
  const command = (...options: string[]) => commandOn(dir, ...options);
  const commandOn = async (at: string, ...options: string[]) => {
    const said: string[] = [];
    const code = await runVerify([at, "--json", ...options], (text) => said.push(text));
    assert.equal(said.length, 1, "verify printed more than one result");
    type Signed = { signedVerified: number };
    return { code, ...(JSON.parse(said[0]!) as { ok: boolean; problems: string[]; approvalSignatures: Signed; controlSignatures: Signed }) };
  };

  /** What each of the two commands says of the ledger as a whole. */
  const both: readonly (() => Promise<{ ok: boolean; problems: readonly string[] }>)[] = [() => command(), async () => (await report()).verification];

  /** After every look for the first files, and after some thirty of the rest. */
  const stepAt = (at: number, looks: number) => (at < 25 ? 1 : 1 + Math.floor(looks / 30));

  /** Reads `from` becoming `to` after each look in turn. What is said is what is said of one of the two. Returns how many runs measured it again. */
  const oneOfTwo = async (from: State, to: State, reads: readonly (readonly [string, () => Promise<unknown>])[], seen?: Seen) => {
    let again = 0;
    for (const [name, read] of reads) {
      const moments = [(await growing(dir, [from], 0, read, seen)).said, (await growing(dir, [to], 0, read, seen)).said];
      const { looks } = await growing(dir, [from], 0, read, seen);
      let tried = 0;
      let changed = 0;
      for (let at = 1; at <= looks; at += stepAt(at, looks)) {
        const run = await growing(dir, [from, to], at, read, seen);
        tried += 1;
        changed += run.step;
        if (run.looks > looks) again += 1;
        sameAsOne(run.said, moments.slice(0, run.step + 1), `${name}, changed after look ${at} of ${looks}`);
      }
      // Windows does not replace a file that is open, so a change after the last look can come too late.
      assert.ok(changed > 20 && changed >= tried - 1, `${name}: ${changed} changes in ${tried} runs`);
    }
    return again;
  };

  it("the period report says what it says of one moment", async () => {
    for (const [i, said] of (await standing(states, report)).entries()) {
      assert.deepEqual([said.verification.ok, said.verification.problems], [true, []], `state ${i}`);
    }
    // From a checkpoint with no anchor yet to one more of each, over a closed piece.
    await oneOfTwo(states[5]!, states.at(-1)!, [["report", report]]);
  });

  /** A test vector with the files a body keeps next to its ledger. */
  const vector = (id: string): State => {
    const from = join(import.meta.dirname, "..", "test-vectors", "v1", id);
    return new Map([
      ...stateOf(join(from, "ledger")),
      ["operator-credentials.json", fs.readFileSync(join(from, "pins", "operator-credentials.json"))],
      ["starts.jsonl", Buffer.from(`${JSON.stringify({ action: "start", atMs: DAY, prevBeatAtMs: null, gapMs: null, pid: 1 })}\n`)],
    ]);
  };

  it("the operator's signatures, the passkeys and the start rows are read at the same moment", async () => {
    const whole = vector("valid-full");
    const without = new Map([...whole].filter(([rel]) => rel !== "operator-credentials.json" && rel !== "starts.jsonl"));
    await oneOfTwo(without, whole, [["verify", () => command()]]);
    // The other way round: two checks read the passkeys, and they are gone before the second.
    const taken = new Map([...whole].filter(([rel]) => rel !== "operator-credentials.json"));
    await oneOfTwo(whole, taken, [["verify", () => command()]]);
    const noKeys = new Map(without).set("operator-credentials.json", Buffer.from('{"credentials":[]}\n'));
    await oneOfTwo(noKeys, whole, [["verify", () => command()]]);
    // The passkeys the reader states are read by two checks: of the operator's yes, and of a stop or a resume.
    const signed = vector("valid-full-2");
    const stated = new Map(signed).set("stated.json", signed.get("operator-credentials.json")!);
    const other = new Map(stated).set("stated.json", Buffer.from('{"credentials":[]}\n'));
    const withStated = () => command("--operator-credentials", join(dir, "stated.json"));
    const [sound] = await standing([stated], withStated);
    assert.deepEqual([sound!.ok, sound!.approvalSignatures.signedVerified, sound!.controlSignatures.signedVerified], [true, 1, 1]);
    await oneOfTwo(stated, other, [["verify", withStated]]);
    // Those of the directory are then not asked for, so they may change all the time.
    const unused = join(dir, "operator-credentials.json");
    put(dir, stated);
    const said = await watching((_name, _path, look) => {
      const got = look();
      assert.ok(replace(unused, stated.get("operator-credentials.json")!));
      return got;
    }, withStated);
    assert.deepEqual(said, sound);
  });

  it("a passkey file that is a symbolic link is read as before", async () => {
    const whole = vector("valid-full");
    const plainly = (await growing(dir, [whole], 0, () => command())).said;
    assert.equal(plainly.ok, true, plainly.problems.join("\n"));
    const back = process.cwd();
    process.chdir(home);
    try {
      for (const named of [dir, "read"]) {
        const linked = await growing(dir, [whole], 0, () => commandOn(named), (name, path, look) => {
          const got = look();
          const link = name === "lstatSync" && path === join(dir, "operator-credentials.json");
          return link ? Object.assign(got as object, { isSymbolicLink: () => true, isFile: () => false }) : got;
        });
        assert.deepEqual(linked.said, { ...plainly, directory: named });
      }
    } finally {
      process.chdir(back);
    }
  });

  it("a signature that does not verify is not lost with the row that holds it", async () => {
    const forged = vector("fail-approval-signature");
    const emptied = new Map(forged).set("inputs.jsonl", Buffer.alloc(0));
    for (const said of await standing([forged, emptied], command)) assert.equal(said.ok, false);
    await oneOfTwo(forged, emptied, [["verify", () => command()], ["report", report]]);
    // Written over in place with a file of the same length, which no look at the file shows. The directory is
    // named as a person names it, too.
    const path = join(dir, "inputs.jsonl");
    const blank = Buffer.alloc(forged.get("inputs.jsonl")!.length, " ");
    const back = process.cwd();
    process.chdir(home);
    try {
      for (const named of [dir, "read", "./read/../read/"]) {
        for (const read of [async () => (await commandOn(named)).ok, async () => (await reportOf(named)).verification.ok]) {
          let nth = 2;
          for (let opened = nth; nth <= opened; nth += 1) {
            opened = 0;
            put(dir, forged);
            const said = await watching((name, which, look) => {
              const got = look();
              if (resolve(which) === path && name === "openSync" && (opened += 1) === nth) fs.writeFileSync(path, blank);
              return got;
            }, read);
            fs.writeFileSync(path, forged.get("inputs.jsonl")!);
            assert.equal(said, false, `${named}, written over at opening ${nth}`);
          }
          assert.ok(nth > 5, "the inputs were not read again by the readers of the signatures");
          put(dir, vector("valid-full"));
          assert.equal(await read(), true, `a sound ledger named ${named}`);
        }
      }
    } finally {
      process.chdir(back);
    }
  });

  it("a file that is gone for the moment it is opened or read in is not one that was never there", async () => {
    const calls = ["openSync", "readFileSync", ...OPEN_LOOKS] as const;
    // One that verifies goes on verifying: the ledger is measured and read again.
    for (const [id, rel, ok] of [
      ["fail-checkpoint-signature", "checkpoints.jsonl", false],
      ["fail-approval-signature", "inputs.jsonl", false],
      ["valid-full", "checkpoints.jsonl", true],
      ["valid-full", "inputs.jsonl", true],
    ] as const) {
      const state = vector(id);
      for (const read of both) {
        const gone = new Set<string>();
        for (let nth = 1, asked = 1; nth <= asked; nth += 1) {
          asked = 0;
          put(dir, state);
          const said = await watching((name, path, look) => {
            if (path !== join(dir, rel) || !(calls as readonly string[]).includes(name) || (asked += 1) !== nth) return look();
            gone.add(name);
            if (name === "closeSync") look();
            throw Object.assign(new Error(`ENOENT: no such file or directory, '${path}'`), { code: "ENOENT" });
          }, read, [...LOOKS, ...OPEN_LOOKS]);
          assert.equal(said.ok, ok, `${id}: ${rel} gone at question ${nth}`);
        }
        assert.deepEqual([...gone].sort(), ["closeSync", "fstatSync", "openSync", "readSync"]);
      }
    }
  });

  it("a file the disk says too little of is read at the same moment", async () => {
    const whole = states[3]!;
    const cutLast = (rel: string) => {
      const bytes = whole.get(rel)!;
      return bytes.subarray(0, bytes.lastIndexOf(0x0a, bytes.length - 2) + 1);
    };
    // No moment of this one verifies: a decision is missing, then an effect is wrong as well.
    const lacking = new Map(whole).set("decisions.jsonl", cutLast("decisions.jsonl"));
    const worse = new Map(lacking).set("effects.jsonl", Buffer.concat([whole.get("effects.jsonl")!, Buffer.from("not an effect\n")]));
    const worst = new Map(worse).set("decisions.jsonl", whole.get("decisions.jsonl")!);
    const steps = [lacking, worse, worst];
    const unlooked = (rel: string): Seen => (name, path, look) => {
      if (path === join(dir, rel) && (name === "lstatSync" || name === "statSync")) {
        throw Object.assign(new Error(`EACCES: permission denied, '${path}'`), { code: "EACCES" });
      }
      return look();
    };
    for (const [what, seen] of [["not looked at", unlooked("decisions.jsonl")], ["no place", placeless]] as const) {
      for (const read of both) {
        assert.equal((await growing(dir, [whole], 0, read, seen)).said.ok, true, `${what}: a sound ledger`);
        const { looks } = await growing(dir, [lacking], 0, read, seen);
        const reached = [0, 0, 0];
        for (let at = 1; at <= looks; at += stepAt(at, looks)) {
          const run = await growing(dir, steps, at, read, seen);
          reached[run.step]! += 1;
          assert.equal(run.said.ok, false, `${what}, changed after look ${at}`);
        }
        // The last look has none after it for the second change.
        assert.ok(reached[0]! <= 1 && reached[1]! <= 2 && reached[2]! > 20, `${what}: ${reached.join(", ")}`);
      }
    }
    // A file that says it is empty and is not.
    const forged = vector("fail-checkpoint-signature");
    const said = await growing(dir, [forged], 0, command, (name, path, look) => {
      const got = look();
      return path === join(dir, "checkpoints.jsonl") && name === "lstatSync" ? Object.assign(got as object, { size: 0n }) : got;
    });
    assert.equal(said.said.ok, false);
  });

  it("the unsigned approvals file does not keep a ledger from being verified", async () => {
    const path = join(dir, "approvals.jsonl");
    for (const read of both) {
      put(dir, new Map(states[3]!).set("approvals.jsonl", Buffer.from("{}\n")));
      const said = await watching((_name, _path, look) => {
        const got = look();
        fs.appendFileSync(path, "{}\n");
        return got;
      }, read);
      there.set("approvals.jsonl", fs.readFileSync(path));
      assert.equal(said.ok, true, said.problems.join("\n"));
    }
  });

  it("the readers of the package take a list of places as they did", () => {
    put(dir, vector("valid-full"));
    const rows = (path: string) => [path, path, path];
    // `map` hands the place in the list on as a second argument.
    assert.deepEqual(rows(join(dir, "decisions.jsonl")).map(readLines), rows(join(dir, "decisions.jsonl")).map((path) => readLines(path)));
    assert.deepEqual(rows(join(dir, "inputs.jsonl")).map(readLedgerLines).map(({ lines }) => lines.length > 0), [true, true, true]);
    assert.deepEqual(rows(dir).map(readCheckpointFile).map(({ rows: found, problems }) => [found.length, problems]), rows(dir).map(() => [1, []]));
  });

  it("a moment that is over says nothing", async () => {
    put(dir, states[3]!);
    let kept: LedgerMoment | undefined;
    const during = await readLedgerAtOneMoment(dir, async (cut) => {
      kept = cut;
      return verifyLedger(dir, { cut });
    });
    const after = await verifyLedger(dir, { cut: kept! });
    assert.deepEqual([during.ok, after.ok], [true, false]);
  });

  it("a moment of one ledger says nothing of another, whichever files were named with it", async () => {
    put(dir, states[3]!);
    const none = join(home, "none");
    fs.mkdirSync(none);
    const beside = ["checkpoints.jsonl", "checkpoint-anchors.jsonl", "index.jsonl"].map((rel) => join(none, rel));
    const [own, other] = await readLedgerAtOneMoment(dir, async (cut) => [await verifyLedger(dir, { cut }), await verifyLedger(none, { cut })] as const, beside);
    assert.equal(own.ok, true);
    assert.deepEqual([other.ok, other.decisions, other.directory], [false, 0, none]);
    assert.match(other.problems.join("\n"), /one of another ledger/);
    // The same ledger under another name is the same ledger.
    const again = await readLedgerAtOneMoment(dir, (cut) => verifyLedger(join(dir, "..", "read", "."), { cut }));
    assert.equal(again.ok, true, again.problems.join("\n"));
  });

  it("a file that is replaced, cut or emptied while it is read is read again", async () => {
    const good = states[3]!;
    const rel = "checkpoints.jsonl";
    const bytes = good.get(rel)!;
    const signature = bytes.indexOf('"coseHex":"') + 400;
    const forged = Buffer.from(bytes);
    forged[signature] = forged[signature] === 0x30 ? 0x31 : 0x30;
    // The first is as long as the good rows of the second, so its length alone would leave out what is wrong with either.
    const first = new Map(good).set(rel, forged);
    const second = new Map(good).set(rel, Buffer.concat([bytes, Buffer.from("not a checkpoint\n")]));
    for (const said of await standing([first, second], command)) assert.equal(said.ok, false);
    await oneOfTwo(first, second, [["verify", () => command()], ["report", report]]);
    // The anchor and index files, which a start can replace or cut, and the file that holds the checkpoints.
    for (const name of ["checkpoint-anchors.jsonl", "index.jsonl", rel]) {
      await oneOfTwo(good, new Map(good).set(name, Buffer.alloc(0)), [["verify", () => command()]]);
    }
    const shuffled = Buffer.from(good.get("index.jsonl")!.toString("utf8").split("\n").filter(Boolean).reverse().map((line) => `${line}\n`).join(""));
    // Both say the same, so what shows that the change was seen is that the files were looked at again.
    const again = await oneOfTwo(good, new Map(good).set("index.jsonl", shuffled), [["verify", () => command()]]);
    assert.ok(again > 10, `${again} runs looked again`);
  });

  it("a ledger that never stands still is not called verified", async () => {
    // At every moment the files hold a ledger that verifies. No two looks find the index at the same length.
    const index = join(dir, "index.jsonl");
    const reads: readonly (readonly [string, () => Promise<{ ok: boolean; problems: readonly string[] }>])[] = [
      ["verify", () => command()],
      ["report", async () => (await report()).verification],
    ];
    for (const [name, read] of reads) {
      put(dir, states[3]!);
      const said = await watching((_name, path, look) => {
        const got = look();
        if (path === index) fs.appendFileSync(index, "\n");
        return got;
      }, read);
      there.set("index.jsonl", fs.readFileSync(index));
      assert.deepEqual([said.ok, said.problems.map((problem) => problem.split(":")[0])], [false, ["ledger-unsettled"]], name);
    }
  });

  it("a file that cannot be opened, or cannot be looked at, is not taken for one that is not there", async () => {
    const files = ["decisions.jsonl", "effects.jsonl", "inputs.jsonl", "index.jsonl", "checkpoints.jsonl", "checkpoint-anchors.jsonl", "starts.jsonl"];
    const state = new Map(states[3]!).set("starts.jsonl", vector("valid-full").get("starts.jsonl")!);
    for (const refused of [["openSync", "readFileSync"], ["openSync", "readFileSync", "lstatSync", "statSync"]] as const) {
      for (const rel of files) {
        put(dir, state);
        const said = await watching((name, path, look) => {
          if (path === join(dir, rel) && (refused as readonly string[]).includes(name)) {
            throw Object.assign(new Error(`EACCES: permission denied, '${path}'`), { code: "EACCES" });
          }
          return look();
        }, command);
        assert.equal(said.ok, false, `${rel} without ${refused.join(", ")}`);
      }
    }
  });

  it("a file of the ledger that is a symbolic link is named and not opened", async () => {
    for (const rel of ["decisions.jsonl", "inputs.jsonl", "index.jsonl", "checkpoints.jsonl", "checkpoint-anchors.jsonl"]) {
      put(dir, states[3]!);
      const opened: string[] = [];
      // Not every Windows account may make a link, so the look at one is made up.
      const said = await watching((name, path, look) => {
        const got = look();
        if (path !== join(dir, rel)) return got;
        if (name === "lstatSync") return Object.assign(got as fs.Stats, { isSymbolicLink: () => true, isFile: () => false });
        if (name === "openSync" || name === "readFileSync" || name === "statSync") opened.push(name);
        return got;
      }, command);
      assert.deepEqual([said.ok, opened], [false, []], rel);
      assert.ok(said.problems.some((problem) => problem.startsWith("symbolic link: ")), said.problems.join("\n"));
    }
    // One that leads nowhere is not a file that was never there.
    for (const rel of ["checkpoints.jsonl", "checkpoint-anchors.jsonl"]) {
      put(dir, new Map([...states[3]!].filter(([name]) => name !== rel)));
      const said = await watching((name, path, look) => {
        if (path === join(dir, rel) && name === "lstatSync") return { isSymbolicLink: () => true, isFile: () => false };
        return look();
      }, command);
      assert.equal(said.ok, false, `${rel} leads nowhere`);
    }
  });

  it("the last run is the one whose files stood still, and six are the most there are", async () => {
    const path = join(home, "one.jsonl");
    const list = () => ({ listed: null, key: null, paths: [path] });
    const text = (cut: LedgerCut<null>) => {
      try {
        return cut.text(path);
      } catch {
        return "changed";
      }
    };
    for (const [changes, runs, settled, said] of [[0, 1, true, "0\n"], [3, 4, true, "3\n"], [99, 6, false, "changed"]] as const) {
      replace(path, Buffer.from("0\n"));
      let ran = 0;
      const last = await withLedgerCut(list, async (cut) => {
        ran += 1;
        if (ran <= changes) replace(path, Buffer.from(`${ran}\n`));
        return { settled: cut.settled, said: text(cut) };
      });
      assert.deepEqual([ran, last], [runs, { settled, said }], `${changes} changes`);
    }
    // What was no plain file when it was measured, and is one now.
    fs.rmSync(path);
    fs.mkdirSync(path);
    let became = 0;
    const plainNow = await withLedgerCut(list, async (cut) => {
      became += 1;
      if (became === 1) {
        fs.rmdirSync(path);
        fs.writeFileSync(path, "plain\n");
      }
      return { settled: cut.settled, said: text(cut) };
    });
    assert.deepEqual([became, plainNow], [2, { settled: true, said: "plain\n" }]);
    // The rest of a line comes, on a disk that does not say which file it is.
    fs.writeFileSync(path, "ha");
    let listed = 0;
    const whole = await watching(placeless, () =>
      withLedgerCut(() => {
        listed += 1;
        if (listed === 3) fs.appendFileSync(path, "lf\n");
        return list();
      }, async (cut) => text(cut)),
    );
    assert.equal(whole, "half\n");
    // One that stays half written gets twenty looks, and is then read as it stands.
    fs.writeFileSync(path, "ha");
    let looked = 0;
    const torn = await withLedgerCut(() => ((looked += 1), list()), async (cut) => ({ settled: cut.settled, said: text(cut) }));
    assert.deepEqual([looked, torn], [42, { settled: true, said: "ha" }]);
    // One half line after another, without an end, is no moment.
    looked = 0;
    const endless = await withLedgerCut(() => {
      if ((looked += 1) % 2 === 1) fs.appendFileSync(path, "a");
      return list();
    }, async (cut) => cut.settled);
    assert.deepEqual([looked, endless], [400, false]);
    // Also when no two looks agreed until just before: 199 lists that changed while they were read, then none.
    fs.writeFileSync(path, "ha");
    let lists = 0;
    const late = await withLedgerCut(() => {
      lists += 1;
      if (lists === 405) fs.appendFileSync(path, "lf\n");
      return { listed: null, key: Math.min(lists, 398), paths: [path] };
    }, async (cut) => ({ settled: cut.settled, said: text(cut) }));
    assert.deepEqual(late, { settled: true, said: "half\n" });
    fs.writeFileSync(path, "plain\n");
    // Files that read well, of a ledger no two looks agreed on.
    let asked = 0;
    let read = 0;
    const restless = await withLedgerCut(() => ({ listed: null, key: (asked += 1), paths: [path] }), async (cut) => {
      read += 1;
      return { settled: cut.settled, said: text(cut) };
    });
    assert.deepEqual([read, restless], [1, { settled: false, said: "plain\n" }]);
    // Cut short in place after it was measured.
    fs.writeFileSync(path, "one\ntwo\n");
    let shortened = 0;
    const short = await withLedgerCut(list, async (cut) => {
      shortened += 1;
      if (shortened === 1) fs.truncateSync(path, 4);
      return text(cut);
    });
    assert.deepEqual([shortened, short], [2, "one\n"]);
    // Written over in place between two reads of one run, with as many bytes: no look at the file shows it.
    fs.writeFileSync(path, "one\n");
    let twice = 0;
    const both = await withLedgerCut(list, async (cut) => {
      twice += 1;
      const before = cut.text(path);
      if (twice === 1) fs.writeFileSync(path, "two\n");
      return [before, text(cut)];
    });
    assert.deepEqual([twice, both], [2, ["two\n", "two\n"]]);
    // On a disk that does not say which file it is, what is read is what was measured: another text of the
    // same length is a change, and what a writer has added since is not.
    for (const [change, runs, said] of [
      [() => fs.writeFileSync(path, "six\n"), 2, "six\n"],
      [() => fs.appendFileSync(path, "more\n"), 1, "one\n"],
    ] as const) {
      fs.writeFileSync(path, "one\n");
      let run = 0;
      const seen = await watching(placeless, () =>
        withLedgerCut(list, async (cut) => {
          run += 1;
          if (run === 1) change();
          return text(cut);
        }),
      );
      assert.deepEqual([run, seen], [runs, said]);
    }
    // An error is the reader's own only when it read files that stood still.
    let threw = 0;
    const got = await withLedgerCut(list, async (cut) => {
      threw += 1;
      if (threw === 1) replace(path, Buffer.from("again\n"));
      return cut.text(path);
    });
    assert.deepEqual([threw, got], [2, "again\n"]);
    await assert.rejects(withLedgerCut(list, async () => Promise.reject(new Error("mine"))), /^Error: mine$/);
  });
});
