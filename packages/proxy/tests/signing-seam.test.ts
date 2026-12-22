import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { describe, it } from "node:test";
import { canonical, decisionRecordHash, verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import { approvePending, approvalsLogFor } from "../src/approvals.ts";
import { sha256Canonical } from "../src/hash.ts";
import { inputsLogFor } from "../src/inputs.ts";
import { FileLedger, MemoryLedger, ledgerFs, type LedgerWriter } from "../src/ledger.ts";
import { OPERATOR_REMOVED_DIR, operatorRemovalMark } from "../src/operator-removal-sync.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { appendTaintClearLine, applyTaintClearFile, createTaintMemory } from "../src/session-taint.ts";
import {
  CLASSIC_PROFILE,
  policyHashUnder,
  type DecisionBuild,
  type DecisionClaims,
  type DecisionEntry,
  type SigningProfile,
} from "../src/signing-profile.ts";
import type { DecisionInputs, Ledger, LedgerEffect, Principal, RecordSigner } from "../src/types.ts";
import { resultRecordIsMismatch, verifyLedger } from "../src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, TEST_RECORD_INPUTS, appendTestRecord, queuedNonce } from "./helpers.ts";

const sha512_256 = (value: unknown) => createHash("sha512-256").update(canonical(value), "utf8").digest("hex");

/**
 * A test profile that records each digest a writer asks it for before the
 * seam runs, and each one asked for while a `build` callback runs. With
 * `sha512_256` its digest is not SHA-256 but has its width, so the classic
 * signature still accepts every hash claim.
 *
 * While `state.holdRows` is set, an inputs row (a value with a `principal`) is
 * digested with SHA-256 instead, and the digest is noted in `bySha256`. That
 * is for the rows of the holds an approval reads back: the approval readers
 * (`inputsMatchingHash` and the readers behind it) still hash with SHA-256,
 * and moving them to the profile is later work. Every digest an approval
 * writer computes itself is the profile's.
 */
function probeProfile(digestOf: (value: unknown) => string = sha512_256) {
  const made = new Set<string>();
  const insideBuild: string[] = [];
  const bySha256 = new Set<string>();
  const state = { building: false, inSeam: false, holdRows: false };
  const profile: SigningProfile = Object.freeze({
    name: digestOf === sha512_256 ? "test-sha512-256" : "test-recording",
    digest: (value: unknown) => {
      const heldRow = state.holdRows && typeof value === "object" && value !== null && "principal" in value;
      const digest = heldRow ? sha256Canonical(value) : digestOf(value);
      if (heldRow) bySha256.add(digest);
      if (state.building) insideBuild.push(digest);
      else if (!state.inSeam) made.add(digest);
      return digest;
    },
    identity: decisionRecordHash,
    hashHex: 64,
  });
  return { profile, made, insideBuild, bySha256, state };
}

type Probe = ReturnType<typeof probeProfile>;

/** Runs one seam call with the probe told that digests now come from the seam, not the writer. */
async function inSeam<T>(probe: Probe, call: () => Promise<T>): Promise<T> {
  probe.state.inSeam = true;
  try {
    return await call();
  } finally {
    probe.state.inSeam = false;
  }
}

function watched(probe: Probe, build: DecisionBuild): DecisionBuild {
  return (ctx) => {
    probe.state.building = true;
    try {
      return build(ctx);
    } finally {
      probe.state.building = false;
    }
  };
}

/** A ledger whose profile is the probe's, and whose seam marks the time `build` runs. */
class ProbeLedger extends FileLedger {
  probe: Probe = probeProfile();
  /** When set, every entry reaches the seam carrying this key as `signer`. */
  handedKey: RecordSigner | undefined;

  private handing(entry: DecisionEntry): DecisionEntry {
    return this.handedKey ? ({ ...entry, signer: this.handedKey } as DecisionEntry) : entry;
  }

  override signingProfile(): SigningProfile {
    return this.probe.profile;
  }

  override async appendDecisionChained(profile: SigningProfile, entry: DecisionEntry, build: DecisionBuild) {
    return inSeam(this.probe, () => super.appendDecisionChained(profile, this.handing(entry), watched(this.probe, build)));
  }

  override async exclusive<T>(fn: (writer: LedgerWriter) => Promise<T>): Promise<T> {
    return super.exclusive((writer) =>
      fn({
        ...writer,
        appendDecisionChained: (profile, entry, build) =>
          inSeam(this.probe, () => writer.appendDecisionChained(profile, this.handing(entry), watched(this.probe, build))),
      }),
    );
  }
}

/** Every file below `dir` but the lock, by path, as bytes. */
function snapshotFiles(dir: string): Map<string, string> {
  const files = new Map<string, string>();
  for (const name of readdirSync(dir, { recursive: true }) as string[]) {
    const path = join(dir, name);
    if (!statSync(path).isFile() || name === "ledger.lock") continue;
    files.set(relative(dir, path), readFileSync(path).toString("hex"));
  }
  return files;
}

type Gate = {
  entered: () => void;
  release: () => void;
  opened: Promise<void>;
  block: Promise<void>;
};

function gate(): Gate {
  let entered!: () => void;
  let release!: () => void;
  let openedOnce = false;
  const opened = new Promise<void>((resolve) => {
    entered = () => {
      if (openedOnce) return;
      openedOnce = true;
      resolve();
    };
  });
  let released = false;
  const block = new Promise<void>((resolve) => {
    release = () => {
      if (released) return;
      released = true;
      resolve();
    };
  });
  return { entered, release, opened, block };
}

const POLICY = {
  version: 2,
  default: "deny",
  approvalTtlMs: 60_000,
  resultClasses: { tckn: "mask" },
  rules: [
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reading needs the read scope." },
    { id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "Writes need operator approval." },
  ],
} as const;

const reader: Principal = { brain: "brain-1", scopes: new Set(["verax:read", "verax:memory"]) };
const TCKN = "10000000146";

function claimsFor(ref: string, inputsHash: string | null = null): DecisionClaims {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: "00".repeat(32),
    policyHash: "00".repeat(32),
    inputsHash,
    decision: "deny",
    reasonCode: "no-rule",
    ref,
    effectHash: null,
    effectClass: "memory.get",
    timestampMs: 1_700_000_000_000,
    nonce: ref,
  };
}

type WriterRun = {
  /** The record key the ledger is opened with. */
  ledgerKey: RecordSigner;
  /**
   * A record key handed to every writer as `recordSigner`, and to the seam as
   * an entry's `signer`, the way callers handed one before the seam owned it.
   */
  handedKey?: RecordSigner;
  /** Digest the holds' inputs rows with SHA-256, for the approval readers (see `probeProfile`). */
  holdRowsBySha256?: boolean;
};

/**
 * Runs the eight writers on one ledger whose profile is `probe`'s: the proxy
 * (an allow, its result record, three holds), the three approval paths, the
 * halt, removal and revoke syncs, and a taint clear. Then it checks every hash
 * claim and every effect and result digest against the digests the writers
 * asked the snapshot for before they called the seam, and that every record
 * is signed with the ledger's key.
 */
async function checkWriters(probe: Probe, run: WriterRun): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "verax-seam-writers-"));
  const ledger = new ProbeLedger(dir, { recordSigner: run.ledgerKey });
  ledger.probe = probe;
  ledger.handedKey = run.handedKey;
  // Not a member of any writer's options: spread in so a writer that still read one would get it.
  const handed = run.handedKey ? { recordSigner: run.handedKey } : {};
  const policy = loadPolicy(POLICY);
  let t = 1_700_000_000_000;
  const now = () => t;
  try {
    const proxy = createProxy({
      ...handed,
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: queuedNonce(["get-1", "result-1", "put-1", "put-2", "put-3", "halt-1", "removal-1", "revoke-1"]),
      inner: async (call) => ({
        content: [{ type: "text", text: call.name === "memory.get" ? `TC ${TCKN}` : "ok" }],
        isError: false,
      }),
    });
    const expected = [
      "memory.get/allow",
      "memory.get/result-classes",
      "memory.put/approval-required",
      "verax.halt/operator-halt",
      "verax.operator/passkey-removed",
      "verax.revoke/token-revoked",
      "verax.taint-clear/taint-cleared",
    ];
    // proxy.ts: an allow, its effect row and the record of its masked result.
    await proxy.call({ name: "memory.get", arguments: { id: "a" } }, reader);
    // proxy.ts: three holds, one for each approval path.
    probe.state.holdRows = run.holdRowsBySha256 === true;
    for (const id of ["p1", "p2", "p3"]) await proxy.call({ name: "memory.put", arguments: { id, body: "x" } }, reader);
    probe.state.holdRows = false;
    {
      const holds = (await ledger.decisions()).filter((d) => d.claims.decision === "defer");
      assert.equal(holds.length, 3);
      const approve = (ref: string, extra: Partial<Parameters<typeof approvePending>[0]> = {}) =>
        approvePending({
          ...handed,
          ledger,
          now,
          nonce: () => `answer-${ref}`,
          ref,
          approverId: "op-1",
          via: "cli",
          policyHash: holds.find((d) => d.claims.ref === ref)!.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          ...extra,
        });
      // approvals.ts: the allow, the model refusal and the expiry.
      const allowed = await approve("put-1");
      assert.equal(allowed.ok, true, JSON.stringify(allowed));
      const refused = await approve("put-2", {
        modelIdentity: async () => ({ id: "m-1", digest: null, source: "declared", refusal: "model-unknown" }),
      });
      assert.deepEqual(refused, { ok: false, reason: "model-unknown" });
      t += 120_000;
      assert.deepEqual(await approve("put-3"), { ok: false, reason: "expired" });
      expected.push("memory.put/approved-by-operator", "memory.put/model-unknown", "memory.put/expired");
    }
    // control-sync.ts, operator-removal-sync.ts, revoke-sync.ts: one change each.
    writeFileSync(join(dir, "halted"), "", "utf8");
    writeFileSync(join(dir, "halt-history.jsonl"), `${JSON.stringify({ action: "halt", atMs: t, by: "op", via: "cli" })}\n`);
    mkdirSync(join(dir, OPERATOR_REMOVED_DIR), { recursive: true });
    writeFileSync(join(dir, OPERATOR_REMOVED_DIR, operatorRemovalMark("cred-1")), "", "utf8");
    writeFileSync(join(dir, "revoked-jti.jsonl"), `${JSON.stringify({ jti: "jti-1", by: "op", atMs: t })}\n`);
    await proxy.syncControlRecords();
    // session-taint.ts: one clear.
    appendTaintClearLine(dir, { session: "tok-1", by: "op-1", atMs: t });
    await applyTaintClearFile({
      ...handed,
      stateDir: dir,
      now,
      nonce: () => "clear-1",
      policyHash: (profile) => policyHashUnder(policy, profile),
      inputsLog: inputsLogFor(ledger),
      ledger,
      memory: createTaintMemory(),
    });

    const decisions = await ledger.decisions();
    const seen = new Set(decisions.map((d) => `${d.claims.subject}/${d.claims.reasonCode}`));
    for (const writer of expected) assert.ok(seen.has(writer), `no record from ${writer}: ${[...seen].join(", ")}`);
    assert.equal(decisions.length, expected.length + 2, "one record per writer call, and two more holds");
    assert.deepEqual(probe.insideBuild, [], "a signed digest was computed inside build");
    for (const d of decisions) {
      for (const key of ["requestHash", "policyHash", "inputsHash", "effectHash"] as const) {
        const value = d.claims[key];
        if (value === null && key === "effectHash") continue;
        assert.ok(probe.made.has(value as string), `${d.claims.ref} ${key} is not a digest of the snapshot`);
        // Only a hold's own inputs row, which an approval reads back, is left on SHA-256.
        if (probe.bySha256.has(value as string)) {
          assert.ok(d.claims.decision === "defer" && key === "inputsHash", `${d.claims.ref} ${key} is not the profile's digest`);
        }
      }
      // The ledger's key signed it, whatever key a writer was handed.
      assert.equal(d.publicKeyPem, run.ledgerKey.publicKeyPem, `${d.claims.ref} is not signed with the ledger's key`);
      assert.ok(verifyDecisionRecord(d, run.ledgerKey.publicKeyPem), `${d.claims.ref} does not verify under the ledger's key`);
    }
    // The result digests: each effect row's effect and result hash, and the
    // masked result's returnedHash; its record signs the call's result hash.
    const effects: LedgerEffect[] = await ledger.effects();
    for (const e of effects) {
      assert.ok(probe.made.has(e.row.effectHash), `${e.row.ref} effectHash is not a digest of the snapshot`);
      assert.ok(!probe.bySha256.has(e.row.effectHash), `${e.row.ref} effectHash is not the profile's digest`);
      assert.ok(e.resultHash !== undefined && probe.made.has(e.resultHash), `${e.row.ref} resultHash is not a digest of the snapshot`);
    }
    const result = decisions.find((d) => d.claims.reasonCode === "result-classes")!;
    const call = effects.find((e) => e.row.ref === "get-1")!;
    assert.equal(result.claims.requestHash, call.resultHash);
    assert.equal(result.claims.effectHash, call.resultHash);
    const resultRow = (await inputsLogFor(ledger).get(result.claims.ref!)) as DecisionInputs & {
      resultClasses: { returnedHash: string };
    };
    assert.ok(probe.made.has(resultRow.resultClasses.returnedHash), "returnedHash is not a digest of the snapshot");
  } finally {
    ledger.close();
  }
}

/** A ledger of each kind with what the turn tests ask of it. */
function openTurnLedger(kind: "memory" | "file") {
  const ledger: MemoryLedger | FileLedger =
    kind === "memory"
      ? new MemoryLedger({ recordSigner: RECORD_SIGNER })
      : new FileLedger(mkdtempSync(join(tmpdir(), "verax-seam-turn-")), { recordSigner: RECORD_SIGNER });
  const profile = ledger.signingProfile();
  const inputs: DecisionInputs = { principal: { brain: "p", scopes: [] }, inputs: [] };
  const inputsHash = profile.digest(inputs);
  return {
    ledger,
    profile,
    entry: (ref: string) => ({ ref, inputs, inputsHash }),
    /** These refs, in this order, each naming the record before it. */
    chained: async (refs: string[]) => {
      const rows = await ledger.decisions();
      assert.deepEqual(rows.map((row) => row.claims.ref), refs);
      rows.forEach((row, i) => assert.equal(row.claims.prevRecordHash, i === 0 ? null : decisionRecordHash(rows[i - 1]!)));
    },
    close: async () => {
      if (ledger instanceof FileLedger) await ledger.close();
    },
  };
}

describe("one signing seam", () => {
  it("no ledger keeps an append that takes a record not built from its tail", () => {
    for (const ledger of [MemoryLedger, FileLedger]) {
      // The queue-held helper ending in `Unlocked` is private to each class.
      const appends = Object.getOwnPropertyNames(ledger.prototype)
        .filter((name) => name.startsWith("appendDecision") && !name.endsWith("Unlocked"))
        .sort();
      assert.deepEqual(appends, ["appendDecisionChained"], ledger.name);
    }
  });

  it("a build that names another predecessor is still chained to the tail", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-tail-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const first = await appendTestRecord(ledger, claimsFor("tail-1"));
      const profile = ledger.signingProfile();
      const inputsHash = profile.digest(TEST_RECORD_INPUTS);
      // The claims name a record that was never written, as two direct appends could.
      const forged = { ...claimsFor("tail-2", inputsHash), prevRecordHash: "aa".repeat(32) } as DecisionClaims;
      const second = await ledger.appendDecisionChained(
        profile,
        { ref: "tail-2", inputs: TEST_RECORD_INPUTS, inputsHash },
        () => forged,
      );
      const records = (await ledger.decisions()) as SignedDecisionRecord[];
      assert.equal(records[1]!.claims.prevRecordHash, first.recordHash);
      assert.equal(second.recordHash, decisionRecordHash(records[1]!));
    } finally {
      ledger.close();
    }
    const verified = await verifyLedger(dir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    assert.equal(verified.signaturesValid, 2);
    assert.equal(verified.chainBreakAt, null);
  });

  it("refuses before any write: wrong profile, wrong claim width, mismatched inputs, mismatched ref, no signer, build throw", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-refuse-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 2 });
    try {
      // History across a closed piece and an open one: every file the seam can touch exists.
      for (const ref of ["p-1", "p-2", "p-3"]) await appendTestRecord(ledger, claimsFor(ref));
      await ledger.appendEffect({ ref: "p-3", effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 1 }, "self", "33".repeat(32));
      const before = snapshotFiles(dir);
      for (const name of ["decisions.jsonl", "inputs.jsonl", "effects.jsonl", "index.jsonl", "ledger-manifest.json"]) {
        assert.ok([...before.keys()].some((path) => path.endsWith(name)), `${name} is not on disk`);
      }
      const tailBefore = await ledger.lastDecisionHash();
      const countsBefore = ledger.counts();
      let notes = 0;
      const origNote = ledger.noteInputs.bind(ledger);
      ledger.noteInputs = (...args) => {
        notes += 1;
        origNote(...args);
      };
      const profile = ledger.signingProfile();
      const inputs: DecisionInputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
      const inputsHash = profile.digest(inputs);
      const other = probeProfile().profile;
      const otherHash = other.digest(inputs);

      const assertUnchanged = async (label: string) => {
        assert.equal(notes, 0, `${label}: inputs row was noted in memory`);
        assert.deepEqual(snapshotFiles(dir), before, `${label}: a file changed`);
        assert.equal(await ledger.lastDecisionHash(), tailBefore, `${label}: tail changed`);
        assert.deepEqual(ledger.counts(), countsBefore, `${label}: counts changed`);
      };

      // 1. Snapshot not the ledger's profile.
      let built = 0;
      await assert.rejects(
        ledger.appendDecisionChained(other, { ref: "p-4", inputs, inputsHash: otherHash }, () => {
          built += 1;
          return claimsFor("p-4", otherHash);
        }),
        /^Error: profile-changed$/,
      );
      assert.equal(built, 0, "build ran for a refused snapshot");
      await assertUnchanged("profile-changed");

      // 2. Claim of the wrong width.
      await assert.rejects(
        ledger.appendDecisionChained(profile, { ref: "p-4", inputs, inputsHash }, () => ({
          ...claimsFor("p-4", inputsHash),
          requestHash: "deadbeef",
        })),
        /^Error: digest-profile-mismatch:requestHash$/,
      );
      await assertUnchanged("wrong-width");

      // 3. Handed inputs do not hash to inputsHash.
      const wrongInputsHash = "11".repeat(32);
      await assert.rejects(
        ledger.appendDecisionChained(profile, { ref: "p-4", inputs, inputsHash: wrongInputsHash }, () =>
          claimsFor("p-4", wrongInputsHash),
        ),
        /^Error: digest-profile-mismatch:inputsHash$/,
      );
      await assertUnchanged("inputs-hash-mismatch");

      // 4. Claims ref differs from entry ref.
      await assert.rejects(
        ledger.appendDecisionChained(profile, { ref: "p-4", inputs, inputsHash }, () =>
          claimsFor("p-other", inputsHash),
        ),
        /^Error: inputs-ref-mismatch$/,
      );
      await assertUnchanged("ref-mismatch");

      // 5. build throws.
      await assert.rejects(
        ledger.appendDecisionChained(profile, { ref: "p-4", inputs, inputsHash }, () => {
          throw new Error("build-boom");
        }),
        /^Error: build-boom$/,
      );
      await assertUnchanged("build-throw");
    } finally {
      ledger.close();
    }

    // 6. No signer on a ledger with existing history.
    const noKey = new FileLedger(dir);
    try {
      const before = snapshotFiles(dir);
      const tailBefore = await noKey.lastDecisionHash();
      const countsBefore = noKey.counts();
      const profile = noKey.signingProfile();
      const inputsHash = profile.digest(TEST_RECORD_INPUTS);
      let built = 0;
      await assert.rejects(
        noKey.appendDecisionChained(profile, { ref: "p-5", inputs: TEST_RECORD_INPUTS, inputsHash }, () => {
          built += 1;
          return claimsFor("p-5", inputsHash);
        }),
        /^Error: record-signer-missing$/,
      );
      assert.equal(built, 0);
      assert.deepEqual(snapshotFiles(dir), before);
      assert.equal(await noKey.lastDecisionHash(), tailBefore);
      assert.deepEqual(noKey.counts(), countsBefore);
    } finally {
      noKey.close();
    }
  });

  it("a profile that turns between a writer's snapshot and its append writes nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-turn-"));
    const turned = probeProfile().profile;
    class TurningLedger extends FileLedger {
      current: SigningProfile = CLASSIC_PROFILE;
      override signingProfile(): SigningProfile {
        return this.current;
      }
      override async appendDecisionChained(profile: SigningProfile, entry: DecisionEntry, build: DecisionBuild) {
        // The ledger moves on after the proxy took its snapshot for this call.
        this.current = turned;
        return super.appendDecisionChained(profile, entry, build);
      }
    }
    const ledger = new TurningLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    try {
      const proxy = createProxy({
        policy: loadPolicy(POLICY),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce(["turn-1", "turn-2"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      await proxy.syncControlRecords();
      const before = snapshotFiles(dir);
      // The refusal takes the failed-write path: the call is not forwarded.
      await assert.rejects(proxy.call({ name: "memory.get", arguments: { id: "a" } }, reader), /^Error: profile-changed$/);
      assert.equal(ran, 0);
      assert.deepEqual(snapshotFiles(dir), before);
      assert.deepEqual(await ledger.decisions(), []);
    } finally {
      ledger.close();
    }
  });

  it("notes the inputs row under the handed hash in its durable callback, and clears it once the decision lands", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-note-"));
    const ledger = new ProbeLedger(dir, { recordSigner: RECORD_SIGNER });
    const recent = (ledger as unknown as { recentInputs: Map<string, DecisionInputs> }).recentInputs;
    const seenKeysAtNote: string[][] = [];
    const origNote = ledger.noteInputs.bind(ledger);
    ledger.noteInputs = (ref, inputs, hash) => {
      origNote(ref, inputs, hash);
      seenKeysAtNote.push([...recent.keys()]);
    };
    try {
      const inputs: DecisionInputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
      const appended = await appendTestRecord(ledger, claimsFor("note-1"), inputs);
      const handed = ledger.probe.profile.digest(inputs);
      assert.equal(appended.profile, ledger.probe.profile);
      assert.deepEqual(seenKeysAtNote, [[`note-1\0${handed}`]]);
      // After the decision is durable, the temporary entry is removed from recentInputs.
      assert.deepEqual([...recent.keys()], []);
    } finally {
      ledger.close();
    }
  });

  it("closing: a decision queued behind a slow turn lands with its inputs row, one after close is refused, and build cannot queue a second", async () => {
    // 1. Plain appendDecisionChained queued behind a slow turn, then close.
    {
      const dir = mkdtempSync(join(tmpdir(), "verax-seam-close-plain-"));
      const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      const held = gate();
      const first = ledger.exclusive(async () => {
        held.entered();
        await held.block;
      });
      const profile = ledger.signingProfile();
      const inputs: DecisionInputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
      const inputsHash = profile.digest(inputs);
      const queued = ledger.appendDecisionChained(
        profile,
        { ref: "queued-1", inputs, inputsHash },
        () => claimsFor("queued-1", inputsHash),
      );
      try {
        await held.opened;
        const closing = ledger.close();
        // A decision after close is refused immediately.
        await assert.rejects(
          ledger.appendDecisionChained(profile, { ref: "after-1", inputs, inputsHash }, () =>
            claimsFor("after-1", inputsHash),
          ),
          /^Error: ledger-closed$/,
        );
        held.release();
        await first;
        const appended = await queued;
        await closing;
        assert.equal(appended.ref, "queued-1");
        const decisions = readFileSync(join(dir, "decisions.jsonl"), "utf8");
        const inputsText = readFileSync(join(dir, "inputs.jsonl"), "utf8");
        assert.match(decisions, /"ref":"queued-1"/);
        assert.match(inputsText, /"ref":"queued-1"/);
        assert.equal(decisions.includes("after-1"), false);
        assert.equal(inputsText.includes("after-1"), false);
        assert.equal(existsSync(join(dir, "ledger.lock")), false);
      } finally {
        held.release();
        await first.catch(() => undefined);
        await queued.catch(() => undefined);
        await ledger.close().catch(() => undefined);
      }
    }

    // 2. Same through exclusive: an exclusive turn queued behind a slow turn lands, one after close is refused.
    {
      const dir = mkdtempSync(join(tmpdir(), "verax-seam-close-excl-"));
      const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      const held = gate();
      const first = ledger.exclusive(async () => {
        held.entered();
        await held.block;
      });
      const queued = ledger.exclusive(async (writer) => {
        const profile = writer.signingProfile();
        const inputs: DecisionInputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
        const inputsHash = profile.digest(inputs);
        return writer.appendDecisionChained(profile, { ref: "excl-1", inputs, inputsHash }, () =>
          claimsFor("excl-1", inputsHash),
        );
      });
      try {
        await held.opened;
        const closing = ledger.close();
        await assert.rejects(
          ledger.exclusive(async () => "late"),
          /^Error: ledger-closed$/,
        );
        held.release();
        await first;
        const appended = await queued;
        await closing;
        assert.equal(appended.ref, "excl-1");
        assert.match(readFileSync(join(dir, "decisions.jsonl"), "utf8"), /"ref":"excl-1"/);
        assert.match(readFileSync(join(dir, "inputs.jsonl"), "utf8"), /"ref":"excl-1"/);
      } finally {
        held.release();
        await first.catch(() => undefined);
        await queued.catch(() => undefined);
        await ledger.close().catch(() => undefined);
      }
    }

    // 3. A build that starts a second append while the ledger is closing: second is ledger-closed, no unhandled rejection.
    {
      const dir = mkdtempSync(join(tmpdir(), "verax-seam-close-nested-"));
      const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      const held = gate();
      const first = ledger.exclusive(async () => {
        held.entered();
        await held.block;
      });
      const profile = ledger.signingProfile();
      const inputs: DecisionInputs = { principal: { brain: "brain-1", scopes: [] }, inputs: [] };
      const inputsHash = profile.digest(inputs);
      let nested: Promise<unknown> | null = null;
      const queued = ledger.appendDecisionChained(
        profile,
        { ref: "outer-1", inputs, inputsHash },
        () => {
          nested = ledger.appendDecisionChained(profile, { ref: "inner-1", inputs, inputsHash }, () =>
            claimsFor("inner-1", inputsHash),
          );
          // Attach a handler immediately so a synchronous rejection cannot become unhandled.
          nested.catch(() => undefined);
          return claimsFor("outer-1", inputsHash);
        },
      );
      try {
        await held.opened;
        const closing = ledger.close();
        held.release();
        await first;
        await queued;
        assert.ok(nested !== null, "build did not run");
        await assert.rejects(nested!, /^Error: ledger-closed$/);
        await closing;
        const decisions = readFileSync(join(dir, "decisions.jsonl"), "utf8");
        assert.match(decisions, /"ref":"outer-1"/);
        assert.equal(decisions.includes("inner-1"), false);
      } finally {
        held.release();
        await first.catch(() => undefined);
        await queued.catch(() => undefined);
        await ledger.close().catch(() => undefined);
      }
    }
  });

  it("failure after the inputs row leaves the tail and counts unchanged, and the next decision chains to the old tail", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-fail-dec-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const origOpen = ledgerFs.open;
    try {
      const first = await appendTestRecord(ledger, claimsFor("ok-1"));
      const tailBefore = await ledger.lastDecisionHash();
      const countsBefore = ledger.counts();
      assert.equal(tailBefore, first.recordHash);

      let failedOnce = false;
      ledgerFs.open = (async (...args: Parameters<typeof origOpen>) => {
        const path = args[0];
        if (!failedOnce && typeof path === "string" && path.endsWith("decisions.jsonl")) {
          failedOnce = true;
          throw new Error("disk-decision-write-failed");
        }
        return origOpen(...args);
      }) as typeof origOpen;

      await assert.rejects(appendTestRecord(ledger, claimsFor("broken-2")), /^Error: disk-decision-write-failed$/);
      assert.equal(failedOnce, true);
      assert.equal(await ledger.lastDecisionHash(), tailBefore);
      assert.deepEqual(ledger.counts(), countsBefore);
      // The inputs row landed, with no matching decision record.
      assert.match(readFileSync(join(dir, "inputs.jsonl"), "utf8"), /"ref":"broken-2"/);
      assert.equal(readFileSync(join(dir, "decisions.jsonl"), "utf8").includes("broken-2"), false);

      // The next decision links to the old tail (`first.recordHash`).
      const third = await appendTestRecord(ledger, claimsFor("ok-3"));
      const decisions = await ledger.decisions();
      assert.equal(decisions.length, 2);
      assert.equal(decisions[1]!.claims.ref, "ok-3");
      assert.equal(decisions[1]!.claims.prevRecordHash, first.recordHash);
      assert.equal(third.recordHash, decisionRecordHash(decisions[1]!));
    } finally {
      ledgerFs.open = origOpen;
      ledger.close();
    }
    const verified = await verifyLedger(dir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    assert.equal(verified.signaturesValid, 2);
    assert.equal(verified.chainBreakAt, null);
  });

  it("a returned call's taint names its record's hash from the seam", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-taint-hash-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const policy = loadPolicy({
      version: 1,
      default: "deny",
      approvalTtlMs: 60_000,
      egress: ["mail.example"],
      toolLabels: {
        "memory.get": ["reads-untrusted"],
        "message.send": ["egress"],
      },
      rules: [
        { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Read allowed." },
        { id: "send", tool: "message.send", requires: ["verax:send"], text: "Send allowed.", egress: true },
      ],
    });
    const sessionPrincipal: Principal = {
      brain: "brain-1",
      scopes: new Set(["verax:read", "verax:send"]),
      jti: "tok-taint-1",
    };
    try {
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce(["read-1", "send-1"]),
        inner: async () => ({ content: [{ type: "text", text: "untrusted" }], isError: false }),
      });
      await proxy.call({ name: "memory.get", arguments: { id: "doc-1" } }, sessionPrincipal);
      const sendRes = await proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", body: "b" } },
        sessionPrincipal,
      );
      assert.match(sendRes.content[0]!.type === "text" ? sendRes.content[0]!.text : "", /approval-required|session-tainted|deferred/);
      const decisions = await ledger.decisions();
      const readRec = decisions.find((d) => d.claims.ref === "read-1")!;
      const sendRec = decisions.find((d) => d.claims.ref === "send-1")!;
      const sendInputs = await inputsLogFor(ledger).get(sendRec.claims.ref!);
      assert.equal(sendInputs?.sessionTaint?.sourceRef, "read-1");
      assert.equal(sendInputs?.sessionTaint?.sourceRecordId, decisionRecordHash(readRec));
    } finally {
      ledger.close();
    }
  });

  it("each of the eight writers takes every signed digest from its snapshot, none inside build", async () => {
    // A recording SHA-256 digest: every reader matches, and the probe still
    // tells the writers' digests apart from the seam's.
    await checkWriters(probeProfile(sha256Canonical), { ledgerKey: RECORD_SIGNER });
  });

  it("under a digest that is not SHA-256, all eight writers sign that digest", async () => {
    // The three approval paths included. An approval reads its hold's inputs
    // row back with SHA-256: those readers stay on SHA-256 here, and every
    // digest the approval writers compute is SHA-512/256 (see probeProfile).
    await checkWriters(probeProfile(), { ledgerKey: RECORD_SIGNER, holdRowsBySha256: true });
  });

  it("no writer chooses the record key: the seam signs with the ledger's", async () => {
    // Every writer is handed another key as `recordSigner`, and every entry
    // carries it as `signer`; each record is still signed by the ledger's key.
    await checkWriters(probeProfile(sha256Canonical), { ledgerKey: RECORD_SIGNER, handedKey: EFFECT_SIGNER });
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const profile = ledger.signingProfile();
    const inputsHash = profile.digest(TEST_RECORD_INPUTS);
    await ledger.appendDecisionChained(
      profile,
      { ref: "key-1", inputs: TEST_RECORD_INPUTS, inputsHash, signer: EFFECT_SIGNER } as DecisionEntry,
      () => claimsFor("key-1", inputsHash),
    );
    const [record] = await ledger.decisions();
    assert.equal(record!.publicKeyPem, RECORD_SIGNER.publicKeyPem);
    assert.ok(verifyDecisionRecord(record!, RECORD_SIGNER.publicKeyPem));
  });

  it("the key is the ledger's alone: a ledger opened without one signs nothing, and none hands its key out", async () => {
    for (const make of [() => new MemoryLedger(), () => new FileLedger(mkdtempSync(join(tmpdir(), "verax-seam-nokey-")))]) {
      const ledger = make();
      try {
        const profile = ledger.signingProfile();
        const inputsHash = profile.digest(TEST_RECORD_INPUTS);
        let built = 0;
        await assert.rejects(
          ledger.appendDecisionChained(
            profile,
            { ref: "nokey-1", inputs: TEST_RECORD_INPUTS, inputsHash, signer: RECORD_SIGNER } as DecisionEntry,
            () => {
              built += 1;
              return claimsFor("nokey-1", inputsHash);
            },
          ),
          /^Error: record-signer-missing$/,
        );
        assert.equal(built, 0, "build ran on a ledger with no record key");
        assert.deepEqual(await ledger.decisions(), []);
        assert.equal(await inputsLogFor(ledger).get("nokey-1"), null, "an inputs row was written");
      } finally {
        if (ledger instanceof FileLedger) ledger.close();
      }
    }
    const signer = { ...RECORD_SIGNER };
    const keyed = new MemoryLedger({ recordSigner: signer });
    // Nothing a writer can reach on the ledger holds the private key, and a
    // change to the opener's object after the open does not reach the seam.
    const reachable = JSON.stringify(Object.getOwnPropertyNames(keyed).map((name) => (keyed as unknown as Record<string, unknown>)[name]));
    assert.equal(reachable.includes(RECORD_SIGNER.privateKeyPem.split("\n")[1]!), false);
    signer.privateKeyPem = EFFECT_SIGNER.privateKeyPem;
    signer.publicKeyPem = EFFECT_SIGNER.publicKeyPem;
    await appendTestRecord(keyed, claimsFor("keyed-1"));
    assert.equal((await keyed.decisions())[0]!.publicKeyPem, RECORD_SIGNER.publicKeyPem);
  });

  it("a key loader runs only once the lock is held and the ledger read, for direct open and hold()+load(), and getters are read once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-loader-"));
    const lockPath = join(dir, "ledger.lock");
    // The lock file as the loader saw it, one entry per call.
    const locksSeen: string[] = [];
    let getterReads = 0;
    const opts = {
      get loadRecordSigner() {
        getterReads += 1;
        return () => {
          locksSeen.push(readFileSync(lockPath, "utf8"));
          return RECORD_SIGNER;
        };
      },
    };
    const ledger = new FileLedger(dir, opts);
    try {
      assert.equal(getterReads, 1, "loadRecordSigner getter was read more than once");
      assert.equal(locksSeen.length, 1);
      assert.equal(JSON.parse(locksSeen[0]!).pid, process.pid, "the loader ran before the lock was taken");
      await appendTestRecord(ledger, claimsFor("loaded-1"));
      const [record] = await ledger.decisions();
      assert.ok(verifyDecisionRecord(record!, RECORD_SIGNER.publicKeyPem));
      // Another open on the held ledger is refused before its loader runs.
      let refusedCalls = 0;
      assert.throws(
        () =>
          new FileLedger(dir, {
            loadRecordSigner: () => {
              refusedCalls += 1;
              return EFFECT_SIGNER;
            },
          }),
        /^Error: ledger-locked:/,
      );
      assert.equal(refusedCalls, 0);
    } finally {
      ledger.close();
    }
    // hold() alone reads no key; load() reads it under the lock; a throwing loader releases the lock.
    let holdLoads = 0;
    const held = FileLedger.hold(dir, {
      loadRecordSigner: () => {
        holdLoads += 1;
        assert.equal(existsSync(lockPath), true);
        return RECORD_SIGNER;
      },
    });
    assert.equal(holdLoads, 0, "hold() called loadRecordSigner before load()");
    held.close();
    assert.equal(holdLoads, 0, "close() on an unloaded hold called loadRecordSigner");

    const heldAndLoaded = FileLedger.hold(dir, {
      loadRecordSigner: () => {
        holdLoads += 1;
        assert.equal(JSON.parse(readFileSync(lockPath, "utf8")).pid, process.pid);
        return RECORD_SIGNER;
      },
    });
    try {
      assert.equal(holdLoads, 0);
      heldAndLoaded.load();
      assert.equal(holdLoads, 1);
      await appendTestRecord(heldAndLoaded, claimsFor("loaded-2"));
      assert.equal((await heldAndLoaded.decisions()).length, 2);
    } finally {
      heldAndLoaded.close();
    }

    // A loader that throws during direct open or load() gives the lock back.
    assert.throws(
      () =>
        new FileLedger(dir, {
          loadRecordSigner: () => {
            throw new Error("keys-partial");
          },
        }),
      /^Error: keys-partial$/,
    );
    assert.equal(statSync(lockPath, { throwIfNoEntry: false }), undefined, "a failed key load left the lock held");

    const heldThrow = FileLedger.hold(dir, {
      loadRecordSigner: () => {
        throw new Error("keys-partial-hold");
      },
    });
    assert.throws(() => heldThrow.load(), /^Error: keys-partial-hold$/);
    assert.equal(statSync(lockPath, { throwIfNoEntry: false }), undefined, "a failed load() left the lock held");

    // recordSigner getter is also read once.
    let signerReads = 0;
    const direct = new FileLedger(dir, {
      get recordSigner() {
        signerReads += 1;
        return RECORD_SIGNER;
      },
    });
    try {
      assert.equal(signerReads, 1, "recordSigner getter was read more than once");
    } finally {
      direct.close();
    }

    // A key and a loader together are refused before the lock is taken.
    assert.throws(
      () => new FileLedger(dir, { recordSigner: RECORD_SIGNER, loadRecordSigner: () => RECORD_SIGNER }),
      /^Error: record-signer-twice$/,
    );
    assert.equal(statSync(lockPath, { throwIfNoEntry: false }), undefined);
  });

  it("a result record's returnedHash has the width of the record's profile", () => {
    const wide: SigningProfile = { ...CLASSIC_PROFILE, name: "test-wide", hashHex: 128 };
    const rec = { claims: { decision: "allow", requestHash: "ab".repeat(32), effectHash: "ab".repeat(32), subject: "memory.get" } } as SignedDecisionRecord;
    const resultHashes = new Map([["call-1", "ab".repeat(32)]]);
    const classes = new Map([["call-1", "memory.get"]]);
    const meta = (returnedHash: string) => ({
      resultOf: "call-1",
      resultClasses: { masked: { tckn: 1 }, withheld: {}, transcribed: 0, returnedHash },
    });
    assert.equal(resultRecordIsMismatch(rec, meta("cd".repeat(32)), resultHashes, classes, 1, CLASSIC_PROFILE), false);
    assert.equal(resultRecordIsMismatch(rec, meta("cd".repeat(64)), resultHashes, classes, 1, CLASSIC_PROFILE), true);
    assert.equal(resultRecordIsMismatch(rec, meta("cd".repeat(64)), resultHashes, classes, 1, wide), false);
    assert.equal(resultRecordIsMismatch(rec, meta("cd".repeat(32)), resultHashes, classes, 1, wide), true);
  });

  for (const useExclusive of [true, false]) {
    const mode = useExclusive ? "with exclusive" : "without exclusive";

    it(`races on one hold (${mode}): two approvers, approver vs proxy expired (both orders), same commandId twice, allow missing effect then expired`, async () => {
      const racePolicy = loadPolicy({
        version: 1,
        default: "deny",
        approvalTtlMs: 1_000,
        rules: [
          { id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "Writes need approval." },
        ],
      });
      const principal: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
      const putCall = { name: "memory.put", arguments: { id: "n1", body: "x", _ref: "hold-1" } };

      const wrapNoExclusive = (inner: FileLedger): Ledger => ({
        get dir(): string {
          return inner.dir;
        },
        get effectSigner() {
          return inner.effectSigner;
        },
        set effectSigner(v) {
          inner.effectSigner = v;
        },
        signingProfile: () => inner.signingProfile(),
        appendDecisionChained: (profile, entry, build) => inner.appendDecisionChained(profile, entry, build),
        appendEffect: (row, witnessClass, resultHash, externalReceipt) =>
          inner.appendEffect(row, witnessClass, resultHash, externalReceipt),
        decisions: () => inner.decisions(),
        effects: () => inner.effects(),
        lastDecisionHash: () => inner.lastDecisionHash(),
        exportExtract: (window, signer) => inner.exportExtract(window, signer),
      } as Ledger);

      const open = (label: string) => {
        const dir = mkdtempSync(join(tmpdir(), `verax-seam-race-${useExclusive ? "ex" : "noex"}-${label}-`));
        const inner = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
        inner.effectSigner = EFFECT_SIGNER;
        const ledger: Ledger = useExclusive ? inner : wrapNoExclusive(inner);
        return { inner, ledger };
      };

      // 1. Two approvers on one hold: one allow, the other already-resolved.
      {
        const { inner, ledger } = open("two-approvers");
        const clock = 10_000;
        try {
          const proxy = createProxy({
            policy: racePolicy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            inputsLog: inputsLogFor(inner),
            now: () => clock,
            nonce: () => "hold-1",
            inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
          });
          await proxy.call(putCall, principal);
          const approve = (nonce: string) =>
            approvePending({
              ledger,
              now: () => clock,
              nonce: () => nonce,
              ref: "hold-1",
              approverId: "op",
              via: "cli",
              policyHash: racePolicy.hash,
              approvals: approvalsLogFor(ledger),
              inputsLog: proxy.inputsLog,
            });
          const [a, b] = await Promise.all([approve("allow-a"), approve("allow-b")]);
          assert.deepEqual(a, { ok: true, allowRef: "allow-a" });
          assert.deepEqual(b, { ok: false, reason: "already-resolved", allowRef: "allow-a" });
          assert.equal((await inner.decisions()).filter((d) => d.claims.decision === "allow").length, 1);
        } finally {
          await inner.close();
        }
      }

      // 2a. Approver starts first, proxy retries past TTL during approval.
      {
        const { inner, ledger } = open("app-vs-proxy");
        let clock = 10_000;
        try {
          const proxy = createProxy({
            policy: racePolicy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            inputsLog: inputsLogFor(inner),
            now: () => clock,
            nonce: () => `proxy-${clock}`,
            inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
          });
          await proxy.call(putCall, principal);
          let proxyText = "";
          const appResult = await approvePending({
            ledger,
            now: () => clock,
            nonce: () => "allow-late",
            ref: "hold-1",
            approverId: "op",
            via: "cli",
            policyHash: racePolicy.hash,
            approvals: approvalsLogFor(ledger),
            inputsLog: proxy.inputsLog,
            modelIdentity: async () => {
              clock = 12_000;
              const res = await proxy.call(putCall, principal);
              proxyText = res.content[0]?.type === "text" ? res.content[0].text : "";
              return null;
            },
          });
          assert.deepEqual(appResult, { ok: false, reason: "already-resolved" });
          assert.equal(proxyText, "denied:expired:proxy-12000");
          const decisions = await inner.decisions();
          assert.equal(decisions.filter((d) => d.claims.decision === "allow").length, 0);
          assert.equal(decisions.filter((d) => d.claims.reasonCode === "expired").length, 1);
        } finally {
          await inner.close();
        }
      }

      // 2b. Proxy starts expired retry first, approver runs past TTL.
      {
        const { inner, ledger } = open("proxy-vs-app");
        let clock = 10_000;
        let holdDone = false;
        let retryCalls = 0;
        let appResult: unknown;
        try {
          const proxy = createProxy({
            policy: racePolicy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            inputsLog: inputsLogFor(inner),
            now: () => clock,
            nonce: () => `proxy-exp-${retryCalls}`,
            inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
            modelIdentity: async () => {
              if (!holdDone) return null;
              retryCalls += 1;
              if (retryCalls === 2) {
                appResult = await approvePending({
                  ledger,
                  now: () => clock,
                  nonce: () => "op-exp-1",
                  ref: "hold-1",
                  approverId: "op",
                  via: "cli",
                  policyHash: racePolicy.hash,
                  approvals: approvalsLogFor(ledger),
                  inputsLog: proxy.inputsLog,
                });
              }
              return null;
            },
          });
          await proxy.call(putCall, principal);
          holdDone = true;
          clock = 12_000;
          const proxyRes = await proxy.call(putCall, principal);
          assert.deepEqual(appResult, { ok: false, reason: "expired" });
          assert.equal(proxyRes.content[0]?.type === "text" ? proxyRes.content[0].text : "", "denied:expired:op-exp-1");
          assert.equal((await inner.decisions()).filter((d) => d.claims.reasonCode === "expired").length, 1);
        } finally {
          await inner.close();
        }
      }

      // 3. Same commandId twice: one record, same answer.
      {
        const { inner, ledger } = open("same-cmd");
        const clock = 10_000;
        const cmdId = "0123456789abcdef0123456789abcdef";
        try {
          const proxy = createProxy({
            policy: racePolicy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            inputsLog: inputsLogFor(inner),
            now: () => clock,
            nonce: () => "hold-1",
            inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
          });
          await proxy.call(putCall, principal);
          const runCmd = () =>
            approvePending({
              ledger,
              now: () => clock,
              nonce: () => "unused-nonce",
              ref: "hold-1",
              approverId: "op",
              via: "cli",
              policyHash: racePolicy.hash,
              approvals: approvalsLogFor(ledger),
              inputsLog: proxy.inputsLog,
              commandId: cmdId,
            });
          const first = await runCmd();
          const second = await runCmd();
          assert.deepEqual(first, { ok: true, allowRef: cmdId });
          assert.deepEqual(second, { ok: true, allowRef: cmdId });
          const allows = (await inner.decisions()).filter((d) => d.claims.decision === "allow");
          assert.equal(allows.length, 1);
          assert.equal(allows[0]!.claims.ref, cmdId);
        } finally {
          await inner.close();
        }
      }

      // 4. Allow whose effect is missing and a later expired record past TTL (base permits).
      {
        const { inner, ledger } = open("allow-no-eff-exp");
        let clock = 10_000;
        let ran = 0;
        try {
          const proxy = createProxy({
            policy: racePolicy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            inputsLog: inputsLogFor(inner),
            now: () => clock,
            nonce: () => `exp-${clock}`,
            inner: async () => {
              ran += 1;
              return { content: [{ type: "text", text: "ok" }], isError: false };
            },
          });
          await proxy.call(putCall, principal);
          const approved = await approvePending({
            ledger,
            now: () => clock,
            nonce: () => "allow-1",
            ref: "hold-1",
            approverId: "op",
            via: "cli",
            policyHash: racePolicy.hash,
            approvals: approvalsLogFor(ledger),
            inputsLog: proxy.inputsLog,
          });
          assert.deepEqual(approved, { ok: true, allowRef: "allow-1" });
          clock = 12_000;
          const retry = await proxy.call(putCall, principal);
          assert.equal(retry.content[0]?.type === "text" ? retry.content[0].text : "", "denied:expired:exp-12000");
          assert.equal(ran, 0);
          const decisions = await inner.decisions();
          assert.equal(decisions.filter((d) => d.claims.decision === "allow").length, 1);
          assert.equal(decisions.filter((d) => d.claims.reasonCode === "expired").length, 1);
        } finally {
          await inner.close();
        }
      }
    });
  }

  for (const kind of ["memory", "file"] as const) {
    it(`one append at a time inside a turn: a second one begun before the first has ended is refused (${kind})`, async () => {
      const { ledger, profile, entry, chained, close } = openTurnLedger(kind);
      try {
        const settled = await ledger.exclusive((writer) =>
          Promise.allSettled(["one", "two"].map((ref) => writer.appendDecisionChained(profile, entry(ref), () => claimsFor(ref, entry(ref).inputsHash)))),
        );
        assert.deepEqual(settled.map((s) => (s.status === "fulfilled" ? s.value.ref : String(s.reason))), ["one", "Error: ledger-turn-busy"]);
        await ledger.exclusive(async (writer) => {
          for (const ref of ["three", "four"]) await writer.appendDecisionChained(profile, entry(ref), () => claimsFor(ref, entry(ref).inputsHash));
        });
        await chained(["one", "three", "four"]);
        assert.equal(await inputsLogFor(ledger).get("two"), null, "the refused append left no inputs row");
      } finally {
        await close();
      }
    });

    it(`an append from inside the append of the same turn is refused and does not wait for itself (${kind})`, { timeout: 10_000 }, async () => {
      const { ledger, profile, entry, chained, close } = openTurnLedger(kind);
      try {
        await assert.rejects(
          ledger.exclusive(async (writer) => {
            const inputsLog = {
              append: async () => {
                await writer.appendDecisionChained(profile, entry("inner"), () => claimsFor("inner", entry("inner").inputsHash));
              },
              get: async () => null,
            };
            await writer.appendDecisionChained(profile, { ...entry("outer"), inputsLog }, () => claimsFor("outer", entry("outer").inputsHash));
          }),
          /^Error: ledger-turn-busy$/,
        );
        await ledger.appendDecisionChained(profile, entry("after"), () => claimsFor("after", entry("after").inputsHash));
        await chained(["after"]);
      } finally {
        await close();
      }
    });

    it(`a turn ends with the append it left running, and its writer is refused after it (${kind})`, async () => {
      const { ledger, profile, entry, chained, close } = openTurnLedger(kind);
      try {
        const late: Promise<unknown>[] = [];
        let kept: { append(ref: string): Promise<unknown> } | undefined;
        const turn = ledger.exclusive(async (writer) => {
          const append = (ref: string) => writer.appendDecisionChained(profile, entry(ref), () => claimsFor(ref, entry(ref).inputsHash));
          kept = { append };
          // Not waited for: it still ends inside the turn. What follows it does not begin there.
          late.push(append("left").then(() => append("follows")).catch((err: unknown) => String(err)));
        });
        const outside = ledger.appendDecisionChained(profile, entry("outside"), () => claimsFor("outside", entry("outside").inputsHash));
        await Promise.all([turn, outside]);
        assert.deepEqual(await Promise.all(late), ["Error: ledger-turn-over"]);
        await assert.rejects(kept!.append("kept"), /^Error: ledger-turn-over$/);
        await chained(["left", "outside"]);
      } finally {
        await close();
      }
    });

    it(`a turn that throws still waits for the append it left running (${kind})`, async () => {
      const { ledger, profile, entry, chained, close } = openTurnLedger(kind);
      try {
        await assert.rejects(
          ledger.exclusive(async (writer) => {
            void writer.appendDecisionChained(profile, entry("left"), () => claimsFor("left", entry("left").inputsHash));
            throw new Error("the turn failed");
          }),
          /^Error: the turn failed$/,
        );
        await chained(["left"]);
      } finally {
        await close();
      }
    });

    it(`inputs changed after the check are not what is written (${kind})`, async () => {
      const ledger: MemoryLedger | FileLedger =
        kind === "memory"
          ? new MemoryLedger({ recordSigner: RECORD_SIGNER })
          : new FileLedger(mkdtempSync(join(tmpdir(), "verax-seam-snap-")), { recordSigner: RECORD_SIGNER });
      try {
        const profile = ledger.signingProfile();
        const inputs = { principal: "p", inputs: [], args: { id: "checked" } } as unknown as DecisionInputs & { args: { id: string } };
        const inputsHash = profile.digest(inputs);
        const entry = { ref: "snap", inputs, inputsHash };
        const inner = inputsLogFor(ledger);
        const seen: string[] = [];
        const append = inner.append.bind(inner);
        inner.append = async (ref, row, hash) => {
          inputs.args.id = "changed";
          entry.ref = "other";
          seen.push(JSON.stringify(row));
          return append(ref, row, hash);
        };
        const result = await ledger.appendDecisionChained(profile, entry, () => claimsFor("snap", inputsHash));
        assert.equal(result.ref, "snap");
        assert.deepEqual(seen, [JSON.stringify({ principal: "p", inputs: [], args: { id: "checked" } })]);
        const row = await inner.get("snap");
        assert.equal(profile.digest(row), inputsHash);
      } finally {
        if (ledger instanceof FileLedger) await ledger.close();
      }
    });
  }

  it("hold() then load() after the lock went to another instance reads no key and no file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-handoff-"));
    let loads = 0;
    const held = FileLedger.hold(dir, {
      loadRecordSigner: () => {
        loads += 1;
        return RECORD_SIGNER;
      },
    });
    const lock = join(dir, "ledger.lock");
    const mine = JSON.parse(readFileSync(lock, "utf8")) as { token: string };
    const theirs = `${JSON.stringify({ ...mine, token: "another-instance" })}\n`;
    writeFileSync(lock, theirs);
    const before = readdirSync(dir).sort();
    assert.throws(() => held.load(), /^Error: ledger-lost-lock$/);
    assert.equal(loads, 0);
    assert.deepEqual(readdirSync(dir).sort(), before);
    assert.equal(readFileSync(lock, "utf8"), theirs, "the other instance keeps its lock");
    await held.close();
    assert.equal(readFileSync(lock, "utf8"), theirs);
  });

  it("load() whose lock goes to another instance while the files are read asks for no key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-handoff-mid-"));
    let loads = 0;
    const held = FileLedger.hold(dir, {
      loadRecordSigner: () => {
        loads += 1;
        return RECORD_SIGNER;
      },
    });
    const lock = join(dir, "ledger.lock");
    const theirs = `${JSON.stringify({ ...(JSON.parse(readFileSync(lock, "utf8")) as object), token: "another-instance" })}\n`;
    const inner = held as unknown as { loadCaches(): void };
    const read = inner.loadCaches.bind(held);
    inner.loadCaches = () => {
      read();
      writeFileSync(lock, theirs);
    };
    assert.throws(() => held.load(), /^Error: ledger-lost-lock$/);
    assert.equal(loads, 0);
    assert.equal(readFileSync(lock, "utf8"), theirs, "the other instance keeps its lock");
    await held.close();
  });

  it("a host's own inputs log that keeps nothing leaves a record verify refuses", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-host-log-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const profile = ledger.signingProfile();
    const inputs: DecisionInputs = { principal: { brain: "p", scopes: [] }, inputs: [] };
    const inputsHash = profile.digest(inputs);
    try {
      await ledger.appendDecisionChained(
        profile,
        { ref: "gone", inputs, inputsHash, inputsLog: { append: async () => {}, get: async () => null } },
        () => claimsFor("gone", inputsHash),
      );
    } finally {
      await ledger.close();
    }
    const verified = await verifyLedger(dir, { publicKeyPem: RECORD_SIGNER.publicKeyPem });
    assert.equal(verified.ok, false);
    assert.match(verified.problems.join("\n"), /inputs row missing: record 0 \(ref gone\)/);
  });

  it("a workload over every decision writer, with rotation, verifies", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-seam-full-rotate-"));
    const fixedWall = 1_700_000_000_000;
    const origNow = Date.now;
    Date.now = () => fixedWall;
    let clock = fixedWall;
    const now = () => clock;
    const policy = loadPolicy(POLICY);
    const noScope: Principal = { brain: "brain-1", scopes: new Set() };
    const ledger = new FileLedger(dir, { pieceMaxRows: 6, recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now,
        nonce: queuedNonce([
          "allow-1",
          "deny-1",
          "masked-call-1",
          "masked-result-1",
          "hold-allow",
          "hold-model",
          "hold-exp-op",
          "hold-exp-proxy",
          "proxy-expired-1",
          "halt-1",
          "resume-1",
          "removal-1",
          "revoke-1",
        ]),
        inner: async (call) => ({
          content: [{ type: "text", text: call.name === "memory.get" && call.arguments.id === "sensitive" ? `TC ${TCKN}` : "ok" }],
          isError: false,
        }),
      });
      await proxy.call({ name: "memory.get", arguments: { id: "plain" } }, reader);
      clock += 1000;
      await proxy.call({ name: "memory.get", arguments: { id: "denied" } }, noScope);
      clock += 1000;
      await proxy.call({ name: "memory.get", arguments: { id: "sensitive" } }, reader);
      clock += 1000;
      for (const [id, ref] of [
        ["p1", "hold-allow"],
        ["p2", "hold-model"],
        ["p3", "hold-exp-op"],
        ["p4", "hold-exp-proxy"],
      ] as const) {
        await proxy.call({ name: "memory.put", arguments: { id, body: id, _ref: ref } }, reader);
        clock += 1000;
      }
      const approve = (ref: string, nonceVal: string, extra: Partial<Parameters<typeof approvePending>[0]> = {}) =>
        approvePending({
          ledger,
          now,
          nonce: () => nonceVal,
          ref,
          approverId: "op-1",
          via: "cli",
          policyHash: policy.hash,
          approvals: approvalsLogFor(ledger),
          inputsLog: inputsLogFor(ledger),
          ...extra,
        });
      assert.equal((await approve("hold-allow", "ans-allow")).ok, true);
      clock += 1000;
      assert.deepEqual(
        await approve("hold-model", "ans-model", {
          modelIdentity: async () => ({ id: "m-1", digest: null, source: "declared", refusal: "model-unknown" }),
        }),
        { ok: false, reason: "model-unknown" },
      );
      clock += 120_000;
      assert.deepEqual(await approve("hold-exp-op", "ans-exp-op"), { ok: false, reason: "expired" });
      clock += 1000;
      const expRetry = await proxy.call({ name: "memory.put", arguments: { id: "p4", body: "p4", _ref: "hold-exp-proxy" } }, reader);
      assert.equal(expRetry.isError, true);
      clock += 1000;
      writeFileSync(join(dir, "halted"), "", "utf8");
      writeFileSync(join(dir, "halt-history.jsonl"), `${JSON.stringify({ action: "halt", atMs: clock, by: "op", via: "cli" })}\n`);
      await proxy.syncControlRecords();
      clock += 1000;
      writeFileSync(
        join(dir, "halt-history.jsonl"),
        `${JSON.stringify({ action: "halt", atMs: clock - 1000, by: "op", via: "cli" })}\n${JSON.stringify({ action: "resume", atMs: clock, by: "op", via: "cli" })}\n`,
      );
      unlinkSync(join(dir, "halted"));
      await proxy.syncControlRecords();
      clock += 1000;
      mkdirSync(join(dir, OPERATOR_REMOVED_DIR), { recursive: true });
      writeFileSync(join(dir, OPERATOR_REMOVED_DIR, operatorRemovalMark("cred-1")), "", "utf8");
      writeFileSync(join(dir, "revoked-jti.jsonl"), `${JSON.stringify({ jti: "jti-1", by: "op", atMs: clock })}\n`);
      await proxy.syncControlRecords();
      clock += 1000;
      appendTaintClearLine(dir, { session: "tok-1", by: "op-1", atMs: clock });
      await applyTaintClearFile({
        stateDir: dir,
        now,
        nonce: () => "clear-1",
        policyHash: (profile) => policyHashUnder(policy, profile),
        inputsLog: inputsLogFor(ledger),
        ledger,
        memory: createTaintMemory(),
      });
      const counts = ledger.counts()!;
      assert.equal(counts.decisions, 17);
      assert.equal(counts.effects, 5);
      assert.equal(counts.pieces, 3);
    } finally {
      Date.now = origNow;
      await ledger.close();
    }
    const verified = await verifyLedger(dir, { publicKeyPem: RECORD_SIGNER.publicKeyPem });
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    assert.equal(verified.signaturesValid, 17);
    assert.equal(verified.chainBreakAt, null);
  });
});
