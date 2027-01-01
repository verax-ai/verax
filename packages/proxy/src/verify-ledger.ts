/**
 * Reads a ledger directory and says whether it still holds together, with no
 * body running and nothing on the network.
 *
 * This is the answer to a question a customer is right to ask: if we stopped
 * using Verax tomorrow, would these files still mean anything? Evidence that
 * can only be read by the vendor who sold it is a weak kind of evidence.
 *
 * Three things fail separately, so three things are stated separately:
 *
 *   signatures  each record verifies against a public key
 *   chain       each record names the hash of the one before it
 *   effects     an effect is bound only when a decision with that ref exists and
 *               its recorded `effectHash` equals the row's `effectHash`, and,
 *               for a normal row, that allow's `effectClass` equals the row's.
 *               The hash is compared first. A normal row whose hash matches and
 *               whose class does not is `effect-class-mismatch`. The row also
 *               carries an attestation and a witness receipt that both
 *               verify under one effect key. The signed COSE payload is
 *               `{ ref, effectHash, witnessClass, resultHash }`, plus `session`
 *               and `sessionId` when the row carries `receivingSession`, compared
 *               after decode, and the receipt's effect (`body.effects[0]`, every
 *               field the writer put there) must be that same row. A
 *               `third-party` row instead needs a one-row receipt verified
 *               under `thirdPartyPublicKeyPems` supplied by the reader, equal
 *               to the stored row and bound by ref and effectHash. No body
 *               attestation is required; its resultHash is unattested. Keys
 *               shared with record/effect/witness/checkpoint signers are
 *               refused. Without
 *               a third-party pin the row is named unchecked and is not bound.
 *               For self/same-org rows, a
 *               thrown call relaxes only the hash, and only for the
 *               tool that was allowed: some decision on that ref has
 *               `decision: "allow"` and this row's class is exactly that
 *               decision's `effectClass` plus `:threw`. A halted call does
 *               not relax the hash: the same allow must have matching `ref`,
 *               matching `effectHash`, and this row's class is exactly that
 *               allow's `effectClass` plus `:halted`. The allow class is
 *               explicit and non-empty; `subject` is not a fallback. A deny,
 *               or an allow of a different tool, does not bind. The signature
 *               is still required. A
 *               `duplicate-effect` row is bound to the decision by ref and to
 *               the fixed refusal hash the writer stores, not to the
 *               decision's effectHash; the signature is still required.
 *               Anything else that claims that class is named. A ref has at
 *               most one primary effect row (a row that is not
 *               `duplicate-effect`). A further primary row for that ref is
 *               named `ref X has more than one effect row` and is not bound.
 *               A `self` row is checked under the effect key:
 *               `effectPublicKeyPem` when the reader pins one, otherwise the
 *               first receipt key on a `self` row. A `same-org` row is checked
 *               under a witness key: one of `witnessPublicKeyPem` when the
 *               reader pins one or more, otherwise the key the same-org rows
 *               carry (see `witnessKeysTaken`), and the key that verified it
 *               is the one named for it.
 *               Pinning one of those keys and leaving the other to the file
 *               does not verify: a pinned effect key with any `same-org` row
 *               requires a pinned witness key, and a pinned witness key with
 *               any `self` row requires a pinned effect key. Agreement of a
 *               key with the files is not trust.
 *
 * Checkpoints are a fifth statement. Each row in `checkpoints.jsonl` must
 * verify under one witness key: `checkpointPublicKeyPem` when the reader
 * pins one, otherwise the first key the file carries. A line that does not
 * parse, or that parses but is not a checkpoint, is named and `ok` is false.
 * A missing file is not that: the tail line says there is no checkpoint.
 * A row that does not
 * verify is named and `ok` is false. The `prevCheckpointHash` chain is
 * checked with `findCheckpointChainBreak`. The tail uses only the prefix
 * that verified. A key taken from the file shows the checkpoints agree
 * with each other, not that the key was ever trusted. The epochs of the rows
 * that verified must count 0, 1, 2, … in chain order, and no epoch may carry
 * two hashes (decision profile -04 section 4.4); see `checkpointEpochStatement`.
 *
 * Inputs are a further statement. The writer appends a call's inputs row
 * before the record whose `inputsHash` commits to it, so a crash leaves at
 * most an inputs row with no record, never the reverse. Each record that
 * carries an `inputsHash` must find an inputs row under its ref whose
 * canonical SHA-256 is that hash. A missing row is `inputs row missing`, a
 * row under that ref with another hash is `inputs row does not match`, and
 * either makes `ok` false: the approver block of an approval lives in that
 * row, and an unbound row could be rewritten from a signed approval into an
 * unsigned one. A row with no record is the crash case and is not named.
 *
 * Checkpoint counts are checked too. For every checkpoint that verified, its
 * head must be a record the ledger holds, the verified records in its window
 * up to that head must be its `receiptCount` ending at the head, and their
 * allow, deny and defer counts must be its totals; a record appended later
 * with a time in the window is not counted. Null totals (redacted) are not
 * compared; the count still is.
 *
 * Anchors are the last statement. `checkpoint-anchors.jsonl` holds COSE
 * Receipts from a Transparency Service for checkpoints `verax anchor`
 * registered. A receipt names no key, so it is checked only under a key the
 * reader supplies (`anchorPublicKeyPem`): each row must name a checkpoint that
 * verified, its leaf entry must be the one the route defines, and the receipt
 * must verify over the root its inclusion proof rebuilds. Without that key the
 * receipts are counted and said to be unchecked; that is not a failure.
 *
 * Control records are a further statement. An allow whose subject is
 * `verax.halt` opens a halt window; an allow whose subject is `verax.resume`
 * closes it. An allow whose subject is `verax.taint-clear` is the operator
 * clearing a session taint: it does not open or close a window, and it is
 * not `allow-while-halted`. Any other allow while a window is open is
 * `allow-while-halted <ref>` and `ok` is false. A deny
 * whose reason is `halted` and which sits outside every window is the
 * warning `halted-deny-without-halt-record <ref>` and does not change `ok`.
 * A ledger with no control record says so, and that sentence is not a violation.
 *
 * An approval is taken up once. The operator's allow of a held call says that
 * the proxy signs a `verax.approval` record before the call starts. A row
 * that says the tool ran without that record is `effect-without-take-up <ref>`,
 * and a second record for one allow is `approval-taken-up-twice <ref>`; either
 * makes `ok` false. An allow with neither record nor row was not used, and its
 * call never started: it is in `approvalsUnused` and is not a violation.
 *
 * And a fourth, which matters most and is the easiest to fudge: **which key**.
 * A ledger checked against the key sitting next to it is internally
 * consistent and nothing more — whatever could write the file could write
 * that key too (the downstream audit showed exactly this: a stdio child runs
 * as the same user and can read `keys/*.pem`). So the trust source is part of
 * the answer rather than a footnote, and `publicKeyPem` lets a reader pin a
 * copy they hold themselves.
 */
import { createHash, createPublicKey } from "node:crypto";
import { samePublicKey, thirdPartyReceiptCoversRow } from "./third-party.ts";
import { existsSync, lstatSync } from "node:fs";
import { join, resolve } from "node:path";

import {
  checkpointHash,
  findCheckpointChainBreak,
  findEquivocation,
  totalsFromDecisionRecords,
  verifyCheckpoint,
  verifyCheckpointUnderPin,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  canonical,
  decisionRecordHash,
  findDecisionRecordChainBreak,
  jsonDuplicateMemberName,
  verifyDecisionRecord,
} from "@cedulon/core";
import { decisionModelFrom } from "./model-record.ts";
import type { DecisionModel } from "./types.ts";
import type { SignedDecisionRecord } from "@cedulon/core";
import { coseDecodeRefusalHex, coseFromHex, decodeCoseSign1, verifyCoseSign1 } from "@cedulon/cose";
import { effectExtractShapeRefusal, verifyEffectExtract, type SignedEffectExtract } from "@cedulon/effect-extract";

import { anchorEntryHash, anchorsPath, readAnchorEntries, type AnchorRow } from "./anchors.ts";
import { withLedgerCut, type LedgerCut } from "./ledger-cut.ts";
import { ledgerLineVerdict } from "./ledger-lines.ts";
import { checkpointsPath, readCheckpointFile } from "./checkpoints.ts";
import { sha256Canonical } from "./hash.ts";
import { CLASSIC_PROFILE, fitsProfile, type SigningProfile } from "./signing-profile.ts";
import { isTakeUp } from "./take-up.ts";
import { readCheckpointStatement } from "./signed-statement.ts";
import { verifyCcfReceipt, verifyReceipt } from "./transparency-receipt.ts";
import {
  ledgerPiecePathProblem,
  listPieceFiles,
  readLedgerManifest,
  requireLedgerPiecePath,
  indexPath,
  manifestPath,
  parseIndexText,
  type PieceFiles,
} from "./ledger-manifest.ts";

export type VerifyTrust = {
  /** `pinned`: the caller supplied the key. `in-ledger`: read from the records. */
  source: "pinned" | "in-ledger" | "none";
  /** The key, or the first of `keys` when there are more. */
  publicKeyPem: string | null;
  note: string;
  /**
   * `witnessTrust` only, and only when more than one witness key was pinned
   * or taken from the rows: each key, in the order pinned or met, with the
   * same-org rows that verified under it. Keys taken from the rows show the
   * files are internally consistent, not that either key is trusted.
   */
  keys?: VerifyTrustKey[];
};

/** One witness key and the same-org rows it answered. */
export type VerifyTrustKey = {
  publicKeyPem: string;
  /** Same-org rows that verified under this key, `duplicate-effect` rows included. */
  rows: number;
  /** The ref of each of those rows, in ledger order; a `duplicate-effect` row repeats its call's ref. */
  refs: string[];
};

export type VerifyResult = {
  ok: boolean;
  directory: string;
  decisions: number;
  effects: number;
  signaturesValid: number;
  signaturesInvalid: number;
  /** Index of the first record whose `prevRecordHash` does not match, else null. */
  chainBreakAt: number | null;
  effectsBound: number;
  effectsOrphaned: number;
  /**
   * Refs of attested allows with no effect row that sit within the boundary
   * allowance of the newest record: `boundary-deferred`, a warning. An older
   * allow with no row is the problem `decision-without-effect <ref>`.
   */
  effectsDeferred: string[];
  /**
   * Refs of an operator's allows that no caller used: the held call never
   * started, and the chain would say if it had. Not a problem. Absent when
   * there is none.
   */
  approvalsUnused?: string[];
  trust: VerifyTrust;
  /** Which key answered for `self` effect rows. Same honesty rules as `trust`. */
  effectTrust: VerifyTrust;
  /** Which key answered for `same-org` effect rows. Agreement is not trust. */
  witnessTrust: VerifyTrust;
  /** Which key answered for checkpoint rows. Same honesty rules as `trust`. */
  checkpointTrust: VerifyTrust;
  /** What `index.jsonl` still names. Missing file is not a failure. */
  index: VerifyIndex;
  /**
   * Absent index: effect completeness was not checked, and that absence is
   * not itself a failure. Present index: every ref it marks was compared to
   * a bound effect row.
   */
  effectCompleteness: string;
  /** What the newest checkpoint covers, and the records after it. */
  tail: VerifyTail;
  /** Halt windows. A ledger with none says so; that sentence is not a violation. */
  control: VerifyControl;
  /** Inputs rows checked against each record's signed `inputsHash`. */
  inputs: VerifyInputs;
  /**
   * Model fields on inputs rows whose hash the record signed. Omitted when
   * none carry one, so a ledger from before the field still has the same result.
   */
  models?: ({ ref: string } & DecisionModel)[];
  /** Transparency Service receipts for checkpoints, when the ledger holds any. */
  anchors: VerifyAnchors;
  problems: string[];
  /**
   * Decision records whose signatures verified under the key used for this run.
   * Empty when none verified. Added for readers that must count only accepted
   * rows; does not change ok, problems, or any existing field.
   */
  attestedDecisions: SignedDecisionRecord[];
  /**
   * Checkpoint rows whose signatures verified under the key used for this run.
   * Empty when none verified. Same additive contract as attestedDecisions.
   */
  attestedCheckpoints: SignedCheckpoint[];
  /**
   * `conditional` exactly when `conditions` is not empty. A condition never
   * changes `ok`, `problems` or the exit code; only `requireUnconditional`
   * turns a conditional guarantee into a problem.
   */
  guarantee: "unconditional" | "conditional";
  /** What the verdict rests on that these files cannot show. */
  conditions: VerifyCondition[];
  /** One entry per key that answered for effect rows, by witness class. */
  extractRoots: VerifyExtractRoot[];
  /** Where a reader could learn which allows should have an effect row. */
  completeness: VerifyCompleteness;
};

export type VerifyCondition = {
  code: string;
  detail: string;
  refs?: string[];
  rule?: "core-window" | "verax-newest-record";
};

export type VerifyExtractRoot = {
  witnessClass: "self" | "same-org" | "third-party";
  /** Same meaning as `VerifyTrust.source`. */
  source: "pinned" | "in-ledger" | "none";
  /** SHA-256 of the key's SPKI DER, lowercase hex. */
  spkiSha256: string | null;
  /** Per-row receipts that verified under this key. */
  rows: number;
  /** Window extracts under this key. This verifier reads none, so it is 0. */
  windows: number;
  /** The decider key this extract key equals, compared as SPKI DER. */
  sharesDeciderKey: "record" | "checkpoint" | null;
  /** From the reader's independence statement; third-party roots only. */
  party: string | null;
  independent: boolean | null;
};

export type VerifyCompleteness = {
  /**
   * `single-row-only`: every effect row carries a one-row extract, and nothing
   * signed states which allows should have a row. `no-allows`: no attested
   * allow expects a row. Window extracts are not read, so they are not a source.
   */
  source: "single-row-only" | "no-allows";
  windows: number;
  coveredStartMs: number | null;
  coveredEndMs: number | null;
  /** The rule each attested allow was held to a row by. */
  rules: ("core-window" | "verax-newest-record")[];
};

/** One `--independence` file as the reader gave it. `text` is null when it could not be read. */
export type IndependenceStatementInput = { source: string; text: string | null };

export type VerifyAnchors = {
  line: string;
  /** Receipts in `checkpoint-anchors.jsonl`. */
  receipts: number;
  /** Receipts that verified under the reader's key. Zero when no key was given. */
  verified: number;
  checked: boolean;
};

export type VerifyInputs = {
  line: string;
  /** Records whose inputs row was found and hashes to their `inputsHash`. */
  matched: number;
  missing: number;
  mismatched: number;
};

export type VerifyIndex = {
  present: boolean;
  /** Index refs that are not decisions in the ledger. */
  missing: number;
  line: string;
};

export type VerifyTail = {
  line: string;
  /** Newest signed checkpoint, or null when the file has none. */
  checkpoint: {
    /**
     * The records up to and including the last one that a checkpoint names, by its place in the chain: each record
     * holds the hash of the one before it. Null when the ledger does not hold that record.
     */
    covers: number | null;
    /** The records it counted in its own window. */
    receiptCount: number | null;
    chainHeadHash: string | null;
    /** True when some decision's hash is the checkpoint head. Null when the checkpoint carries no head. */
    ledgerHoldsRecord: boolean | null;
  } | null;
};

/** Halt windows taken from control records. Warnings do not change `ok`. */
export type VerifyControl = {
  line: string;
  windows: number;
  warnings: string[];
};

export type VerifyOptions = {
  /** Verify decision records against this key instead of the one they carry. */
  publicKeyPem?: string;
  /** Verify `self` effect rows against this key instead of the one those rows carry. */
  effectPublicKeyPem?: string;
  /** Out-of-band pins only. Third-party resultHash is never attested by the extract. */
  thirdPartyPublicKeyPems?: string[];
  /**
   * Verify each `same-org` effect row against this key, or against one of
   * these keys, instead of a key those rows carry. A ledger written across
   * the witness's change to a separate extract key needs both: the old shared
   * key and the extract key.
   */
  witnessPublicKeyPem?: string | readonly string[];
  /** Verify every checkpoint row against this key instead of one key taken from the file. */
  checkpointPublicKeyPem?: string;
  /** The Transparency Service key that receipts in `checkpoint-anchors.jsonl` are checked under. */
  anchorPublicKeyPem?: string;
  /**
   * Every verified checkpoint whose window ended more than `anchorGraceMs`
   * before `nowMs` must have a receipt that verifies under
   * `anchorPublicKeyPem`; one without is `checkpoint-not-anchored <hash>`.
   * A receipt deleted from the directory is then named instead of passing.
   */
  requireAnchored?: boolean;
  /** Default `DEFAULT_ANCHOR_GRACE_MS`. */
  anchorGraceMs?: number;
  /** The clock `requireAnchored` reads. Default `Date.now()`. */
  nowMs?: number;
  /** How close to the newest record an allow with no effect row is deferred rather than named. */
  boundaryAllowanceMs?: number;
  /**
   * The reader's statements that a pinned third-party key belongs to an
   * independent party, each JSON `{ "publicKeyPem", "party", "independent" }`.
   * Only an accepted `thirdPartyPublicKeyPems` key can be named.
   */
  independenceStatements?: readonly IndependenceStatementInput[];
  /** A conditional guarantee adds the problem `guarantee-conditional: <codes>`. */
  requireUnconditional?: boolean;
  /**
   * The Decider this audit is of, compared with each extract's `deciderId`.
   * This is not the decision record's `decider`. Unset means the reader did
   * not state it (`unstated-audit-scope`).
   */
  deciderId?: string;
  /** The channel this audit is of, compared with each extract's `channelId`. */
  channelId?: string;
  /**
   * The half-open period under audit. A per-row extract is in scope when its
   * own window lies inside this one. Unset means the reader did not state it
   * (`unstated-audit-window`). Whether the rows cover the whole period is a
   * separate question, and single-row extracts do not answer it.
   */
  auditWindow?: { startMs: number; endMs: number };
  /**
   * The reader's statement that the checkpoints with `endMs` up to this bound
   * were written before the witness counted epochs, when each one said epoch 0.
   * A leading run of two or more linked epoch-0 checkpoints, all within the
   * bound, is then the condition `legacy-checkpoint-epochs` instead of
   * `checkpoint-epoch-equivocation: epoch 0`. `endMs` does not prove which
   * writer made a row; the reader vouches for it. A value that is not a safe
   * non-negative integer accepts nothing.
   */
  legacyEpochsUntilMs?: number;
  /** The moment to read, from `readLedgerAtOneMoment`. Without it `verifyLedger` finds one itself. */
  cut?: LedgerMoment;
};

/**
 * A symbolic link is a named problem and is not read. Missing files are not
 * this case. `lstatSync` does not follow the link.
 */
function symbolicLinkProblem(path: string): string | null {
  try {
    if (lstatSync(path).isSymbolicLink()) return `symbolic link: ${path}`;
  } catch {
    return null;
  }
  return null;
}

/**
 * A piece path that leaves the directory is a problem and is not opened.
 * A piece that is a symbolic link is named and is not opened. A decisions or
 * effects file the manifest names and the disk lacks is `missing piece`.
 * `existsSync` runs only after the path and link checks.
 */
function takePieceFile(dir: string, rel: string, problems: string[], read: boolean): string | null {
  const problem = ledgerPiecePathProblem(dir, rel);
  if (problem !== null) {
    problems.push(problem);
    return null;
  }
  const path = requireLedgerPiecePath(dir, rel);
  const link = symbolicLinkProblem(path);
  if (link !== null) {
    problems.push(link);
    return null;
  }
  if (!read) return null;
  // The writer creates the effects file for every piece, including a piece
  // that has no effects yet (an empty file). A name in the manifest with no
  // file on disk is not that empty piece.
  if (!existsSync(path)) {
    problems.push(`missing piece: ${rel}`);
    return null;
  }
  return path;
}

type LedgerFiles = { decisions: string[]; effects: string[]; inputs: string[] };

/** A ledger as it was at one moment. */
export type LedgerMoment = LedgerCut<{
  /** The whole path of the ledger this is a moment of. */
  directory: string;
  files: LedgerFiles;
  /** What was wrong with the list of the files. */
  problems: readonly string[];
  /** What `listPieceFiles` returned, or threw. */
  pieces(): PieceFiles[];
}>;

/**
 * Runs `read` on the ledger in `dir` as it was at one moment. What is said of
 * a ledger by more than one reader is said of the same one only when each of
 * them reads through the cut. `also` names files next to the ledger that are
 * read with it; they may be symbolic links, a file of the ledger may not.
 * `read` can run more than once, so it must not print. The cut does not
 * outlive it: a ledger verified with one that is over is not verified.
 */
export function readLedgerAtOneMoment<R>(
  dir: string,
  read: (cut: LedgerMoment) => Promise<R>,
  also: readonly string[] = [],
): Promise<R> {
  return withLedgerCut(() => {
    const problems: string[] = [];
    const files = ledgerFiles(dir, problems);
    let pieces: PieceFiles[] = [];
    let refused: unknown = null;
    try {
      pieces = listPieceFiles(dir);
    } catch (err) {
      refused = err;
    }
    return {
      listed: {
        directory: resolve(dir),
        files,
        problems,
        pieces: () => {
          if (refused !== null) throw refused;
          return pieces;
        },
      },
      key: [files, problems, pieces, String(refused)],
      paths: [
        // Oldest piece first: only the newest is still written to.
        ...new Set([
          ...pieces.flatMap((piece) => [piece.effects, piece.decisions, piece.inputs]),
          ...files.effects,
          ...files.decisions,
          ...files.inputs,
          ...also,
          anchorsPath(dir),
          checkpointsPath(dir),
          indexPath(dir),
        ]),
      ],
      follow: also,
    };
  }, read);
}

/**
 * Decision, effect and inputs files this directory holds, oldest piece first.
 * An inputs file the disk lacks is not named here: a record that needed a row
 * from it is named when inputs are checked.
 */
function ledgerFiles(dir: string, problems: string[]): LedgerFiles {
  const manifestFile = manifestPath(dir);
  const manifestLink = symbolicLinkProblem(manifestFile);
  if (manifestLink !== null) {
    problems.push(manifestLink);
    return { decisions: [], effects: [], inputs: [] };
  }
  if (existsSync(manifestFile)) {
    try {
      const manifest = readLedgerManifest(dir);
      if (manifest && Array.isArray(manifest.pieces) && manifest.pieces.length > 0) {
        return pieceFiles(dir, manifest.pieces, problems);
      }
    } catch (err) {
      problems.push(err instanceof Error ? err.message : "ledger-manifest-unreadable");
      return { decisions: [], effects: [], inputs: [] };
    }
  }
  return legacyFiles(dir);
}

function legacyFiles(dir: string): LedgerFiles {
  const decisionsPath = join(dir, "decisions.jsonl");
  const effectsPath = join(dir, "effects.jsonl");
  const inputsPath = join(dir, "inputs.jsonl");
  return {
    decisions: existsSync(decisionsPath) ? [decisionsPath] : [],
    effects: existsSync(effectsPath) ? [effectsPath] : [],
    inputs: existsSync(inputsPath) ? [inputsPath] : [],
  };
}

function pieceFiles(
  dir: string,
  pieces: { decisions: string; effects: string; inputs: string }[],
  problems: string[],
): LedgerFiles {
  const decisions: string[] = [];
  const effects: string[] = [];
  const inputs: string[] = [];
  for (const p of pieces) {
    const decision = takePieceFile(dir, p.decisions, problems, true);
    if (decision) decisions.push(decision);
    const effect = takePieceFile(dir, p.effects, problems, true);
    if (effect) effects.push(effect);
    const before = problems.length;
    takePieceFile(dir, p.inputs, problems, false);
    if (problems.length === before) {
      const path = requireLedgerPiecePath(dir, p.inputs);
      if (existsSync(path)) inputs.push(path);
    }
  }
  return { decisions, effects, inputs };
}

/**
 * Parses JSONL, reporting the line a bad row sits on rather than throwing.
 * A repeated member name is refused before parse (`json-duplicate-key`):
 * `JSON.parse` would keep the last value and drop the evidence.
 */
function readJsonlEntries(cut: LedgerMoment, path: string, problems: string[]): { line: number; value: unknown }[] {
  const out: { line: number; value: unknown }[] = [];
  if (cut.link(path)) {
    problems.push(`symbolic link: ${path}`);
    return out;
  }
  let text: string;
  try {
    text = cut.text(path);
  } catch {
    problems.push(`unreadable file: ${path}`);
    return out;
  }
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim();
    if (line === "") continue;
    if (jsonDuplicateMemberName(line) !== null) {
      problems.push(`json-duplicate-key: ${path} line ${i + 1}`);
      continue;
    }
    try {
      out.push({ line: i + 1, value: JSON.parse(line) });
    } catch {
      problems.push(`unreadable row: ${path}:${i + 1} is not JSON`);
    }
  }
  return out;
}

function readJsonl(cut: LedgerMoment, path: string, problems: string[]): unknown[] {
  return readJsonlEntries(cut, path, problems).map((entry) => entry.value);
}

type EffectOnDisk = {
  row?: { ref?: unknown; effectHash?: unknown; effectClass?: unknown };
  witnessClass?: unknown;
  resultHash?: unknown;
  attestation?: { coseHex?: unknown };
  receipt?: SignedEffectExtract;
  receivingSession?: { jti?: unknown; sessionId?: unknown };
};

function isPublicKeyPem(pem: unknown): pem is string {
  return typeof pem === "string" && pem.includes("BEGIN PUBLIC KEY");
}

/**
 * RFC 9864 assigns alg -19 to Ed25519 only. A key that parses as something
 * else is refused here. The same check belongs in `verifyCoseSign1`; this
 * package does not patch that dependency.
 * A PEM that does not parse is left to the verifier, which already fails it.
 */
/** Key type `verifyLedger` accepts when it checks a signature key. */
export function ledgerVerifyAcceptsKeyType(type: string | undefined | null): boolean {
  return type === "ed25519";
}

function ed25519Refusal(pem: string | null | undefined): string | null {
  if (typeof pem !== "string" || pem.trim() === "") return null;
  try {
    const key = createPublicKey(pem);
    if (ledgerVerifyAcceptsKeyType(key.asymmetricKeyType)) return null;
    return "public key is not ed25519";
  } catch {
    return null;
  }
}

function noteEd25519(pem: string | null | undefined, problems: string[]): void {
  const refusal = ed25519Refusal(pem);
  if (refusal) problems.push(refusal);
}

/**
 * The writer signs `{ ref, effectHash, witnessClass, resultHash }` as COSE
 * Sign1 and a one-row extract. When the row carries `receivingSession`, the
 * payload also has `session` and `sessionId`. A row with either signature
 * missing is not bound. Both must verify under the key the caller settled
 * on for this row's witness class — never a key this row brought by itself.
 */
function effectSignatureCoversRow(effect: EffectOnDisk, effectKey: string | null): boolean {
  const coseHex = effect.attestation?.coseHex;
  const hasAtt = typeof coseHex === "string" && coseHex !== "";
  const hasReceipt = effect.receipt !== undefined;
  if (!hasAtt || !hasReceipt || !effect.receipt || !isPublicKeyPem(effectKey)) return false;
  if (ed25519Refusal(effectKey)) return false;
  const ref = effect.row?.ref;
  const effectHash = effect.row?.effectHash;
  const witnessClass = effect.witnessClass;
  if (typeof ref !== "string" || typeof effectHash !== "string" || typeof witnessClass !== "string") {
    return false;
  }
  const receiving = effect.receivingSession;
  const sessionBound =
    receiving &&
    typeof receiving.jti === "string" &&
    receiving.jti !== "" &&
    typeof receiving.sessionId === "string" &&
    receiving.sessionId !== ""
      ? { session: receiving.jti, sessionId: receiving.sessionId }
      : null;
  const expected = canonical({
    ref,
    effectHash,
    witnessClass,
    resultHash: typeof effect.resultHash === "string" ? effect.resultHash : null,
    ...(sessionBound ?? {}),
  });
  let decodedPayload: unknown;
  try {
    const decoded = decodeCoseSign1(coseFromHex(coseHex));
    decodedPayload = JSON.parse(Buffer.from(decoded.payload).toString("utf8"));
  } catch {
    return false;
  }
  try {
    if (canonical(decodedPayload) !== expected) return false;
  } catch {
    return false;
  }
  try {
    if (!verifyCoseSign1(coseFromHex(coseHex), effectKey, "application/json")) return false;
  } catch {
    return false;
  }
  try {
    if (!verifyEffectExtract(effect.receipt, effectKey)) return false;
  } catch {
    return false;
  }
  let signedRow: unknown;
  try {
    signedRow = effect.receipt.body.effects[0];
  } catch {
    return false;
  }
  if (signedRow == null || !effect.row) return false;
  try {
    if (canonical(signedRow) !== canonical(effect.row)) return false;
  } catch {
    return false;
  }
  return true;
}

/**
 * Unknown members and a row outside the extract's own window are already
 * refused by the shape check. Name those two; every other failure keeps the
 * sentence it had.
 */
function namedShapeProblem(effect: EffectOnDisk, ref: string | null): string | null {
  if (!effect.receipt) return null;
  const shape = effectExtractShapeRefusal(effect.receipt.body);
  if (shape === "effect-outside-window" || (shape !== null && shape.startsWith("unknown-effect-field-"))) {
    return `${shape}: ref ${ref ?? "(missing)"}`;
  }
  return null;
}

function effectProblem(effect: EffectOnDisk, ref: string | null): string {
  const named = namedShapeProblem(effect, ref);
  if (named) return named;
  const signedClass = effect.receipt?.body?.effects?.[0]?.effectClass;
  const diskClass = effect.row?.effectClass;
  if (typeof signedClass === "string" && signedClass !== diskClass) {
    return `effect class is not the signed class: ref ${ref ?? "(missing)"}`;
  }
  return `effect attestation does not cover the row: ref ${ref ?? "(missing)"}`;
}

function firstReceiptKey(rows: readonly EffectOnDisk[], sameOrg: boolean): string | null {
  for (const row of rows) {
    if (row.witnessClass !== (sameOrg ? "same-org" : "self")) continue;
    const pem = row.receipt?.publicKeyPem;
    if (isPublicKeyPem(pem)) return pem;
  }
  return null;
}

const AGREE =
  "this shows the files are internally consistent, not that the key was ever trusted. Pin a key you hold to check that.";

/** The reader's witness pins, trimmed, empty ones dropped, each key once. */
function witnessPinsOf(pinned: string | readonly string[] | undefined): string[] {
  const list: readonly unknown[] = typeof pinned === "string" ? [pinned] : (pinned ?? []);
  const keys: string[] = [];
  for (const raw of list) {
    const key = typeof raw === "string" ? raw.trim() : "";
    if (key === "" || keys.some((known) => known === key || samePublicKey(known, key))) continue;
    keys.push(key);
  }
  return keys;
}

type WitnessKeysTaken = {
  keys: string[];
  /** Where the second key's rows begin: effect row number in ledger order, from 1. */
  switchAt: { row: number; ref: string | null } | null;
  /** Why a second key the rows carry was not taken, or null. */
  notTaken: string | null;
  /** How many distinct keys the same-org rows carry. */
  carried: number;
};

const NOTHING_TAKEN: WitnessKeysTaken = { keys: [], switchAt: null, notTaken: null, carried: 0 };

/**
 * With no `witnessPublicKeyPem`, the key a same-org row is checked under is
 * taken from the same-org rows. A ledger written across the witness's change
 * to a separate extract key holds rows under the old key, which also signed
 * its checkpoints, and then rows under the extract key. Two keys are taken,
 * the first and the second the rows carry, only when all of these hold:
 *
 * - every row under the first key comes before every row under the second
 *   (one switch, in ledger order);
 * - the first key is the key of a checkpoint that verified;
 * - the second key is none of the record, effect and checkpoint keys these
 *   files and the pins name.
 *
 * Otherwise only the first is taken, as before, and a row under another key
 * does not verify. A one-switch order alone is not evidence of the change:
 * nothing the witness says about itself, and no unsigned marker on a row, is
 * read as one. Either way the keys came from these files: agreement is not
 * trust.
 */
function witnessKeysTaken(
  rows: readonly EffectOnDisk[],
  known: {
    checkpointVerified: string | null;
    record: readonly (string | null | undefined)[];
    effect: readonly (string | null | undefined)[];
    checkpoint: readonly (string | null | undefined)[];
  },
): WitnessKeysTaken {
  const distinct: { key: string; first: number; last: number; ref: string | null }[] = [];
  rows.forEach((row, index) => {
    if (row.witnessClass !== "same-org") return;
    const pem = row.receipt?.publicKeyPem;
    if (!isPublicKeyPem(pem)) return;
    const seen = distinct.find((d) => d.key === pem || samePublicKey(d.key, pem));
    if (seen) {
      seen.last = index;
      return;
    }
    distinct.push({ key: pem, first: index, last: index, ref: typeof row.row?.ref === "string" ? row.row.ref : null });
  });
  const [first, second] = distinct;
  if (first === undefined) return NOTHING_TAKEN;
  const one = (notTaken: string | null): WitnessKeysTaken => ({
    keys: [first.key],
    switchAt: null,
    notTaken,
    carried: distinct.length,
  });
  if (second === undefined) return one(null);
  if (distinct.length > 2) return one(`the same-org rows carry ${distinct.length} keys`);
  if (first.last > second.first) return one("the rows switch between the two keys more than once");
  if (known.checkpointVerified === null) {
    return one("no checkpoint verified, so the first key is not shown to be the checkpoint key");
  }
  if (!samePublicKey(first.key, known.checkpointVerified)) {
    return one("the first key is not the key of a checkpoint that verified");
  }
  const roles = [
    ["record", known.record],
    ["effect", known.effect],
    ["checkpoint", known.checkpoint],
  ] as const;
  for (const [role, keys] of roles) {
    if (keys.some((key) => samePublicKey(second.key, key))) return one(`the second key is also the ${role} key`);
  }
  return {
    keys: [first.key, second.key],
    switchAt: { row: second.first + 1, ref: second.ref },
    notTaken: null,
    carried: 2,
  };
}

function witnessTrustOf(
  pinned: readonly string[],
  taken: WitnessKeysTaken,
  sameOrgCount: number,
  answered: readonly AnsweredRow[],
): VerifyTrust {
  if (sameOrgCount === 0) {
    return {
      source: "none",
      publicKeyPem: null,
      note: "no same-org effects, so no witness key was used",
    };
  }
  const used = pinned.length > 0 ? pinned : taken.keys;
  const listed: Pick<VerifyTrust, "keys"> =
    used.length > 1
      ? {
          keys: used.map((key) => {
            const refs = answered
              .filter((row) => row.witnessClass === "same-org" && row.keyPem === key)
              .map((row) => row.ref ?? "(missing)");
            return { publicKeyPem: key, rows: refs.length, refs };
          }),
        }
      : {};
  if (pinned.length === 1) {
    return {
      source: "pinned",
      publicKeyPem: pinned[0]!,
      note: "verified against a key the reader supplied, not one taken from these files",
    };
  }
  if (pinned.length > 1) {
    const verifiedSame = answered.filter((row) => row.witnessClass === "same-org").length;
    const covered =
      verifiedSame >= sameOrgCount
        ? "each same-org row verified under one of them"
        : `${verifiedSame} of ${sameOrgCount} same-org row(s) verified under one of them`;
    return {
      source: "pinned",
      publicKeyPem: pinned[0]!,
      note: `verified against ${pinned.length} keys the reader supplied, not ones taken from these files; ${covered}`,
      ...listed,
    };
  }
  const [first, second] = taken.keys;
  if (first !== undefined && second !== undefined && taken.switchAt !== null) {
    const at = taken.switchAt;
    return {
      source: "in-ledger",
      publicKeyPem: first,
      note:
        `two keys taken from the rows, switching at row ${at.row}; the first is the checkpoint key; ` +
        `agreement is not trust. Row ${at.row} counts the effect rows in ledger order from 1 ` +
        `(ref ${at.ref ?? "(missing)"}). This shows the files are internally consistent, not that either ` +
        "key was ever trusted. Pin both keys with --witness-key to check that.",
      ...listed,
    };
  }
  if (first !== undefined) {
    const pinThem = taken.carried > 2 ? "pin each witness key" : "pin both keys";
    return {
      source: "in-ledger",
      publicKeyPem: first,
      note:
        taken.notTaken === null
          ? `verified against the key carried in the same-org effects themselves: ${AGREE}`
          : "verified against the key carried in the first same-org row; the other key the same-org rows carry " +
            `was not taken (${taken.notTaken}), so their rows under it do not verify: ${pinThem} with --witness-key ` +
            `to check them. ${AGREE}`,
    };
  }
  return {
    source: "none",
    publicKeyPem: null,
    note: "no witness key was found in these files",
  };
}

export function firstCheckpointKey(rows: readonly SignedCheckpoint[]): string | null {
  for (const row of rows) {
    if (isPublicKeyPem(row.publicKeyPem)) return row.publicKeyPem;
  }
  return null;
}

function checkpointTrustOf(pinned: string, taken: string | null, checkpointCount: number): VerifyTrust {
  if (checkpointCount === 0) {
    return {
      source: "none",
      publicKeyPem: null,
      note: "no checkpoints, so no checkpoint key was used",
    };
  }
  if (pinned !== "") {
    return {
      source: "pinned",
      publicKeyPem: pinned,
      note: "verified against a key the reader supplied, not one taken from these files",
    };
  }
  if (taken) {
    return {
      source: "in-ledger",
      publicKeyPem: taken,
      note:
        "verified against the key carried in the checkpoints themselves: this shows the files are " +
        "internally consistent, not that the key was ever trusted. Pin a key you hold to check that.",
    };
  }
  return {
    source: "none",
    publicKeyPem: null,
    note: "no checkpoint key was found in these files",
  };
}

/** One key for every row. A pin ignores the key a row carries. */
function checkpointRowVerifies(row: SignedCheckpoint, key: string | null): boolean {
  try {
    if (key && ed25519Refusal(key)) return false;
    if (key) return verifyCheckpointUnderPin(row, key) && verifyCheckpoint(row, key);
    return verifyCheckpoint(row);
  } catch {
    return false;
  }
}

function effectTrustOf(pinned: string, taken: string | null, effectCount: number): VerifyTrust {
  if (effectCount === 0) {
    return {
      source: "none",
      publicKeyPem: null,
      note: "no effects, so no effect key was used",
    };
  }
  if (pinned !== "") {
    return {
      source: "pinned",
      publicKeyPem: pinned,
      note: "verified against a key the reader supplied, not one taken from these files",
    };
  }
  if (taken) {
    return {
      source: "in-ledger",
      publicKeyPem: taken,
      note:
        `verified against the key carried in the self effects themselves: ${AGREE}`,
    };
  }
  return {
    source: "none",
    publicKeyPem: null,
    note: "no effect key was found in these files",
  };
}

const INDEX_NONE = "index: none (cannot check for removed records)";
const EFFECT_COMPLETENESS_UNCHECKED = "effect completeness was not checked";
const EFFECT_COMPLETENESS_CHECKED = "effect completeness checked";
const TAIL_NONE =
  "tail: no checkpoint; removing the newest records with their effects is not detectable from these files";
const CONTROL_NONE: VerifyControl = {
  line: "control: no control records",
  windows: 0,
  warnings: [],
};
const CONTROL_UNCHECKED: VerifyControl = {
  line: "control: not checked",
  windows: 0,
  warnings: [],
};

/**
 * A torn last line is the crash the writer already documents: earlier lines
 * parsed, so that tail is skipped. Any other line that is not JSON, and a
 * file whose every line fails to parse, is a problem.
 */
function indexLineProblems(text: string, indexFile: string, leftOut: ReadonlySet<number>): string[] {
  const lines = text.split("\n");
  const filled: { n: number; line: string }[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] !== "") filled.push({ n: i + 1, line: lines[i]! });
  }
  const problems: string[] = [];
  let parsedOk = 0;
  for (let i = 0; i < filled.length; i += 1) {
    const last = i === filled.length - 1;
    if (leftOut.has(filled[i]!.n)) {
      problems.push(`json-duplicate-key: ${indexFile} line ${filled[i]!.n}`);
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(filled[i]!.line);
    } catch {
      if (!last || parsedOk === 0) problems.push(`index line ${filled[i]!.n} is not JSON`);
      continue;
    }
    parsedOk += 1;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      problems.push(`index line ${filled[i]!.n} is not a JSON object`);
    }
  }
  return problems;
}

/**
 * `text` with each line that has a repeated member name emptied, so line
 * numbers stay where they were, and the numbers of those lines.
 */
function withoutLeftOutLines(text: string): { text: string; leftOut: Set<number> } {
  const lines = text.split("\n");
  const leftOut = new Set<number>();
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] !== "" && ledgerLineVerdict(lines[i]!) === "leave-out") {
      leftOut.add(i + 1);
      lines[i] = "";
    }
  }
  return { text: leftOut.size === 0 ? text : lines.join("\n"), leftOut };
}

function effectRefsInIndex(text: string): Set<string> {
  const refs = new Set<string>();
  for (const line of parseIndexText(text)) {
    if (line.hasEffect || line.kind === "effect") refs.add(line.ref);
  }
  return refs;
}

/**
 * `null` means the index is not there or could not be read, so effect
 * completeness was not checked. An empty set means it was checked and it
 * marks no effect.
 */
function indexStatement(
  dir: string,
  cut: LedgerMoment,
  decisionRefs: ReadonlySet<string>,
): { index: VerifyIndex; problems: string[]; effectRefs: Set<string> | null } {
  const indexFile = indexPath(dir);
  if (cut.link(indexFile)) {
    const indexLink = `symbolic link: ${indexFile}`;
    return { index: { present: true, missing: 0, line: indexLink }, problems: [indexLink], effectRefs: null };
  }
  if (!cut.exists(indexFile)) {
    return { index: { present: false, missing: 0, line: INDEX_NONE }, problems: [], effectRefs: null };
  }
  let text = "";
  try {
    text = cut.text(indexFile);
  } catch {
    const line = "index could not be read";
    return { index: { present: true, missing: 0, line }, problems: [line], effectRefs: null };
  }
  // A line with a repeated member name is named as verify names one in the
  // other ledger files, and every read of the index below goes without it.
  const checked = withoutLeftOutLines(text);
  const parseProblems = indexLineProblems(text, indexFile, checked.leftOut);
  const lines = parseIndexText(checked.text);
  const named = new Set<string>();
  for (const line of lines) named.add(line.ref);
  const effectRefs = effectRefsInIndex(checked.text);
  let missing = 0;
  for (const ref of named) {
    if (!decisionRefs.has(ref)) missing += 1;
  }
  if (missing > 0) {
    const line = `index names ${missing} record(s) the ledger no longer holds`;
    return { index: { present: true, missing, line }, problems: [...parseProblems, line], effectRefs };
  }
  return {
    index: { present: true, missing: 0, line: `index: ${named.size} ref(s), each still a decision` },
    problems: parseProblems,
    effectRefs,
  };
}

function noteEffectCompleteness(
  effectRefs: Set<string> | null,
  bound: ReadonlySet<string>,
  problems: string[],
): string {
  if (effectRefs === null) return EFFECT_COMPLETENESS_UNCHECKED;
  for (const ref of effectRefs) {
    if (!bound.has(ref)) {
      problems.push(`index says ref ${ref} has an effect but no bound effect row`);
    }
  }
  return EFFECT_COMPLETENESS_CHECKED;
}

/** A row that verified, the key it verified under, and its ref. */
type AnsweredRow = { witnessClass: VerifyExtractRoot["witnessClass"]; keyPem: string; ref: string | null };

type IndependenceStatement = { party: string; independent: boolean };

/** Lowercase hex SHA-256 of the key's SPKI DER, or null for a key that does not parse. */
function spkiSha256(pem: string): string | null {
  try {
    return createHash("sha256").update(createPublicKey(pem).export({ type: "spki", format: "der" })).digest("hex");
  } catch {
    return null;
  }
}

/** Keys the checkpoint rows carry. A checkpoint file that is a symbolic link is not read. */
function checkpointKeysCarried(dir: string, cut: LedgerMoment): string[] {
  if (cut.link(checkpointsPath(dir))) return [];
  return readCheckpointFile(dir, { cut }).rows.map((row) => row.publicKeyPem).filter(isPublicKeyPem);
}

/**
 * Reads the reader's independence statements, keyed by the SPKI SHA-256 of
 * the key each names. A file that is not JSON, has a member of the wrong type
 * or names a key that does not parse is `independence-statement-unreadable`.
 * A key that is not an accepted third-party pin, which takes in every record,
 * effect, witness and checkpoint key, is
 * `independence-statement-key-not-third-party`. Neither is kept.
 */
function independenceStatementsOf(
  inputs: readonly IndependenceStatementInput[],
  thirdPartyKeys: readonly string[],
  problems: string[],
): Map<string, IndependenceStatement[]> {
  const byKey = new Map<string, IndependenceStatement[]>();
  for (const input of inputs) {
    let doc: unknown;
    try {
      doc = input.text === null ? undefined : JSON.parse(input.text);
    } catch {
      doc = undefined;
    }
    const fields = doc !== null && typeof doc === "object" && !Array.isArray(doc) ? (doc as Record<string, unknown>) : null;
    const pem = fields?.publicKeyPem;
    const hash = typeof pem === "string" ? spkiSha256(pem) : null;
    if (
      fields === null ||
      typeof pem !== "string" ||
      typeof fields.party !== "string" ||
      typeof fields.independent !== "boolean" ||
      hash === null
    ) {
      problems.push(`independence-statement-unreadable: ${input.source}`);
      continue;
    }
    if (!thirdPartyKeys.some((key) => samePublicKey(key, pem))) {
      problems.push(`independence-statement-key-not-third-party: ${hash}`);
      continue;
    }
    const list = byKey.get(hash) ?? [];
    list.push({ party: fields.party, independent: fields.independent });
    byKey.set(hash, list);
  }
  return byKey;
}

const ROOT_CONDITION_ORDER = [
  "extract-root-is-decider",
  "extract-root-same-operator",
  "extract-root-shares-decider-key",
  "extract-independence-unstated",
  "unauthenticated-extract",
] as const;

/**
 * Decision profile -04 MUST-DP-9: name each key that answered for an effect
 * row, compare it with the decider's record and checkpoint keys, and say what
 * the guarantee then rests on. A `self` root is the decider's own effect key,
 * a `same-org` root a witness under the same operator. A third-party root
 * counts as independent only when the reader's statements for that key agree,
 * say `independent: true` and name a party; `independent: false`, an empty
 * party, or two statements that disagree leave
 * `extract-independence-unstated` in place. A key taken from these files is
 * `unauthenticated-extract`. Each of these is a condition, never a problem.
 */
function extractRootConditions(
  answered: readonly AnsweredRow[],
  keys: {
    record: readonly (string | null | undefined)[];
    checkpoint: readonly (string | null | undefined)[];
    effectPinned: boolean;
    witnessPinned: boolean;
  },
  statements: ReadonlyMap<string, readonly IndependenceStatement[]>,
): { extractRoots: VerifyExtractRoot[]; conditions: VerifyCondition[] } {
  const recordKeys = [...new Set(keys.record.filter(isPublicKeyPem))];
  const checkpointKeys = [...new Set(keys.checkpoint.filter(isPublicKeyPem))];
  const roots = new Map<string, VerifyExtractRoot>();
  // Rows under one key carry the same PEM text, so each text is parsed once.
  const hashByPem = new Map<string, string | null>();
  for (const row of answered) {
    if (!hashByPem.has(row.keyPem)) hashByPem.set(row.keyPem, spkiSha256(row.keyPem));
    const hash = hashByPem.get(row.keyPem) ?? null;
    const id = `${row.witnessClass}\0${hash ?? row.keyPem}`;
    const known = roots.get(id);
    if (known) {
      known.rows += 1;
      continue;
    }
    const pinned =
      row.witnessClass === "third-party" ||
      (row.witnessClass === "self" ? keys.effectPinned : keys.witnessPinned);
    roots.set(id, {
      witnessClass: row.witnessClass,
      source: pinned ? "pinned" : "in-ledger",
      spkiSha256: hash,
      rows: 1,
      windows: 0,
      sharesDeciderKey: recordKeys.some((key) => samePublicKey(row.keyPem, key))
        ? "record"
        : checkpointKeys.some((key) => samePublicKey(row.keyPem, key))
          ? "checkpoint"
          : null,
      party: null,
      independent: null,
    });
  }
  const found: Record<(typeof ROOT_CONDITION_ORDER)[number], VerifyCondition[]> = {
    "extract-root-is-decider": [],
    "extract-root-same-operator": [],
    "extract-root-shares-decider-key": [],
    "extract-independence-unstated": [],
    "unauthenticated-extract": [],
  };
  for (const root of roots.values()) {
    const named = `${root.witnessClass} extract key (SPKI SHA-256 ${root.spkiSha256 ?? "unknown"})`;
    if (root.witnessClass === "self") {
      found["extract-root-is-decider"].push({
        code: "extract-root-is-decider",
        detail: `${root.rows} row(s) signed under the body's own effect key, the ${named}`,
      });
    }
    if (root.witnessClass === "same-org") {
      found["extract-root-same-operator"].push({
        code: "extract-root-same-operator",
        detail: `${root.rows} row(s) signed by a witness under the same operator, the ${named}`,
      });
    }
    if (root.sharesDeciderKey !== null) {
      found["extract-root-shares-decider-key"].push({
        code: "extract-root-shares-decider-key",
        detail: `the ${named} is also the ${root.sharesDeciderKey} key`,
      });
    }
    if (root.witnessClass === "third-party") {
      const said = root.spkiSha256 === null ? [] : (statements.get(root.spkiSha256) ?? []);
      const first = said[0];
      const agree =
        first !== undefined && said.every((s) => s.party === first.party && s.independent === first.independent);
      if (agree) {
        root.party = first.party;
        root.independent = first.independent;
      }
      const unstated =
        first === undefined
          ? "no independence statement names it"
          : !agree
            ? "the independence statements for it disagree"
            : first.independent !== true
              ? "its independence statement does not say independent: true"
              : first.party.trim() === ""
                ? "its independence statement names no party"
                : null;
      if (unstated !== null) {
        found["extract-independence-unstated"].push({
          code: "extract-independence-unstated",
          detail: `the ${named}: ${unstated}`,
        });
      }
    }
    if (root.source === "in-ledger") {
      found["unauthenticated-extract"].push({
        code: "unauthenticated-extract",
        detail: `the ${named} was taken from these files, not pinned by the reader`,
      });
    }
  }
  return {
    extractRoots: [...roots.values()],
    conditions: ROOT_CONDITION_ORDER.flatMap((code) => found[code]),
  };
}

const NO_ALLOWS: VerifyCompleteness = {
  source: "no-allows",
  windows: 0,
  coveredStartMs: null,
  coveredEndMs: null,
  rules: [],
};

/**
 * Decision profile -04 MUST-DP-12. Each row's extract covers that row alone,
 * so nothing signed states which allows should have a row: Verax holds each
 * attested allow to one by its own rule, the newest-record allowance, and
 * `index.jsonl` is unsigned. That is `single-row-extracts-only`, raised only
 * when an attested allow expects a row.
 */
function completenessOf(allowExpectsRow: boolean): {
  completeness: VerifyCompleteness;
  conditions: VerifyCondition[];
} {
  if (!allowExpectsRow) return { completeness: { ...NO_ALLOWS, rules: [] }, conditions: [] };
  return {
    completeness: { ...NO_ALLOWS, source: "single-row-only", rules: ["verax-newest-record"] },
    conditions: [
      {
        code: "single-row-extracts-only",
        detail: "every effect row carries a one-row extract; nothing signed states which allows should have a row",
      },
    ],
  };
}

/** The core's default clock-skew allowance, which decision profile 6.1 applies unchanged. */
export const DEFAULT_BOUNDARY_ALLOWANCE_MS = 300_000;

/**
 * Every attested allow expects an effect row under its ref (decision profile
 * 6.1). This reads the signed records and the rows, never `index.jsonl`,
 * which is unsigned. A ref with a primary row, bound or not, is not this
 * finding: a row that fails to bind is already named for what is wrong with
 * it. The writer appends the row after the call returns, so an allow within
 * the allowance of the newest attested record may still be in flight; that
 * one is `boundary-deferred` and does not change `ok`. An older allow with no
 * row is `decision-without-effect`.
 *
 * An operator's allow of a held call lets it start later, when its caller
 * comes back. The allow says when that is recorded (`approver.takeUp`), and
 * then its row is expected from the time of the `verax.approval` record on.
 * While there is none the call has not started: the ref is in `unused`, for as
 * long as it takes. An older allow does not say so and is held to its own time.
 */
function allowsWithoutEffect(
  attested: readonly SignedDecisionRecord[],
  rowRefs: ReadonlySet<string>,
  allowanceMs: number,
  resultRefs: ReadonlySet<string>,
  takeUps: TakeUps,
): { findings: string[]; deferred: string[]; unused: string[] } {
  let newest = -Infinity;
  for (const r of attested) {
    if (typeof r.claims.timestampMs === "number" && r.claims.timestampMs > newest) newest = r.claims.timestampMs;
  }
  const findings: string[] = [];
  const deferred: string[] = [];
  const unused: string[] = [];
  const seen = new Set<string>();
  for (const r of attested) {
    const ref = r.claims.ref;
    if (r.claims.decision !== "allow" || typeof ref !== "string" || seen.has(ref)) continue;
    seen.add(ref);
    if (resultRefs.has(ref)) continue;
    if (rowRefs.has(ref)) continue;
    if (takeUps.expected.has(ref) && !takeUps.at.has(ref)) {
      unused.push(ref);
      continue;
    }
    const t = takeUps.at.get(ref) ?? r.claims.timestampMs;
    if (typeof t === "number" && newest - t <= allowanceMs) deferred.push(ref);
    else findings.push(ref);
  }
  return { findings, deferred, unused };
}

/** `expected`: the allows that say their take-up is recorded. `at`: when the approval of an allow was taken up. */
type TakeUps = { expected: ReadonlySet<string>; at: ReadonlyMap<string, number> };

/**
 * A record of a take-up is found by the digest it signs, so an inputs row that
 * is gone cannot make a used approval look unused. One approval lets one call
 * start: a second record of it is a problem.
 */
function takeUpsOf(
  attested: readonly SignedDecisionRecord[],
  inputsByRef: ReadonlyMap<string, Record<string, unknown>>,
  problems: string[],
): TakeUps {
  const signedAt = new Map<string, number[]>();
  for (const { claims } of attested) {
    if (isTakeUp(claims)) signedAt.set(claims.requestHash, [...(signedAt.get(claims.requestHash) ?? []), claims.timestampMs]);
  }
  const expected = new Set<string>();
  const at = new Map<string, number>();
  for (const { claims } of attested) {
    if (claims.decision !== "allow" || typeof claims.ref !== "string") continue;
    const approver = inputsByRef.get(claims.ref)?.approver as { resolves?: unknown; takeUp?: unknown } | undefined;
    if (typeof approver?.resolves !== "string") continue;
    if (approver.takeUp === "recorded") expected.add(claims.ref);
    const [first, second] = signedAt.get(sha256Canonical({ allow: claims.ref, hold: approver.resolves })) ?? [];
    if (first !== undefined) at.set(claims.ref, first);
    if (second !== undefined) problems.push(`approval-taken-up-twice ${claims.ref}`);
  }
  return { expected, at };
}

export type ResultRecordMeta = {
  resultOf: string;
  resultClasses: unknown;
};

/**
 * The same checks verifyLedger applies to a result record. `profile` is the
 * record's signing profile, from its regime: `returnedHash` has that
 * profile's width, as the writer computed it with the call's snapshot.
 */
export function resultRecordIsMismatch(
  rec: SignedDecisionRecord,
  meta: ResultRecordMeta,
  resultHashByRef: ReadonlyMap<string, string>,
  effectClassByRef: ReadonlyMap<string, string>,
  namedCount: number,
  profile: SigningProfile,
): boolean {
  const expected = resultHashByRef.get(meta.resultOf);
  const decision = rec.claims.decision;
  const effectOk =
    decision === "allow"
      ? rec.claims.effectHash === rec.claims.requestHash
      : decision === "deny"
        ? rec.claims.effectHash === null
        : false;
  return (
    expected === undefined ||
    rec.claims.requestHash !== expected ||
    !effectOk ||
    !resultClassesShapeOk(meta.resultClasses, profile) ||
    !subjectMatchesNamedCall(rec.claims.subject, effectClassByRef.get(meta.resultOf)) ||
    namedCount > 1
  );
}

/** The inputs rows `wanted` picks, by ref, each one bound to a record by the `inputsHash` it signs. */
function boundInputs(
  cut: LedgerMoment,
  paths: readonly string[],
  records: readonly SignedDecisionRecord[],
  problems: string[],
  wanted: (inputs: Record<string, unknown>) => boolean,
): Map<string, Record<string, unknown>> {
  const rowsByRef = new Map<string, { hash: string; inputs: Record<string, unknown> }[]>();
  for (const path of paths) {
    for (const row of readJsonl(cut, path, problems)) {
      if (!row || typeof row !== "object" || Array.isArray(row)) continue;
      const { ref, inputs } = row as { ref?: unknown; inputs?: unknown };
      if (typeof ref !== "string" || inputs === null || typeof inputs !== "object" || Array.isArray(inputs)) {
        continue;
      }
      if (!wanted(inputs as Record<string, unknown>)) continue;
      let hash: string;
      try {
        hash = sha256Canonical(inputs);
      } catch {
        continue;
      }
      const list = rowsByRef.get(ref) ?? [];
      list.push({ hash, inputs: inputs as Record<string, unknown> });
      rowsByRef.set(ref, list);
    }
  }
  const map = new Map<string, Record<string, unknown>>();
  for (const rec of records) {
    const ref = rec.claims.ref;
    const expected = rec.claims.inputsHash;
    if (typeof ref !== "string" || typeof expected !== "string") continue;
    const rows = rowsByRef.get(ref);
    if (!rows) continue;
    const hit = rows.find((row) => row.hash === expected);
    if (!hit) continue;
    map.set(ref, hit.inputs);
  }
  return map;
}

function positiveIntMap(raw: unknown): boolean {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return false;
  for (const n of Object.values(raw as Record<string, unknown>)) {
    if (typeof n !== "number" || !Number.isInteger(n) || n <= 0) return false;
  }
  return true;
}

function resultClassesShapeOk(raw: unknown, profile: SigningProfile): boolean {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return false;
  const o = raw as {
    returnedHash?: unknown;
    masked?: unknown;
    withheld?: unknown;
    transcribed?: unknown;
  };
  if (!fitsProfile(profile, o.returnedHash)) return false;
  if (!positiveIntMap(o.masked) || !positiveIntMap(o.withheld)) return false;
  if (typeof o.transcribed !== "number" || !Number.isInteger(o.transcribed) || o.transcribed < 0) {
    return false;
  }
  return true;
}

function subjectMatchesNamedCall(subject: unknown, effectClass: string | undefined): boolean {
  if (typeof subject !== "string" || effectClass === undefined) return false;
  return subject === effectClass || `${subject}:threw` === effectClass;
}

function tailStatement(
  dir: string,
  cut: LedgerMoment,
  records: readonly SignedDecisionRecord[],
  checkpointPublicKeyPem: string,
  legacyEpochsUntilMs: number | undefined,
  attested: readonly SignedDecisionRecord[] = records,
): {
  tail: VerifyTail;
  checkpointTrust: VerifyTrust;
  problems: string[];
  conditions: VerifyCondition[];
  verified: VerifiedCheckpoint[];
  attestedRows: SignedCheckpoint[];
} {
  const checkpointFile = checkpointsPath(dir);
  if (cut.link(checkpointFile)) {
    const pinned = checkpointPublicKeyPem.trim();
    return {
      tail: { line: TAIL_NONE, checkpoint: null },
      checkpointTrust: checkpointTrustOf(pinned, null, 0),
      problems: [`symbolic link: ${checkpointFile}`],
      conditions: [],
      verified: [],
      attestedRows: [],
    };
  }
  const loaded = readCheckpointFile(dir, { cut });
  const rows = loaded.rows;
  const pinned = checkpointPublicKeyPem.trim();
  const taken = firstCheckpointKey(rows);
  const key = pinned !== "" ? pinned : taken;
  const checkpointTrust = checkpointTrustOf(pinned, taken, rows.length);
  const problems: string[] = [...loaded.problems];
  const verified: VerifiedCheckpoint[] = [];
  const attestedRows: SignedCheckpoint[] = [];
  const attestedAt: number[] = [];
  const places = rows.length === 0 ? new Map<string, number>() : placesOf(records);
  // One of an empty window names no record. What the ones before it covered stays covered.
  let reaches: number | null = 0;
  const covers: (number | null)[] = [];
  noteEd25519(key, problems);
  for (let i = 0; i < rows.length; i += 1) {
    const verifies = checkpointRowVerifies(rows[i]!, key);
    const { chainHeadHash } = rows[i]!.claims;
    if (verifies && typeof chainHeadHash === "string") reaches = places.has(chainHeadHash) ? places.get(chainHeadHash)! + 1 : null;
    covers.push(reaches);
    if (!verifies) {
      problems.push(`checkpoint signature does not verify: checkpoint ${i}`);
      continue;
    }
    attestedRows.push(rows[i]!);
    attestedAt.push(i);
    try {
      const endMs = rows[i]!.claims.endMs;
      verified.push({
        hash: checkpointHash(rows[i]!),
        covers: covers[i]!,
        endMs: typeof endMs === "number" ? endMs : null,
        keyPem: key ?? "",
      });
    } catch {
      // A row that verified but cannot be hashed cannot be anchored either.
    }
    for (const problem of checkpointCountProblems(rows[i]!, records, attested, places)) {
      problems.push(`${problem}: checkpoint ${i}`);
    }
  }
  let brk: { index: number; reason: string } | null = null;
  try {
    brk = findCheckpointChainBreak(rows, key ?? undefined);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    problems.push(`checkpoint chain could not be checked: ${message}`);
    brk = rows.length > 0 ? { index: 0, reason: "bad-signature" } : null;
  }
  if (brk && brk.reason !== "bad-signature") {
    problems.push(
      `checkpoint chain breaks at checkpoint ${brk.index} (${brk.reason}): prevCheckpointHash does not match`,
    );
  }
  const epochs = checkpointEpochStatement(attestedRows, attestedAt, key, legacyEpochsUntilMs);
  problems.push(...epochs.problems);
  const conditions = epochs.conditions;
  const covered = brk ? rows.slice(0, brk.index) : rows;
  const newest = covered.length > 0 ? covered[covered.length - 1]! : null;
  if (!newest) {
    return { tail: { line: TAIL_NONE, checkpoint: null }, checkpointTrust, problems, conditions, verified, attestedRows };
  }
  const claims = newest.claims;
  const receiptCount = typeof claims.receiptCount === "number" ? claims.receiptCount : null;
  const chainHeadHash = typeof claims.chainHeadHash === "string" ? claims.chainHeadHash : null;
  const ledgerHoldsRecord = chainHeadHash === null ? null : places.has(chainHeadHash);
  if (receiptCount !== null && records.length < receiptCount) {
    problems.push(
      `checkpoint covers ${receiptCount} record(s); the ledger holds ${records.length}`,
    );
  }
  if (ledgerHoldsRecord === false) {
    problems.push("newest checkpoint names a record the ledger no longer holds");
  }
  const upTo = covers[covered.length - 1]!;
  const line =
    upTo === null
      ? "tail: the ledger does not hold the record that the newest checkpoint names last"
      : `tail: ${records.length - upTo} record(s) after the newest checkpoint are not covered`;
  return {
    tail: { line, checkpoint: { covers: upTo, receiptCount, chainHeadHash, ledgerHoldsRecord } },
    checkpointTrust,
    problems,
    conditions,
    verified,
    attestedRows,
  };
}

/** Where each record stands in the chain, by its hash. */
function placesOf(records: readonly SignedDecisionRecord[]): Map<string, number> {
  const places = new Map<string, number>();
  for (const [at, record] of records.entries()) {
    try {
      const hash = decisionRecordHash(record);
      if (!places.has(hash)) places.set(hash, at);
    } catch {
      // What cannot be hashed is the head of no checkpoint.
    }
  }
  return places;
}

/**
 * Epochs over the checkpoints that verified, in chain order. The witness
 * counts them, so they are consecutive by construction, and two verified
 * checkpoints for one epoch with different hashes are equivocation (decision
 * profile -04 section 4.4). Two checks, both always run, gaps first:
 *
 * - Gap: the first epoch is 0 and each next one the previous one plus one.
 *   Each place where it is not is `checkpoint-epoch-gap: checkpoint N`, N being
 *   the row's place in the file.
 * - Equivocation: `findEquivocation` under the checkpoint key. A result is
 *   `checkpoint-epoch-equivocation: epoch E`.
 *
 * A witness before epoch counting wrote epoch 0 on every row. A leading run of
 * two or more epoch-0 rows, each linked to the one before, is accepted only
 * when the reader states `legacyEpochsUntilMs` and every row in the run ends
 * within it; it is then the condition `legacy-checkpoint-epochs`, and both
 * checks start at the run's last zero, so a later 0 is still caught. This is a
 * compatibility exception, not -04 section 4.4 compliance: `endMs` does not
 * prove which writer made a row, the reader vouches for it. Comparing the
 * presented checkpoints with a witness's own copies (MUST-T11-3) is a separate
 * requirement and is not done here.
 */
function checkpointEpochStatement(
  rows: readonly SignedCheckpoint[],
  fileIndex: readonly number[],
  key: string | null,
  legacyEpochsUntilMs: number | undefined,
): { problems: string[]; conditions: VerifyCondition[] } {
  const epochOf = (i: number): unknown => rows[i]!.claims.epoch;
  let run = 0;
  while (run < rows.length && epochOf(run) === 0 && (run === 0 || linksTo(rows[run]!, rows[run - 1]!))) run += 1;
  const bound = legacyEpochsUntilMs;
  const legacy =
    run >= 2 &&
    bound !== undefined &&
    Number.isSafeInteger(bound) &&
    bound >= 0 &&
    rows.slice(0, run).every((row) => typeof row.claims.endMs === "number" && row.claims.endMs <= bound);
  const from = legacy ? run - 1 : 0;
  const problems: string[] = [];
  for (let i = from; i < rows.length; i += 1) {
    const prev = i === from ? -1 : epochOf(i - 1);
    if (typeof prev !== "number" || epochOf(i) !== prev + 1) {
      problems.push(`checkpoint-epoch-gap: checkpoint ${fileIndex[i]!}`);
    }
  }
  try {
    const split = findEquivocation(rows.slice(from), key ?? undefined);
    if (split !== null) problems.push(`checkpoint-epoch-equivocation: epoch ${String(split.epoch)}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    problems.push(`checkpoint epochs could not be checked: ${message}`);
  }
  const conditions: VerifyCondition[] = legacy
    ? [
        {
          code: "legacy-checkpoint-epochs",
          detail: `${run} checkpoints carry the repeated epoch 0; the reader states they were written before epochs were counted (endMs <= ${String(bound)}), which endMs does not prove`,
        },
      ]
    : [];
  return { problems, conditions };
}

function linksTo(row: SignedCheckpoint, prev: SignedCheckpoint): boolean {
  try {
    return row.claims.prevCheckpointHash === checkpointHash(prev);
  } catch {
    return false;
  }
}

/** `keyPem` is the key the checkpoint verified under, which also signs its Signed Statement. */
type VerifiedCheckpoint = { hash: string; covers: number | null; endMs: number | null; keyPem: string };

/**
 * How long after its window ends a checkpoint may be unanchored. The witness
 * signs when the body asks, after the window closes, and registers after it
 * answers; one registration may take up to 15 s and a failure is retried with
 * the next checkpoint. Ten minutes covers that with room.
 */
export const DEFAULT_ANCHOR_GRACE_MS = 10 * 60 * 1000;

type AnchorRequirement = { graceMs: number; nowMs: number } | null;

const ANCHORS_NONE: VerifyAnchors = {
  line: "anchors: none (no checkpoint is registered with a transparency service)",
  receipts: 0,
  verified: 0,
  checked: false,
};

/** How far past the reader's clock a checkpoint window may end before it is called a future window. */
const FUTURE_WINDOW_SKEW_MS = 60_000;

/** Checkpoints past the grace with no receipt that verified are named. */
function requireAnchoredProblems(
  checkpoints: readonly VerifiedCheckpoint[],
  anchoredHashes: ReadonlySet<string>,
  required: AnchorRequirement,
): string[] {
  if (!required) return [];
  const out: string[] = [];
  for (const c of checkpoints) {
    if (anchoredHashes.has(c.hash)) continue;
    // The grace is counted from the end the checkpoint itself states. A window that has
    // not ended yet would never come due, so it is named instead of being left to age.
    if (c.endMs !== null && c.endMs > required.nowMs + FUTURE_WINDOW_SKEW_MS) {
      out.push(`checkpoint-window-in-future ${c.hash.slice(0, 12)}`);
      continue;
    }
    // A checkpoint with no window end cannot be aged; it is held to the rule.
    if (c.endMs !== null && c.endMs + required.graceMs >= required.nowMs) continue;
    out.push(`checkpoint-not-anchored ${c.hash.slice(0, 12)}`);
  }
  return out;
}

function anchorStatement(
  dir: string,
  cut: LedgerMoment,
  checkpoints: readonly VerifiedCheckpoint[],
  keyPem: string,
  problems: string[],
  required: AnchorRequirement = null,
): VerifyAnchors {
  const read = readAnchorEntries(dir, { checkLines: true, cut });
  if (!read.present) {
    problems.push(...requireAnchoredProblems(checkpoints, new Set(), required));
    return ANCHORS_NONE;
  }
  const rows: AnchorRow[] = [];
  for (const entry of read.entries) {
    if (entry.kind === "row") {
      rows.push(entry.row);
    } else if (entry.kind === "sha512") {
      problems.push(`anchor-regime-mismatch: anchor line ${entry.line}`);
    } else {
      problems.push(entry.problem);
    }
  }
  const receipts = rows.length;
  const services = [...new Set(rows.map((r) => r.service))].join(", ");
  if (keyPem === "") {
    return {
      line: `anchors: ${receipts} receipt(s) from ${services || "no service"}, not checked: pin the service key with --anchor-key`,
      receipts,
      verified: 0,
      checked: false,
    };
  }
  const byHash = new Map(checkpoints.map((c) => [c.hash, c]));
  const anchoredHashes = new Set<string>();
  let verified = 0;
  let reaches: number | null = null;
  for (const row of rows) {
    const short = row.checkpointHash.slice(0, 12);
    const checkpoint = byHash.get(row.checkpointHash);
    if (!checkpoint) {
      problems.push(`anchor names a checkpoint the ledger does not hold: ${short}`);
      continue;
    }
    if (row.route === "entries") {
      // The receipt commits to the Signed Statement, so the statement is
      // checked first: it must name this checkpoint and be signed by the key
      // the checkpoint verified under.
      const statement = Buffer.from(row.statementB64, "base64");
      const read = readCheckpointStatement(statement, row.checkpointHash, checkpoint.keyPem);
      if (!read.ok) {
        problems.push(`anchor statement is not this checkpoint's: ${short} (${read.reason})`);
        continue;
      }
      const digest = createHash("sha256").update(statement).digest();
      const check = verifyCcfReceipt(Buffer.from(row.receiptB64, "base64"), digest, keyPem);
      if (!check.ok) {
        problems.push(`anchor receipt does not verify: ${short} (${check.stage}: ${check.reason})`);
        continue;
      }
    } else {
      let entry: string;
      try {
        entry = anchorEntryHash(row.checkpointHash, row.route);
      } catch {
        problems.push(`anchor route is not one this verifier reads: ${short}`);
        continue;
      }
      if (entry !== row.entryHash) {
        problems.push(`anchor entry hash is not the checkpoint's: ${short}`);
        continue;
      }
      const check = verifyReceipt(Buffer.from(row.receiptB64, "base64"), Buffer.from(entry, "hex"), keyPem);
      if (!check.ok) {
        problems.push(`anchor receipt does not verify: ${short} (${check.stage}: ${check.reason})`);
        continue;
      }
      if (check.treeSize !== row.treeSize || check.leafIndex !== row.leafIndex) {
        problems.push(`anchor row disagrees with its receipt: ${short}`);
        continue;
      }
    }
    verified += 1;
    anchoredHashes.add(row.checkpointHash);
    if (checkpoint.covers !== null) reaches = Math.max(reaches ?? 0, checkpoint.covers);
  }
  problems.push(...requireAnchoredProblems(checkpoints, anchoredHashes, required));
  const covers = reaches === null ? "" : `; the furthest anchored checkpoint covers ${reaches} record(s)`;
  return {
    line:
      verified === receipts
        ? `anchors: ${receipts} receipt(s) from ${services} verify under the key you supplied${covers}`
        : `anchors: ${verified} of ${receipts} receipt(s) verify under the key you supplied`,
    receipts,
    verified,
    checked: true,
  };
}

const INPUTS_UNCHECKED: VerifyInputs = { line: "inputs: not checked", matched: 0, missing: 0, mismatched: 0 };

/**
 * Pairs each record that carries an `inputsHash` with an inputs row under its
 * ref that hashes to it. Rows are used once. A ref can hold more rows than
 * records (a crash after the row, a retry), so a record is matched against
 * any unused row under its ref, not the k-th.
 */
function inputsStatement(
  cut: LedgerMoment,
  paths: readonly string[],
  records: readonly SignedDecisionRecord[],
  problems: string[],
): VerifyInputs {
  const rowsByRef = new Map<string, string[]>();
  for (const path of paths) {
    for (const row of readJsonl(cut, path, problems)) {
      if (!row || typeof row !== "object" || Array.isArray(row)) continue;
      const { ref, inputs } = row as { ref?: unknown; inputs?: unknown };
      if (typeof ref !== "string" || inputs === undefined) continue;
      let hash: string;
      try {
        hash = sha256Canonical(inputs);
      } catch {
        continue;
      }
      const list = rowsByRef.get(ref) ?? [];
      list.push(hash);
      rowsByRef.set(ref, list);
    }
  }
  let matched = 0;
  let missing = 0;
  let mismatched = 0;
  for (let i = 0; i < records.length; i += 1) {
    const claims = records[i]!.claims;
    const expected = claims?.inputsHash;
    if (typeof expected !== "string") continue;
    const ref = typeof claims.ref === "string" ? claims.ref : null;
    const rows = ref === null ? undefined : rowsByRef.get(ref);
    if (!rows || rows.length === 0) {
      missing += 1;
      problems.push(`inputs row missing: record ${i} (ref ${ref ?? "?"})`);
      continue;
    }
    const at = rows.indexOf(expected);
    if (at < 0) {
      mismatched += 1;
      problems.push(`inputs row does not match its record's inputsHash: record ${i} (ref ${ref})`);
      continue;
    }
    rows.splice(at, 1);
    matched += 1;
  }
  const line =
    missing === 0 && mismatched === 0
      ? `inputs: ${matched} record(s), each with its inputs row`
      : `inputs: ${matched} match, ${missing} missing, ${mismatched} do not match their record`;
  return { line, matched, missing, mismatched };
}

/** Models on the inputs row each record's `inputsHash` names. Rows are not reused. */
function modelsFromInputs(
  cut: LedgerMoment,
  paths: readonly string[],
  records: readonly SignedDecisionRecord[],
): NonNullable<VerifyResult["models"]> {
  const rowsByRef = new Map<string, { hash: string; model: NonNullable<VerifyResult["models"]>[number] }[]>();
  for (const path of paths) {
    for (const row of readJsonl(cut, path, [])) {
      if (!row || typeof row !== "object" || Array.isArray(row)) continue;
      const { ref, inputs } = row as { ref?: unknown; inputs?: unknown };
      if (typeof ref !== "string" || inputs === undefined) continue;
      const model = decisionModelFrom(inputs);
      if (!model) continue;
      let hash: string;
      try {
        hash = sha256Canonical(inputs);
      } catch {
        continue;
      }
      const list = rowsByRef.get(ref) ?? [];
      list.push({ hash, model: { ref, ...model } });
      rowsByRef.set(ref, list);
    }
  }
  const models: NonNullable<VerifyResult["models"]> = [];
  for (const rec of records) {
    const ref = rec.claims.ref;
    const expected = rec.claims.inputsHash;
    if (typeof ref !== "string" || typeof expected !== "string") continue;
    const rows = rowsByRef.get(ref);
    if (!rows) continue;
    const at = rows.findIndex((row) => row.hash === expected);
    if (at < 0) continue;
    const hit = rows[at]!;
    rows.splice(at, 1);
    models.push(hit.model);
  }
  return models;
}

/**
 * What a checkpoint counted is fixed by its head. The witness counts the
 * records whose time falls in `[startMs, endMs)` and names the last of them
 * as the head, so the attested records in that window up to and including
 * the head must be `receiptCount` records ending at the head, and their
 * allow, deny and defer counts must be the signed totals (decision profile
 * 4.4). A record appended later with a time inside the window was never seen
 * by the witness and is not counted. A head the ledger does not hold is named
 * for every checkpoint, not only the newest. A null head means the witness
 * counted nothing. Null totals were redacted; the count is still checked.
 */
function checkpointCountProblems(
  row: SignedCheckpoint,
  records: readonly SignedDecisionRecord[],
  attested: readonly SignedDecisionRecord[],
  places: ReadonlyMap<string, number>,
): string[] {
  const claims = row.claims;
  const { startMs, endMs, receiptCount } = claims;
  if (typeof startMs !== "number" || typeof endMs !== "number") return ["checkpoint has no window"];
  const inWindow = (r: SignedDecisionRecord) => r.claims.timestampMs >= startMs && r.claims.timestampMs < endMs;
  let counted: SignedDecisionRecord[] = [];
  let headRecord: SignedDecisionRecord | null = null;
  if (typeof claims.chainHeadHash === "string") {
    const at = places.get(claims.chainHeadHash);
    if (at === undefined) return ["checkpoint names a head the ledger does not hold"];
    headRecord = records[at]!;
    const upTo = new Set(records.slice(0, at + 1));
    counted = attested.filter((r) => upTo.has(r) && inWindow(r));
  }
  const problems: string[] = [];
  const endsAtHead = headRecord === null ? counted.length === 0 : counted[counted.length - 1] === headRecord;
  if (typeof receiptCount !== "number" || receiptCount !== counted.length || !endsAtHead) {
    problems.push(
      `checkpoint covers ${String(receiptCount)} record(s) in its window; the ledger holds ${counted.length} there up to its head`,
    );
  }
  if (claims.totals !== null && claims.totals !== undefined) {
    let same = false;
    try {
      same = canonical(totalsFromDecisionRecords(counted)) === canonical(claims.totals);
    } catch {
      // A totals value that does not canonicalise is not the map the profile defines.
    }
    if (!same) problems.push("checkpoint totals do not match the records in its window");
  }
  return problems;
}

function controlStatement(records: readonly SignedDecisionRecord[]): {
  control: VerifyControl;
  violations: string[];
} {
  let open = false;
  let windows = 0;
  let controlRecords = 0;
  const warnings: string[] = [];
  const violations: string[] = [];
  for (const record of records) {
    const subject = typeof record.claims?.subject === "string" ? record.claims.subject : "";
    const decision = record.claims?.decision;
    const reason = record.claims?.reasonCode;
    const ref = typeof record.claims?.ref === "string" ? record.claims.ref : "?";
    // Halt and resume open or close a window. A taint clear is a control
    // allow and is not a tool that ran during the halt. Any other allow
    // inside a window is a violation, including a downstream tool whose
    // prefix happens to be "verax".
    const control = record.claims?.effectClass === "verax.control";
    const halt = control && decision === "allow" && subject === "verax.halt";
    const resume = control && decision === "allow" && subject === "verax.resume";
    const taintClear = control && decision === "allow" && subject === "verax.taint-clear";
    if (halt || resume || taintClear) controlRecords += 1;
    if (taintClear) continue;
    if (halt) {
      if (!open) windows += 1;
      open = true;
      continue;
    }
    if (resume) {
      open = false;
      continue;
    }
    if (decision === "allow") {
      if (open) violations.push(`allow-while-halted ${ref}`);
      continue;
    }
    if (decision === "deny" && reason === "halted" && !open) {
      warnings.push(`halted-deny-without-halt-record ${ref}`);
    }
  }
  if (controlRecords === 0) return { control: { ...CONTROL_NONE, warnings }, violations };
  return {
    control: { line: `control: ${windows} halt window(s)`, windows, warnings },
    violations,
  };
}

function unreadableResult(dir: string, problem: string): VerifyResult {
  const trust = { source: "none" as const, publicKeyPem: null, note: problem };
  return {
    ok: false,
    directory: dir,
    decisions: 0,
    effects: 0,
    signaturesValid: 0,
    signaturesInvalid: 0,
    chainBreakAt: null,
    effectsBound: 0,
    effectsOrphaned: 0,
    effectsDeferred: [],
    trust,
    effectTrust: trust,
    witnessTrust: trust,
    checkpointTrust: trust,
    index: { present: false, missing: 0, line: INDEX_NONE },
    effectCompleteness: EFFECT_COMPLETENESS_UNCHECKED,
    tail: { line: TAIL_NONE, checkpoint: null },
    control: CONTROL_UNCHECKED,
    inputs: INPUTS_UNCHECKED,
    anchors: ANCHORS_NONE,
    problems: [problem],
    attestedDecisions: [],
    attestedCheckpoints: [],
    guarantee: "unconditional",
    conditions: [],
    extractRoots: [],
    completeness: { ...NO_ALLOWS, rules: [] },
  };
}

function isDecisionRow(row: unknown): row is SignedDecisionRecord {
  if (!row || typeof row !== "object" || Array.isArray(row)) return false;
  const claims = (row as { claims?: unknown }).claims;
  return claims !== null && typeof claims === "object";
}

export function isThrownEffectClass(effectClass: string): boolean {
  return effectClass.endsWith(":threw");
}

export function thrownEffectClassBinds(
  effectClass: string,
  allowedClasses: ReadonlySet<string> | undefined,
): boolean {
  if (!allowedClasses) return false;
  for (const cls of allowedClasses) {
    if (`${cls}:threw` === effectClass) return true;
  }
  return false;
}

/**
 * A normal row binds to an allow that carries both this hash and this class.
 * `:threw` and `:halted` are not normal rows; they have their own class rules.
 */
export function effectClassBinds(
  ref: string,
  effectHash: string,
  effectClass: string,
  records: readonly SignedDecisionRecord[],
): boolean {
  for (const r of records) {
    if (r.claims.ref !== ref || r.claims.decision !== "allow") continue;
    if (r.claims.effectHash !== effectHash) continue;
    if (r.claims.effectClass === effectClass) return true;
  }
  return false;
}

/** A per-row extract is in scope when each stated axis agrees. An unstated axis is not a mismatch. */
function extractScopeMismatch(effect: EffectOnDisk, opts: VerifyOptions): boolean {
  const body = effect.receipt?.body;
  if (!body) return false;
  if (opts.deciderId !== undefined && body.deciderId !== opts.deciderId) return true;
  if (opts.channelId !== undefined && body.channelId !== opts.channelId) return true;
  if (opts.auditWindow !== undefined) {
    const start = body.windowStartMs;
    const end = body.windowEndMs;
    const audit = opts.auditWindow;
    const inside =
      typeof start === "number" &&
      typeof end === "number" &&
      Number.isSafeInteger(start) &&
      Number.isSafeInteger(end) &&
      audit.startMs <= start &&
      end <= audit.endMs;
    if (!inside) return true;
  }
  return false;
}

/**
 * Raised when an attested allow expects a row, or an extract was presented,
 * and the reader did not state that axis. A ledger with neither has nothing
 * to scope and stays unconditional.
 */
function auditScopeConditions(opts: VerifyOptions, scopeMatters: boolean): VerifyCondition[] {
  if (!scopeMatters) return [];
  const out: VerifyCondition[] = [];
  if (opts.deciderId === undefined || opts.channelId === undefined) {
    const detail =
      opts.deciderId === undefined && opts.channelId === undefined
        ? "the Decider and the channel were not stated"
        : opts.deciderId === undefined
          ? "the Decider was not stated"
          : "the channel was not stated";
    out.push({ code: "unstated-audit-scope", detail });
  }
  if (opts.auditWindow === undefined) {
    out.push({ code: "unstated-audit-window", detail: "the audit window was not stated" });
  }
  return out;
}

export function haltedBindsToSameAllow(
  ref: string | null,
  effectHash: string | null,
  effectClass: string,
  records: readonly SignedDecisionRecord[],
): boolean {
  if (ref === null || effectHash === null) return false;
  for (const r of records) {
    if (r.claims.ref !== ref || r.claims.decision !== "allow") continue;
    const cls = r.claims.effectClass;
    if (typeof cls !== "string" || cls === "") continue;
    if (r.claims.effectHash !== effectHash) continue;
    if (effectClass === `${cls}:halted`) return true;
  }
  return false;
}

/** Said beside the signature that fails, so that the reader does not take it for a changed row alone. */
const TOO_LARGE_NOTE =
  ": it is too large to be read back, as a record of a body before 0.14.0 is for a tool name of about 8,000 bytes or more";

function tooLargeToRead(rec: SignedDecisionRecord): boolean {
  return typeof rec.coseHex === "string" && coseDecodeRefusalHex(rec.coseHex) === "cbor-too-large";
}

export async function verifyLedger(dir: string, opts: VerifyOptions = {}): Promise<VerifyResult> {
  try {
    const { cut } = opts;
    if (cut) {
      // What is said here is said of `dir`, so the files named with another ledger do not stand in for its own.
      if (cut.listed.directory !== resolve(dir)) throw new Error(`the moment is one of another ledger, not of ${dir}`);
      return await verifyLedgerUnchecked(dir, opts, cut);
    }
    return await readLedgerAtOneMoment(dir, (found) => verifyLedgerUnchecked(dir, opts, found));
  } catch (err) {
    const problem = err instanceof Error ? err.message : "ledger could not be read";
    return unreadableResult(dir, problem);
  }
}

async function verifyLedgerUnchecked(dir: string, opts: VerifyOptions, cut: LedgerMoment): Promise<VerifyResult> {
  const files = cut.listed.files;
  const problems: string[] = [...cut.listed.problems];
  if (!cut.settled) problems.push("ledger-unsettled: the files kept changing while they were read, so no moment of this ledger was checked");
  const kararDosyalari = files.decisions;
  const records: SignedDecisionRecord[] = [];
  for (const path of kararDosyalari) {
    for (const row of readJsonl(cut, path, problems)) {
      if (!isDecisionRow(row)) {
        problems.push("record is not a decision");
        continue;
      }
      records.push(row);
    }
  }

  // An empty directory is not a clean ledger. Saying "valid" over no records
  // would let a deleted ledger pass as a verified one.
  if (records.length === 0) {
    problems.push("no decisions found: this directory holds no ledger to verify");
    noteEd25519(opts.publicKeyPem, problems);
    noteEd25519(opts.effectPublicKeyPem, problems);
    const emptyIndex = indexStatement(dir, cut, new Set());
    const emptyTail = tailStatement(dir, cut, records, opts.checkpointPublicKeyPem ?? "", opts.legacyEpochsUntilMs);
    const effectCompleteness = noteEffectCompleteness(emptyIndex.effectRefs, new Set(), problems);
    problems.push(...emptyIndex.problems, ...emptyTail.problems);
    if (opts.requireUnconditional && emptyTail.conditions.length > 0) {
      problems.push(`guarantee-conditional: ${[...new Set(emptyTail.conditions.map((c) => c.code))].join(", ")}`);
    }
    const emptyControl = controlStatement(records);
    return {
      ok: false,
      directory: dir,
      decisions: 0,
      effects: 0,
      signaturesValid: 0,
      signaturesInvalid: 0,
      chainBreakAt: null,
      effectsBound: 0,
      effectsOrphaned: 0,
      effectsDeferred: [],
      trust: { source: "none", publicKeyPem: null, note: "no records, so no key was used" },
      effectTrust: effectTrustOf(opts.effectPublicKeyPem?.trim() ?? "", null, 0),
      witnessTrust: witnessTrustOf(witnessPinsOf(opts.witnessPublicKeyPem), NOTHING_TAKEN, 0, []),
      checkpointTrust: emptyTail.checkpointTrust,
      index: emptyIndex.index,
      effectCompleteness,
      tail: emptyTail.tail,
      control: emptyControl.control,
      inputs: INPUTS_UNCHECKED,
      anchors: ANCHORS_NONE,
      problems,
      attestedDecisions: [],
      attestedCheckpoints: [],
      guarantee: emptyTail.conditions.length > 0 ? "conditional" : "unconditional",
      conditions: emptyTail.conditions,
      extractRoots: [],
      completeness: { ...NO_ALLOWS, rules: [] },
    };
  }

  const pinned = opts.publicKeyPem?.trim();
  const icerden = typeof records[0]?.publicKeyPem === "string" ? records[0].publicKeyPem : null;
  const anahtar = pinned && pinned !== "" ? pinned : icerden;
  const trust: VerifyTrust =
    pinned && pinned !== ""
      ? {
          source: "pinned",
          publicKeyPem: pinned,
          note: "verified against a key the reader supplied, not one taken from these files",
        }
      : {
          source: "in-ledger",
          publicKeyPem: icerden,
          note:
            "verified against the key carried in the records themselves: this shows the files are " +
            "internally consistent, not that the key was ever trusted. Pin a key you hold to check that.",
        };

  let signaturesValid = 0;
  let signaturesInvalid = 0;
  const attested: SignedDecisionRecord[] = [];
  const recordRefused = ed25519Refusal(anahtar);
  if (recordRefused) problems.push(recordRefused);
  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i]!;
    let gecerli = false;
    try {
      gecerli = !recordRefused && verifyDecisionRecord(rec, anahtar ?? undefined);
    } catch {
      gecerli = false;
    }
    if (gecerli) {
      signaturesValid += 1;
      attested.push(rec);
    } else {
      signaturesInvalid += 1;
      const ref = typeof rec.claims?.ref === "string" ? rec.claims.ref : "?";
      problems.push(`signature does not verify: record ${i} (ref ${ref})${tooLargeToRead(rec) ? TOO_LARGE_NOTE : ""}`);
    }
  }

  // Returns `{ index, reason }` or null. The reason is carried through: a
  // broken link and a bad signature are different accidents, and a reader
  // chasing one should not be told the other.
  let brk: ReturnType<typeof findDecisionRecordChainBreak> = null;
  try {
    brk = findDecisionRecordChainBreak(records, anahtar ? [anahtar] : undefined);
  } catch (err) {
    problems.push(err instanceof Error ? err.message : "record shape is not a decision");
  }
  const chainBreakAt = brk ? brk.index : null;
  if (brk) {
    problems.push(`chain breaks at record ${brk.index} (${brk.reason}): a row was changed, removed or inserted`);
  }

  // An effect is bound only when a decision with that ref records the same
  // effectHash. A `:threw` row relaxes the hash and nothing else: it binds
  // only when some decision on that ref is an allow and the row's class is
  // exactly that decision's effectClass plus `:threw`. A `:halted` row keeps
  // the hash: the same allow must match ref, effectHash, and class plus
  // `:halted`. A deny did not throw or halt, and an allow of a different tool
  // is not this class. A
  // `duplicate-effect` row must carry the writer's fixed refusal hash. The
  // attestation plus receipt still verify under one effect key. A mismatch is
  // named and counts as orphaned. A second primary row for a ref that already
  // has one is named and is not bound, even when the first row itself did not
  // bind.
  const refler = new Set<string>();
  const hashesByRef = new Map<string, Set<string>>();
  const allowedClassesByRef = new Map<string, Set<string>>();
  for (const r of records) {
    if (typeof r.claims?.ref !== "string") continue;
    refler.add(r.claims.ref);
    const recorded = r.claims?.effectHash;
    if (typeof recorded === "string") {
      const bag = hashesByRef.get(r.claims.ref) ?? new Set<string>();
      bag.add(recorded);
      hashesByRef.set(r.claims.ref, bag);
    }
    if (r.claims.decision === "allow" && typeof r.claims.effectClass === "string" && r.claims.effectClass !== "") {
      const allowed = allowedClassesByRef.get(r.claims.ref) ?? new Set<string>();
      allowed.add(r.claims.effectClass);
      allowedClassesByRef.set(r.claims.ref, allowed);
    }
  }
  const locatedEffects: { line: number; effect: EffectOnDisk }[] = [];
  for (const path of files.effects) {
    for (const entry of readJsonlEntries(cut, path, problems)) {
      const row = entry.value;
      if (!row || typeof row !== "object" || Array.isArray(row)) {
        problems.push("effect is not an effect row");
        continue;
      }
      locatedEffects.push({ line: entry.line, effect: row as EffectOnDisk });
    }
  }
  const effectRows = locatedEffects.map((located) => located.effect);
  const pinnedEffect = opts.effectPublicKeyPem?.trim() ?? "";
  const pinnedWitness = witnessPinsOf(opts.witnessPublicKeyPem);
  const selfKeyTaken = firstReceiptKey(effectRows, false);
  const effectKey = pinnedEffect !== "" ? pinnedEffect : selfKeyTaken;
  const selfCount = effectRows.filter((row) => row.witnessClass === "self").length;
  const sameCount = effectRows.filter((row) => row.witnessClass === "same-org").length;
  const recordKeys = [anahtar, ...records.map(r => r.publicKeyPem)];
  const effectKeys = [effectKey, ...effectRows.filter(e => e.witnessClass === "self").map(e => e.receipt?.publicKeyPem)];
  // The checkpoint key is pinned or carried by checkpoint rows, the same two
  // places tailStatement takes it from.
  const checkpointKeys = [opts.checkpointPublicKeyPem?.trim() ?? "", ...checkpointKeysCarried(dir, cut)];
  // Read before the effect rows: a second witness key is taken from the rows
  // only when a checkpoint verified. Its problems keep their place below.
  const tailed = tailStatement(dir, cut, records, opts.checkpointPublicKeyPem ?? "", opts.legacyEpochsUntilMs, attested);
  const taken =
    pinnedWitness.length > 0
      ? NOTHING_TAKEN
      : witnessKeysTaken(effectRows, {
          checkpointVerified: tailed.attestedRows.length > 0 ? tailed.checkpointTrust.publicKeyPem : null,
          record: recordKeys,
          effect: effectKeys,
          checkpoint: checkpointKeys,
        });
  const witnessKeys = pinnedWitness.length > 0 ? pinnedWitness : taken.keys;
  const thirdPartyKeys = (opts.thirdPartyPublicKeyPems ?? []).filter((key) => {
    const roles = [
      ["record", recordKeys],
      ["effect", effectKeys],
      ["witness", [...witnessKeys, ...effectRows.filter(e => e.witnessClass === "same-org").map(e => e.receipt?.publicKeyPem)]],
      ["checkpoint", checkpointKeys],
    ] as const;
    for (const [role, known] of roles) {
      if (known.some(pem => samePublicKey(key, pem))) {
        problems.push(`third-party key equals ${role} key; not accepted for third-party rows`);
        return false;
      }
    }
    const refusal = ed25519Refusal(key);
    if (refusal) { problems.push(`third-party key rejected: ${refusal}`); return false; }
    return true;
  });
  const statements = independenceStatementsOf(opts.independenceStatements ?? [], thirdPartyKeys, problems);
  const effectTrust = effectTrustOf(pinnedEffect, selfKeyTaken, selfCount);
  if (pinnedEffect !== "" && pinnedWitness.length === 0 && sameCount > 0) {
    problems.push("same-org rows need --witness-key when --effect-key is pinned");
  }
  if (pinnedWitness.length > 0 && pinnedEffect === "" && selfCount > 0) {
    problems.push("self rows need --effect-key when --witness-key is pinned");
  }
  noteEd25519(effectKey, problems);
  for (const key of witnessKeys) noteEd25519(key, problems);
  // A same-org row verifies under one of the witness keys, and the one that
  // verified it is the key named for it; any other row under the effect key.
  const coveringKey = (e: EffectOnDisk): string | null =>
    e.witnessClass === "same-org"
      ? (witnessKeys.find((key) => effectSignatureCoversRow(e, key)) ?? null)
      : effectSignatureCoversRow(e, effectKey)
        ? effectKey
        : null;
  let effects = effectRows.length;
  let effectsBound = 0;
  let effectsOrphaned = 0;
  const boundPrimaryRefs = new Set<string>();
  const primarySeen = new Set<string>();
  /** Refs whose row says that the tool ran. */
  const ran = new Set<string>();
  const duplicateSeen = new Set<string>();
  const answered: AnsweredRow[] = [];
  const classOf = (e: EffectOnDisk): AnsweredRow["witnessClass"] =>
    e.witnessClass === "same-org" || e.witnessClass === "third-party" ? e.witnessClass : "self";
  for (const located of locatedEffects) {
    const e = located.effect;
    const ref = typeof e.row?.ref === "string" ? e.row.ref : null;
    const effectHash = typeof e.row?.effectHash === "string" ? e.row.effectHash : null;
    const effectClass = typeof e.row?.effectClass === "string" ? e.row.effectClass : "";
    const scopeMismatch = extractScopeMismatch(e, opts);
    const shapeProblem = namedShapeProblem(e, ref);
    if (effectClass === "duplicate-effect") {
      // Duplicate refusals are body observations, never downstream receipts.
      if (e.witnessClass === "third-party") {
        effectsOrphaned += 1;
        problems.push(`third-party row ${ref ?? "(missing)"} cannot be a duplicate-effect refusal`);
        continue;
      }
      const sig = typeof e.attestation?.coseHex === "string" ? e.attestation.coseHex : "";
      const dupKey = `${ref ?? ""}\0${sig}`;
      if (sig !== "" && duplicateSeen.has(dupKey)) {
        problems.push(`duplicate-effect row repeated: ref ${ref ?? "(missing)"}`);
        continue;
      }
      if (sig !== "") duplicateSeen.add(dupKey);
      if (scopeMismatch) {
        effectsOrphaned += 1;
        problems.push(`extract-scope-mismatch: line ${located.line}`);
        continue;
      }
      if (shapeProblem) {
        effectsOrphaned += 1;
        problems.push(shapeProblem);
        continue;
      }
      const fixed =
        ref === null ? null : sha256Canonical({ refused: "duplicate-effect", ref });
      const boundRefusal = ref !== null && refler.has(ref) && effectHash !== null && effectHash === fixed;
      if (!boundRefusal) {
        effectsOrphaned += 1;
        problems.push(
          ref === null || !refler.has(ref)
            ? `duplicate-effect with no decision: ref ${ref ?? "(missing)"}`
            : `duplicate-effect hash is not the fixed refusal: ref ${ref}`,
        );
        continue;
      }
      const rowKey = coveringKey(e);
      if (rowKey === null) {
        effectsOrphaned += 1;
        problems.push(effectProblem(e, ref));
        continue;
      }
      effectsBound += 1;
      answered.push({ witnessClass: classOf(e), keyPem: rowKey, ref });
      continue;
    }
    if (ref !== null && primarySeen.has(ref)) {
      problems.push(`ref ${ref} has more than one effect row`);
      continue;
    }
    if (ref !== null) {
      primarySeen.add(ref);
      if (!effectClass.endsWith(":halted")) ran.add(ref);
    }
    if (scopeMismatch) {
      effectsOrphaned += 1;
      problems.push(`extract-scope-mismatch: line ${located.line}`);
      continue;
    }
    if (shapeProblem) {
      effectsOrphaned += 1;
      problems.push(shapeProblem);
      continue;
    }
    const hashes = ref === null ? undefined : hashesByRef.get(ref);
    const hashMatch = effectHash !== null && hashes?.has(effectHash) === true;
    if (e.witnessClass !== "third-party" && isThrownEffectClass(effectClass)) {
      const allowed = ref === null ? undefined : allowedClassesByRef.get(ref);
      const threwOk = thrownEffectClassBinds(effectClass, allowed);
      if (!threwOk) {
        effectsOrphaned += 1;
        problems.push(`thrown effect does not match an allowed decision: ref ${ref ?? "(missing)"}`);
        continue;
      }
    } else if (e.witnessClass !== "third-party" && effectClass.endsWith(":halted")) {
      if (!haltedBindsToSameAllow(ref, effectHash, effectClass, records)) {
        effectsOrphaned += 1;
        const stem = effectClass.slice(0, -":halted".length);
        const classWouldMatch = ref !== null && (allowedClassesByRef.get(ref)?.has(stem) ?? false);
        problems.push(
          classWouldMatch && ref !== null
            ? `effect hash does not match its decision: ref ${ref}`
            : `halted effect does not match an allowed decision: ref ${ref ?? "(missing)"}`,
        );
        continue;
      }
    } else if (!hashMatch) {
      effectsOrphaned += 1;
      problems.push(
        ref === null || !refler.has(ref)
          ? `effect with no decision: ref ${ref ?? "(missing)"}`
          : `effect hash does not match its decision: ref ${ref}`,
      );
      continue;
    } else if (
      ref === null ||
      effectHash === null ||
      !effectClassBinds(ref, effectHash, effectClass, records)
    ) {
      effectsOrphaned += 1;
      problems.push(`effect-class-mismatch: ${ref ?? "(missing)"}`);
      continue;
    }
    let answeredKey: string | null;
    if (e.witnessClass === "third-party") {
      const coveredBy = thirdPartyKeys.find(key => thirdPartyReceiptCoversRow(e.receipt, e.row, key));
      if (coveredBy === undefined) {
        effectsOrphaned += 1;
        problems.push((opts.thirdPartyPublicKeyPems?.length ?? 0) === 0
          ? `third-party row ${ref ?? "(missing)"} unchecked: no pinned third-party key`
          : `third-party row ${ref ?? "(missing)"} receipt does not cover the row under an accepted pinned third-party key`);
        continue;
      }
      answeredKey = coveredBy;
      // Only the effect row is signed; resultHash has no third-party attestation.
    } else {
      answeredKey = coveringKey(e);
      if (answeredKey === null) {
        effectsOrphaned += 1;
        problems.push(effectProblem(e, ref));
        continue;
      }
    }
    effectsBound += 1;
    if (ref !== null) boundPrimaryRefs.add(ref);
    answered.push({ witnessClass: classOf(e), keyPem: answeredKey, ref });
  }
  const witnessTrust = witnessTrustOf(pinnedWitness, taken, sameCount, answered);
  const extract = extractRootConditions(
    answered,
    {
      record: recordKeys,
      checkpoint: checkpointKeys,
      effectPinned: pinnedEffect !== "",
      witnessPinned: pinnedWitness.length > 0,
    },
    statements,
  );

  const said = boundInputs(
    cut,
    files.inputs,
    records,
    problems,
    ({ approver, resultOf }) => typeof resultOf === "string" || (approver !== null && typeof approver === "object"),
  );
  // Decisions whose inputs say they are about a result, not a new allow.
  const resultMeta = new Map<string, ResultRecordMeta>();
  for (const [ref, { resultOf, resultClasses }] of said) {
    if (typeof resultOf === "string") resultMeta.set(ref, { resultOf, resultClasses });
  }
  const takeUps = takeUpsOf(attested, said, problems);
  const unbound = allowsWithoutEffect(
    attested,
    primarySeen,
    opts.boundaryAllowanceMs ?? DEFAULT_BOUNDARY_ALLOWANCE_MS,
    new Set(resultMeta.keys()),
    takeUps,
  );
  problems.push(...unbound.findings.map((ref) => `decision-without-effect ${ref}`));
  // The record is signed before the tool starts, so it is missing here, not late.
  for (const ref of takeUps.expected) {
    if (ran.has(ref) && !takeUps.at.has(ref)) problems.push(`effect-without-take-up ${ref}`);
  }
  const resultHashByRef = new Map<string, string>();
  const effectClassByRef = new Map<string, string>();
  for (const e of effectRows) {
    if (typeof e.row?.ref !== "string") continue;
    if (e.row.effectClass === "duplicate-effect") continue;
    if (typeof e.resultHash === "string") resultHashByRef.set(e.row.ref, e.resultHash);
    if (typeof e.row.effectClass === "string") {
      effectClassByRef.set(e.row.ref, e.row.effectClass);
    }
  }
  // A result record is a statement about a call, not an allow that needs its
  // own effect row. Besides resultOf / requestHash, the decision is allow or
  // deny, an allow repeats that hash as effectHash, a deny carries none,
  // returnedHash is 64 lowercase hex, counts are integers (masked/withheld
  // positive, transcribed ≥ 0), subject matches the named call's effectClass
  // (`:threw` allowed), and at most one result record names a call. Any of
  // those failing is `result-record-mismatch <ref>`.
  const namedByCall = new Map<string, string[]>();
  for (const [ref, meta] of resultMeta) {
    const list = namedByCall.get(meta.resultOf) ?? [];
    list.push(ref);
    namedByCall.set(meta.resultOf, list);
  }
  for (const rec of attested) {
    const ref = rec.claims.ref;
    if (typeof ref !== "string") continue;
    const meta = resultMeta.get(ref);
    if (meta === undefined) continue;
    if (
      resultRecordIsMismatch(
        rec,
        meta,
        resultHashByRef,
        effectClassByRef,
        (namedByCall.get(meta.resultOf) ?? []).length,
        // No ledger holds a transition record yet, so every record's regime is classic.
        CLASSIC_PROFILE,
      )
    ) {
      problems.push(`result-record-mismatch ${ref}`);
    }
  }

  const indexed = indexStatement(dir, cut, refler);
  const effectCompleteness = noteEffectCompleteness(indexed.effectRefs, boundPrimaryRefs, problems);
  const inputs = inputsStatement(cut, files.inputs, records, problems);
  problems.push(...indexed.problems, ...tailed.problems);
  const stated = controlStatement(records);
  problems.push(...stated.violations);
  const anchorKeyPem = opts.anchorPublicKeyPem?.trim() ?? "";
  if (opts.requireAnchored && anchorKeyPem === "") {
    problems.push("require-anchored needs the service key: receipts are checked only under a key the reader supplies");
  }
  const anchors = anchorStatement(
    dir,
    cut,
    tailed.verified,
    anchorKeyPem,
    problems,
    opts.requireAnchored
      ? { graceMs: opts.anchorGraceMs ?? DEFAULT_ANCHOR_GRACE_MS, nowMs: opts.nowMs ?? Date.now() }
      : null,
  );

  const unused = new Set(unbound.unused);
  const allowExpectsRow = attested.some(
    ({ claims: { decision, ref } }) => decision === "allow" && typeof ref === "string" && !resultMeta.has(ref) && !unused.has(ref),
  );
  const complete = completenessOf(allowExpectsRow);
  const scopeMatters = allowExpectsRow || effectRows.some((row) => row.receipt !== undefined);
  const conditions = [
    ...extract.conditions,
    ...complete.conditions,
    ...auditScopeConditions(opts, scopeMatters),
    ...tailed.conditions,
  ];
  if (opts.requireUnconditional && conditions.length > 0) {
    problems.push(`guarantee-conditional: ${[...new Set(conditions.map((c) => c.code))].join(", ")}`);
  }

  const ok =
    problems.length === 0 && signaturesInvalid === 0 && chainBreakAt === null && effectsOrphaned === 0;
  const models = modelsFromInputs(cut, files.inputs, records);

  return {
    ok,
    directory: dir,
    decisions: records.length,
    effects,
    signaturesValid,
    signaturesInvalid,
    chainBreakAt,
    effectsBound,
    effectsOrphaned,
    effectsDeferred: unbound.deferred,
    ...(unbound.unused.length > 0 ? { approvalsUnused: unbound.unused } : {}),
    trust,
    effectTrust,
    witnessTrust,
    checkpointTrust: tailed.checkpointTrust,
    index: indexed.index,
    effectCompleteness,
    tail: tailed.tail,
    control: stated.control,
    inputs,
    anchors,
    problems,
    attestedDecisions: attested,
    attestedCheckpoints: tailed.attestedRows,
    guarantee: conditions.length > 0 ? "conditional" : "unconditional",
    conditions,
    extractRoots: extract.extractRoots,
    completeness: complete.completeness,
    ...(models.length > 0 ? { models } : {}),
  };
}
