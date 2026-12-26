/**
 * `verax verify <stateDir>` — read a ledger back without a body.
 *
 * The command exists for the moment a customer stops being a customer. A
 * ledger that only the vendor's running service can read is not evidence a
 * buyer holds; it is evidence they rent. This reads the directory on its own,
 * with nothing listening and nothing on the network, and says what still
 * holds together.
 *
 * It refuses to flatten four separate questions into one word. Signatures,
 * the chain, the binding between effects and decisions, and — the one worth
 * the most — **which key** answered. Verifying against the key lying in the
 * same directory proves the files agree with each other and nothing else;
 * that line is printed every time, not buried in a flag.
 * Third-party extracts require reader-held --third-party-key <file> pins
 * (repeatable). Their signed row binds to its decision, but resultHash is
 * unattested. A record, effect, witness or checkpoint key cannot be a
 * third-party pin. `--independence <file>` states that a pinned third-party
 * key belongs to an independent party; `--require-unconditional` fails a run
 * whose guarantee is conditional. `--decider`, `--channel` and `--window`
 * state which audit this reading is. Left unset, they are conditions, not
 * a default of the writer's own ids. `--legacy-epochs-until <endMs>` is the
 * reader's statement that leading epoch-0 checkpoints up to that bound were
 * written before the witness counted epochs.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { modelIncidentLine, modelIncidentRecord, readModelIncidents } from "./model-incident.ts";

import {
  readLedgerAtOneMoment,
  terminalLines,
  terminalText,
  verifyLedger,
  type LedgerMoment,
  type VerifyOptions,
  type VerifyResult,
} from "@verax-ai/proxy";
import { verifyApprovalSignatures, type ApprovalSignatureReport } from "./approval-signature.ts";
import { escapeOperatorLine } from "./downstream-pin.ts";
import { verifyControlSignatures, type ControlSignatureReport } from "./control-signature.ts";
import { directoryAccess, unreadableSentence } from "./install.ts";
import { readStartSummary, startLines, type StartSummary } from "./heartbeat.ts";
import { credentialsPath } from "./operator-credentials.ts";
import { parseLegacyEpochsUntilMs, readKeyFile } from "./reader-options.ts";

export const EX_VERIFY_FAILED = 1;

function usage(): string {
  return [
    "usage: verax verify <stateDir> [--key <public.pem>] [--effect-key <public.pem>] [--witness-key <public.pem>]... [--checkpoint-key <public.pem>] [--anchor-key <public.pem> [--require-anchored [--anchor-grace-ms <n>]]] [--decider <id>] [--channel <id>] [--window <startMs>/<endMs>] [--legacy-epochs-until <endMs>] [--independence <file>] [--require-unconditional] [--require-signed-starts] [--operator-credentials <file>] [--json]",
    "",
    "  <stateDir>        the directory holding decisions.jsonl and effects.jsonl",
    "  --key <file>      verify decision records against a public key you hold,",
    "                    instead of the one the records carry. This is the",
    "                    difference between 'these files agree with each other'",
    "                    and 'these files were signed by the key I was given'.",
    "  --effect-key <file>",
    "                    verify self effect rows against a public key you hold,",
    "                    instead of one key taken from the first self row. Same",
    "                    distinction as --key, for the effect signer. When this",
    "                    is set and the ledger has a same-org row, --witness-key",
    "                    is required too.",
    "  --witness-key <file>",
    "                    verify same-org effect rows against a public key you",
    "                    hold (repeatable): each row must verify under one of",
    "                    them. The witness signs effect extracts under",
    "                    keys/witness-extract.public.pem and checkpoints under",
    "                    keys/witness.public.pem; a ledger written before it",
    "                    had the extract key holds rows under that one key, so",
    "                    a ledger across the change needs both. Without this",
    "                    flag one key is taken from the first same-org row, or",
    "                    two when the rows switch once from the key of a",
    "                    checkpoint that verified to a key no other role holds.",
    "                    Agreement is not trust, the same as --key. When this",
    "                    is set and the ledger has a self row, --effect-key is",
    "                    required too.",
    "  --third-party-key <file>",
    "                    pin a downstream effect-extract signer (repeatable).",
    "                    No key is taken from a third-party row. Its resultHash",
    "                    is not attested. Body record/effect/witness/checkpoint",
    "                    keys refuse.",
    "  --independence <file>",
    "                    your statement that a --third-party-key belongs to an",
    "                    independent party (repeatable): JSON with publicKeyPem,",
    "                    party and independent. Without one for a key, its rows",
    "                    carry extract-independence-unstated.",
    "  --checkpoint-key <file>",
    "                    verify every checkpoint row against a public key you",
    "                    hold, instead of one key taken from the checkpoint",
    "                    file. Same distinction as --key, for the witness.",
    "  --anchor-key <file>",
    "                    check the transparency-service receipts in",
    "                    checkpoint-anchors.jsonl under this service key. A",
    "                    receipt names no key of its own, so without this flag",
    "                    the receipts are counted and not checked.",
    "  --require-anchored",
    "                    every checkpoint whose window ended more than the",
    "                    grace ago must have a receipt that verifies under",
    "                    --anchor-key; one without is checkpoint-not-anchored.",
    "                    A receipt deleted from the directory is named instead",
    "                    of passing. Needs --anchor-key.",
    "  --anchor-grace-ms <n>",
    "                    the grace for --require-anchored, in milliseconds",
    "                    (default 600000, ten minutes).",
    "  --decider <id>    the Decider this audit is of, compared with each",
    "                    extract's deciderId. Not the decision record's decider.",
    "                    Left out, the reading reports unstated-audit-scope.",
    "  --channel <id>    the channel this audit is of, compared with each",
    "                    extract's channelId. Left out, the same condition.",
    "  --window <startMs>/<endMs>",
    "                    the half-open period under audit. A per-row extract",
    "                    is in scope when its own window lies inside this one.",
    "                    Left out, the reading reports unstated-audit-window.",
    "                    The end must be after the start.",
    "  --legacy-epochs-until <endMs>",
    "                    you vouch that the leading run of epoch-0 checkpoints",
    "                    was written before the witness counted epochs. A run",
    "                    whose every endMs is at most this bound is the",
    "                    condition legacy-checkpoint-epochs instead of the",
    "                    problem checkpoint-epoch-equivocation: epoch 0. endMs",
    "                    does not prove which writer made a checkpoint.",
    "  --require-unconditional",
    "                    a conditional guarantee becomes the problem",
    "                    guarantee-conditional: <codes>, so the run fails.",
    "                    Without it a condition never changes the exit code.",
    "  --require-signed-starts",
    "                    every row of starts.jsonl must be a signed start row.",
    "                    An unsigned row is start-row-unsigned, a line that",
    "                    cannot be read is start-row-unreadable, and a ledger",
    "                    with no start row is start-rows-missing. For a ledger",
    "                    you know was written by a body that signs its starts:",
    "                    a signed row with its signature removed otherwise",
    "                    reads as one written before signing.",
    "  --operator-credentials <file>",
    "                    verify HTTP approval signatures against this operator",
    "                    credential file, instead of operator-credentials.json",
    "                    in the state directory. A CLI approval is unsigned and",
    "                    is counted as such. Same distinction as --key.",
    "  --json            machine-readable result on stdout",
    "",
    "Exit code is 0 when the ledger verifies and 1 when it does not.",
  ].join("\n");
}

/** Lines a person reads. The trust line is never omitted. */
const APPROVAL_NOT_CHECKED: ApprovalSignatureReport = {
  ok: true,
  signedVerified: 0,
  signedFailed: 0,
  signedAfterRemoval: 0,
  unsignedHttp: 0,
  cli: 0,
  unreadLines: 0,
  line: "approval signatures  not checked",
  trustSource: "none",
  trustNote: "approval signatures were not checked",
};

const CONTROL_NOT_CHECKED: ControlSignatureReport = {
  ok: true,
  signedVerified: 0,
  signedFailed: 0,
  signedAfterRemoval: 0,
  unsignedHttp: 0,
  cli: 0,
  file: 0,
  integrity: 0,
  unreadLines: 0,
  line: "control signatures   not checked",
  trustSource: "none",
  trustNote: "control signatures were not checked",
};

/**
 * The line a reader stops at. A bare VERIFIED reads as "not tampered with", so
 * no run prints it: the files alone never show that a newer checkpoint was
 * taken away together with its records and its receipt. The line names the first
 * thing that was not checked: a key that came from the files, records after the
 * newest checkpoint, and last the rollback. A conditional guarantee is named
 * on every VERIFIED line, `conditional: <first code>[ and N more]`. The exit
 * code and `--json` are unchanged.
 */
/** The line `verax verify` ends on. Shared with `verax report`. */
export function verdictLine(
  r: VerifyResult,
  approval: ApprovalSignatureReport,
  control: ControlSignatureReport,
): string {
  if (!r.ok) return "NOT VERIFIED";
  const codes = conditionCodes(r);
  const conditional =
    codes.length === 0 ? "" : `; conditional: ${codes[0]}${codes.length > 1 ? ` and ${codes.length - 1} more` : ""}`;
  return `VERIFIED (${unverifiedPart(r, approval, control)}${conditional})`;
}

/** Distinct condition codes, in the order the result lists them. */
function conditionCodes(r: VerifyResult): string[] {
  return [...new Set((r.conditions ?? []).map((c) => c.code))];
}

/** The first thing a VERIFIED run did not check. */
function unverifiedPart(
  r: VerifyResult,
  approval: ApprovalSignatureReport,
  control: ControlSignatureReport,
): string {
  const fromFiles =
    [r.trust, r.effectTrust, r.witnessTrust, r.checkpointTrust].some((trust) => trust?.source === "in-ledger") ||
    approval.trustSource === "in-ledger" ||
    control.trustSource === "in-ledger";
  if (fromFiles || r.trust.source !== "pinned") return "internal consistency only";
  const { checkpoint } = r.tail;
  if (!checkpoint) return "tail not covered: no checkpoint";
  if (checkpoint.receiptCount === null || checkpoint.ledgerHoldsRecord !== true) {
    return "tail not covered: the newest checkpoint does not reach a known record";
  }
  const after = r.decisions - checkpoint.receiptCount;
  if (after > 0) return `tail not covered: ${after} record(s) after the newest checkpoint`;
  if (r.anchors.verified === 0) {
    return r.anchors.receipts > 0 && !r.anchors.checked
      ? "rollback not checked: anchor receipts not checked"
      : "rollback not checked: no anchored checkpoint";
  }
  return "rollback not checked: the anchor service was not asked for a newer checkpoint";
}

/**
 * `effectCompleteness` keeps its values for JSON readers. The printed line
 * says what it is: a cross-check against the unsigned `index.jsonl`.
 */
function indexCrossCheckLine(effectCompleteness: string): string {
  return effectCompleteness === "effect completeness checked"
    ? "index cross-check: each effect index.jsonl marks was compared with the bound effect rows; the index is unsigned"
    : "index cross-check: not done; no readable index.jsonl";
}

function completenessLine(r: VerifyResult): string {
  return r.completeness?.source === "single-row-only"
    ? "effect completeness: single-row extracts only; nothing signed states which allows should have a row"
    : "effect completeness: no attested allow, so no effect row is expected";
}

function extractRootsLine(r: VerifyResult): string {
  const roots = r.extractRoots ?? [];
  if (roots.length === 0) return "extract roots none";
  return `extract roots ${roots
    .map(
      (root) =>
        `${root.witnessClass}: ${root.rows} row(s), ${root.windows} window(s), key ${root.source}` +
        (root.sharesDeciderKey === null ? "" : `, shares the ${root.sharesDeciderKey} key`),
    )
    .join("; ")}`;
}

export type CompletedVerify = {
  result: VerifyResult;
  approval: ApprovalSignatureReport;
  control: ControlSignatureReport;
  starts: StartSummary;
  verdict: string;
};

export type CompleteVerifyOptions = {
  credentialsFile?: string;
  requireSignedStarts?: boolean;
  /** When set, start rows are checked under this pinned record key. */
  pinnedPublicKeyPem?: string;
  /**
   * How to name a thrown error as a problem line. `verax verify` keeps the
   * raw message; `verax report` maps to a short class.
   */
  problemFromThrown?: (err: unknown, fallback: string) => string;
  /**
   * When true, a throw from reading starts becomes a problem on the result
   * instead of escaping. The report uses this; verify lets it throw.
   */
  catchStartErrors?: boolean;
  /** The moment `result` is about. Without it the files are read as they are by now. */
  cut?: LedgerMoment;
};

/**
 * The ledger as it was at one moment, with the files next to it that `verax
 * verify` and `verax report` read. Passkeys the reader states stand in for
 * those of the directory, which are then not looked at.
 */
export function readStateAtOneMoment<R>(dir: string, read: (cut: LedgerMoment) => Promise<R>, credentialsFile?: string): Promise<R> {
  return readLedgerAtOneMoment(dir, read, [credentialsFile ?? credentialsPath(dir), join(dir, "starts.jsonl")]);
}

function defaultProblemFromThrown(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

/**
 * Approval signatures, control signatures and the start summary, folded into
 * `result.ok` / `problems`, then the verdict line. Both `verax verify` and
 * `verax report` call this so a change to one path cannot leave the other
 * behind with every test still green.
 */
export async function completeVerify(
  dir: string,
  result: VerifyResult,
  opts: CompleteVerifyOptions = {},
): Promise<CompletedVerify> {
  const problemFromThrown = opts.problemFromThrown ?? defaultProblemFromThrown;
  const { cut } = opts;
  const signatureOpts = { ...(opts.credentialsFile ? { credentialsFile: opts.credentialsFile } : {}), ...(cut ? { cut } : {}) };
  const startOpts = { requireSigned: opts.requireSignedStarts === true, ...(cut ? { cut } : {}) };
  let next = result;

  let approval: ApprovalSignatureReport;
  try {
    approval = await verifyApprovalSignatures(dir, signatureOpts);
  } catch (err) {
    const problem = problemFromThrown(err, "approval signatures could not be read");
    approval = { ...APPROVAL_NOT_CHECKED, ok: false, trustNote: problem };
    next = { ...next, ok: false, problems: [...next.problems, problem] };
  }
  if (approval.signedFailed > 0) {
    next = {
      ...next,
      ok: false,
      problems: [...next.problems, `approval signatures: ${approval.signedFailed} did not verify`],
    };
  }
  if (approval.signedAfterRemoval > 0) {
    next = {
      ...next,
      ok: false,
      problems: [...next.problems, `approval signatures: ${approval.signedAfterRemoval} signed after removal`],
    };
  }

  let control: ControlSignatureReport;
  try {
    control = await verifyControlSignatures(dir, signatureOpts);
  } catch (err) {
    const problem = problemFromThrown(err, "control signatures could not be read");
    control = { ...CONTROL_NOT_CHECKED, ok: false, trustNote: problem };
    next = { ...next, ok: false, problems: [...next.problems, problem] };
  }
  if (control.signedFailed > 0) {
    next = {
      ...next,
      ok: false,
      problems: [...next.problems, `control signatures: ${control.signedFailed} did not verify`],
    };
  }
  if (control.signedAfterRemoval > 0) {
    next = {
      ...next,
      ok: false,
      problems: [...next.problems, `control signatures: ${control.signedAfterRemoval} signed after removal`],
    };
  }

  const startKeyPem = opts.pinnedPublicKeyPem ?? next.trust.publicKeyPem ?? null;
  const startTrust = opts.pinnedPublicKeyPem ? "pinned" : "in-ledger";
  let starts: StartSummary;
  if (opts.catchStartErrors) {
    try {
      starts = readStartSummary(dir, startKeyPem, startTrust, startOpts);
      if (starts.problems.length > 0) {
        next = { ...next, ok: false, problems: [...next.problems, ...starts.problems] };
      }
    } catch (err) {
      const problem = problemFromThrown(err, "start-summary-unreadable");
      next = { ...next, ok: false, problems: [...next.problems, problem] };
      starts = {
        count: 0,
        largestGapMs: null,
        missingPreviousBeat: [],
        unsigned: false,
        signed: 0,
        signedVerified: 0,
        startKey: startKeyPem ? startTrust : "none",
        problems: [problem],
        warnings: [],
        downstream: [],
      };
    }
  } else {
    starts = readStartSummary(dir, startKeyPem, startTrust, startOpts);
    if (starts.problems.length > 0) {
      next = { ...next, ok: false, problems: [...next.problems, ...starts.problems] };
    }
  }

  return {
    result: next,
    approval,
    control,
    starts,
    verdict: verdictLine(next, approval, control),
  };
}

/** Shown only in text, and only when a second verifyLedger run accepts the older epochs. */
export const LEGACY_EPOCH_NOTE =
  "Versions before 0.14.0 wrote epoch 0 on every checkpoint, so an older ledger can fail in this way. The same problems can also mean that checkpoints were replaced or removed. Compare your own upgrade records and the checkpoints you kept first. Only if they confirm that history, state the time the older witness stopped with --legacy-epochs-until <endMs>. That is your statement, not proof.";

export function renderVerify(
  r: VerifyResult,
  approval: ApprovalSignatureReport = APPROVAL_NOT_CHECKED,
  control: ControlSignatureReport = CONTROL_NOT_CHECKED,
  starts?: StartSummary,
  modelIncidents: readonly string[] = [],
  legacyEpochNote?: string,
): string {
  const lines: string[] = [];
  lines.push(`ledger        ${r.directory}`);
  lines.push(`decisions     ${r.decisions}`);
  lines.push(`effects       ${r.effects} (${r.effectsBound} bound to a decision, ${r.effectsOrphaned} with none)`);
  if (r.effectsDeferred.length > 0) {
    lines.push(
      `deferred      ${r.effectsDeferred.length} allow(s) with no effect row yet, within the boundary allowance of the newest record (boundary-deferred, a warning): ${r.effectsDeferred.join(", ")}`,
    );
  }
  if (r.approvalsUnused !== undefined) {
    lines.push(`approvals     ${r.approvalsUnused.length} approved call(s) not used, so their tool never started (--json lists them)`);
  }
  lines.push(`signatures    ${r.signaturesValid} verify, ${r.signaturesInvalid} do not`);
  lines.push(`chain         ${r.chainBreakAt === null ? "unbroken" : `breaks at record ${r.chainBreakAt}`}`);
  lines.push(
    `verified with ${
      r.trust.source === "pinned"
        ? "a key you supplied"
        : r.trust.source === "in-ledger"
          ? "the key carried in these files"
          : "no key"
    }`,
  );
  lines.push(`              ${r.trust.note}`);
  lines.push(
    `effects with ${
      r.effectTrust.source === "pinned"
        ? "a key you supplied"
        : r.effectTrust.source === "in-ledger"
          ? "the key carried in these files"
          : "no key"
    }`,
  );
  lines.push(`              ${r.effectTrust.note}`);
  const witnessTrust = r.witnessTrust ?? {
    source: "none" as const,
    publicKeyPem: null,
    note: "no same-org effects, so no witness key was used",
  };
  const witnessKeys = witnessTrust.keys?.length ?? 0;
  lines.push(
    `same-org with ${
      witnessTrust.source === "pinned"
        ? witnessKeys > 1
          ? `${witnessKeys} keys you supplied`
          : "a key you supplied"
        : witnessTrust.source === "in-ledger"
          ? witnessKeys > 1
            ? `${witnessKeys} keys carried in these files`
            : "the key carried in these files"
          : "no key"
    }`,
  );
  lines.push(`              ${witnessTrust.note}`);
  lines.push(
    `checkpoints with ${
      r.checkpointTrust.source === "pinned"
        ? "a key you supplied"
        : r.checkpointTrust.source === "in-ledger"
          ? "the key carried in these files"
          : "no key"
    }`,
  );
  lines.push(`              ${r.checkpointTrust.note}`);
  lines.push(r.index.line);
  lines.push(indexCrossCheckLine(r.effectCompleteness));
  lines.push(completenessLine(r));
  lines.push(extractRootsLine(r));
  lines.push(r.inputs.line);
  for (const model of r.models ?? []) {
    const digest = model.digest === null ? "none" : model.digest;
    const expected = model.expectedDigest === undefined ? "" : ` expected ${model.expectedDigest}`;
    lines.push(escapeOperatorLine(`model ${model.ref} ${model.id} digest ${digest} ${model.source}${expected}`));
  }
  for (const incident of modelIncidents) lines.push(incident);
  if (r.tail.checkpoint) {
    const head = r.tail.checkpoint.chainHeadHash ?? "(no head hash)";
    const holds =
      r.tail.checkpoint.ledgerHoldsRecord === null
        ? "no head hash to look up"
        : r.tail.checkpoint.ledgerHoldsRecord
          ? "ledger holds that record"
          : "ledger does not hold that record";
    const covered =
      r.tail.checkpoint.receiptCount === null
        ? "no record count"
        : `${r.tail.checkpoint.receiptCount} record(s)`;
    lines.push(`checkpoint    newest covers ${covered}, head ${head}, ${holds}`);
  }
  lines.push(r.tail.line);
  lines.push(r.control.line);
  for (const warning of r.control.warnings) lines.push(`warning       ${warning}`);
  lines.push(r.anchors.line);
  lines.push(approval.line);
  lines.push(`              ${approval.trustNote}`);
  // Halt and resume signatures are checked under the same operator key.
  lines.push(control.line);
  if (starts) lines.push(...startLines(starts));
  if (r.problems.length > 0) {
    lines.push("");
    lines.push("problems:");
    for (const p of r.problems.slice(0, 50)) lines.push(`  - ${p}`);
    if (r.problems.length > 50) lines.push(`  ... and ${r.problems.length - 50} more`);
  }
  const codes = conditionCodes(r);
  lines.push(`guarantee     ${codes.length === 0 ? "unconditional" : `conditional: ${codes.join(", ")}`}`);
  lines.push("");
  if (legacyEpochNote) {
    lines.push(legacyEpochNote);
    lines.push("");
  }
  lines.push(verdictLine(r, approval, control));
  // Escape before the join. verify reads a ledger someone else wrote, and a
  // line break in that text must not become a line of its own.
  return lines.map((line) => terminalText(line)).join("\n");
}

export async function runVerify(
  argv: readonly string[],
  out: (s: string) => void = (s) => process.stdout.write(`${s}\n`),
): Promise<number> {
  const args = [...argv];
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    out(usage());
    return args.length === 0 ? EX_VERIFY_FAILED : 0;
  }
  const json = args.includes("--json");
  let publicKeyPem: string | undefined;
  let effectPublicKeyPem: string | undefined;
  let checkpointPublicKeyPem: string | undefined;
  const readKeyFlag = (flag: string): { ok: true; pem?: string } | { ok: false } => {
    const at = args.indexOf(flag);
    if (at === -1) return { ok: true };
    const path = args[at + 1];
    if (!path || path.startsWith("-")) {
      out(`verify: ${flag} needs a file path`);
      return { ok: false };
    }
    const read = readKeyFile(path);
    if (!read.ok) {
      if (read.reason === "empty") {
        out(`verify-key-empty: ${flag}`);
        return { ok: false };
      }
      out(terminalText(`verify: cannot read key file ${path}`));
      return { ok: false };
    }
    args.splice(at, 2);
    return { ok: true, pem: read.text };
  };
  const recordKey = readKeyFlag("--key");
  if (!recordKey.ok) return EX_VERIFY_FAILED;
  publicKeyPem = recordKey.pem;
  const effectKey = readKeyFlag("--effect-key");
  if (!effectKey.ok) return EX_VERIFY_FAILED;
  effectPublicKeyPem = effectKey.pem;
  const witnessPublicKeyPems: string[] = [];
  while (args.includes("--witness-key")) {
    const key = readKeyFlag("--witness-key");
    if (!key.ok) return EX_VERIFY_FAILED;
    if (key.pem) witnessPublicKeyPems.push(key.pem);
  }
  const thirdPartyPublicKeyPems: string[] = [];
  while (args.includes("--third-party-key")) {
    const key = readKeyFlag("--third-party-key");
    if (!key.ok) return EX_VERIFY_FAILED;
    if (key.pem) thirdPartyPublicKeyPems.push(key.pem);
  }
  const checkpointKey = readKeyFlag("--checkpoint-key");
  if (!checkpointKey.ok) return EX_VERIFY_FAILED;
  checkpointPublicKeyPem = checkpointKey.pem;
  const anchorKey = readKeyFlag("--anchor-key");
  if (!anchorKey.ok) return EX_VERIFY_FAILED;
  const anchorPublicKeyPem = anchorKey.pem;
  const requireAt = args.indexOf("--require-anchored");
  const requireAnchored = requireAt !== -1;
  if (requireAnchored) args.splice(requireAt, 1);
  let anchorGraceMs: number | undefined;
  const graceAt = args.indexOf("--anchor-grace-ms");
  if (graceAt !== -1) {
    const raw = args[graceAt + 1] ?? "";
    if (!/^[0-9]+$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
      out("verify: --anchor-grace-ms needs a whole number of milliseconds");
      return EX_VERIFY_FAILED;
    }
    anchorGraceMs = Number(raw);
    args.splice(graceAt, 2);
    if (!requireAnchored) {
      out("verify: --anchor-grace-ms is read only with --require-anchored");
      return EX_VERIFY_FAILED;
    }
  }
  if (requireAnchored && !anchorPublicKeyPem) {
    out("verify: --require-anchored needs --anchor-key: a receipt is checked only under a key you supply");
    return EX_VERIFY_FAILED;
  }
  const independenceStatements: { source: string; text: string | null }[] = [];
  while (args.includes("--independence")) {
    const at = args.indexOf("--independence");
    const path = args[at + 1];
    if (!path || path.startsWith("-")) {
      out("verify: --independence needs a file path");
      return EX_VERIFY_FAILED;
    }
    // A file that cannot be read is named by the verifier as an unreadable statement.
    let text: string | null = null;
    try {
      text = readFileSync(path, "utf8");
    } catch {
      text = null;
    }
    independenceStatements.push({ source: path, text });
    args.splice(at, 2);
  }
  const readStatedId = (flag: string): { ok: true; value?: string } | { ok: false } => {
    const at = args.indexOf(flag);
    if (at === -1) return { ok: true };
    const value = args[at + 1];
    if (!value || value.startsWith("-")) {
      out(`verify: ${flag} needs the ${flag === "--decider" ? "decider" : "channel"} id`);
      return { ok: false };
    }
    args.splice(at, 2);
    return { ok: true, value };
  };
  const statedDecider = readStatedId("--decider");
  if (!statedDecider.ok) return EX_VERIFY_FAILED;
  const statedChannel = readStatedId("--channel");
  if (!statedChannel.ok) return EX_VERIFY_FAILED;
  let auditWindow: { startMs: number; endMs: number } | undefined;
  const windowAt = args.indexOf("--window");
  if (windowAt !== -1) {
    const raw = args[windowAt + 1] ?? "";
    const match = /^(-?\d+)\/(-?\d+)$/.exec(raw);
    const startMs = match ? Number(match[1]) : Number.NaN;
    const endMs = match ? Number(match[2]) : Number.NaN;
    if (
      !match ||
      raw.startsWith("-") ||
      !Number.isSafeInteger(startMs) ||
      !Number.isSafeInteger(endMs) ||
      endMs <= startMs
    ) {
      out("verify: --window needs <startMs>/<endMs>, and the end must be after the start");
      return EX_VERIFY_FAILED;
    }
    auditWindow = { startMs, endMs };
    args.splice(windowAt, 2);
  }
  // The same rules as each half of --window: a safe integer, and not negative.
  let legacyEpochsUntilMs: number | undefined;
  const legacyAt = args.indexOf("--legacy-epochs-until");
  if (legacyAt !== -1) {
    const raw = args[legacyAt + 1] ?? "";
    const parsedBound = parseLegacyEpochsUntilMs(raw);
    if (!parsedBound.ok) {
      out("verify: --legacy-epochs-until needs <endMs>, a whole number of milliseconds");
      return EX_VERIFY_FAILED;
    }
    legacyEpochsUntilMs = parsedBound.value;
    args.splice(legacyAt, 2);
  }
  const unconditionalAt = args.indexOf("--require-unconditional");
  const requireUnconditional = unconditionalAt !== -1;
  if (requireUnconditional) args.splice(unconditionalAt, 1);
  const signedStartsAt = args.indexOf("--require-signed-starts");
  const requireSignedStarts = signedStartsAt !== -1;
  if (requireSignedStarts) args.splice(signedStartsAt, 1);
  let credentialsFile: string | undefined;
  const credentialsAt = args.indexOf("--operator-credentials");
  if (credentialsAt !== -1) {
    const path = args[credentialsAt + 1];
    if (!path || path.startsWith("-")) {
      out("verify: --operator-credentials needs a file path");
      return EX_VERIFY_FAILED;
    }
    try {
      const text = readFileSync(path, "utf8");
      if (text.trim() === "") {
        out("verify: operator credentials file is empty");
        return EX_VERIFY_FAILED;
      }
    } catch {
      out(terminalText(`verify: cannot read operator credentials file ${path}`));
      return EX_VERIFY_FAILED;
    }
    args.splice(credentialsAt, 2);
    credentialsFile = path;
  }
  // Every flag this command knows has been taken out of args by now. What is left is one
  // directory. A flag it does not know is refused, not dropped: `--require-anchord` used to
  // print VERIFIED over a checkpoint with no receipt.
  const rest = args.filter((a) => a !== "--json");
  const unknown = rest.find((a) => a.startsWith("-"));
  if (unknown !== undefined) {
    out(terminalText(`verify: unknown option ${unknown}`));
    return EX_VERIFY_FAILED;
  }
  if (rest.length > 1) {
    out(`verify: one ledger directory at a time, got ${rest.length}`);
    return EX_VERIFY_FAILED;
  }
  const dir = rest[0];
  if (!dir) {
    out(usage());
    return EX_VERIFY_FAILED;
  }
  if (directoryAccess(dir) === "unreadable") {
    out(terminalText(unreadableSentence(dir, "verify")));
    return 77;
  }
  const modelIncidents = readModelIncidents(dir, process.env.VERAX_KEYS_DIR);
  const modelIncidentLines = modelIncidents.map(modelIncidentLine);
  const modelIncidentJson = modelIncidents.map(modelIncidentRecord);

  const ledgerOpts: VerifyOptions = {
    thirdPartyPublicKeyPems,
    ...(publicKeyPem ? { publicKeyPem } : {}),
    ...(effectPublicKeyPem ? { effectPublicKeyPem } : {}),
    ...(witnessPublicKeyPems.length === 1
      ? { witnessPublicKeyPem: witnessPublicKeyPems[0] }
      : witnessPublicKeyPems.length > 1
        ? { witnessPublicKeyPem: witnessPublicKeyPems }
        : {}),
    ...(checkpointPublicKeyPem ? { checkpointPublicKeyPem } : {}),
    ...(anchorPublicKeyPem ? { anchorPublicKeyPem } : {}),
    ...(requireAnchored ? { requireAnchored } : {}),
    ...(anchorGraceMs !== undefined ? { anchorGraceMs } : {}),
    ...(independenceStatements.length > 0 ? { independenceStatements } : {}),
    ...(requireUnconditional ? { requireUnconditional } : {}),
    ...(statedDecider.value !== undefined ? { deciderId: statedDecider.value } : {}),
    ...(statedChannel.value !== undefined ? { channelId: statedChannel.value } : {}),
    ...(auditWindow !== undefined ? { auditWindow } : {}),
    ...(legacyEpochsUntilMs !== undefined ? { legacyEpochsUntilMs } : {}),
  };

  // Printed after the run that read one moment: a run on files that changed under it is dropped.
  let said = "";
  const code = await readStateAtOneMoment(dir, async (cut) => {
    let result: VerifyResult;
    try {
      result = await verifyLedger(dir, { ...ledgerOpts, cut });
    } catch (err) {
      const problem = err instanceof Error ? err.message : "ledger could not be read";
      const failed: VerifyResult = {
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
        trust: { source: "none", publicKeyPem: null, note: problem },
        effectTrust: { source: "none", publicKeyPem: null, note: problem },
        witnessTrust: { source: "none", publicKeyPem: null, note: problem },
        checkpointTrust: { source: "none", publicKeyPem: null, note: problem },
        index: { present: false, missing: 0, line: "index: none (cannot check for removed records)" },
        effectCompleteness: "effect completeness was not checked",
        tail: {
          line: "tail: no checkpoint; removing the newest records with their effects is not detectable from these files",
          checkpoint: null,
        },
        control: { line: "control: not checked", windows: 0, warnings: [] },
        inputs: { line: "inputs: not checked", matched: 0, missing: 0, mismatched: 0 },
        anchors: { line: "anchors: not checked", receipts: 0, verified: 0, checked: false },
        problems: [problem],
        attestedDecisions: [],
        attestedCheckpoints: [],
        guarantee: "unconditional",
        conditions: [],
        extractRoots: [],
        completeness: { source: "no-allows", windows: 0, coveredStartMs: null, coveredEndMs: null, rules: [] },
      };
      const starts = readStartSummary(dir, publicKeyPem ?? null, publicKeyPem ? "pinned" : "none", {
        requireSigned: requireSignedStarts,
        cut,
      });
      // attested* stay on the in-process result for report; --json matches main.
      const { attestedDecisions: _ad, attestedCheckpoints: _ac, ...failedPublic } = failed;
      const failedReport = {
        ...failedPublic,
        approvalSignatures: APPROVAL_NOT_CHECKED,
        controlSignatures: CONTROL_NOT_CHECKED,
        starts,
        ...(modelIncidentJson.length > 0 ? { modelIncidents: modelIncidentJson } : {}),
      };
      // Human lines are escaped in renderVerify. JSON keeps the breaks it wrote.
      said =
        json
          ? terminalLines(JSON.stringify(failedReport, null, 2))
          : renderVerify(failed, APPROVAL_NOT_CHECKED, CONTROL_NOT_CHECKED, starts, modelIncidentLines);
      return EX_VERIFY_FAILED;
    }
    const completed = await completeVerify(dir, result, {
      ...(credentialsFile ? { credentialsFile } : {}),
      requireSignedStarts,
      cut,
      ...(publicKeyPem ? { pinnedPublicKeyPem: publicKeyPem } : {}),
    });
    let legacyEpochNote: string | undefined;
    if (!json && legacyEpochsUntilMs === undefined && !completed.result.ok) {
      const problems = completed.result.problems;
      const onlyLegacyEpochProblems =
        problems.length > 0 &&
        problems.every(
          (problem) =>
            problem.startsWith("checkpoint-epoch-gap: ") || problem === "checkpoint-epoch-equivocation: epoch 0",
        );
      if (onlyLegacyEpochProblems) {
        try {
          const again = await verifyLedger(dir, {
            ...ledgerOpts,
            cut,
            legacyEpochsUntilMs: Number.MAX_SAFE_INTEGER,
          });
          if (again.ok && (again.conditions ?? []).some((condition) => condition.code === "legacy-checkpoint-epochs")) {
            legacyEpochNote = LEGACY_EPOCH_NOTE;
          }
        } catch {
          // The note is optional: a failed second run leaves the output unchanged.
        }
      }
    }
    // attested* stay on completed.result for report; --json matches main.
    const { attestedDecisions: _ad, attestedCheckpoints: _ac, ...publicResult } = completed.result;
    const reported = {
      ...publicResult,
      approvalSignatures: completed.approval,
      controlSignatures: completed.control,
      starts: completed.starts,
      ...(modelIncidentJson.length > 0 ? { modelIncidents: modelIncidentJson } : {}),
    };
    // Human lines are escaped in renderVerify. JSON keeps the breaks it wrote.
    said =
      json
        ? terminalLines(JSON.stringify(reported, null, 2))
        : renderVerify(
            completed.result,
            completed.approval,
            completed.control,
            completed.starts,
            modelIncidentLines,
            legacyEpochNote,
          );
    return completed.result.ok ? 0 : EX_VERIFY_FAILED;
  }, credentialsFile);
  out(said);
  return code;
}
