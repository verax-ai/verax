import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { canonical } from "@cedulon/core";
import { ledgerLineVerdict, listPieceFiles, readLedgerTailLines } from "@verax-ai/proxy";

function sha256Canonical(value: unknown): string {
  return createHash("sha256").update(canonical(value), "utf8").digest("hex");
}

/**
 * The inputs documents behind these decisions, keyed by ref, each checked
 * against the hash its decision recorded. inputs.jsonl is written in the
 * same order as decisions.jsonl, so the rows for a window of decisions sit
 * near its end: the file is read from there, and the read stops once every
 * ref has been seen. The newest row for a ref is the one that counts.
 * A line with a repeated member name is left out; `unreadLines` counts the
 * ones the read reached.
 */
export async function matchingInputsCounted(
  stateDir: string,
  decisions: { claims: { ref: string | null; inputsHash: string | null } }[],
): Promise<{ inputs: Record<string, unknown>; unreadLines: number }> {
  const wanted = new Map<string, string>();
  for (const d of decisions) {
    if (d.claims.ref && typeof d.claims.inputsHash === "string") wanted.set(d.claims.ref, d.claims.inputsHash);
  }
  const out: Record<string, unknown> = {};
  let unreadLines = 0;
  if (wanted.size === 0) return { inputs: out, unreadLines };
  const seen = new Set<string>();
  const pieces = [...listPieceFiles(stateDir)].reverse();
  for (const piece of pieces) {
    if (seen.size === wanted.size) break;
    const read = await readLedgerTailLines<{ ref?: unknown; inputs?: unknown }>(piece.inputs, (row) => {
      if (typeof row.ref !== "string" || seen.has(row.ref)) return "skip";
      const hash = wanted.get(row.ref);
      if (hash === undefined) return "skip";
      seen.add(row.ref);
      if (sha256Canonical(row.inputs) === hash) out[row.ref] = row.inputs;
      return seen.size === wanted.size ? "stop" : "skip";
    });
    unreadLines += read.unread;
  }
  return { inputs: out, unreadLines };
}

/** `matchingInputsCounted` for a caller that only shows the documents. */
export async function matchingInputs(
  stateDir: string,
  decisions: { claims: { ref: string | null; inputsHash: string | null } }[],
): Promise<Record<string, unknown>> {
  return (await matchingInputsCounted(stateDir, decisions)).inputs;
}

type InputsPrincipal = { brain?: unknown; iss?: unknown; tenant?: unknown; org?: unknown };

type Owner = { brain: string; iss?: string; tenant?: string; org?: string };

/**
 * The principal on the last inputs row for `ref`, and how many inputs lines
 * were left out for a repeated member name. A line left out may be the row
 * that names the owner, so a caller that decides who may read a ref treats
 * `unreadLines > 0` as an owner it cannot name.
 */
export async function inputsOwner(stateDir: string, ref: string): Promise<{ owner: Owner | null; unreadLines: number }> {
  let found: InputsPrincipal | null = null;
  let unreadLines = 0;
  for (const piece of listPieceFiles(stateDir)) {
    let text: string;
    try {
      text = await readFile(piece.inputs, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw err;
    }
    for (const line of text.split("\n")) {
      if (line === "") continue;
      if (ledgerLineVerdict(line) === "leave-out") {
        unreadLines += 1;
        continue;
      }
      const row = JSON.parse(line) as { ref?: string; inputs?: { principal?: InputsPrincipal } };
      if (row.ref === ref) found = row.inputs?.principal ?? null;
    }
  }
  if (!found || typeof found.brain !== "string") return { owner: null, unreadLines };
  return {
    owner: {
      brain: found.brain,
      ...(typeof found.iss === "string" ? { iss: found.iss } : {}),
      ...(typeof found.tenant === "string" ? { tenant: found.tenant } : {}),
      ...(typeof found.org === "string" ? { org: found.org } : {}),
    },
    unreadLines,
  };
}

/**
 * The owner of `ref`, or null when there is none to name. With a line left
 * out the owner cannot be named, so this is null: the tenant check, which
 * refuses a ref with no owner, then refuses it.
 */
export async function inputsPrincipal(stateDir: string, ref: string): Promise<Owner | null> {
  const read = await inputsOwner(stateDir, ref);
  return read.unreadLines > 0 ? null : read.owner;
}
