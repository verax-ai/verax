/**
 * The reads that hand out the whole ledger: every tenant's decisions, the
 * inputs that name their principals, the approvals that carry spend
 * arguments. The listener decides who may ask, and with which method;
 * nothing here reads a bearer or a session.
 */
import type { Server, ServerResponse } from "node:http";

import { approvalDispatchArgs, explain, loadApprovalLinesFromDir, type ApprovalRow, type LedgerCounts } from "@verax-ai/proxy";

import { agentsWindow } from "./agents.ts";
import { heldOnDisk } from "./approval-bound.ts";
import { send } from "./http-io.ts";
import { matchingInputs } from "./inputs-read.ts";
import { readInventoryFile } from "./inventory-file.ts";
import { readPolicySnapshots } from "./policy-store.ts";
import type { createBodyServices } from "./wiring.ts";

export type AuditRequest = {
  res: ServerResponse;
  url: URL;
  stateDir: string;
  inventoryFile: string | null | undefined;
  services: ReturnType<typeof createBodyServices>;
};

export const CONTEST_PATH = "/api/contest/";

/**
 * Amount, currency and payee on a ledger approval are the arguments only when
 * those arguments still hash to the signed request on the defer. Otherwise
 * the copies are left off and the row is marked unbound. The rule's words are
 * the signed policy's, not the row's. `principalBound` says the agent's name
 * was held to the signed record too: `bound` meant the request alone up to
 * 0.13.1.
 */
async function approvalsForLedger(stateDir: string, ledger: AuditRequest["services"]["ledger"]): Promise<{
  rows: Array<Omit<ApprovalRow, "amount" | "currency" | "payee"> & {
    bound: boolean;
    principalBound: boolean;
    amount?: unknown;
    currency?: unknown;
    payee?: unknown;
  }>;
  unreadLines: number;
  readAtMs: number;
}> {
  const heldBy = await heldOnDisk(stateDir);
  // After the ledger's files, which can take seconds, and before the rows: one that runs out in between is not called expired.
  const readAtMs = Date.now();
  const read = loadApprovalLinesFromDir(stateDir, ledger);
  return {
    readAtMs,
    unreadLines: read.unread,
    rows: read.rows.map((row) => {
      const held = heldBy(row);
      const shown = approvalDispatchArgs(row);
      if (held === null) {
        const { amount: _amount, currency: _currency, payee: _payee, ...rest } = row;
        return { ...rest, bound: false, principalBound: false, args: shown, ruleText: null };
      }
      return {
        ...row,
        bound: true,
        principalBound: held.principalBound,
        args: shown,
        ruleText: held.ruleText,
        amount: shown.amountMinor,
        currency: shown.currency,
        payee: shown.payee,
      };
    }),
  };
}

// Unbounded GET /api/ledger stringified ~690 MB at 200k rows and threw Invalid string length (HTTP 500).
const DEFAULT_LEDGER_LIMIT = 1000;
const MAX_LEDGER_LIMIT = 5000;

export function handleInventory(ctx: AuditRequest): void {
  send(ctx.res, 200, readInventoryFile(ctx.inventoryFile));
}

export async function handleAgents(ctx: AuditRequest): Promise<void> {
  const { res, url } = ctx;
  // The last day unless the caller names a window; the roster's
  // agents are on the list whether or not they acted in it.
  const now = Date.now();
  const fromRaw = url.searchParams.get("from");
  const toRaw = url.searchParams.get("to");
  const from = fromRaw === null ? now - 86_400_000 : Number(fromRaw);
  const to = toRaw === null ? now : Number(toRaw);
  if (!Number.isFinite(from) || !Number.isFinite(to)) {
    send(res, 400, { error: "bad-window" });
    return;
  }
  send(
    res,
    200,
    await agentsWindow({
      ledger: ctx.services.ledger,
      stateDir: ctx.stateDir,
      inventoryFile: ctx.inventoryFile,
      fromMs: from,
      toMs: to,
    }),
  );
}

export async function handleLedger(ctx: AuditRequest): Promise<void> {
  const { res, url, services, stateDir } = ctx;
  const limitRaw = url.searchParams.get("limit");
  const parsedLimit = limitRaw === null ? undefined : Number(limitRaw);
  if (parsedLimit !== undefined && (!Number.isFinite(parsedLimit) || parsedLimit < 0)) {
    send(res, 400, { error: "bad-window" });
    return;
  }
  const limit = parsedLimit === undefined ? DEFAULT_LEDGER_LIMIT : Math.min(MAX_LEDGER_LIMIT, Math.floor(parsedLimit));
  const rows = await ledgerRows(services.ledger, url.searchParams, limit);
  if ("error" in rows) {
    send(res, 400, rows);
    return;
  }
  const { decisions, effects, unread: ledgerUnreadLines, ...where } = rows;
  const hashes = [...new Set(decisions.map((d) => d.claims.policyHash))];
  const inputs = await matchingInputs(stateDir, decisions);
  const policies = readPolicySnapshots(stateDir, hashes);
  // Last, so that they are not old before the answer leaves.
  const approvals = await approvalsForLedger(stateDir, services.ledger);
  send(res, 200, {
    decisions,
    effects,
    policy: { hash: services.policyHash, document: services.policyDocument },
    policies,
    inputs,
    approvals: approvals.rows,
    // This clock, just before the held calls were read. Theirs runs out by it, and the reader's clock can be another one.
    readAtMs: approvals.readAtMs,
    // The body's own word that it sets `principalBound`. An older one hands
    // on whatever a row on disk says of itself, that name included.
    principalChecked: true,
    ...(approvals.unreadLines > 0 ? { unreadLines: approvals.unreadLines } : {}),
    ...(ledgerUnreadLines > 0 ? { ledgerUnreadLines } : {}),
    ...where,
    limit,
  });
}

/**
 * The rows a request names, by place or by stamp.
 *
 * `before=end` is the newest page. It and each page further up say in `older`
 * what to ask `before` next, and the newest page says in `newer` what to ask
 * `after` for what is written from then on. A reader that follows them meets
 * every row, whatever the clock did. `from` and `to` ask for a stretch of
 * time, and `more` says that the limit cut it.
 */
async function ledgerRows(ledger: AuditRequest["services"]["ledger"], query: URLSearchParams, limit: number) {
  const before = query.get("before");
  const after = query.get("after");
  if (before !== null || after !== null) {
    if ((before !== null && after !== null) || query.has("from") || query.has("to")) return { error: "bad-window" };
    const page = await ledger.page({
      limit,
      ...(before !== null && before !== "end" ? { before } : {}),
      ...(after !== null ? { after } : {}),
    });
    return page ?? { error: "bad-place" };
  }
  const from = Number(query.get("from") ?? "0");
  const to = Number(query.get("to") ?? String(Number.MAX_SAFE_INTEGER));
  if (!Number.isFinite(from) || !Number.isFinite(to)) return { error: "bad-window" };
  // The window is read from the end of the files, so a day costs a
  // day whatever the ledger's age. With a limit, the newest rows of
  // the window come back and `more` says the rest is there to ask for.
  const window = await ledger.decisionsWindowUnread(from, to, limit);
  const { rows: decisions, more, piecesTouched } = window;
  // The effects stamped in the window, and those of the decisions returned
  // that ended outside it. When the limit cut the window, the earliest stamp
  // returned is where the effects start.
  const effectsFrom = more && decisions.length > 0 ? Math.min(...decisions.map((d) => d.claims.timestampMs)) : from;
  const effects = await ledger.effectsWindowUnread(effectsFrom, to, window);
  return { decisions, effects: effects.rows, unread: window.unread + effects.unread, more, piecesTouched };
}

/** `POST /api/contest/<ref>`: the record behind a decision, read again now. */
export async function handleContest(ctx: AuditRequest): Promise<void> {
  const ref = decodeURIComponent(ctx.url.pathname.slice(CONTEST_PATH.length));
  const result = await explain(ctx.services.ledger, ref, await ctx.services.explainOpts());
  send(ctx.res, 200, { ...result, reAuditedAt: Date.now() });
}

/** The line a read of the ledger stopped at because a member is in it twice, or null for another fault. */
export function repeatedLedgerLine(err: unknown): string | null {
  const message = err instanceof Error ? err.message : "";
  return message.startsWith("ledger-line-repeated-member:") ||
    message.startsWith("approvals-line-repeated-member:") ||
    message.startsWith("inputs-line-repeated-member:")
    ? message
    : null;
}

/**
 * The ledger counts its own lines as it writes them; asking it is free.
 * Reading both files back to count them was one second per call on a
 * 100k-decision ledger, five times a minute for as long as a panel was open.
 * When the active piece cannot be read back, the fallback below counts
 * the merged files; it cannot tell which rows sit in the active piece,
 * so the piece fields stay out of that degraded answer.
 */
export async function ledgerCounts(
  ledger: AuditRequest["services"]["ledger"],
): Promise<{ counted: LedgerCounts | Omit<LedgerCounts, "activeDecisions" | "pieces"> } | { unreadable: string }> {
  const counted = ledger.counts();
  if (counted) return { counted };
  try {
    const decisions = await ledger.decisions();
    const effects = await ledger.effects();
    const last = decisions[decisions.length - 1];
    return {
      counted: {
        decisions: decisions.length,
        effects: effects.length,
        lastDecisionMs: last ? last.claims.timestampMs : null,
      },
    };
  } catch (err) {
    const unreadable = repeatedLedgerLine(err);
    if (!unreadable) throw err;
    return { unreadable };
  }
}

/**
 * `GET /api/health` of the panel's listener: what its status tab draws, field
 * by field, and nothing else /healthz has for an audit token. A ledger that
 * cannot be counted is 503 and has no counts, since a zero would be one.
 */
/** What the panel says of how this body was set up, and what it tells a person who has no agent on it yet. */
export type SetupShown = {
  mode: "installed" | "local" | null;
  connect: { mcpUrl: string | null; tokenFile: string | null };
};

/**
 * Where an agent on this machine calls the body: the address it listens on,
 * and only when that is what its tokens are made for. Null otherwise, so that
 * nobody is shown an address where an agent would be refused.
 */
export function localMcpUrl(listening: ReturnType<Server["address"]>, audience: string): string | null {
  if (listening === null || typeof listening === "string") return null;
  const { address, port } = listening;
  if (address !== "127.0.0.1" && address !== "::1") return null;
  const origin = `http://${address === "::1" ? "[::1]" : address}:${port}`;
  const named = audience.endsWith("/") ? audience.slice(0, -1) : audience;
  return named === origin || named === `${origin}/mcp` ? `${origin}/mcp` : null;
}

export async function handleHealth(ctx: AuditRequest, downstream: readonly unknown[], setup: SetupShown): Promise<void> {
  const read = await ledgerCounts(ctx.services.ledger);
  const rest = { lock: ctx.services.ledger.lockStatus(), downstream, ...setup };
  if ("unreadable" in read) {
    send(ctx.res, 503, { ok: false, ledgerUnreadable: read.unreadable, ...rest });
    return;
  }
  const { decisions, effects, lastDecisionMs } = read.counted;
  const { unsettled } = ctx.services.ledger;
  send(ctx.res, unsettled ? 503 : 200, { ok: !unsettled, decisions, effects, lastDecisionMs, ...(unsettled ? { ledgerUnsettled: true } : {}), ...rest });
}

const REPEATED_MEMBER = [
  "checkpoint-line-repeated-member:",
  "ledger-line-repeated-member:",
  "approvals-line-repeated-member:",
  "inputs-line-repeated-member:",
];

/** The answer a read's own failures have by name, or null for a fault with none. */
export function auditFault(err: unknown): { status: number; error: string } | null {
  const message = err instanceof Error ? err.message : "";
  if (message.startsWith("explain-unknown-ref:")) return { status: 404, error: "unknown-ref" };
  if (REPEATED_MEMBER.some((name) => message.startsWith(name))) return { status: 409, error: message };
  if (err instanceof URIError) return { status: 400, error: "bad-request" };
  return null;
}
