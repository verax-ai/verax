import { useCallback, useEffect, useRef, useState } from "react";
import { parseInventory, type Inventory } from "@verax-ai/inventory";
import { Observatory, type Healthz, type LedgerError } from "./observatory/Observatory.tsx";
import { mergeRows, rowsFromActions } from "./audit-pack.ts";
import { loadDemoActions, loadDemoAgents, loadDemoApprovals, loadDemoReconcile } from "./observatory/demo.ts";
import { readLang, type Lang } from "./lang.ts";
import { mergeActions } from "./rail/merge.ts";
import { parseLedgerRows } from "./rail/parse.ts";
import type {
  AgentsAnswer,
  PendingApproval,
  PolicyBundle,
  RailAction,
  RailDecision,
  RailEffect,
  RailFinding,
} from "./rail/types.ts";
import type { ReconcileCardReport } from "./ReconcileCard.tsx";
import { StopSwitch, type HaltState, type SwitchOutcome } from "./StopSwitch.tsx";
import type { UpdateNoticeAnswer } from "./observatory/update-notice.ts";
import { panelCopy } from "./copy.ts";
import { approveWithPasskey } from "./approve-ceremony.ts";
import { resumeWithPasskey } from "./resume-ceremony.ts";
import { authorizedFetch, beginSession, restartCodeFlow, sessionIssueError, sessionScopes } from "./session.ts";

type RailStatus = "loading" | "ok" | "error" | "empty";

const STALE_MS = 30_000;
const REFRESH_MS = 5_000;
/** Rows per page. The newest page is what opens; older pages come on request. */
const PAGE = 200;
/**
 * How far behind the newest row held a poll starts. An effect lands a moment
 * after its decision, and a clock can be set back between two rows; a
 * minute of overlap catches both, and mergeActions folds the overlap away.
 */
const POLL_OVERLAP_MS = 60_000;
const END_OF_TIME = 9_999_999_999_999;

type LedgerBody = {
  decisions?: unknown[];
  effects?: unknown[];
  policies?: Record<string, PolicyBundle["document"]>;
  policy?: PolicyBundle;
  inputs?: Record<string, import("./rail/types.ts").RailInputs>;
  approvals?: PendingApproval[];
  more?: unknown;
};

function rowsOf(body: LedgerBody): RailAction[] {
  const decisions = Array.isArray(body.decisions) ? (body.decisions as RailDecision[]) : [];
  const effects = Array.isArray(body.effects) ? (body.effects as RailEffect[]) : [];
  return parseLedgerRows(decisions, effects, body.policies ?? null, body.inputs ?? null);
}

function wantDemo(): boolean {
  if (typeof window === "undefined") return false;
  return new URLSearchParams(window.location.search).get("demo") === "1";
}

async function readErrorBody(r: Response): Promise<string | null> {
  try {
    const errBody = (await r.json()) as { error?: unknown };
    return typeof errBody.error === "string" ? errBody.error : null;
  } catch {
    return null;
  }
}

/**
 * Audit doors (/api/ledger, /api/agents, /api/inventory, /api/update, /api/contest) answer
 * 403 scope-missing when the session has no verax:audit. Other 403s, including
 * origin-not-allowed and local-mode-operator-scope, are not this case.
 * /api/approve uses the same status for a missing verax:approve and is not an
 * audit door.
 */
function isAuditScopeMissing(status: number, detail: string | null): boolean {
  return status === 403 && detail === "scope-missing";
}

export function App() {
  const [status, setStatus] = useState<RailStatus>("loading");
  const [actions, setActions] = useState<RailAction[]>([]);
  const [demo, setDemo] = useState(false);
  const [error, setError] = useState<LedgerError | null>(null);
  const [lastReadMs, setLastReadMs] = useState<number | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [reconcileReport, setReconcileReport] = useState<ReconcileCardReport | null>(null);
  const [health, setHealth] = useState<Healthz>(null);
  const [pending, setPending] = useState<PendingApproval[]>([]);
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [canApprove, setCanApprove] = useState(false);
  // Whether the ledger goes on past the oldest row on screen.
  const [more, setMore] = useState(false);
  const [olderBusy, setOlderBusy] = useState(false);
  // The agents list is the body's reading of its ledger and roster; the
  // screen draws it, and says so when it could not be read.
  const [agents, setAgents] = useState<AgentsAnswer | null>(null);
  const [agentsFailed, setAgentsFailed] = useState(false);
  // The audit pack quotes these as /api/ledger gave them. The sample fills
  // them from the rows it already holds, and never asks the network.
  const [ledgerDecisions, setLedgerDecisions] = useState<unknown[]>([]);
  const [ledgerEffects, setLedgerEffects] = useState<unknown[]>([]);
  // Null until the body answers: an unknown switch is not drawn as "running".
  const [halt, setHalt] = useState<HaltState | null>(null);
  const [updateNotice, setUpdateNotice] = useState<UpdateNoticeAnswer | null>(null);
  const pollRef = useRef<() => Promise<void>>(async () => undefined);
  const passkeyHeld = useRef(false);
  const demoLive = useRef(false);
  const updateAsked = useRef(false);
  const showPasskey = useCallback(() => {
    if (wantDemo()) return;
    passkeyHeld.current = true;
    setStatus("error");
    setError({ code: "passkey" });
  }, []);

  const loadAgents = useCallback(async () => {
    try {
      const r = await authorizedFetch("/api/agents");
      if (!r.ok) {
        const detail = await readErrorBody(r);
        if (isAuditScopeMissing(r.status, detail)) showPasskey();
        setAgents(null);
        setAgentsFailed(true);
        return;
      }
      const body = (await r.json()) as AgentsAnswer;
      if (body && Array.isArray(body.agents)) {
        setAgents(body);
        setAgentsFailed(false);
      } else {
        setAgents(null);
        setAgentsFailed(true);
      }
    } catch {
      setAgents(null);
      setAgentsFailed(true);
    }
  }, [showPasskey]);

  const loadInventory = useCallback(async () => {
    try {
      const invRes = await authorizedFetch("/api/inventory");
      if (!invRes.ok) {
        const detail = await readErrorBody(invRes);
        if (isAuditScopeMissing(invRes.status, detail)) showPasskey();
        setInventory(null);
        return;
      }
      const invBody = (await invRes.json()) as { inventory?: unknown };
      const parsed = invBody.inventory == null ? null : parseInventory(invBody.inventory);
      setInventory(parsed && parsed.ok ? parsed.value : null);
    } catch {
      setInventory(null);
    }
  }, [showPasskey]);

  const loadHalt = useCallback(async () => {
    try {
      const r = await authorizedFetch("/api/halt");
      if (!r.ok) {
        setHalt(null);
        return;
      }
      const body = (await r.json()) as HaltState;
      setHalt(body && typeof body.halted === "boolean" ? body : null);
    } catch {
      setHalt(null);
    }
  }, []);

  const loadUpdate = useCallback(async () => {
    if (wantDemo() || demoLive.current) return;
    try {
      const r = await authorizedFetch("/api/update");
      if (wantDemo() || demoLive.current) return;
      if (r.status !== 200) {
        setUpdateNotice(null);
        return;
      }
      let body: UpdateNoticeAnswer;
      try {
        body = (await r.json()) as UpdateNoticeAnswer;
      } catch {
        setUpdateNotice(null);
        return;
      }
      if (wantDemo() || demoLive.current) return;
      if (body && typeof body.enabled === "boolean" && typeof body.installed === "string") {
        setUpdateNotice(body);
      } else {
        setUpdateNotice(null);
      }
    } catch {
      if (!(wantDemo() || demoLive.current)) setUpdateNotice(null);
    }
  }, []);

  const loadHealth = useCallback(async () => {
    try {
      const r = await authorizedFetch("/healthz");
      if (!r.ok) {
        setHealth(null);
        return;
      }
      const body = (await r.json()) as Healthz;
      setHealth(body && typeof body === "object" ? body : null);
    } catch {
      setHealth(null);
    }
  }, []);

  /**
   * One read of /api/ledger. Null when the screen already said what went
   * wrong; the caller decides what a good answer replaces.
   */
  const readLedger = useCallback(async (query: string): Promise<LedgerBody | null> => {
    const r = await authorizedFetch(`/api/ledger?${query}`);
    if (!r.ok) {
      const detail = await readErrorBody(r);
      if (wantDemo()) {
        return null;
      }
      if (isAuditScopeMissing(r.status, detail)) {
        showPasskey();
        return null;
      }
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "http", status: r.status, detail: detail || null });
      }
      return null;
    }
    try {
      return (await r.json()) as LedgerBody;
    } catch {
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "invalid-json", detail: null });
      }
      return null;
    }
  }, [showPasskey]);

  /** The sample for one language. It fills the screen from rows it already holds. */
  const showSample = useCallback((lang: Lang) => {
    demoLive.current = true;
    const sample = loadDemoActions(lang);
    const held = rowsFromActions(sample);
    setActions(sample);
    setPending(loadDemoApprovals(lang));
    setReconcileReport(loadDemoReconcile());
    setAgents(loadDemoAgents(lang));
    setAgentsFailed(false);
    setLedgerDecisions(held.decisions);
    setLedgerEffects(held.effects);
    setUpdateNotice(null);
    setDemo(true);
  }, []);

  /** The newest page, replacing whatever the screen held. */
  const load = useCallback(async () => {
    if (wantDemo()) {
      demoLive.current = true;
      // The sample scenario stands on its own flag, not on a failing request.
      // It used to survive only because an unauthorised /api/ledger took the
      // early return below; once the session worked, an empty real ledger
      // overwrote the sample and demo=1 showed nothing.
      if (actions.length === 0) {
        showSample(readLang());
        // The agents table is the body's reading of its ledger. The sample has
        // no body to ask, so it is counted off the sample's own rows rather
        // than left out: the published screen used to show less than the
        // product, and a visitor had no way to know why.
        setHalt({ halted: false });
        setUpdateNotice(null);
        setStatus("ok");
        setLastReadMs(Date.now());
      }
      return;
    }
    passkeyHeld.current = false;
    await loadInventory();
    // The status tab counts decisions out of /healthz and witnesses out of
    // the rows it has. Read once at mount, those two disagreed the moment a
    // decision landed: the sentence said eight while the list showed nine.
    // They are read together now, so the tab is one reading of one ledger.
    await loadHealth();
    await loadAgents();
    await loadHalt();
    try {
      const body = await readLedger(`from=0&to=${END_OF_TIME}&limit=${PAGE}`);
      if (!body) {
        if (passkeyHeld.current) showPasskey();
        return;
      }
      const parsed = rowsOf(body);
      setLedgerDecisions(Array.isArray(body.decisions) ? body.decisions : []);
      setLedgerEffects(Array.isArray(body.effects) ? body.effects : []);
      setLastReadMs(Date.now());
      setDemo(false);
      setMore(body.more === true);
      setPending(Array.isArray(body.approvals) ? body.approvals : []);
      if (passkeyHeld.current) {
        // Another audit door closed this read. Keep its explanation; a good
        // ledger page must not wipe it back to an empty or open screen.
        showPasskey();
      } else {
        setError(null);
      }
      if (parsed.length === 0) {
        setActions([]);
        if (!passkeyHeld.current) setStatus("empty");
        return;
      }
      setActions(parsed);
      if (!passkeyHeld.current) setStatus("ok");
    } catch {
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "network", detail: null });
      }
    }
  }, [actions.length, loadAgents, loadHalt, loadHealth, loadInventory, readLedger, showPasskey, showSample]);

  /** One press of the stop or resume button; the screen then reads the body again. */
  const pressSwitch = useCallback(
    async (path: "/api/halt" | "/api/resume"): Promise<SwitchOutcome> => {
      if (demo) return { ok: false, error: panelCopy()["stop.sample"] };
      // A resume is signed with the operator's passkey; a stop is one press.
      if (path === "/api/resume") {
        const out = await resumeWithPasskey();
        if (out.ok) {
          setHalt(out.state);
          void load();
        }
        return out;
      }
      const res = await authorizedFetch(path, { method: "POST" });
      const body = (await res.json().catch(() => ({}))) as HaltState & { error?: unknown };
      if (res.ok && typeof body.halted === "boolean") {
        setHalt(body);
        void load();
        return { ok: true, state: body };
      }
      return { ok: false, error: typeof body.error === "string" ? body.error : `http-${res.status}` };
    },
    [demo, load],
  );

  /**
   * What is new since the newest row held, folded into the rows on screen.
   * Until the screen holds a row there is nothing to fold into: the newest
   * page is read instead. The body answers a window from the end of its
   * files, so this costs a minute of rows, not the ledger.
   */
  const poll = useCallback(async () => {
    if (wantDemo() || actions.length === 0) {
      await load();
      return;
    }
    passkeyHeld.current = false;
    await loadInventory();
    await loadHealth();
    await loadAgents();
    await loadHalt();
    try {
      const newestMs = actions[0]!.record.claims.timestampMs;
      const body = await readLedger(`from=${Math.max(0, newestMs - POLL_OVERLAP_MS)}&to=${END_OF_TIME}`);
      if (!body) {
        if (passkeyHeld.current) showPasskey();
        return;
      }
      setLastReadMs(Date.now());
      setLedgerDecisions((held) => mergeRows(held, Array.isArray(body.decisions) ? body.decisions : []));
      setLedgerEffects((held) => mergeRows(held, Array.isArray(body.effects) ? body.effects : []));
      setPending(Array.isArray(body.approvals) ? body.approvals : []);
      const fresh = rowsOf(body);
      if (fresh.length > 0) setActions((held) => mergeActions(held, fresh));
      if (passkeyHeld.current) showPasskey();
      else {
        setError(null);
        setStatus("ok");
      }
    } catch {
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "network", detail: null });
      }
    }
  }, [actions, load, loadAgents, loadHalt, loadHealth, loadInventory, readLedger, showPasskey]);

  /** The page before the oldest row on screen, appended below it. */
  const loadOlder = useCallback(async () => {
    if (actions.length === 0 || olderBusy) return;
    setOlderBusy(true);
    try {
      const oldestMs = actions[actions.length - 1]!.record.claims.timestampMs;
      const body = await readLedger(`from=0&to=${oldestMs}&limit=${PAGE}`);
      if (!body) return;
      setMore(body.more === true);
      setLedgerDecisions((held) => mergeRows(held, Array.isArray(body.decisions) ? body.decisions : []));
      setLedgerEffects((held) => mergeRows(held, Array.isArray(body.effects) ? body.effects : []));
      const older = rowsOf(body);
      if (older.length > 0) setActions((held) => mergeActions(held, older));
    } catch {
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "network", detail: null });
      }
    } finally {
      setOlderBusy(false);
    }
  }, [actions, olderBusy, readLedger]);

  useEffect(() => {
    let cancelled = false;
    let id: ReturnType<typeof setInterval> | undefined;
    void (async () => {
      const phase = await beginSession();
      if (cancelled || phase === "redirect") return;
      if (phase === "error") {
        setStatus("error");
        // sessionIssueError() is the machine's own words; the sentence
        // around them comes from the copy table, like every other line.
        setError({ code: "session", detail: sessionIssueError() });
        return;
      }
      setCanApprove(phase === "demo" || sessionScopes().has("verax:approve"));
      if (phase === "demo" || wantDemo()) demoLive.current = true;
      void load();
      // One ask per page load, outside the refresh loop, and never waited for.
      if (phase === "ok" && !wantDemo() && !demoLive.current && !updateAsked.current) {
        updateAsked.current = true;
        void loadUpdate();
      }
      id = setInterval(() => {
        void pollRef.current();
      }, REFRESH_MS);
    })();
    return () => {
      cancelled = true;
      if (id) clearInterval(id);
    };
    // The interval is set once, at session start; it reads the latest poll
    // through the ref rather than restarting whenever the rows change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    pollRef.current = poll;
  }, [poll]);

  useEffect(() => {
    if (wantDemo()) return;
    void (async () => {
      try {
        const r = await fetch("/reconcile-report.json");
        if (!r.ok) {
          setReconcileReport(null);
          return;
        }
        const body = (await r.json()) as ReconcileCardReport;
        if (body?.scope && typeof body.scope.channel === "string" && Array.isArray(body.ghost)) {
          setReconcileReport(body);
        } else {
          setReconcileReport(null);
        }
      } catch {
        setReconcileReport(null);
      }
    })();
  }, []);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1_000);
    return () => clearInterval(id);
  }, []);

  const ageMs = lastReadMs === null ? null : nowMs - lastReadMs;
  const stale = ageMs !== null && ageMs > STALE_MS;

  return (
    <main className="shell observatory-shell">
      <Observatory
        actions={actions}
        status={status}
        demo={demo}
        health={health}
        reconcile={reconcileReport}
        error={error}
        canApprove={canApprove}
        onApprove={async (ref, requestHash) => {
          // The sample scenario draws the same control so the operator can
          // see the ask. Confirming it must not talk to the body: a 401 on
          // a button that looks real is how this hole came back after #39.
          // The sample can also be opened from the error screen, with no
          // demo=1 in the address, so the screen's own flag decides.
          if (demo) {
            return { ok: false as const, error: "sample-not-sent" };
          }
          const outcome = await approveWithPasskey(ref, requestHash);
          if (outcome.ok) {
            // The approval changed the ledger; the screen reads it again
            // rather than drawing what it assumes happened.
            void load();
          }
          return outcome;
        }}
        stopSwitch={
          <StopSwitch
            state={halt}
            canResume={canApprove}
            onHalt={() => pressSwitch("/api/halt")}
            onResume={() => pressSwitch("/api/resume")}
          />
        }
        stale={stale}
        ageMs={ageMs}
        pending={pending}
        inventory={inventory}
        nowMs={nowMs}
        more={more}
        onOlder={() => void loadOlder()}
        agents={agents}
        agentsFailed={agentsFailed}
        updateNotice={demo ? null : updateNotice}
        ledgerDecisions={ledgerDecisions}
        ledgerEffects={ledgerEffects}
        onLanguage={(lang) => {
          if (demo || wantDemo()) showSample(lang);
        }}
        onRefresh={() => void load()}
        onShowDemo={() => {
          showSample(readLang());
          setHalt({ halted: false });
        }}
        onSignIn={() => {
          void restartCodeFlow();
        }}
        onContest={async (ref) => {
          // The sample has no body to re-audit against, and it never asks the network.
          if (demo || wantDemo()) return { error: panelCopy(readLang())["inspect.demo"] };
          const res = await authorizedFetch(`/api/contest/${encodeURIComponent(ref)}`, { method: "POST" });
          const body = (await res.json().catch(() => ({}))) as {
            error?: unknown;
            reAuditedAt?: number;
            finding?: RailFinding;
            guarantee?: "unconditional" | "conditional";
            warnings?: { id: string; code: string; detail?: string }[];
            witnessClass?: string | null;
            trustRoot?: { pinned: boolean; issuerMatches: boolean | null; source: "env" | "own-key" | null };
            pair?: { defer: { decision: string; reasonCode: string } | null; resolution: { decision: string; reasonCode: string } | null };
          };
          const detail = typeof body.error === "string" ? body.error : null;
          if (isAuditScopeMissing(res.status, detail)) {
            showPasskey();
            return { error: "scope-missing" };
          }
          if (!res.ok || typeof body.reAuditedAt !== "number") {
            return { error: `re-audit failed (${res.status})` };
          }
          return {
            reAuditedAt: body.reAuditedAt,
            finding: body.finding,
            guarantee: body.guarantee,
            warnings: body.warnings,
            witnessClass: body.witnessClass,
            trustRoot: body.trustRoot,
            pair: body.pair,
          };
        }}
      />
    </main>
  );
}
