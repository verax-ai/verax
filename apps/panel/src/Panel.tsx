import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { parseInventory, type Inventory } from "@verax-ai/inventory";
import { Observatory, type Healthz, type LedgerError } from "./observatory/Observatory.tsx";
import { mergeRows, rowsFromActions } from "./audit-pack.ts";
import { atTheLimit } from "./ends-after.ts";
import { loadDemoActions, loadDemoAgents, loadDemoApprovals, loadDemoReconcile } from "./observatory/demo.ts";
import { readLang, type Lang } from "./lang.ts";
import { mergeActions, newestFirst, withEffects } from "./rail/merge.ts";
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
import { answered, approveWithPasskey } from "./approve-ceremony.ts";
import { resumeWithPasskey, switchSaid } from "./resume-ceremony.ts";
import type { PanelSession } from "./panel-session.ts";
import { dayStart, NO_READINGS, todayOf, took, type Answers, type Readings } from "./overview/readings.ts";
import { useReports } from "./overview/report.ts";
import { withClosed } from "./records/approval-state.ts";
import { endOf } from "./records/approve-outcome.ts";

type RailStatus = "loading" | "ok" | "error" | "empty";

const STALE_MS = 30_000;
const REFRESH_MS = 5_000;
/** How long the switch is waited for. It is one small file of the body, and somebody may want to stop. */
const SWITCH_LIMIT_MS = 10_000;
/** Rows per page. The newest page is what opens; older pages come on request. */
const PAGE = 200;

type LedgerBody = {
  decisions?: unknown[];
  effects?: unknown[];
  policies?: Record<string, PolicyBundle["document"]>;
  policy?: PolicyBundle;
  inputs?: Record<string, import("./rail/types.ts").RailInputs>;
  approvals: PendingApproval[];
  /** The body's clock when it read the held calls. Their `expiresAtMs` is on that clock. */
  readAtMs: number;
  principalChecked?: unknown;
  /** Asked with `before`, it gives the rows above these. Null when there are none. */
  older?: unknown;
  /** Asked with `after`, it gives what was written since. */
  newer?: unknown;
  /** The rows do not join on to the ones asked `after`: they are the newest page. */
  gap?: unknown;
  unreadLines?: unknown;
  ledgerUnreadLines?: unknown;
};

/** Lines the body met and could not read. A list that lacks them is not an empty list. */
function unreadOf(body: LedgerBody): number {
  const count = (value: unknown) => (typeof value === "number" && value > 0 ? value : 0);
  return count(body.unreadLines) + count(body.ledgerUnreadLines);
}

/** Held rows, with `principalBound` only from a body that says it sets it: one before 0.14.0 passes on what the row on disk says of itself. */
function heldRowsOf(body: LedgerBody): PendingApproval[] {
  const rows = body.approvals;
  return body.principalChecked === true ? rows : rows.map(({ principalBound: _said, ...row }) => row);
}

function placeIn(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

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

/** The sample's answers to what a body would be asked. */
function sampleReadings(actions: readonly RailAction[], nowMs: number): Readings {
  const read = <T,>(value: T) => ({ value, atMs: nowMs, failed: null });
  const said = (decision: string) => actions.filter((a) => a.record.claims.decision === decision).length;
  const effects = actions.filter((a) => a.effect).length;
  return {
    health: read({ ok: true, decisions: actions.length, effects, lastDecisionMs: actions[0]?.record.claims.timestampMs ?? null, lock: "held" }),
    halt: read({ halted: false }),
    waiting: read({ unread: 0 }),
    today: read({ toMs: nowMs, allowed: said("allow"), denied: said("deny"), deferred: said("defer"), unread: 0 }),
    sawEmpty: false,
  };
}

/** One held call. A ref alone can be used again with other arguments. */
const callOf = (row: { ref: string; requestHash: string }): string => `${row.ref} ${row.requestHash}`;

/** `bar` is drawn at the end of the top bar, after the stop switch. */
export function Panel({ session, bar = null }: { session: PanelSession; bar?: ReactNode }) {
  const [status, setStatus] = useState<RailStatus>("loading");
  const [actions, setActions] = useState<RailAction[]>([]);
  const [demo, setDemo] = useState(false);
  const [error, setError] = useState<LedgerError | null>(null);
  const [lastReadMs, setLastReadMs] = useState<number | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [reconcileReport, setReconcileReport] = useState<ReconcileCardReport | null>(null);
  const [health, setHealth] = useState<Healthz>(null);
  const [pending, setPending] = useState<PendingApproval[]>([]);
  /** Lines of the approvals the body met and could not read, when it gave the ledger last. */
  const [waitingUnread, setWaitingUnread] = useState(0);
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [canApprove, setCanApprove] = useState(false);
  // Whether the ledger goes on past the oldest row on screen.
  const [more, setMore] = useState(false);
  const [olderBusy, setOlderBusy] = useState(false);
  const [unread, setUnread] = useState(0);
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
  const [readings, setReadings] = useState<Readings>(NO_READINGS);
  const reports = useReports(session);
  const pollRef = useRef<() => Promise<void>>(async () => undefined);
  const passkeyHeld = useRef(false);
  const updateAsked = useRef(false);
  const showPasskey = useCallback(() => {
    if (wantDemo()) return;
    passkeyHeld.current = true;
    setStatus("error");
    setError({ code: "passkey" });
  }, []);

  const note = useCallback(<K extends keyof Answers>(key: K, answer: Answers[K] | "silent" | "refused") => {
    const atMs = Date.now();
    setReadings((held) => took(held, key, answer, atMs));
  }, []);

  const ask = useCallback(
    (path: string, use?: "use", signal = atTheLimit()): Promise<Response> => session.fetch(path, { signal }, use),
    [session],
  );

  const loadAgents = useCallback(async () => {
    try {
      const r = await ask("/api/agents");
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
  }, [ask, showPasskey]);

  const loadInventory = useCallback(async () => {
    try {
      const invRes = await ask("/api/inventory");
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
  }, [ask, showPasskey]);

  /**
   * The switch is asked on its own and not in a round: a ledger that is slow to read must not keep a stop
   * that somebody else made off this screen. An answer to an older question than the last one taken is dropped,
   * and a press takes the place of every question asked before it.
   */
  const switchAsked = useRef(0);
  const switchTaken = useRef(0);
  /** The last state it told, and which question that answered. One that got no answer says nothing against it. */
  const switchSays = useRef<{ asked: number; state: HaltState } | null>(null);
  const loadHalt = useCallback(async () => {
    switchAsked.current += 1;
    const mine = switchAsked.current;
    let said: HaltState | "refused" | "silent";
    try {
      const r = await ask("/api/halt", undefined, atTheLimit(SWITCH_LIMIT_MS));
      const body = r.ok ? ((await r.json().catch(() => null)) as HaltState | null) : null;
      said = body && typeof body.halted === "boolean" ? body : "refused";
    } catch {
      said = "silent";
    }
    if (mine <= switchTaken.current) return;
    switchTaken.current = mine;
    if (typeof said === "object") switchSays.current = { asked: mine, state: said };
    setHalt(typeof said === "object" ? said : null);
    note("halt", said);
  }, [ask, note]);

  /** Approvals the body has answered. What was asked before one of them does not know of it, and is not drawn. */
  const decided = useRef(0);
  /** How the calls ended that they were about, by ref and hash. None of them waits any more, however long the next reading takes. */
  const [ended, setEnded] = useState<Readonly<Record<string, PendingApproval["status"]>>>({});

  const switchOut = useRef(false);
  const askSwitch = useCallback((): void => {
    if (switchOut.current || wantDemo()) return;
    switchOut.current = true;
    void loadHalt().finally(() => {
      switchOut.current = false;
    });
  }, [loadHalt]);

  /** When the held calls on screen were read, by the body's clock, and how far that clock was ahead of this one when they came. */
  const [clock, setClock] = useState({ readAtMs: 0, aheadMs: 0 });

  /** The reader's own day. The day is the body's, so it says when it is. */
  const loadToday = useCallback(async () => {
    try {
      let from = dayStart(Date.now());
      let day: Answers["today"] | null = null;
      const signal = atTheLimit();
      // The body's clock need not be this one. When its day is another one, that day is asked for.
      for (let asked = 0; asked < 2; asked += 1) {
        const r = await ask(`/api/agents?from=${from}`, undefined, signal);
        day = r.ok ? todayOf((await r.json().catch(() => ({}))) as AgentsAnswer) : null;
        if (day === null || dayStart(day.toMs) === from) break;
        from = dayStart(day.toMs);
        day = null;
      }
      note("today", day ?? "refused");
    } catch {
      note("today", "silent");
    }
  }, [ask, note]);

  const loadUpdate = useCallback(async () => {
    if (wantDemo()) return;
    try {
      const r = await session.fetch("/api/update");
      if (wantDemo()) return;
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
      if (wantDemo()) return;
      if (body && typeof body.enabled === "boolean" && typeof body.installed === "string") {
        setUpdateNotice(body);
      } else {
        setUpdateNotice(null);
      }
    } catch {
      if (!wantDemo()) setUpdateNotice(null);
    }
  }, [session]);

  const loadHealth = useCallback(async () => {
    try {
      const r = await ask(session.healthPath);
      // 503 is an answer too: the body is up and names the ledger line it cannot read.
      const body = r.ok || r.status === 503 ? ((await r.json().catch(() => null)) as Healthz) : null;
      const said = body && typeof body === "object" ? body : null;
      setHealth(said);
      note("health", said ?? "refused");
    } catch {
      setHealth(null);
      note("health", "silent");
    }
  }, [ask, session, note]);

  /**
   * One round of questions, asked at the same time, so that a body that
   * stopped answering is said to be silent on every card at once. Each answer
   * is drawn when it comes: a slow one does not keep on the screen what
   * another has already replaced. The round is over when all of them are in.
   */
  const askAll = useCallback(
    async (ledger: () => Promise<LedgerBody | null>, draw: (body: LedgerBody) => void): Promise<void> => {
      const before = decided.current;
      const rest = Promise.all([loadInventory(), loadHealth(), loadToday(), loadAgents()]);
      try {
        const body = await ledger();
        if (body === null) note("waiting", "refused");
        // Read before an approval was answered, it says nothing of what came after.
        else if (decided.current === before) draw(body);
        // Another audit door closed this read. Keep its explanation; a good
        // ledger page must not wipe it back to an empty or open screen.
        if (passkeyHeld.current) showPasskey();
      } catch {
        note("waiting", "refused");
        if (!passkeyHeld.current) {
          setStatus("error");
          setError({ code: "network", detail: null });
        }
      }
      await rest;
    },
    [loadAgents, loadHealth, loadInventory, loadToday, note, showPasskey],
  );

  /**
   * One read of /api/ledger. Null when the screen already said what went
   * wrong; the caller decides what a good answer replaces.
   */
  const readLedger = useCallback(async (query: string, use?: "use"): Promise<LedgerBody | null> => {
    const r = await ask(`/api/ledger?${query}`, use);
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
      const body = (await r.json()) as LedgerBody;
      // Without the list of held calls it does not say that nothing waits, and without the time they were read
      // it does not say which of them still do. It is no reading, and so is what a body before 0.14.0 answers.
      if (!Array.isArray(body.approvals) || !Number.isFinite(body.readAtMs)) throw new TypeError("no list of held calls");
      return body;
    } catch {
      if (!passkeyHeld.current) {
        setStatus("error");
        setError({ code: "invalid-json", detail: null });
      }
      return null;
    }
  }, [ask, showPasskey]);

  /** The sample for one language. It fills the screen from rows it already holds. */
  const showSample = useCallback((lang: Lang) => {
    const sample = loadDemoActions(lang);
    const held = rowsFromActions(sample);
    setActions(sample);
    setUnread(0);
    setPending(loadDemoApprovals(lang));
    setWaitingUnread(0);
    setReconcileReport(loadDemoReconcile());
    setAgents(loadDemoAgents(lang));
    setAgentsFailed(false);
    setLedgerDecisions(held.decisions);
    setLedgerEffects(held.effects);
    setUpdateNotice(null);
    setReadings(sampleReadings(sample, Date.now()));
    setDemo(true);
  }, []);

  const noteUnread = useCallback((body: LedgerBody) => {
    // These pages are part of the ledger and overlap: a clean one says
    // nothing of the lines met before, and two counts cannot be added.
    setUnread((held) => Math.max(held, unreadOf(body)));
  }, []);

  const takeHeld = useCallback(
    (body: LedgerBody) => {
      const missed = typeof body.unreadLines === "number" ? body.unreadLines : 0;
      setPending(heldRowsOf(body));
      // How long the answer was on its way is not known here and is not guessed. A call can be drawn as waiting for as long
      // past its time, and the body then refuses the yes. Guessed, one that still waits would not be offered.
      setClock({ readAtMs: body.readAtMs, aheadMs: body.readAtMs - Date.now() });
      setWaitingUnread(missed);
      note("waiting", { unread: missed });
    },
    [note],
  );

  /** How often the rows on screen were replaced. A page asked for to stand below the ones before leaves a hole below the new ones. */
  const replaced = useRef(0);

  /**
   * Where the rows on screen begin and end in the ledger. The body hands both
   * out and reads them back. Rows are not asked for by their stamps: two calls
   * can end out of order, and a clock can be set back.
   */
  const places = useRef<{ older: string | null; newer: string | null }>({ older: null, newer: null });

  const newestPage = useCallback((use?: "use") => readLedger(`before=end&limit=${PAGE}`, use), [readLedger]);

  /** The newest page, replacing whatever the screen held. */
  const drawPage = useCallback(
    (body: LedgerBody) => {
      const parsed = newestFirst(rowsOf(body));
      replaced.current += 1;
      setLedgerDecisions(Array.isArray(body.decisions) ? body.decisions : []);
      setLedgerEffects(Array.isArray(body.effects) ? body.effects : []);
      setLastReadMs(Date.now());
      setDemo(false);
      places.current = { older: placeIn(body.older), newer: placeIn(body.newer) };
      const goesOn = places.current.older !== null;
      setMore(goesOn);
      // The newest page is the whole ledger only when nothing goes on before it.
      if (goesOn) noteUnread(body);
      else setUnread(unreadOf(body));
      takeHeld(body);
      setActions(parsed);
      setError(null);
      setStatus(parsed.length === 0 ? "empty" : "ok");
    },
    [noteUnread, takeHeld],
  );

  const load = useCallback(async (use?: "use") => {
    if (wantDemo()) {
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
    await askAll(() => newestPage(use), drawPage);
  }, [actions.length, askAll, drawPage, newestPage, showSample]);

  /**
   * One round of questions at a time: the answers of an older round cannot
   * come in after those of a newer one and be drawn as of now.
   */
  const turn = useRef<Promise<void>>(Promise.resolve());
  const rounds = useRef(0);
  const inTurn = useCallback((round: () => Promise<void>): void => {
    rounds.current += 1;
    turn.current = turn.current
      .then(round)
      .catch(() => undefined)
      .finally(() => {
        rounds.current -= 1;
      });
  }, []);
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  }, [load]);
  /** The reload that has not begun yet. One is enough: it reads what is there when its turn comes. */
  const next = useRef<{ use?: "use" } | null>(null);
  const reload = useCallback(
    (use?: "use") => {
      if (next.current) {
        next.current.use ??= use;
        return;
      }
      const mine: { use?: "use" } = { use };
      next.current = mine;
      inTurn(() => {
        next.current = null;
        return loadRef.current(mine.use);
      });
    },
    [inTurn],
  );

  /** One press of the stop or resume button; the screen then reads the body again. */
  const pressSwitch = useCallback(
    async (path: "/api/halt" | "/api/resume"): Promise<SwitchOutcome> => {
      if (demo) return { ok: false, error: panelCopy()["stop.sample"] };
      const before = switchAsked.current;
      // A resume is signed with the operator's passkey; a stop is one press.
      const out = path === "/api/resume" ? await resumeWithPasskey(session) : switchSaid(await answered(session, path, { method: "POST" }));
      // An answer to a press can be late, and somebody else may have pressed since. What was asked after the press
      // and says otherwise is no less true than the answer: until the switch itself is asked again, neither is drawn.
      const since = switchSays.current !== null && switchSays.current.asked > before ? switchSays.current.state : null;
      const crossed = out.ok && since !== null && (since.halted !== out.state.halted || since.since?.atMs !== out.state.since?.atMs);
      switchTaken.current = switchAsked.current;
      if (out.ok) {
        setHalt(crossed ? null : out.state);
        note("halt", crossed ? "refused" : out.state);
        reload();
      }
      void loadHalt();
      return out;
    },
    [demo, loadHalt, note, reload, session],
  );

  /**
   * What was written since the last answer, folded into the rows on screen.
   * Until the screen holds a row there is nothing to fold into: the newest
   * page is read instead. More than a page of new rows does not join on to
   * the ones on screen, and the body then answers with the newest page.
   */
  const poll = useCallback(async () => {
    // Somebody reading the page is using it, and presses nothing.
    const use = session.attended() ? "use" : undefined;
    const since = places.current.newer;
    if (wantDemo() || actions.length === 0 || since === null) {
      await load(use);
      return;
    }
    passkeyHeld.current = false;
    await askAll(
      () => readLedger(`after=${encodeURIComponent(since)}&limit=${PAGE}`, use),
      (body) => {
        if (body.gap === true) {
          drawPage(body);
          return;
        }
        places.current.newer = placeIn(body.newer);
        const fresh = rowsOf(body);
        setLastReadMs(Date.now());
        setLedgerDecisions((held) => mergeRows(held, Array.isArray(body.decisions) ? body.decisions : []));
        setLedgerEffects((held) => mergeRows(held, Array.isArray(body.effects) ? body.effects : []));
        noteUnread(body);
        takeHeld(body);
        if (fresh.length > 0) setActions((held) => mergeActions(held, fresh));
        setError(null);
        setStatus("ok");
      },
    );
  }, [actions.length, askAll, drawPage, load, noteUnread, readLedger, session, takeHeld]);

  /** The page before the oldest row on screen, appended below it. */
  const loadOlder = useCallback(async () => {
    const place = places.current.older;
    if (place === null || olderBusy) return;
    setOlderBusy(true);
    const before = replaced.current;
    try {
      const body = await readLedger(`before=${encodeURIComponent(place)}&limit=${PAGE}`, "use");
      if (!body || replaced.current !== before) return;
      places.current.older = placeIn(body.older);
      setMore(places.current.older !== null);
      noteUnread(body);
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
  }, [noteUnread, olderBusy, readLedger]);

  useEffect(() => {
    let cancelled = false;
    let id: ReturnType<typeof setInterval> | undefined;
    void (async () => {
      const phase = await session.begin();
      if (cancelled || phase === "redirect") return;
      if (phase === "error") {
        setStatus("error");
        // issue() is the machine's own words; the sentence
        // around them comes from the copy table, like every other line.
        setError({ code: "session", detail: session.issue() });
        return;
      }
      setCanApprove(phase === "demo" || session.scopes().has("verax:approve"));
      reload();
      askSwitch();
      // One ask per page load, outside the refresh loop, and never waited for.
      if (phase === "ok" && !wantDemo() && !updateAsked.current) {
        updateAsked.current = true;
        void loadUpdate();
      }
      id = setInterval(() => {
        askSwitch();
        if (rounds.current === 0) inTurn(() => pollRef.current());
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
    const { reconcilePath } = session;
    if (wantDemo() || reconcilePath === null) return;
    void (async () => {
      try {
        const r = await fetch(reconcilePath);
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
  }, [session]);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1_000);
    return () => clearInterval(id);
  }, []);

  // One reading tells what waits, on every screen. A call whose time is up is not offered. That it ran out is said when the
  // held calls were read after its time and it had no answer; before that it only waits no longer. The time is the body's.
  const states = pending
    .map((row) => {
      if (demo || row.status !== "pending") return row.status;
      const end = ended[callOf(row)];
      if (end !== undefined) return end;
      if (row.expiresAtMs < clock.readAtMs) return "expired";
      return row.expiresAtMs < nowMs + clock.aheadMs ? "closed" : "pending";
    })
    .join("\n");
  const held = useMemo(() => {
    const said = states.split("\n") as PendingApproval["status"][];
    const listed = pending.map((row, i) => (row.status === said[i] ? row : { ...row, status: said[i]! }));
    return withClosed(actions, listed);
  }, [actions, pending, states]);
  const rows = useMemo(() => withEffects(actions, ledgerEffects as RailEffect[]), [actions, ledgerEffects]);

  const ageMs = lastReadMs === null ? null : nowMs - lastReadMs;
  const stale = ageMs !== null && ageMs > STALE_MS;

  return (
    <main className="shell observatory-shell">
      <Observatory
        actions={rows}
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
          const outcome = await approveWithPasskey(session, ref, requestHash);
          decided.current += 1;
          const end = endOf(outcome);
          if (end !== null) setEnded((held) => ({ ...held, [callOf({ ref, requestHash })]: end }));
          // Whatever came of it, the ledger says; the screen reads it again
          // rather than drawing what it assumes happened.
          reload();
          return outcome;
        }}
        readings={readings}
        waitingUnread={waitingUnread}
        reports={demo ? null : reports}
        ownListener={session.ownListener}
        stopSwitch={
          <>
            <StopSwitch
              // Where the state cannot be read the stop is still offered. The button claims nothing; the overview says what is not known.
              state={halt ?? (readings.halt?.failed ? { halted: false } : null)}
              canResume={canApprove}
              onHalt={() => pressSwitch("/api/halt")}
              onResume={() => pressSwitch("/api/resume")}
            />
            {bar}
          </>
        }
        stale={stale}
        ageMs={ageMs}
        pending={held}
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
        onRefresh={() => {
          reload("use");
          askSwitch();
        }}
        sampleHref={session.sampleHref}
        onSignIn={() => session.signIn()}
        unread={unread}
        onContest={async (ref) => {
          // The sample has no body to re-audit against, and it never asks the network.
          if (demo || wantDemo()) return { error: panelCopy(readLang())["inspect.demo"] };
          const res = await session.fetch(`/api/contest/${encodeURIComponent(ref)}`, { method: "POST" }, "use");
          const body = (await res.json().catch(() => ({}))) as {
            error?: unknown;
            reAuditedAt?: number;
            finding?: RailFinding;
            guarantee?: "unconditional" | "conditional";
            warnings?: { id: string; code: string; detail?: string }[];
            witnessClass?: string | null;
            trustRoot?: { pinned: boolean; issuerMatches: boolean | null; source: "env" | "own-key" | null };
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
          };
        }}
      />
    </main>
  );
}
