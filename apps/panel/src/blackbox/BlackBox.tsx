import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { createPortal } from "react-dom";
import sharedCss from "../shared.css?raw";
import recorderCss from "./recorder.css?raw";
import "./fonts.css";
import { panelCopy, readLang, type Copy } from "../copy.ts";
import { fillCopy } from "../fill.ts";
import type { ApproveOutcome } from "../observatory/Observatory.tsx";
import type { PendingApproval, RailAction } from "../rail/types.ts";
import { ApproveResult, type EndedCall } from "../records/ApproveResult.tsx";
import { approveFailureText, approveOutcomeText, endOf } from "../records/approve-outcome.ts";
import { usePinnedApproval } from "../records/approve-pin.ts";
import { HeldRequest, notApprovable } from "../records/HeldRequest.tsx";
import { shownText } from "../records/shown-text.ts";
import { Files, type FilesProps } from "../overview/Files.tsx";
import { formatMinor } from "../records/money.ts";
import { LocalTime } from "../records/LocalTime.tsx";
import { localStamp, utcStamp } from "../records/time.ts";
import { formatStamp } from "../records/timeline.ts";
import { consoleView, splitMoney, standsUnder, type ConsoleView } from "./console.ts";
import { chainFor, gapWords, layTape, recordHealth, type ChainLink, type Tape, type TapeMark } from "./recorder.ts";

export type BlackBoxProps = {
  actions: RailAction[];
  pending: PendingApproval[];
  /** The body's own decision count, when it gave one. */
  decisions?: number;
  /** Said while the rows are not the ledger's of now: before the first read, and after one that failed. Null when they are. */
  behind: string | null;
  /** Ledger lines the body met and could not read. */
  unread: number;
  /** The same of the approvals. */
  waitingUnread: number;
  /** What came of the last press that ended a call. Its row leaves the console with it. */
  approved: EndedCall | null;
  demo: boolean;
  /** The report and the audit pack, as the overview offers them. */
  files: FilesProps;
  canApprove: boolean;
  onApprove?: (ref: string, requestHash: string) => Promise<ApproveOutcome>;
  onOpenRecord: (ref: string) => void;
  onRefresh?: () => void;
};

/**
 * The black box, read like a flight recorder: every decision on one tape, the
 * chain of the one picked, what is waiting for the operator, and what the
 * record can vouch for. It draws inside a shadow root so its stylesheet stays
 * its own.
 */
export function BlackBox(props: BlackBoxProps) {
  const host = useRef<HTMLElement>(null);
  const [mount, setMount] = useState<HTMLElement | null>(null);

  useLayoutEffect(() => {
    const el = host.current;
    if (!el) return;
    const shadow = el.shadowRoot ?? el.attachShadow({ mode: "open" });
    // Not a <style> element: the page the body serves takes no inline style.
    shadow.adoptedStyleSheets = [sharedCss, recorderCss].map((css) => {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      return sheet;
    });
    const cx = document.createElement("div");
    cx.className = "cx";
    shadow.replaceChildren(cx);
    setMount(cx);
  }, []);

  return (
    <section ref={host} className="black-box" data-testid="black-box">
      {mount ? createPortal(<Recorder {...props} />, mount) : null}
    </section>
  );
}

function Expires({ when, ms }: { when: string; ms: number }) {
  const [before, after] = when.split("{when}");
  return (
    <>
      {before}
      <LocalTime ms={ms} />
      {after ?? ""}
    </>
  );
}

function clock(ms: number | undefined | null): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
  return formatStamp(ms).slice(11, 19);
}

function Recorder(props: BlackBoxProps) {
  const copy = panelCopy();
  const lang = readLang();
  const view = consoleView(props.actions, props.pending);
  const tape = useMemo(() => layTape(props.actions), [props.actions]);
  const health = recordHealth(props.actions, props.pending, props.demo ? props.actions.length : props.decisions);
  const none = props.behind ?? (props.unread > 0 ? fillCopy(copy["records.unread"], { n: props.unread }) : copy["rec.tape.empty"]);
  const summary =
    health.decisions === null ? "rec.summary.here" : health.rows < health.decisions ? "rec.summary.part" : "rec.summary";

  const opening = view.kind === "none" ? null : view.defer;
  const newest = tape.marks[tape.marks.length - 1]?.action ?? null;
  const [picked, setPicked] = useState<RailAction | null>(null);
  // The rows of the last minute are read anew every few seconds. The one picked is the same record, not the same object.
  const same = (a: RailAction) => a === picked || (picked?.record.claims.ref != null && a.record.claims.ref === picked.record.claims.ref);
  const selected = props.actions.find(same) ?? opening ?? newest;

  return (
    <div className="rec">
      <header className="rec-head">
        <p className="rec-summary">
          {props.behind !== null && props.actions.length === 0
            ? null
            : `${fillCopy(copy[summary], { n: health.rows, total: health.decisions ?? "", agents: health.agents, denied: health.denied })} `}
          {props.behind}
          {props.waitingUnread > 0
            ? ` ${fillCopy(copy["over.waiting.unread"], { n: props.waitingUnread })}`
            : props.behind === null
              ? fillCopy(copy["rec.summary.waiting"], { n: health.waiting })
              : null}
        </p>
        <div className="rec-source">
          <span className={props.demo ? "src sample" : "src live"}>
            {props.demo ? copy["box.console.sample"] : copy["box.console.live"]}
          </span>
        </div>
      </header>

      <TapeView copy={copy} lang={lang} tape={tape} none={none} selected={selected} onPick={setPicked} />

      <div className="rec-grid">
        <ChainView
          copy={copy}
          action={selected}
          actions={props.actions}
          pending={props.pending}
          onOpenRecord={props.onOpenRecord}
        />
        <aside className="queue" aria-labelledby="rec-waiting-title">
          <h3 id="rec-waiting-title">{copy["rec.waiting.title"]}</h3>
          <WaitingBody copy={copy} lang={lang} view={view} {...props} />
          {props.approved !== null && standsUnder(view, props.approved.ref) ? (
            <ApproveResult copy={copy} ended={props.approved} className="quiet" />
          ) : null}
          <p className="footnote">{props.demo ? copy["box.footnote.demo"] : copy["box.footnote"]}</p>
        </aside>
      </div>

      <Files copy={copy} {...props.files} />

      <HealthView copy={copy} health={health} />
    </div>
  );
}

const DECISION_WORD: Record<TapeMark["decision"], string> = {
  allow: "rec.legend.allow",
  deny: "rec.legend.deny",
  defer: "rec.legend.defer",
  used: "rec.legend.used",
};

function TapeView({
  copy,
  lang,
  tape,
  none,
  selected,
  onPick,
}: {
  copy: Copy;
  lang: "tr" | "en";
  tape: Tape;
  none: string;
  selected: RailAction | null;
  onPick: (a: RailAction) => void;
}) {
  if (tape.marks.length === 0) {
    return (
      <section className="tape empty" aria-label={copy["rec.tape.aria"]}>
        <h2>{copy["rec.tape.title"]}</h2>
        <p>{none}</p>
      </section>
    );
  }
  const pickedMark = tape.marks.find((m) => m.action === selected);
  return (
    <section className="tape" aria-label={copy["rec.tape.aria"]}>
      <div className="tape-top">
        <h2>{copy["rec.tape.title"]}</h2>
        <ul className="legend">
          <li className="allow">{copy["rec.legend.allow"]}</li>
          <li className="deny">{copy["rec.legend.deny"]}</li>
          <li className="defer">{copy["rec.legend.defer"]}</li>
          <li className="used">{copy["rec.legend.used"]}</li>
          <li className="effect">{copy["rec.legend.effect"]}</li>
        </ul>
      </div>
      <div className="reel">
        {pickedMark ? <i className="cursor" style={{ "--x": pickedMark.x } as CSSProperties} /> : null}
        {tape.breaks.map((b) => (
          <span key={b.x} className="break" style={{ "--x": b.x } as CSSProperties}>
            <span>{fillCopy(copy["rec.tape.break"], { gap: gapWords(b.ms, lang) })}</span>
          </span>
        ))}
        {tape.lanes.map((lane, i) => (
          <div className="lane" key={lane}>
            <span className="lane-name">{shownText(lane)}</span>
            <div className="track">
              {tape.marks
                .filter((m) => m.lane === i)
                .map((m) => (
                  <button
                    type="button"
                    key={m.key}
                    className={`mark ${m.decision}${m.hasEffect ? " fx" : ""}${m.action === selected ? " on" : ""}`}
                    style={{ left: `${m.x}%` } as CSSProperties}
                    aria-pressed={m.action === selected}
                    aria-label={fillCopy(copy["rec.mark"], {
                      time: localStamp(m.timestampMs, lang),
                      subject: shownText(m.subject),
                      decision: copy[DECISION_WORD[m.decision]] ?? m.decision,
                    })}
                    title={utcStamp(m.timestampMs)}
                    onClick={() => onPick(m.action)}
                  >
                    <i />
                  </button>
                ))}
            </div>
          </div>
        ))}
      </div>
      <div className="axis">
        {tape.firstMs === null ? <time>—</time> : <LocalTime ms={tape.firstMs} />}
        {tape.lastMs === null ? <time>—</time> : <LocalTime ms={tape.lastMs} />}
      </div>
      <p className="tape-note">{copy["rec.tape.note"]}</p>
    </section>
  );
}

function ChainView({
  copy,
  action,
  actions,
  pending,
  onOpenRecord,
}: {
  copy: Copy;
  action: RailAction | null;
  actions: RailAction[];
  pending: PendingApproval[];
  onOpenRecord: (ref: string) => void;
}) {
  if (!action) {
    return (
      <section className="chain" aria-labelledby="rec-chain-title">
        <h3 id="rec-chain-title">{copy["rec.chain.title"]}</h3>
        <p className="quiet">{copy["rec.chain.pick"]}</p>
      </section>
    );
  }
  const c = action.record.claims;
  const links = chainFor(action, actions, pending);
  return (
    <section className="chain" aria-labelledby="rec-chain-title">
      <div className="chain-head">
        <h3 id="rec-chain-title">{copy["rec.chain.title"]}</h3>
        <span className="when">
          <LocalTime ms={c.timestampMs} />
          {c.ref ? <code>{c.ref}</code> : null}
        </span>
      </div>
      <ol className="links" data-testid="box-chain">
        {links.map((l) => (
          <LinkRow key={l.id} copy={copy} link={l} />
        ))}
      </ol>
      {c.ref ? (
        <button type="button" className="ghost open" onClick={() => onOpenRecord(c.ref!)}>
          {copy["box.record.open"]}
        </button>
      ) : null}
    </section>
  );
}

function LinkRow({ copy, link }: { copy: Copy; link: ChainLink }) {
  return (
    <li className={`link ${link.state}`} data-link={link.id}>
      <i aria-hidden="true" />
      <div>
        <b>{copy[`rec.step.${link.id}`]}</b>
        <span className="state">{copy[`rec.state.${link.state}`]}</span>
        <p>{copy[`rec.say.${link.say}`]}</p>
        {link.detail ? <small>{link.detail}</small> : null}
        {link.code ? <code>{link.code}</code> : null}
      </div>
    </li>
  );
}

function HealthView({ copy, health }: { copy: Copy; health: ReturnType<typeof recordHealth> }) {
  const witness = Object.entries(health.witness);
  return (
    <section className="health" aria-labelledby="rec-health-title">
      <h3 id="rec-health-title">{copy["rec.health.title"]}</h3>
      <details className="more">
      <summary className="focusable">{copy["over.details"]}</summary>
      <dl>
        <div>
          <dt>{copy["rec.health.witness"]}</dt>
          <dd>
            {witness.length === 0 ? copy["rec.health.witness.none"] : witness.map(([k, n]) => `${k} ${n}`).join(", ")}
            <small>{copy["rec.health.witness.note"]}</small>
          </dd>
        </div>
        <div>
          <dt>{copy["rec.health.inputs"]}</dt>
          <dd>{fillCopy(copy["rec.health.inputs.value"], { n: health.inputsBound, total: health.rows })}</dd>
        </div>
        <div>
          <dt>{copy["rec.health.trust"]}</dt>
          <dd className={health.trustPinned === true ? "ok" : "warn"}>
            {health.trustPinned === null
              ? copy["rec.health.trust.unread"]
              : health.trustPinned
                ? copy["rec.health.trust.pinned"]
                : copy["rec.health.trust.open"]}
          </dd>
        </div>
        <div>
          <dt>{copy["rec.health.verify"]}</dt>
          <dd className="warn">{copy["rec.health.verify.value"]}</dd>
        </div>
      </dl>
      </details>
    </section>
  );
}

function WaitingBody({
  copy,
  lang,
  view,
  behind,
  waitingUnread,
  canApprove,
  onApprove,
}: BlackBoxProps & { copy: Copy; lang: ReturnType<typeof readLang>; view: ConsoleView }) {
  const missed = waitingUnread > 0 ? <p className="quiet">{fillCopy(copy["over.waiting.unread"], { n: waitingUnread })}</p> : null;
  if (view.kind === "none" && missed) return missed;
  if (view.kind === "none" && behind !== null) return <p className="quiet">{behind}</p>;
  if (view.kind === "none") {
    return (
      <div className="request">
        <span className="badge none" data-testid="box-badge">
          {copy["box.badge.none"]}
        </span>
        <p className="quiet">{copy["box.none"]}</p>
      </div>
    );
  }
  const { row, resolution } = view;
  // Only a payment has an amount in minor units and a payee the policy lists.
  const spend = row.subject === "spend";
  const money = spend ? formatMinor(row.amount, row.currency, lang) : null;
  const parts = spend ? splitMoney(row.amount, row.currency, lang) : null;
  const payee = spend && row.payee !== undefined ? shownText(row.payee) : null;
  const approver = resolution?.inputs?.approver;
  const waiting = view.kind === "waiting";
  return (
    <div className="request">
      <span className={`badge ${view.kind}`} data-testid="box-badge">
        {copy[`box.badge.${view.kind}`]}
      </span>
      {missed}
      {behind !== null ? <p className="quiet">{behind}</p> : null}
      <p className="who">
        {shownText(row.brain)}
        <span>
          {shownText(row.subject)}
          {payee === null ? "" : ` → ${payee}`}
        </span>
      </p>
      {spend ? (
        <div className="amount" data-testid="box-amount">
          {parts ? (
            <>
              {parts.whole}
              <span>{parts.fraction}</span>
            </>
          ) : (
            copy["spend.amount.unmeasured"]
          )}
        </div>
      ) : null}
      <p className="rule">{fillCopy(copy["box.request.rule"], { rule: row.ruleText ?? copy["line.rule.missing"] })}</p>
      {waiting ? (
        <p className="quiet">
          <Expires when={copy["box.request.expires"]} ms={row.expiresAtMs} />
        </p>
      ) : null}
      {!waiting && approver ? <p className="quiet">{`${shownText(approver.id)}${approver.via ? ` / ${approver.via}` : ""}`}</p> : null}
      {waiting ? (
        canApprove && onApprove ? (
          <ConsoleApprove
            key={`${row.ref}:${row.requestHash}`}
            copy={copy}
            row={row}
            money={money}
            payee={payee}
            behind={behind !== null}
            onApprove={onApprove}
          />
        ) : (
          <p className="decision-scope" data-testid="box-no-scope">
            {copy["box.request.noScope"]}
          </p>
        )
      ) : null}
      <dl className="facts">
        <div>
          <dt>{copy["box.record.amount"]}</dt>
          <dd data-testid="box-record-amount">{money ?? "—"}</dd>
        </div>
        <div>
          <dt>{copy["box.record.hash"]}</dt>
          <dd>
            <code>{row.requestHash}</code>
          </dd>
        </div>
      </dl>
    </div>
  );
}

/** Asks first, sends the request the screen shows, and repeats the body's answer. */
function ConsoleApprove({
  copy,
  row,
  money,
  payee,
  behind,
  onApprove,
}: {
  copy: Copy;
  row: PendingApproval;
  money: string | null;
  payee: string | null;
  /** The list this row is from is an old one: the call can have been answered since, so it is not offered. */
  behind: boolean;
  onApprove: (ref: string, requestHash: string) => Promise<ApproveOutcome>;
}) {
  const pin = usePinnedApproval(row);

  const refused = notApprovable(copy, row);
  if (refused !== null) {
    return (
      <p className="decision-said" data-testid="box-approve-unbound">
        {refused}
      </p>
    );
  }
  if (!pin.asking) {
    return (
      <>
        {pin.said === null ? null : (
          <p className="decision-said" data-testid="box-approve-outcome">
            {pin.said.text}
          </p>
        )}
        {behind || pin.said?.over ? null : (
          <div className="decision-buttons">
            <button type="button" className="primary" onClick={() => pin.ask()}>
              {copy["approve.button"]}
            </button>
          </div>
        )}
      </>
    );
  }
  return (
    <div className="decision-buttons" data-testid="box-approve-confirm">
      <p className="decision-ask">
        {copy["approve.title"]}
        <small>
          {shownText(row.subject)}
          {money !== null ? ` · ${money}` : ""}
          {payee === null ? "" : ` → ${payee}`} · {row.ruleText ?? copy["line.rule.missing"]}
        </small>
      </p>
      <HeldRequest copy={copy} row={row} />
      <button
        type="button"
        className="primary"
        disabled={pin.sending || behind}
        onClick={() => {
          const started = pin.beginSend();
          if (!started) return;
          void onApprove(started.row.ref, started.row.requestHash).then(
            (out) => pin.finish(started.epoch, approveOutcomeText(copy, out), endOf(out) !== null),
            (err: unknown) => pin.finish(started.epoch, approveFailureText(copy, err), false),
          );
        }}
      >
        {pin.sending ? copy["approve.sending"] : copy["approve.yes"]}
      </button>
      <button type="button" className="ghost" disabled={pin.sending} onClick={() => pin.dismiss()}>
        {copy["approve.no"]}
      </button>
    </div>
  );
}
