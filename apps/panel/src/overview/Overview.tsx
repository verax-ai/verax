import { useState, type ReactNode } from "react";

import type { Copy } from "../copy.ts";
import { fillCopy } from "../fill.ts";
import type { ApproveOutcome } from "../observatory/Observatory.tsx";
import { formatAge } from "../rail/coverage.ts";
import type { PendingApproval } from "../rail/types.ts";
import { ApproveControl, pendingMoney } from "../records/ApproveControl.tsx";
import { ApproveResult, type EndedCall } from "../records/ApproveResult.tsx";
import { requestExcerpt } from "../records/HeldRequest.tsx";
import { LocalTime } from "../records/LocalTime.tsx";
import { shownText } from "../records/shown-text.ts";
import { ConnectAgent } from "./ConnectAgent.tsx";
import { clockOf, Files, type FilesProps } from "./Files.tsx";
import { current, isEmpty, utcDay, waitingOf, type Reading, type Readings } from "./readings.ts";
import { intactSays, runningSays, type Says } from "./say.ts";

/** How many held calls stand on the first screen. The rest are one press away. */
const SHOWN = 3;

export type OverviewProps = FilesProps & {
  readings: Readings;
  /** Held calls, as every tab has them. */
  pending: PendingApproval[];
  canApprove: boolean;
  onApprove?: (ref: string, requestHash: string) => Promise<ApproveOutcome>;
  /** What came of the last press that ended a call, on whichever tab it was. */
  approved: EndedCall | null;
  onAllWaiting: () => void;
  /** The page shows a decision, of whatever kind. */
  decided: boolean;
  /** A decision on something an agent asked for is on the page. A stop, a resume and a removed passkey leave decisions too. */
  agentCalled: boolean;
};

/** The body counted nothing, and nothing is on the page either: the ledger's answer can be in before the count of the same round. */
const nothingYet = ({ readings, pending, decided }: OverviewProps): boolean =>
  isEmpty(current(readings.health)) && pending.length === 0 && !decided;

/**
 * The first screen: four questions, each with one sentence for an answer. A
 * sentence says what was found out and no more. What the machine calls things
 * is under "Details", where whoever needs it finds all of it.
 */
export function Overview(props: OverviewProps & { copy: Copy }) {
  const { copy, readings, demo } = props;
  const health = current(readings.health);
  const running = runningSays(readings);
  if (nothingYet(props) && running.tone === "ok" && !demo) {
    return (
      <div className="overview" data-testid="overview">
        <section className="welcome" data-testid="over-welcome">
          <h2>{copy["over.welcome.title"]}</h2>
          <p>{copy["over.welcome.how"]}</p>
          <ConnectAgent copy={copy} connect={health?.connect} />
          <p className="muted">{copy["over.welcome.wait"]}</p>
        </section>
      </div>
    );
  }
  return (
    <div className="overview" data-testid="overview">
      {readings.sawEmpty && props.agentCalled ? (
        <p className="arrived" role="status" data-testid="over-first">
          {copy["over.first"]}
        </p>
      ) : null}
      <div className="cards">
        <Running {...props} says={running} />
        <Intact {...props} />
        <WaitingCard {...props} />
        <TodayCard {...props} />
      </div>
      <Files {...props} />
      {demo ? null : (
        <details className="more" data-testid="over-connect">
          <summary className="focusable">{copy["over.connect"]}</summary>
          <ConnectAgent copy={copy} connect={readings.health?.value?.connect} />
        </details>
      )}
    </div>
  );
}

function Card({ id, title, says, children }: { id: string; title: string | undefined; says: { tone: Says["tone"]; text: ReactNode }; children?: ReactNode }) {
  return (
    <section className={`card ${says.tone}`} aria-labelledby={`over-${id}-title`} data-testid={`over-${id}`}>
      <h2 id={`over-${id}-title`}>{title}</h2>
      <p className="card-says">
        <i aria-hidden="true" />
        <span>{says.text}</span>
      </p>
      {children}
    </section>
  );
}

function Details({ copy, children }: { copy: Copy; children: ReactNode }) {
  return (
    <details className="more">
      <summary className="focusable">{copy["over.details"]}</summary>
      {children}
    </details>
  );
}

/** Under an answer that is no longer today's news: how old it is. */
function Behind({ copy, reading, nowMs }: { copy: Copy; reading: Reading<unknown>; nowMs: number }) {
  if (reading.failed === null || reading.value === null) return null;
  return <p className="card-behind">{fillCopy(copy["over.behind"]!, { ago: formatAge(nowMs - reading.atMs, copy) })}</p>;
}

function Running({ copy, readings, nowMs, says }: OverviewProps & { copy: Copy; says: Says }) {
  const health = readings.health?.value ?? null;
  const since = current(readings.halt)?.since;
  return (
    <Card id="running" title={copy["over.running"]} says={{ tone: says.tone, text: copy[says.key] }}>
      {says.key === "over.running.halted" && since ? (
        <p>
          {fillCopy(copy["over.running.halted.by"]!, { who: shownText(since.by) })} <LocalTime ms={since.atMs} />
        </p>
      ) : null}
      {says.key === "over.running.silent" ? <p>{copy[health?.mode === "local" ? "over.silent.how.local" : "over.silent.how"]}</p> : null}
      {readings.health !== null ? <Behind copy={copy} reading={readings.health} nowMs={nowMs} /> : null}
      {health !== null ? (
        <Details copy={copy}>
          <ul>
            {typeof health.ledgerUnreadable === "string" ? (
              <li>{fillCopy(copy["status.unreadable"]!, { line: health.ledgerUnreadable })}</li>
            ) : (
              <>
                <li>{fillCopy(copy["status.decisions"]!, { n: health.decisions ?? copy.unmeasured! })}</li>
                <li>{fillCopy(copy["status.effects"]!, { n: health.effects ?? copy.unmeasured! })}</li>
              </>
            )}
            <li>
              {copy["over.lastDecision"]} {typeof health.lastDecisionMs === "number" ? <LocalTime ms={health.lastDecisionMs} /> : copy[health.lastDecisionMs === null ? "over.none" : "unmeasured"]}
            </li>
          </ul>
        </Details>
      ) : null}
    </Card>
  );
}

function Intact(props: OverviewProps & { copy: Copy }) {
  const { copy, readings, reports, ownListener, demo, nowMs } = props;
  const checked = reports?.checked ?? null;
  const run = reports?.run ?? null;
  // While a check runs, nothing of the one before stands beside it.
  const said = checked !== null && typeof checked === "object" && run?.for !== "check" ? checked : null;
  const says = run?.for === "check" ? ({ tone: "unknown", key: "over.intact.running" } as const) : intactSays(checked, nothingYet(props));
  const noCheck = says.key === "over.intact.empty";
  return (
    <Card
      id="intact"
      title={copy["over.intact"]}
      says={{
        tone: says.tone,
        text: (
          <>
            {copy[demo ? "over.intact.sample" : ownListener ? says.key : "over.intact.terminal"]}
            {says.key === "over.intact.consistent" && said !== null ? (
              <>
                {" "}
                <span className="card-when">
                  (<LocalTime ms={said.atMs} clock />)
                </span>
              </>
            ) : null}
          </>
        ),
      }}
    >
      {says.key === "over.intact.consistent" ? <p>{copy["over.intact.after"]}</p> : null}
      {demo || !ownListener ? null : run?.for === "check" ? (
        <p className="files-run">
          <span role="timer">{clockOf(nowMs - run.startedAtMs)}</span>
          <button type="button" className="focusable" onClick={() => reports?.cancel()}>
            {copy["over.cancel"]}
          </button>
        </p>
      ) : noCheck ? null : (
        <button
          type="button"
          className="focusable primary"
          disabled={run !== null}
          onClick={() => reports?.check(utcDay(readings.today?.value?.toMs ?? Date.now()))}
        >
          {copy[checked === null ? "over.intact.do" : "over.intact.again"]}
        </button>
      )}
      <Details copy={copy}>
        <p>{copy["over.intact.about"]}</p>
        {said !== null ? (
          <ul>
            <li>
              {copy["over.intact.at"]} <LocalTime ms={said.atMs} />
            </li>
            <li>{fillCopy(copy[said.verdict === "consistent" ? "over.intact.day" : "over.intact.day.asked"]!, { day: said.day })}</li>
            {said.headHash !== null ? (
              <li>
                {copy["over.intact.head"]} <code>{said.headHash}</code>
              </li>
            ) : null}
            {said.problems.map((name) => (
              <li key={name}>
                <code>{shownText(name)}</code>
              </li>
            ))}
          </ul>
        ) : null}
      </Details>
    </Card>
  );
}

function WaitingCard({ copy, readings, pending, approved, canApprove, onApprove, onAllWaiting, nowMs }: OverviewProps & { copy: Copy }) {
  const reading = readings.waiting;
  const waiting = reading?.value ?? null;
  if (reading === null || waiting === null) {
    return <Card id="waiting" title={copy["over.waiting"]} says={{ tone: "unknown", text: copy[reading === null ? "over.asking" : "over.unread"] }} />;
  }
  const rows = waitingOf(pending);
  const n = rows.length;
  const text =
    n === 0 && waiting.unread === 0
      ? copy["over.waiting.none"]
      : fillCopy(copy[waiting.unread > 0 ? "over.waiting.asRead" : "over.waiting.some"]!, { n });
  const behind = reading.failed !== null;
  return (
    <Card id="waiting" title={copy["over.waiting"]} says={{ tone: behind ? "unknown" : n > 0 || waiting.unread > 0 ? "attention" : "ok", text }}>
      <Behind copy={copy} reading={reading} nowMs={nowMs} />
      {waiting.unread > 0 ? <p>{fillCopy(copy["over.waiting.unread"]!, { n: waiting.unread })}</p> : null}
      {approved !== null && !rows.some((row) => row.ref === approved.ref) ? <ApproveResult copy={copy} ended={approved} className="approve-outcome" /> : null}
      {n === 0 ? null : (
        <ul className="held" data-testid="over-held">
          {rows.slice(0, SHOWN).map((row) => {
            const excerpt = row.subject === "spend" ? null : requestExcerpt(row);
            const what = `${shownText(row.subject)}${pendingMoney(copy, row)}`;
            return (
              <li key={`${row.ref}:${row.requestHash}`}>
                <b>{what}</b>
                <span className="muted">
                  {" "}
                  <bdi>{shownText(row.brain)}</bdi> · {copy["over.waiting.until"]} <LocalTime ms={row.expiresAtMs} />
                </span>
                {excerpt !== null ? <code className="excerpt">{excerpt}</code> : null}
                {canApprove && onApprove ? (
                  <ApproveControl
                    copy={copy}
                    row={row}
                    behind={behind}
                    onApprove={onApprove}
                  />
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {n > 0 ? <p className="muted">{copy["over.waiting.not"]}</p> : null}
      {n > SHOWN ? (
        <button type="button" className="focusable" onClick={onAllWaiting}>
          {fillCopy(copy["over.waiting.all"]!, { n })}
        </button>
      ) : null}
    </Card>
  );
}

function TodayCard({ copy, readings, demo, nowMs }: OverviewProps & { copy: Copy }) {
  const reading = readings.today;
  const today = reading?.value ?? null;
  const title = copy[demo ? "over.today.sample" : "over.today"];
  if (reading === null || today === null) {
    return <Card id="today" title={title} says={{ tone: "unknown", text: copy[reading === null ? "over.asking" : "over.unread"] }} />;
  }
  const total = today.allowed + today.denied + today.deferred;
  const text =
    total === 0 && today.unread === 0
      ? copy["over.today.none"]
      : fillCopy(copy[today.unread > 0 ? "over.today.atLeast" : "over.today.some"]!, { n: total });
  return (
    <Card id="today" title={title} says={{ tone: reading.failed !== null ? "unknown" : today.unread > 0 ? "attention" : "ok", text }}>
      <Behind copy={copy} reading={reading} nowMs={nowMs} />
      {total === 0 ? null : (
        <dl className="split">
          {(["allowed", "denied", "deferred"] as const).map((kind) => (
            <div key={kind} className={kind}>
              <dt>{copy[`over.today.${kind}`]}</dt>
              <dd>{today[kind]}</dd>
            </div>
          ))}
        </dl>
      )}
      {demo ? null : (
        <Details copy={copy}>
          <ul>
            {today.unread > 0 ? <li>{fillCopy(copy["over.today.unread"]!, { n: today.unread })}</li> : null}
            <li>{copy["over.today.since"]}</li>
            <li>{fillCopy(copy["over.today.utc"]!, { day: utcDay(today.toMs) })}</li>
          </ul>
        </Details>
      )}
    </Card>
  );
}
