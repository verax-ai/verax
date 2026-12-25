import { useState } from "react";

import { buildAuditPack, downloadAuditPack } from "../audit-pack.ts";
import { panelBuildStamp } from "../build-stamp.ts";
import type { Copy } from "../copy.ts";
import { fillCopy } from "../fill.ts";
import { utcDay } from "./readings.ts";
import type { Reports } from "./report.ts";

/** What the panel can hand to somebody else, and what is in each. */
export type FilesProps = {
  /** Null where there is nobody to ask for a report: the sample. */
  reports: Reports | null;
  /** Whether this page's body answers `/api/report`. */
  ownListener: boolean;
  demo: boolean;
  nowMs: number;
  ledgerDecisions: readonly unknown[];
  ledgerEffects: readonly unknown[];
};

export function clockOf(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

/** Drawn on the overview and in the black box's shadow tree, so its style is in shared.css. */
export function Files({ copy, reports, ownListener, demo, nowMs, ledgerDecisions, ledgerEffects }: FilesProps & { copy: Copy }) {
  const [today] = useState(() => utcDay(Date.now()));
  const [from, setFrom] = useState(`${today.slice(0, 8)}01`);
  const [to, setTo] = useState(today);
  const inOrder = from !== "" && to !== "" && from <= to;
  const run = reports?.run ?? null;
  return (
    <section className="files" aria-labelledby="files-title" data-testid="files">
      <h2 id="files-title">{copy["files.title"]}</h2>
      <div className="files-two">
        <div>
          <h3>{copy["files.report"]}</h3>
          <p>{copy["files.report.scope"]}</p>
          {demo || !ownListener ? (
            <p className="muted">{copy[demo ? "files.report.sample" : "files.report.terminal"]}</p>
          ) : run?.for === "file" ? (
            <p className="files-run">
              <span role="timer">{fillCopy(copy["files.report.running"]!, { time: clockOf(nowMs - run.startedAtMs) })}</span>
              <button type="button" className="focusable" onClick={() => reports?.cancel()}>
                {copy["over.cancel"]}
              </button>
            </p>
          ) : (
            <div className="files-ask">
              <label>
                {copy["files.from"]}
                <input type="date" className="focusable" value={from} onChange={(event) => setFrom(event.target.value)} />
              </label>
              <label>
                {copy["files.to"]}
                <input type="date" className="focusable" value={to} onChange={(event) => setTo(event.target.value)} />
              </label>
              <button
                type="button"
                className="focusable primary"
                disabled={!inOrder || run !== null}
                onClick={() => reports?.download(from, to)}
              >
                {copy["files.report.get"]}
              </button>
            </div>
          )}
          {!inOrder ? <p role="alert">{copy["files.order"]}</p> : null}
          {reports !== null && run === null && reports.file !== null ? (
            <p role="status" data-testid="files-said">
              {copy[reports.file === "saved" ? "files.report.saved" : `over.noReport.${reports.file}`]}
            </p>
          ) : null}
          <p className="muted">{copy["files.report.day"]}</p>
        </div>
        <div>
          <h3>{copy["files.pack"]}</h3>
          <p>{copy["files.pack.scope"]}</p>
          <button
            type="button"
            className="focusable"
            data-testid="box-audit"
            onClick={() => {
              const at = new Date();
              downloadAuditPack(
                buildAuditPack({ demo, decisions: ledgerDecisions, effects: ledgerEffects, buildStamp: panelBuildStamp, downloadedAt: at }),
                at,
              );
            }}
          >
            {copy["box.audit"]}
          </button>
        </div>
      </div>
    </section>
  );
}
