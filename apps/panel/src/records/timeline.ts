import type { Lang } from "../lang.ts";
import type { RailAction } from "../rail/types.ts";
import { localClock, localDate, localStamp, utcStamp } from "./time.ts";

export type TimelineMark = {
  ref: string;
  timestampMs: number;
  leftPct: number;
  stamp: string;
};

/**
 * The strip mark's UTC stamp to the second (mark.stamp). Display uses
 * localStamp; a <time> element carries utcStamp, which keeps milliseconds.
 */
export function formatStamp(ms: number): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "not measured";
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/**
 * Place marks from the records' own timestamps. No fake ruler: a sparse
 * ledger stays sparse. A single stamp sits at the start, not in a
 * invented middle.
 */
export function timelineMarks(actions: readonly RailAction[]): TimelineMark[] {
  const rows = actions
    .map((a) => {
      const ref = a.record.claims.ref;
      if (!ref) return null;
      return { ref, timestampMs: a.record.claims.timestampMs };
    })
    .filter((row): row is { ref: string; timestampMs: number } => row !== null);
  if (rows.length === 0) return [];
  const times = rows.map((r) => r.timestampMs);
  const min = Math.min(...times);
  const max = Math.max(...times);
  const span = max - min;
  return rows.map((r) => ({
    ref: r.ref,
    timestampMs: r.timestampMs,
    leftPct: span === 0 ? 0 : ((r.timestampMs - min) / span) * 100,
    stamp: formatStamp(r.timestampMs),
  }));
}

export type TimelineGroup = {
  key: string;
  refs: string[];
  leftPx: number;
  label: string;
  title: string;
  count: number;
};

/** The value a strip mark carries in dateTime and title: exact, milliseconds kept. */
function exactStamp(ms: number): string {
  return utcStamp(ms) || formatStamp(ms);
}

export function sameUtcDay(marks: readonly TimelineMark[]): boolean {
  if (marks.length === 0) return true;
  const day = (ms: number) => formatStamp(ms).slice(0, 10);
  const first = day(marks[0]!.timestampMs);
  return marks.every((m) => day(m.timestampMs) === first);
}

/**
 * The strip prints times in the viewer's zone, so whether a label can drop
 * its date is decided on the viewer's day, not the UTC day.
 */
export function sameLocalDay(marks: readonly TimelineMark[], lang: Lang): boolean {
  if (marks.length === 0) return true;
  const first = localDate(marks[0]!.timestampMs, lang);
  return marks.every((m) => localDate(m.timestampMs, lang) === first);
}

/**
 * Lay the marks out in pixels and fold the ones that would print on top of
 * each other into a single mark that says how many it stands for. Positions
 * stay the records' own; crowding is measured on the boxes, not guessed, and
 * a fold is declared on the strip rather than hidden behind a clipped label.
 *
 * A track of unknown width means nothing was measured, so nothing is folded:
 * the caller gets one group per mark and can place them by percentage.
 */
export function timelineGroups(
  marks: readonly TimelineMark[],
  trackWidthPx: number,
  markWidthPx: number,
  short: boolean,
  lang: Lang = "en",
): TimelineGroup[] {
  // The label is what a person reads. The title stays the UTC stamp.
  const stamp = (ms: number) => (short ? localClock(ms, lang) : localStamp(ms, lang));
  const rows = [...marks].sort((a, b) => a.timestampMs - b.timestampMs);
  if (trackWidthPx <= 0 || markWidthPx <= 0) {
    return rows.map((m) => ({
      key: m.ref,
      refs: [m.ref],
      leftPx: -1,
      label: stamp(m.timestampMs),
      title: exactStamp(m.timestampMs),
      count: 1,
    }));
  }
  const span = Math.max(trackWidthPx - markWidthPx, 0);
  const out: { refs: string[]; times: number[]; leftPx: number }[] = [];
  for (const m of rows) {
    const leftPx = Math.min(Math.max((m.leftPct / 100) * span, 0), span);
    const last = out[out.length - 1];
    if (last && leftPx - last.leftPx < markWidthPx) {
      last.refs.push(m.ref);
      last.times.push(m.timestampMs);
      continue;
    }
    out.push({ refs: [m.ref], times: [m.timestampMs], leftPx });
  }
  return out.map((g) => ({
    key: g.refs[0]!,
    refs: g.refs,
    leftPx: g.leftPx,
    label: g.refs.length === 1 ? stamp(g.times[0]!) : String(g.refs.length),
    title: g.times.map((t) => exactStamp(t)).join(" · "),
    count: g.refs.length,
  }));
}
