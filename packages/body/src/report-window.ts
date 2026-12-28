/** The days a period report covers, read the same way for `verax report` and for the operator panel. */

const DAY_MS = 86_400_000;

/** UTC midnight for a calendar date, or null when the string is not YYYY-MM-DD. */
export function parseReportDate(raw: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const ms = Date.UTC(year, month - 1, day);
  const d = new Date(ms);
  if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day) return null;
  return ms;
}

export type ReportWindow = { ok: true; fromMs: number; toExclusive: number } | { ok: false; reason: "not-a-date" | "reversed" };

/** Both days are in the report, and both are UTC. */
export function reportWindow(from: string, to: string): ReportWindow {
  const fromMs = parseReportDate(from);
  const toStart = parseReportDate(to);
  if (fromMs === null || toStart === null) return { ok: false, reason: "not-a-date" };
  if (fromMs > toStart) return { ok: false, reason: "reversed" };
  return { ok: true, fromMs, toExclusive: toStart + DAY_MS };
}
