import type { Lang } from "../lang.ts";

/**
 * English reads day-month-year (`7 Sep 2026, 19:53:21`). The locale `en`
 * puts the month first, so the panel's English uses `en-GB`. Turkish `tr`
 * already reads `7 Ara 2026 19:53:21`. Both are the viewer's local zone:
 * no timeZone is set, so Intl uses the machine's.
 */
const LOCALE: Record<Lang, string> = { en: "en-GB", tr: "tr" };

/**
 * Exact UTC stamp. Milliseconds are kept when the instant has them and left
 * out when they are zero. Empty when the instant cannot be read.
 */
export function utcStamp(ms: number): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "";
  const iso = d.toISOString();
  return iso.endsWith(".000Z") ? `${iso.slice(0, -5)}Z` : iso;
}

function parts(ms: number, lang: Lang): Record<string, string> | null {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return null;
  const fmt = new Intl.DateTimeFormat(LOCALE[lang], {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
  const out: Record<string, string> = {};
  for (const part of fmt.formatToParts(d)) {
    if (part.type !== "literal") out[part.type] = part.value;
  }
  return out;
}

/** Date only, in the panel language. Empty when the instant cannot be read. */
export function localDate(ms: number, lang: Lang): string {
  const p = parts(ms, lang);
  if (!p?.day || !p.month || !p.year) return "";
  return `${p.day} ${p.month.replace(/\.$/, "")} ${p.year}`;
}

/** Time of day only, 24-hour, in the viewer's zone. */
export function localClock(ms: number, lang: Lang): string {
  const p = parts(ms, lang);
  if (!p?.hour || !p.minute || !p.second) return "";
  return `${p.hour}:${p.minute}:${p.second}`;
}

/** Readable local stamp. English has a comma before the time; Turkish does not. A dash when the instant cannot be read, in either language. */
export function localStamp(ms: number, lang: Lang): string {
  const date = localDate(ms, lang);
  const clock = localClock(ms, lang);
  if (!date || !clock) return "—";
  return lang === "tr" ? `${date} ${clock}` : `${date}, ${clock}`;
}
