import { useCallback, useEffect, useRef, useState } from "react";

import type { PanelSession } from "../panel-session.ts";
import { saveFile } from "../save-file.ts";

/** Why there is no report. `refused` is an answer that was not one of the body's own. */
export type NoReport = "busy" | "closing" | "too-slow" | "failed" | "silent";

/** What the body's own check of the whole ledger came to. */
export type Checked = {
  /** `unsettled`: the files kept changing while they were read, which says nothing against them. */
  verdict: "consistent" | "unsettled" | "not-shown";
  /** The problem classes the report names. */
  problems: string[];
  headHash: string | null;
  day: string;
  /** When the check began. A record written later can be in it or not: the body does not say which moment it read. */
  atMs: number;
};

export type Run = { for: "check" | "file"; startedAtMs: number };

export type Reports = {
  run: Run | null;
  /** The outcome of the last check that was not cancelled. */
  checked: Checked | NoReport | null;
  /** The outcome of the last download that was not cancelled. */
  file: "saved" | NoReport | null;
  check(day: string): void;
  download(from: string, to: string): void;
  cancel(): void;
};

/** The body's name for a ledger that would not hold still, in `verification.problems`. */
const UNSETTLED = "ledger-unsettled";

/** Null when the answer is not a report: a missing verdict is not a bad one, and never a good one. */
export function checkedOf(body: unknown, day: string, atMs: number): Checked | null {
  const report = body as { headHash?: unknown; verification?: { ok?: unknown; problems?: unknown } } | null;
  const { ok, problems } = report?.verification ?? {};
  if (typeof ok !== "boolean" || !Array.isArray(problems) || !problems.every((row): row is string => typeof row === "string")) return null;
  // A report that says yes and names a problem has not said yes.
  const verdict = ok && problems.length === 0 ? "consistent" : problems.includes(UNSETTLED) ? "unsettled" : "not-shown";
  return { verdict, problems, headHash: typeof report?.headHash === "string" ? report.headHash : null, day, atMs };
}

async function whyNot(res: Response): Promise<NoReport> {
  const body = (await res.json().catch(() => null)) as { error?: unknown } | null;
  if (body?.error === "busy" || body?.error === "closing") return body.error;
  return body?.error === "report-too-slow" ? "too-slow" : "failed";
}

/**
 * The two things a page asks `/api/report` for. The body makes one report at a
 * time, so the page asks for one at a time, whichever tab the button is on.
 */
export function useReports(session: PanelSession): Reports {
  const [run, setRun] = useState<Run | null>(null);
  const [checked, setChecked] = useState<Reports["checked"]>(null);
  const [file, setFile] = useState<Reports["file"]>(null);
  const going = useRef<AbortController | null>(null);
  useEffect(() => () => going.current?.abort(), []);

  const ask = useCallback(
    async <T>(kind: Run["for"], query: string, read: (res: Response, startedAtMs: number) => Promise<T | null>, done: (out: T | NoReport) => void) => {
      if (going.current !== null) return;
      const stop = new AbortController();
      going.current = stop;
      const startedAtMs = Date.now();
      setRun({ for: kind, startedAtMs });
      let out: T | NoReport;
      try {
        const res = await session.fetch(`/api/report?${query}`, { signal: stop.signal }, "use");
        out = res.ok ? ((await read(res, startedAtMs)) ?? "failed") : await whyNot(res);
      } catch {
        out = "silent";
      }
      // Cancelled, or the session is over and this page gone: what the last one came to still stands.
      if (stop.signal.aborted) return;
      going.current = null;
      setRun(null);
      done(out);
    },
    [session],
  );

  return {
    run,
    checked,
    file,
    check: (day) =>
      void ask(
        "check",
        `from=${day}&to=${day}&format=json`,
        async (res, startedAtMs) => checkedOf(await res.json().catch(() => null), day, startedAtMs),
        setChecked,
      ),
    download: (from, to) =>
      void ask(
        "file",
        `from=${from}&to=${to}&format=html`,
        async (res) => {
          saveFile(await res.blob(), `verax-report-${from}-to-${to}.html`);
          return "saved" as const;
        },
        setFile,
      ),
    cancel: () => {
      going.current?.abort();
      going.current = null;
      setRun(null);
    },
  };
}
