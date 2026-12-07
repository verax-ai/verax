import { panelCopy } from "./copy.ts";
import { LocalTime } from "./records/LocalTime.tsx";
export type ReconcileMatch = {
  effect?: { ref?: string };
};

export type ReconcileCardReport = {
  scope: {
    channel: string;
    windowStartMs: number;
    windowEndMs: number;
    rowCount: number;
  };
  ghost: unknown[];
  matched?: ReconcileMatch[];
  authorizedUnpaid?: { ref?: string }[];
};

function ReconcileScope({
  copy,
  report,
}: {
  copy: ReturnType<typeof panelCopy>;
  report: ReconcileCardReport;
}) {
  const template = copy["reconcile.scope"]
    .replace("{channel}", report.scope.channel)
    .replace("{ghosts}", String(report.ghost.length));
  const [head, rest] = template.split("{from}");
  const [mid, tail] = (rest ?? "").split("{to}");
  return (
    <p>
      {head}
      <LocalTime ms={report.scope.windowStartMs} />
      {mid}
      <LocalTime ms={report.scope.windowEndMs} />
      {tail ?? ""}
    </p>
  );
}

export function ReconcileCard({ report }: { report: ReconcileCardReport | null }) {
  const copy = panelCopy();
  if (report === null) {
    return (
      <section className="reconcile-card" data-connected="no">
        <p>{copy["reconcile.unbound"]}</p>
      </section>
    );
  }
  return (
    <section className="reconcile-card" data-connected="yes">
      <ReconcileScope copy={copy} report={report} />
    </section>
  );
}
