/**
 * One period report, made in a process of its own for the operator panel.
 * `report-runner.ts` starts it; nobody types its name. The work is what
 * `verax report` does and the bytes are the same: this file reads what is
 * asked for on stdin and writes the finished report to stdout.
 *
 * It only reads the state directory. The first line it writes is the length
 * of what follows, so a report cut short is not taken for a whole one.
 */
import { makeReport, renderReportHtml, reportDigest, serializePeriodReport } from "./report-cli.ts";
import { reportWindow } from "./report-window.ts";

/** What the runner asks for. `v` changes when the meaning of a member does. */
export type ReportJob = { v: 1; stateDir: string; from: string; to: string; format: "html" | "json" };

function asReportJob(value: unknown): ReportJob | null {
  if (!value || typeof value !== "object") return null;
  const { v, stateDir, from, to, format } = value as Record<string, unknown>;
  if (v !== 1 || typeof stateDir !== "string" || stateDir === "") return null;
  if (typeof from !== "string" || typeof to !== "string") return null;
  if (format !== "html" && format !== "json") return null;
  return { v, stateDir, from, to, format };
}

async function reportBytes(job: ReportJob): Promise<string> {
  const window = reportWindow(job.from, job.to);
  if (!window.ok) throw new Error(`report job: ${window.reason}`);
  const report = await makeReport({
    dir: job.stateDir,
    from: job.from,
    to: job.to,
    fromMs: window.fromMs,
    toExclusive: window.toExclusive,
    pins: {},
  });
  const json = serializePeriodReport(report);
  return job.format === "json" ? json : renderReportHtml(report, reportDigest(json));
}

async function main(): Promise<void> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  const job = asReportJob(JSON.parse(Buffer.concat(chunks).toString("utf8")));
  if (!job) throw new Error("report job: not a job this version knows");
  const body = Buffer.from(await reportBytes(job), "utf8");
  process.stdout.write(`${body.length}\n`);
  process.stdout.write(body);
}

// An error here is an exit code that is not 0, which is what the runner reads.
await main();
