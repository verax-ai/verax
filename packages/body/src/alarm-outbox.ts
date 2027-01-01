import { existsSync, readdirSync, readFileSync, statSync, unlinkSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

import { appendLine, ledgerLineVerdict, makeDirs, repeatedMemberDocument } from "@verax-ai/proxy";
import { writeFileAtomic } from "./atomic-write.ts";

export const ALARM_OUTBOX_DIR = "alarm-outbox";
export const ALARM_HISTORY = "alarm-history.jsonl";
export const ALARM_EVENT_ID = /^[0-9a-f-]{36}$/i;

export type AlarmEnvelope = { payload: Record<string, unknown>; sig: string };

export function isAlarmEventId(eventId: string): boolean {
  if (!ALARM_EVENT_ID.test(eventId)) return false;
  if (eventId.includes("/") || eventId.includes("\\") || eventId.includes("..")) return false;
  return true;
}

/** A leaf name that cannot walk out of the outbox directory. */
export function isSafeOutboxEventId(eventId: string): boolean {
  if (eventId === "" || eventId.includes("/") || eventId.includes("\\") || eventId.includes("..")) return false;
  return true;
}

function outboxDir(stateDir: string): string {
  return join(stateDir, ALARM_OUTBOX_DIR);
}

function outboxPath(stateDir: string, eventId: string): string {
  if (!isSafeOutboxEventId(eventId)) throw new Error("alarm-event-id-invalid");
  const dir = resolve(outboxDir(stateDir));
  const leaf = `${eventId}.json`;
  const path = resolve(dir, leaf);
  const rel = relative(dir, path);
  if (rel === "" || isAbsolute(rel) || rel.startsWith("..") || rel.split(sep).includes("..")) {
    throw new Error("alarm-outbox-path-escape");
  }
  if (path !== join(dir, leaf)) throw new Error("alarm-outbox-path-escape");
  return path;
}

/** Same-name file beside the outbox directory. A folder here blocks the write. */
export const ALARM_OUTBOX_RECORD = `${ALARM_OUTBOX_DIR}.json`;

function outboxRecordPath(stateDir: string): string {
  return join(stateDir, ALARM_OUTBOX_RECORD);
}

function readOutboxEnvelope(path: string): AlarmEnvelope | null {
  try {
    if (!statSync(path).isFile()) return null;
    const text = readFileSync(path, "utf8");
    if (repeatedMemberDocument(text)) return null;
    const parsed = JSON.parse(text) as AlarmEnvelope;
    if (!parsed || typeof parsed !== "object" || typeof parsed.sig !== "string" || parsed.sig === "") return null;
    if (!parsed.payload || typeof parsed.payload !== "object") return null;
    const id = parsed.payload.eventId;
    if (typeof id !== "string" || !isSafeOutboxEventId(id)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function hasAlarmOutbox(stateDir: string, eventId: string): boolean {
  if (!isSafeOutboxEventId(eventId)) return false;
  const envelope = readOutboxEnvelope(outboxPath(stateDir, eventId));
  return envelope !== null && envelope.payload.eventId === eventId;
}

export function deliveredAlarmIds(stateDir: string): Set<string> {
  const path = join(stateDir, ALARM_HISTORY);
  if (!existsSync(path)) return new Set();
  const raw = readFileSync(path, "utf8");
  const ids = new Set<string>();
  for (const line of raw.split("\n")) {
    if (line.trim() === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") continue;
    try {
      const row = JSON.parse(line) as { eventId?: unknown };
      if (typeof row.eventId === "string" && isSafeOutboxEventId(row.eventId)) ids.add(row.eventId);
    } catch {
      // A torn history line is not a delivery.
    }
  }
  return ids;
}

export function hasAlarmDelivery(stateDir: string, eventId: string): boolean {
  return deliveredAlarmIds(stateDir).has(eventId);
}

export function writeAlarmOutbox(stateDir: string, envelope: AlarmEnvelope): void {
  const eventId = envelope.payload.eventId;
  if (typeof eventId !== "string" || eventId === "") throw new Error("alarm-event-id-missing");
  if (!isSafeOutboxEventId(eventId)) throw new Error("alarm-event-id-invalid");
  const body = `${JSON.stringify(envelope)}\n`;
  writeFileAtomic(outboxRecordPath(stateDir), body);
  writeFileAtomic(outboxPath(stateDir, eventId), body);
}

export function listAlarmOutbox(stateDir: string): AlarmEnvelope[] {
  const delivered = deliveredAlarmIds(stateDir);
  const dir = outboxDir(stateDir);
  if (!existsSync(dir)) return [];
  const names = readdirSync(dir).filter((name) => name.endsWith(".json")).sort();
  const out: AlarmEnvelope[] = [];
  for (const name of names) {
    const parsed = readOutboxEnvelope(join(dir, name));
    if (!parsed) continue;
    const eventId = parsed.payload.eventId;
    if (typeof eventId !== "string" || delivered.has(eventId)) continue;
    out.push(parsed);
  }
  return out;
}

export function markAlarmDelivered(stateDir: string, envelope: AlarmEnvelope, now = Date.now()): void {
  const eventId = envelope.payload.eventId;
  if (typeof eventId !== "string" || !isSafeOutboxEventId(eventId)) return;
  const line = {
    eventId,
    deliveredAtMs: now,
    triggerCode: envelope.payload.triggerCode,
  };
  makeDirs(stateDir);
  appendLine(join(stateDir, ALARM_HISTORY), JSON.stringify(line));
  for (const path of [outboxPath(stateDir, eventId), outboxRecordPath(stateDir)]) {
    try {
      unlinkSync(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }
}
