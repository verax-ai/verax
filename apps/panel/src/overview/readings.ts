import type { HaltState } from "../StopSwitch.tsx";
import type { Healthz } from "../observatory/Observatory.tsx";
import type { AgentsAnswer, PendingApproval } from "../rail/types.ts";

/**
 * The last good answer to one question, and whether the newest attempt got
 * one. Each question has its own: a body that stops answering leaves four
 * answers of four ages, and none of them may be drawn as of now.
 */
export type Reading<T> = {
  value: T | null;
  /** When `value` was read, by this browser's clock. */
  atMs: number;
  /** `silent`: nothing answered. `refused`: something did, and it was not an answer to this. */
  failed: "silent" | "refused" | null;
};

/** What the ledger's answer said of the held calls beside their rows. */
export type Waiting = {
  /** Lines of the queue the body met and could not read. */
  unread: number;
};

/** The decisions of the reader's own day so far. */
export type Today = { toMs: number; allowed: number; denied: number; deferred: number; unread: number };

export type Readings = {
  health: Reading<NonNullable<Healthz>> | null;
  halt: Reading<HaltState> | null;
  waiting: Reading<Waiting> | null;
  today: Reading<Today> | null;
  /** The ledger was seen without a decision since the page opened, so the first one can be greeted. */
  sawEmpty: boolean;
};

export const NO_READINGS: Readings = { health: null, halt: null, waiting: null, today: null, sawEmpty: false };

type Asked = Exclude<keyof Readings, "sawEmpty">;
export type Answers = { [K in Asked]: NonNullable<NonNullable<Readings[K]>["value"]> };

/** A good answer takes the place of the last one. A failed attempt leaves that one standing, with its age, and says so. */
export function took<K extends Asked>(held: Readings, key: K, answer: Answers[K] | "silent" | "refused", nowMs: number): Readings {
  if (answer === "silent" || answer === "refused") {
    return { ...held, [key]: { value: held[key]?.value ?? null, atMs: held[key]?.atMs ?? nowMs, failed: answer } };
  }
  const next = { ...held, [key]: { value: answer, atMs: nowMs, failed: null } };
  return key === "health" && isEmpty(answer as Answers["health"]) ? { ...next, sawEmpty: true } : next;
}

/** A ledger the body counted and found nothing in. One it cannot count is not empty. */
export const isEmpty = (health: Answers["health"] | null): boolean => health?.decisions === 0 && health.ledgerUnreadable === undefined;

/** The value of a reading that is not behind, or null. */
export function current<T>(reading: Reading<T> | null): T | null {
  return reading !== null && reading.failed === null ? reading.value : null;
}

/** Midnight where the reader is, which on two days a year is not a multiple of 24 hours away. */
export function dayStart(ms: number): number {
  const day = new Date(ms);
  day.setHours(0, 0, 0, 0);
  return day.getTime();
}

/** The day a report counts in: UTC, as `verax report` does. */
export function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

const count = (value: unknown): number => (typeof value === "number" && value > 0 ? value : 0);

/** Null for an answer without the totals, which a body before 0.14.0 gives. */
export function todayOf(body: AgentsAnswer): Today | null {
  const { totals } = body;
  if (typeof totals?.allowed !== "number" || typeof totals.denied !== "number" || typeof totals.deferred !== "number") return null;
  return { toMs: body.toMs, allowed: totals.allowed, denied: totals.denied, deferred: totals.deferred, unread: count(body.ledgerUnreadLines) };
}

/** The held calls that wait for a yes, the one that runs out first in front. One that was edited on disk is not offered here. */
export function waitingOf(held: readonly PendingApproval[]): PendingApproval[] {
  return held.filter((row) => row.status === "pending" && row.bound === true).sort((a, b) => a.expiresAtMs - b.expiresAtMs);
}
