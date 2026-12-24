import { createHash, randomInt } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { writeFileAtomic } from "./atomic-write.ts";
import { isFor, type Audience } from "./operator-audience.ts";

export const PAIRING_TTL_MS = 5 * 60_000;
export const PAIRING_MAX_ATTEMPTS = 5;
export const PAIRING_FILE = "operator-pairing.json";

export type PairingRecord = {
  hash: string;
  expiresAtMs: number;
  attempts: number;
  /** Set on a code asked for with `--panel`. See `operator-audience.ts`. */
  for?: unknown;
};

export type PairingCheck =
  | { ok: true }
  | { ok: false; reason: "missing" | "expired" | "mismatch" | "burned" };

export function pairingPath(stateDir: string): string {
  return join(stateDir, PAIRING_FILE);
}

export function hashPairingCode(code: string): string {
  return createHash("sha256").update(code, "utf8").digest("hex");
}

export function mintPairingCode(): string {
  return String(randomInt(0, 100_000_000)).padStart(8, "0");
}

export function writePairing(stateDir: string, record: PairingRecord): void {
  writeFileAtomic(pairingPath(stateDir), `${JSON.stringify(record)}\n`);
}

export function readPairing(stateDir: string): PairingRecord | null {
  const path = pairingPath(stateDir);
  if (!existsSync(path)) return null;
  try {
    const row = JSON.parse(readFileSync(path, "utf8")) as Partial<PairingRecord>;
    if (typeof row.hash !== "string" || typeof row.expiresAtMs !== "number" || typeof row.attempts !== "number") {
      return null;
    }
    return {
      hash: row.hash,
      expiresAtMs: row.expiresAtMs,
      attempts: row.attempts,
      ...(Object.hasOwn(row, "for") ? { for: row.for } : {}),
    };
  } catch {
    return null;
  }
}

/** A pairing the door would still accept. Enrolling again replaces that code. */
export function livePairing(stateDir: string, nowMs = Date.now()): boolean {
  const row = readPairing(stateDir);
  if (!row) return false;
  if (row.attempts >= PAIRING_MAX_ATTEMPTS) return false;
  if (nowMs > row.expiresAtMs) return false;
  return true;
}

export function beginPairing(stateDir: string, nowMs = Date.now(), audience?: Audience): { code: string } {
  const code = mintPairingCode();
  writePairing(stateDir, {
    hash: hashPairingCode(code),
    expiresAtMs: nowMs + PAIRING_TTL_MS,
    attempts: 0,
    ...(audience ? { for: audience } : {}),
  });
  return { code };
}

/** A code typed at the listener it is not for is a wrong code, and counts as one. */
export function checkPairing(stateDir: string, code: string, nowMs = Date.now(), audience?: Audience): PairingCheck {
  const row = readPairing(stateDir);
  if (!row) return { ok: false, reason: "missing" };
  if (row.attempts >= PAIRING_MAX_ATTEMPTS) return { ok: false, reason: "burned" };
  if (nowMs > row.expiresAtMs) return { ok: false, reason: "expired" };
  if (hashPairingCode(code) !== row.hash || !isFor(row, audience)) {
    writePairing(stateDir, { ...row, attempts: row.attempts + 1 });
    const again = readPairing(stateDir);
    if (again && again.attempts >= PAIRING_MAX_ATTEMPTS) return { ok: false, reason: "burned" };
    return { ok: false, reason: "mismatch" };
  }
  return { ok: true };
}

/** A used pairing is spent so the same code cannot enroll twice. */
export function consumePairing(stateDir: string): void {
  const path = pairingPath(stateDir);
  if (!existsSync(path)) return;
  writeFileAtomic(path, `${JSON.stringify({ hash: "", expiresAtMs: 0, attempts: PAIRING_MAX_ATTEMPTS })}\n`);
}
