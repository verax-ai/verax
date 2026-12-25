import { randomBytes, randomUUID } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { writeFileAtomic } from "./atomic-write.ts";
import { currentBootId, lockHolderAlive } from "./ledger.ts";
import { clearProcessHalted, isHaltedSwitchFile, markProcessHalted } from "./process-halt.ts";

/**
 * A canary is a credential-shaped value nothing legitimate uses. The gate
 * compares a call with the active values before the tool runs. The files and
 * the decision name the id, never the value.
 *
 * `CANARY_CHECK_BOUND_MS` is the ceiling `canary-perf` enforces for one check
 * of 50 canaries against about 4 KiB of punctuated prose and URLs. The
 * measured median lives in `docs/PERF.md`.
 */
export const CANARY_FILE = "canaries.json";
/** Exclusive create, same idea as `ledger.lock`. Held only across one add or remove. */
export const CANARY_LOCK_FILE = "canaries.lock";
export const CANARY_FINDING = "canary-exfiltration";
/**
 * A local finding, not a signed alarm. `verax.incident.v1` is the memory
 * integrity record: the incident writer accepts only those codes, signs them
 * with the record key, and copies them to the alarm outbox. This file is
 * written by the proxy, which does not hold that key, including when policy
 * is `deny` and nothing halts. No alarm is sent.
 */
export const CANARY_INCIDENT_PURPOSE = "verax.canary-finding.v1";
export const CANARY_CHECK_BOUND_MS = 25;
export const CANARY_SHAPES = ["api-key", "bearer", "password", "card"] as const;

export type CanaryShape = (typeof CANARY_SHAPES)[number];

export type StoredCanary = {
  id: string;
  label: string;
  shape: CanaryShape;
  value: string;
  createdAt: string;
  retiredAt: string | null;
};

export type CanaryListRow = {
  id: string;
  label: string;
  createdAt: string;
  status: "active" | "retired";
};

export type CanaryNeedle = { id: string; value: string };

export type CanaryMatch = { id: string; where: string; subject: string };

export class CanaryStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanaryStoreError";
  }
}

const MIN_VALUE = 8;
const MAX_LABEL = 200;
const MAX_DEPTH = 32;
const MAX_CHARS = 1_000_000;
const MAX_PERCENT_ROUNDS = 3;
const MIN_FORM = 8;
const SAFE_SEGMENT = /^[A-Za-z0-9_-]{1,32}$/;
const ID_RE = /^cny_[0-9a-f]{16}$/;

type Cache = {
  key: string;
  mtimeMs: number;
  size: number;
  canaries: CanaryNeedle[];
};

let cache: Cache | null = null;

function canaryPath(stateDir: string): string {
  return join(stateDir, CANARY_FILE);
}

function dropCache(stateDir: string): void {
  if (cache && cache.key === resolve(stateDir)) cache = null;
}

function labelOk(label: string): boolean {
  if (label.length > MAX_LABEL) return false;
  for (let i = 0; i < label.length; i += 1) {
    const c = label.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

function isShape(value: string): value is CanaryShape {
  return (CANARY_SHAPES as readonly string[]).includes(value);
}

function parseFile(text: string): StoredCanary[] {
  let raw: unknown;
  try {
    raw = JSON.parse(text) as unknown;
  } catch {
    throw new CanaryStoreError("canary-unreadable");
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new CanaryStoreError("canary-unreadable");
  }
  const rec = raw as { v?: unknown; canaries?: unknown };
  if (rec.v !== 1 || !Array.isArray(rec.canaries)) {
    throw new CanaryStoreError("canary-unreadable");
  }
  const out: StoredCanary[] = [];
  for (const item of rec.canaries) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      throw new CanaryStoreError("canary-unreadable");
    }
    const row = item as Record<string, unknown>;
    if (typeof row.id !== "string" || !ID_RE.test(row.id)) throw new CanaryStoreError("canary-unreadable");
    if (typeof row.label !== "string" || !labelOk(row.label)) throw new CanaryStoreError("canary-unreadable");
    if (typeof row.shape !== "string" || !isShape(row.shape)) throw new CanaryStoreError("canary-unreadable");
    if (typeof row.value !== "string") throw new CanaryStoreError("canary-unreadable");
    if (typeof row.createdAt !== "string" || row.createdAt === "") throw new CanaryStoreError("canary-unreadable");
    if (row.retiredAt !== null && typeof row.retiredAt !== "string") throw new CanaryStoreError("canary-unreadable");
    out.push({
      id: row.id,
      label: row.label,
      shape: row.shape,
      value: row.value,
      createdAt: row.createdAt,
      retiredAt: row.retiredAt,
    });
  }
  return out;
}

export function readCanaryFile(stateDir: string): StoredCanary[] {
  let text: string;
  try {
    text = readFileSync(canaryPath(stateDir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw new CanaryStoreError("canary-unreadable");
  }
  return parseFile(text);
}

export function writeCanaryFile(stateDir: string, rows: readonly StoredCanary[]): void {
  writeFileAtomic(canaryPath(stateDir), `${JSON.stringify({ v: 1, canaries: rows })}\n`);
  dropCache(stateDir);
}

/**
 * Runs after the store is read and before it is written, while the
 * cross-process lock is held. The race test pauses one update on the
 * snapshot it already read. Production leaves this null.
 */
export const canaryTestHooks: { afterRead: (() => void) | null } = { afterRead: null };

/** How long a live holder may keep the lock before the waiter gives up. */
const CANARY_LOCK_WAIT_MS = 20_000;

const lockNap = new Int32Array(new SharedArrayBuffer(4));

function readCanaryLock(path: string): { pid: number; startedAt: number; bootId?: string } | null {
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as {
      pid?: unknown;
      startedAt?: unknown;
      bootId?: unknown;
    };
    if (typeof raw.pid !== "number" || !Number.isInteger(raw.pid)) return null;
    if (typeof raw.startedAt !== "number" || !Number.isFinite(raw.startedAt)) return null;
    return {
      pid: raw.pid,
      startedAt: raw.startedAt,
      ...(typeof raw.bootId === "string" && raw.bootId !== "" ? { bootId: raw.bootId } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * One lock across processes for the read, update and write of add and
 * remove. The file is `canaries.lock`, taken with an exclusive `wx`
 * create, the same way `FileLedger.acquireLock` takes `ledger.lock`.
 * A holder `lockHolderAlive` rejects is stale. That is the ledger rule
 * (`ledger.ts`): a dead pid, a boot id from another boot, or this pid
 * stamped before this process started. A stale file is removed so a
 * dead process does not block the next update. The lock is freed in
 * `finally`.
 */
function withCanaryLock<T>(stateDir: string, fn: () => T): T {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const path = join(stateDir, CANARY_LOCK_FILE);
  const bootId = currentBootId();
  const body = `${JSON.stringify({
    pid: process.pid,
    startedAt: Date.now(),
    token: randomBytes(8).toString("hex"),
    ...(bootId ? { bootId } : {}),
  })}\n`;
  const deadline = Date.now() + CANARY_LOCK_WAIT_MS;
  for (;;) {
    try {
      writeFileSync(path, body, { encoding: "utf8", flag: "wx", mode: 0o600 });
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") throw err;
      const holder = readCanaryLock(path);
      if (holder && !lockHolderAlive(holder)) {
        try {
          unlinkSync(path);
        } catch {
          // Already gone, or another waiter removed it.
        }
        continue;
      }
      if (Date.now() >= deadline) throw new CanaryStoreError("canary-locked");
      Atomics.wait(lockNap, 0, 0, 20);
    }
  }
  try {
    return fn();
  } finally {
    try {
      if (readFileSync(path, "utf8") === body) unlinkSync(path);
    } catch {
      // Already released.
    }
  }
}

function take(alphabet: string, n: number): string {
  const bytes = randomBytes(n);
  let out = "";
  for (let i = 0; i < n; i += 1) out += alphabet[bytes[i]! % alphabet.length]!;
  return out;
}

/** Check digit for a payload, doubling from the right as Luhn does once the digit is appended. */
function luhnCheckDigit(payload: string): number {
  let sum = 0;
  let doubleIt = true;
  for (let i = payload.length - 1; i >= 0; i -= 1) {
    let n = payload.charCodeAt(i) - 48;
    if (doubleIt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleIt = !doubleIt;
  }
  return (10 - (sum % 10)) % 10;
}

function makeCard(): string {
  // 9999 is not a payment BIN. The last digit is not the Luhn digit, so the
  // card detector (which requires a passing Luhn) does not classify it.
  const payload = `9999${take("0123456789", 11)}`;
  const bad = (luhnCheckDigit(payload) + 3) % 10;
  return `${payload}${bad}`;
}

function makePassword(): string {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digits = "23456789";
  const symbols = "!@#";
  const all = lower + upper + digits + symbols;
  const chars = (take(lower, 1) + take(upper, 1) + take(digits, 1) + take(symbols, 1) + take(all, 16)).split("");
  const rnd = randomBytes(chars.length);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = rnd[i]! % (i + 1);
    const swap = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = swap;
  }
  return chars.join("");
}

function makeValue(shape: CanaryShape): string {
  if (shape === "api-key") return `sk-${take("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 48)}`;
  if (shape === "bearer") return randomBytes(32).toString("base64url");
  if (shape === "password") return makePassword();
  return makeCard();
}

export function addCanary(
  stateDir: string,
  opts: { label?: string; shape?: CanaryShape; now?: number } = {},
): { id: string; value: string; label: string; shape: CanaryShape; createdAt: string } {
  const shape = opts.shape ?? "api-key";
  if (!isShape(shape)) throw new CanaryStoreError("canary-shape");
  const label = opts.label ?? "";
  if (typeof label !== "string" || !labelOk(label)) throw new CanaryStoreError("canary-label");
  const value = makeValue(shape);
  const createdAt = new Date(opts.now ?? Date.now()).toISOString();
  return withCanaryLock(stateDir, () => {
    const rows = readCanaryFile(stateDir);
    canaryTestHooks.afterRead?.();
    let id = "";
    for (let attempt = 0; attempt < 5 && id === ""; attempt += 1) {
      const next = `cny_${randomBytes(8).toString("hex")}`;
      if (!rows.some((row) => row.id === next)) id = next;
    }
    if (id === "") throw new CanaryStoreError("canary-id");
    rows.push({ id, label, shape, value, createdAt, retiredAt: null });
    writeCanaryFile(stateDir, rows);
    return { id, value, label, shape, createdAt };
  });
}

/** `retired` when this call retired it or it was already retired. `missing` when the id is unknown. */
export function retireCanary(stateDir: string, id: string, now = Date.now()): "retired" | "missing" {
  if (!ID_RE.test(id)) return "missing";
  return withCanaryLock(stateDir, () => {
    const rows = readCanaryFile(stateDir);
    canaryTestHooks.afterRead?.();
    const row = rows.find((item) => item.id === id);
    if (!row) return "missing";
    if (row.retiredAt !== null) return "retired";
    row.retiredAt = new Date(now).toISOString();
    row.value = "";
    writeCanaryFile(stateDir, rows);
    return "retired";
  });
}

export function listCanaries(stateDir: string): CanaryListRow[] {
  return readCanaryFile(stateDir).map((row) => ({
    id: row.id,
    label: row.label,
    createdAt: row.createdAt,
    status: row.retiredAt === null ? "active" : "retired",
  }));
}

/** The active value, for the operator plant path. A retired id returns null. */
export function activeCanaryValue(stateDir: string, id: string): string | null {
  const row = readCanaryFile(stateDir).find((item) => item.id === id);
  if (!row || row.retiredAt !== null || row.value.length < MIN_VALUE) return null;
  return row.value;
}

export function loadActiveCanaries(
  stateDir: string,
): { ok: true; canaries: CanaryNeedle[] } | { ok: false; reason: "canary-unreadable" } {
  const path = canaryPath(stateDir);
  let st: { mtimeMs: number; size: number; isFile(): boolean };
  try {
    st = statSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { ok: true, canaries: [] };
    return { ok: false, reason: "canary-unreadable" };
  }
  if (!st.isFile()) return { ok: false, reason: "canary-unreadable" };
  const key = resolve(stateDir);
  if (cache && cache.key === key && cache.mtimeMs === st.mtimeMs && cache.size === st.size) {
    return { ok: true, canaries: cache.canaries };
  }
  let rows: StoredCanary[];
  try {
    rows = parseFile(readFileSync(path, "utf8"));
  } catch {
    return { ok: false, reason: "canary-unreadable" };
  }
  const canaries = rows
    .filter((row) => row.retiredAt === null && row.value.length >= MIN_VALUE)
    .map((row) => ({ id: row.id, value: row.value }));
  cache = { key, mtimeMs: st.mtimeMs, size: st.size, canaries };
  return { ok: true, canaries };
}

function collapseSpace(text: string): string {
  return text.replace(/\s+/g, "");
}

type Prepared = {
  id: string;
  value: string;
  bytes: Buffer;
  hexLower: string;
  base64: readonly string[];
  base64url: readonly string[];
};

/**
 * Candidate slices of one base64 encoding. A slice finds a place to look.
 * It is not a match until `candidateConfirms` decodes the whole value there.
 * Alignment covers a value buried in a longer run. Fragments shorter than
 * a canary are left out. Percent-encoding is not generated: the call text
 * is decoded instead, which is what ordinary encoders produce.
 */
function base64Candidates(bytes: Buffer, encoding: "base64" | "base64url"): string[] {
  const forms = new Set<string>();
  const add = (form: string): void => {
    if (form.length >= MIN_FORM) forms.add(form);
  };
  const full = bytes.toString(encoding);
  add(full);
  add(full.replace(/=+$/, ""));
  for (let skip = 0; skip < 3; skip += 1) {
    const usable = bytes.length - skip;
    const groups = usable - (usable % 3);
    if (groups < 3) continue;
    add(bytes.subarray(skip, skip + groups).toString(encoding).replace(/=+$/, ""));
  }
  return [...forms];
}

function prepare(canaries: readonly CanaryNeedle[]): Prepared[] {
  const out: Prepared[] = [];
  for (const row of canaries) {
    if (row.value.length < MIN_VALUE) continue;
    const bytes = Buffer.from(row.value, "utf8");
    const hexLower = bytes.toString("hex");
    out.push({
      id: row.id,
      value: row.value,
      bytes,
      hexLower,
      base64: base64Candidates(bytes, "base64"),
      base64url: base64Candidates(bytes, "base64url"),
    });
  }
  return out;
}

function isBase64Char(code: number, url: boolean): boolean {
  if (code >= 48 && code <= 57) return true;
  if (code >= 65 && code <= 90) return true;
  if (code >= 97 && code <= 122) return true;
  if (url) return code === 45 || code === 95;
  return code === 43 || code === 47;
}

/** Decode one alphabet run. A character outside that alphabet is not a value. */
function decodeBase64Slice(slice: string, encoding: "base64" | "base64url"): Buffer | null {
  let body = slice;
  while (body.endsWith("=")) body = body.slice(0, -1);
  if (body.length === 0) return null;
  const url = encoding === "base64url";
  for (let i = 0; i < body.length; i += 1) {
    if (!isBase64Char(body.charCodeAt(i), url)) return null;
  }
  const pad = (4 - (body.length % 4)) % 4;
  return Buffer.from(pad === 0 ? body : body + "=".repeat(pad), encoding);
}

/**
 * The candidate marks an aligned slice. One group on either side is enough
 * to cover the bytes the slice left off. The decode has to contain the
 * whole value: a near miss shares the slice and fails here.
 */
function candidateConfirms(
  text: string,
  at: number,
  formLength: number,
  url: boolean,
  valueBytes: Buffer,
): boolean {
  let runStart = at;
  while (runStart > 0 && isBase64Char(text.charCodeAt(runStart - 1), url)) runStart -= 1;
  let runEnd = at + formLength;
  while (runEnd < text.length && isBase64Char(text.charCodeAt(runEnd), url)) runEnd += 1;
  let padEnd = runEnd;
  while (padEnd < text.length && text.charCodeAt(padEnd) === 61) padEnd += 1;
  const rel = at - runStart;
  const align = rel % 4;
  const from = rel - 4 >= align ? rel - 4 : align;
  const to = Math.min(padEnd - runStart, rel + formLength + 4);
  if (to <= from) return false;
  const decoded = decodeBase64Slice(text.slice(runStart + from, runStart + to), url ? "base64url" : "base64");
  return decoded !== null && decoded.includes(valueBytes);
}

function base64Hit(text: string, forms: readonly string[], url: boolean, valueBytes: Buffer): boolean {
  for (const form of forms) {
    if (form.length === 0) continue;
    let from = 0;
    while (from <= text.length - form.length) {
      const at = text.indexOf(form, from);
      if (at < 0) break;
      if (candidateConfirms(text, at, form.length, url, valueBytes)) return true;
      from = at + 1;
    }
  }
  return false;
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

/** Percent-decode one pass. An invalid `%` sequence is copied through. `+` becomes a space only when asked. */
function percentDecode(text: string, plusAsSpace: boolean): string {
  const parts: string[] = [];
  const bytes: number[] = [];
  const flush = (): void => {
    if (bytes.length === 0) return;
    parts.push(Buffer.from(bytes).toString("utf8"));
    bytes.length = 0;
  };
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (plusAsSpace && code === 43) {
      flush();
      parts.push(" ");
      continue;
    }
    if (code === 37) {
      const hi = hexNibble(text.charCodeAt(i + 1));
      const lo = hexNibble(text.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        i += 2;
        continue;
      }
    }
    flush();
    parts.push(text[i]!);
  }
  flush();
  return parts.join("");
}

/** Up to three decodes. Each pass is tried with `+` left as `+` and with `+` read as a space. */
function decodedTexts(text: string): string[] {
  if (!text.includes("%") && !text.includes("+")) return [];
  const out: string[] = [];
  const seen = new Set<string>([text]);
  let layer = [text];
  for (let round = 0; round < MAX_PERCENT_ROUNDS && layer.length > 0; round += 1) {
    const next: string[] = [];
    for (const cur of layer) {
      const plain = percentDecode(cur, false);
      const plus = cur.includes("+") ? percentDecode(cur, true) : plain;
      for (const decoded of plain === plus ? [plain] : [plain, plus]) {
        if (seen.has(decoded)) continue;
        seen.add(decoded);
        out.push(decoded);
        if (decoded.includes("%") || decoded.includes("+")) next.push(decoded);
      }
    }
    layer = next;
  }
  return out;
}

function rawIn(text: string, rows: readonly Prepared[]): Prepared | null {
  const collapsed = collapseSpace(text);
  for (const row of rows) {
    if (text.includes(row.value)) return row;
    if (collapsed !== text && collapsed.includes(row.value)) return row;
  }
  return null;
}

function findRaw(text: string, rows: readonly Prepared[]): Prepared | null {
  const direct = rawIn(text, rows);
  if (direct) return direct;
  const variants = decodedTexts(text);
  for (let i = 0; i < variants.length; i += 1) {
    const hit = rawIn(variants[i]!, rows);
    if (hit) return hit;
  }
  return null;
}

function encodedIn(text: string, rows: readonly Prepared[]): Prepared | null {
  const collapsed = collapseSpace(text);
  const haystacks = collapsed === text ? [text] : [text, collapsed];
  for (const hay of haystacks) {
    // A hex decoder reads any letter case, so hex is compared on lower-cased text.
    const lower = hay.toLowerCase();
    for (const row of rows) {
      if (lower.includes(row.hexLower)) return row;
      if (base64Hit(hay, row.base64, false, row.bytes)) return row;
      if (base64Hit(hay, row.base64url, true, row.bytes)) return row;
    }
  }
  return null;
}

function findEncoded(text: string, rows: readonly Prepared[]): Prepared | null {
  const direct = encodedIn(text, rows);
  if (direct) return direct;
  const variants = decodedTexts(text);
  for (let i = 0; i < variants.length; i += 1) {
    const hit = encodedIn(variants[i]!, rows);
    if (hit) return hit;
  }
  return null;
}

function findAny(text: string, rows: readonly Prepared[]): Prepared | null {
  return findRaw(text, rows) ?? findEncoded(text, rows);
}

function whereFor(segments: readonly string[], value: string): string {
  if (segments.length === 0 || segments.length > MAX_DEPTH) return "arguments";
  if (segments.some((seg) => !SAFE_SEGMENT.test(seg) || seg.includes(value))) return "arguments";
  const path = `arguments.${segments.join(".")}`;
  return path.includes(value) ? "arguments" : path;
}

function subjectOf(hit: Prepared, toolName: string): string {
  return toolName.includes(hit.value) ? "tool" : toolName || "tool";
}

/** The way to a value, last step first. Steps are shared: a copy at each level is the square of the depth, and the caller picks that. */
type Path = { step: string; up: Path } | null;

function located(hit: Prepared, path: Path, toolName: string): CanaryMatch {
  const segments: string[] = [];
  for (let at = path; at !== null; at = at.up) segments.push(at.step);
  return { id: hit.id, where: whereFor(segments.reverse(), hit.value), subject: subjectOf(hit, toolName) };
}

/**
 * The first active canary found in the arguments, the tool name, or the
 * arguments joined so a value split across fields is still one string.
 * String leaves are joined on their own, so a number sitting between two
 * halves is not part of that string. A second join runs only when a number
 * leaf is present, and it includes those leaves with the strings. A secret
 * split into two JSON numbers is still one string when no string value sits
 * between them. The string join is searched first. Hex is the whole value
 * in any letter case. Base64 and base64url are searched at each byte
 * alignment; an aligned slice is only a candidate until that slice and
 * the bytes beside it decode to the whole value. A one-character near
 * miss is not that value. Both are searched in the text and in each
 * percent-decoded variant, including that variant with whitespace
 * removed. Percent-encoding is decoded up to three times; an invalid `%`
 * sequence is left as it is, and `+` is also tried as a space. A number
 * leaf is read as `String(value)`. Past 32 levels or 1,000,000 characters
 * the walk continues, iteratively, for the raw search only. A value that
 * is found is a match. Otherwise the result is `too-wide`. The result
 * never carries the value.
 */
export function matchCanary(
  args: Record<string, unknown>,
  canaries: readonly CanaryNeedle[],
  toolName = "",
): CanaryMatch | "too-wide" | null {
  const active = prepare(canaries);
  if (active.length === 0) return null;
  if (toolName !== "") {
    const named = findAny(toolName, active);
    if (named) return { id: named.id, where: "tool name", subject: "tool" };
  }
  let chars = toolName.length;
  let limited = false;
  const leaves: { text: string; number: boolean }[] = [];
  const joinedHit = (rows: { text: string; number: boolean }[], encoded: boolean): CanaryMatch | null => {
    const search = encoded ? findAny : findRaw;
    const pick = (includeNumbers: boolean): CanaryMatch | null => {
      const parts = rows.filter((row) => includeNumbers || !row.number);
      if (parts.length < 2) return null;
      const hit = search(parts.map((row) => row.text).join("\n"), active);
      if (!hit) return null;
      return { id: hit.id, where: "arguments", subject: subjectOf(hit, toolName) };
    };
    return pick(false) ?? (rows.some((row) => row.number) ? pick(true) : null);
  };
  const stack: { value: unknown; path: Path; depth: number }[] = [{ value: args, path: null, depth: 0 }];
  const absorb = (text: string, path: Path, number: boolean): CanaryMatch | null => {
    const rawHit = findRaw(text, active);
    if (rawHit) return located(rawHit, path, toolName);
    if (limited) return null;
    if (chars + text.length > MAX_CHARS) {
      const hit = joinedHit([...leaves, { text, number }], false);
      if (hit) return hit;
      limited = true;
      return null;
    }
    const encodedHit = findEncoded(text, active);
    if (encodedHit) return located(encodedHit, path, toolName);
    chars += text.length;
    leaves.push({ text, number });
    return null;
  };
  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > MAX_DEPTH) limited = true;
    const cur = frame.value;
    if (typeof cur === "string") {
      const hit = absorb(cur, frame.path, false);
      if (hit) return hit;
      continue;
    }
    if (typeof cur === "number") {
      const hit = absorb(String(cur), frame.path, true);
      if (hit) return hit;
      continue;
    }
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i -= 1) {
        stack.push({ value: cur[i], path: { step: String(i), up: frame.path }, depth: frame.depth + 1 });
      }
      continue;
    }
    if (cur !== null && typeof cur === "object") {
      const rec = cur as Record<string, unknown>;
      const keys = Object.keys(rec);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i]!;
        const keyHit = absorb(key, frame.path, false);
        if (keyHit) return keyHit;
        stack.push({ value: rec[key], path: { step: key, up: frame.path }, depth: frame.depth + 1 });
      }
    }
  }
  if (limited) return "too-wide";
  const joined = joinedHit(leaves, true);
  if (joined) return joined;
  return null;
}

export function writeCanaryIncident(
  stateDir: string,
  hit: { id: string; where: string; enforcement: "halt" | "deny"; observedAt: number },
): void {
  const eventId = randomUUID();
  const record = {
    v: 1,
    purpose: CANARY_INCIDENT_PURPOSE,
    finding: CANARY_FINDING,
    eventId,
    observedAt: hit.observedAt,
    triggerCode: CANARY_FINDING,
    canaryId: hit.id,
    where: hit.where,
    enforcement: hit.enforcement,
  };
  writeFileAtomic(join(stateDir, "incidents", `${eventId}.json`), `${JSON.stringify(record)}\n`);
}

/**
 * The same switch `verax halt` writes: an empty `halted` file, then one
 * history line. A later call copies that line into the ledger. The line names
 * the actor and does not name the value.
 */
export function haltForCanary(stateDir: string, atMs: number): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const switchPath = join(stateDir, "halted");
  let had = false;
  try {
    had = statSync(switchPath).isFile();
  } catch {
    had = false;
  }
  if (!had) writeFileSync(switchPath, "", { encoding: "utf8", mode: 0o600 });
  if (isHaltedSwitchFile(stateDir)) clearProcessHalted(stateDir);
  if (had || !isHaltedSwitchFile(stateDir)) return;
  const event = { action: "halt", atMs, by: "verax:canary", via: "cli" };
  const fd = openSync(join(stateDir, "halt-history.jsonl"), "a", 0o600);
  try {
    writeSync(fd, `${JSON.stringify(event)}\n`, null, "utf8");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** Used when the switch file could not be written. Same flag the proxy already honours. */
export function markCanaryHalted(stateDir: string): void {
  markProcessHalted(stateDir);
}
