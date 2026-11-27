import { randomBytes, randomUUID } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { writeFileAtomic } from "./atomic-write.ts";
import { clearProcessHalted, isHaltedSwitchFile, markProcessHalted } from "./process-halt.ts";

/**
 * A canary is a credential-shaped value nothing legitimate uses. The gate
 * compares a call with the active values before the tool runs. The files and
 * the decision name the id, never the value.
 *
 * `CANARY_CHECK_BOUND_MS` is the ceiling `canary-perf` enforces for one check
 * of 50 canaries against a 4 KiB argument. The measured median lives in
 * `docs/PERF.md`.
 */
export const CANARY_FILE = "canaries.json";
export const CANARY_FINDING = "canary-exfiltration";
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
const MAX_VIEWS = 32;
const MAX_TOKENS = 64;
const MAX_TOKEN = 8192;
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
  if (!labelOk(label)) throw new CanaryStoreError("canary-label");
  const rows = readCanaryFile(stateDir);
  let id = "";
  for (let attempt = 0; attempt < 5 && id === ""; attempt += 1) {
    const next = `cny_${randomBytes(8).toString("hex")}`;
    if (!rows.some((row) => row.id === next)) id = next;
  }
  if (id === "") throw new CanaryStoreError("canary-id");
  const value = makeValue(shape);
  const createdAt = new Date(opts.now ?? Date.now()).toISOString();
  rows.push({ id, label, shape, value, createdAt, retiredAt: null });
  writeCanaryFile(stateDir, rows);
  return { id, value, label, shape, createdAt };
}

/** `retired` when this call retired it or it was already retired. `missing` when the id is unknown. */
export function retireCanary(stateDir: string, id: string, now = Date.now()): "retired" | "missing" {
  if (!ID_RE.test(id)) return "missing";
  const rows = readCanaryFile(stateDir);
  const row = rows.find((item) => item.id === id);
  if (!row) return "missing";
  if (row.retiredAt !== null) return "retired";
  row.retiredAt = new Date(now).toISOString();
  row.value = "";
  writeCanaryFile(stateDir, rows);
  return "retired";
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

function urlDecoded(text: string): string | null {
  if (!text.includes("%")) return null;
  try {
    const full = decodeURIComponent(text);
    return full === text ? null : full;
  } catch {
    const partial = text.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
    return partial === text ? null : partial;
  }
}

function collapseSpace(text: string): string {
  return text.replace(/\s+/g, "");
}

function decodeBase64(text: string): string | null {
  if (text.length < 16 || text.length > MAX_TOKEN || text.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const buf = Buffer.from(text + pad, "base64");
  if (buf.length === 0) return null;
  return buf.toString("utf8");
}

function decodeBase64Url(text: string): string | null {
  if (text.length < 16 || text.length > MAX_TOKEN || text.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
  return decodeBase64(text.replace(/-/g, "+").replace(/_/g, "/"));
}

function decodeHex(text: string): string | null {
  if (text.length < 16 || text.length > MAX_TOKEN || text.length % 2 !== 0) return null;
  if (!/^[0-9A-Fa-f]+$/.test(text)) return null;
  return Buffer.from(text, "hex").toString("utf8");
}

function encodingTokens(text: string): string[] {
  const parts = text.split(/[^A-Za-z0-9+/=_-]+/);
  const out: string[] = [];
  for (const part of parts) {
    if (part.length >= 16 && part.length <= MAX_TOKEN) out.push(part);
  }
  return out;
}

/** Decoded views of one string. `too-wide` means an encoded canary could sit past the cap. */
function viewsOf(text: string): string[] | "too-wide" {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (value: string | null): boolean => {
    if (value === null || value === "" || seen.has(value)) return true;
    if (out.length >= MAX_VIEWS) return false;
    seen.add(value);
    out.push(value);
    return true;
  };
  if (!add(text)) return "too-wide";
  const collapsed = collapseSpace(text);
  if (!add(collapsed)) return "too-wide";
  let cursor = text;
  for (let pass = 0; pass < 2; pass += 1) {
    const next = urlDecoded(cursor);
    if (next === null) break;
    if (!add(next) || !add(collapseSpace(next))) return "too-wide";
    cursor = next;
  }
  const collapsedUrl = urlDecoded(collapsed);
  if (collapsedUrl !== null && (!add(collapsedUrl) || !add(collapseSpace(collapsedUrl)))) return "too-wide";
  const bases = [...out];
  let tokens = 0;
  for (const base of bases) {
    if (!add(decodeBase64(base)) || !add(decodeBase64Url(base)) || !add(decodeHex(base))) return "too-wide";
    for (const token of encodingTokens(base)) {
      tokens += 1;
      if (tokens > MAX_TOKENS) return "too-wide";
      if (!add(decodeBase64(token)) || !add(decodeBase64Url(token)) || !add(decodeHex(token))) return "too-wide";
    }
  }
  return out;
}

function findInText(text: string, canaries: readonly CanaryNeedle[]): CanaryNeedle | "too-wide" | null {
  const views = viewsOf(text);
  if (views === "too-wide") return "too-wide";
  for (const view of views) {
    for (const canary of canaries) {
      if (view.includes(canary.value)) return canary;
    }
  }
  return null;
}

function whereFor(segments: readonly string[], value: string): string {
  if (segments.length === 0) return "arguments";
  if (segments.some((seg) => !SAFE_SEGMENT.test(seg) || seg.includes(value))) return "arguments";
  const path = `arguments.${segments.join(".")}`;
  return path.includes(value) ? "arguments" : path;
}

/**
 * The first active canary found in the arguments, the tool name, or the
 * arguments joined so a value split across fields is still one string.
 * Encodings are decoded before the compare. The result never carries the value.
 */
export function matchCanary(
  args: Record<string, unknown>,
  canaries: readonly CanaryNeedle[],
  toolName = "",
): CanaryMatch | "too-wide" | null {
  const active = canaries.filter((row) => row.value.length >= MIN_VALUE);
  if (active.length === 0) return null;
  if (toolName !== "") {
    const named = findInText(toolName, active);
    if (named === "too-wide") return "too-wide";
    if (named) return { id: named.id, where: "tool name", subject: "tool" };
  }
  let chars = toolName.length;
  const leaves: { segments: string[]; text: string }[] = [];
  const stack: { value: unknown; segments: string[]; depth: number }[] = [{ value: args, segments: [], depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > MAX_DEPTH) return "too-wide";
    const cur = frame.value;
    if (typeof cur === "string") {
      chars += cur.length;
      if (chars > MAX_CHARS) return "too-wide";
      leaves.push({ segments: frame.segments, text: cur });
      continue;
    }
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i -= 1) {
        stack.push({ value: cur[i], segments: [...frame.segments, String(i)], depth: frame.depth + 1 });
      }
      continue;
    }
    if (cur !== null && typeof cur === "object") {
      const rec = cur as Record<string, unknown>;
      const keys = Object.keys(rec);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i]!;
        chars += key.length;
        if (chars > MAX_CHARS) return "too-wide";
        leaves.push({ segments: frame.segments, text: key });
        stack.push({ value: rec[key], segments: [...frame.segments, key], depth: frame.depth + 1 });
      }
    }
  }
  for (const leaf of leaves) {
    const hit = findInText(leaf.text, active);
    if (hit === "too-wide") return "too-wide";
    if (hit) {
      const where = whereFor(leaf.segments, hit.value);
      const subject = toolName.includes(hit.value) ? "tool" : toolName || "tool";
      return { id: hit.id, where, subject };
    }
  }
  if (leaves.length > 1) {
    const hit = findInText(leaves.map((leaf) => leaf.text).join("\n"), active);
    if (hit === "too-wide") return "too-wide";
    if (hit) {
      const subject = toolName.includes(hit.value) ? "tool" : toolName || "tool";
      return { id: hit.id, where: "arguments", subject };
    }
  }
  return null;
}

export function writeCanaryIncident(
  stateDir: string,
  hit: { id: string; where: string; enforcement: "halt" | "deny"; observedAt: number },
): void {
  const eventId = randomUUID();
  const record = {
    v: 1,
    purpose: "verax.incident.v1",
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
