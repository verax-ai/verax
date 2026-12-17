import { spawn, type ChildProcess } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { maskField, type SpanClass } from "@conarium-ai/mask";

import { DEFAULT_SCAN_CHAR_CAP, detectorsFor, MAX_ARGUMENT_DEPTH, ownFieldList, SPAN_CLASSES } from "./data-classes.ts";
import { sha256Canonical } from "./hash.ts";
import { terminalText } from "./policy.ts";
import type { DecisionKind } from "@cedulon/core";
import type {
  DecisionInputs,
  MediaConfig,
  Policy,
  Principal,
  ResultClassChoice,
  ResultContent,
  ToolResult,
} from "./types.ts";
import { isMediaContent, isTextContent } from "./types.ts";

/** Text results and error text use Conarium's text pipeline. */
const TEXT_MASK_PIPELINE = "text" as const;
/** Transcripts use its speech pipeline (split digit runs, spoken addresses); its harsher rules would over-mask plain text. */
const TRANSCRIPT_MASK_PIPELINE = "speech" as const;
type MaskPipeline = typeof TEXT_MASK_PIPELINE | typeof TRANSCRIPT_MASK_PIPELINE;

export type ResultRecordWriter = (opts: {
  decision: DecisionKind;
  reasonCode: string;
  ref: string;
  requestHash: string;
  inputs: DecisionInputs;
  effectHash: string | null;
  subject: string;
  timestampMs: number;
}) => Promise<void>;

export type ResultMasker = typeof maskField;

export type ResultGateDeps = {
  policy: Policy;
  nonce: () => string;
  now: () => number;
  writeRecord: ResultRecordWriter;
  /** Defaults to Conarium's `maskField`. */
  masker?: ResultMasker;
};

function principalOf(principal: Principal): DecisionInputs["principal"] {
  return {
    brain: principal.brain,
    scopes: [...principal.scopes].sort(),
    ...(principal.iss ? { iss: principal.iss } : {}),
    ...(principal.tenant ? { tenant: principal.tenant } : {}),
    ...(principal.org ? { org: principal.org } : {}),
  };
}

function choicesFor(policy: Policy, tool: string): Record<string, ResultClassChoice> {
  if (!policy.resultClasses) return {};
  const byTool = policy.resultClasses.byTool;
  const over = Object.hasOwn(byTool, tool) ? byTool[tool] : undefined;
  const extra = over !== null && typeof over === "object" && !Array.isArray(over) ? over : undefined;
  return { ...policy.resultClasses.document, ...(extra ?? {}) };
}

function restrictsChoices(choices: Record<string, ResultClassChoice>): boolean {
  return Object.values(choices).some((choice) => choice === "mask" || choice === "block");
}

function addCounts(into: Record<string, number>, add: Record<string, number> | undefined): void {
  if (!add) return;
  for (const [key, n] of Object.entries(add)) {
    if (typeof n !== "number" || n <= 0) continue;
    into[key] = (into[key] ?? 0) + n;
  }
}

function compactCounts(counts: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [key, n] of Object.entries(counts)) {
    if (n > 0) out[key] = n;
  }
  return out;
}

function firstBlocked(
  classes: Record<string, number>,
  choices: Record<string, ResultClassChoice>,
): SpanClass | undefined {
  for (const cls of SPAN_CLASSES) {
    if ((classes[cls] ?? 0) > 0 && choices[cls] === "block") return cls;
  }
  return undefined;
}

function firstBlockChoice(choices: Record<string, ResultClassChoice>): SpanClass | undefined {
  for (const cls of SPAN_CLASSES) {
    if (choices[cls] === "block") return cls;
  }
  return undefined;
}

function blockedOrUnscanned(
  classes: Record<string, number>,
  masked: Record<string, number>,
  choices: Record<string, ResultClassChoice>,
): SpanClass | undefined {
  return firstBlocked(classes, choices) ?? ((masked.whole ?? 0) > 0 ? firstBlockChoice(choices) : undefined);
}

function splitTextForScan(text: string, cap: number): string[] {
  if (text.length <= cap) return [text];
  const lines = text.split("\n");
  const pieces: string[] = [];
  let buf = "";
  for (let i = 0; i < lines.length; i += 1) {
    const chunk = i < lines.length - 1 ? `${lines[i]}\n` : lines[i]!;
    if (buf.length === 0) {
      buf = chunk;
      continue;
    }
    if (buf.length + chunk.length <= cap) {
      buf += chunk;
      continue;
    }
    pieces.push(buf);
    buf = chunk;
  }
  if (buf.length > 0) pieces.push(buf);
  return pieces;
}

function scanText(
  text: string,
  only: SpanClass[],
  cap: number,
  masker: ResultMasker,
  pipeline: MaskPipeline,
  detectors?: { ip: true },
): { text: string; classes: Record<string, number>; masked: Record<string, number> } {
  const pieces = splitTextForScan(text, cap);
  const classes: Record<string, number> = {};
  const masked: Record<string, number> = {};
  const out: string[] = [];
  for (const piece of pieces) {
    const { body, suffix } = dropScanBreak(piece);
    const result = masker(body, {
      pipeline,
      only,
      scanCharCap: cap,
      ...(detectors ? { detectors } : {}),
    });
    out.push(`${result.text}${suffix}`);
    addCounts(classes, result.classes);
    addCounts(masked, result.masked);
  }
  return { text: out.join(""), classes, masked };
}

/** A trailing `\r\n` or `\n` is not part of the line; put back exactly that suffix. */
function dropScanBreak(piece: string): { body: string; suffix: string } {
  if (piece.endsWith("\r\n")) return { body: piece.slice(0, -2), suffix: "\r\n" };
  if (piece.endsWith("\n")) return { body: piece.slice(0, -1), suffix: "\n" };
  return { body: piece, suffix: "" };
}

function audioExt(mimeType: string): string {
  const mime = mimeType.toLowerCase().split(";")[0]!.trim();
  if (mime === "audio/mpeg" || mime === "audio/mp3") return ".mp3";
  if (mime === "audio/wav" || mime === "audio/wave" || mime === "audio/x-wav") return ".wav";
  if (mime === "audio/ogg") return ".ogg";
  if (mime === "audio/webm") return ".webm";
  if (mime === "audio/mp4") return ".m4a";
  return ".bin";
}

function mediaChoice(kind: "audio" | "image", media: MediaConfig | undefined): "allow" | "transcribe" | "withhold" {
  if (kind === "audio") return media?.audio ?? "withhold";
  return media?.image ?? "withhold";
}

function stopTranscriberTree(child: ChildProcess): void {
  if (process.platform !== "win32" && child.pid !== undefined) {
    try {
      process.kill(-child.pid, "SIGKILL");
      return;
    } catch {
      // The pid was not a group leader, or the group was already gone.
    }
  }
  child.kill("SIGKILL");
}

function runTranscriber(
  command: readonly string[],
  file: string,
  timeoutMs: number,
  cap: number,
): Promise<string | null> {
  const args = command.slice(1).map((arg) => (arg.includes("{file}") ? arg.replace("{file}", file) : arg));
  return new Promise((resolve) => {
    let settled = false;
    const finish = (text: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(text);
    };
    let child;
    try {
      child = spawn(command[0]!, args, {
        shell: false,
        windowsHide: true,
        // POSIX: a new group so a timeout can SIGKILL the launcher and what it
        // started. Do not detach on Windows: that takes the child out of
        // node's job object, which is what stops the tree there.
        ...(process.platform === "win32" ? {} : { detached: true }),
      });
    } catch {
      finish(null);
      return;
    }
    let out = "";
    let over = false;
    let timedOut = false;
    const abandon = () => {
      child.stdout?.destroy();
      child.stderr?.destroy();
    };
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => {
      if (settled || over) return;
      out += chunk;
      if (out.length > cap) {
        over = true;
        stopTranscriberTree(child);
        abandon();
        finish(null);
      }
    });
    child.on("error", () => finish(null));
    child.on("close", (code, signal) => {
      if (over || timedOut || signal) {
        finish(null);
        return;
      }
      if (code !== 0) {
        finish(null);
        return;
      }
      const text = out.trim();
      if (text === "" || out.length > cap) {
        finish(null);
        return;
      }
      finish(text);
    });
    const timer = setTimeout(() => {
      timedOut = true;
      stopTranscriberTree(child);
      abandon();
      finish(null);
    }, timeoutMs);
  });
}

async function transcribeBlock(
  data: string,
  mimeType: string,
  media: MediaConfig,
  cap: number,
): Promise<string | null> {
  const transcriber = media.transcriber;
  if (!transcriber) return null;
  const dir = mkdtempSync(join(tmpdir(), "verax-stt-"));
  try {
    if (process.platform !== "win32") chmodSync(dir, 0o700);
    const file = join(dir, `audio${audioExt(mimeType)}`);
    writeFileSync(file, Buffer.from(data, "base64"), { mode: 0o600 });
    return await runTranscriber(transcriber.command, file, transcriber.timeoutMs, cap);
  } catch {
    return null;
  } finally {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      process.stderr.write(`verax-proxy: temporary audio not removed: ${terminalText(dir)}\n`);
    }
  }
}

function withheldError(callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `result-unrecorded:${callRef}` }],
    isError: true,
  };
}

function blockError(cls: string, callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-class-block:${cls}:${callRef}` }],
    isError: true,
  };
}

function classError(callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-class-error:${callRef}` }],
    isError: true,
  };
}

/** The inbox line was not an object whose `text` is a string. */
function shapeError(callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-inbox-shape:${callRef}` }],
    isError: true,
  };
}

/**
 * A mask class sat outside the listed result field. The text names that
 * field's position and the class, not the field's name.
 */
function unlistedFieldError(position: string, className: string, callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-unlisted-field:${position}:${className}:${callRef}` }],
    isError: true,
  };
}

/** The result is nested deeper than `MAX_ARGUMENT_DEPTH`. The text names that limit. */
function depthError(callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-depth:${MAX_ARGUMENT_DEPTH}:${callRef}` }],
    isError: true,
  };
}

/** A number matched a mask class. The text names the class, not the number. */
function numberError(cls: string, callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:result-class-number:${cls}:${callRef}` }],
    isError: true,
  };
}

/** The result could not be masked inside `scanCharCap`. The text names that limit. */
function capError(cap: number, callRef: string): ToolResult {
  return {
    content: [{ type: "text", text: `withheld:scanCharCap:${cap}:${callRef}` }],
    isError: true,
  };
}

type StructuredScan =
  | { kind: "not-json" }
  | { kind: "over-cap" }
  | { kind: "error" }
  | { kind: "shape" }
  | { kind: "depth" }
  | { kind: "unlisted"; position: string; className: string; classes: Record<string, number>; masked: Record<string, number> }
  | { kind: "number"; className: string; classes: Record<string, number>; masked: Record<string, number> }
  | {
      kind: "json";
      text: string;
      classes: Record<string, number>;
      masked: Record<string, number>;
      changed: boolean;
    };

function isInboxLine(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  return typeof (value as Record<string, unknown>).text === "string";
}

/** An inbox payload is one line, or an array of lines. A line's `text` is a string. */
function inboxShapeOk(parsed: unknown): boolean {
  if (Array.isArray(parsed)) return parsed.every(isInboxLine);
  return isInboxLine(parsed);
}

/** A fresh object. Assignment of `__proto__` stays an own field. */
function plainObject(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

function decimalText(value: number | bigint): string {
  return value.toString(10);
}

/** The masker replaced the whole string, or the string is past the scan cap. */
function overScan(text: string, masked: Record<string, number> | undefined, cap: number): boolean {
  return (masked?.whole ?? 0) > 0 || text.length > cap;
}

/**
 * True when any object repeats a key. `JSON.parse` keeps the last value, so
 * the bytes the tool returned can still hold an earlier one.
 */
function jsonHasDuplicateKey(text: string): boolean {
  const n = text.length;
  let i = 0;
  const ws = () => {
    while (i < n) {
      const c = text[i];
      if (c !== " " && c !== "\n" && c !== "\r" && c !== "\t") return;
      i += 1;
    }
  };
  const parseString = (): string => {
    i += 1;
    let out = "";
    while (i < n) {
      const c = text[i]!;
      if (c === '"') {
        i += 1;
        return out;
      }
      if (c === "\\") {
        i += 1;
        const e = text[i];
        if (e === undefined) throw new Error("json");
        if (e === "u") {
          const hex = text.slice(i + 1, i + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Error("json");
          out += String.fromCharCode(Number.parseInt(hex, 16));
          i += 5;
          continue;
        }
        const mapped: Record<string, string> = {
          '"': '"',
          "\\": "\\",
          "/": "/",
          b: "\b",
          f: "\f",
          n: "\n",
          r: "\r",
          t: "\t",
        };
        const ch = mapped[e];
        if (ch === undefined) throw new Error("json");
        out += ch;
        i += 1;
        continue;
      }
      if (c < " ") throw new Error("json");
      out += c;
      i += 1;
    }
    throw new Error("json");
  };
  const skipLiteral = (): void => {
    while (i < n) {
      const c = text[i]!;
      if (c === " " || c === "\n" || c === "\r" || c === "\t" || c === "," || c === "]" || c === "}") return;
      i += 1;
    }
  };
  const value = (): boolean => {
    ws();
    if (i >= n) throw new Error("json");
    const c = text[i]!;
    if (c === '"') {
      parseString();
      return false;
    }
    if (c === "{") {
      i += 1;
      const keys = new Set<string>();
      let dup = false;
      ws();
      if (text[i] === "}") {
        i += 1;
        return false;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') throw new Error("json");
        const key = parseString();
        if (keys.has(key)) dup = true;
        keys.add(key);
        ws();
        if (text[i] !== ":") throw new Error("json");
        i += 1;
        if (value()) dup = true;
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "}") {
          i += 1;
          return dup;
        }
        throw new Error("json");
      }
    }
    if (c === "[") {
      i += 1;
      let dup = false;
      ws();
      if (text[i] === "]") {
        i += 1;
        return false;
      }
      for (;;) {
        if (value()) dup = true;
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "]") {
          i += 1;
          return dup;
        }
        throw new Error("json");
      }
    }
    if (c === "-" || (c >= "0" && c <= "9") || c === "t" || c === "f" || c === "n") {
      skipLiteral();
      return false;
    }
    throw new Error("json");
  };
  const dup = value();
  ws();
  if (i !== n) throw new Error("json");
  return dup;
}

type RawNumber = { readonly rawJSON: string };

/** `JSON.rawJSON` and `JSON.isRawJSON` (V8 since Node 21; this package needs Node 22.6). */
const JSON_RAW = JSON as typeof JSON & {
  rawJSON?: (text: string) => RawNumber;
  isRawJSON?: (value: unknown) => boolean;
};

function isRawNumber(value: unknown): value is RawNumber {
  return typeof JSON_RAW.isRawJSON === "function" && JSON_RAW.isRawJSON(value);
}

/**
 * Parse with every JSON number kept as its source token, the text as written.
 * `JSON.parse` alone turns `9007199254740993`, `-0`, `3E+2`,
 * `4111111111111111e5` or `1e400` into a double whose decimal form is another
 * string (or `null`), and a rewritten result would send that. A raw number is
 * scanned as that token and serializes back to it unchanged. Null when the
 * engine has no `rawJSON`, a number comes without its source, or the reviver
 * cannot run (nesting too deep for it): the caller refuses rather than scan or
 * send the double.
 */
function parseKeepingNumbers(text: string): { value: unknown } | null {
  const rawJSON = JSON_RAW.rawJSON;
  if (typeof rawJSON !== "function") return null;
  let missing = false;
  try {
    const value: unknown = JSON.parse(text, (_key: string, v: unknown, context?: { source?: unknown }) => {
      if (typeof v !== "number") return v;
      if (typeof context?.source !== "string") {
        missing = true;
        return v;
      }
      return rawJSON(context.source);
    });
    return missing ? null : { value };
  } catch {
    return null;
  }
}

/**
 * `message.read` returns JSON. Each line is an object whose `text` is a string;
 * any other shape is an error. Only `text` is rewritten. Every other string
 * and key is scanned. A mask class on a string or key is `unlisted` under
 * that field's position and the class. The field's name is not stored. A
 * JSON number is scanned, and sent on, as the token it was written as. A mask
 * class on a number is `number`. A string or key outside the listed fields
 * that cannot be scanned inside the cap is `over-cap`. Nesting deeper than
 * `MAX_ARGUMENT_DEPTH` is `depth`. A repeated key is returned from the
 * scanned object, not from the original bytes. Text that is not JSON is left
 * to the line scanner.
 */
function scanStructuredResult(
  text: string,
  fields: readonly string[],
  only: SpanClass[],
  cap: number,
  masker: ResultMasker,
  detectors?: { ip: true },
): StructuredScan {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { kind: "not-json" };
  }
  if (!inboxShapeOk(parsed)) return { kind: "shape" };
  const fieldSet = new Set(fields);
  const classes: Record<string, number> = {};
  const masked: Record<string, number> = {};
  let changed = false;
  let over = false;
  let failed = false;
  let shapeBad = false;
  let tooDeep = false;
  let unlisted: { position: string; className: string } | null = null;
  let numberClass: string | null = null;
  const exact = parseKeepingNumbers(text);

  const run = (value: string) => {
    try {
      return masker(value, {
        pipeline: TEXT_MASK_PIPELINE,
        only,
        scanCharCap: cap,
        ...(detectors ? { detectors } : {}),
      });
    } catch {
      failed = true;
      return null;
    }
  };

  const note = (found: Record<string, number> | undefined, position: string) => {
    if (unlisted !== null || !found) return;
    for (const cls of only) {
      if ((found[cls] ?? 0) > 0) {
        unlisted = { position, className: cls };
        return;
      }
    }
  };

  const noteNumber = (found: Record<string, number> | undefined) => {
    if (numberClass !== null || !found) return;
    for (const cls of only) {
      if ((found[cls] ?? 0) > 0) {
        numberClass = cls;
        return;
      }
    }
  };

  const walk = (value: unknown, top: string | null, depth: number): unknown => {
    if (tooDeep || over || failed || shapeBad) return value;
    if (depth > MAX_ARGUMENT_DEPTH) {
      tooDeep = true;
      return value;
    }
    if (typeof value === "string") {
      if (top === null) return value;
      const scanned = run(value);
      if (!scanned) return value;
      addCounts(classes, scanned.classes);
      note(scanned.classes, top);
      if (overScan(value, scanned.masked, cap)) over = true;
      return value;
    }
    if (isRawNumber(value) || typeof value === "number" || typeof value === "bigint") {
      // A raw number is the token as written, which is also what a rewrite
      // sends. A plain number is walked only when the exact parse failed, and
      // that result is refused below.
      if (top === null) return value;
      const raw = isRawNumber(value) ? value.rawJSON : decimalText(value);
      const scanned = run(raw);
      if (!scanned) return value;
      addCounts(classes, scanned.classes);
      noteNumber(scanned.classes);
      if (overScan(raw, scanned.masked, cap)) over = true;
      return value;
    }
    if (Array.isArray(value)) return value.map((item) => walk(item, top, depth + 1));
    if (value !== null && typeof value === "object") {
      const src = value as Record<string, unknown>;
      const out = plainObject();
      const keys = Object.keys(src);
      for (let i = 0; i < keys.length; i++) {
        const key = keys[i]!;
        const position = top ?? `#${i + 1}`;
        if (tooDeep || over || failed || shapeBad) {
          out[key] = src[key];
          continue;
        }
        const keyScan = run(key);
        if (!keyScan) {
          out[key] = src[key];
          continue;
        }
        addCounts(classes, keyScan.classes);
        note(keyScan.classes, position);
        if (overScan(key, keyScan.masked, cap)) over = true;
        const child = src[key];
        if (fieldSet.has(key)) {
          if (typeof child !== "string") {
            shapeBad = true;
            out[key] = child;
            continue;
          }
          if (child.length > cap) {
            over = true;
            out[key] = child;
            continue;
          }
          const scanned = run(child);
          if (!scanned) {
            out[key] = child;
            continue;
          }
          addCounts(classes, scanned.classes);
          addCounts(masked, scanned.masked);
          if (scanned.text !== child) changed = true;
          out[key] = scanned.text;
          continue;
        }
        if (typeof child === "string") {
          const scanned = run(child);
          if (!scanned) {
            out[key] = child;
            continue;
          }
          addCounts(classes, scanned.classes);
          note(scanned.classes, position);
          if (overScan(child, scanned.masked, cap)) over = true;
          out[key] = child;
          continue;
        }
        out[key] = walk(child, position, depth + 1);
      }
      return out;
    }
    return value;
  };

  const walked = walk(exact === null ? parsed : exact.value, null, 0);
  if (shapeBad) return { kind: "shape" };
  if (tooDeep) return { kind: "depth" };
  if (over) return { kind: "over-cap" };
  // Without the exact parse a number was not scanned, or would not be sent, as written.
  if (failed || exact === null) return { kind: "error" };
  if (numberClass !== null) return { kind: "number", className: numberClass, classes, masked };
  // `unlisted` is assigned inside `note`. A direct read is narrowed to `null`.
  const unlistedHit = unlisted as { position: string; className: string } | null;
  if (unlistedHit !== null) {
    return {
      kind: "unlisted",
      position: unlistedHit.position,
      className: unlistedHit.className,
      classes,
      masked,
    };
  }
  let duplicate = false;
  try {
    duplicate = jsonHasDuplicateKey(text);
  } catch {
    duplicate = false;
  }
  const rewrite = changed || duplicate;
  return {
    kind: "json",
    text: rewrite ? JSON.stringify(walked) : text,
    classes,
    masked,
    changed: rewrite,
  };
}

type LeavingError = Error & { prefix?: string; tool?: string };

const CLASS_NAME = /^[A-Za-z_$][\w$]{0,63}$/;

/**
 * A new object: the original's prototype (or Error), the masked message, a
 * one-line stack, and `prefix`/`tool` when both are strings. Nothing else
 * is copied — those fields can hold the raw text. The name is the class's,
 * from code, not the error's own `name`, which a tool can set to anything.
 */
function leaveError(original: unknown, message: string): LeavingError {
  try {
    const isErr = original instanceof Error;
    const proto = isErr ? Object.getPrototypeOf(original) : Error.prototype;
    const className: unknown = (proto as { constructor?: { name?: unknown } } | null)?.constructor?.name;
    const name = typeof className === "string" && CLASS_NAME.test(className) ? className : "Error";
    const out = Object.create(proto) as LeavingError;
    Object.defineProperty(out, "name", { configurable: true, writable: true, value: name });
    Object.defineProperty(out, "message", { configurable: true, writable: true, value: message });
    Object.defineProperty(out, "stack", { configurable: true, writable: true, value: `${name}: ${message}` });
    if (isErr) {
      const prefix = (original as { prefix?: unknown }).prefix;
      const tool = (original as { tool?: unknown }).tool;
      if (typeof prefix === "string" && typeof tool === "string") {
        out.prefix = prefix;
        out.tool = tool;
      }
    }
    return out;
  } catch {
    const fallback = new Error(message);
    fallback.stack = `Error: ${message}`;
    return fallback;
  }
}

/**
 * Mask a tool throw the same way as a text block. The `:threw` row is already
 * written over the original payload. Returns a new object so a string, a
 * frozen Error, a stack that was already read, or a stuck cause cannot
 * carry the raw text out. A throw inside this gate becomes
 * `withheld:result-class-error:<ref>`, never the original. The error comes
 * back wrapped, so awaiting the gate cannot adopt a thenable error. Call it
 * only when the policy sets `resultClasses`.
 */
export async function gateThrownError(
  err: unknown,
  tool: string,
  callRef: string,
  resultHash: string,
  principal: Principal,
  deps: ResultGateDeps,
): Promise<{ error: unknown }> {
  const { policy } = deps;
  if (!policy.resultClasses) return { error: err };

  try {
    const choices = choicesFor(policy, tool);
    if (!restrictsChoices(choices)) return { error: err };
    const only = SPAN_CLASSES.filter((cls) => choices[cls] === "mask");
    const cap = policy.scanCharCap ?? policy.dataClasses?.scanCharCap ?? DEFAULT_SCAN_CHAR_CAP;
    const masker = deps.masker ?? maskField;
    const original = err instanceof Error ? `${err.message}` : String(err);
    let leaving = original;
    let decision: DecisionKind = "allow";
    let reasonCode = "result-classes";
    const masked: Record<string, number> = {};
    let scanFailed = false;

    try {
      const scanned = scanText(original, only, cap, masker, TEXT_MASK_PIPELINE, detectorsFor(choices));
      addCounts(masked, scanned.masked);
      const blocked = blockedOrUnscanned(scanned.classes, scanned.masked, choices);
      if (blocked) {
        leaving = `withheld:result-class-block:${blocked}:${callRef}`;
        decision = "deny";
        reasonCode = `result-class-block:${blocked}`;
      } else {
        leaving = scanned.text;
      }
    } catch {
      scanFailed = true;
      leaving = `withheld:result-class-error:${callRef}`;
      decision = "deny";
      reasonCode = "result-class-error";
    }

    const next = leaveError(err, leaving);
    if (leaving === original && !scanFailed) return { error: next };

    try {
      await deps.writeRecord({
        decision,
        reasonCode,
        ref: deps.nonce(),
        requestHash: resultHash,
        inputs: {
          principal: principalOf(principal),
          inputs: [],
          resultOf: callRef,
          resultClasses: {
            masked: compactCounts(masked),
            transcribed: 0,
            withheld: {},
            returnedHash: sha256Canonical({ error: leaving }),
          },
        },
        effectHash: decision === "deny" ? null : resultHash,
        subject: tool,
        timestampMs: deps.now(),
      });
    } catch {
      return { error: leaveError(err, `result-unrecorded:${callRef}`) };
    }
    return { error: next };
  } catch {
    return { error: leaveError(err, `withheld:result-class-error:${callRef}`) };
  }
}

export async function gateResultClasses(
  result: ToolResult,
  tool: string,
  callRef: string,
  resultHash: string,
  principal: Principal,
  deps: ResultGateDeps,
): Promise<ToolResult> {
  const { policy } = deps;
  if (!policy.resultClasses && !policy.media) return result;

  const choices = choicesFor(policy, tool);
  const scanTextResults = restrictsChoices(choices);
  const only = SPAN_CLASSES.filter((cls) => choices[cls] === "mask");
  const cap = policy.scanCharCap ?? policy.dataClasses?.scanCharCap ?? DEFAULT_SCAN_CHAR_CAP;
  const masker = deps.masker ?? maskField;
  const classCounts: Record<string, number> = {};
  const masked: Record<string, number> = {};
  const withheld: Record<string, number> = {};
  let transcribed = 0;
  let changed = false;
  let scanFailed = false;
  let overCap = false;
  let shapeBad = false;
  let tooDeep = false;
  let unlistedField: { position: string; className: string } | null = null;
  let numberClass: string | null = null;
  const content: ResultContent[] = [];

  for (const block of result.content) {
    if (isTextContent(block)) {
      if (!policy.resultClasses || !scanTextResults) {
        content.push(block);
        continue;
      }
      const fields = ownFieldList(policy.resultClasses.fieldsByTool, tool);
      if (fields && fields.length > 0) {
        const structured = scanStructuredResult(
          block.text,
          fields,
          only,
          cap,
          masker,
          detectorsFor(choices),
        );
        if (structured.kind === "shape") {
          shapeBad = true;
          break;
        }
        if (structured.kind === "depth") {
          tooDeep = true;
          break;
        }
        if (structured.kind === "over-cap") {
          overCap = true;
          break;
        }
        if (structured.kind === "error") {
          scanFailed = true;
          break;
        }
        if (structured.kind === "number") {
          addCounts(classCounts, structured.classes);
          addCounts(masked, structured.masked);
          numberClass = structured.className;
          break;
        }
        if (structured.kind === "unlisted") {
          addCounts(classCounts, structured.classes);
          addCounts(masked, structured.masked);
          unlistedField = { position: structured.position, className: structured.className };
          break;
        }
        if (structured.kind === "json") {
          addCounts(classCounts, structured.classes);
          addCounts(masked, structured.masked);
          if (structured.changed) changed = true;
          content.push({ type: "text", text: structured.text });
          continue;
        }
      }
      let scanned;
      try {
        scanned = scanText(block.text, only, cap, masker, TEXT_MASK_PIPELINE, detectorsFor(choices));
      } catch {
        scanFailed = true;
        break;
      }
      addCounts(classCounts, scanned.classes);
      addCounts(masked, scanned.masked);
      if (scanned.text !== block.text) changed = true;
      content.push({ type: "text", text: scanned.text });
      continue;
    }
    if (!isMediaContent(block)) continue;
    const choice = mediaChoice(block.type, policy.media);
    if (choice === "allow") {
      content.push(block);
      continue;
    }
    if (block.type === "image" || choice === "withhold") {
      changed = true;
      withheld[block.type] = (withheld[block.type] ?? 0) + 1;
      content.push({ type: "text", text: `[${block.type} withheld]` });
      continue;
    }
    const transcript = await transcribeBlock(block.data, block.mimeType, policy.media!, cap);
    changed = true;
    if (transcript === null) {
      withheld.audio = (withheld.audio ?? 0) + 1;
      content.push({ type: "text", text: "[audio withheld: transcriber-failed]" });
      continue;
    }
    transcribed += 1;
    if (!policy.resultClasses || !scanTextResults) {
      content.push({ type: "text", text: `[audio transcript] ${transcript}` });
      continue;
    }
    let scanned;
    try {
      scanned = scanText(transcript, only, cap, masker, TRANSCRIPT_MASK_PIPELINE, detectorsFor(choices));
    } catch {
      scanFailed = true;
      break;
    }
    addCounts(classCounts, scanned.classes);
    addCounts(masked, scanned.masked);
    content.push({ type: "text", text: `[audio transcript] ${scanned.text}` });
  }

  const blocked =
    shapeBad || tooDeep || overCap || scanFailed ? undefined : blockedOrUnscanned(classCounts, masked, choices);
  const gated: ToolResult = shapeBad
    ? shapeError(callRef)
    : tooDeep
      ? depthError(callRef)
      : overCap
        ? capError(cap, callRef)
        : scanFailed
          ? classError(callRef)
          : blocked
            ? blockError(blocked, callRef)
            : numberClass
              ? numberError(numberClass, callRef)
              : unlistedField
                ? unlistedFieldError(unlistedField.position, unlistedField.className, callRef)
                : { content, isError: result.isError };
  const refused =
    shapeBad ||
    tooDeep ||
    overCap ||
    scanFailed ||
    blocked !== undefined ||
    numberClass !== null ||
    unlistedField !== null;
  if (!refused && !changed) return result;

  const recordInputs: DecisionInputs = {
    principal: principalOf(principal),
    inputs: [],
    resultOf: callRef,
    resultClasses: {
      masked: compactCounts(masked),
      transcribed,
      withheld: compactCounts(withheld),
      returnedHash: sha256Canonical(gated),
    },
  };
  try {
    await deps.writeRecord({
      decision: refused ? "deny" : "allow",
      reasonCode: shapeBad
        ? "result-inbox-shape"
        : tooDeep
          ? "result-depth"
          : overCap
            ? "result-scan-cap"
            : scanFailed
              ? "result-class-error"
              : blocked
                ? `result-class-block:${blocked}`
                : numberClass
                  ? `result-class-number:${numberClass}`
                  : unlistedField
                    ? `result-unlisted-field:${unlistedField.position}:${unlistedField.className}`
                    : "result-classes",
      ref: deps.nonce(),
      requestHash: resultHash,
      inputs: recordInputs,
      // Cedulon refuses an allow with a null effectHash (`allow-requires-effect-hash`).
      // The hash is the same resultHash the effect row already stored.
      effectHash: refused ? null : resultHash,
      subject: tool,
      timestampMs: deps.now(),
    });
  } catch {
    return withheldError(callRef);
  }
  return gated;
}
