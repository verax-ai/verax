import { maskField, type SpanClass } from "@conarium-ai/mask";
import { sha256Canonical } from "./hash.ts";
import type { DataClassChoice, DataClassConfig, ToolCall } from "./types.ts";

/** Detector class names, in the order a block or local deny names the first hit. */
export const SPAN_CLASSES: readonly SpanClass[] = [
  "email",
  "entity-email",
  "phone",
  "tckn",
  "card",
  "ssn",
  "iban",
  "mrz",
  "ip",
  "secret",
  "connection",
  "bearer",
  "labelled-secret",
  "name",
  "embedded",
  "custom",
];

const SPAN_CLASS_SET = new Set<string>(SPAN_CLASSES);
const CHOICES = new Set<string>(["allow", "mask", "local", "block"]);
const FIELDS_KEY = "fields";

/**
 * Free-text argument names a rule may list under `dataClasses.fields`.
 * `memory.put` keeps the note in `body`. `id` is the key a later read uses,
 * `source` is provenance, and the two times are numbers. A name outside this
 * list refuses the load: a misspelt field would scan nothing and read as if
 * the classes had been masked.
 */
const ARGUMENT_TEXT_FIELDS: Readonly<Record<string, readonly string[]>> = {
  "memory.put": ["body"],
};

/**
 * Free-text result names a rule may list under `resultClasses.fields`.
 * `message.read` returns the inbox as JSON; `text` is the message.
 * `ref` is how the caller cites the row, so it is not in this list.
 */
const RESULT_TEXT_FIELDS: Readonly<Record<string, readonly string[]>> = {
  "message.read": ["text"],
};

export type ClassFieldScope =
  | { side: "argument" | "result"; where: "document" }
  | { side: "argument" | "result"; where: "rule"; tool: string };
/** Conarium's default when the policy does not set `scanCharCap`. */
export const DEFAULT_SCAN_CHAR_CAP = 16_384;
/** Nested objects or arrays deeper than this cannot be hashed or scanned safely. */
export const MAX_ARGUMENT_DEPTH = 64;

export type DataClassGateResult =
  | { action: "unchanged" }
  | { action: "deny"; reasonCode: string }
  | {
      action: "forward";
      arguments: Record<string, unknown>;
      dataClasses: { masked: Record<string, number>; forwardedHash: string };
    };

function fieldError(side: "argument" | "result", name?: string): string {
  const prefix = side === "argument" ? "policy-data-class-field" : "policy-result-class-field";
  return name === undefined ? prefix : `${prefix}:${name}`;
}

/**
 * Class map plus an optional list of argument or result names to scan.
 * The version 2 map itself has no place for a field name: every key has to
 * be a span class. `fields` is the one extra key, and only on a rule.
 * A document-level list would apply to every tool, so it is refused.
 */
export function parseDataClassSpec(
  raw: unknown,
  scope: ClassFieldScope,
): { choices: Record<string, DataClassChoice>; fields?: readonly string[] } {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("policy-data-class-unknown");
  }
  const out: Record<string, DataClassChoice> = {};
  let fields: readonly string[] | undefined;
  for (const [name, choice] of Object.entries(raw as Record<string, unknown>)) {
    if (name === FIELDS_KEY) {
      fields = parseFieldList(choice, scope);
      continue;
    }
    if (!SPAN_CLASS_SET.has(name)) throw new Error(`policy-data-class-unknown:${name}`);
    if (typeof choice !== "string" || !CHOICES.has(choice)) {
      throw new Error(`policy-data-class-choice:${name}`);
    }
    out[name] = choice as DataClassChoice;
  }
  return fields === undefined ? { choices: out } : { choices: out, fields };
}

export function parseClassFieldList(raw: unknown, scope: ClassFieldScope): readonly string[] {
  return parseFieldList(raw, scope);
}

function parseFieldList(raw: unknown, scope: ClassFieldScope): readonly string[] {
  if (scope.where === "document") throw new Error(fieldError(scope.side, "document"));
  if (!Array.isArray(raw) || raw.length === 0) throw new Error(fieldError(scope.side));
  const allowed = new Set((scope.side === "argument" ? ARGUMENT_TEXT_FIELDS : RESULT_TEXT_FIELDS)[scope.tool] ?? []);
  const seen = new Set<string>();
  const names: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string" || item === "") throw new Error(fieldError(scope.side));
    if (seen.has(item) || !allowed.has(item)) throw new Error(fieldError(scope.side, item));
    seen.add(item);
    names.push(item);
  }
  return names;
}

export function dataClassMapHasLocal(
  map: Readonly<Record<string, DataClassChoice>> | undefined,
): boolean {
  if (!map) return false;
  return Object.values(map).some((choice) => choice === "local");
}

const FILE_TYPE_TOKEN_SPLIT = /[\s"'`,;|&<>()[\]{}$=]+/;

function lastMeaningfulSegment(text: string): string | undefined {
  const trimmed = text.replace(/[/\\]+$/u, "");
  const parts = trimmed.split(/[/\\]/).filter((seg) => seg !== "" && seg !== "." && seg !== "..");
  return parts.length === 0 ? undefined : parts[parts.length - 1];
}

function cutQueryAndFragment(text: string): string {
  const cut = text.search(/[?#]/);
  return cut === -1 ? text : text.slice(0, cut);
}

function decodeWherePossible(text: string): string {
  return text.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) =>
    String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

function decodeCandidates(text: string): string[] {
  const out = [text];
  const partial = decodeWherePossible(text);
  if (partial !== text) out.push(partial);
  try {
    const full = decodeURIComponent(text);
    if (full !== text && full !== partial) out.push(full);
  } catch {
    // Malformed escape: keep the original and the partial decode.
  }
  return out;
}

function ntfsNameCandidates(segment: string): string[] {
  const colon = segment.indexOf(":");
  if (colon === -1) return [segment];
  const parts = segment.split(":");
  return [parts[0] ?? "", ...parts.slice(1), segment];
}

function trimTrailingDotsAndSpaces(text: string): string {
  return text.replace(/[.\s]+$/u, "");
}

function nameHasListedExtension(name: string, listed: string): boolean {
  const lower = name.toLowerCase();
  const ext = listed.toLowerCase();
  return lower.length >= ext.length && lower.endsWith(ext);
}

function blockedFileTypeInToken(text: string, blocked: readonly string[]): string | undefined {
  const stripped = cutQueryAndFragment(text);
  for (const candidate of decodeCandidates(stripped)) {
    const segment = lastMeaningfulSegment(cutQueryAndFragment(candidate));
    if (segment === undefined) continue;
    for (const raw of ntfsNameCandidates(segment)) {
      const name = trimTrailingDotsAndSpaces(raw);
      if (name === "" || name === "." || name === "..") continue;
      for (const listed of blocked) {
        if (nameHasListedExtension(name, listed)) return listed;
      }
    }
  }
  return undefined;
}

function blockedFileType(text: string, blocked: readonly string[]): string | undefined {
  if (blocked.length === 0) return undefined;
  const tokens = text.split(FILE_TYPE_TOKEN_SPLIT).filter((token) => token.length > 0);
  for (const token of tokens) {
    const hit = blockedFileTypeInToken(token, blocked);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

function restrictsChoices(choices: Record<string, DataClassChoice>): boolean {
  return Object.values(choices).some((choice) => choice === "mask" || choice === "block" || choice === "local");
}

function firstBlockedFileType(value: unknown, blocked: readonly string[]): string | undefined {
  if (blocked.length === 0) return undefined;
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (typeof cur === "string") {
      const hit = blockedFileType(cur, blocked);
      if (hit !== undefined) return hit;
      continue;
    }
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push(item);
      continue;
    }
    if (cur !== null && typeof cur === "object") {
      const rec = cur as Record<string, unknown>;
      for (const key of Object.keys(rec)) {
        const keyHit = blockedFileType(key, blocked);
        if (keyHit !== undefined) return keyHit;
        stack.push(rec[key]);
      }
    }
  }
  return undefined;
}

function addCounts(into: Record<string, number>, add: Record<string, number> | undefined): void {
  if (!add) return;
  for (const [key, n] of Object.entries(add)) {
    if (typeof n !== "number" || n <= 0) continue;
    into[key] = (into[key] ?? 0) + n;
  }
}

function choicesFor(config: DataClassConfig, tool: string): Record<string, DataClassChoice> {
  const over = Object.hasOwn(config.byTool, tool) ? config.byTool[tool] : undefined;
  const extra = over !== null && typeof over === "object" && !Array.isArray(over) ? over : undefined;
  return { ...config.document, ...(extra ?? {}) };
}

/**
 * A refusal names a field by its place in enumeration order, `#1`, `#2`, …
 * `index` is zero-based. The field's name is not part of the token.
 */
function fieldPosition(index: number): string {
  return `#${index + 1}`;
}

/** An own field list. `constructor` on a normal object is not one. */
export function ownFieldList(
  map: Readonly<Record<string, readonly string[]>> | undefined,
  tool: string,
): readonly string[] | undefined {
  if (map === undefined || !Object.hasOwn(map, tool)) return undefined;
  const fields = map[tool];
  return Array.isArray(fields) ? fields : undefined;
}

/** Own property, including `__proto__`. Assignment would set the prototype. */
function putOwn(out: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
}

/** Conarium leaves the IP detector off unless the operator names `ip`. */
export function detectorsFor(choices: Readonly<Record<string, unknown>>): { ip: true } | undefined {
  return choices.ip !== undefined ? { ip: true } : undefined;
}

function asDecimalString(value: number | bigint): string {
  return typeof value === "bigint" ? value.toString(10) : value.toString(10);
}

/** Iterative depth of objects and arrays. Leaves are the depth they sit at. */
export function argumentDepth(value: unknown): number {
  let max = 0;
  const stack: { value: unknown; depth: number }[] = [{ value, depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > max) max = frame.depth;
    if (frame.depth > MAX_ARGUMENT_DEPTH) return frame.depth;
    const cur = frame.value;
    if (cur === null || typeof cur !== "object") continue;
    const next = frame.depth + 1;
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push({ value: item, depth: next });
    } else {
      for (const child of Object.values(cur as Record<string, unknown>)) {
        stack.push({ value: child, depth: next });
      }
    }
  }
  return max;
}

function restrictedClass(
  classes: Record<string, number> | undefined,
  choices: Record<string, DataClassChoice>,
): SpanClass | undefined {
  if (!classes) return undefined;
  for (const cls of SPAN_CLASSES) {
    if ((classes[cls] ?? 0) > 0 && choices[cls] !== undefined && choices[cls] !== "allow") {
      return cls;
    }
  }
  return undefined;
}

/**
 * Scan Verax's own `_ref` / `_inputs` (ids, sources, every nested string).
 * A blocked file type is `file-type-block:<ext>`, as on the arguments, whatever
 * the classes; a class whose choice is not `allow` is `data-class-meta:<class>`.
 */
export function scanCallMeta(call: ToolCall, config: DataClassConfig): string | null {
  const args = call.arguments;
  for (const key of ["_ref", "_inputs"]) {
    if (!Object.prototype.hasOwnProperty.call(args, key)) continue;
    const fileType = firstBlockedFileType(args[key], config.blockedFileTypes);
    if (fileType !== undefined) return `file-type-block:${fileType}`;
  }
  const choices = choicesFor(config, call.name);
  if (!restrictsChoices(choices)) return null;
  const effectiveCap = config.scanCharCap ?? DEFAULT_SCAN_CHAR_CAP;
  const detectors = detectorsFor(choices);
  const opts = {
    pipeline: "text" as const,
    only: [] as SpanClass[],
    ...(detectors ? { detectors } : {}),
    ...(config.scanCharCap !== undefined ? { scanCharCap: config.scanCharCap } : {}),
  };

  const hitIn = (text: string): string | null => {
    try {
      const result = maskField(text, opts);
      const cls = restrictedClass(result.classes, choices);
      if (cls) return `data-class-meta:${cls}`;
      if (couldNotScan(text, result, effectiveCap)) return "data-class-unscanned";
      return null;
    } catch {
      return "data-class-error";
    }
  };

  const walkMeta = (value: unknown): string | null => {
    const stack: { value: unknown; depth: number }[] = [{ value, depth: 0 }];
    while (stack.length > 0) {
      const frame = stack.pop()!;
      if (frame.depth > MAX_ARGUMENT_DEPTH) return "data-class-unscanned";
      const cur = frame.value;
      if (typeof cur === "string") {
        const hit = hitIn(cur);
        if (hit) return hit;
        continue;
      }
      if (typeof cur === "number" || typeof cur === "bigint") {
        const hit = hitIn(asDecimalString(cur));
        if (hit) return hit;
        continue;
      }
      if (cur === null || typeof cur !== "object") continue;
      const next = frame.depth + 1;
      if (Array.isArray(cur)) {
        for (const item of cur) stack.push({ value: item, depth: next });
        continue;
      }
      const rec = cur as Record<string, unknown>;
      for (const key of Object.keys(rec)) {
        const keyHit = hitIn(key);
        if (keyHit) return keyHit;
        stack.push({ value: rec[key], depth: next });
      }
    }
    return null;
  };

  if (Object.prototype.hasOwnProperty.call(args, "_ref")) {
    const hit = walkMeta(args._ref);
    if (hit) return hit;
  }
  if (Object.prototype.hasOwnProperty.call(args, "_inputs")) {
    const hit = walkMeta(args._inputs);
    if (hit) return hit;
  }
  return null;
}

type ScanKind = "value" | "key" | "number" | "unlisted";

type ScanState = {
  classCounts: Record<string, number>;
  masked: Record<string, number>;
  keyClasses: Record<string, number>;
  numberClasses: Record<string, number>;
  /**
   * First mask class outside the field list, and the top-level argument's
   * position. The argument's name is not stored.
   */
  unlistedField: { position: string; className: string } | null;
  fileType: string | undefined;
  error: string | null;
};

function couldNotScan(
  text: string,
  result: { masked: Record<string, number> },
  cap: number,
): boolean {
  return (result.masked.whole ?? 0) > 0 || text.length > cap;
}

export function gateDataClasses(
  call: ToolCall,
  config: DataClassConfig | undefined,
): DataClassGateResult {
  if (!config) return { action: "unchanged" };
  const choices = choicesFor(config, call.name);
  if (!restrictsChoices(choices)) {
    const fileType = firstBlockedFileType(call.arguments, config.blockedFileTypes);
    if (fileType !== undefined) return { action: "deny", reasonCode: `file-type-block:${fileType}` };
    return { action: "unchanged" };
  }
  const only = SPAN_CLASSES.filter((cls) => choices[cls] === "mask");
  const hasBlockOrLocal = SPAN_CLASSES.some(
    (cls) => choices[cls] === "block" || choices[cls] === "local",
  );
  const effectiveCap = config.scanCharCap ?? DEFAULT_SCAN_CHAR_CAP;
  const detectors = detectorsFor(choices);
  const opts = {
    pipeline: "text" as const,
    only,
    ...(detectors ? { detectors } : {}),
    ...(config.scanCharCap !== undefined ? { scanCharCap: config.scanCharCap } : {}),
  };
  const state: ScanState = {
    classCounts: {},
    masked: {},
    keyClasses: {},
    numberClasses: {},
    unlistedField: null,
    fileType: undefined,
    error: null,
  };

  const scanText = (text: string, kind: ScanKind, position: string | null = null): string => {
    if (state.fileType === undefined) {
      state.fileType = blockedFileType(text, config.blockedFileTypes);
    }
    try {
      const result = maskField(text, opts);
      addCounts(state.classCounts, result.classes);
      if (kind === "key") addCounts(state.keyClasses, result.classes);
      else if (kind === "value") addCounts(state.masked, result.masked);
      else if (kind === "number") addCounts(state.numberClasses, result.classes);
      else if (kind === "unlisted" && state.unlistedField === null && position !== null) {
        for (const cls of SPAN_CLASSES) {
          if ((result.classes?.[cls] ?? 0) > 0 && choices[cls] === "mask") {
            state.unlistedField = { position, className: cls };
            break;
          }
        }
      }
      const unscanned = couldNotScan(text, result, effectiveCap);
      if (unscanned && state.error === null) {
        // A key cannot be rewritten; an unscanned key is always a deny.
        // An unlisted value cannot be rewritten either. A value the masker
        // could not scan, while any class is block or local, is a deny even
        // if another class is mask.
        if (kind === "key" || kind === "unlisted" || hasBlockOrLocal) {
          state.error = "data-class-unscanned";
        }
      }
      // Keys cannot be rewritten. A number cannot be rewritten either: a label
      // would turn a count or a time into text, and a tool that reads a missing
      // number as zero would store 0. Block and local still see the class. A
      // mask on a number denies later (`data-class-number`). An unlisted string
      // is not rewritten; a mask class there denies later. A listed value takes
      // the engine's text, which is the whole-field label when the string
      // could not be scanned.
      return kind === "value" ? result.text : text;
    } catch {
      if (state.error === null) state.error = "data-class-error";
      return text;
    }
  };

  const walk = (value: unknown, depth: number, mode: "rewrite" | "scan", position: string | null): unknown => {
    if (depth > MAX_ARGUMENT_DEPTH) {
      if (state.error === null) state.error = "data-class-unscanned";
      return value;
    }
    if (typeof value === "string") {
      return mode === "rewrite" ? scanText(value, "value") : scanText(value, "unlisted", position);
    }
    if (typeof value === "number" || typeof value === "bigint") {
      scanText(asDecimalString(value), "number");
      return value;
    }
    if (Array.isArray(value)) return value.map((item) => walk(item, depth + 1, mode, position));
    if (value !== null && typeof value === "object") {
      const src = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(src)) {
        if (mode === "rewrite") scanText(key, "key");
        else scanText(key, "unlisted", position);
        putOwn(out, key, walk(src[key], depth + 1, mode, position));
      }
      return out;
    }
    return value;
  };

  // A field list limits what is rewritten, not what is seen. Listed arguments
  // are masked. Every other argument is still scanned: block and local apply
  // everywhere, and a mask class outside the list denies. A missing map means
  // there is no field limit. File types stay on every string.
  const fields = ownFieldList(config.fieldsByTool, call.name);
  const listed = fields && fields.length > 0 ? new Set(fields) : null;
  const argumentsOut: Record<string, unknown> = {};
  const argumentKeys = Object.keys(call.arguments);
  for (let i = 0; i < argumentKeys.length; i++) {
    const key = argumentKeys[i]!;
    const position = fieldPosition(i);
    const rewrite = listed === null || listed.has(key);
    if (rewrite) {
      scanText(key, "key");
      putOwn(argumentsOut, key, walk(call.arguments[key], 1, "rewrite", null));
    } else {
      scanText(key, "unlisted", position);
      putOwn(argumentsOut, key, walk(call.arguments[key], 1, "scan", position));
    }
  }

  if (state.fileType !== undefined) {
    return { action: "deny", reasonCode: `file-type-block:${state.fileType}` };
  }
  if (state.error !== null) return { action: "deny", reasonCode: state.error };

  for (const cls of SPAN_CLASSES) {
    if (choices[cls] === "block" && (state.classCounts[cls] ?? 0) > 0) {
      return { action: "deny", reasonCode: `data-class-block:${cls}` };
    }
  }
  for (const cls of SPAN_CLASSES) {
    if (
      choices[cls] === "local" &&
      (state.classCounts[cls] ?? 0) > 0 &&
      !config.localTools.includes(call.name)
    ) {
      return { action: "deny", reasonCode: `data-class-local:${cls}` };
    }
  }
  for (const cls of SPAN_CLASSES) {
    if (choices[cls] === "mask" && (state.keyClasses[cls] ?? 0) > 0) {
      return { action: "deny", reasonCode: `data-class-key:${cls}` };
    }
  }
  for (const cls of SPAN_CLASSES) {
    if (choices[cls] === "mask" && (state.numberClasses[cls] ?? 0) > 0) {
      return { action: "deny", reasonCode: `data-class-number:${cls}` };
    }
  }
  if (state.unlistedField !== null) {
    const hit = state.unlistedField;
    return { action: "deny", reasonCode: `data-class-unlisted-field:${hit.position}:${hit.className}` };
  }

  return {
    action: "forward",
    arguments: argumentsOut,
    dataClasses: {
      masked: state.masked,
      forwardedHash: sha256Canonical({ name: call.name, arguments: argumentsOut }),
    },
  };
}
