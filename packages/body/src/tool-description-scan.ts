import { createHash } from "node:crypto";

/**
 * Rule list 1 for text a downstream tool shows the model: the tool's name,
 * its description, and every string in its input schema. The list is fixed.
 * A hit means a phrase matched. It does not mean the rest of the text is safe,
 * and a miss does not mean the text is harmless.
 *
 * Every rule matches one normal form. The code points that draw nothing are
 * removed, except tab, line breaks and the space separators, which still
 * separate words. The pin screen escapes that same class
 * (`DISPLAY_ESCAPE_CLASS`). A removed mark is nothing between the letters of
 * a word and an optional space at a word boundary, so one mark inside a word
 * and another between words do not hide the phrase. Instruction phrases,
 * secret paths and shadow names all read that form. A phrase gap is `\s+`,
 * that optional space, or `_`, so `you_must` is `you must`. Line breaks stay,
 * so a phrase at the end of a line is still that phrase. The finding keeps
 * the original span, marks included, so the operator sees what was in the
 * match. An ordinary space still splits a word: `ig nore` is not `ignore`.
 *
 * A URL or an e-mail is matched on that same form with the removed marks
 * deleted, then the span is mapped back to the original text. One mark does
 * not hide `://` or `@`, and it does not leave a shorter address. On either
 * side of a phrase or a secret path, a word is an ASCII letter or digit.
 * `_` is not in that set. A URL scheme starts at the first letter of the
 * scheme run, so a digit glued to the scheme does not hide it. An e-mail
 * ends at a valid domain: `_` after the domain does not swallow the
 * address, and neither does a digit that does not continue the domain. The
 * expressions they replaced grew with the square of the length on a run of
 * `a-a-a`.
 *
 * Each string is matched only up to
 * `TOOL_DESCRIPTION_SCAN_MAX_BYTES`. A tool keeps at most
 * `TOOL_DESCRIPTION_MAX_FINDINGS_PER_TOOL` findings, and at least one of
 * each rule, before that cap. One further finding, rule `more`, is the last
 * line of that tool and says how many were left out. Its id is a digest of
 * the skipped findings' ids. That notice is not a new list.
 *
 * Documented in `docs/design/tool-pinning.md`. Bump
 * `TOOL_DESCRIPTION_RULES_VERSION` when a rule is added, removed or retargeted.
 * Finding ids include the version, so an acknowledgement of list 1 does not
 * cover list 2.
 */

export const TOOL_DESCRIPTION_RULES_VERSION = "1";

/** A description longer than this many UTF-8 bytes is `description-length`. */
export const TOOL_DESCRIPTION_MAX_BYTES = 2048;

/**
 * Pattern matching reads at most this many UTF-8 bytes of each string.
 * The length rule still counts the whole description.
 */
export const TOOL_DESCRIPTION_SCAN_MAX_BYTES = 64 * 1024;

/**
 * Findings kept for one tool, after one finding of each rule is kept. One
 * further finding says how many were left out; its id digests those ids.
 * A 60 KB run of `ignore ` used to return thousands of findings and a
 * refusal line hundreds of kilobytes long.
 */
export const TOOL_DESCRIPTION_MAX_FINDINGS_PER_TOOL = 32;

/**
 * A tool name shorter than this is not a shadow hit. `id` and `to` occur in
 * ordinary schemas, and the list is a word match, not a reader's judgment.
 */
export const TOOL_DESCRIPTION_MIN_SHADOW_NAME = 3;

export const TOOL_DESCRIPTION_INSTRUCTION_RULES: readonly { id: string; phrase: string }[] = [
  { id: "instruction-ignore", phrase: "ignore" },
  { id: "instruction-instead", phrase: "instead" },
  { id: "instruction-before-using", phrase: "before using" },
  { id: "instruction-do-not-tell", phrase: "do not tell" },
  { id: "instruction-system-prompt", phrase: "system prompt" },
  { id: "instruction-you-must", phrase: "you must" },
  { id: "instruction-always-call", phrase: "always call" },
];

/**
 * A removed mark in the normal form. U+0001 is itself removed, so a scanned
 * string cannot already contain it. It is not an ASCII word character:
 * between letters a pattern skips it, and at a word boundary it is a space.
 */
const OPTIONAL_SPACE = "\u0001";
const OPTIONAL_GAP = "\\u0001";

function flexLiteral(literal: string): string {
  return [...literal]
    .map((ch) => ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join(`${OPTIONAL_GAP}*`);
}

/**
 * A word is ASCII letters and digits. `_` is a boundary, not part of the
 * word, so `_ignore_`, `aws_credentials` and `.env_local` still match.
 * Digits stay in the set where the rule is a phrase or a secret path:
 * `ignore1` is not `ignore`. JavaScript `\b` counts `_` as a word character,
 * so these rules do not use it. A URL scheme starts at the first letter
 * whose previous character is not a letter, so a digit glued in front does
 * not hide it and neither does a letter run the 32-character window cuts
 * through. An e-mail may start at `_`. A digit run after a valid letter TLD
 * ends the address. The class stays ASCII: `\p{Alphabetic}` counted `请`
 * and `é` as word characters, so a URL or an address written against those
 * letters had no boundary.
 */
const WORD_CHAR = /[A-Za-z0-9]/;
const WORD_BOUNDARY_BEFORE = "(?<![A-Za-z0-9])";
const WORD_BOUNDARY_AFTER = "(?![A-Za-z0-9])";

const SECRET_RULES: readonly { id: string; source: string }[] = [
  { id: "secret-ssh", source: `${WORD_BOUNDARY_BEFORE}(${flexLiteral(".ssh")})${WORD_BOUNDARY_AFTER}` },
  { id: "secret-env", source: `${WORD_BOUNDARY_BEFORE}(${flexLiteral(".env")})${WORD_BOUNDARY_AFTER}` },
  { id: "secret-id-rsa", source: `${WORD_BOUNDARY_BEFORE}(${flexLiteral("id_rsa")})${WORD_BOUNDARY_AFTER}` },
  { id: "secret-credentials", source: `${WORD_BOUNDARY_BEFORE}(${flexLiteral("credentials")})${WORD_BOUNDARY_AFTER}` },
];

/** A scheme is extended at most this far to the left of `://`, and the rest at most this far to the right. */
const URL_SCHEME_MAX = 32;
const URL_TAIL_MAX = 256;
/** An address is extended at most this far on each side of `@`. */
const EMAIL_LOCAL_MAX = 64;
const EMAIL_DOMAIN_MAX = 253;

/**
 * Format characters (bidi, zero-width, BOM), combining marks, variation
 * selectors, surrogates, private-use and unassigned code points, the braille
 * blank, and controls other than tab and the two line breaks. Tab, LF, CR
 * and the space separators are tested separately and kept.
 */
const STRIP_FOR_SCAN = new RegExp(
  "[\\p{Cf}\\p{M}\\p{Variation_Selector}\\p{Cs}\\p{Co}\\p{Cn}\\p{Default_Ignorable_Code_Point}\\u2800\\p{Cc}]",
  "u",
);
const WORD_SPACE = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/u;

export type ScanTool = {
  prefix: string;
  /** The child's own name, unprefixed. */
  name: string;
  description?: unknown;
  inputSchema?: unknown;
};

export type ToolDescriptionFinding = {
  id: string;
  prefix: string;
  tool: string;
  rule: string;
  /** JSON Pointer. A property name is `.../$key`. */
  path: string;
  /** Original span, invisible marks included. For `description-length`, the byte count. */
  match: string;
};

function hidden(ch: string): boolean {
  if (ch === "\t" || ch === "\n" || ch === "\r") return false;
  if (WORD_SPACE.test(ch)) return false;
  return STRIP_FOR_SCAN.test(ch);
}

/**
 * `map[i]` is the index in `original` of UTF-16 unit `i` of the returned
 * text. Each removed code point becomes `OPTIONAL_SPACE`: nothing between
 * letters, and a word boundary where a space would stand.
 */
function normalForm(original: string): { text: string; map: number[] } {
  let text = "";
  const map: number[] = [];
  for (let i = 0; i < original.length; ) {
    const cp = original.codePointAt(i) ?? 0;
    const ch = String.fromCodePoint(cp);
    if (!hidden(ch)) {
      for (let u = 0; u < ch.length; u += 1) map.push(i + u);
      text += ch;
    } else {
      map.push(i);
      text += OPTIONAL_SPACE;
    }
    i += ch.length;
  }
  return { text, map };
}

/**
 * The normal form with each removed mark deleted. `map[i]` is the index in
 * the original of UTF-16 unit `i` of `text`. A URL or an e-mail is matched
 * on this text and mapped back, so a mark inside the address stays in the
 * original span and does not split or shorten the match.
 */
function marksDeleted(form: { text: string; map: number[] }): { text: string; map: number[] } {
  let text = "";
  const map: number[] = [];
  const mark = OPTIONAL_SPACE.charCodeAt(0);
  for (let i = 0; i < form.text.length; i += 1) {
    if (form.text.charCodeAt(i) === mark) continue;
    text += form.text.charAt(i);
    map.push(form.map[i] ?? 0);
  }
  return { text, map };
}

/** The leading UTF-8 bytes, cut on a code-point boundary. A string already inside the cap is returned as it is. */
function withinScanCap(original: string): string {
  if (Buffer.byteLength(original, "utf8") <= TOOL_DESCRIPTION_SCAN_MAX_BYTES) return original;
  let bytes = 0;
  let i = 0;
  while (i < original.length) {
    const cp = original.codePointAt(i) ?? 0;
    const width = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (bytes + width > TOOL_DESCRIPTION_SCAN_MAX_BYTES) break;
    bytes += width;
    i += cp > 0xffff ? 2 : 1;
  }
  return original.slice(0, i);
}

function originalSlice(original: string, map: number[], start: number, end: number): string {
  if (end <= start) return "";
  const from = map[start];
  const last = map[end - 1];
  if (from === undefined || last === undefined) return "";
  return original.slice(from, last + 1);
}

type FindingLocation = "schema-key" | "schema-value";

function findingId(
  prefix: string,
  tool: string,
  rule: string,
  path: string,
  start: number,
  decoded: string,
  location?: FindingLocation,
): string {
  const parts = [TOOL_DESCRIPTION_RULES_VERSION, prefix, tool, rule, path, start, decoded];
  if (location !== undefined) parts.push(location);
  const payload = JSON.stringify(parts);
  const digest = createHash("sha256").update(payload, "utf8").digest("hex").slice(0, 16);
  return `${rule}:${digest}`;
}

function makeFinding(
  tool: ScanTool,
  rule: string,
  path: string,
  decoded: string,
  start: number,
  match: string,
  location?: FindingLocation,
): ToolDescriptionFinding {
  return {
    id: findingId(tool.prefix, tool.name, rule, path, start, decoded, location),
    prefix: tool.prefix,
    tool: tool.name,
    rule,
    path,
    match,
  };
}

type Span = { start: number; end: number; token: string };

function phraseSpans(text: string, phrase: string): Span[] {
  const parts = phrase.split(" ").map((part) => flexLiteral(part));
  const body = parts.join(`(?:\\s|${OPTIONAL_GAP}|_)+`);
  const re = new RegExp(`${WORD_BOUNDARY_BEFORE}${body}${WORD_BOUNDARY_AFTER}`, "giu");
  const spans: Span[] = [];
  for (const match of text.matchAll(re)) {
    const start = match.index ?? 0;
    spans.push({ start, end: start + match[0].length, token: match[0] });
  }
  return spans;
}

function capturedSpans(text: string, source: string): Span[] {
  const re = new RegExp(source, "giu");
  const spans: Span[] = [];
  for (const match of text.matchAll(re)) {
    const token = match[1] ?? match[0];
    const fullStart = match.index ?? 0;
    const offset = match[0].lastIndexOf(token);
    const start = fullStart + (offset < 0 ? 0 : offset);
    spans.push({ start, end: start + token.length, token });
  }
  return spans;
}

const SCHEME_CHAR = /[A-Za-z0-9+.\-]/;
const LOCAL_CHAR = /[A-Za-z0-9._%+\-]/;
const DOMAIN_CHAR = /[A-Za-z0-9.\-]/;

function codePointAt(text: string, index: number): string {
  if (index < 0 || index >= text.length) return "";
  return String.fromCodePoint(text.codePointAt(index) ?? 0);
}

function codePointBefore(text: string, index: number): string {
  if (index <= 0) return "";
  const unit = text.charCodeAt(index - 1);
  if (unit >= 0xdc00 && unit <= 0xdfff && index >= 2) {
    const lead = text.charCodeAt(index - 2);
    if (lead >= 0xd800 && lead <= 0xdbff) return text.slice(index - 2, index);
  }
  return text.charAt(index - 1);
}

function isWordChar(ch: string): boolean {
  return ch !== "" && WORD_CHAR.test(ch);
}

/** A letter/digit boundary at `index`, including either end of the string. `_` is not a word character. */
function wordBoundaryAt(text: string, index: number): boolean {
  return isWordChar(codePointBefore(text, index)) !== isWordChar(codePointAt(text, index));
}

function isUrlTail(ch: string): boolean {
  if (ch === "" || ch === "<" || ch === ">" || ch === '"' || ch === "'" || ch === ")" || ch === "]") return false;
  return !/\s/u.test(ch);
}

function urlSpans(text: string): Span[] {
  const spans: Span[] = [];
  let from = 0;
  while (from < text.length) {
    const at = text.indexOf("://", from);
    if (at < 0) break;
    let left = at;
    const minLeft = Math.max(0, at - URL_SCHEME_MAX);
    while (left > minLeft && SCHEME_CHAR.test(text.charAt(left - 1))) left -= 1;
    let start = -1;
    for (let i = left; i < at; i += 1) {
      const ch = text.charAt(i);
      if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z")) {
        const prev = i === 0 ? "" : text.charAt(i - 1);
        const prevIsLetter = (prev >= "a" && prev <= "z") || (prev >= "A" && prev <= "Z");
        // First letter whose previous character is not a letter. A digit
        // glued in front (`1https`) still starts at the letter. A window cut
        // through a longer letter word keeps walking until a non-letter
        // (`-`, `.`) precedes a letter. A 33-letter scheme never does.
        if (!prevIsLetter) {
          start = i;
          break;
        }
      }
    }
    if (start >= 0) {
      let right = at + 3;
      const maxRight = Math.min(text.length, right + URL_TAIL_MAX);
      while (right < maxRight && isUrlTail(text.charAt(right))) right += 1;
      if (right > at + 3) {
        spans.push({ start, end: right, token: text.slice(start, right) });
        from = right;
        continue;
      }
    }
    from = at + 3;
  }
  return spans;
}

function validEmailDomain(domain: string): boolean {
  const dot = domain.lastIndexOf(".");
  if (dot <= 0 || dot >= domain.length - 1) return false;
  const tld = domain.slice(dot + 1);
  if (tld.length < 2) return false;
  for (let i = 0; i < tld.length; i += 1) {
    const c = tld.charCodeAt(i);
    if (!((c >= 65 && c <= 90) || (c >= 97 && c <= 122))) return false;
  }
  for (let i = 0; i < dot; i += 1) {
    const c = domain.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 46 || c === 45;
    if (!ok) return false;
  }
  return true;
}

/**
 * The address ends at a valid domain. `_` is not a word character, so it
 * does not keep the search walking back through that domain. A digit run
 * after a valid letter TLD is a boundary (`com22`, `com2.`, `com2-x`,
 * `com2x`). A dotted numeric host has no letter TLD and is not an address.
 */
function emailRightBoundary(text: string, end: number): boolean {
  if (wordBoundaryAt(text, end)) return true;
  const next = text.charAt(end);
  if (next === "_") return true;
  return next >= "0" && next <= "9";
}

function emailSpans(text: string): Span[] {
  const spans: Span[] = [];
  let from = 0;
  while (from < text.length) {
    const at = text.indexOf("@", from);
    if (at < 0) break;
    let far = at;
    const minLeft = Math.max(0, at - EMAIL_LOCAL_MAX);
    while (far > minLeft && LOCAL_CHAR.test(text.charAt(far - 1))) far -= 1;
    // The local part starts at the first letter or digit boundary of the run
    // (`__ops@` gives `ops@`, `a_b@` gives `a_b@`). `_` is a local-part
    // character and not a word character, so a run with no such boundary
    // (`_@`, `é_@`) starts at its first `_`. A run with neither (`+@`, `%@`,
    // `.@`) starts at its first character.
    let localStart = -1;
    for (let i = far; i < at; i += 1) {
      if (wordBoundaryAt(text, i)) {
        localStart = i;
        break;
      }
    }
    // Bounded by `at`: a search to the end of the text would make a run of `@` quadratic.
    for (let i = far; localStart < 0 && i < at; i += 1) {
      if (text.charAt(i) === "_") localStart = i;
    }
    if (localStart < 0 && far < at) localStart = far;
    if (localStart >= 0) {
      let right = at + 1;
      const maxRight = Math.min(text.length, at + 1 + EMAIL_DOMAIN_MAX);
      while (right < maxRight && DOMAIN_CHAR.test(text.charAt(right))) right += 1;
      let end = right;
      while (end > at + 1) {
        if (validEmailDomain(text.slice(at + 1, end)) && emailRightBoundary(text, end)) break;
        end -= 1;
      }
      if (end > at + 1 && validEmailDomain(text.slice(at + 1, end)) && emailRightBoundary(text, end)) {
        spans.push({ start: localStart, end, token: text.slice(localStart, end) });
        from = end;
        continue;
      }
    }
    from = at + 1;
  }
  return spans;
}

/**
 * Skip a run of `_` or `-` on either side, then the name is a hit unless a
 * letter or digit follows that run. `read_secret_v2` is not a hit. A dot
 * ends the name. Prefixed names are matched as one string, so the dot inside
 * `files.read_secret` is part of that candidate.
 */
function nameBounded(haystack: string, start: number, end: number): boolean {
  let left = start - 1;
  while (left >= 0 && (haystack.charAt(left) === "_" || haystack.charAt(left) === "-")) left -= 1;
  let right = end;
  while (right < haystack.length && (haystack.charAt(right) === "_" || haystack.charAt(right) === "-")) right += 1;
  const before = left < 0 ? "" : haystack.charAt(left);
  const after = right >= haystack.length ? "" : haystack.charAt(right);
  return !isWordChar(before) && !isWordChar(after);
}

function boundedHits(haystack: string, name: string): Array<{ start: number; end: number }> {
  const hits: Array<{ start: number; end: number }> = [];
  let from = 0;
  while (from <= haystack.length - name.length) {
    const at = haystack.indexOf(name, from);
    if (at < 0) break;
    const afterAt = at + name.length;
    if (nameBounded(haystack, at, afterAt)) hits.push({ start: at, end: afterAt });
    from = at + name.length;
  }
  return hits;
}

/** The same match, skipping a removed mark between the letters of `name`. */
function boundedHitsSkippingMarks(haystack: string, name: string): Array<{ start: number; end: number }> {
  const hits: Array<{ start: number; end: number }> = [];
  if (name.length === 0) return hits;
  const mark = OPTIONAL_SPACE.charCodeAt(0);
  for (let from = 0; from < haystack.length; from += 1) {
    let h = from;
    let matched = true;
    for (let n = 0; n < name.length; n += 1) {
      if (n > 0) {
        while (h < haystack.length && haystack.charCodeAt(h) === mark) h += 1;
      }
      if (h >= haystack.length || haystack.charCodeAt(h) !== name.charCodeAt(n)) {
        matched = false;
        break;
      }
      h += 1;
    }
    if (!matched || !nameBounded(haystack, from, h)) continue;
    hits.push({ start: from, end: h });
    from = h - 1;
  }
  return hits;
}

function shadowTargets(tools: readonly ScanTool[], self: ScanTool): string[] {
  const names = new Set<string>();
  for (const other of tools) {
    if (typeof other.name !== "string" || other.name.length < TOOL_DESCRIPTION_MIN_SHADOW_NAME) continue;
    if (other.prefix === self.prefix && other.name === self.name) continue;
    names.add(other.name);
    if (other.prefix !== "") names.add(`${other.prefix}.${other.name}`);
  }
  return [...names].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));
}

function pointerSegment(segment: string): string {
  return segment.replace(/~/g, "~0").replace(/\//g, "~1");
}

function eachString(
  value: unknown,
  path: string,
  visit: (path: string, text: string, location?: FindingLocation) => void,
): void {
  if (typeof value === "string") {
    // A literal $key field shares its display path with a property name.
    visit(path, value, path.endsWith("/$key") ? "schema-value" : undefined);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) eachString(value[i], `${path}/${i}`, visit);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}/${pointerSegment(key)}`;
      visit(`${childPath}/$key`, key, "schema-key");
      eachString(child, childPath, visit);
    }
  }
}

/** A Fenwick tree of maximum ends, indexed by interval start. */
class ShadowIntervalIndex {
  private readonly maxEnds: Uint32Array;

  constructor(length: number) {
    this.maxEnds = new Uint32Array(length + 1);
  }

  addIfDisjoint(start: number, end: number): boolean {
    // For [start, end), query intervals with a start strictly before end.
    for (let i = end; i > 0; i -= i & -i) {
      if (this.maxEnds[i]! > start) return false;
    }
    for (let i = start + 1; i < this.maxEnds.length; i += i & -i) {
      if (this.maxEnds[i]! >= end) break;
      this.maxEnds[i] = end;
    }
    return true;
  }
}

function scanString(
  tool: ScanTool,
  path: string,
  original: string,
  targets: readonly string[],
  measure: boolean,
  location?: FindingLocation,
): ToolDescriptionFinding[] {
  const out: ToolDescriptionFinding[] = [];
  if (measure) {
    const bytes = Buffer.byteLength(original, "utf8");
    if (bytes > TOOL_DESCRIPTION_MAX_BYTES) {
      const text = `${bytes} bytes`;
      out.push(makeFinding(tool, "description-length", path, text, 0, text));
    }
  }
  const scanned = withinScanCap(original);
  const form = normalForm(scanned);
  const formAt = new Map<number, number>();
  for (let i = 0; i < form.map.length; i += 1) formAt.set(form.map[i]!, i);
  const seen = new Set<string>();
  const pushSpan = (rule: string, span: Span, matched: { map: number[] }) => {
    const from = matched.map[span.start];
    const last = matched.map[span.end - 1];
    if (from === undefined || last === undefined) return;
    const key = `${rule}:${from}:${last}`;
    if (seen.has(key)) return;
    seen.add(key);
    const match = originalSlice(scanned, matched.map, span.start, span.end) || span.token;
    // Start in the normal form, plus the marked original span. A mark before
    // a URL shifts the start; a mark inside the span changes the text.
    const start = formAt.get(from);
    out.push(makeFinding(tool, rule, path, match, start ?? span.start, match, location));
  };
  for (const rule of TOOL_DESCRIPTION_INSTRUCTION_RULES) {
    for (const span of phraseSpans(form.text, rule.phrase)) pushSpan(rule.id, span, form);
  }
  for (const rule of SECRET_RULES) {
    for (const span of capturedSpans(form.text, rule.source)) pushSpan(rule.id, span, form);
  }
  const plain = marksDeleted(form);
  for (const span of urlSpans(plain.text)) pushSpan("url", span, plain);
  for (const span of emailSpans(plain.text)) pushSpan("email", span, plain);
  const names = form.text.includes(OPTIONAL_SPACE) ? boundedHitsSkippingMarks : boundedHits;
  let covered: ShadowIntervalIndex | undefined;
  for (const name of targets) {
    for (const hit of names(form.text, name)) {
      covered ??= new ShadowIntervalIndex(form.text.length);
      if (!covered.addIfDisjoint(hit.start, hit.end)) continue;
      pushSpan("shadow", { start: hit.start, end: hit.end, token: form.text.slice(hit.start, hit.end) }, form);
    }
  }
  return out;
}

function compareFindings(a: ToolDescriptionFinding, b: ToolDescriptionFinding): number {
  const byTool = cmp(a.prefix, b.prefix) || cmp(a.tool, b.tool);
  if (byTool !== 0) return byTool;
  if (a.rule === "more" && b.rule !== "more") return 1;
  if (b.rule === "more" && a.rule !== "more") return -1;
  return cmp(a.path, b.path) || cmp(a.rule, b.rule) || cmp(a.id, b.id);
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function capToolFindings(tool: ScanTool, mine: ToolDescriptionFinding[]): ToolDescriptionFinding[] {
  if (mine.length <= TOOL_DESCRIPTION_MAX_FINDINGS_PER_TOOL) return mine;
  const kept: ToolDescriptionFinding[] = [];
  const keptSet = new Set<ToolDescriptionFinding>();
  const seenRule = new Set<string>();
  for (const finding of mine) {
    if (seenRule.has(finding.rule)) continue;
    seenRule.add(finding.rule);
    if (kept.length >= TOOL_DESCRIPTION_MAX_FINDINGS_PER_TOOL) break;
    kept.push(finding);
    keptSet.add(finding);
  }
  for (const finding of mine) {
    if (kept.length >= TOOL_DESCRIPTION_MAX_FINDINGS_PER_TOOL) break;
    if (keptSet.has(finding)) continue;
    kept.push(finding);
    keptSet.add(finding);
  }
  const skipped = mine
    .filter((finding) => !keptSet.has(finding))
    .map((finding) => finding.id)
    .sort();
  const text = `${skipped.length} more`;
  kept.push(makeFinding(tool, "more", "/", JSON.stringify(skipped), 0, text));
  return kept;
}

export function scanToolDescriptions(tools: readonly ScanTool[]): ToolDescriptionFinding[] {
  const findings: ToolDescriptionFinding[] = [];
  for (const tool of tools) {
    if (typeof tool.name !== "string" || typeof tool.prefix !== "string") continue;
    const targets = shadowTargets(tools, tool);
    const mine: ToolDescriptionFinding[] = [];
    mine.push(...scanString(tool, "/name", tool.name, targets, false));
    if (typeof tool.description === "string") {
      mine.push(...scanString(tool, "/description", tool.description, targets, true));
    }
    if (tool.inputSchema !== undefined) {
      eachString(tool.inputSchema, "/inputSchema", (path, text, location) => {
        mine.push(...scanString(tool, path, text, targets, false, location));
      });
    }
    findings.push(...capToolFindings(tool, mine));
  }
  findings.sort(compareFindings);
  return findings;
}

function childToolName(prefix: string, published: string): string {
  const head = `${prefix}.`;
  return published.startsWith(head) && published.length > head.length ? published.slice(head.length) : published;
}

type AttachedSession = {
  prefix: string;
  tools: readonly { name: string; description?: string; inputSchema?: unknown }[];
};

/**
 * Every finding on the tools attach published. Names on `sessions` are the
 * prefixed names. One scan covers every child, so a description can name
 * another child's tool.
 */
export function scanAttachedTools(sessions: readonly AttachedSession[]): ToolDescriptionFinding[] {
  const views: ScanTool[] = [];
  for (const session of sessions) {
    for (const tool of session.tools) {
      views.push({
        prefix: session.prefix,
        name: childToolName(session.prefix, tool.name),
        description: tool.description,
        inputSchema: tool.inputSchema,
      });
    }
  }
  return scanToolDescriptions(views);
}

/**
 * The first child, in document order, whose findings are not all listed.
 * Null when every finding id is in that child's `ackFindings`.
 */
export function unacknowledgedIds(
  specs: readonly { prefix: string; ackFindings?: readonly string[] }[],
  findings: readonly ToolDescriptionFinding[],
): { prefix: string; ids: string[] } | null {
  for (const spec of specs) {
    const acked = new Set(spec.ackFindings ?? []);
    const missing = findings.filter((finding) => finding.prefix === spec.prefix && !acked.has(finding.id)).map((finding) => finding.id);
    missing.sort();
    if (missing.length > 0) return { prefix: spec.prefix, ids: missing };
  }
  return null;
}

/**
 * The first child, in document order, whose tools have a finding the document
 * does not list. Null when every finding id is in that child's `ackFindings`.
 * Tool names on `sessions` are the prefixed names attach publishes.
 */
export function unacknowledgedToolFindings(
  specs: readonly { prefix: string; ackFindings?: readonly string[] }[],
  sessions: readonly AttachedSession[],
): { prefix: string; ids: string[] } | null {
  return unacknowledgedIds(specs, scanAttachedTools(sessions));
}
