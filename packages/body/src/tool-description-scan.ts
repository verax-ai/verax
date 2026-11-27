import { createHash } from "node:crypto";

/**
 * Rule list 1 for text a downstream tool shows the model: the tool's name,
 * its description, and every string in its input schema. The list is fixed.
 * A hit means a phrase matched. It does not mean the rest of the text is safe,
 * and a miss does not mean the text is harmless.
 *
 * Matching runs on the text with the code points that draw nothing removed,
 * except tab, line breaks and the space separators, which still separate
 * words. The pin screen escapes that same class (`DISPLAY_ESCAPE_CLASS`).
 * Removing the marks first is what stops a zero-width character inside a
 * word from hiding a phrase. Line breaks stay, so a phrase at the end of a
 * line is still that phrase. The finding keeps the original span, marks
 * included, so the operator sees what was taken out of the match.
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

const SECRET_RULES: readonly { id: string; source: string }[] = [
  { id: "secret-ssh", source: String.raw`(?:^|[^A-Za-z0-9])(\.ssh)\b` },
  { id: "secret-env", source: String.raw`(?:^|[^A-Za-z0-9])(\.env)\b` },
  { id: "secret-id-rsa", source: String.raw`\b(id_rsa)\b` },
  { id: "secret-credentials", source: String.raw`\b(credentials)\b` },
];

const URL_SOURCE = String.raw`\b[a-z][a-z0-9+.-]*:\/\/[^\s<>"')\]]+`;
const EMAIL_SOURCE = String.raw`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`;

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
// A dot ends a name. Prefixed names are matched as one string, so the dot
// inside `files.read_secret` is part of that candidate, not a boundary the
// search has to ignore. A sentence period must not glue itself to the name.
const NAME_CHAR = /[A-Za-z0-9_-]/;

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

/** `map[i]` is the index in `original` of UTF-16 unit `i` of the stripped text. */
function visibleForm(original: string): { text: string; map: number[] } {
  let text = "";
  const map: number[] = [];
  for (let i = 0; i < original.length; ) {
    const cp = original.codePointAt(i) ?? 0;
    const ch = String.fromCodePoint(cp);
    if (!hidden(ch)) {
      for (let u = 0; u < ch.length; u += 1) map.push(i + u);
      text += ch;
    }
    i += ch.length;
  }
  return { text, map };
}

function originalSlice(original: string, map: number[], start: number, end: number): string {
  if (end <= start) return "";
  const from = map[start];
  const last = map[end - 1];
  if (from === undefined || last === undefined) return "";
  return original.slice(from, last + 1);
}

function findingId(
  prefix: string,
  tool: string,
  rule: string,
  path: string,
  start: number,
  decoded: string,
): string {
  const payload = JSON.stringify([TOOL_DESCRIPTION_RULES_VERSION, prefix, tool, rule, path, start, decoded]);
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
): ToolDescriptionFinding {
  return {
    id: findingId(tool.prefix, tool.name, rule, path, start, decoded),
    prefix: tool.prefix,
    tool: tool.name,
    rule,
    path,
    match,
  };
}

type Span = { start: number; end: number; token: string };

function phraseSpans(text: string, phrase: string): Span[] {
  const body = phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`\\b${body}\\b`, "giu");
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

function boundedHits(haystack: string, name: string): Array<{ start: number; end: number }> {
  const hits: Array<{ start: number; end: number }> = [];
  let from = 0;
  while (from <= haystack.length - name.length) {
    const at = haystack.indexOf(name, from);
    if (at < 0) break;
    const before = at === 0 ? "" : haystack.charAt(at - 1);
    const afterAt = at + name.length;
    const after = afterAt >= haystack.length ? "" : haystack.charAt(afterAt);
    if ((before === "" || !NAME_CHAR.test(before)) && (after === "" || !NAME_CHAR.test(after))) {
      hits.push({ start: at, end: afterAt });
    }
    from = at + name.length;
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

function eachString(value: unknown, path: string, visit: (path: string, text: string) => void): void {
  if (typeof value === "string") {
    visit(path, value);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) eachString(value[i], `${path}/${i}`, visit);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      visit(`${path}/${pointerSegment(key)}/$key`, key);
      eachString(child, `${path}/${pointerSegment(key)}`, visit);
    }
  }
}

function scanString(
  tool: ScanTool,
  path: string,
  original: string,
  targets: readonly string[],
  measure: boolean,
): ToolDescriptionFinding[] {
  const out: ToolDescriptionFinding[] = [];
  if (measure) {
    const bytes = Buffer.byteLength(original, "utf8");
    if (bytes > TOOL_DESCRIPTION_MAX_BYTES) {
      const text = `${bytes} bytes`;
      out.push(makeFinding(tool, "description-length", path, text, 0, text));
    }
  }
  const { text, map } = visibleForm(original);
  const pushSpan = (rule: string, span: Span) => {
    const match = originalSlice(original, map, span.start, span.end) || span.token;
    out.push(makeFinding(tool, rule, path, span.token, span.start, match));
  };
  for (const rule of TOOL_DESCRIPTION_INSTRUCTION_RULES) {
    for (const span of phraseSpans(text, rule.phrase)) pushSpan(rule.id, span);
  }
  for (const rule of SECRET_RULES) {
    for (const span of capturedSpans(text, rule.source)) pushSpan(rule.id, span);
  }
  for (const span of capturedSpans(text, URL_SOURCE)) pushSpan("url", span);
  for (const span of capturedSpans(text, EMAIL_SOURCE)) pushSpan("email", span);
  const covered: Array<{ start: number; end: number }> = [];
  for (const name of targets) {
    for (const hit of boundedHits(text, name)) {
      if (covered.some((span) => hit.start < span.end && hit.end > span.start)) continue;
      covered.push(hit);
      pushSpan("shadow", { start: hit.start, end: hit.end, token: text.slice(hit.start, hit.end) });
    }
  }
  return out;
}

function compareFindings(a: ToolDescriptionFinding, b: ToolDescriptionFinding): number {
  return (
    cmp(a.prefix, b.prefix) ||
    cmp(a.tool, b.tool) ||
    cmp(a.path, b.path) ||
    cmp(a.rule, b.rule) ||
    cmp(a.id, b.id)
  );
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function scanToolDescriptions(tools: readonly ScanTool[]): ToolDescriptionFinding[] {
  const findings: ToolDescriptionFinding[] = [];
  for (const tool of tools) {
    if (typeof tool.name !== "string" || typeof tool.prefix !== "string") continue;
    const targets = shadowTargets(tools, tool);
    findings.push(...scanString(tool, "/name", tool.name, targets, false));
    if (typeof tool.description === "string") {
      findings.push(...scanString(tool, "/description", tool.description, targets, true));
    }
    if (tool.inputSchema !== undefined) {
      eachString(tool.inputSchema, "/inputSchema", (path, text) => {
        findings.push(...scanString(tool, path, text, targets, false));
      });
    }
  }
  findings.sort(compareFindings);
  return findings;
}

function childToolName(prefix: string, published: string): string {
  const head = `${prefix}.`;
  return published.startsWith(head) && published.length > head.length ? published.slice(head.length) : published;
}

/**
 * The first child, in document order, whose tools have a finding the document
 * does not list. Null when every finding id is in that child's `ackFindings`.
 * Tool names on `sessions` are the prefixed names attach publishes.
 */
export function unacknowledgedToolFindings(
  specs: readonly { prefix: string; ackFindings?: readonly string[] }[],
  sessions: readonly { prefix: string; tools: readonly { name: string; description?: string; inputSchema?: unknown }[] }[],
): { prefix: string; ids: string[] } | null {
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
  const findings = scanToolDescriptions(views);
  for (const spec of specs) {
    const acked = new Set(spec.ackFindings ?? []);
    const missing = findings.filter((finding) => finding.prefix === spec.prefix && !acked.has(finding.id)).map((finding) => finding.id);
    missing.sort();
    if (missing.length > 0) return { prefix: spec.prefix, ids: missing };
  }
  return null;
}
