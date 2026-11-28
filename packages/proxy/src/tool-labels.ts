import type { ToolLabelName } from "./types.ts";

/**
 * Built-in tools whose results or effects cross the operator's boundary.
 * A policy `toolLabels` entry for the same name replaces this list, including
 * an empty list (the operator labelled it as neither).
 *
 * `message.read` returns the inbox: messages that arrived from outside.
 * `message.send` queues a message for delivery. `spend` authorizes a payment.
 * `memory.get`, `memory.put` and `audit.explain` stay on this machine's own
 * store and ledger, so they carry neither label.
 */
export const BUILTIN_TOOL_LABELS: Readonly<Record<string, readonly ToolLabelName[]>> = {
  "message.read": ["reads-untrusted"],
  "message.send": ["egress"],
  spend: ["egress"],
};

export type ResolvedToolLabels = {
  readsUntrusted: boolean;
  egress: boolean;
  /** False only for a downstream tool nobody labelled. Doctor lists those. */
  labelled: boolean;
};

const TOOL_NAME_RE = /^[A-Za-z][A-Za-z0-9._-]{0,96}$/;

export function parseToolLabelMap(
  raw: unknown,
  code: string,
): Readonly<Record<string, readonly ToolLabelName[]>> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new Error(code);
  const out: Record<string, ToolLabelName[]> = {};
  for (const [tool, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!TOOL_NAME_RE.test(tool)) throw new Error(`${code}:${tool}`);
    out[tool] = parseToolLabelList(value, `${code}:${tool}`);
  }
  return out;
}

export function parseToolLabelList(value: unknown, code: string): ToolLabelName[] {
  if (!Array.isArray(value)) throw new Error(code);
  const out: ToolLabelName[] = [];
  for (const item of value) {
    if (item !== "reads-untrusted" && item !== "egress") throw new Error(code);
    if (!out.includes(item)) out.push(item);
  }
  return out;
}

function flags(labels: readonly ToolLabelName[], labelled: boolean): ResolvedToolLabels {
  return {
    readsUntrusted: labels.includes("reads-untrusted"),
    egress: labels.includes("egress"),
    labelled,
  };
}

/**
 * Policy labels win, then the downstream document, then the built-in defaults.
 * A downstream tool with no entry in either place is both labels, unless the
 * policy sets `unlabelledDownstream` to `neither`. A key that is present and
 * empty is a label: the operator said neither.
 */
export function resolveToolLabels(opts: {
  tool: string;
  policyLabels?: Readonly<Record<string, readonly ToolLabelName[]>>;
  documentLabels?: Readonly<Record<string, readonly ToolLabelName[]>>;
  downstreamTools?: ReadonlySet<string>;
  unlabelledDownstream?: "both" | "neither";
}): ResolvedToolLabels {
  const policyLabels = opts.policyLabels ?? {};
  const unlabelledDownstream = opts.unlabelledDownstream ?? "both";
  if (Object.prototype.hasOwnProperty.call(policyLabels, opts.tool)) {
    return flags(policyLabels[opts.tool] ?? [], true);
  }
  if (opts.documentLabels && Object.prototype.hasOwnProperty.call(opts.documentLabels, opts.tool)) {
    return flags(opts.documentLabels[opts.tool] ?? [], true);
  }
  if (Object.prototype.hasOwnProperty.call(BUILTIN_TOOL_LABELS, opts.tool)) {
    return flags(BUILTIN_TOOL_LABELS[opts.tool] ?? [], true);
  }
  if (opts.downstreamTools?.has(opts.tool)) {
    if (unlabelledDownstream === "neither") {
      return { readsUntrusted: false, egress: false, labelled: false };
    }
    return { readsUntrusted: true, egress: true, labelled: false };
  }
  return { readsUntrusted: false, egress: false, labelled: true };
}

/**
 * Downstream tools the operator did not label, prefixed (`web.fetch`).
 * A child with no `tools` list is named by its prefix: the body cannot see
 * the child's list without attaching it, and doctor does not attach.
 */
export function unlabelledDownstreamNames(
  specs: readonly {
    prefix: string;
    tools?: readonly string[];
    labels?: Readonly<Record<string, readonly string[]>>;
  }[],
  policyLabels: Readonly<Record<string, readonly ToolLabelName[]>>,
): string[] {
  const names: string[] = [];
  for (const spec of specs) {
    if (spec.tools === undefined) {
      names.push(spec.prefix);
      continue;
    }
    for (const child of spec.tools) {
      const prefixed = `${spec.prefix}.${child}`;
      const inDoc = spec.labels !== undefined && Object.prototype.hasOwnProperty.call(spec.labels, child);
      const inPolicy = Object.prototype.hasOwnProperty.call(policyLabels, prefixed);
      if (!inDoc && !inPolicy) names.push(prefixed);
    }
  }
  return names;
}
