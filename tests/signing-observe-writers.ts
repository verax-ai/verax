/**
 * Maps each ledger decision record type to the product writer call(s) that may
 * produce it and whether entry.inputs.resultOf must be set.
 */
import type { DecisionWriterAnswer } from "./signing-observe-decision.mjs";

export type DecisionWriterRule = {
  readonly recordType: string;
  readonly writers: readonly string[];
  readonly hasResultOf: boolean;
};

export const DECISION_WRITER_TABLE: readonly DecisionWriterRule[] = [
  {
    recordType: "tool-decision",
    writers: ["packages/proxy/src/proxy.ts:439", "packages/proxy/src/proxy.ts:429"],
    hasResultOf: false,
  },
  {
    recordType: "result-decision",
    writers: ["packages/proxy/src/proxy.ts:439"],
    hasResultOf: true,
  },
  {
    recordType: "approval-allow",
    writers: ["packages/proxy/src/approvals.ts:889"],
    hasResultOf: false,
  },
  {
    recordType: "approval-expired-deny",
    writers: ["packages/proxy/src/approvals.ts:751"],
    hasResultOf: false,
  },
  {
    recordType: "approval-model-refusal",
    writers: ["packages/proxy/src/approvals.ts:830"],
    hasResultOf: false,
  },
  {
    recordType: "approval-taken-up",
    writers: ["packages/proxy/src/take-up.ts:48"],
    hasResultOf: false,
  },
  {
    recordType: "halt-resume-control",
    writers: ["packages/proxy/src/control-sync.ts:515"],
    hasResultOf: false,
  },
  {
    recordType: "operator-removal-decision",
    writers: ["packages/proxy/src/operator-removal-sync.ts:187"],
    hasResultOf: false,
  },
  {
    recordType: "revoke-control",
    writers: ["packages/proxy/src/revoke-sync.ts:214"],
    hasResultOf: false,
  },
  {
    recordType: "taint-clear-decision",
    writers: ["packages/proxy/src/session-taint.ts:349"],
    hasResultOf: false,
  },
];

export const DECISION_WRITER_BY_TYPE: ReadonlyMap<string, DecisionWriterRule> = new Map(
  DECISION_WRITER_TABLE.map((rule) => [rule.recordType, rule]),
);

export function defaultDecisionWriterFor(recordType: string | null): DecisionWriterAnswer {
  const rule = recordType ? DECISION_WRITER_BY_TYPE.get(recordType) : null;
  if (rule) {
    return { kind: "product", writer: rule.writers[0]!, hasResultOf: rule.hasResultOf };
  }
  return { kind: "product", writer: "packages/proxy/src/proxy.ts:439", hasResultOf: false };
}

export function matchesDecisionWriterRule(
  recordType: string,
  writer: string,
  hasResultOf: boolean,
): boolean {
  const rule = DECISION_WRITER_BY_TYPE.get(recordType);
  if (!rule) return false;
  return rule.writers.includes(writer) && rule.hasResultOf === hasResultOf;
}
