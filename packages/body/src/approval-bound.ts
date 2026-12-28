/**
 * The approvals row on disk is not signed. The terminal, the operator door and
 * the ledger API show it, while a running body approves its own copy. Each of
 * them holds the row to what the signed defer names, here, so a row edited on
 * disk is never what an operator is asked to approve.
 */
import { signedHoldsFromDir, type ApprovalRow } from "@verax-ai/proxy";
import { readPolicySnapshots } from "./policy-store.ts";

/** Reads the decision and inputs files once each; the returned check is per row. */
export async function boundOnDisk(stateDir: string): Promise<(row: ApprovalRow) => boolean> {
  const signedHold = await signedHoldsFromDir(stateDir);
  return (row) => signedHold(row) !== null;
}

export type HeldOnDisk = { ruleText: string | null; principalBound: boolean };

/**
 * The same check for a screen, with the words of the rule that held the call.
 * They are read from the policy the signed defer names, by the tool, for which
 * a policy has one rule at most; the row's own copy is held to nothing. Null
 * when that policy is not on disk.
 */
export async function heldOnDisk(stateDir: string): Promise<(row: ApprovalRow) => HeldOnDisk | null> {
  const signedHold = await signedHoldsFromDir(stateDir);
  const rulesOf = new Map<string, HeldRule[]>();
  return (row) => {
    const signed = signedHold(row);
    if (signed === null) return null;
    const { policyHash, principalBound } = signed;
    if (policyHash === null) return { ruleText: null, principalBound };
    let rules = rulesOf.get(policyHash);
    if (rules === undefined) {
      const document = readPolicySnapshots(stateDir, [policyHash])[policyHash] as { rules?: HeldRule[] } | undefined;
      rules = document?.rules ?? [];
      rulesOf.set(policyHash, rules);
    }
    return { ruleText: rules.find((rule) => rule.tool === row.subject)?.text ?? null, principalBound };
  };
}

type HeldRule = { tool: string; text: string };
