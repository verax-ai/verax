import {
  explain,
  spokenReason,
  tenantKey,
  type ExplainOpts,
  type Ledger,
  type Principal,
  type ToolCall,
  type ToolResult,
} from "@verax-ai/proxy";
import { inputsOwner } from "../inputs-read.ts";

export async function auditExplain(
  call: ToolCall,
  ledger: Ledger,
  opts?: ExplainOpts,
  caller?: { principal: Principal; stateDir: string },
): Promise<ToolResult> {
  const ref = call.arguments.ref;
  if (typeof ref !== "string" || ref === "") {
    return {
      content: [{ type: "text", text: JSON.stringify({ error: "ref-required" }) }],
      isError: true,
    };
  }
  if (caller) {
    // A left-out inputs line may be the row that names another owner: the
    // read is refused as a mismatch is, never let through.
    const { owner, unreadLines } = await inputsOwner(caller.stateDir, ref);
    if (unreadLines > 0 || (owner !== null && tenantKey(owner) !== tenantKey(caller.principal))) {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: spokenReason("tenant-mismatch") }) }],
        isError: true,
      };
    }
  }
  let result;
  try {
    result = await explain(ledger, ref, opts);
  } catch (err) {
    if (
      err instanceof Error &&
      (err.message.startsWith("checkpoint-line-repeated-member:") ||
        err.message.startsWith("ledger-line-repeated-member:") ||
        err.message.startsWith("inputs-line-repeated-member:"))
    ) {
      // The answer is this error. The proxy signs it as the ordinary effect.
      // Findings are not built.
      return {
        content: [{ type: "text", text: JSON.stringify({ error: err.message }) }],
        isError: true,
      };
    }
    if (err instanceof Error && err.message.startsWith("explain-unknown-ref:")) {
      // Spoken the same as a tenant-mismatch refuse so the two calls look alike.
      // The operator HTTP contest path still names unknown-ref.
      return {
        content: [{ type: "text", text: JSON.stringify({ error: spokenReason("tenant-mismatch") }) }],
        isError: true,
      };
    }
    throw err;
  }
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify({
          record: result.record.claims,
          ...(result.model ? { model: result.model } : {}),
          ...(result.modelUnverified ? { modelUnverified: true } : {}),
          effect: result.effect,
          finding: result.finding,
          witnessClass: result.witnessClass,
          guarantee: result.guarantee,
          warnings: result.warnings,
          trustRoot: result.trustRoot,
          pair: result.pair
            ? {
                defer: result.pair.defer?.claims ?? null,
                resolution: result.pair.resolution?.claims ?? null,
              }
            : undefined,
        }),
      },
    ],
    isError: false,
  };
}
