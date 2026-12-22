/**
 * Child for the separate observation run. The parent points both observation
 * variables at a temporary directory, so these product signatures never reach
 * the unit run's final check.
 */
import { MemoryLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "../packages/proxy/tests/helpers.ts";

type Case = {
  name: string;
  decision: "allow" | "deny" | "defer";
  reasonCode: string;
};

const raw = process.env.VERAX_PROXY_POLICY_CASES;
if (!raw) {
  console.error("VERAX_PROXY_POLICY_CASES is required");
  process.exit(1);
}
const cases = JSON.parse(raw) as Case[];
const base = loadPolicy({ version: 1, default: "deny", rules: [] });
const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
const proxy = createProxy({
  policy: {
    ...base,
    evaluate() {
      const next = cases.shift();
      if (!next) throw new Error("policy-case-exhausted");
      return { decision: next.decision, reasonCode: next.reasonCode, rule: null };
    },
  },
  effectSigner: EFFECT_SIGNER,
  ledger,
  now: tickingNow(),
  nonce: queuedNonce(cases.map((_, index) => `policy-${index + 1}`)),
  inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
});
const principal = { brain: "brain-1", scopes: new Set<string>() };
const names = (JSON.parse(raw) as Case[]).map((item) => item.name);
for (const name of names) {
  await proxy.call({ name, arguments: {} }, principal);
}
