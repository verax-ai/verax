// The record that an approval was used is a deny on the chain, so that a
// verifier that predates it can read it. It refused nothing. One ledger with a
// used approval, one nobody used, and a real refusal goes to every reader that
// counts or replays decisions: each names the use for what it is, and none
// counts it as a refusal.
import { strict as assert } from "node:assert";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

import { approvePending, createProxy, FileLedger, loadPolicy } from "@verax-ai/proxy";

import { agentsWindow } from "../packages/body/src/agents.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { rehearsePolicy } from "../packages/body/src/policy-rehearsal.ts";
import { persistPolicySnapshot } from "../packages/body/src/policy-store.ts";
import { runReport } from "../packages/body/src/report-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";

const START = Date.UTC(2026, 2, 10, 12);
const MINUTE = 60_000;
const POLICY = {
  version: 1,
  default: "deny",
  rules: [{ id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "A write waits for the operator." }],
};

describe("the readers of a ledger with a used approval", () => {
  const dir = mkdtempSync(join(tmpdir(), "verax-used-"));
  const policy = loadPolicy(POLICY);
  let clock = START;
  let ledger: FileLedger;

  const read = async (run: typeof runVerify, ...args: string[]) => {
    const said: string[] = [];
    const code = await run([dir, ...args], (text) => said.push(text));
    return { code, text: said.join("\n") };
  };

  before(async () => {
    const signers = loadOrCreateSigners(dir);
    persistPolicySnapshot(dir, policy.hash, POLICY);
    ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    let used = 0;
    const proxy = createProxy({
      policy,
      effectSigner: signers.effectSigner,
      ledger,
      now: () => clock,
      nonce: () => `n-${(used += 1)}`,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const put = (ref: string, scopes = ["verax:memory"]) =>
      proxy.call({ name: "memory.put", arguments: { id: ref, body: "b", _ref: ref } }, { brain: "agent-1", scopes: new Set(scopes) });
    const approve = (ref: string) =>
      approvePending({
        ledger,
        now: () => clock,
        nonce: () => `allow-${ref}`,
        ref,
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
    await put("used");
    await put("left");
    await put("refused", []);
    await approve("used");
    await approve("left");
    clock += 30 * MINUTE;
    assert.equal((await put("used")).isError, false);
  });
  after(async () => {
    await ledger.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("verify says how many approvals nobody used, and has no problem", async () => {
    const { code, text } = await read(runVerify);
    assert.equal(code, 0, text);
    assert.match(text, /^approvals {5}1 approved call\(s\) not used, so their tool never started \(--json lists them\)$/m);
    const json = JSON.parse((await read(runVerify, "--json")).text);
    assert.deepEqual([json.ok, json.problems, json.approvalsUnused], [true, [], ["allow-left"]]);
  });

  it("the report counts the use apart, in every form", async () => {
    const window = ["--from", "2026-03-10", "--to", "2026-03-10"];
    const { decisions, recordCount } = JSON.parse((await read(runReport, ...window, "--json")).text);
    assert.deepEqual(decisions.total, { allow: 2, deny: 1, defer: 2 });
    assert.deepEqual([decisions.takeUps, recordCount], [1, 6]);
    assert.match((await read(runReport, ...window)).text, /^approvals used {2}1 record\(s\) that an approval was used: /m);
  });

  it("the list of agents has no refusal for it, and has when its agent was here", async () => {
    const { agents, totals } = await agentsWindow({ ledger, stateDir: dir, inventoryFile: null, fromMs: START, toMs: clock + 1 });
    const [agent, ...others] = agents;
    assert.deepEqual(others, []);
    assert.deepEqual(totals, { allowed: 2, denied: 1, deferred: 2 });
    assert.deepEqual([agent!.brain, agent!.decisions, agent!.denied, agent!.lastMs], ["agent-1", 5, 1, clock]);
  });

  it("a rehearsal of a policy leaves it out and says why", () => {
    const { skipped, changed } = rehearsePolicy(dir, policy);
    assert.deepEqual(changed, []);
    const reasons = skipped.map(({ tool, reason }) => [tool, reason]).filter(([tool]) => tool === "verax.approval");
    assert.deepEqual(reasons, [["verax.approval", "the record says that an approval was taken up, not a tool call"]]);
  });
});
