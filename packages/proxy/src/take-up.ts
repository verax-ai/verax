import { lookupByRequest } from "./ledger.ts";
import type { SigningProfile } from "./signing-profile.ts";
import type { DecisionInputs, InputsLog, Ledger, TakeUpInput } from "./types.ts";

/**
 * A call an operator approved runs when its caller comes back for it. The
 * record written here says that the caller did, for which allow and which
 * hold, and it is signed before the tool starts. So an allow that says its
 * take-up is recorded (`approver.takeUp`) and has no such record never started
 * its call, however long ago it was given. One that has the record and no
 * effect row started a call whose end is not on record.
 *
 * It is a deny with no effect, as the record of a revocation is: from here on
 * the approval lets no other call through, and a verifier that predates these
 * records reads it as an ordinary deny. A tool call cannot write one: its
 * subject and its effect class are one word, the tool's name.
 */
const SUBJECT = "verax.approval";
const CONTROL_EFFECT = "verax.control";
const TAKEN_UP = "approval-taken-up";

/** True for the record that an approval was taken up. It decides about no call. */
export function isTakeUp(claims: { subject?: unknown; effectClass?: unknown; reasonCode?: unknown }): boolean {
  return claims.subject === SUBJECT && claims.effectClass === CONTROL_EFFECT && claims.reasonCode === TAKEN_UP;
}

/** Whether the chain says that this approval was taken up. */
export async function takenUp(ledger: Ledger, profile: SigningProfile, takeUp: TakeUpInput): Promise<boolean> {
  return (await lookupByRequest(ledger, TAKEN_UP, profile.digest(takeUp))) !== null;
}

export async function recordTakeUp(opts: {
  ledger: Ledger;
  inputsLog: InputsLog;
  profile: SigningProfile;
  policyHash: string;
  ref: string;
  principal: DecisionInputs["principal"];
  takeUp: TakeUpInput;
  /** The token whose session gets what the tool reads, when that is untrusted. */
  session?: string | undefined;
  timestampMs: number;
}): Promise<void> {
  const { inputsLog, policyHash, profile, ref, session, takeUp, timestampMs } = opts;
  const inputs: DecisionInputs = { principal: opts.principal, inputs: [], ...(session === undefined ? {} : { session }), takeUp };
  const inputsHash = profile.digest(inputs);
  const requestHash = profile.digest(takeUp);
  await opts.ledger.appendDecisionChained(profile, { ref, inputs, inputsHash, inputsLog }, () => ({
    decider: "verax-proxy",
    subject: SUBJECT,
    requestHash,
    policyHash,
    inputsHash,
    decision: "deny",
    reasonCode: TAKEN_UP,
    ref,
    effectHash: null,
    effectClass: CONTROL_EFFECT,
    timestampMs,
    nonce: ref,
  }));
}
