import { startAuthentication, type AuthenticationResponseJSON } from "@simplewebauthn/browser";

import { answered, cancelled, descriptors, NOT_SENT, posted, refusalOf } from "./approve-ceremony.ts";
import type { PanelSession } from "./panel-session.ts";
import type { HaltState, SwitchOutcome } from "./StopSwitch.tsx";

/**
 * Sign the resume, then post it. A resume lets every held call through again,
 * so the body asks for the operator's passkey once one is enrolled. The
 * challenge names the newest halt-history line, so a signature made here fits
 * this resume and no later one.
 *
 * Stopping does not come through here: a halt is one press and never waits
 * for a passkey.
 */
export async function resumeWithPasskey(session: PanelSession): Promise<SwitchOutcome> {
  const asked = await answered(session, "/api/resume/challenge");
  if (asked === null) return { ok: false, error: NOT_SENT };
  const { res: challengeRes, body: challengeBody } = asked;
  if (!challengeRes.ok) {
    if (challengeRes.status === 503 && challengeBody.error === "passkey-closed") {
      return { ok: false, error: "passkey-closed" };
    }
    return { ok: false, error: typeof challengeBody.error === "string" ? challengeBody.error : `http-${challengeRes.status}` };
  }
  const allowCredentials = descriptors(challengeBody.allowCredentials);
  if (
    typeof challengeBody.challenge !== "string" ||
    challengeBody.challenge === "" ||
    typeof challengeBody.rpId !== "string" ||
    challengeBody.rpId === "" ||
    !allowCredentials
  ) {
    return { ok: false, error: `http-${challengeRes.status}` };
  }
  let assertion: AuthenticationResponseJSON;
  try {
    assertion = await startAuthentication({
      optionsJSON: {
        challenge: challengeBody.challenge,
        rpId: challengeBody.rpId,
        allowCredentials,
        userVerification: "required",
        timeout: 60_000,
      },
    });
  } catch (err) {
    if (cancelled(err)) return { ok: false, error: "resume-cancelled" };
    return { ok: false, error: err instanceof Error ? err.message : "unknown" };
  }
  return switchSaid(await answered(session, "/api/resume", posted({ assertion })));
}

/** What a press of the stop or resume button came to. */
export function switchSaid(said: Awaited<ReturnType<typeof answered>>): SwitchOutcome {
  if (said?.res.ok && typeof said.body.halted === "boolean") return { ok: true, state: said.body as HaltState };
  return { ok: false, error: refusalOf(said) };
}
