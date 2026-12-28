import {
  startAuthentication,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialDescriptorJSON,
} from "@simplewebauthn/browser";

import { SessionEnded } from "./door/session.ts";
import { atTheLimit } from "./ends-after.ts";
import type { ApproveOutcome } from "./observatory/Observatory.tsx";
import type { PanelSession } from "./panel-session.ts";

/**
 * Sign the approval the screen is showing, then post it.
 *
 * The panel always runs this ceremony. With no operator enrolled the body
 * does not require a signature, but the challenge door still answers. An
 * install in that state cannot sign in, so this control is not reached there.
 */
export async function approveWithPasskey(session: PanelSession, ref: string, requestHash: string): Promise<ApproveOutcome> {
  const asked = await answered(session, `/api/approve/challenge?ref=${encodeURIComponent(ref)}`);
  if (asked === null) return { ok: false, error: NOT_SENT };
  const { res: challengeRes, body: challengeBody } = asked;
  if (!challengeRes.ok) {
    if (challengeRes.status === 404) {
      return {
        ok: false,
        error: typeof challengeBody.error === "string" ? challengeBody.error : "unknown-ref",
      };
    }
    if (challengeRes.status === 503 && challengeBody.error === "passkey-closed") {
      return { ok: false, error: "passkey-closed" };
    }
    return { ok: false, error: `http-${challengeRes.status}` };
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
    if (cancelled(err)) return { ok: false, error: "approve-cancelled" };
    return { ok: false, error: err instanceof Error ? err.message : "unknown" };
  }
  const said = await answered(session, "/api/approve", posted({ ref, requestHash, assertion }));
  const allowRef = said !== null && typeof said.body.allowRef === "string" ? said.body.allowRef : undefined;
  if (said?.res.ok && allowRef !== undefined) return { ok: true, allowRef };
  const error = refusalOf(said);
  // Somebody approved it before this press did, and the body names that record.
  return error === "already-resolved" && allowRef !== undefined ? { ok: false, error, allowRef } : { ok: false, error };
}

/**
 * Why the body did not do what a press asked. It writes before it answers, so a failure of its own may come
 * after the record is there: only a word that is said before anything is written is a refusal.
 */
export function refusalOf(said: Awaited<ReturnType<typeof answered>>): string {
  if (said === null || typeof said.body.error !== "string") return NO_ANSWER;
  const { error } = said.body;
  return said.res.status < 500 || error === "passkey-closed" || error === "busy" ? error : NO_ANSWER;
}

/** The body did not answer before there was anything to send. */
export const NOT_SENT = "not-sent";
/** What was sent may have been recorded: nothing the body itself said came back. One that comes later is found in the ledger. */
export const NO_ANSWER = "no-answer";

export const posted = (sent: unknown): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(sent),
});

/** One call of a press and what the body says to it. Null when no answer came, or something else answered. */
export async function answered(
  session: PanelSession,
  path: string,
  init?: RequestInit,
): Promise<{ res: Response; body: Record<string, unknown> } | null> {
  try {
    const res = await session.fetch(path, { ...init, signal: atTheLimit() }, "use");
    const body: unknown = await res.json();
    return typeof body === "object" && body !== null ? { res, body: body as Record<string, unknown> } : null;
  } catch (err) {
    // The page of that session is gone, and with it whoever would be told.
    if (err instanceof SessionEnded) throw err;
    return null;
  }
}

export function descriptors(value: unknown): PublicKeyCredentialDescriptorJSON[] | null {
  if (!Array.isArray(value)) return null;
  const out: PublicKeyCredentialDescriptorJSON[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const row = item as { id?: unknown; type?: unknown };
    if (typeof row.id !== "string" || row.id === "" || row.type !== "public-key") return null;
    out.push({ id: row.id, type: "public-key" });
  }
  return out;
}

function errorName(err: unknown): string {
  if (typeof err !== "object" || err === null || !("name" in err)) return "";
  return typeof err.name === "string" ? err.name : "";
}

/** The browser names a dismissed prompt `NotAllowedError` or `AbortError`. */
export function cancelled(err: unknown): boolean {
  const name = errorName(err);
  if (name === "NotAllowedError" || name === "AbortError") return true;
  if (typeof err === "object" && err !== null && "cause" in err) {
    const causeName = errorName(err.cause);
    return causeName === "NotAllowedError" || causeName === "AbortError";
  }
  return false;
}
