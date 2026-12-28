import {
  startAuthentication,
  startRegistration,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/browser";

import { cancelled } from "../approve-ceremony.ts";

/** Why nothing came of it, as a key of the copy table, with the body's own word where it has one. */
export type Refusal = { why: string; detail?: string };

/** What the body says before anybody has signed in. */
export type Asked = "signin" | "setup" | "none-left" | "silent";

type Answer = { status: number; body: Record<string, unknown> };

/** Null when no answer came. */
async function post(path: string, sent?: unknown): Promise<Answer | null> {
  try {
    const res = await fetch(path, {
      method: "POST",
      ...(sent === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(sent) }),
    });
    const body: unknown = await res.json().catch(() => null);
    return { status: res.status, body: body && typeof body === "object" ? (body as Record<string, unknown>) : {} };
  } catch {
    return null;
  }
}

function refused(answer: Answer | null): Refusal {
  if (answer === null) return { why: "door.silent" };
  const said = typeof answer.body.error === "string" ? answer.body.error : `http-${answer.status}`;
  if (said === "pairing-refused") return { why: "door.refused.code" };
  if (said === "signin-refused") return { why: "door.refused.signin" };
  if (said === "cloned-authenticator") return { why: "door.refused.cloned" };
  if (said === "busy") return { why: "door.refused.busy" };
  if (answer.body.reason === "already-enrolled") return { why: "door.refused.already" };
  if (answer.body.reason === "challenge") return { why: "door.refused.late" };
  return { why: "door.refused.other", detail: typeof answer.body.reason === "string" ? answer.body.reason : said };
}

function stopped(err: unknown): Refusal {
  if (cancelled(err)) return { why: "door.cancelled" };
  // The device already holds a passkey for this panel and will not make a second.
  const cause = err instanceof Error && err.cause instanceof Error ? err.cause.name : "";
  if ((err instanceof Error && err.name === "InvalidStateError") || cause === "InvalidStateError") return { why: "door.refused.already" };
  return { why: "door.refused.other", detail: err instanceof Error ? err.message : "unknown" };
}

function screenFor(answer: Answer | null): Asked {
  if (answer === null) return "silent";
  if (answer.status === 403 && answer.body.error === "no-operator") return "setup";
  if (answer.status !== 200 || !Array.isArray(answer.body.allowCredentials)) return "silent";
  return answer.body.allowCredentials.length > 0 ? "signin" : "none-left";
}

/** Which screen to open. The challenge that comes with the answer is for nobody; signing in asks for its own. */
export async function askDoor(): Promise<Asked> {
  return screenFor(await post("/api/signin/options"));
}

/** The token, the screen the body now asks for instead, or why not. */
export async function signInWithPasskey(): Promise<{ token: string } | { ask: Asked } | Refusal> {
  const options = await post("/api/signin/options");
  const screen = screenFor(options);
  if (screen === "setup" || screen === "none-left") return { ask: screen };
  if (screen === "silent") return refused(options);
  let assertion: AuthenticationResponseJSON;
  try {
    assertion = await startAuthentication({ optionsJSON: options!.body as unknown as PublicKeyCredentialRequestOptionsJSON });
  } catch (err) {
    return stopped(err);
  }
  const answer = await post("/api/signin", { assertion });
  if (answer?.status === 200 && typeof answer.body.token === "string" && answer.body.token !== "") return { token: answer.body.token };
  return refused(answer);
}

/** Null once the passkey is enrolled. */
export async function enrollPasskey(typed: string): Promise<Refusal | null> {
  const code = typed.replace(/[\s-]/g, "");
  if (!/^[0-9]{8}$/.test(code)) return { why: "door.refused.format" };
  const options = await post("/api/enroll/options", { code });
  if (options?.status !== 200) return refused(options);
  let response: RegistrationResponseJSON;
  try {
    response = await startRegistration({ optionsJSON: options.body as unknown as PublicKeyCredentialCreationOptionsJSON });
  } catch (err) {
    return stopped(err);
  }
  const answer = await post("/api/enroll", { code, response });
  return answer?.status === 200 && answer.body.enrolled === true ? null : refused(answer);
}
