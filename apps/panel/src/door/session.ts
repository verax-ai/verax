import { WebAuthnAbortService } from "@simplewebauthn/browser";

import type { PanelSession } from "../panel-session.ts";

export type EndReason = "expired" | "signed-out" | "no-operator";

/** What a call made with a session that is over comes to. Nothing was sent, or nothing is said about the answer. */
export class SessionEnded extends Error {
  constructor() {
    super("session-ended");
    this.name = "SessionEnded";
  }
}

/** On this browser's clock: when the session ends unused, and when it ends whatever is done. */
export type Limits = { idleAtMs: number; endsAtMs: number };

export type DoorSession = PanelSession & {
  limits(): Limits;
  subscribe(changed: () => void): () => void;
  /** The "stay signed in" button. */
  keep(): Promise<void>;
  signOut(): void;
};

/** What a person at the page does. A script's own events are not somebody. */
const TOUCHES = ["pointerdown", "keydown", "wheel", "touchmove"] as const;
const LISTEN = { capture: true, passive: true } as const;
const NO_BODY = new Set([204, 205, 304]);
/** A Date header leaves out up to a second, and the end is looked for once a second: the page is over no later than the body. */
const EARLY_MS = 2_000;

function word(body: ArrayBuffer): string | null {
  try {
    const said = JSON.parse(new TextDecoder().decode(body)) as { error?: unknown } | null;
    return typeof said?.error === "string" ? said.error : null;
  } catch {
    return null;
  }
}

/**
 * One sign-in, from the token to its end.
 *
 * The token lives in this closure and nowhere else. A call belongs to the
 * session it was started with: an approval that waited for a finger while the
 * operator signed out and in again finds its own session over, and sends
 * nothing with the new one.
 */
export async function openDoorSession(token: string, onEnd: (reason: EndReason) => void): Promise<DoorSession> {
  const stop = new AbortController();
  const watchers = new Set<() => void>();
  let over = false;
  let ready = false;
  let touched = false;
  let scopes: ReadonlySet<string> = new Set();
  let limits: Limits = { idleAtMs: Infinity, endsAtMs: Infinity };
  let timer: ReturnType<typeof setInterval> | undefined;

  const touch = (event: Event) => {
    if (event.isTrusted && document.visibilityState === "visible") touched = true;
  };
  // Also asked when the page comes back: a laptop that slept past the end
  // must not show the records again until the next tick.
  const check = () => {
    if (Date.now() >= Math.min(limits.idleAtMs, limits.endsAtMs)) end("expired");
  };

  const end = (reason: EndReason) => {
    if (over) return;
    over = true;
    stop.abort();
    WebAuthnAbortService.cancelCeremony();
    clearInterval(timer);
    document.removeEventListener("visibilitychange", check);
    window.removeEventListener("pageshow", check);
    for (const type of TOUCHES) window.removeEventListener(type, touch, LISTEN);
    watchers.clear();
    // Before it opened there is nobody to tell but the caller, who gets the refusal.
    if (ready) onEnd(reason);
  };

  const call = async (path: string, init?: RequestInit, use?: "use"): Promise<Response> => {
    check();
    if (over) throw new SessionEnded();
    const headers = new Headers(init?.headers);
    headers.set("authorization", `Bearer ${token}`);
    if (use !== "use") headers.set("x-verax-poll", "1");
    let res: Response;
    let body: ArrayBuffer;
    try {
      // The end of the session ends every call, one the caller can end too.
      const signal = init?.signal ? AbortSignal.any([init.signal, stop.signal]) : stop.signal;
      res = await fetch(path, { ...init, headers, signal });
      body = await res.arrayBuffer();
    } catch (err) {
      if (over) throw new SessionEnded();
      throw err;
    }
    if (res.status === 401) end("expired");
    else if (res.status === 403 && word(body) === "no-operator") end("no-operator");
    check();
    if (over) throw new SessionEnded();
    // The body moved the end of the session when this answer went out, and the answer does not say where to.
    if (res.ok && use === "use") void sync();
    return new Response(NO_BODY.has(res.status) ? null : body, { status: res.status, statusText: res.statusText, headers: res.headers });
  };

  const read = async (): Promise<void> => {
    const askedAtMs = Date.now();
    const res = await call("/api/session");
    if (!res.ok) throw new Error(`http-${res.status}`);
    const said = (await res.json()) as { expiresAtMs?: unknown; endsAtMs?: unknown; scopes?: unknown };
    if (typeof said.expiresAtMs !== "number" || typeof said.endsAtMs !== "number" || !Array.isArray(said.scopes)) {
      throw new Error("bad-session");
    }
    // The body's clock and this one can differ, as with a body in a container: what is taken over is the time left.
    // It is counted from the question, so an answer that was long on its way does not put the end off.
    const theirs = Date.parse(res.headers.get("date") ?? "");
    const ahead = (Number.isNaN(theirs) ? 0 : askedAtMs - theirs) - EARLY_MS;
    limits = { idleAtMs: said.expiresAtMs + ahead, endsAtMs: said.endsAtMs + ahead };
    check();
    if (over) throw new SessionEnded();
    scopes = new Set(said.scopes.filter((row): row is string => typeof row === "string"));
    for (const changed of watchers) changed();
  };

  // One question at a time, and one more for whatever was used meanwhile: an
  // older answer cannot come in after a newer one.
  let asking = false;
  let again = false;
  const sync = async (): Promise<void> => {
    if (asking) {
      again = true;
      return;
    }
    asking = true;
    do {
      again = false;
      try {
        await read();
      } catch {
        // The end already known stands, and the next use asks again.
      }
    } while (again);
    asking = false;
  };

  await read();
  ready = true;
  timer = setInterval(check, 1_000);
  document.addEventListener("visibilitychange", check);
  window.addEventListener("pageshow", check);
  for (const type of TOUCHES) window.addEventListener(type, touch, LISTEN);

  return {
    begin: async () => "ok",
    issue: () => null,
    fetch: call,
    scopes: () => scopes,
    attended: () => {
      const was = touched;
      touched = false;
      return was;
    },
    signIn: () => end("expired"),
    healthPath: "/api/health",
    ownListener: true,
    reconcilePath: null,
    sampleHref: "?demo=1",
    limits: () => limits,
    subscribe: (changed) => {
      watchers.add(changed);
      return () => watchers.delete(changed);
    },
    keep: async () => {
      const res = await call("/api/halt", undefined, "use");
      if (!res.ok) throw new Error(`http-${res.status}`);
    },
    signOut: () => {
      if (over) return;
      // The screen first. The body is told on the side, and a body that does not answer keeps nothing on screen.
      end("signed-out");
      void fetch("/api/signout", {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
        keepalive: true,
      }).catch(() => undefined);
    },
  };
}

/** The sample's tab. It has no session, and nothing it does goes out. */
export const sampleSession: PanelSession = {
  begin: async () => "demo",
  issue: () => null,
  fetch: () => Promise.reject(new SessionEnded()),
  scopes: () => new Set(["verax:approve"]),
  attended: () => false,
  signIn: () => undefined,
  healthPath: "/api/health",
  ownListener: true,
  reconcilePath: null,
  sampleHref: null,
};
