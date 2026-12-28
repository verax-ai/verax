import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const webauthn = vi.hoisted(() => ({ startAuthentication: vi.fn(), cancelCeremony: vi.fn() }));
vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication: webauthn.startAuthentication,
  WebAuthnAbortService: { cancelCeremony: webauthn.cancelCeremony },
}));

import { approveWithPasskey } from "../src/approve-ceremony.ts";
import { resumeWithPasskey } from "../src/resume-ceremony.ts";
import { openDoorSession, SessionEnded, type EndReason } from "../src/door/session.ts";

const MINUTE = 60_000;
const START = Date.UTC(2026, 0, 5, 9, 0, 0);
const IDLE = 15 * MINUTE;
const DAY = 8 * 60 * MINUTE;
/** How long before the body's own end the page is over, at most, when the answer took no time. */
const EARLY = 2_000;

type Seen = { path: string; token: string | null; poll: string | null; method: string; keepalive?: boolean };

/**
 * The body's side of a session, by the rule its own tests hold it to: an
 * answered request moves the idle end, except one that says it is a poll, and
 * except the question how long is left.
 */
function body(opts: { aheadMs?: number; queuedMs?: number; slowMs?: number } = {}) {
  const seen: Seen[] = [];
  const live = new Map<string, { idle: number; ends: number }>();
  const hold = new Map<string, Promise<void>>();
  const say = new Map<string, () => Response>();
  const now = () => Date.now() + (opts.aheadMs ?? 0);
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    const token = headers.get("authorization")?.replace("Bearer ", "") ?? null;
    const path = input.split("?")[0]!;
    seen.push({ path, token, poll: headers.get("x-verax-poll"), method: init.method ?? "GET", keepalive: init.keepalive });
    const gate = hold.get(`${token} ${path}`) ?? hold.get(path);
    if (gate) {
      await Promise.race([
        gate,
        new Promise((_, no) => init.signal?.addEventListener("abort", () => no(new DOMException("aborted", "AbortError")))),
      ]);
    }
    const answer = (status: number, said: unknown) =>
      new Response(JSON.stringify(said), { status, headers: { date: new Date(now()).toUTCString() } });
    const own = say.get(path);
    if (own) return own();
    const held = token === null ? undefined : live.get(token);
    if (!held || now() >= Math.min(held.idle, held.ends)) return answer(401, { error: "unauthorized" });
    if (path === "/api/session") {
      if (opts.queuedMs) await new Promise((done) => setTimeout(done, opts.queuedMs));
      const said = answer(200, { sub: "operator", expiresAtMs: held.idle, endsAtMs: held.ends, scopes: ["verax:audit", "verax:approve"] });
      if (opts.slowMs) await new Promise((done) => setTimeout(done, opts.slowMs));
      return said;
    }
    if (headers.get("x-verax-poll") !== "1") held.idle = now() + IDLE;
    if (path === "/api/approve/challenge" || path === "/api/resume/challenge") return answer(200, { challenge: "c", rpId: "localhost", allowCredentials: [{ id: "k", type: "public-key" }] });
    return answer(200, { ok: true });
  });
  return {
    seen,
    hold,
    say,
    signIn: (token: string) => live.set(token, { idle: now() + IDLE, ends: now() + DAY }),
    count: (path: string) => seen.filter((row) => row.path === path).length,
  };
}

async function open(token: string) {
  const ends: EndReason[] = [];
  const session = await openDoorSession(token, (reason) => ends.push(reason));
  return { session, ends };
}

/** jsdom marks no event as a person's, so the listener is handed one that is. */
let handlers: Map<string, (event: unknown) => void>;
const person = (type: string) => handlers.get(type)!({ isTrusted: true });
let visibility: string;

beforeEach(() => {
  vi.useFakeTimers({ now: START });
  handlers = new Map();
  visibility = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility as DocumentVisibilityState);
  const add = window.addEventListener.bind(window);
  vi.spyOn(window, "addEventListener").mockImplementation((type: string, fn: unknown, how?: unknown) => {
    handlers.set(type, fn as (event: unknown) => void);
    add(type, fn as EventListener, how as AddEventListenerOptions);
  });
  webauthn.startAuthentication.mockReset();
  webauthn.cancelCeremony.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("a session of the packaged page", () => {
  it("says of every call that it is a poll, unless a person did it", async () => {
    const at = body();
    at.signIn("a");
    const { session } = await open("a");
    at.seen.length = 0;
    await session.fetch("/api/ledger?from=0");
    await session.fetch("/api/contest/x", { method: "POST" }, "use");
    expect(at.seen.slice(0, 2)).toEqual([
      { path: "/api/ledger", token: "a", poll: "1", method: "GET", keepalive: undefined },
      { path: "/api/contest/x", token: "a", poll: null, method: "POST", keepalive: undefined },
    ]);
    expect([...session.scopes()]).toEqual(["verax:audit", "verax:approve"]);
  });

  it("ends after 15 minutes that nobody used, however often the page polled", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    for (let s = 0; s < 14 * 60 + 55; s += 5) {
      await vi.advanceTimersByTimeAsync(5_000);
      await session.fetch("/api/ledger", undefined, session.attended() ? "use" : undefined);
    }
    expect(ends).toEqual([]);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(ends).toEqual(["expired"]);
  });

  it("stays open for somebody who only reads, and ends 15 minutes after they stopped", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    person("wheel");
    expect(session.attended()).toBe(true);
    expect(session.attended()).toBe(false);
    await session.fetch("/api/ledger", undefined, "use");
    await vi.advanceTimersByTimeAsync(15 * MINUTE - EARLY - 1_000);
    expect(ends).toEqual([]);
    await vi.advanceTimersByTimeAsync(1_000);
    expect([ends, Date.now() - START]).toEqual([["expired"], 25 * MINUTE - EARLY]);
  });

  it("ends eight hours after the sign-in, however much it is used", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    for (let m = 0; m < 8 * 60 - 10; m += 10) {
      await vi.advanceTimersByTimeAsync(10 * MINUTE);
      await session.fetch("/api/ledger", undefined, "use");
    }
    await vi.advanceTimersByTimeAsync(10 * MINUTE - EARLY - 1_000);
    expect(ends).toEqual([]);
    expect(session.limits().idleAtMs).toBeGreaterThan(START + DAY);
    await vi.advanceTimersByTimeAsync(1_000);
    expect([ends, Date.now() - START]).toEqual([["expired"], DAY - EARLY]);
  });

  it("counts every call of an approval and of a resume as use", async () => {
    const at = body();
    at.signIn("a");
    const { session } = await open("a");
    webauthn.startAuthentication.mockResolvedValue({ id: "k" });
    at.seen.length = 0;
    await approveWithPasskey(session, "ref", "hash").catch(() => undefined);
    await resumeWithPasskey(session).catch(() => undefined);
    expect(at.seen.filter((row) => row.path !== "/api/session").map((row) => [row.path, row.poll])).toEqual([
      ["/api/approve/challenge", null],
      ["/api/approve", null],
      ["/api/resume/challenge", null],
      ["/api/resume", null],
    ]);
  });

  it("does not take a script's events, or a hidden page's, for somebody", async () => {
    body().signIn("a");
    const { session } = await open("a");
    for (const type of ["pointerdown", "keydown", "wheel", "touchmove"]) {
      window.dispatchEvent(new Event(type));
      expect(session.attended(), type).toBe(false);
      visibility = "hidden";
      person(type);
      expect(session.attended(), type).toBe(false);
      visibility = "visible";
      person(type);
      expect(session.attended(), type).toBe(true);
    }
  });

  it("asks how long is left once at a time, and once more for what was used meanwhile", async () => {
    const at = body();
    at.signIn("a");
    const { session } = await open("a");
    let release = () => undefined as void;
    at.hold.set("/api/session", new Promise((done) => (release = () => done())));
    const before = at.count("/api/session");
    for (let n = 0; n < 5; n += 1) await session.fetch("/api/halt", undefined, "use");
    expect(at.count("/api/session") - before).toBe(1);
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(at.count("/api/session") - before).toBe(2);
    expect(session.limits().idleAtMs).toBe(START + IDLE - EARLY);
  });

  it("asks once more for what was used meanwhile, also when the question on its way fails", async () => {
    const at = body();
    at.signIn("a");
    const { session } = await open("a");
    let refuse = () => undefined as void;
    at.hold.set("/api/session", new Promise((done) => (refuse = () => done())));
    await session.fetch("/api/halt", undefined, "use");
    await vi.advanceTimersByTimeAsync(5 * MINUTE);
    await session.fetch("/api/halt", undefined, "use");
    let failed = 0;
    at.say.set("/api/session", () => {
      failed += 1;
      at.say.clear();
      return new Response("{}", { status: 500 });
    });
    refuse();
    await vi.advanceTimersByTimeAsync(0);
    expect([failed, session.limits().idleAtMs]).toEqual([1, START + 20 * MINUTE - EARLY]);
  });

  it("keeps the end it knows when the answer about it does not come, and does not move it by itself", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    at.say.set("/api/halt", () => {
      throw new TypeError("network");
    });
    await expect(session.keep()).rejects.toThrow("network");
    expect([session.limits().idleAtMs, ends]).toEqual([START + IDLE - EARLY, []]);
    at.say.set("/api/halt", () => new Response("{}", { status: 500 }));
    await expect(session.keep()).rejects.toThrow("http-500");
    at.say.clear();
    const told = vi.fn();
    session.subscribe(told);
    await session.keep();
    await vi.advanceTimersByTimeAsync(0);
    expect([session.limits().idleAtMs, told.mock.calls.length]).toEqual([START + 25 * MINUTE - EARLY, 1]);
  });

  it.each([-20 * MINUTE, 20 * MINUTE])("counts the time left and not the body's clock, which is %i ms off", async (aheadMs) => {
    body({ aheadMs }).signIn("a");
    const { session, ends } = await open("a");
    expect(session.limits()).toEqual({ idleAtMs: START + IDLE - EARLY, endsAtMs: START + DAY - EARLY });
    await vi.advanceTimersByTimeAsync(IDLE - EARLY - 1_000);
    expect(ends).toEqual([]);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(ends).toEqual(["expired"]);
  });

  // The Date header names a second and not its part, and the question and the answer about the end take their time.
  it.each([
    [0, 0, 0],
    [999, 0, 0],
    [500, 0, 400],
    [1, 0, 90_000],
    [999, 0, 90_000],
    [500, 300, 0],
    [999, 90_000, 90_000],
  ])("is over no later than the body, signed in %i ms into a second, with the question %i ms on its way and the answer %i ms", async (part, queuedMs, slowMs) => {
    vi.setSystemTime(START + part);
    const at = body({ queuedMs, slowMs, aheadMs: 7 * MINUTE });
    at.signIn("a");
    const bodyEnds = START + part + IDLE;
    let endedAt = 0;
    const opening = openDoorSession("a", () => (endedAt = Date.now()));
    await vi.advanceTimersByTimeAsync(queuedMs + slowMs);
    await opening;
    await vi.advanceTimersByTimeAsync(IDLE);
    expect(endedAt).toBeLessThanOrEqual(bodyEnds);
    // A question that was long on its way counts as time gone by. An answer does not.
    expect(endedAt).toBeGreaterThanOrEqual(bodyEnds - EARLY - queuedMs);
  });

  it("does not open on an answer that was longer on its way than the session had left", async () => {
    body({ slowMs: IDLE }).signIn("a");
    const ends: EndReason[] = [];
    const opening = openDoorSession("a", (reason) => ends.push(reason)).catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(IDLE);
    expect(await opening).toBeInstanceOf(SessionEnded);
    expect([ends, vi.getTimerCount()]).toEqual([[], 0]);
  });

  it("sends nothing and shows no answer once its end has passed, before the clock has been looked at", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    const sent = at.seen.length;
    vi.setSystemTime(START + IDLE);
    await expect(session.fetch("/api/ledger")).rejects.toBeInstanceOf(SessionEnded);
    expect([at.seen.length, ends]).toEqual([sent, ["expired"]]);

    vi.setSystemTime(START);
    at.signIn("b");
    const b = await open("b");
    let release = () => undefined as void;
    at.hold.set("/api/ledger", new Promise((done) => (release = () => done())));
    at.say.set("/api/ledger", () => new Response("{}"));
    const waiting = b.session.fetch("/api/ledger").catch((err: unknown) => err);
    vi.setSystemTime(START + IDLE);
    release();
    expect(await waiting).toBeInstanceOf(SessionEnded);
    expect(b.ends).toEqual(["expired"]);
  });

  it.each(["visibilitychange", "pageshow"])("is over at %s when the machine slept past its end", async (type) => {
    body().signIn("a");
    const { ends } = await open("a");
    vi.setSystemTime(START + IDLE);
    expect(ends).toEqual([]);
    (type === "pageshow" ? window : document).dispatchEvent(new Event(type));
    expect(ends).toEqual(["expired"]);
  });

  it("ends when the body says it is over, and for no other refusal", async () => {
    const at = body();
    for (const [status, error, want] of [
      [401, "unauthorized", ["expired"]],
      [403, "no-operator", ["no-operator"]],
      [403, "scope-missing", []],
      [403, "signature-refused", []],
      [500, "fault", []],
      [503, "busy", []],
    ] as const) {
      at.signIn(error);
      const { session, ends } = await open(error);
      at.say.set("/api/agents", () => new Response(JSON.stringify({ error }), { status }));
      const out = await session.fetch("/api/agents").then(
        async (res) => (await res.json()) as unknown,
        (err: unknown) => err,
      );
      expect(ends, error).toEqual(want);
      if (want.length > 0) expect(out).toBeInstanceOf(SessionEnded);
      else expect(out).toEqual({ error });
    }
  });

  it("does not open on a token the body does not take, and tells only the caller", async () => {
    body();
    const ends: EndReason[] = [];
    await expect(openDoorSession("nobody's", (reason) => ends.push(reason))).rejects.toThrow(SessionEnded);
    expect(ends).toEqual([]);
    expect(handlers.size).toBe(0);
  });

  it("is over on this page at once, also when the body never answers the sign-out", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    at.hold.set("/api/signout", new Promise(() => undefined));
    at.hold.set("/api/ledger", new Promise(() => undefined));
    const waiting = session.fetch("/api/ledger");
    session.signOut();
    expect(ends).toEqual(["signed-out"]);
    expect(webauthn.cancelCeremony).toHaveBeenCalledTimes(1);
    await expect(waiting).rejects.toBeInstanceOf(SessionEnded);
    expect(at.seen.at(-1)).toEqual({ path: "/api/signout", token: "a", poll: null, method: "POST", keepalive: true });
    const sent = at.seen.length;
    await expect(session.fetch("/api/ledger")).rejects.toBeInstanceOf(SessionEnded);
    session.signOut();
    await vi.advanceTimersByTimeAsync(DAY);
    expect([at.seen.length, ends]).toEqual([sent, ["signed-out"]]);
  });

  it("ends a call its caller can end, for the caller and at the end of the session", async () => {
    const at = body();
    at.signIn("a");
    const { session, ends } = await open("a");
    at.hold.set("/api/report", new Promise(() => undefined));
    const mine = new AbortController();
    const first = session.fetch("/api/report", { signal: mine.signal }, "use").catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(0);
    mine.abort();
    expect(await first).toMatchObject({ name: "AbortError" });
    expect(ends).toEqual([]);
    const second = session.fetch("/api/report", { signal: new AbortController().signal }, "use").catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(0);
    session.signOut();
    expect(await second).toBeInstanceOf(SessionEnded);
  });

  it.each([
    ["approval", "/api/approve", (s: Parameters<typeof resumeWithPasskey>[0]) => approveWithPasskey(s, "ref", "hash")],
    ["resume", "/api/resume", (s: Parameters<typeof resumeWithPasskey>[0]) => resumeWithPasskey(s)],
  ] as const)("an %s begun in one session is never sent with the next one's token", async (_name, path, ceremony) => {
    const at = body();
    at.signIn("a");
    at.signIn("b");
    const a = await open("a");
    let finger = (_: unknown) => undefined as void;
    webauthn.startAuthentication.mockReturnValue(new Promise((done) => (finger = (v) => done(v))));
    const begun = ceremony(a.session).catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(0);
    expect(webauthn.startAuthentication).toHaveBeenCalledTimes(1);
    a.session.signOut();
    const b = await open("b");
    // A browser that does not take the cancel still hands over what the finger made.
    finger({ id: "k" });
    expect(await begun).toBeInstanceOf(SessionEnded);
    expect(at.seen.filter((row) => row.path === path)).toEqual([]);
    expect(b.ends).toEqual([]);
  });

  it.each([200, 401, 403])("a late %i for an old session says nothing about the new one", async (status) => {
    const at = body();
    at.signIn("a");
    at.signIn("b");
    const a = await open("a");
    // This one ignores the abort, as an answer already on its way does.
    let release = () => undefined as void;
    const late = new Promise<void>((done) => (release = () => done()));
    const held = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
      if (input !== "/api/agents") return held(input, init);
      await late;
      return new Response(JSON.stringify({ error: status === 403 ? "no-operator" : "unauthorized" }), { status });
    });
    const waiting = a.session.fetch("/api/agents").catch((err: unknown) => err);
    a.session.signOut();
    const b = await open("b");
    release();
    expect(await waiting).toBeInstanceOf(SessionEnded);
    expect([a.ends, b.ends]).toEqual([["signed-out"], []]);
    expect((await b.session.fetch("/api/ledger")).status).toBe(200);
  });
});
