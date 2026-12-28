import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const webauthn = vi.hoisted(() => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(),
  browserSupportsWebAuthn: vi.fn(),
  cancelCeremony: vi.fn(),
}));
vi.mock("@simplewebauthn/browser", () => ({
  ...webauthn,
  WebAuthnAbortService: { cancelCeremony: webauthn.cancelCeremony },
}));

import en from "../src/copy/en.json";
import tr from "../src/copy/tr.json";
import { DoorRoot, SessionBar } from "../src/door/DoorRoot.tsx";
import { sampleSession, type DoorSession } from "../src/door/session.ts";
import { Observatory } from "../src/observatory/Observatory.tsx";
import { Panel } from "../src/Panel.tsx";
import { openAt, setLang } from "./with-lang.ts";

const TOKEN = "the-token-of-this-session";
const PAYEE = "sample-payee-ltd";
const decision = {
  claims: {
    subject: "spend",
    decision: "defer",
    reasonCode: "approval-required",
    timestampMs: 1_788_800_000_000,
    decider: "verax-proxy",
    ref: "d-open",
    requestHash: "ab".repeat(32),
    policyHash: "aa".repeat(32),
    effectHash: null,
  },
};
const held = {
  ref: "d-open",
  requestHash: "ab".repeat(32),
  subject: "spend",
  ruleText: "needs approval",
  inputsSummary: { count: 0, ids: [] },
  amount: 1000,
  currency: "TRY",
  payee: PAYEE,
  bound: true,
  principalBound: true,
  args: { amountMinor: 1000, currency: "TRY", payee: PAYEE },
  expiresAtMs: 9_999_999_999_999,
  status: "pending",
  brain: "sample-brain",
};

type Answers = Record<string, () => [number, unknown]>;
let sent: { path: string; body: unknown }[];
let answers: Answers;

const KNOWN = { challenge: "c", rpId: "localhost", allowCredentials: [{ id: "k", type: "public-key" }], userVerification: "required", timeout: 120_000 };
const paths = () => sent.map((row) => row.path);
const text = () => document.body.textContent ?? "";

beforeEach(() => {
  setLang("en");
  openAt("overview");
  sent = [];
  answers = {
    "/api/signin/options": () => [200, KNOWN],
    "/api/signin": () => [200, { token: TOKEN, sub: "operator", expiresAtMs: Date.now() + 900_000, endsAtMs: Date.now() + 28_800_000 }],
    "/api/session": () => [200, { sub: "operator", expiresAtMs: Date.now() + 900_000, endsAtMs: Date.now() + 28_800_000, scopes: ["verax:audit", "verax:approve"] }],
    "/api/enroll/options": () => [200, { challenge: "c", rp: { id: "localhost", name: "Verax" }, user: { id: "dQ", name: "operator", displayName: "operator" }, pubKeyCredParams: [] }],
    "/api/enroll": () => [200, { enrolled: true, sub: "operator" }],
    "/api/ledger": () => [200, { decisions: [decision], effects: [], readAtMs: Date.now(), approvals: [held], principalChecked: true, more: false }],
    "/api/health": () => [200, { ok: true, decisions: 1, effects: 0, lastDecisionMs: 1, lock: "held", downstream: [] }],
    "/api/agents": () => [200, { fromMs: 0, toMs: 0, agents: [], unattributed: 0 }],
    "/api/inventory": () => [200, { inventory: null }],
    "/api/halt": () => [200, { halted: false }],
    "/api/update": () => [200, { enabled: false, installed: "0.14.0" }],
    "/api/signout": () => [200, { ok: true }],
  };
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const path = input.split("?")[0]!;
    sent.push({ path, body: typeof init.body === "string" ? JSON.parse(init.body) : undefined });
    const [status, body] = answers[path]?.() ?? [404, { error: "not-found" }];
    return new Response(JSON.stringify(body), { status });
  });
  webauthn.browserSupportsWebAuthn.mockReturnValue(true);
  webauthn.startAuthentication.mockResolvedValue({ id: "k", response: {} });
  webauthn.startRegistration.mockResolvedValue({ id: "k", response: {} });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const heading = (name: string) => screen.findByRole("heading", { level: 1, name });
const press = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
async function signedIn() {
  render(<DoorRoot />);
  await heading(en["door.signin.title"]);
  press(en["door.signin"]);
  await screen.findByRole("button", { name: en["door.signout"] });
  await waitFor(() => expect(screen.getAllByText(new RegExp(PAYEE)).length).toBeGreaterThan(0));
}

describe("the packaged page before anybody has signed in", () => {
  it.each([
    [() => [200, KNOWN], "door.signin.title", null],
    [() => [403, { error: "no-operator" }], "door.setup.title", null],
    [() => [200, { ...KNOWN, allowCredentials: [] }], "door.setup.title", "door.setup.noneLeft"],
    [() => [500, { error: "fault" }], "door.silent.title", null],
    [() => [403, { error: "origin-not-allowed" }], "door.silent.title", null],
    [() => { throw new TypeError("network"); }, "door.silent.title", null],
  ] as [() => [number, unknown], keyof typeof en, keyof typeof en | null][])("opens the screen the body's answer calls for (%#)", async (answer, title, line) => {
    answers["/api/signin/options"] = answer;
    render(<DoorRoot />);
    const h1 = await heading(en[title]);
    expect(document.activeElement).toBe(h1);
    if (line) expect(text()).toContain(en[line]);
    else expect(text()).not.toContain(en["door.setup.noneLeft"]);
    expect(paths()).toEqual(["/api/signin/options"]);
    expect(screen.getByRole("link").outerHTML).toMatch(/href="\?demo=1" target="_blank" rel="noopener"/);
  });

  it("asks again when told to, and not by itself", async () => {
    const good = answers["/api/signin/options"]!;
    answers["/api/signin/options"] = () => [500, {}];
    render(<DoorRoot />);
    await heading(en["door.silent.title"]);
    answers["/api/signin/options"] = good;
    press(en["door.retry"]);
    await heading(en["door.signin.title"]);
    expect(paths().length).toBe(2);
  });

  it("enrolls with the code as people type it, then asks for the sign-in", async () => {
    answers["/api/signin/options"] = () => [403, { error: "no-operator" }];
    render(<DoorRoot />);
    await heading(en["door.setup.title"]);
    // Where the code is comes first. The service install is folded away, and the page does not name this machine's directory.
    expect(text()).toContain(en["door.setup.where"]);
    const command = screen.getByText(en["door.setup.command"]);
    const folded = command.closest("details")!;
    expect([folded.open, folded.querySelector("summary")!.textContent]).toEqual([false, en["door.setup.service"]]);
    expect(text()).not.toContain("operator enroll");
    expect(text()).not.toContain("ProgramData");
    expect(text()).not.toContain("/var/lib/verax");
    const box = screen.getByLabelText(en["door.setup.code"]);
    fireEvent.change(box, { target: { value: "1234 567" } });
    press(en["door.setup.enroll"]);
    expect((await screen.findByRole("alert")).textContent).toBe(en["door.refused.format"]);
    expect([paths().length, (box as HTMLInputElement).value]).toEqual([1, "1234 567"]);
    fireEvent.change(box, { target: { value: " 1234-5678 " } });
    press(en["door.setup.enroll"]);
    await heading(en["door.signin.title"]);
    expect(screen.getByRole("status").textContent).toBe(en["door.enrolled"]);
    expect(sent.slice(1)).toEqual([
      { path: "/api/enroll/options", body: { code: "12345678" } },
      { path: "/api/enroll", body: { code: "12345678", response: { id: "k", response: {} } } },
    ]);
    expect(webauthn.startAuthentication).not.toHaveBeenCalled();
  });

  it.each([
    ["/api/enroll/options", [403, { error: "pairing-refused" }], "door.refused.code", ""],
    ["/api/enroll/options", [503, { error: "busy" }], "door.refused.busy", ""],
    ["/api/enroll", [403, { error: "enroll-refused", reason: "already-enrolled" }], "door.refused.already", ""],
    ["/api/enroll", [403, { error: "enroll-refused", reason: "challenge" }], "door.refused.late", ""],
    ["/api/enroll", [403, { error: "enroll-refused", reason: "rp-id" }], "door.refused.other", "rp-id"],
    ["/api/enroll", [500, {}], "door.refused.other", "http-500"],
  ] as [string, [number, unknown], keyof typeof en, string][])("says why an enrolment was refused: %s %j", async (path, answer, key, detail) => {
    answers["/api/signin/options"] = () => [403, { error: "no-operator" }];
    answers[path] = () => answer;
    render(<DoorRoot />);
    await heading(en["door.setup.title"]);
    fireEvent.change(screen.getByLabelText(en["door.setup.code"]), { target: { value: "12345678" } });
    press(en["door.setup.enroll"]);
    expect((await screen.findByRole("alert")).textContent).toBe(en[key].replace("{detail}", detail));
  });

  it.each([
    ["by its name", () => Object.assign(new Error("x"), { name: "InvalidStateError" })],
    ["by its cause", () => new Error("x", { cause: Object.assign(new Error("y"), { name: "InvalidStateError" }) })],
  ])("says the device has a passkey already, told %s", async (_how, fault) => {
    answers["/api/signin/options"] = () => [403, { error: "no-operator" }];
    webauthn.startRegistration.mockRejectedValue(fault());
    render(<DoorRoot />);
    await heading(en["door.setup.title"]);
    fireEvent.change(screen.getByLabelText(en["door.setup.code"]), { target: { value: "12345678" } });
    press(en["door.setup.enroll"]);
    expect((await screen.findByRole("alert")).textContent).toBe(en["door.refused.already"]);
    expect(paths()).not.toContain("/api/enroll");
  });

  it("takes a fresh challenge at the press, and says what became of it", async () => {
    let n = 0;
    answers["/api/signin/options"] = () => [200, { ...KNOWN, challenge: `c${(n += 1)}` }];
    render(<DoorRoot />);
    await heading(en["door.signin.title"]);
    webauthn.startAuthentication.mockRejectedValueOnce(Object.assign(new Error("no"), { name: "NotAllowedError" }));
    press(en["door.signin"]);
    expect((await screen.findByRole("alert")).textContent).toBe(en["door.cancelled"]);
    expect(webauthn.startAuthentication.mock.calls[0]![0].optionsJSON.challenge).toBe("c2");
    for (const [error, key] of [["signin-refused", "door.refused.signin"], ["cloned-authenticator", "door.refused.cloned"]] as const) {
      answers["/api/signin"] = () => [403, { error }];
      press(en["door.signin"]);
      await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(en[key]));
    }
    answers["/api/signin/options"] = () => [200, { ...KNOWN, allowCredentials: [] }];
    press(en["door.signin"]);
    await heading(en["door.setup.title"]);
    expect(text()).toContain(en["door.setup.noneLeft"]);
  });

  it("does one thing at a time", async () => {
    let finger = (_: unknown) => undefined as void;
    webauthn.startAuthentication.mockReturnValue(new Promise((done) => (finger = (v) => done(v))));
    render(<DoorRoot />);
    await heading(en["door.signin.title"]);
    const button = screen.getByRole("button", { name: en["door.signin"] });
    fireEvent.click(button);
    fireEvent.click(button);
    await waitFor(() => expect(webauthn.startAuthentication).toHaveBeenCalledTimes(1));
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(paths()).toEqual(["/api/signin/options", "/api/signin/options"]);
    await act(async () => finger({ id: "k", response: {} }));
    await screen.findByRole("button", { name: en["door.signout"] });
  });

  it("offers no button in a browser that has no passkeys", async () => {
    webauthn.browserSupportsWebAuthn.mockReturnValue(false);
    render(<DoorRoot />);
    await heading(en["door.signin.title"]);
    expect(screen.getByRole("alert").textContent).toBe(en["door.unsupported"]);
    press(en["door.another"]);
    await heading(en["door.setup.title"]);
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("changes language in place", async () => {
    render(<DoorRoot />);
    await heading(en["door.signin.title"]);
    press("TR");
    await heading(tr["door.signin.title"]);
    expect(text()).toContain(tr["door.signin.how"]);
  });
});

describe("the packaged page with a session", () => {
  it("keeps the token out of storage, the address and the page", async () => {
    await signedIn();
    const kept = JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie, window.location.href, document.documentElement.outerHTML]);
    expect(kept).not.toContain(TOKEN);
    expect(paths()).toContain("/api/health");
    expect(paths().filter((path) => /healthz|well-known|reconcile/.test(path))).toEqual([]);
  });

  it.each(["overview", "records", "box", "status"])("takes every record off the page when the session ends on the %s tab", async (tab) => {
    await signedIn();
    fireEvent.click(document.getElementById(`tab-${tab}`)!);
    const everything = () => {
      const deep = [...document.querySelectorAll("*")].map((el) => el.shadowRoot?.textContent ?? "").join(" ");
      return `${document.documentElement.outerHTML} ${deep}`;
    };
    expect(everything()).toMatch(/d-open|sample-payee-ltd/);
    // The body never answers the sign-out, and the page does not wait for it.
    answers["/api/signout"] = () => { throw new TypeError("network"); };
    press(en["door.signout"]);
    expect(everything()).not.toMatch(/d-open|sample-payee-ltd|sample-brain|needs approval/);
    expect(screen.getByRole("status").textContent).toBe(en["door.ended.signed-out"]);
    const before = sent.length;
    await new Promise((done) => setTimeout(done, 50));
    expect(sent.length).toBe(before);
  });

  it("goes back to the sign-in when the body no longer knows the session, and to the set-up when no passkey is left", async () => {
    await signedIn();
    answers["/api/halt"] = () => [401, { error: "unauthorized" }];
    press(en.refresh);
    await heading(en["door.signin.title"]);
    expect(screen.getByRole("status").textContent).toBe(en["door.ended.expired"]);
    cleanup();
    answers["/api/halt"] = () => [200, { halted: false }];
    await signedIn();
    answers["/api/halt"] = () => [403, { error: "no-operator" }];
    press(en.refresh);
    await heading(en["door.setup.title"]);
    expect(text()).toContain(en["door.setup.noneLeft"]);
  });

  it("warns two minutes before the end, and offers to stay only while staying is possible", () => {
    vi.useFakeTimers({ now: 1_000_000 });
    const keep = vi.fn().mockRejectedValue(new Error("network"));
    let limits = { idleAtMs: 1_000_000 + 121_000, endsAtMs: 1_000_000 + 999_000 };
    const session = { limits: () => limits, subscribe: () => () => undefined, keep, signOut: vi.fn() } as unknown as DoorSession;
    const { rerender } = render(<SessionBar session={session} />);
    expect(screen.queryByRole("timer")).toBeNull();
    act(() => void vi.advanceTimersByTime(1_000));
    expect(screen.getByRole("timer").textContent).toBe("Your session ends in 2:00");
    act(() => void vi.advanceTimersByTime(55_000));
    expect(screen.getByRole("timer").textContent).toBe("Your session ends in 1:05");
    press(en["door.keep"]);
    expect(keep).toHaveBeenCalledTimes(1);
    limits = { idleAtMs: 1_000_000 + 156_000, endsAtMs: 1_000_000 + 116_000 };
    rerender(<SessionBar session={session} />);
    expect(screen.getByRole("timer").textContent).toBe("You will be asked to sign in again in 1:00");
    expect(screen.queryByRole("button", { name: en["door.keep"] })).toBeNull();
  });

  it("says so when staying did not reach the body", async () => {
    const session = {
      limits: () => ({ idleAtMs: Date.now() + 60_000, endsAtMs: Date.now() + 999_000 }),
      subscribe: () => () => undefined,
      keep: () => Promise.reject(new Error("network")),
      signOut: vi.fn(),
    };
    const fixed = session.limits();
    render(<SessionBar session={{ ...session, limits: () => fixed } as unknown as DoorSession} />);
    press(en["door.keep"]);
    expect((await screen.findByRole("alert")).textContent).toBe(en["door.keep.failed"]);
  });
});

describe("which of the panel's calls a person made", () => {
  it("marks a poll's ledger read as use only when somebody was at the page, and a press always", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const uses: [string, string | undefined][] = [];
    let here = false;
    const session = {
      ...sampleSession,
      begin: async () => "ok" as const,
      attended: () => here,
      fetch: async (path: string, _init?: RequestInit, use?: "use") => {
        uses.push([path.split("?")[0]!, use]);
        const [status, said] = answers[path.split("?")[0]!]?.() ?? [404, {}];
        return new Response(JSON.stringify(said), { status });
      },
    };
    render(<Panel session={session} />);
    await waitFor(() => expect(screen.getAllByText(new RegExp(PAYEE)).length).toBeGreaterThan(0));
    const next = async () => {
      uses.length = 0;
      await act(async () => void (await vi.advanceTimersByTimeAsync(20_000)));
      expect(uses.length).toBeGreaterThan(0);
      return uses.filter(([, use]) => use === "use").map(([path]) => path);
    };
    expect(await next()).toEqual([]);
    here = true;
    const used = await next();
    expect([...new Set(used)]).toEqual(["/api/ledger"]);
    here = false;
    uses.length = 0;
    press(en.refresh);
    await waitFor(() => expect(uses).toContainEqual(["/api/ledger", "use"]));
  });
});

describe("the panel's words for what it could not read", () => {
  beforeEach(() => openAt("records"));

  it("names a ledger line that keeps the body from counting, and gives no count", async () => {
    answers["/api/health"] = () => [503, { ok: false, ledgerUnreadable: "ledger-line-repeated-member:decisions.jsonl:7", lock: "free", downstream: [] }];
    await signedIn();
    fireEvent.click(document.getElementById("tab-status")!);
    expect((await screen.findByTestId("health-unreadable")).textContent).toContain("decisions.jsonl:7");
    expect(screen.queryByTestId("health-decisions")).toBeNull();
    expect(screen.queryByTestId("health-effects")).toBeNull();
    expect(screen.getByTestId("health-lock").textContent).toContain(en["lock.open"]);
  });

  it("does not call a lock open that the body cannot read", async () => {
    answers["/api/health"] = () => [200, { ok: true, decisions: 1, effects: 1, lastDecisionMs: 1, lock: "unknown", downstream: [] }];
    await signedIn();
    fireEvent.click(document.getElementById("tab-status")!);
    const lock = await screen.findByTestId("health-lock");
    await waitFor(() => expect(lock.textContent).toContain(en["lock.unknown"]));
    expect(lock.textContent).toContain(en["status.note.lock.unknown"]);
    expect(lock.textContent).not.toContain(en["status.note.lock.open"]);
  });

  it("does not call a list with unread lines empty", async () => {
    answers["/api/ledger"] = () => [200, { decisions: [], effects: [], readAtMs: Date.now(), approvals: [], ledgerUnreadLines: 2, unreadLines: 1 }];
    render(<DoorRoot />);
    await heading(en["door.signin.title"]);
    press(en["door.signin"]);
    await waitFor(() => expect(screen.getByTestId("records-summary").textContent).toBe("Ledger lines that could not be read: at least 3."));
    expect(screen.getByTestId("records-empty").textContent).toBe(en["records.unread.how"]);
    expect(document.querySelector(".rail-status")!.textContent).toBe("Ledger lines that could not be read: at least 3.");
    expect(document.querySelector(".detail-pane")!.textContent).toContain(en["records.unread.how"]);
    for (const word of [en["status.empty"], en["records.empty"], en["records.welcome"]]) expect(text()).not.toContain(word);
    cleanup();
    answers["/api/ledger"] = () => [200, { decisions: [decision], effects: [], readAtMs: Date.now(), approvals: [held], principalChecked: true, ledgerUnreadLines: 1 }];
    await signedIn();
    expect(screen.getByTestId("records-unread").textContent).toBe("Ledger lines that could not be read: at least 1.");
  });

  it("counts lines it could not read on every reading, and forgets them only when a reading reached the start of the ledger", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const page = (unread: number, more = true) => () =>
      [200, { decisions: [decision], effects: [], readAtMs: Date.now(), approvals: [held], principalChecked: true, older: more ? "legacy:1" : null, ...(unread > 0 ? { ledgerUnreadLines: unread } : {}) }] as [number, unknown];
    answers["/api/ledger"] = page(0);
    await signedIn();
    const said = () => screen.queryByTestId("records-unread")?.textContent ?? null;
    const poll = () => act(async () => void (await vi.advanceTimersByTimeAsync(20_000)));
    expect(said()).toBeNull();
    answers["/api/ledger"] = page(2);
    await poll();
    expect(said()).toBe("Ledger lines that could not be read: at least 2.");
    answers["/api/ledger"] = page(0);
    await poll();
    expect(said()).toBe("Ledger lines that could not be read: at least 2.");
    answers["/api/ledger"] = page(5);
    press(en["records.older"]);
    await waitFor(() => expect(said()).toBe("Ledger lines that could not be read: at least 5."));
    // The newest page is clean, and the ledger goes on before it.
    answers["/api/ledger"] = page(0);
    const reads = paths().filter((path) => path === "/api/ledger").length;
    press(en.refresh);
    await waitFor(() => expect(paths().filter((path) => path === "/api/ledger").length).toBeGreaterThan(reads));
    await act(async () => void (await vi.advanceTimersByTimeAsync(1_000)));
    expect(said()).toBe("Ledger lines that could not be read: at least 5.");
    answers["/api/ledger"] = page(0, false);
    press(en.refresh);
    await waitFor(() => expect(said()).toBeNull());
  });

  // A body before 0.14.0 checks the request and not the agent, and hands on a row's own `principalBound`.
  it.each([undefined, false, "true"])("takes a row's word for its agent only from an answer that says the body checked: %s", async (principalChecked) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const answer = (extra: object) => () => [200, { decisions: [decision], effects: [], readAtMs: Date.now(), approvals: [held], more: false, ...extra }] as [number, unknown];
    const approve = () => screen.queryByRole("button", { name: en["approve.button"] });
    answers["/api/ledger"] = answer({ principalChecked });
    await signedIn();
    fireEvent.click(screen.getByRole("tab", { name: en["tab.status"] }));
    expect(text()).toContain(en["held.unknown"]);
    expect(approve()).toBeNull();
    // And at every later reading.
    answers["/api/ledger"] = answer({ principalChecked: true });
    await act(async () => void (await vi.advanceTimersByTimeAsync(20_000)));
    expect(approve()).not.toBeNull();
    answers["/api/ledger"] = answer({ principalChecked });
    await act(async () => void (await vi.advanceTimersByTimeAsync(20_000)));
    expect(approve()).toBeNull();
  });

  it("welcomes an empty ledger, with the sample beside it", () => {
    render(<Observatory actions={[]} status="empty" demo={false} sampleHref="?demo=1" />);
    const empty = screen.getByTestId("records-empty");
    expect(empty.textContent).toBe(en["records.welcome"] + en["records.welcome.how"] + en.showDemo);
    expect(empty.querySelector("a")!.outerHTML).toMatch(/href="\?demo=1" target="_blank" rel="noopener"/);
  });
});

describe("the sample's tab", () => {
  it("sends nothing, whatever is pressed", async () => {
    const url = new URL(window.location.href);
    url.searchParams.set("demo", "1");
    window.history.replaceState({}, "", url);
    try {
      render(<Panel session={sampleSession} />);
      await waitFor(() => expect(text()).toContain("SAMPLE SCENARIO"));
      for (const tab of ["records", "box", "status", "overview"]) fireEvent.click(document.getElementById(`tab-${tab}`)!);
      press(en.refresh);
      press(en["stop.button"]);
      press(en["stop.yes"]);
      await new Promise((done) => setTimeout(done, 50));
      expect(sent).toEqual([]);
    } finally {
      url.searchParams.delete("demo");
      window.history.replaceState({}, "", url);
    }
  });
});
