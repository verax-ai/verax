import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const startAuthentication = vi.hoisted(() => vi.fn());
vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication,
}));

import { DISPLAY_ESCAPE_CLASS as PROXY_ESCAPE_CLASS } from "../../../packages/proxy/src/policy.ts";
import { DISPLAY_ESCAPE_CLASS } from "../src/records/shown-text.ts";
import { App, devSession } from "../src/App.tsx";
import { approveWithPasskey } from "../src/approve-ceremony.ts";
import { Observatory } from "../src/observatory/Observatory.tsx";
import { panelCopy } from "../src/copy.ts";
import { fillCopy } from "../src/fill.ts";
import { rememberToken } from "../src/session.ts";
import type { PendingApproval, RailAction } from "../src/rail/types.ts";
import { openAt, setLang } from "./with-lang.ts";

afterEach(() => {
  cleanup();
});

beforeEach(() => {
  setLang("tr");
  openAt("records");
});

const waiting: PendingApproval = {
  ref: "d-open",
  requestHash: "ab".repeat(32),
  subject: "spend",
  ruleText: "Sample spend needs operator approval.",
  inputsSummary: { count: 0, ids: [] },
  amount: 1000,
  currency: "TRY",
  payee: "example-payee",
  bound: true,
  principalBound: true,
  args: { amountMinor: 1000, currency: "TRY", payee: "example-payee" },
  expiresAtMs: 9_999_999_999_999,
  status: "pending",
  brain: "sample-brain",
};

const resolved: PendingApproval = { ...waiting, ref: "d-done", status: "approved" };

const deferRecord: RailAction = {
  record: {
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
  },
  effect: null,
  rule: { id: "spend-sample", tool: "spend", text: "Sample spend needs operator approval." },
  finding: null,
  inputs: { principal: { brain: "sample-brain", scopes: ["verax:pay"] }, inputs: [] },
  inputsBound: true,
};

const allowRecord: RailAction = {
  ...deferRecord,
  record: {
    claims: {
      ...deferRecord.record.claims,
      decision: "allow",
      reasonCode: "approved-by-operator",
      ref: "a-open",
    },
  },
};

function open(extra: Record<string, unknown> = {}) {
  render(<Observatory actions={[]} status="ok" demo={false} pending={[waiting, resolved]} {...extra} />);
  fireEvent.click(screen.getByRole("tab", { name: "Sistem durumu" }));
}

/**
 * An approval is money leaving, and it cannot be taken back. That shapes what
 * the screen owes the operator: never a button that cannot work, never an
 * approval without being asked first, never a claim of success that the body
 * did not make.
 */
describe("approving from the screen", () => {
  it("draws no button when the session cannot approve", () => {
    open();
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
  });

  it("offers it only on what is still waiting", () => {
    open({ canApprove: true, onApprove: vi.fn() });
    const buttons = screen.getAllByRole("button", { name: panelCopy()["approve.button"] });
    // Two rows are listed; only the pending one is a decision still open.
    expect(buttons.length).toBe(1);
  });

  it("asks before it approves, and names what is being approved", () => {
    const onApprove = vi.fn();
    open({ canApprove: true, onApprove });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    // The tap opens the question. It does not approve.
    expect(onApprove).not.toHaveBeenCalled();
    const asked = screen.getByTestId("approve-confirm").textContent ?? "";
    expect(asked).toContain("10,00");
    expect(asked).toContain("example-payee");
    expect(asked).toContain("Sample spend needs operator approval.");
  });

  it("shows who asked and what will be sent, hidden characters written out, before the yes", () => {
    const args = { id: "x", note: "pay \u202eecalper\u202c\u2028\u200b", path: "C:\\u202e", lines: "a\nb" };
    open({ canApprove: true, onApprove: vi.fn(), pending: [{ ...waiting, subject: "memory.put", brain: "agent\u202e-1", bound: true, args }] });
    expect(document.body.textContent).not.toContain("ecalper");
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    const shown = screen.getByTestId("held-request");
    expect(shown.querySelector("bdi")!.textContent).toBe("agent\\u202e-1");
    const text = shown.querySelector("pre")!.textContent!;
    expect(text).toBe('{\n  "id": "x",\n  "note": "pay \\u202eecalper\\u202c\\u2028\\u200b",\n  "path": "C:\\\\u202e",\n  "lines": "a\\nb"\n}');
    // It is still the value the agent sent, and one that only looks escaped is told apart.
    expect(JSON.parse(text)).toEqual(args);
    expect(screen.getByTestId("approve-confirm").textContent).toContain(panelCopy()["held.args"]);
  });

  it("does not say that no rule held a call when the rule could not be read", () => {
    open({ canApprove: true, onApprove: vi.fn(), pending: [{ ...waiting, ruleText: null }] });
    expect(screen.getByTestId("pending-approvals").textContent).toContain(`· ${panelCopy()["line.rule.missing"]} ·`);
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    const lines = [...screen.getByTestId("approve-confirm").children].map((el) => el.textContent);
    expect(lines).toContain(panelCopy()["line.rule.missing"]);
  });

  it("writes out the characters the operator door writes out", () => {
    expect(DISPLAY_ESCAPE_CLASS).toBe(PROXY_ESCAPE_CLASS);
  });

  it("offers no yes for a row that is not the signed request any more, also when it stops being that while it asks", () => {
    const row = { ...waiting, bound: true, args: { a: 1 } };
    const props = { actions: [], status: "ok" as const, demo: false, canApprove: true, onApprove: vi.fn() };
    const { rerender } = render(<Observatory {...props} pending={[row]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Sistem durumu" }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    rerender(<Observatory {...props} pending={[{ ...row, bound: false, args: { a: 2 } }]} />);
    expect(screen.getByTestId("approve-unbound").textContent).toBe(panelCopy()["held.unbound"]);
    expect(screen.queryByTestId("approve-confirm")).toBeNull();
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
  });

  // A body before 0.14.0 says `bound` of the request alone. The rest is what no body should say.
  it.each([
    { principalBound: undefined },
    { principalBound: false },
    { bound: undefined },
    ...[undefined, null, [], 0, "x"].map((args) => ({ args })),
  ])(
    "offers no yes when a body does not say for certain who asked and what for, and says so: %o",
    (without) => {
      open({ canApprove: true, onApprove: vi.fn(), pending: [{ ...waiting, ...without } as PendingApproval] });
      expect(screen.getByTestId("approve-unbound").textContent).toBe(panelCopy()["held.unknown"]);
      expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
    },
  );

  it("writes hidden characters out in the lines above the arguments and in the list too", () => {
    const row = { ...waiting, brain: "agent\u202e-1", payee: "pay\u202e-ee\\u200b" };
    open({ canApprove: true, onApprove: vi.fn(), pending: [row] });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    expect(screen.getByTestId("approve-confirm").textContent).toContain("spend · ₺10,00 → pay\\u202e-ee\\\\u200b");
    expect(screen.getByTestId("pending-approvals").textContent).toContain("· agent\\u202e-1 · ₺10,00");
    expect(document.body.textContent).not.toContain("\u202e");
  });

  it("gives a tool that is no payment no amount and no payee above its arguments", () => {
    const row = { ...waiting, subject: "invoice\u200b.file", args: { amount: 1000, payee: "someone" }, payee: "someone" };
    open({ canApprove: true, onApprove: vi.fn(), pending: [row] });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    const [, line] = [...screen.getByTestId("approve-confirm").querySelectorAll("p")];
    expect(line!.textContent).toBe("invoice\\u200b.file");
    expect(document.body.textContent).not.toContain("\u200b");
    expect(screen.getByTestId("held-request").textContent).toContain('"payee": "someone"');
  });

  it("sends the ref and the hash the screen was showing", async () => {
    const onApprove = vi.fn(async () => ({ ok: true as const, allowRef: "a-1" }));
    open({ canApprove: true, onApprove });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => {
      expect(onApprove).toHaveBeenCalledWith("d-open", "ab".repeat(32));
    });
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toContain("a-1");
    });
    // It is over: nothing is left to ask about.
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
  });

  it("does not offer a call again that somebody else approved before", async () => {
    open({ canApprove: true, onApprove: async () => ({ ok: false as const, error: "already-resolved", allowRef: "a-2" }) });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => expect(screen.getAllByTestId("approve-outcome").map((p) => p.textContent).join()).toContain("a-2"));
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
  });

  it.each([["expired", "approve.expired"], ["already-resolved", "approve.ended"]] as const)("does not offer a call again that the body has closed: %s", async (error, said) => {
    open({ canApprove: true, onApprove: async () => ({ ok: false as const, error }) });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()[said]));
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
  });

  it("says the sample was not sent instead of claiming it approved one", async () => {
    const onApprove = vi.fn(async () => ({ ok: false as const, error: "sample-not-sent" }));
    open({ canApprove: true, onApprove });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.sample"]);
    });
  });

  it("says the request changed instead of claiming it approved one", async () => {
    const onApprove = vi.fn(async () => ({ ok: false as const, error: "stale" }));
    open({ canApprove: true, onApprove });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => {
      const said = screen.getByTestId("approve-outcome").textContent ?? "";
      expect(said).toBe(panelCopy()["approve.stale"]);
    });
  });

  it("offers no way back once the yes is on its way: it would only clear the screen", async () => {
    let come: (out: { ok: true; allowRef: string }) => void = () => undefined;
    open({ canApprove: true, onApprove: () => new Promise((done) => (come = done)) });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    const back = () => screen.getByRole("button", { name: panelCopy()["approve.no"] }) as HTMLButtonElement;
    expect(back().disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    expect(back().disabled).toBe(true);
    come({ ok: true, allowRef: "a-9" });
    await waitFor(() => expect(screen.getByTestId("approve-outcome").textContent).toContain("a-9"));
  });

  it("repeats the body's own reason when it refuses for another cause", async () => {
    const onApprove = vi.fn(async () => ({ ok: false as const, error: "budget-exceeded" }));
    open({ canApprove: true, onApprove });
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toContain("budget-exceeded");
    });
  });
});

function openRecords(extra: Record<string, unknown> = {}) {
  render(
    <Observatory
      actions={[deferRecord, allowRecord]}
      status="ok"
      demo={false}
      pending={[waiting, resolved]}
      {...extra}
    />,
  );
}

describe("approving from the record", () => {
  it("draws the control on a waiting record in the detail pane", () => {
    openRecords({ canApprove: true, onApprove: vi.fn() });
    const waitingRow = screen.getAllByRole("button").find((b) => (b.textContent ?? "").includes("bekliyor"));
    expect(waitingRow).toBeTruthy();
    fireEvent.click(waitingRow!);
    expect(screen.getByTestId("record-approve")).toBeTruthy();
    expect(screen.getByRole("button", { name: panelCopy()["approve.button"] })).toBeTruthy();
  });

  it("draws no control on a record that is not waiting", () => {
    openRecords({ canApprove: true, onApprove: vi.fn() });
    const allowed = screen.getAllByRole("button").find((b) => (b.textContent ?? "").includes("izin verildi"));
    expect(allowed).toBeTruthy();
    fireEvent.click(allowed!);
    expect(screen.queryByTestId("record-approve")).toBeNull();
  });

  it("draws no control when the session cannot approve", () => {
    openRecords({ onApprove: vi.fn() });
    const waitingRow = screen.getAllByRole("button").find((b) => (b.textContent ?? "").includes("bekliyor"));
    fireEvent.click(waitingRow!);
    expect(screen.queryByRole("button", { name: panelCopy()["approve.button"] })).toBeNull();
    expect(screen.queryByTestId("record-approve")).toBeNull();
  });
});

const SIGNED = {
  id: "cred-1",
  rawId: "cred-1",
  type: "public-key" as const,
  response: {
    clientDataJSON: "Y2xpZW50",
    authenticatorData: "YXV0aA",
    signature: "c2ln",
  },
  clientExtensionResults: {},
};

const CHALLENGE = {
  challenge: "Y2hhbGxlbmdl",
  rpId: "localhost",
  allowCredentials: [{ id: "cred-1", type: "public-key" }],
};

function postsOf(fetchMock: ReturnType<typeof vi.fn>): RequestInit[] {
  return fetchMock.mock.calls
    .filter((call) => {
      const init = call[1] as RequestInit | undefined;
      return String(call[0]) === "/api/approve" && init?.method === "POST";
    })
    .map((call) => call[1] as RequestInit);
}

/**
 * The button asks the body for a challenge and posts the authenticator's
 * answer. The sample scenario never reaches that door.
 */
describe("signing an approval", () => {
  afterEach(() => {
    rememberToken(null);
    vi.unstubAllGlobals();
  });

  beforeEach(() => {
    startAuthentication.mockReset();
  });

  async function confirm(): Promise<void> {
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
  }

  it("asks for the challenge, signs it, and posts the assertion", async () => {
    startAuthentication.mockResolvedValue(SIGNED);
    const fetchMock = vi.fn(async (input: RequestInfo) => {
      const url = String(input);
      if (url.startsWith("/api/approve/challenge")) {
        return new Response(JSON.stringify(CHALLENGE), { status: 200 });
      }
      return new Response(JSON.stringify({ allowRef: "a-1" }), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toContain("a-1");
    });
    const challenge = fetchMock.mock.calls.find((call) => String(call[0]).startsWith("/api/approve/challenge"));
    expect(String(challenge?.[0])).toBe("/api/approve/challenge?ref=d-open");
    expect(startAuthentication).toHaveBeenCalledWith({
      optionsJSON: {
        challenge: CHALLENGE.challenge,
        rpId: CHALLENGE.rpId,
        allowCredentials: CHALLENGE.allowCredentials,
        userVerification: "required",
        timeout: 60_000,
      },
    });
    const posts = postsOf(fetchMock);
    expect(posts).toHaveLength(1);
    expect(JSON.parse(String(posts[0]?.body))).toEqual({
      ref: "d-open",
      requestHash: "ab".repeat(32),
      assertion: SIGNED,
    });
  });

  it.each([
    ["the line is cut", () => Promise.reject(new TypeError("Failed to fetch"))],
    ["something in between answers", async () => new Response("<h1>502</h1>", { status: 502 })],
    ["the answer names no record", async () => new Response("{}", { status: 200 })],
  ] as const)("does not call a sent approval refused when %s", async (_why, answer) => {
    startAuthentication.mockResolvedValue(SIGNED);
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo) =>
      String(input).startsWith("/api/approve/challenge") ? new Response(JSON.stringify(CHALLENGE), { status: 200 }) : answer(),
    ));
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.noAnswer"]));
  });

  it("lets go of the question when the body does not even say what to sign", async () => {
    const fetchMock = vi.fn((_: RequestInfo, init?: RequestInit) => new Promise<Response>((_done, no) => init?.signal?.addEventListener("abort", () => no(new Error("aborted")))));
    vi.stubGlobal("fetch", fetchMock);
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
      await confirm();
      await act(async () => void (await vi.advanceTimersByTimeAsync(20_000)));
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.notSent"]);
      expect(screen.queryByTestId("approve-confirm")).toBeNull();
      expect(postsOf(fetchMock)).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["a failure after the record may have been written", 500, { error: "fault" }, () => panelCopy()["approve.noAnswer"]],
    ["another failure of the body", 507, { error: "insufficient-storage" }, () => panelCopy()["approve.noAnswer"]],
    ["a word that is said before anything is written", 503, { error: "passkey-closed" }, () => panelCopy()["approve.passkeyClosed"]],
    ["an approval that was there before", 409, { error: "already-resolved", allowRef: "a-7" }, () => fillCopy(panelCopy()["approve.already"], { ref: "a-7" })],
    ["one that was closed without an approval", 409, { error: "already-resolved" }, () => panelCopy()["approve.ended"]],
    ["one whose time was up", 409, { error: "expired" }, () => panelCopy()["approve.expired"]],
  ])("says of %s what is known of it", async (_what, status, body, sentence) => {
    startAuthentication.mockResolvedValue(SIGNED);
    vi.stubGlobal("fetch", vi.fn(async (_: RequestInfo, init?: RequestInit) => (init?.method === "POST" ? Response.json(body, { status }) : Response.json(CHALLENGE))));
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => expect(screen.getByTestId("approve-outcome").textContent).toBe(sentence()));
  });

  it("shows the cancelled sentence and does not post when the passkey prompt is dismissed", async () => {
    startAuthentication.mockRejectedValue(Object.assign(new Error("dismissed"), { name: "NotAllowedError" }));
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(CHALLENGE), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.cancelled"]);
    });
    expect(postsOf(fetchMock)).toHaveLength(0);
  });

  it("shows the cancelled sentence and does not post when the ceremony is aborted", async () => {
    startAuthentication.mockRejectedValue(Object.assign(new Error("aborted"), { name: "AbortError" }));
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(CHALLENGE), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.cancelled"]);
    });
    expect(postsOf(fetchMock)).toHaveLength(0);
  });

  it("shows that passkey is closed and does not post when the challenge is closed", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: "passkey-closed" }), { status: 503 }));
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.passkeyClosed"]);
    });
    expect(startAuthentication).not.toHaveBeenCalled();
    expect(postsOf(fetchMock)).toHaveLength(0);
  });

  it("says unknown-ref when the challenge is missing and does not post", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: "unknown-ref" }), { status: 404 }));
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toContain("unknown-ref");
    });
    expect(startAuthentication).not.toHaveBeenCalled();
    expect(postsOf(fetchMock)).toHaveLength(0);
  });

  it("names the status when the challenge is forbidden and does not post", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: "scope-missing" }), { status: 403 }));
    vi.stubGlobal("fetch", fetchMock);
    open({ canApprove: true, onApprove: (ref: string, requestHash: string) => approveWithPasskey(devSession, ref, requestHash) });
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toContain("http-403");
    });
    expect(screen.getByTestId("approve-outcome").textContent).not.toContain("scope-missing");
    expect(startAuthentication).not.toHaveBeenCalled();
    expect(postsOf(fetchMock)).toHaveLength(0);
  });

  it("leaves the sample scenario off the network", async () => {
    vi.stubGlobal("location", {
      search: "?demo=1&lang=tr&tab=records",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const fetchMock = vi.fn(async () => new Response("{}", { status: 404 }));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await waitFor(() => {
      expect(document.querySelector(".record-row.defer")).toBeTruthy();
    });
    fireEvent.click(document.querySelector(".record-row.defer")!);
    await confirm();
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.sample"]);
    });
    expect(fetchMock.mock.calls.filter((call) => String(call[0]).includes("/api/approve"))).toHaveLength(0);
    expect(startAuthentication).not.toHaveBeenCalled();
  });
});
