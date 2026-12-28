import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { Observatory } from "../src/observatory/Observatory.tsx";
import { formatAge } from "../src/rail/coverage.ts";
import { panelCopy } from "../src/copy.ts";
import { fillCopy } from "../src/fill.ts";
import { formatMinor } from "../src/records/money.ts";
import type { PendingApproval, RailAction } from "../src/rail/types.ts";
import { setLang } from "./with-lang.ts";

afterEach(() => {
  cleanup();
});

beforeEach(() => {
  setLang("tr");
});

const HASH = "ab".repeat(32);

const waiting: PendingApproval = {
  ref: "d-open",
  requestHash: HASH,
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

const deferRecord: RailAction = {
  record: {
    claims: {
      subject: "spend",
      decision: "defer",
      reasonCode: "approval-required",
      timestampMs: 1_788_800_000_000,
      decider: "verax-proxy",
      ref: "d-open",
      requestHash: HASH,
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

const memoryRecord: RailAction = {
  ...deferRecord,
  record: { claims: { ...deferRecord.record.claims, subject: "memory.get", decision: "allow", reasonCode: "rule", ref: "m-1" } },
};

const allowRecord: RailAction = {
  ...deferRecord,
  record: {
    claims: { ...deferRecord.record.claims, decision: "allow", reasonCode: "approved-by-operator", ref: "a-open", timestampMs: 1_788_800_060_000 },
  },
  inputs: {
    principal: { brain: "sample-brain", scopes: ["verax:pay"] },
    inputs: [],
    approver: { id: "operator-1", via: "http", resolves: "d-open" },
  },
};

function openBox(extra: Record<string, unknown> = {}) {
  render(
    <Observatory actions={[deferRecord, memoryRecord]} status="ok" demo={false} health={{ ok: true, decisions: 2 }} pending={[waiting]} {...extra} />,
  );
  fireEvent.click(screen.getByRole("tab", { name: "Kara kutu" }));
  const host = screen.getByTestId("black-box");
  const cx = host.shadowRoot?.querySelector(".cx");
  if (!(cx instanceof HTMLElement)) throw new Error("the black box drew nothing into its shadow root");
  return { host, cx, box: within(cx) };
}

/**
 * The black box reads the ledger like a flight recorder: a tape of every
 * decision, the chain of the one picked, and what is waiting. It may not draw
 * a product the body is not connected to, a number the ledger did not give, or
 * an approval that skips the questions the rest of the panel asks.
 */
const BEHIND = fillCopy(panelCopy("tr")["over.behind"], { ago: formatAge(60_000, panelCopy("tr")) });

describe("the black box tab", () => {
  it("draws inside its shadow root, where the page's own text checks cannot see", () => {
    const { host, cx } = openBox();
    // The reason the checks below read the shadow root: the page does not.
    expect(host.textContent).toBe("");
    expect(cx.textContent).toContain(panelCopy()["rec.tape.title"]);
  });

  it("names no product the body is not connected to", () => {
    const { cx } = openBox();
    expect(cx.textContent).not.toMatch(/Conarium|Tugra|Tuğra|Cedulon/i);
  });

  it("says that it does not know how many there are when the body has not said", () => {
    const { cx } = openBox({ health: null });
    expect(cx.textContent).toContain(fillCopy(panelCopy()["rec.summary.here"], { n: 2, agents: 1, denied: 0, waiting: 1 }));
  });

  it("does not call a ledger empty that it has not read", () => {
    const copy = panelCopy();
    for (const [status, read] of [["loading", false], ["error", false], ["empty", true]] as const) {
      const { cx } = openBox({ actions: [], pending: [], health: null, status, error: status === "error" ? { code: "network", detail: null } : null });
      for (const key of ["rec.tape.empty", "box.none"]) expect(cx.textContent!.includes(copy[key]!), `${status} ${key}`).toBe(read);
      expect(cx.textContent!.includes(copy["rec.unread"]!), status).toBe(!read);
      expect(cx.textContent, status).not.toContain(copy["over.unread"]);
      cleanup();
    }
  });

  it("does not say that there is nothing where lines could not be read", () => {
    const copy = panelCopy();
    const { cx } = openBox({ actions: [], pending: [], status: "empty", unread: 3, waitingUnread: 2 });
    for (const key of ["rec.tape.empty", "box.none", "box.badge.none"]) expect(cx.textContent, key).not.toContain(copy[key]);
    expect(cx.textContent).toContain(fillCopy(copy["records.unread"], { n: 3 }));
    expect(cx.textContent).toContain(fillCopy(copy["over.waiting.unread"], { n: 2 }));
  });

  it("says beside its count, and beside a request, that others could not be read", () => {
    const line = fillCopy(panelCopy()["over.waiting.unread"], { n: 1 });
    const { cx } = openBox({ waitingUnread: 1 });
    const count = fillCopy(panelCopy()["rec.summary.waiting"], { n: 1 });
    expect(cx.querySelector(".rec-summary")!.textContent).toContain(line);
    expect(cx.querySelector(".rec-summary")!.textContent).not.toContain(count);
    expect(cx.querySelector(".request")!.textContent).toContain(line);
    fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
    expect(screen.getByTestId("pending-approvals").textContent).toContain(line);
    cleanup();
    openBox({ pending: [], waitingUnread: 1 });
    fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
    expect(screen.getByTestId("pending-approvals").textContent).toBe(panelCopy()["pending.title"] + line);
  });

  it("does not say that nothing waits when the last reading failed", () => {
    const { cx } = openBox({ status: "error", pending: [], ageMs: 60_000 });
    expect(cx.textContent).not.toContain(panelCopy()["box.none"]);
    expect(cx.querySelector(".rec-summary")!.textContent).toContain(BEHIND);
    expect(cx.querySelector(".rec-summary")!.textContent).not.toContain(fillCopy(panelCopy()["rec.summary.waiting"], { n: 0 }));
    fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
    expect(screen.getByTestId("pending-approvals").textContent).toBe(panelCopy()["pending.title"] + BEHIND);
  });

  it("keeps the record that was picked when the rows are read anew", () => {
    const rows = () => [deferRecord, memoryRecord].map((action) => ({ ...action }));
    const all = { status: "ok", demo: false, health: { ok: true, decisions: 2 }, pending: [waiting] } as const;
    const view = render(<Observatory actions={rows()} {...all} />);
    fireEvent.click(screen.getByRole("tab", { name: "Kara kutu" }));
    const cx = screen.getByTestId("black-box").shadowRoot!.querySelector(".cx")!;
    const chain = () => cx.querySelector("[data-testid=box-chain]")!.textContent;
    const opened = chain();
    fireEvent.click(cx.querySelector(".mark.allow")!);
    const picked = chain();
    expect(picked).not.toBe(opened);
    view.rerender(<Observatory actions={rows()} {...all} />);
    expect(chain()).toBe(picked);
  });

  it("keeps what came of an approval when the console goes on to the next request", async () => {
    const next = { ...waiting, ref: "d-next" };
    const nextRecord = { ...deferRecord, record: { claims: { ...deferRecord.record.claims, ref: "d-next", timestampMs: 1 } } };
    const all = { actions: [deferRecord, nextRecord], canApprove: true, onApprove: async () => ({ ok: true, allowRef: "a-77" }) };
    const view = render(<Observatory status="ok" demo={false} health={{ ok: true, decisions: 2 }} pending={[next, waiting]} {...all} />);
    fireEvent.click(screen.getByRole("tab", { name: "Kara kutu" }));
    const box = within(screen.getByTestId("black-box").shadowRoot!.querySelector(".cx") as HTMLElement);
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.yes"]) }));
    await waitFor(() => expect(box.getByTestId("box-approve-outcome").textContent).toContain("a-77"));
    expect(box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) })).toBeNull();
    expect(box.queryByTestId("approve-outcome")).toBeNull();
    view.rerender(<Observatory status="ok" demo={false} health={{ ok: true, decisions: 2 }} pending={[next, { ...waiting, status: "approved" }]} {...all} />);
    expect(box.queryByTestId("box-approve-outcome")).toBeNull();
    expect(box.getByTestId("approve-outcome").textContent).toContain("a-77");
  });

  it.each([["expired", "cevap süresi dolmuştu", false], ["already-resolved", "zaten sonuçlanmıştı", false], ["http-500", "http-500", true]])("offers a call again only when the body has not closed it: %s", async (error, said, again) => {
    const { box } = openBox({ canApprove: true, onApprove: async () => ({ ok: false as const, error }) });
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.yes"]) }));
    await waitFor(() => expect(box.getByTestId("box-approve-outcome").textContent).toContain(said));
    expect(box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }) !== null).toBe(again);
  });

  it("counts from the ledger and puts every decision on the tape", () => {
    const { cx } = openBox();
    expect(cx.textContent).toContain("2 karar, 1 ajan. 0 ret. 1 onay bekliyor.");
    expect(cx.querySelectorAll(".mark")).toHaveLength(2);
  });

  it("does not give the counts of the rows on the page as those of the whole ledger", () => {
    const { cx } = openBox({ health: { decisions: 10_000, effects: 1, lock: "held" } });
    expect(cx.textContent).toContain("10000 kararın 2 tanesi bu sayfada: 1 ajan, 0 ret. 1 onay bekliyor.");
    expect(cx.textContent).toMatch(/[0-2] \/ 2 karar/);
    expect(cx.textContent).not.toContain("/ 10000 karar");
  });

  it("stops the chain at a refusal: the tool never ran", () => {
    const denied: RailAction = {
      ...memoryRecord,
      record: { claims: { ...memoryRecord.record.claims, decision: "deny", reasonCode: "scope-missing", ref: "m-deny", timestampMs: 1_788_800_030_000 } },
    };
    const { box, cx } = openBox({ actions: [deferRecord, denied] });
    const mark = cx.querySelector(".mark.deny");
    if (!(mark instanceof HTMLElement)) throw new Error("no refused mark on the tape");
    expect(mark.getAttribute("aria-label")).toContain(panelCopy()["rec.legend.deny"]);
    fireEvent.click(mark);
    const chain = box.getByTestId("box-chain");
    expect(chain.textContent).toContain(panelCopy()["rec.say.decision.deny"]);
    expect(chain.textContent).toContain(panelCopy()["rec.say.effect.refused"]);
    expect(chain.textContent).not.toContain(panelCopy()["rec.step.receipt"]);
  });

  it("draws a long silence as a break that says how long", () => {
    const late: RailAction = {
      ...memoryRecord,
      record: { claims: { ...memoryRecord.record.claims, ref: "m-late", timestampMs: 1_788_800_000_000 + 2 * 3600_000 + 60_000 } },
    };
    const { cx } = openBox({ actions: [deferRecord, late] });
    expect(cx.textContent).toContain(fillCopy(panelCopy()["rec.tape.break"], { gap: "2 sa" }));
  });

  it("says the tape is empty instead of drawing a sample", () => {
    const { cx } = openBox({ actions: [], pending: [] });
    expect(cx.textContent).toContain(panelCopy()["rec.tape.empty"]);
  });

  it("prints the waiting sum exactly as the record list does", () => {
    const { box } = openBox();
    const listed = formatMinor(1000, "TRY", "tr");
    expect(listed).not.toBeNull();
    expect(box.getByTestId("box-amount").textContent).toBe(listed);
    expect(box.getByTestId("box-record-amount").textContent).toBe(listed);
  });

  it("draws no approve button when the session cannot approve, and says why", () => {
    // The handler is there, as it is in the app; only the scope is missing.
    const { box } = openBox({ canApprove: false, onApprove: vi.fn() });
    expect(box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) })).toBeNull();
    expect(box.getByTestId("box-no-scope").textContent).toBe(panelCopy()["box.request.noScope"]);
  });

  it("shows who asked and what will be sent before the yes, and offers none for a row that is not the signed request", () => {
    const row = { ...waiting, bound: true, args: { amountMinor: 1000, reference: "inv\u202e-7" } };
    const { box } = openBox({ canApprove: true, onApprove: vi.fn(), pending: [row] });
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    const shown = box.getByTestId("held-request");
    expect(shown.querySelector("bdi")!.textContent).toBe("sample-brain");
    expect(shown.querySelector("pre")!.textContent).toBe('{\n  "amountMinor": 1000,\n  "reference": "inv\\u202e-7"\n}');
    cleanup();
    const gone = openBox({ canApprove: true, onApprove: vi.fn(), pending: [{ ...row, bound: false }] });
    expect(gone.box.getByTestId("box-approve-unbound").textContent).toBe(panelCopy()["held.unbound"]);
    expect(gone.box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) })).toBeNull();
  });

  it("writes hidden characters out in the card and in the question", () => {
    const row = { ...waiting, brain: "agent\u202e-1", payee: "pay\u202e-ee" };
    const { box, cx } = openBox({ canApprove: true, onApprove: vi.fn(), pending: [row] });
    expect(cx.querySelector(".who")!.textContent).toBe("agent\\u202e-1spend → pay\\u202e-ee");
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    expect(cx.querySelector(".decision-ask small")!.textContent).toContain("→ pay\\u202e-ee");
    expect(cx.textContent).not.toContain("\u202e");
  });

  it("gives a tool that is no payment no amount and no payee", () => {
    const row = { ...waiting, subject: "invoice\u200b.file", args: { amount: 1000, payee: "someone" } };
    const { box, cx } = openBox({ canApprove: true, onApprove: vi.fn(), pending: [row] });
    expect(box.queryByTestId("box-amount")).toBeNull();
    expect(box.getByTestId("box-record-amount").textContent).toBe("—");
    expect(cx.querySelector(".who")!.textContent).toBe("sample-braininvoice\\u200b.file");
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    expect(cx.querySelector(".decision-ask small")!.textContent).toBe("invoice\\u200b.file · Sample spend needs operator approval.");
  });

  it("does not say that no rule held a call when the rule could not be read", () => {
    const { box, cx } = openBox({ canApprove: true, onApprove: vi.fn(), pending: [{ ...waiting, ruleText: null }] });
    expect(cx.querySelector(".rule")!.textContent).toContain(panelCopy()["line.rule.missing"]);
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    expect(cx.querySelector(".decision-ask small")!.textContent).toContain(panelCopy()["line.rule.missing"]);
  });

  it("offers no yes when a body does not say for certain who asked", () => {
    const { box } = openBox({ canApprove: true, onApprove: vi.fn(), pending: [{ ...waiting, principalBound: undefined }] });
    expect(box.getByTestId("box-approve-unbound").textContent).toBe(panelCopy()["held.unknown"]);
    expect(box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) })).toBeNull();
  });

  it("offers no way back once the yes is on its way", async () => {
    const { box } = openBox({ canApprove: true, onApprove: () => new Promise(() => undefined) });
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.yes"]) }));
    expect((box.getByRole("button", { name: panelCopy()["approve.no"] }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("asks before it approves, then sends the ref and the hash on the screen", async () => {
    const onApprove = vi.fn(async () => ({ ok: true as const, allowRef: "a-1" }));
    const { box } = openBox({ canApprove: true, onApprove });
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    expect(onApprove).not.toHaveBeenCalled();
    const asked = box.getByTestId("box-approve-confirm").textContent ?? "";
    expect(asked).toContain(formatMinor(1000, "TRY", "tr") ?? "missing");
    expect(asked).toContain("example-payee");
    expect(asked).toContain("Sample spend needs operator approval.");
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.yes"]) }));
    await waitFor(() => {
      expect(onApprove).toHaveBeenCalledWith("d-open", HASH);
    });
    await waitFor(() => {
      expect(box.getByTestId("box-approve-outcome").textContent).toContain("a-1");
    });
  });

  it("says the sample was not sent instead of claiming it approved one", async () => {
    const onApprove = vi.fn(async () => ({ ok: false as const, error: "sample-not-sent" }));
    const { box, cx } = openBox({ canApprove: true, onApprove, demo: true });
    expect(cx.textContent).toContain(panelCopy()["box.console.sample"]);
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.button"]) }));
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["approve.yes"]) }));
    await waitFor(() => {
      expect(box.getByTestId("box-approve-outcome").textContent).toBe(panelCopy()["approve.sample"]);
    });
  });

  it("shows who approved an answered request, from the record", () => {
    const answered: PendingApproval = { ...waiting, status: "approved", allowRef: "a-open" };
    const { box, cx } = openBox({ actions: [deferRecord, allowRecord], pending: [answered], canApprove: true, onApprove: vi.fn() });
    expect(box.getByTestId("box-badge").textContent).toBe(panelCopy()["box.badge.approved"]);
    expect(cx.textContent).toContain("operator-1 / http");
    expect(box.queryByRole("button", { name: new RegExp(panelCopy()["approve.button"]) })).toBeNull();
  });

  it("says the ledger holds no request instead of playing a sample", () => {
    const { box, cx } = openBox({ pending: [] });
    expect(box.getByTestId("box-badge").textContent).toBe(panelCopy()["box.badge.none"]);
    expect(box.queryByTestId("box-amount")).toBeNull();
    expect(cx.textContent).not.toMatch(/4[.,]800/);
  });

  it("opens the record it shows on the records tab", () => {
    const { box } = openBox();
    fireEvent.click(box.getByRole("button", { name: new RegExp(panelCopy()["box.record.open"]) }));
    expect(screen.getByRole("tab", { name: "Kayıtlar" }).getAttribute("aria-selected")).toBe("true");
  });

  it("gives the box the whole width: no rail, no detail pane", () => {
    openBox();
    expect(document.querySelector(".obs-left")).toBeNull();
    expect(document.querySelector(".obs-detail")).toBeNull();
  });

  it("says a :halted allow did not run; it does not say the tool ran", () => {
    const halted: RailAction = {
      ...memoryRecord,
      record: { claims: { ...memoryRecord.record.claims, decision: "allow", reasonCode: "rule", ref: "m-halt" } },
      effect: {
        row: {
          ref: "m-halt",
          effectClass: "memory.get:halted",
          effectHash: HASH,
          timestampMs: 1_788_800_040_000,
        },
        witnessClass: "self",
      },
    };
    const { box, cx } = openBox({ actions: [halted] });
    const mark = cx.querySelector(".mark.allow");
    if (!(mark instanceof HTMLElement)) throw new Error("no allow mark on the tape");
    fireEvent.click(mark);
    const chain = box.getByTestId("box-chain");
    expect(chain.textContent).toContain(panelCopy()["rec.say.effect.halted"]);
    expect(chain.textContent).not.toContain(panelCopy()["rec.say.effect"]);
  });
});
