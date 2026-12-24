import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Observatory } from "../src/observatory/Observatory.tsx";
import type { PendingApproval } from "../src/rail/types.ts";
import { openAt, setLang } from "./with-lang.ts";

afterEach(() => {
  cleanup();
});

const row: PendingApproval = {
  ref: "d1",
  requestHash: "aa".repeat(32),
  subject: "memory.put",
  ruleText: "Writes need operator approval.",
  inputsSummary: { count: 0, ids: [] },
  amount: 10,
  payee: "ads",
  bound: true,
  principalBound: true,
  args: { id: "x", amount: 10, payee: "ads" },
  expiresAtMs: 9_999,
  status: "pending",
  brain: "brain-1",
};

beforeEach(() => {
  setLang("tr");
  openAt("records");
});

describe("pending approvals", () => {
  it("lists pending rows with rule text and has no approve-all control", () => {
    render(
      <Observatory
        actions={[]}
        status="empty"
        demo={false}
        pending={[row]}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Sistem durumu" }));
    const list = screen.getByTestId("pending-approvals");
    expect(list.textContent).toMatch(/d1/);
    expect(list.textContent).toMatch(/Writes need operator approval/);
    // Not a payment: an amount and a payee here are the tool's own words, and stand with its arguments.
    expect(list.textContent).not.toMatch(/ads/);
    expect(document.body.textContent).not.toMatch(/hepsini onayla/i);
    expect(document.body.textContent).not.toMatch(/approve all/i);
    expect(document.querySelector("[data-approve-all]")).toBeNull();
    expect(document.querySelector("button[data-approve]")).toBeNull();
  });

  it("formats a spend pending row as amount currency to payee", () => {
    render(
      <Observatory
        actions={[]}
        status="empty"
        demo={false}
        pending={[
          {
            ...row,
            ref: "s1",
            subject: "spend",
            ruleText: "Spends need operator approval.",
            amount: 125050,
            currency: "TRY",
            payee: "true-ads",
          },
        ]}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Sistem durumu" }));
    const list = screen.getByTestId("pending-approvals");
    // 125050 is the stored minor amount. This screen used to print it beside
    // the currency, which states a sum a hundred times too large, and this
    // test froze that. The record screen was fixed in 3fafdcb; the status tab
    // kept the fault because each file was consistent with itself.
    expect(list.textContent).toMatch(/1[.,]250[.,]50/);
    expect(/(^|[^.,\d])125050([^.,\d]|$)/.test(list.textContent ?? "")).toBe(false);
    expect(list.textContent).toMatch(/true-ads/);
    expect(list.textContent).toMatch(/Spends need operator approval/);
    expect(document.querySelector("button[data-approve]")).toBeNull();
  });

  it("offers approve on the records tab only for a waiting row the session can approve", () => {
    const defer: import("../src/rail/types.ts").RailAction = {
      record: {
        claims: {
          subject: "memory.put",
          decision: "defer",
          reasonCode: "approval-required",
          timestampMs: 1,
          decider: "verax-proxy",
          ref: "d1",
          requestHash: "aa".repeat(32),
          policyHash: "bb".repeat(32),
          effectHash: null,
        },
      },
      effect: null,
      rule: { id: "put", tool: "memory.put", text: "Writes need operator approval." },
      finding: null,
      inputs: { principal: { brain: "brain-1", scopes: [] }, inputs: [] },
      inputsBound: true,
    };
    render(
      <Observatory
        actions={[defer]}
        status="ok"
        demo={false}
        pending={[row]}
        canApprove={true}
        onApprove={vi.fn()}
      />,
    );
    expect(screen.getByTestId("record-approve")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Onayla" })).toBeTruthy();
  });
});
