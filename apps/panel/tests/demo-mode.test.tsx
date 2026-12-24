import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { panelCopy } from "../src/copy.ts";
import { rememberToken } from "../src/session.ts";
import { setLang } from "./with-lang.ts";

const ledgerBody = { decisions: [], effects: [], policies: {}, inputs: {}, readAtMs: Date.now(), approvals: [] };

afterEach(() => {
  cleanup();
  rememberToken(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
});

/**
 * The sample scenario used to survive only because the session was broken: an
 * unauthorised /api/ledger left the demo rows on screen. With the session
 * working, an empty real ledger overwrote the sample and demo=1 showed nothing.
 */
beforeEach(() => {
  setLang("tr");
});

describe("demo mode", () => {
  it("keeps the sample scenario when the real ledger is empty", async () => {
    vi.stubGlobal("location", {
      // The stub stands in for the whole address, so the language has to be
      // named here: setLang cannot reach a location that is not the real one.
      search: "?demo=1&lang=tr&tab=records",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(ledgerBody), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const { App } = await import("../src/App.tsx");
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("ÖRNEK SENARYO")).toBeTruthy();
    });
    // The empty-ledger placeholder must not replace the sample.
    await waitFor(() => {
      expect(screen.queryByTestId("records-empty")).toBeNull();
    });
    const ledgerCalls = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/ledger"));
    expect(ledgerCalls.length).toBe(0);
    // The status tab reads the time of the last decision off the same sample: that of the row on top of it.
    const newest = document.querySelector<HTMLTimeElement>(".record-row time")!.dateTime;
    expect(newest).toMatch(/^2/);
    fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
    expect(screen.getByTestId("health-last").querySelector("time")!.dateTime).toBe(newest);
  });

  it("confirms an approval in the sample scenario without talking to the body", async () => {
    vi.stubGlobal("location", {
      search: "?demo=1&lang=tr&tab=records",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(ledgerBody), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const { App } = await import("../src/App.tsx");
    render(<App />);
    await waitFor(() => {
      expect(document.querySelector(".record-row.defer")).toBeTruthy();
    });
    fireEvent.click(document.querySelector(".record-row.defer")!);
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy()["approve.yes"] }));
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome")).toBeTruthy();
    });
    const approveCalls = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/approve"));
    expect(approveCalls.length).toBe(0);
    expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy()["approve.sample"]);
  });

  it("keeps an approval from the black box console off the body in the sample scenario too", async () => {
    vi.stubGlobal("location", {
      search: "?demo=1&lang=tr&tab=box",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(ledgerBody), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const { App } = await import("../src/App.tsx");
    render(<App />);
    const console = () => screen.getByTestId("black-box").shadowRoot?.querySelector(".cx") as HTMLElement | null;
    await waitFor(() => {
      expect(console()?.querySelector(".decision-buttons .primary")).toBeTruthy();
    });
    fireEvent.click(console()!.querySelector(".decision-buttons .primary")!);
    fireEvent.click(console()!.querySelector(".decision-buttons .primary")!);
    await waitFor(() => {
      expect(console()?.querySelector('[data-testid="box-approve-outcome"]')).toBeTruthy();
    });
    const approveCalls = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/approve"));
    expect(approveCalls.length).toBe(0);
    expect(console()!.querySelector('[data-testid="box-approve-outcome"]')!.textContent).toBe(panelCopy()["approve.sample"]);
  });

  it("says the English sample sentence when the sample is in English", async () => {
    vi.stubGlobal("location", {
      search: "?demo=1&lang=en&tab=records",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(ledgerBody), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const { App } = await import("../src/App.tsx");
    render(<App />);
    await waitFor(() => {
      expect(document.querySelector(".record-row.defer")).toBeTruthy();
    });
    fireEvent.click(document.querySelector(".record-row.defer")!);
    fireEvent.click(screen.getByRole("button", { name: panelCopy("en")["approve.button"] }));
    fireEvent.click(screen.getByRole("button", { name: panelCopy("en")["approve.yes"] }));
    await waitFor(() => {
      expect(screen.getByTestId("approve-outcome")).toBeTruthy();
    });
    expect(fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/approve")).length).toBe(0);
    expect(screen.getByTestId("approve-outcome").textContent).toBe(panelCopy("en")["approve.sample"]);
  });

});
