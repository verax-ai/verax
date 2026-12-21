import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App.tsx";
import { panelCopy } from "../src/copy.ts";
import type { RailDecision } from "../src/rail/types.ts";
import { rememberToken } from "../src/session.ts";
import { setLang } from "./with-lang.ts";

const T = 1_700_000_000_000;

const oneDecision: RailDecision = {
  claims: {
    subject: "memory.get",
    decision: "allow",
    reasonCode: "allow",
    timestampMs: T,
    decider: "verax-proxy",
    ref: "d-1",
    policyHash: "aaa",
    effectHash: null,
  },
} as RailDecision;

function stubFetch(update: () => Response | Promise<Response>): string[] {
  const urls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo) => {
      const url = String(input);
      urls.push(url);
      if (url.includes("reconcile-report")) return new Response("missing", { status: 404 });
      if (url.includes("/api/inventory")) return new Response(JSON.stringify({ inventory: null }), { status: 200 });
      if (url.includes("/healthz")) return new Response(JSON.stringify({ ok: true, decisions: 7, effects: 0 }), { status: 200 });
      if (url.includes("/api/agents")) {
        return new Response(JSON.stringify({ fromMs: T - 86_400_000, toMs: T, unattributed: 0, agents: [] }), { status: 200 });
      }
      if (url.includes("/api/halt")) return new Response(JSON.stringify({ halted: false }), { status: 200 });
      if (url.includes("/api/update")) return update();
      return new Response(JSON.stringify({ decisions: [oneDecision], effects: [], more: false }), { status: 200 });
    }),
  );
  return urls;
}

async function openStatus(): Promise<HTMLElement> {
  render(<App />);
  await waitFor(() => {
    expect(document.querySelectorAll(".record-row").length).toBe(1);
  });
  fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
  return await screen.findByTestId("status-view").catch(async () => {
    const view = document.querySelector(".status-view");
    expect(view).toBeTruthy();
    return view as HTMLElement;
  });
}

afterEach(() => {
  cleanup();
  rememberToken(null);
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

beforeEach(() => {
  setLang("en");
  rememberToken("test-session");
});

describe("status tab update notice", () => {
  it("draws a card when updateAvailable is true", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({
            enabled: true,
            installed: "0.13.1",
            result: "ok",
            checkedAt: "2026-12-21T00:00:00.000Z",
            latest: "0.14.0",
            updateAvailable: true,
          }),
          { status: 200 },
        ),
    );
    await openStatus();
    const card = await screen.findByTestId("update-card");
    expect(card.textContent).toContain("0.13.1");
    expect(card.textContent).toContain("0.14.0");
    const link = card.querySelector("a");
    expect(link?.getAttribute("href")).toBe("https://github.com/verax-ai/verax/releases/tag/v0.14.0");
    expect(link?.getAttribute("target")).toBe("_blank");
    expect(link?.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("draws one quiet line when updateAvailable is false", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({
            enabled: true,
            installed: "0.13.1",
            result: "ok",
            checkedAt: "2026-12-21T00:00:00.000Z",
            latest: "0.13.1",
            updateAvailable: false,
          }),
          { status: 200 },
        ),
    );
    await openStatus();
    const line = await screen.findByTestId("update-line");
    expect(line.textContent).toMatch(/up to date/i);
    expect(screen.queryByTestId("update-card")).toBeNull();
  });

  it("draws one quiet line when updateAvailable is null", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({
            enabled: true,
            installed: "unknown",
            result: "ok",
            checkedAt: "2026-12-21T00:00:00.000Z",
            latest: "0.14.0",
            updateAvailable: null,
          }),
          { status: 200 },
        ),
    );
    await openStatus();
    const line = await screen.findByTestId("update-line");
    expect(line.textContent).toMatch(/not comparable/i);
    expect(screen.queryByTestId("update-card")).toBeNull();
  });

  it("a failing latest renders no link", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({
            enabled: true,
            installed: "0.13.1",
            result: "ok",
            checkedAt: "2026-12-21T00:00:00.000Z",
            latest: "0.14.0-beta.1",
            updateAvailable: true,
          }),
          { status: 200 },
        ),
    );
    const view = await openStatus();
    await waitFor(() => {
      expect(view.textContent).toContain("0.13.1");
    });
    expect(view.querySelector('a[href*="releases/tag"]')).toBeNull();
    expect(view.textContent).not.toContain("0.14.0-beta.1");
  });

  it("the status tab carries no install or upgrade command", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({
            enabled: true,
            installed: "0.13.1",
            result: "ok",
            checkedAt: "2026-12-21T00:00:00.000Z",
            latest: "0.14.0",
            updateAvailable: true,
          }),
          { status: 200 },
        ),
    );
    const view = await openStatus();
    await screen.findByTestId("update-card");
    expect(view.textContent ?? "").not.toMatch(/npm (i|install|update)|npx |upgrade command|verax install/i);
  });

  it("demo mode makes no /api/update request and shows no update line", async () => {
    vi.stubGlobal("location", {
      search: "?demo=1&lang=en",
      origin: "http://127.0.0.1:5173",
      pathname: "/",
      hash: "",
      assign: vi.fn(),
    });
    const urls = stubFetch(() => new Response("{}", { status: 500 }));
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("SAMPLE SCENARIO")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("tab", { name: panelCopy("en")["tab.status"] }));
    expect(urls.filter((u) => u.includes("/api/update")).length).toBe(0);
    expect(screen.queryByTestId("update-card")).toBeNull();
    expect(screen.queryByTestId("update-line")).toBeNull();
  });

  it("asks /api/update once per page load across 60 seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const urls = stubFetch(
      () => new Response(JSON.stringify({ enabled: false, installed: "0.13.1" }), { status: 200 }),
    );
    render(<App />);
    await waitFor(() => {
      expect(document.querySelectorAll(".record-row").length).toBe(1);
    });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(urls.filter((u) => u.includes("/api/update")).length).toBe(1);
  });

  it("a never-ending /api/update does not delay the ledger rows", async () => {
    stubFetch(() => new Promise(() => undefined));
    render(<App />);
    await waitFor(() => {
      expect(document.querySelectorAll(".record-row").length).toBe(1);
    });
    expect(screen.queryByText(panelCopy()["status.error"])).toBeNull();
  });

  it.each([401, 403, 500] as const)(
    "/api/update answering %s leaves the records and status shown and no error screen",
    async (status) => {
      stubFetch(
        () =>
          new Response(JSON.stringify({ error: status === 403 ? "scope-missing" : "fault" }), { status }),
      );
      render(<App />);
      await waitFor(() => {
        expect(document.querySelectorAll(".record-row").length).toBe(1);
      });
      expect(screen.queryByText(panelCopy()["status.error"])).toBeNull();
      expect(screen.queryByTestId("passkey-required")).toBeNull();
      fireEvent.click(screen.getByRole("tab", { name: panelCopy()["tab.status"] }));
      expect(await screen.findByTestId("status-view")).toBeTruthy();
      expect(screen.getByTestId("health-decisions")).toBeTruthy();
      expect(screen.queryByTestId("update-card")).toBeNull();
      expect(screen.queryByTestId("update-line")).toBeNull();
      expect(screen.queryByText(panelCopy()["status.error"])).toBeNull();
    },
  );

  it("after the error screen's demo button, no /api/update request", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo) => {
        const url = String(input);
        urls.push(url);
        if (url.includes("reconcile-report")) return new Response("missing", { status: 404 });
        if (url.includes("/api/inventory")) return new Response(JSON.stringify({ inventory: null }), { status: 200 });
        if (url.includes("/healthz")) return new Response(JSON.stringify({ ok: true, decisions: 7, effects: 0 }), { status: 200 });
        if (url.includes("/api/agents")) {
          return new Response(JSON.stringify({ fromMs: T - 86_400_000, toMs: T, unattributed: 0, agents: [] }), { status: 200 });
        }
        if (url.includes("/api/halt")) return new Response(JSON.stringify({ halted: false }), { status: 200 });
        if (url.includes("/api/update")) {
          return new Response(JSON.stringify({ enabled: false, installed: "0.13.1" }), { status: 200 });
        }
        if (url.includes("/api/ledger")) return new Response(JSON.stringify({ error: "fault" }), { status: 500 });
        return new Response("{}", { status: 404 });
      }),
    );
    render(<App />);
    const demo = await screen.findByRole("button", { name: panelCopy()["showDemo"] });
    const before = urls.filter((u) => u.includes("/api/update")).length;
    fireEvent.click(demo);
    await waitFor(() => {
      expect(screen.getByText("SAMPLE SCENARIO")).toBeTruthy();
    });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(urls.filter((u) => u.includes("/api/update")).length).toBe(before);
    expect(screen.queryByTestId("update-card")).toBeNull();
    expect(screen.queryByTestId("update-line")).toBeNull();
  });
});
