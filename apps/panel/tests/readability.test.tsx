// The six panel changes, asked of the screen rather than of a comment.
// A stamp's visible text is the local display. dateTime and title stay the UTC value.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App.tsx";
import { VERIFY_COMMAND, buildAuditPack, mergeRows } from "../src/audit-pack.ts";
import { panelCopy } from "../src/copy.ts";
import { Observatory } from "../src/observatory/Observatory.tsx";
import { loadDemoActions, loadDemoApprovals } from "../src/observatory/demo.ts";
import { OutcomeLabel } from "../src/records/OutcomeLabel.tsx";
import { LocalTime } from "../src/records/LocalTime.tsx";
import { outcomeText } from "../src/records/line.ts";
import { formatMinor } from "../src/records/money.ts";
import { localStamp, utcStamp } from "../src/records/time.ts";
import { Timeline } from "../src/records/Timeline.tsx";
import type { PendingApproval, RailAction } from "../src/rail/types.ts";
import { openAt, setLang } from "./with-lang.ts";

const STAMP_MS = Date.UTC(2026, 8, 7, 16, 53, 21);

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

beforeEach(() => {
  setLang("en");
  openAt("records");
});

function action(partial: {
  ref?: string;
  decision?: "allow" | "deny" | "defer";
  reasonCode?: string;
  timestampMs?: number;
  witnessClass?: string;
  trust?: "env" | "own-key" | null;
}): RailAction {
  return {
    record: {
      claims: {
        subject: "spend",
        decision: partial.decision ?? "allow",
        reasonCode: partial.reasonCode ?? "allow",
        timestampMs: partial.timestampMs ?? STAMP_MS,
        decider: "verax-proxy",
        ref: partial.ref ?? "row-1",
        policyHash: "aa",
        effectHash: null,
      },
    },
    effect: null,
    rule: null,
    finding: null,
    ...(partial.witnessClass ? { witnessClass: partial.witnessClass } : {}),
    ...(partial.trust !== undefined
      ? { trustRoot: { pinned: partial.trust !== null, issuerMatches: null, source: partial.trust } }
      : {}),
  };
}

function approval(status: PendingApproval["status"]): PendingApproval {
  return {
    ref: "row-1",
    requestHash: "ab".repeat(32),
    subject: "spend",
    ruleText: "need approval",
    inputsSummary: { count: 0, ids: [] },
    expiresAtMs: STAMP_MS + 1000,
    status,
    brain: "sample-brain",
  };
}

describe("local time", () => {
  it("shows a local stamp and keeps the UTC value on the time element", () => {
    setLang("en");
    const { unmount } = render(<LocalTime ms={STAMP_MS} />);
    const en = document.querySelector("time");
    expect(en?.getAttribute("datetime")).toBe(utcStamp(STAMP_MS));
    expect(en?.getAttribute("title")).toBe("2026-09-07T16:53:21Z");
    expect(en?.textContent).toBe(localStamp(STAMP_MS, "en"));
    expect(en?.textContent).toMatch(/^\d{1,2} \p{L}+ \d{4}, \d{2}:\d{2}:\d{2}$/u);
    unmount();

    setLang("tr");
    render(<LocalTime ms={STAMP_MS} />);
    const tr = document.querySelector("time");
    expect(tr?.getAttribute("datetime")).toBe("2026-09-07T16:53:21Z");
    expect(tr?.textContent).toBe(localStamp(STAMP_MS, "tr"));
    expect(tr?.textContent).toMatch(/^\d{1,2} \p{L}+ \d{4} \d{2}:\d{2}:\d{2}$/u);
    expect(tr?.textContent).not.toContain(",");
  });

  it("offers a break between the date and the clock without changing the text", () => {
    setLang("tr");
    render(<LocalTime ms={STAMP_MS} breakable />);
    const el = document.querySelector("time");
    expect(el?.querySelector("wbr")).toBeTruthy();
    expect(el?.textContent).toBe(localStamp(STAMP_MS, "tr"));
    expect(el?.getAttribute("datetime")).toBe(utcStamp(STAMP_MS));
  });

  it("keeps milliseconds in the UTC value when the instant has them", () => {
    expect(utcStamp(Date.UTC(2026, 8, 7, 16, 53, 21, 356))).toBe("2026-09-07T16:53:21.356Z");
    expect(utcStamp(Date.UTC(2026, 8, 7, 16, 53, 21, 0))).toBe("2026-09-07T16:53:21Z");
  });

  it("drops the date from strip labels only when every mark falls on one local day", () => {
    // Pinned to Istanbul (UTC+3): 20:30Z and 21:30Z are one UTC day but two
    // local days, so the old UTC-day rule printed bare clocks here.
    const before = process.env.TZ;
    process.env.TZ = "Europe/Istanbul";
    try {
      setLang("tr");
      const action = (ref: string, timestampMs: number) =>
        ({
          record: {
            claims: {
              subject: "spend",
              decision: "allow",
              reasonCode: "allow",
              timestampMs,
              decider: "verax-proxy",
              ref,
              policyHash: "aa",
              effectHash: null,
            },
          },
          effect: null,
          rule: null,
          finding: null,
        }) as unknown as RailAction;
      const labels = () =>
        [...document.querySelectorAll(".timeline-mark time")].map((el) => ({
          text: el.textContent,
          value: el.getAttribute("datetime"),
        }));

      const across = render(
        <Timeline
          actions={[action("a", Date.UTC(2026, 8, 7, 20, 30, 0, 125)), action("b", Date.UTC(2026, 8, 7, 21, 30))]}
          selected={null}
          onSelect={() => {}}
        />,
      );
      expect(labels()).toEqual([
        { text: "7 Eyl 2026 23:30:00", value: "2026-09-07T20:30:00.125Z" },
        { text: "8 Eyl 2026 00:30:00", value: "2026-09-07T21:30:00Z" },
      ]);
      across.unmount();

      render(
        <Timeline
          actions={[action("a", Date.UTC(2026, 8, 7, 20, 0)), action("b", Date.UTC(2026, 8, 7, 20, 30))]}
          selected={null}
          onSelect={() => {}}
        />,
      );
      expect(labels().map((l) => l.text)).toEqual(["23:00:00", "23:30:00"]);
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });
});

describe("outcome labels", () => {
  it("puts the plain label before the code, and the code in the muted face", () => {
    setLang("en");
    const copy = panelCopy();
    render(
      <OutcomeLabel
        copy={copy}
        action={action({ decision: "allow", reasonCode: "approved-by-operator" })}
        pending={[]}
      />,
    );
    expect(document.querySelector(".outcome-plain")?.textContent).toBe("Allowed · approved by an operator");
    expect(document.querySelector(".outcome-code")?.textContent).toBe("allow approved-by-operator");
    expect(document.querySelector(".outcome-label")?.textContent).toBe(
      "Allowed · approved by an operator allow approved-by-operator",
    );
  });

  it("falls back to the code when the table has no row for it", () => {
    setLang("en");
    render(<OutcomeLabel copy={panelCopy()} action={action({ reasonCode: "rule" })} pending={[]} />);
    expect(document.querySelector(".outcome-plain")).toBeNull();
    expect(document.querySelector(".outcome-label")?.textContent).toBe("allow rule");
  });

  it("still ends a resolved defer with the same status word as the column", () => {
    setLang("en");
    const copy = panelCopy();
    const row = action({ decision: "defer", reasonCode: "approval-required" });
    const text = outcomeText(copy, row, [approval("approved")]);
    expect(text.startsWith("Waiting for approval defer approval-required")).toBe(true);
    expect(text.endsWith(copy["status.allow"])).toBe(true);
    expect(text).not.toBe("defer approval-required");
  });
});

describe("status tab", () => {
  it("keeps health, agents, pending and reconcile, and drops the record list and the detail", () => {
    setLang("en");
    const copy = panelCopy();
    render(
      <Observatory
        actions={[action({ witnessClass: "self", trust: "env" })]}
        status="ok"
        demo={false}
        health={{ decisions: 8, effects: 3, lastDecisionMs: STAMP_MS, lock: { held: true } }}
        pending={[]}
        reconcile={null}
        agents={{ fromMs: 1, toMs: 2, agents: [], unattributed: 0 }}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Status" }));
    expect(screen.queryByTestId("rail-records")).toBeNull();
    expect(document.querySelector(".detail-pane")).toBeNull();
    expect(document.querySelector(".record-list")).toBeNull();
    expect(screen.getByTestId("agents")).toBeTruthy();
    expect(screen.getByTestId("pending-approvals")).toBeTruthy();
    expect(document.querySelector(".reconcile-card")).toBeTruthy();

    const decisions = screen.getByTestId("health-decisions");
    expect(decisions.classList.contains("ok")).toBe(true);
    expect(decisions.querySelector(".health-note")?.textContent).toBe(copy["status.note.decisions"]);
    expect(screen.getByTestId("health-effects").classList.contains("ok")).toBe(true);
    expect(screen.getByTestId("health-effects").querySelector(".health-note")?.textContent).toBe(copy["status.note.effects"]);
    expect(screen.getByTestId("health-last").classList.contains("ok")).toBe(true);
    expect(screen.getByTestId("health-last").querySelector(".health-note")?.textContent).toBe(copy["status.note.last"]);
    expect(screen.getByTestId("health-last").textContent).toContain(localStamp(STAMP_MS, "en"));
    expect(screen.getByTestId("health-lock").classList.contains("ok")).toBe(true);
    expect(screen.getByTestId("health-lock").querySelector(".health-note")?.textContent).toBe(copy["status.note.lock.held"]);
    expect(screen.getByTestId("health-witness").classList.contains("attention")).toBe(true);
    expect(screen.getByTestId("health-witness").querySelector(".health-note")?.textContent).toBe(
      copy["status.note.witness.attention"],
    );
    expect(screen.getByTestId("health-pin").classList.contains("ok")).toBe(true);
    expect(screen.getByTestId("health-pin").querySelector(".health-note")?.textContent).toBe(copy["status.note.pin.env"]);
  });

  it("says when a line was not read, and colours an open lock and an own-key pin as attention", () => {
    setLang("en");
    const copy = panelCopy();
    render(
      <Observatory
        actions={[action({ witnessClass: "same-org", trust: "own-key" })]}
        status="ok"
        demo={false}
        health={{ lock: "open" }}
        pending={[]}
        reconcile={null}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Status" }));
    expect(screen.getByTestId("health-decisions").classList.contains("unknown")).toBe(true);
    expect(screen.getByTestId("health-decisions").querySelector(".health-note")?.textContent).toBe(
      copy["status.note.decisions.unknown"],
    );
    expect(screen.getByTestId("health-effects").classList.contains("unknown")).toBe(true);
    expect(screen.getByTestId("health-lock").classList.contains("attention")).toBe(true);
    expect(screen.getByTestId("health-lock").querySelector(".health-note")?.textContent).toBe(copy["status.note.lock.open"]);
    expect(screen.getByTestId("health-witness").classList.contains("ok")).toBe(true);
    expect(screen.getByTestId("health-pin").classList.contains("attention")).toBe(true);
    expect(screen.getByTestId("health-pin").querySelector(".health-note")?.textContent).toBe(copy["status.note.pin.ownKey"]);
  });
});

describe("audit pack", () => {
  it("downloads one JSON file of the rows on screen and does not ask the network", async () => {
    setLang("en");
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-07T22:05:00.000Z"));
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const decisions = [{ claims: { ref: "kept" }, marker: "as-received" }];
    const effects = [{ row: { ref: "fx" }, marker: "effect-as-received" }];
    const blobs: Blob[] = [];
    let filename = "";
    vi.spyOn(URL, "createObjectURL").mockImplementation((obj) => {
      blobs.push(obj as Blob);
      return "blob:pack";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      filename = this.download;
    });

    render(
      <Observatory
        actions={[]}
        status="ok"
        demo
        pending={[]}
        ledgerDecisions={decisions}
        ledgerEffects={effects}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "Black box" }));
    const host = screen.getByTestId("black-box");
    const cx = host.shadowRoot?.querySelector(".cx");
    if (!(cx instanceof HTMLElement)) throw new Error("the black box drew nothing");
    fireEvent.click(within(cx).getByTestId("box-audit"));

    expect(filename).toBe("verax-audit-pack-2026-12-07.json");
    expect(blobs).toHaveLength(1);
    const raw = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(blobs[0]!);
    });
    const pack = JSON.parse(raw) as Record<string, unknown>;
    expect(Object.keys(pack)[0]).toBe("sample");
    expect(pack.sample).toBe("sample data");
    expect(pack.downloadedAt).toBe("2026-12-07T22:05:00Z");
    expect(pack.buildStamp).toBe("panel@0.0.0");
    expect(pack.verify).toBe(VERIFY_COMMAND);
    expect(pack.decisions).toEqual(decisions);
    expect(pack.effects).toEqual(effects);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("drops only an exact repeat, keeps two different rows that share a ref, and omits the sample mark when the ledger is live", () => {
    const first = { claims: { ref: "a" }, n: 1 };
    const other = { claims: { ref: "a" }, n: 2 };
    const extra = { claims: { ref: "b" }, n: 3 };
    expect(mergeRows([first], [{ claims: { ref: "a" }, n: 1 }, other, extra])).toEqual([first, other, extra]);
    const effect = { row: { ref: "e", kind: "effect" } };
    const refused = { row: { ref: "e", kind: "duplicate-effect" } };
    const merged = mergeRows([effect], [{ row: { ref: "e", kind: "effect" } }, refused]);
    expect(merged).toEqual([effect, refused]);
    expect(merged[0]).toBe(effect);
    const live = buildAuditPack({
      demo: false,
      decisions: [first],
      effects: [],
      buildStamp: "panel@0.0.0",
      downloadedAt: new Date("2026-12-07T22:05:00.123Z"),
    });
    expect(live.sample).toBeUndefined();
    expect(Object.keys(live)[0]).toBe("downloadedAt");
    expect(live.downloadedAt).toBe("2026-12-07T22:05:00Z");
    expect(live.verify).toBe("npx -y -p @verax-ai/body verax verify <stateDir>");
  });
});

describe("Turkish sample", () => {
  it("keeps the English sample, and tells the same story in TRY", () => {
    const en = loadDemoActions("en");
    const tr = loadDemoActions("tr");
    expect(en.map((row) => `${row.record.claims.decision} ${row.record.claims.reasonCode} ${row.record.claims.ref}`)).toEqual(
      tr.map((row) => `${row.record.claims.decision} ${row.record.claims.reasonCode} ${row.record.claims.ref}`),
    );
    expect(en.map((row) => row.record)).toEqual(tr.map((row) => row.record));
    expect(en[0]?.rule && "text" in en[0].rule ? en[0].rule.text : "").toBe("Sample spend needs operator approval.");
    expect(tr[0]?.rule && "text" in tr[0].rule ? tr[0].rule.text : "").toBe("Örnek harcama için operatör onayı gerekir.");

    const enApprovals = loadDemoApprovals();
    const trApprovals = loadDemoApprovals("tr");
    expect(enApprovals.map((row) => row.status)).toEqual(trApprovals.map((row) => row.status));
    expect(enApprovals.map((row) => row.ref)).toEqual(trApprovals.map((row) => row.ref));
    expect(enApprovals[0]).toMatchObject({ amount: 24_000, currency: "USD", payee: "example-payee" });
    expect(enApprovals[1]).toMatchObject({ amount: 185_000, currency: "USD", payee: "example-payee" });
    expect(trApprovals[0]).toMatchObject({
      amount: 4_250_000,
      currency: "TRY",
      payee: "Örnek Tedarikçi A.Ş.",
      ruleText: "Örnek harcama için operatör onayı gerekir.",
    });
    expect(trApprovals[1]).toMatchObject({ amount: 18_500_000, currency: "TRY", payee: "Örnek Tedarikçi A.Ş." });
  });

  it("reads every rule of the Turkish sample in Turkish, and leaves the English rules as the fixture has them", () => {
    const ruleText = (row: { rule?: unknown }) =>
      row.rule && typeof row.rule === "object" && "text" in row.rule ? String((row.rule as { text: unknown }).text) : "";
    const en = loadDemoActions("en").map(ruleText).filter((t) => t !== "");
    const tr = loadDemoActions("tr").map(ruleText).filter((t) => t !== "");
    expect(en).toContain("Reading an explanation needs the read scope.");
    expect(tr).toContain("Açıklamayı okumak için okuma kapsamı gerekir.");
    expect(tr.length).toBe(en.length);
    for (const text of tr) expect(text).not.toMatch(/\b(needs|the|scope)\b/);
  });

  it("shows the Turkish sample from ?demo=1&lang=tr and never calls the network", async () => {
    window.history.replaceState({}, "", "/?demo=1&lang=tr&tab=records");
    const fetchMock = vi.fn(async () => {
      throw new Error("the sample asked the network");
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    const money = formatMinor(4_250_000, "TRY", "tr");
    const held = formatMinor(18_500_000, "TRY", "tr");
    await waitFor(() => {
      expect(document.body.textContent).toContain(money);
    });
    expect(document.body.textContent).toContain("Örnek Tedarikçi A.Ş.");
    expect(document.body.textContent).toContain("Örnek harcama için operatör onayı gerekir.");
    expect(document.body.textContent).not.toContain("example-payee");
    expect(document.body.textContent).not.toContain("Sample spend needs operator approval.");
    expect(held).not.toBeNull();
    fireEvent.click(screen.getAllByRole("button", { name: "Kaydı incele" })[0]!);
    await waitFor(() => {
      expect(screen.getByTestId("inspect-failed").textContent).toContain("örnek veri");
    });
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "EN" }));
    await waitFor(() => {
      expect(document.body.textContent).toContain(formatMinor(24_000, "USD", "en"));
    });
    expect(document.body.textContent).toContain("example-payee");
    expect(document.body.textContent).toContain("Sample spend needs operator approval.");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
