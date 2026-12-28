import { cleanup, fireEvent, render } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { StopSwitch } from "../src/StopSwitch.tsx";
import { Observatory } from "../src/observatory/Observatory.tsx";
import { loadDemoActions, loadDemoAgents, loadDemoApprovals } from "../src/observatory/demo.ts";
import type { Readings } from "../src/overview/readings.ts";
import type { RailAction } from "../src/rail/types.ts";
import { openAt, setLang } from "./with-lang.ts";

/**
 * Agents, tools and approvers choose their own names. Whichever screen prints
 * one, a character that draws nothing or turns the text around is written out.
 */
const odd = (name: string): string => `${name}\u202e\u200bx`;
const RAW_ANYWHERE = /[\u202e\u200b]/;
/** What the escape of an escape looks like: a second backslash. */
const TWICE = "\\\\u202e";

const actions: RailAction[] = loadDemoActions("en").map((a) => ({
  ...a,
  inputs: a.inputs
    ? {
        ...a.inputs,
        principal: { ...a.inputs.principal, brain: odd(a.inputs.principal.brain), scopes: a.inputs.principal.scopes.map(odd) },
        inputs: a.inputs.inputs.map((i) => ({ ...i, id: odd(i.id) })),
        ...(a.inputs.approver ? { approver: { ...a.inputs.approver, id: odd(a.inputs.approver.id) } } : {}),
      }
    : a.inputs,
  record: {
    ...a.record,
    // A payment stays a payment: the screen draws the money fields by that word.
    claims: { ...a.record.claims, subject: a.record.claims.subject === "spend" ? "spend" : odd(a.record.claims.subject) },
  },
}));
const pending = loadDemoApprovals("en").map((p) => ({
  ...p,
  brain: odd(p.brain),
  subject: p.subject === "spend" ? "spend" : odd(p.subject),
  ...(typeof p.payee === "string" ? { payee: odd(p.payee) } : {}),
  ...(p.args ? { args: { ...p.args, ...(typeof p.args.payee === "string" ? { payee: odd(p.args.payee) } : {}) } } : {}),
}));
const demoAgents = loadDemoAgents("en");
const agents = { ...demoAgents, agents: demoAgents.agents.map((r) => ({ ...r, brain: odd(r.brain), roster: null })) };
const halted = { halted: true, since: { atMs: 1, by: odd("op"), via: "http" as const } };
const nowMs = pending[0]!.expiresAtMs - 1_000;
const read = <T,>(value: T) => ({ value, atMs: nowMs, failed: null });
const readings: Readings = {
  health: read({ ok: true, decisions: actions.length }),
  halt: read(halted),
  waiting: read({ unread: 0 }),
  today: null,
  sawEmpty: false,
};

const Page = () => (
  <Observatory
    actions={actions}
    status="ok"
    demo={false}
    health={{ ok: true, decisions: actions.length }}
    readings={readings}
    nowMs={nowMs}
    pending={pending}
    agents={agents}
    canApprove
    onApprove={vi.fn()}
  />
);

/** The page and the black box, which draws into a shadow root of its own. */
const roots = (): (HTMLElement | ShadowRoot)[] => [
  document.body,
  ...[...document.querySelectorAll("*")].flatMap((el) => (el.shadowRoot ? [el.shadowRoot] : [])),
];

/** Text, and the attributes a screen reader or a tooltip speaks. */
function said(): string {
  return roots()
    .flatMap((root) => [
      root.textContent ?? "",
      ...[...root.querySelectorAll("*")].flatMap((el) =>
        ["aria-label", "title", "placeholder", "alt"].map((name) => el.getAttribute(name) ?? ""),
      ),
    ])
    .join("\n");
}

const expectWrittenOutOnce = (): void => {
  expect(said()).not.toMatch(RAW_ANYWHERE);
  expect(said()).not.toContain(TWICE);
};

const buttons = (): HTMLButtonElement[] =>
  roots().flatMap((root) => [
    ...root.querySelectorAll<HTMLButtonElement>(root === document.body ? ".obs-main button, .obs-detail button" : "button"),
  ]);

afterEach(() => {
  cleanup();
});

describe("names an agent, a tool or an approver chose", () => {
  for (const tab of ["overview", "records", "box", "status"] as const) {
    for (const lang of ["en", "tr"] as const) {
      it(`are written out on ${tab} (${lang}), whichever row is open`, () => {
        setLang(lang);
        openAt(tab);
        render(<Page />);
        expect(said()).toContain("\\u202e\\u200bx");
        expectWrittenOutOnce();
        // Opening a row, a mark or a group draws names the closed page does not hold.
        for (let i = 0; i < buttons().length && i < 60; i += 1) {
          const button = buttons()[i]!;
          if (button.disabled) continue;
          fireEvent.click(button);
          expectWrittenOutOnce();
        }
      });
    }
  }

  it("are written out by the stop switch", () => {
    setLang("en");
    render(<StopSwitch state={halted} canResume onHalt={vi.fn()} onResume={vi.fn()} />);
    expect(said()).toContain("op\\u202e\\u200bx");
    expectWrittenOutOnce();
  });

  it("stay whole in the record filter: a choice holds the name itself and finds its rows", () => {
    setLang("en");
    openAt("records");
    render(<Page />);
    const rows = (): number => document.querySelectorAll(".record-row").length;
    const [agent, tool] = document.querySelectorAll<HTMLSelectElement>('[data-testid="records-filter"] select');
    for (const [select, nameOf] of [
      [agent!, (a: RailAction) => a.inputs?.principal.brain],
      [tool!, (a: RailAction) => a.record.claims.subject],
    ] as const) {
      const names = new Set(actions.map(nameOf).filter((name) => name !== undefined && RAW_ANYWHERE.test(name)));
      expect(names.size).toBeGreaterThan(0);
      for (const name of names) {
        fireEvent.change(select, { target: { value: name } });
        expect(select.value).toBe(name);
        expect(rows()).toBe(actions.filter((a) => nameOf(a) === name).length);
      }
      fireEvent.change(select, { target: { value: "" } });
      expect(rows()).toBe(actions.length);
    }
  });
});
