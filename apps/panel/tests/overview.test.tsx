import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: async () => ({ id: "AQID" }) }));

import en from "../src/copy/en.json";
import tr from "../src/copy/tr.json";
import { sampleSession } from "../src/door/session.ts";
import { utcDay } from "../src/overview/readings.ts";
import type { PanelSession } from "../src/panel-session.ts";
import { Panel } from "../src/Panel.tsx";
import { openAt, setLang } from "./with-lang.ts";

const START = new Date(2026, 11, 24, 21, 4, 0).getTime();
const TOKEN_FILE = "C:\\Users\\it's me\\verax\\agent.token";
const URL_ = "http://127.0.0.1:8787/mcp";

type Answer = () => [number, unknown] | Promise<[number, unknown]>;
let answers: Record<string, Answer>;
let asked: { path: string; use: string | undefined; signal: AbortSignal | null | undefined }[];
let decisions: number;
let ledger: object[];
let unmounted: () => void;

const held = (n: number, over: object = {}) => ({
  ref: `d-${n}`,
  requestHash: `${n}`.repeat(64).slice(0, 64),
  subject: "spend",
  ruleText: "needs approval",
  inputsSummary: { count: 0, ids: [] },
  amount: 1000,
  currency: "TRY",
  payee: `payee-${n}`,
  bound: true,
  principalBound: true,
  args: { amountMinor: 1000, currency: "TRY", payee: `payee-${n}` },
  expiresAtMs: START + n * 60_000,
  status: "pending",
  brain: "sample-agent",
  ...over,
});
const decision = (ref: string, subject: string, verdict: string, reasonCode: string, over: object = {}) => ({
  claims: { subject, decision: verdict, reasonCode, timestampMs: START, decider: "verax-proxy", ref, requestHash: "a".repeat(64), policyHash: "b".repeat(64), effectHash: null },
  signature: "s",
  ...over,
});
const report = (verification: object) => ({ headHash: "f".repeat(64), verification });

beforeEach(() => {
  vi.useFakeTimers({ now: START, shouldAdvanceTime: true });
  setLang("en");
  openAt("overview");
  decisions = 3;
  ledger = [];
  asked = [];
  answers = {
    "/api/ledger": () => [200, { decisions: ledger, effects: [], approvals: [], readAtMs: Date.now(), principalChecked: true, more: false }],
    "/api/health": () => [200, { ok: true, decisions, effects: 1, lastDecisionMs: START, lock: "held", downstream: [], mode: "installed", connect: { mcpUrl: URL_, tokenFile: TOKEN_FILE } }],
    "/api/agents": () => [200, { fromMs: 0, toMs: Date.now(), agents: [], unattributed: 0, totals: { allowed: 2, denied: 1, deferred: 0 } }],
    "/api/inventory": () => [200, { inventory: null }],
    "/api/halt": () => [200, { halted: false }],
    "/api/update": () => [200, { enabled: false, installed: "0.14.0" }],
  };
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const session = (over: Partial<PanelSession> = {}): PanelSession => ({
  ...sampleSession,
  begin: async () => "ok",
  scopes: () => new Set(["verax:audit", "verax:approve"]),
  sampleHref: "?demo=1",
  fetch: async (path, init, use) => {
    asked.push({ path: `${init?.method ?? "GET"} ${path}`, use, signal: init?.signal });
    const [status, body] = await (answers[`${init?.method ?? "GET"} ${path.split("?")[0]}`] ?? answers[path.split("?")[0]!] ?? (() => [404, { error: "not-found" }]))();
    init?.signal?.throwIfAborted();
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  },
  ...over,
});
const pass = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
async function open(over: Partial<PanelSession> = {}) {
  unmounted = render(<Panel session={session(over)} />).unmount;
  await pass(50);
}
const card = (id: string) => screen.getByTestId(`over-${id}`);
const said = (id: string) => card(id).querySelector(".card-says")!.textContent;
const tone = (id: string) => card(id).className.replace("card ", "");
const press = (name: string, inside: HTMLElement = document.body) => act(async () => void fireEvent.click(within(inside).getByRole("button", { name })));
const reports = () => asked.filter((call) => call.path.startsWith("GET /api/report"));
/** The ledger's answer with these held calls, and the body's clock as it is when it is asked. */
const holds = (approvals: object[], over: object = {}): Answer => () => [200, { decisions: [], effects: [], approvals, readAtMs: Date.now(), principalChecked: true, more: false, ...over }];
/** An answer that comes when the test says so. */
function later(): { answer: Answer; come: (status: number, body: unknown) => Promise<void> } {
  let come: (out: [number, unknown]) => void = () => undefined;
  const coming = new Promise<[number, unknown]>((done) => (come = done));
  return { answer: () => coming, come: (status, body) => act(async () => { come([status, body]); await vi.advanceTimersByTimeAsync(1); }) };
}

describe("the overview", () => {
  it("answers four questions from four readings", async () => {
    await open();
    expect(screen.getAllByRole("heading", { level: 2 }).slice(0, 4).map((h) => h.textContent)).toEqual([en["over.running"], en["over.intact"], en["over.waiting"], en["over.today"]]);
    expect([said("running"), said("intact"), said("waiting"), said("today")]).toEqual([en["over.running.yes"], en["over.intact.never"], en["over.waiting.none"], "Decisions made: 3"]);
    expect([tone("running"), tone("intact"), tone("waiting"), tone("today")]).toEqual(["ok", "unknown", "ok", "ok"]);
    expect(card("today").querySelector("dl")!.textContent).toBe("allowed2refused1left to you0");
    expect(reports()).toEqual([]);
    // The ledger's answer tells what waits. A second list would be of another moment.
    expect(asked.filter((call) => /waiting/.test(call.path))).toEqual([]);
  });

  it("keeps a stop above everything, with who and when", async () => {
    answers["/api/halt"] = () => [200, { halted: true, since: { atMs: START, by: "operator-7", via: "http" } }];
    answers["/api/health"] = () => [500, {}];
    await open();
    expect([said("running"), tone("running")]).toEqual([en["over.running.halted"], "bad"]);
    expect(card("running").textContent).toContain("Stopped by operator-7,");
  });

  it("does not take back a stop for an answer that was asked for before it", async () => {
    await open();
    expect(said("running")).toBe(en["over.running.yes"]);
    const slow = later();
    answers["GET /api/halt"] = slow.answer;
    await pass(5_000);
    const halted = { halted: true, since: { atMs: START, by: "operator", via: "http" } };
    answers["POST /api/halt"] = () => [200, halted];
    answers["GET /api/halt"] = () => [200, halted];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    await slow.come(200, { halted: false });
    expect(said("running")).toBe(en["over.running.halted"]);
    expect(screen.queryByRole("button", { name: en["stop.button"] })).toBeNull();
  });

  it("does not call a body working that takes a question and never answers it", async () => {
    await open();
    expect(tone("running")).toBe("ok");
    for (const path of Object.keys(answers)) {
      answers[path] = () => new Promise((_, no) => asked.at(-1)!.signal!.addEventListener("abort", () => no(new Error("aborted"))));
    }
    await pass(5_000);
    expect(tone("running")).toBe("ok");
    // One wait for all of them, the ledger too.
    await pass(21_000);
    expect([said("running"), tone("running")]).toEqual([en["over.running.silent"], "bad"]);
    expect(tone("waiting")).not.toBe("ok");
    expect(tone("today")).not.toBe("ok");
  });

  it("asks one round after the other, so that an older answer cannot take the place of a newer one", async () => {
    await open();
    const slow = later();
    answers["/api/ledger"] = slow.answer;
    await pass(5_000);
    const round = () => asked.filter((call) => call.path !== "GET /api/halt").length;
    const before = round();
    answers["/api/ledger"] = holds([]);
    await pass(10_000);
    expect(round()).toBe(before);
    await slow.come(200, { decisions: [], effects: [], approvals: [held(1)], readAtMs: START, principalChecked: true, more: false });
    expect(tone("waiting")).toBe("attention");
    await pass(5_000);
    expect(said("waiting")).toBe(en["over.waiting.none"]);
  });

  it("draws the calls that wait as each poll finds them", async () => {
    const more = { decisions: [decision("d-1", "memory.get", "allow", "ok")], newer: "legacy:900:0", older: null };
    answers["/api/ledger"] = holds([], more);
    await open();
    expect(said("waiting")).toBe(en["over.waiting.none"]);
    answers["/api/ledger"] = holds([held(1)], { newer: "legacy:900:0" });
    await pass(5_000);
    expect(asked.map((call) => call.path).join()).toContain("after=legacy%3A900%3A0");
    expect([said("waiting") === en["over.waiting.none"], tone("waiting")]).toEqual([false, "attention"]);
    answers["/api/ledger"] = holds([], { newer: "legacy:900:0" });
    await pass(5_000);
    expect(said("waiting")).toBe(en["over.waiting.none"]);
  });

  it("does not put an older page below rows it was not asked for", async () => {
    openAt("records");
    const page = (subject: string, atMs: number): [number, unknown] => {
      const row = decision(subject, subject, "allow", "ok");
      return [200, { decisions: [{ ...row, claims: { ...row.claims, timestampMs: atMs } }], effects: [], readAtMs: Date.now(), approvals: [], principalChecked: true, older: "legacy:1000", newer: "legacy:9000:0" }];
    };
    const text = () => document.body.textContent;
    answers["/api/ledger"] = () => page("tool.first", START - 10);
    await open();
    for (const replaced of [false, true]) {
      const slow = later();
      answers["/api/ledger"] = slow.answer;
      await press(en["records.older"]);
      if (replaced) {
        // So much was written meanwhile that the newest page does not reach the row before.
        answers["/api/ledger"] = () => page("tool.newest", START);
        await press(en.refresh);
        await pass(10);
        expect(text()).toContain("tool.newest");
      }
      await slow.come(...page(`tool.older-${replaced}`, START - 1_000));
      expect(text()!.includes(`tool.older-${replaced}`)).toBe(!replaced);
    }
    expect(screen.getByRole("button", { name: en["records.older"] })).toBeTruthy();
  });

  it("does not call it working when the body itself says that it is not", async () => {
    answers["/api/health"] = () => [503, { ok: false, decisions: 3, effects: 1, lock: "held" }];
    await open();
    expect(tone("running")).toBe("attention");
  });

  it("shows a stop that was made elsewhere while a ledger is slow to read", async () => {
    await open();
    answers["/api/ledger"] = () => new Promise(() => undefined);
    await pass(5_000);
    answers["/api/halt"] = () => [200, { halted: true, since: { atMs: START, by: "operator-7", via: "cli" } }];
    await pass(5_000);
    expect([said("running"), tone("running")]).toEqual([en["over.running.halted"], "bad"]);
    expect(screen.getByTestId("stop-halted").textContent).toContain("operator-7");
  });

  it("lets the switch say what came of a press that the body failed at", async () => {
    await open();
    answers["POST /api/halt"] = () => [500, { error: "halt-failed", reason: "ENOSPC" }];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    await pass(50);
    expect(screen.getByTestId("stop-bar").textContent).toContain(en["stop.noAnswer"]);
    answers["GET /api/halt"] = () => [200, { halted: true }];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    await pass(50);
    expect(said("running")).toBe(en["over.running.halted"]);
    expect(screen.getByTestId("stop-halted").textContent).not.toContain(en["stop.noAnswer"]);
  });

  it("reads again once, however often it is asked to while a round is out", async () => {
    await open();
    const slow = later();
    answers["/api/ledger"] = slow.answer;
    await pass(5_000);
    const reads = () => asked.filter((call) => call.path.startsWith("GET /api/ledger"));
    const before = reads().length;
    answers["/api/ledger"] = () => [200, { decisions: [], effects: [], readAtMs: Date.now(), approvals: [], principalChecked: true, more: false }];
    // The first one is the page's own, after a press; the reader's come on top of it and count as use.
    answers["POST /api/halt"] = () => [200, { halted: false }];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    for (let n = 0; n < 5; n += 1) await press(en.refresh);
    expect(reads().length).toBe(before);
    await slow.come(200, { decisions: [], effects: [], readAtMs: Date.now(), approvals: [], principalChecked: true, more: false });
    await pass(100);
    expect(reads().slice(before).map((call) => call.use)).toEqual(["use"]);
  });

  it("shows the switch as it is, not as a late answer to a press says", async () => {
    await open();
    const late = later();
    answers["POST /api/halt"] = late.answer;
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    // Meanwhile somebody else has resumed.
    await late.come(200, { halted: true, since: { atMs: START, by: "operator", via: "http" } });
    await pass(50);
    expect(said("running")).toBe(en["over.running.yes"]);
    expect(screen.queryByTestId("stop-halted")).toBeNull();
  });

  it("draws neither state while an answer to a press and a later reading disagree", async () => {
    const stopped = { halted: true, since: { atMs: START, by: "operator", via: "http" } };
    const again = { halted: true, since: { atMs: START + 1, by: "somebody", via: "http" } };
    const cases = [[[{ halted: false }], "over.running.haltUnknown"], [[again], "over.running.haltUnknown"], [[{ halted: false }, null], "over.running.haltUnknown"], [[stopped], "over.running.halted"], [[null], "over.running.halted"]] as const;
    for (const [readings, says] of cases) {
      await open();
      const late = later();
      answers["POST /api/halt"] = late.answer;
      await press(en["stop.button"]);
      await press(en["stop.yes"]);
      // One that could not be read says nothing against the answer.
      for (const reading of readings) {
        answers["GET /api/halt"] = () => [reading ? 200 : 500, reading ?? {}];
        await pass(5_000);
      }
      const meanwhile = readings[0];
      const check = later();
      answers["GET /api/halt"] = check.answer;
      await late.come(200, stopped);
      expect(said("running")).toBe(en[says]);
      expect(screen.queryByTestId("stop-halted") !== null).toBe(says === "over.running.halted");
      await check.come(200, meanwhile ?? stopped);
      expect(said("running")).toBe(en[meanwhile?.halted === false ? "over.running.yes" : "over.running.halted"]);
      unmounted();
      answers["GET /api/halt"] = () => [200, { halted: false }];
    }
  });

  describe("a request that somebody else answered", () => {
    const row = held(1);
    const read = (approval: object = row, over: object = {}) => holds([approval], { decisions: [decision("d-1", "spend", "defer", "approval-required")], ...over });
    const refuses: Answer = () => [500, {}];
    const answer = (says: Answer) => void (answers["/api/ledger"] = says);
    const go = (tab: string) => fireEvent.click(document.getElementById(`tab-${tab}`)!);
    /** What each tab says of it, in one go. */
    const says = () => {
      go("overview");
      const overview = said("waiting");
      go("box");
      const drawn = screen.getByTestId("black-box").shadowRoot!.querySelector(".cx")!;
      const badge = drawn.querySelector("[data-testid=box-badge]")?.textContent;
      const chain = drawn.querySelector("[data-link=approval] p")?.textContent;
      const boxed = drawn.querySelector(".request")!.textContent!;
      go("status");
      const list = screen.getByTestId("pending-approvals");
      const offered = list.querySelectorAll("li").length;
      const none = list.textContent!.includes(en["pending.empty"]);
      go("records");
      const word = document.querySelector(".record-status")!.textContent;
      const detail = document.querySelector(".obs-detail")!.textContent!;
      const behind = [boxed, list.textContent!, detail].map((text) => /The last answer is from/.test(text));
      return { overview, badge, chain, offered, none, word, behind, approve: document.querySelector("[data-testid=record-approve] button") !== null };
    };
    const one = "Requests waiting for your answer: 1";
    const waits = { badge: en["box.badge.waiting"], chain: en["rec.say.approval.waiting"], offered: 1, none: false, word: en["status.defer"], approve: true };
    const closed = { badge: en["box.badge.closed"], chain: en["rec.say.approval.closed"], offered: 0, word: en["status.closed"], approve: false };
    const now = [false, false, false];

    it("no longer waits on any tab from the reading that has the answer, and says of an old reading that it is one", async () => {
      answer(read());
      await open();
      expect(says()).toEqual({ overview: one, ...waits, behind: now });
      // The ledger cannot be read: what is shown is from before, and that is said beside it.
      answer(refuses);
      await pass(5_000);
      expect(says()).toEqual({ overview: one, ...waits, approve: false, behind: [true, true, true] });
      answer(read({ ...row, status: "approved", allowRef: "a-1" }));
      await pass(5_000);
      expect(says()).toEqual({ overview: en["over.waiting.none"], badge: en["box.badge.approved"], chain: en["rec.say.approval.done"], offered: 0, none: true, word: en["status.allow"], behind: now, approve: false });
    });

    it("waits on every tab until the ledger is in", async () => {
      answer(read());
      await open();
      const slow = later();
      answer(slow.answer);
      await pass(5_000);
      expect(says()).toEqual({ overview: one, ...waits, behind: now });
      await slow.come(...(await read({ ...row, status: "approved", allowRef: "a-1" })()));
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], badge: en["box.badge.approved"], offered: 0, none: true, behind: now });
    });

    it("is called expired when the ledger was asked after its time and holds no answer", async () => {
      answer(read());
      await open();
      // Its time runs out where nothing is read. The ledger may hold a yes from before that.
      answer(refuses);
      await pass(65_000);
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], ...closed });
      answer(read());
      await pass(5_000);
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], badge: en["box.badge.expired"], chain: en["rec.say.approval.expired"], word: en["status.expired"], offered: 0, behind: now });
    });

    it("waits for as long as the body's clock says, whatever this computer's clock is", async () => {
      // This clock is ten minutes ahead: by it the time was up before the page was opened.
      const early = { ...row, expiresAtMs: START - 540_000 };
      const behindUs = (approval: object): Answer => () => read(approval, { readAtMs: Date.now() - 600_000 })();
      answer(behindUs(early));
      await open();
      expect(says()).toEqual({ overview: one, ...waits, behind: now });
      // Nor does a ledger that cannot be read end it sooner, or later.
      answer(refuses);
      await pass(50_000);
      expect(says()).toMatchObject({ overview: one, ...waits, approve: false });
      await pass(15_000);
      expect(says()).toMatchObject(closed);
      answer(behindUs(early));
      await pass(5_000);
      expect(says()).toMatchObject({ badge: en["box.badge.expired"], word: en["status.expired"], offered: 0 });
      unmounted();
      // And one that is behind offers no yes that the body would refuse.
      vi.setSystemTime(START);
      answer(() => read(row, { readAtMs: Date.now() + 600_000 })());
      await open();
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], badge: en["box.badge.expired"], word: en["status.expired"], offered: 0 });
    });

    it.each([undefined, null, "1", 1e400])("is no reading without the time it was read at: %s", async (readAtMs) => {
      answer(read());
      await open();
      // JSON has no word for the last of them: what comes is the number that is too large.
      const text = async () => JSON.stringify((await read(row, { readAtMs: "T" })())[1]).replace('"T"', readAtMs === 1e400 ? "1e400" : JSON.stringify(readAtMs) ?? "null");
      answer(async () => [200, await text()]);
      await pass(5_000);
      expect(says()).toEqual({ overview: one, ...waits, approve: false, behind: [true, true, true] });
    });

    it("waits until its time where the body is slow to read, whatever the clocks were before", async () => {
      // This clock is a minute behind, and is then set right.
      answer(() => read({ ...row, status: "approved", allowRef: "a-0" }, { readAtMs: Date.now() + 60_000 })());
      await open();
      vi.setSystemTime(Date.now() + 60_000);
      const slow = later();
      answer(slow.answer);
      await pass(13_000);
      const soon = { ...row, expiresAtMs: Date.now() + 7_000 };
      await slow.come(...(await read(soon)()));
      answer(later().answer);
      await pass(6_000);
      expect(says()).toEqual({ overview: one, ...waits, behind: now });
      await pass(2_000);
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], ...closed });
    });

    it.each(["silent", "refused"])("is offered nowhere from when the ledger could not be read, however slow the rest of the round is: %s", async (how) => {
      answer(read());
      await open();
      const offers = () => {
        go("overview");
        const asks = within(card("waiting")).queryByRole("button", { name: en["approve.button"] }) !== null;
        const { approve, behind } = says();
        return { asks, approve, behind };
      };
      expect(offers()).toEqual({ asks: true, approve: true, behind: now });
      for (const path of ["/api/agents", "/api/health", "/api/inventory"]) answers[path] = later().answer;
      answer(how === "refused" ? refuses : () => Promise.reject(new TypeError("no answer")));
      await pass(5_000);
      expect(offers()).toEqual({ asks: false, approve: false, behind: [true, true, true] });
    });

    it.each([false, true])("no longer waits from when the ledger has the answer, however slow the rest of the round is: more than one page came, %s", async (more) => {
      answer(read());
      await open();
      for (const path of ["/api/agents", "/api/health", "/api/inventory"]) answers[path] = later().answer;
      answer(read({ ...row, status: "approved", allowRef: "a-1" }, more ? { more, decisions: [decision("d-7", "tool", "allow", "ok")] } : {}));
      await pass(5_000);
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], badge: en["box.badge.approved"], offered: 0, none: true, approve: false, behind: now });
    });

    it("can be asked about again on the same tab after a press that approved nothing", async () => {
      const place = { overview: () => card("waiting"), status: () => screen.getByTestId("pending-approvals"), records: () => screen.getByTestId("record-approve"), box: () => screen.getByTestId("black-box").shadowRoot!.querySelector<HTMLElement>(".request")! };
      answers["/api/approve/challenge"] = () => [500, {}];
      answer(read({ ...row, expiresAtMs: START + 3_600_000 }));
      await open();
      for (const [tab, inside] of Object.entries(place)) {
        go(tab);
        for (let n = 0; n < 2; n += 1) {
          await press(en["approve.button"], inside());
          await press(en["approve.yes"], inside());
          await pass(100);
          expect(inside().textContent, tab).toContain("Not approved: http-500");
        }
        // What came of the press before is not said of the next one.
        await press(en["approve.button"], inside());
        expect(inside().textContent, tab).not.toContain("Not approved");
        await press(en["approve.no"], inside());
      }
    });

    it("follows this computer's clock when that is set right", async () => {
      const late = { ...row, expiresAtMs: START + 3_600_000 };
      let behindMs = 1_800_000;
      answer(() => read(late, { readAtMs: Date.now() + behindMs })());
      await open();
      expect(says()).toMatchObject({ overview: one, ...waits });
      // Half an hour behind, and then not any more: what was known of the difference is not kept.
      vi.setSystemTime(Date.now() + behindMs);
      behindMs = 0;
      await pass(6_000);
      await pass(900_000);
      expect(says()).toMatchObject({ overview: one, ...waits });
    });

    it("is offered on no tab from an old list, and an open question is not sent from one", async () => {
      answer(read());
      await open();
      const place = { overview: () => card("waiting"), status: () => screen.getByTestId("pending-approvals"), records: () => screen.getByTestId("record-approve"), box: () => screen.getByTestId("black-box").shadowRoot!.querySelector<HTMLElement>(".request")! };
      const button = (inside: HTMLElement, name: string) => within(inside).queryByRole("button", { name }) as HTMLButtonElement | null;
      for (const [tab, inside] of Object.entries(place)) {
        go(tab);
        await press(en["approve.button"], inside());
        expect(button(inside(), en["approve.yes"])!.disabled, tab).toBe(false);
        answer(refuses);
        await pass(5_000);
        expect(button(inside(), en["approve.yes"])!.disabled, tab).toBe(true);
        await press(en["approve.no"], inside());
        expect(button(inside(), en["approve.button"]), tab).toBeNull();
        answer(read());
        await pass(5_000);
        expect(button(inside(), en["approve.button"]), tab).not.toBeNull();
      }
    });

    it("is counted beside its agent for as long as it waits, and no longer", async () => {
      // The body counts the rows of its file, one whose time is up among them.
      const agent = (brain: string, pending: number) => ({ brain, decisions: 1, allowed: 0, denied: 0, deferred: 1, pending, lastMs: START, roster: null });
      answers["/api/agents"] = () => [200, { fromMs: 0, toMs: Date.now(), agents: [agent("other-agent", 3), agent("sample-agent", 1)], unattributed: 0 }];
      answer(read());
      openAt("status");
      await open();
      const counts = () => [...screen.getByTestId("agents").querySelectorAll(".agent-row")].map((tr) => [tr.children[0]!.textContent, tr.children[5]!.textContent]);
      expect(counts()).toEqual([["sample-agent", "1"], ["other-agent", "0"]]);
      await pass(66_000);
      expect(counts()).toEqual([["other-agent", "0"], ["sample-agent", "0"]]);
    });

    it("is counted beside no agent where the list could not be read, or not whole", async () => {
      const agent = { brain: "sample-agent", decisions: 1, allowed: 0, denied: 0, deferred: 1, pending: 1, lastMs: START, roster: null };
      answers["/api/agents"] = () => [200, { fromMs: 0, toMs: Date.now(), agents: [agent], unattributed: 0 }];
      const counted = () => [screen.getByTestId("agents").querySelector(".agent-row")!.children[5]!.textContent, screen.getByTestId("agents").querySelector(".agents-group")!.textContent!.split(" · ").at(-1)];
      answer(refuses);
      openAt("status");
      await open();
      expect(counted()).toEqual(["—", "— pending"]);
      for (const [says, n] of [[read(), "1"], [refuses, "—"], [read(row, { unreadLines: 1 }), "—"], [read(), "1"]] as const) {
        answer(says);
        await pass(5_000);
        expect(counted()).toEqual([n, `${n} pending`]);
      }
    });

    it("is not listed beside a sentence that there is no agent", async () => {
      openAt("status");
      await open();
      expect(screen.getByTestId("agents").textContent).toContain(en["agents.empty"]);
      const slow = later();
      answers["/api/agents"] = slow.answer;
      answer(read());
      await pass(5_000);
      expect(screen.getByTestId("pending-approvals").querySelectorAll("li").length).toBe(1);
      expect(screen.queryByTestId("agents")).toBeNull();
      const agent = { brain: "sample-agent", decisions: 1, allowed: 0, denied: 0, deferred: 1, pending: 1, lastMs: START, roster: null };
      await slow.come(200, { fromMs: 0, toMs: Date.now(), agents: [agent], unattributed: 0 });
      expect(screen.getByTestId("agents").textContent).toContain("sample-agent");
    });

    it.each([
      ["a held call alone", { decisions: [] }],
      ["a call that was let through", { approvals: [], decisions: [decision("d-1", "memory.get", "allow", "ok")] }],
    ])("ends the welcome from when the ledger has it, though the count of the records is still none: %s", async (_what, over) => {
      decisions = 0;
      await open();
      expect(screen.queryByTestId("over-welcome")).not.toBeNull();
      answers["/api/health"] = later().answer;
      answer(read(row, over));
      await pass(5_000);
      expect(screen.queryByTestId("over-welcome")).toBeNull();
      expect([said("waiting"), said("intact")]).toEqual(["approvals" in over ? en["over.waiting.none"] : one, en["over.intact.never"]]);
    });

    it("counts for today what the body counted, whatever date a row on the page has", async () => {
      // Written while this computer's clock was ahead: the body leaves it out of today for as long as today lasts.
      const none = { fromMs: 0, toMs: START, agents: [], unattributed: 0, totals: { allowed: 0, denied: 0, deferred: 0 } };
      answers["/api/agents"] = () => [200, none];
      const first = decision("d-1", "tool", "allow", "ok");
      answer(read({ ...row, status: "approved", allowRef: "a-1" }, { decisions: [{ ...first, claims: { ...first.claims, timestampMs: START + 86_400_000 } }] }));
      await open();
      await pass(5_000);
      expect(said("today")).toBe(en["over.today.none"]);
    });

    it.each([
      [{ error: "expired" }, en["approve.expired"], en["status.expired"]],
      [{ error: "already-resolved" }, en["approve.ended"], en["status.closed"]],
      [{ error: "already-resolved", allowRef: "a-7" }, en["approve.already"].replace("{ref}", "a-7"), en["status.allow"]],
    ])("is over on every tab once the body has said so to a press: %j", async (refusal, sentence, word) => {
      answers["/api/approve/challenge"] = () => [200, { challenge: "AQID", rpId: "localhost", allowCredentials: [{ id: "AQID", type: "public-key" }] }];
      answers["/api/approve"] = () => [409, refusal];
      const list = () => screen.getByTestId("pending-approvals");
      for (const [tab, inside] of [["overview", () => card("waiting")], ["status", list]] as const) {
        answer(read());
        await open();
        go(tab);
        // The next reading takes long. What the body said to the press is known on every tab already.
        answer(later().answer);
        await press(en["approve.button"], inside());
        await press(en["approve.yes"], inside());
        await pass(100);
        expect(says()).toMatchObject({ overview: en["over.waiting.none"], offered: 0, word, approve: false, behind: now });
        // Which call it was stands in the same line, and the line is the same wherever it is read.
        for (const [at, where] of [["overview", () => card("waiting")], ["status", list], ["box", () => screen.getByTestId("black-box").shadowRoot!]] as const) {
          go(at);
          const line = where().querySelector("[data-testid=approve-outcome]")!;
          const parts = [Date.parse(line.querySelector("time")!.dateTime) >= START, line.textContent!.includes(row.payee), line.textContent!.endsWith(` · ${sentence}`)];
          expect(parts, `${tab}, ${at}`).toEqual([true, true, true]);
        }
        unmounted();
      }
    });

    it.each(["on the overview", "by somebody else"])("does not say of a call approved %s what came of the one before", async (how) => {
      answers["/api/approve/challenge"] = () => [200, { challenge: "AQID", rpId: "localhost", allowCredentials: [{ id: "AQID", type: "public-key" }] }];
      answers["/api/approve"] = () => [409, { error: "expired" }];
      const box = () => screen.getByTestId("black-box").shadowRoot!;
      const over = { ...row, status: "expired" };
      const next = held(2, { expiresAtMs: START + 3_600_000 });
      answer(read());
      await open();
      go("status");
      await press(en["approve.button"], screen.getByTestId("pending-approvals"));
      await press(en["approve.yes"], screen.getByTestId("pending-approvals"));
      answer(holds([over, next], { decisions: [decision(row.ref, "spend", "defer", "approval-required"), decision("d-2", "spend", "defer", "approval-required")] }));
      await pass(5_000);
      // Beside the next one, which waits, it stands with the name of its own, and as one that is over.
      go("box");
      expect(box().querySelector("[data-testid=approve-outcome]")!.textContent).toContain(row.payee);
      expect(box().querySelector("[data-testid=approve-outcome]")!.textContent).toMatch(new RegExp(`^${en["approve.over"]} · `));
      if (how === "on the overview") {
        go("overview");
        // The next press takes the place of the last one, also when nothing comes of it.
        answers["/api/approve"] = () => [500, {}];
        await press(en["approve.button"], card("waiting"));
        await press(en["approve.yes"], card("waiting"));
        await pass(100);
        expect(card("waiting").textContent).not.toContain(en["approve.expired"]);
        answers["/api/approve"] = () => [200, { allowRef: "a-2" }];
        await press(en["approve.button"], card("waiting"));
        await press(en["approve.yes"], card("waiting"));
      }
      answer(holds([over, { ...next, status: "approved", allowRef: "a-2" }], { decisions: [decision("d-2", "spend", "defer", "approval-required")] }));
      await pass(5_000);
      go("box");
      expect(box().querySelector("[data-testid=box-badge]")!.textContent).toBe("Approved");
      expect(box().textContent).not.toContain(en["approve.expired"]);
      go("status");
      const line = screen.getByTestId("approve-outcome").textContent!;
      expect([line.includes("payee-2"), line.includes(en["approve.expired"])]).toEqual(how === "on the overview" ? [true, false] : [false, true]);
    });

    it("says what came of a press in the language the page is in now", async () => {
      answers["/api/approve/challenge"] = () => [200, { challenge: "AQID", rpId: "localhost", allowCredentials: [{ id: "AQID", type: "public-key" }] }];
      answers["/api/approve"] = () => [200, { allowRef: "a-1" }];
      answer(read());
      await open();
      await press(en["approve.button"], card("waiting"));
      await press(en["approve.yes"], card("waiting"));
      await pass(100);
      const line = () => within(card("waiting")).getByTestId("approve-outcome").textContent!;
      expect(line()).toContain(en["approve.done"].replace("{ref}", "a-1"));
      await press("TR");
      expect(line()).toContain(tr["approve.done"].replace("{ref}", "a-1"));
    });

    it("still waits when its row does not match what was signed, and is not offered on the overview", async () => {
      answer(read({ ...row, bound: false }));
      await open();
      await pass(10_000);
      expect(says()).toMatchObject({ overview: en["over.waiting.none"], badge: en["box.badge.waiting"], word: en["status.defer"], offered: 1 });
    });

    it.each([true, false])("is not offered past its time where the ledger never answers: own listener %s", async (ownListener) => {
      answer(read());
      await open({ ownListener });
      expect(says()).toEqual({ overview: one, ...waits, behind: now });
      answer(later().answer);
      await pass(65_000);
      expect(says()).toMatchObject(closed);
    });

    it.each(["first", "next"])("counts the age of what is shown from when it came, not from when the slowest card of the round did: %s round", async (round) => {
      answer(read());
      const slow = later();
      const agents = answers["/api/agents"]!;
      if (round === "next") {
        await open();
        answers["/api/agents"] = slow.answer;
        await pass(5_000);
      } else {
        answers["/api/agents"] = slow.answer;
        await open();
      }
      await pass(18_000);
      await slow.come(...(await agents()));
      expect(said("waiting")).toBe(one);
      answer(refuses);
      await pass(45_000);
      expect(card("waiting").querySelector(".card-behind")!.textContent).toContain("The last answer is from 1m ago");
      go("status");
      expect(screen.getByTestId("pending-approvals").textContent).toContain("The last answer is from 1m ago");
    });
  });

  it("does not take an answer from before a press for the state after it", async () => {
    await open();
    const before = later();
    answers["GET /api/halt"] = before.answer;
    await pass(5_000);
    answers["GET /api/halt"] = later().answer;
    answers["POST /api/halt"] = () => [200, { halted: true, since: { atMs: START, by: "operator", via: "http" } }];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    await pass(50);
    expect(screen.queryByTestId("stop-halted")).not.toBeNull();
    await before.come(200, { halted: false });
    expect(screen.queryByTestId("stop-halted")).not.toBeNull();
  });

  it("does not bring back what was said of a press when the state it was made in comes back", async () => {
    await open();
    answers["POST /api/halt"] = () => [500, { error: "halt-failed" }];
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    await pass(50);
    expect(document.body.textContent).toContain(en["stop.noAnswer"]);
    for (const halted of [true, false]) {
      answers["GET /api/halt"] = () => [200, { halted }];
      await pass(5_000);
      expect(document.body.textContent).not.toContain(en["stop.noAnswer"]);
    }
  });

  it("does not draw what was read before an approval was answered", async () => {
    answers["/api/approve/challenge"] = () => [200, { challenge: "AQID", rpId: "localhost", allowCredentials: [{ id: "AQID", type: "public-key" }] }];
    answers["/api/approve"] = () => [200, { allowRef: "a-1" }];
    const page = (subject: string, ...rows: object[]) => holds(rows, { decisions: [decision(subject, subject, "allow", "ok")] });
    answers["/api/ledger"] = page("tool.first", held(1));
    await open();
    const slow = later();
    answers["/api/ledger"] = slow.answer;
    await pass(5_000);
    await press(en["approve.button"], card("waiting"));
    await press(en["approve.yes"], card("waiting"));
    answers["/api/ledger"] = later().answer;
    await slow.come(...(await page("tool.before", held(1), held(2))()));
    // Nor is the call still said to wait: the body has said that it does not.
    expect(said("waiting")).toBe(en["over.waiting.none"]);
    expect(card("waiting").textContent).toContain(en["approve.done"].replace("{ref}", "a-1"));
    fireEvent.click(document.getElementById("tab-status")!);
    expect(screen.getByTestId("pending-approvals").textContent).toContain(en["pending.empty"]);
    fireEvent.click(document.getElementById("tab-records")!);
    expect(document.body.textContent).toContain("tool.first");
    expect(document.body.textContent).not.toContain("tool.before");
  });

  it("offers no yes for a call that the ledger says is not waiting any more", async () => {
    for (const status of ["pending", "approved", "expired"]) {
      answers["/api/ledger"] = () => [200, { decisions: [], effects: [], readAtMs: Date.now(), approvals: [held(1, { status })], principalChecked: true, more: false }];
      await open();
      expect(within(card("waiting")).queryAllByRole("button", { name: en["approve.button"] }), status).toHaveLength(status === "pending" ? 1 : 0);
      cleanup();
    }
  });

  it("offers the stop also when the body cannot say whether it is stopped", async () => {
    answers["GET /api/halt"] = () => [500, { error: "fault" }];
    answers["POST /api/halt"] = () => [200, { halted: true, since: { atMs: START, by: "operator", via: "http" } }];
    await open();
    expect(said("running")).toBe(en["over.running.haltUnknown"]);
    await press(en["stop.button"]);
    await press(en["stop.yes"]);
    expect(asked.map((call) => call.path)).toContain("POST /api/halt");
    // Nor is the last state known drawn as the one it is in.
    expect(said("running")).toBe(en["over.running.haltUnknown"]);
    expect(screen.queryByTestId("stop-halted")).toBeNull();
  });

  it.each([["installed", "over.silent.how"], [null, "over.silent.how"], ["local", "over.silent.how.local"]] as const)("says that the body has gone, what to do, and how old the rest is, on every tab: %s", async (mode, how) => {
    answers["/api/health"] = () => [200, { ok: true, decisions, effects: 1, lock: "held", mode }];
    await open();
    const gone = () => Promise.reject(new TypeError("network"));
    for (const path of Object.keys(answers)) answers[path] = gone;
    await pass(5_000);
    await pass(60_000);
    expect([said("running"), tone("running")]).toEqual([en["over.running.silent"], "bad"]);
    expect(card("running").textContent).toContain(en[how]);
    // No made-up records beside a body that has gone.
    expect(screen.queryByText(en.showDemo)).toBeNull();
    for (const id of ["running", "waiting", "today"]) expect(card(id).querySelector(".card-behind")!.textContent).toMatch(/^This cannot be read right now\. The last answer is from 1m ago\.$/);
    expect([said("today"), tone("today"), tone("waiting")]).toEqual(["Decisions made: 3", "unknown", "unknown"]);
    for (const tab of ["records", "box", "status"]) {
      fireEvent.click(document.getElementById(`tab-${tab}`)!);
      expect(screen.getByTestId("strip-silent").textContent).toBe(`${en["over.silent"]} ${en[how]}`);
    }
  });

  it("says of a question that never had an answer that it could not be read", async () => {
    answers["/api/ledger"] = () => [500, {}];
    answers["/api/agents"] = () => [200, { fromMs: 0, toMs: Date.now(), agents: [], unattributed: 0 }];
    await open();
    for (const id of ["waiting", "today"]) expect([said(id), tone(id)]).toEqual([en["over.unread"], "unknown"]);
  });

  it("does not say that nothing waits when the ledger's answer has no list of it", async () => {
    answers["/api/ledger"] = holds([], { approvals: undefined });
    await open();
    expect([said("waiting"), tone("waiting")]).toEqual([en["over.unread"], "unknown"]);
    // Nor does it take away what the reading before it listed.
    answers["/api/ledger"] = holds([held(1)]);
    await pass(5_000);
    answers["/api/ledger"] = holds([], { approvals: undefined });
    await pass(5_000);
    expect([said("waiting"), tone("waiting")]).toEqual(["Requests waiting for your answer: 1", "unknown"]);
    fireEvent.click(document.getElementById("tab-status")!);
    expect(screen.getByTestId("pending-approvals").textContent).not.toContain(en["pending.empty"]);
  });

  it("counts what it could read, and says so, where lines could not be read", async () => {
    answers["/api/ledger"] = holds([], { unreadLines: 2 });
    answers["/api/agents"] = () => [200, { fromMs: 0, toMs: Date.now(), agents: [], unattributed: 0, totals: { allowed: 0, denied: 0, deferred: 0 }, ledgerUnreadLines: 1 }];
    await open();
    expect([said("waiting"), said("today")]).toEqual(["Requests waiting for your answer, by the lines that could be read: 0", "Decisions made: at least 0"]);
    expect([tone("waiting"), tone("today")]).toEqual(["attention", "attention"]);
  });

  it("asks for the reader's day, and for the body's when that is another one", async () => {
    await open();
    const midnight = new Date(2026, 11, 24).getTime();
    const days = () => asked.filter((call) => call.path.includes("/api/agents?")).map((call) => Number(call.path.split("from=")[1]));
    expect(days()).toEqual([midnight]);
    asked = [];
    // The body's clock is past midnight already.
    answers["/api/agents"] = () => [200, { fromMs: 0, toMs: new Date(2026, 11, 25, 0, 1).getTime(), agents: [], unattributed: 0, totals: { allowed: 0, denied: 0, deferred: 0 } }];
    await pass(5_000);
    expect(days()).toEqual([midnight, new Date(2026, 11, 25).getTime()]);
    expect(new Set(asked.filter((call) => call.path.includes("/api/agents?")).map((call) => call.signal)).size).toBe(1);
    expect(said("today")).toBe(en["over.today.none"]);
  });

  it.each([["local", true], ["installed", false], [null, false], [undefined, false]])("says on every tab whose account the records are in, for a set-up of this account: %s", async (mode, shown) => {
    answers["/api/health"] = () => [200, { ok: true, decisions, effects: 1, lock: "held", mode }];
    await open();
    for (const tab of ["overview", "records", "box", "status"]) {
      fireEvent.click(document.getElementById(`tab-${tab}`)!);
      expect(screen.queryByTestId("strip-local")?.textContent ?? null).toBe(shown ? en["over.local"] : null);
    }
  });
});

describe("the check of the records", () => {
  it("asks the body once for the whole ledger, and says consistent for its answer alone", async () => {
    await open();
    const slow = later();
    answers["/api/report"] = slow.answer;
    // Twice, before the page has drawn the first one: the button is still there to press.
    const check = screen.getByRole("button", { name: en["over.intact.do"] });
    await act(async () => [check, check].forEach((each) => each.click()));
    expect(reports().map(({ path, use }) => [path, use])).toEqual([[`GET /api/report?from=${utcDay(START)}&to=${utcDay(START)}&format=json`, "use"]]);
    await pass(61_000);
    expect(said("intact")).toBe(en["over.intact.running"]);
    expect(within(card("intact")).getByRole("timer").textContent).toMatch(/^1:0[01]$/);
    expect((screen.getByRole("button", { name: en["files.report.get"] }) as HTMLButtonElement).disabled).toBe(true);
    await slow.come(200, report({ ok: true, problems: [] }));
    expect(said("intact")).toMatch(/^The records that were read are consistent with each other\. \(/);
    expect([tone("intact"), reports().length]).toEqual(["ok", 1]);
    expect(card("intact").textContent).toContain("f".repeat(64));
    // The body does not say which moment it read, so the page names the one it knows: when it asked.
    const times = [...card("intact").querySelectorAll("time")].map((at) => Date.parse(at.dateTime.replace(" UTC", "Z").replace(" ", "T")));
    expect(times.length).toBe(2);
    for (const at of times) expect(Math.abs(at - START)).toBeLessThan(2_000);
    expect(card("intact").textContent).toContain(en["over.intact.after"]);
    // The next check is under way: nothing of the last one stands beside it.
    answers["/api/report"] = later().answer;
    await press(en["over.intact.again"]);
    expect(said("intact")).toBe(en["over.intact.running"]);
    expect(card("intact").querySelector("time")).toBeNull();
    expect(card("intact").textContent).not.toContain("f".repeat(64));
    await press(en["over.cancel"]);
    expect(card("intact").querySelectorAll("time").length).toBe(2);
  });

  it("can be asked for from when a stop is in the ledger, though the count of the records is still none", async () => {
    decisions = 0;
    await open();
    answers["/api/health"] = later().answer;
    ledger = [decision("s-1", "verax.halt", "allow", "operator-halt")];
    await pass(5_000);
    expect(said("intact")).toBe(en["over.intact.never"]);
    expect(screen.getByRole("button", { name: en["over.intact.do"] })).toBeTruthy();
    expect(screen.queryByTestId("over-first")).toBeNull();
  });

  it.each([
    [200, report({ ok: false, problems: ["ledger-unsettled"] }), "over.intact.unsettled"],
    [200, report({ ok: false, problems: ["signature-invalid"] }), "over.intact.notShown"],
    [200, { headHash: null }, "over.noReport.failed"],
    [200, "<html>", "over.noReport.failed"],
    [500, { error: "report-failed" }, "over.noReport.failed"],
    [503, { error: "busy" }, "over.noReport.busy"],
    [503, { error: "closing" }, "over.noReport.closing"],
    [503, { error: "report-too-slow" }, "over.noReport.too-slow"],
    [404, {}, "over.noReport.failed"],
  ] as [number, unknown, keyof typeof en][])("says what came of it: %s %j", async (status, body, key) => {
    answers["/api/report"] = () => [status, body];
    await open();
    await press(en["over.intact.do"]);
    expect(said("intact")).toBe(en[key]);
    expect(card("intact").textContent).not.toContain(en["over.intact.consistent"]);
    expect(card("intact").textContent).not.toContain(en["over.intact.after"]);
    expect(within(card("intact")).getByRole("button", { name: en["over.intact.again"] })).toBeTruthy();
  });

  it("names the classes of what is wrong under the details", async () => {
    answers["/api/report"] = () => [200, report({ ok: false, problems: ["signature-invalid", "x\u202ey"] })];
    await open();
    await press(en["over.intact.do"]);
    const named = [...card("intact").querySelectorAll("details li code")].map((code) => code.textContent);
    expect(named).toEqual(["f".repeat(64), "signature-invalid", "x\\u202ey"]);
    // A check that found something wrong need not have come to the end of the ledger.
    const day = (key: "over.intact.day" | "over.intact.day.asked") => en[key].replace("{day}", utcDay(Date.now()));
    expect(card("intact").textContent).toContain(day("over.intact.day.asked"));
    answers["/api/report"] = () => [200, report({ ok: true, problems: [] })];
    await press(en["over.intact.again"]);
    expect(card("intact").textContent).toContain(day("over.intact.day"));
  });

  it("stops the request when told to, and leaves the last outcome standing", async () => {
    answers["/api/report"] = () => [200, report({ ok: true, problems: [] })];
    await open();
    await press(en["over.intact.do"]);
    const slow = later();
    answers["/api/report"] = slow.answer;
    await press(en["over.intact.again"]);
    await press(en["over.cancel"]);
    expect(reports()[1]!.signal!.aborted).toBe(true);
    expect(said("intact")).toMatch(/^The records that were read are consistent/);
    // What the stopped one would have said is not taken for an answer, and the next one can be asked for.
    await slow.come(200, report({ ok: false, problems: ["signature-invalid"] }));
    expect(said("intact")).toMatch(/^The records that were read are consistent/);
    await press(en["over.intact.again"]);
    expect(reports().length).toBe(3);
  });

  it("ends the request with the page", async () => {
    answers["/api/report"] = later().answer;
    await open();
    await press(en["over.intact.do"]);
    unmounted();
    expect(reports()[0]!.signal!.aborted).toBe(true);
  });
});

describe("the files somebody else is given", () => {
  it("downloads the report of the days asked for, and says so", async () => {
    const saved: string[] = [];
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => undefined }));
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { saved.push(this.download); });
    answers["/api/report"] = () => [200, "<!doctype html>"];
    await open();
    const files = screen.getByTestId("files");
    const today = utcDay(START);
    expect([...files.querySelectorAll("input")].map((input) => input.value)).toEqual([`${today.slice(0, 8)}01`, today]);
    fireEvent.change(within(files).getByLabelText(en["files.from"]), { target: { value: "2026-12-02" } });
    await press(en["files.report.get"]);
    expect(reports().map(({ path, use }) => [path, use])).toEqual([[`GET /api/report?from=2026-12-02&to=${today}&format=html`, "use"]]);
    expect(saved).toEqual([`verax-report-2026-12-02-to-${today}.html`]);
    expect(screen.getByTestId("files-said").textContent).toBe(en["files.report.saved"]);
    fireEvent.change(within(files).getByLabelText(en["files.from"]), { target: { value: "2026-12-30" } });
    expect((screen.getByRole("button", { name: en["files.report.get"] }) as HTMLButtonElement).disabled).toBe(true);
    expect(within(files).getByRole("alert").textContent).toBe(en["files.order"]);
  });

  it("offers both, with what is in each, on the overview and in the black box", async () => {
    await open();
    const words = [en["files.report.scope"], en["files.pack.scope"], en["box.audit"], en["files.report.get"]];
    for (const word of words) expect(screen.getByTestId("files").textContent).toContain(word);
    fireEvent.click(document.getElementById("tab-box")!);
    await pass(50);
    const box = screen.getByTestId("black-box").shadowRoot!.textContent;
    for (const word of words) expect(box).toContain(word);
  });

  it("sends a page whose body makes no report to the terminal, for the check as for the file", async () => {
    await open({ ownListener: false });
    expect(said("intact")).toBe(en["over.intact.terminal"]);
    expect(within(card("intact")).queryByRole("button")).toBeNull();
    expect(screen.getByTestId("files").textContent).toContain(en["files.report.terminal"]);
    expect(screen.queryByRole("button", { name: en["files.report.get"] })).toBeNull();
    expect(asked.filter((call) => /waiting|report/.test(call.path))).toEqual([]);
  });
});

describe("what waits for a yes", () => {
  it("shows the three that run out first, and sends the rest to the status tab", async () => {
    answers["/api/ledger"] = holds([5, 3, 1, 4, 2].map((n) => held(n)));
    await open();
    expect([said("waiting"), tone("waiting")]).toEqual(["Requests waiting for your answer: 5", "attention"]);
    const rows = [...screen.getByTestId("over-held").querySelectorAll("li")].map((li) => li.textContent);
    expect(rows.map((text) => /payee-\d/.exec(text!)?.[0])).toEqual(["payee-1", "payee-2", "payee-3"]);
    expect(within(card("waiting")).getAllByRole("button", { name: en["approve.button"] }).length).toBe(3);
    await press("Show all 5");
    expect(document.getElementById("tab-status")!.getAttribute("aria-selected")).toBe("true");
  });

  it("offers no yes on an old list", async () => {
    answers["/api/ledger"] = holds([held(1), held(2)]);
    await open();
    const buttons = () => [...screen.getByTestId("over-held").querySelectorAll("li")].map((li) => li.querySelectorAll("button").length);
    expect(buttons()).toEqual([1, 1]);
    answers["/api/ledger"] = () => [500, {}];
    await pass(5_000);
    expect(buttons()).toEqual([0, 0]);
  });

  it("draws the agent's own words so that they cannot move what stands beside them", async () => {
    answers["/api/ledger"] = holds([held(1, { subject: "pay\u202eyap", brain: "a\u202eb" })]);
    await open();
    const text = screen.getByTestId("over-held").textContent!;
    expect(text).not.toContain("\u202e");
    expect(text).toContain("pay\\u202eyap");
  });

  it("offers no yes on any screen for a call whose time is up by the body's clock", async () => {
    // Ten seconds behind this one.
    answers["/api/ledger"] = () => holds([held(1, { expiresAtMs: START + 4_000 }), held(2)], { readAtMs: Date.now() - 10_000 })();
    openAt("status");
    await open();
    const offered = () => within(screen.getByTestId("pending-approvals")).queryAllByRole("button", { name: en["approve.button"] }).length;
    expect(offered()).toBe(2);
    await pass(6_000);
    expect(offered()).toBe(2);
    await pass(9_500);
    expect(offered()).toBe(1);
    expect(screen.getByTestId("pending-approvals").textContent).toContain("d-2");
  });

  it("tells one held call from the next by what it asks for, and only where the body has bound it to the signed record", async () => {
    const asks = (n: number, over: object = {}) => held(n, { subject: "memory.put", amount: undefined, payee: undefined, args: { id: `n-${n}\u202e`, body: "x".repeat(400) }, ...over });
    answers["/api/ledger"] = holds([asks(1), asks(2, { bound: false })]);
    await open();
    const lines = [...screen.getByTestId("over-held").querySelectorAll("li")].map((li) => li.querySelector(".excerpt")?.textContent ?? null);
    expect(lines).toEqual([`{"id":"n-1\\u202e","body":"${"x".repeat(200 - 21)}…`]);
    expect(card("waiting").textContent).toContain(en["over.waiting.not"]);
  });
});

describe("an empty ledger", () => {
  beforeEach(() => {
    decisions = 0;
  });

  it("is welcomed with the text that connects an agent, which holds no token, and greets the first call by itself", async () => {
    const written: string[] = [];
    vi.stubGlobal("navigator", { userAgent: "Windows NT 10.0", clipboard: { writeText: async (text: string) => void written.push(text) } });
    await open();
    expect(screen.getByRole("heading", { level: 2 }).textContent).toBe(en["over.welcome.title"]);
    const shown = () => screen.getByTestId("connect-text").textContent!;
    expect(shown()).toBe(`claude mcp add --transport http verax ${URL_} --header "Authorization: Bearer $(Get-Content -Raw 'C:\\Users\\it''s me\\verax\\agent.token')"`);
    await press(en["connect.copy"]);
    expect(written).toEqual([shown()]);
    expect(screen.getByTestId("connect").textContent).toContain(en["connect.copied"]);
    await press(en["connect.sh"]);
    expect(shown()).toContain(`'C:\\Users\\it'\\''s me\\verax\\agent.token'`);
    expect(screen.getByTestId("connect").textContent).not.toContain(en["connect.copied"]);
    await press(en["connect.json"]);
    expect(JSON.parse(shown()).mcpServers.verax.url).toBe(URL_);
    expect(screen.getByTestId("connect").textContent).toContain(TOKEN_FILE);
    // A stop is a decision in the ledger too, and nobody called.
    decisions = 1;
    ledger = [decision("s-1", "verax.halt", "allow", "operator-halt")];
    await pass(5_000);
    expect(screen.queryByTestId("over-welcome")).toBeNull();
    expect(screen.queryByTestId("over-first")).toBeNull();
    decisions = 2;
    ledger = [decision("d-1", "memory.get", "allow", "ok"), ...ledger];
    await pass(5_000);
    expect(screen.getByTestId("over-first").textContent).toBe(en["over.first"]);
    expect(said("running")).toBe(en["over.running.yes"]);
  });

  it("says so when the browser does not let the page copy", async () => {
    vi.stubGlobal("navigator", { userAgent: "X11; Linux", clipboard: { writeText: async () => { throw new Error("no"); } } });
    await open();
    await press(en["connect.copy"]);
    expect(screen.getByTestId("connect").textContent).toContain(en["connect.notCopied"]);
  });

  it.each([
    [{ mcpUrl: null, tokenFile: TOKEN_FILE }, "connect-elsewhere", en["connect.elsewhere"]],
    [undefined, "connect-elsewhere", en["connect.elsewhere"]],
    [{ mcpUrl: URL_, tokenFile: null }, "connect-no-file", `${en["connect.noFile"]} ${URL_}`],
  ])("does not make up an address or a file it was not told: %j", async (connect, id, text) => {
    answers["/api/health"] = () => [200, { ok: true, decisions, effects: 0, lock: "held", connect }];
    await open();
    expect(screen.getByTestId(id).textContent).toBe(text);
    expect(screen.queryByTestId("connect-text")).toBeNull();
  });

  it("is not what a ledger is called that cannot be read, or a body that is stopped", async () => {
    answers["/api/health"] = () => [503, { ok: false, ledgerUnreadable: "ledger-line:decisions.jsonl:1", lock: "held" }];
    await open();
    expect(screen.queryByTestId("over-welcome")).toBeNull();
    expect(said("running")).toBe(en["over.running.unreadable"]);
    // When the last decision was is not known then. That there was none is not known either.
    expect(card("running").textContent).toContain(`${en["over.lastDecision"]} ${en["unmeasured"]}`);
    cleanup();
    answers["/api/health"] = () => [200, { ok: true, decisions: 0, effects: 0, lock: "held" }];
    answers["/api/halt"] = () => [200, { halted: true, since: { atMs: START, by: "operator", via: "http" } }];
    await open();
    expect(screen.queryByTestId("over-welcome")).toBeNull();
    expect([said("running"), said("intact")]).toEqual([en["over.running.halted"], en["over.intact.empty"]]);
  });
});
