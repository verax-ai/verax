// The panel used to ask the body for the whole ledger every five seconds and
// draw every row. Measured on 17 Sep 2026 with 100k decisions: 345 MB per
// poll, 26 s to first paint, the main thread busy 91% of the time. Now it
// asks for the newest page, polls for what was written since, and offers the
// older pages on request. The body that answers here is the real one, over a
// ledger on disk: the two sides agree on the words or these tests fail.
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleLedger } from "../../../packages/body/src/audit-handlers.ts";
import { FileLedger } from "../../../packages/proxy/src/ledger.ts";
import type { DecisionClaims } from "../../../packages/proxy/src/signing-profile.ts";
import { appendTestRecord, RECORD_SIGNER } from "../../../packages/proxy/tests/helpers.ts";
import { App } from "../src/App.tsx";
import { mergeActions } from "../src/rail/merge.ts";
import { effectsByRef, parseLedger, parseLedgerRows } from "../src/rail/parse.ts";
import type { PolicyBundle, RailDecision, RailEffect } from "../src/rail/types.ts";
import { rememberToken } from "../src/session.ts";
import { openAt, setLang } from "./with-lang.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const golden = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");
const policy = JSON.parse(
  readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8"),
) as PolicyBundle["document"];

const T = 1_700_000_000_000;

function decision(ref: string, offsetMs: number): RailDecision {
  return {
    claims: {
      subject: "memory.get",
      decision: "allow",
      reasonCode: "allow",
      timestampMs: T + offsetMs,
      decider: "verax-proxy",
      ref,
      policyHash: "aaa",
      effectHash: null,
    },
  } as RailDecision;
}

function stubFetch(ledger: (url: string) => Promise<Response>): string[] {
  const ledgerUrls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo) => {
      const url = String(input);
      if (url.includes("reconcile-report")) return new Response("missing", { status: 404 });
      if (url.includes("/api/inventory")) return new Response(JSON.stringify({ inventory: null }), { status: 200 });
      if (url.includes("/healthz")) return new Response(JSON.stringify({ ok: true, decisions: 5, effects: 0 }), { status: 200 });
      if (url.includes("/api/agents")) {
        return new Response(JSON.stringify({ fromMs: 0, toMs: 0, agents: [], unattributed: 0 }), { status: 200 });
      }
      if (url.includes("/api/halt")) return new Response(JSON.stringify({ halted: false }), { status: 200 });
      if (url.includes("/api/update")) {
        return new Response(JSON.stringify({ enabled: false, installed: "0.13.1" }), { status: 200 });
      }
      ledgerUrls.push(url);
      return ledger(url);
    }),
  );
  return ledgerUrls;
}

function param(url: string, name: string): string | null {
  return new URL(url, "http://panel.test").searchParams.get(name);
}

afterEach(() => {
  cleanup();
  rememberToken(null);
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

beforeEach(() => {
  // The body writes its ledger under Node, where a Buffer is a Uint8Array. jsdom
  // puts a class of its own under that name, and the body's check that a record
  // can be read back would refuse every record here.
  vi.stubGlobal("Uint8Array", Object.getPrototypeOf(Buffer));
  setLang("tr");
  openAt("records");
  rememberToken("test-session");
});

describe("parseLedgerRows", () => {
  it("reads rows the way parseLedger reads lines", () => {
    const decisionsText = readFileSync(join(golden, "decisions.jsonl"), "utf8");
    const effectsText = readFileSync(join(golden, "effects.jsonl"), "utf8");
    const rows = (text: string) => text.split("\n").filter((l) => l !== "").map((l) => JSON.parse(l) as unknown);
    const bundle = { hash: "fixture", document: policy };
    expect(parseLedgerRows(rows(decisionsText) as RailDecision[], rows(effectsText) as RailEffect[], bundle)).toEqual(
      parseLedger(decisionsText, effectsText, bundle),
    );
  });
});

describe("effectsByRef", () => {
  it("takes what the call did, not the refusal of a second effect for it", () => {
    const effect = (effectClass: string, timestampMs: number) => ({ row: { ref: "a", effectClass, effectHash: "e", timestampMs } });
    const [did, again, later] = [effect("spend", 1), effect("duplicate-effect", 2), effect("spend:halted", 3)];
    for (const rows of [[did, again], [again, did]]) expect(effectsByRef(rows).get("a")).toBe(did);
    expect(effectsByRef([again]).get("a")).toBe(again);
    expect(effectsByRef([later, did]).get("a")).toBe(later);
  });
});

describe("mergeActions", () => {
  it("keeps one row per ref, the incoming one, newest first", () => {
    const held = parseLedgerRows([decision("a", 1000), decision("b", 2000), decision("c", 3000)], [], null);
    const incoming = parseLedgerRows([decision("c", 3000), decision("d", 4000)], [], null);
    const merged = mergeActions(held, incoming);
    expect(merged.map((x) => x.record.claims.ref)).toEqual(["d", "c", "b", "a"]);
    expect(merged[1]).toBe(incoming[1]);
  });
});

describe("panel ledger window", () => {
  let ledger: FileLedger;
  let urls: string[];
  const HOUR = 3_600_000;
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const dir = mkdtempSync(join(tmpdir(), "verax-panel-window-"));
    ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 4 });
    urls = stubFetch(async (asked) => {
      const url = new URL(asked, "http://panel.test");
      // The body's own pages, of two rows in place of the two hundred the panel asks for.
      url.searchParams.set("limit", "2");
      let said: Response | null = null;
      const res = {
        writeHead: (status: number) => ({ end: (bytes: string) => (said = new Response(bytes, { status })) }),
        end: (bytes: string) => (said ??= new Response(bytes, { status: 200 })),
      };
      const services = { ledger, policyHash: "aaa", policyDocument: policy };
      await handleLedger({ res, url, services, stateDir: dir } as unknown as Parameters<typeof handleLedger>[0]);
      return said!;
    });
  });
  afterEach(() => ledger.close());

  const call = (ref: string, offsetMs: number) =>
    appendTestRecord(ledger, {
      decider: "verax-proxy",
      subject: `tool.${ref}`,
      requestHash: "00".repeat(32),
      policyHash: "00".repeat(32),
      inputsHash: "00".repeat(32),
      decision: "allow",
      reasonCode: "allow",
      ref,
      effectClass: "memory.other",
      effectHash: "11".repeat(32),
      timestampMs: T + offsetMs,
      nonce: `n-${ref}`,
    } as DecisionClaims);
  const end = (ref: string, offsetMs: number) => ledger.appendEffect({ ref, effectClass: "memory.read", effectHash: "11".repeat(32), timestampMs: T + offsetMs });
  const rows = () => [...document.querySelectorAll(".record-row")].map((row) => /tool\.([a-z-]+)/.exec(row.textContent!)![1]);
  const shows = (...refs: string[]) => waitFor(() => expect(rows()).toEqual(refs));
  const poll = () => vi.advanceTimersByTimeAsync(5_100);
  const olderButton = () => screen.queryByRole("button", { name: "Daha eskileri göster" });
  const ended = (ref: string) => {
    fireEvent.click([...document.querySelectorAll(".record-row")].find((row) => row.textContent!.includes(`tool.${ref}`))!);
    return document.querySelector(".obs-detail")!.textContent!.includes("memory.read");
  };

  it("draws the first page by its stamps, as every page after it", async () => {
    await call("a", 100);
    await call("back", 50);
    render(<App />);
    await shows("a", "back");
  });

  it("asks for the newest page, then the pages before it on request, and shows each row once", async () => {
    // Two calls ended together and were written the later one first: a page that asks by time loses one of them.
    for (const [ref, at] of [["a", 100], ["c", 305], ["b", 300], ["d", 400], ["e", 400]] as const) await call(ref, at);
    render(<App />);
    await shows("e", "d");
    expect([param(urls[0]!, "before"), param(urls[0]!, "limit")]).toEqual(["end", "200"]);
    fireEvent.click(olderButton()!);
    await shows("e", "d", "c", "b");
    fireEvent.click(olderButton()!);
    await shows("e", "d", "c", "b", "a");
    expect(olderButton()).toBeNull();
  });

  it("shows what is written after the clock was set back, without asking for the page again", async () => {
    await call("a", 0);
    await call("b", 1_000);
    render(<App />);
    await shows("b", "a");
    await call("back", -3 * HOUR);
    await poll();
    await shows("b", "a", "back");
    await call("back-too", -3 * HOUR + 1);
    await poll();
    await shows("b", "a", "back-too", "back");
    await call("back-more", -3 * HOUR + 2);
    await poll();
    await shows("b", "a", "back-more", "back-too", "back");
    expect(urls.filter((url) => param(url, "before") !== null).length).toBe(1);
    expect(urls.some((url) => param(url, "from") !== null)).toBe(false);
  });

  it("keeps the end of a call beside it, whichever page or poll it came in", async () => {
    await call("long", 500);
    await call("edge", 1_000);
    await end("edge", 1_050);
    await end("long", 1_500);
    await call("slow", 2_000);
    render(<App />);
    await shows("slow", "edge");
    expect([ended("edge"), ended("slow")]).toEqual([true, false]);
    fireEvent.click(olderButton()!);
    await shows("slow", "edge", "long");
    expect([ended("edge"), ended("long"), ended("slow")]).toEqual([true, true, false]);
    // It ends long after newer calls came, in a piece that was opened since.
    for (const ref of ["next", "next-too"]) {
      await call(ref, 9 * HOUR);
      await poll();
      await waitFor(() => expect(rows()).toContain(ref));
    }
    await end("slow", 9 * HOUR + 5);
    await poll();
    await waitFor(() => expect(ended("slow")).toBe(true));
    expect(rows().length).toBe(5);
  });

  it("begins again at the newest page when more was written than one answer holds, and misses none below it", async () => {
    await call("first", 0);
    render(<App />);
    await shows("first");
    for (const [i, ref] of ["one", "two", "three"].entries()) await call(ref, 1_000 + i);
    await poll();
    await shows("three", "two");
    fireEvent.click(olderButton()!);
    await shows("three", "two", "one", "first");
    expect(olderButton()).toBeNull();
    // And goes on from there.
    await call("four", 2_000);
    await poll();
    await shows("four", "three", "two", "one", "first");
  });

  it("begins again when the ledger under it is another one", async () => {
    await call("a", 0);
    await call("b", 1);
    render(<App />);
    await shows("b", "a");
    ledger.close();
    ledger = new FileLedger(mkdtempSync(join(tmpdir(), "verax-panel-window-")), { recordSigner: RECORD_SIGNER });
    await call("other", 0);
    await poll();
    await shows("other");
  });
});
