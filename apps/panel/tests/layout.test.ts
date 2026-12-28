import { strict as assert } from "node:assert";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { englishInterfaceLeftovers } from "./turkish-screen.ts";
import { killStragglers, launchBrowser, startPreview } from "../../../scripts/test-preview.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = join(root, "..", "..");
const viteJs = join(root, "..", "..", "node_modules", "vite", "bin", "vite.js");

/** Screenshots stay in the repo (or VERAX_SHOT_DIR). Never write to a home Desktop. */
function shotDirFor(name: string): string {
  const base = process.env.VERAX_SHOT_DIR ?? join(repoRoot, ".shots");
  return join(base, name);
}

const shotDir = shotDirFor("VERAX_GOZLEMEVI_20260906");

// 1360x880 is the window `verax desktop` opens. A gate that never runs the
// product's own size measured everything except what the operator sees.
const VIEWS = [
  { name: "1360", width: 1360, height: 880 },
  { name: "1440", width: 1440, height: 900 },
  { name: "1920", width: 1920, height: 1080 },
  { name: "390", width: 390, height: 844 },
] as const;

// The panel opens in English, so the gate opens it that way. A gate that
// asked for another language would be measuring a screen no one gets by
// default -- the same fault as measuring a window size the product never
// opens at.
const TABS = ["Overview", "Records", "Black box", "Status"] as const;

/**
 * Turkish strings that are not also the English ones. A Turkish word made
 * only of letters English shares -- kilit, karar, etki -- is invisible to a
 * character check, so the gate compares against the table itself. Anything
 * shorter than four characters is dropped: a two-letter value collides with
 * ordinary English text and would report a leftover that is not there.
 */
const copyDir = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "copy");
const enCopy = JSON.parse(readFileSync(join(copyDir, "en.json"), "utf8")) as Record<string, string>;
const trCopy = JSON.parse(readFileSync(join(copyDir, "tr.json"), "utf8")) as Record<string, string>;
const TURKISH_ONLY = Object.keys(trCopy)
  .filter((k) => trCopy[k] !== enCopy[k])
  .map((k) => trCopy[k] as string)
  .filter((v) => v.length >= 4 && !v.includes("{"));

const TAB_FILES = ["overview", "records", "box", "status"] as const;

// These screens are measured with no body behind them. The preview proxies
// /api and /.well-known to VERAX_BODY_URL, 127.0.0.1:8787 by default, so a
// body running on the same machine would answer and change what the page
// does. Port 9 has nothing listening.
const NO_BODY = { VERAX_BODY_URL: "http://127.0.0.1:9" };

/**
 * The black box draws inside a shadow root, and neither document.body.innerText
 * nor document.querySelectorAll reaches into one. A check that reads only the
 * page is blind to that tab and passes on it whatever it draws, so every text
 * and control check here reads the page and the box together, through these
 * two readers installed in the page before it loads.
 */
type ScreenWindow = Window & { __screenText: () => string; __screenElements: (selector: string) => Element[] };
function installScreenReaders(): void {
  const w = window as ScreenWindow;
  const roots = () =>
    [...document.querySelectorAll("[data-testid=black-box]")]
      .map((h) => h.shadowRoot)
      .filter((r): r is ShadowRoot => r !== null);
  w.__screenText = () =>
    [
      document.body.innerText ?? document.body.textContent ?? "",
      ...roots().map((r) => (r.querySelector(".cx") as HTMLElement | null)?.innerText ?? ""),
    ].join(String.fromCharCode(10));
  w.__screenElements = (selector) => [
    ...document.querySelectorAll(selector),
    ...roots().flatMap((r) => [...r.querySelectorAll(selector)]),
  ];
}

after(killStragglers);

describe("observatory layout", () => {
  it("keeps four tabs, and each one's first screen; no overflow; 0 console errors", { timeout: 180_000 }, async () => {
    mkdirSync(shotDir, { recursive: true });
    const preview = await startPreview({ viteJs, cwd: root, port: 4189, label: "panel-layout", env: NO_BODY });
    const ready = `${preview.base}/?demo=1`;
    const fails: string[] = [];
    try {
      const { browser, stopBrowser } = await launchBrowser(["--use-gl=swiftshader"]);
      try {
        for (const view of VIEWS) {
          const page = await browser.newPage({ viewport: { width: view.width, height: view.height } });
          await page.addInitScript(installScreenReaders);
          const pageErrors: string[] = [];
          const consoleErrors: string[] = [];
          page.on("pageerror", (err) => pageErrors.push(String(err)));
          page.on("console", (msg) => {
            if (msg.type() !== "error") return;
            const text = msg.text();
            const url = msg.location().url ?? "";
            if (/\/api\/|\/healthz|reconcile-report/.test(`${text} ${url}`)) return;
            if (/Failed to load resource: the server responded with a status of 500/.test(text)) return;
            consoleErrors.push(`${url} ${text}`.trim());
          });
          await page.goto(ready, { waitUntil: "domcontentloaded" });
          await page.getByRole("tab", { name: TABS[3] }).waitFor({ state: "visible", timeout: 30_000 });
          // The overview is what opens: four questions, each with its answer,
          // and on a desktop none of the four has to be scrolled for.
          await page.locator(".overview").waitFor({ state: "visible", timeout: 30_000 });
          const opening = await page.evaluate(() => ({
            cards: [...document.querySelectorAll(".cards .card")].map((card) => ({
              asks: card.querySelector("h2")?.textContent ?? "",
              says: card.querySelector(".card-says")?.textContent ?? "",
              bottom: card.getBoundingClientRect().bottom,
            })),
            strip: document.querySelector(".obs-timeline") !== null,
            stop: document.querySelector("[data-testid=stop-bar] button")?.getBoundingClientRect().bottom ?? null,
          }));
          if (opening.cards.length !== 4 || opening.cards.some((card) => card.asks === "" || card.says === "")) {
            fails.push(`${view.name}: the overview asks and answers ${JSON.stringify(opening.cards)}`);
          }
          if (view.width > 800 && opening.cards.some((card) => card.bottom > view.height + 1)) {
            fails.push(`${view.name}: a card of the overview ends below the first screen`);
          }
          if (opening.strip) fails.push(`${view.name}: the timeline is drawn on the overview`);
          if (opening.stop === null || opening.stop > view.height) {
            fails.push(`${view.name}: the stop button ends at ${opening.stop ?? "none"}, past the first screen`);
          }
          await page.getByRole("tab", { name: TABS[1] }).click();
          await page.locator(".obs-detail").waitFor({ state: "visible", timeout: 30_000 });
          await page.locator(".obs-timeline").waitFor({ state: "visible", timeout: 30_000 });
          const labels = await page.locator("[role=tab]").allTextContents();
          if (JSON.stringify(labels) !== JSON.stringify([...TABS])) {
            fails.push(`${view.name}: tabs ${JSON.stringify(labels)}`);
          }
          const metrics = await page.evaluate(() => {
            const rootEl = document.documentElement;
            const detail = document.querySelector(".obs-detail");
            const time = document.querySelector(".obs-timeline");
            const box = (el: Element | null) => {
              if (!el) return null;
              const r = el.getBoundingClientRect();
              return { top: r.top, bottom: r.bottom, left: r.left, right: r.right };
            };
            // Every question the pane asks has to be inside the pane the
            // operator sees. A question found only by scrolling is a question
            // the reader does not know was asked, and the one with no answer
            // yet is on the page precisely to be seen.
            const paneBox = detail?.getBoundingClientRect() ?? null;
            const questions = [...document.querySelectorAll(".detail-pane h3")].map((h) => ({
              text: (h.textContent ?? "").slice(0, 40),
              top: h.getBoundingClientRect().top,
              bottom: h.getBoundingClientRect().bottom,
            }));
            return {
              scrollWidth: rootEl.scrollWidth,
              clientWidth: rootEl.clientWidth,
              scrollHeight: rootEl.scrollHeight,
              clientHeight: rootEl.clientHeight,
              detail: box(detail),
              time: box(time),
              paneBottom: paneBox ? paneBox.bottom : null,
              questions,
              // The strip is measured by the boxes, not by the dots. Two
              // stamps that print on top of each
              // other, or a stamp clipped by the track, hide a record on a
              // screen whose whole claim is that it hides nothing.
              timeline: (() => {
                const track = document.querySelector(".timeline-track");
                if (!track) return null;
                const t = track.getBoundingClientRect();
                const marks = [...track.querySelectorAll(".timeline-mark")]
                  .map((m) => {
                    const r = m.getBoundingClientRect();
                    return { text: (m.textContent ?? "").trim().slice(0, 24), left: r.left, right: r.right };
                  })
                  .sort((a, b) => a.left - b.left);
                let overlaps = 0;
                for (let i = 1; i < marks.length; i += 1) {
                  if (marks[i].left < marks[i - 1].right - 0.5) overlaps += 1;
                }
                const clipped = marks.filter((m) => m.left < t.left - 0.5 || m.right > t.right + 0.5).length;
                return { count: marks.length, overlaps, clipped };
              })(),
              spendText: document.querySelector("[data-testid=spend-fields]")?.textContent ?? null,
              pairText: document.querySelector("[data-testid=explain-pair]")?.textContent ?? null,
              detailScroll: detail?.scrollHeight ?? null,
              detailClient: detail?.clientHeight ?? null,
              smallTargets: [...document.querySelectorAll('button, [role="tab"]')]
                .map((el) => ({ el, r: el.getBoundingClientRect() }))
                .filter(({ r }) => r.width > 0 && r.height > 0 && r.height < 44)
                .map(({ el, r }) => ({
                  text: (el.textContent ?? "").trim().slice(0, 16),
                  w: Math.round(r.width),
                  h: Math.round(r.height),
                })),
            };
          });
          if (metrics.scrollWidth > metrics.clientWidth + 1) {
            fails.push(`${view.name}: overflow ${metrics.scrollWidth} > ${metrics.clientWidth}`);
          }
          if (view.width > 800) {
            if (!metrics.detail || metrics.detail.top > view.height) {
              fails.push(`${view.name}: detail not on first screen`);
            }
            // The strip has to be readable, not merely started: a timeline
            // whose top is on screen and whose bottom is not is a strip the
            // operator has to scroll for, which is what "on screen" meant.
            if (!metrics.time || metrics.time.bottom > view.height + 1) {
              fails.push(
                `${view.name}: timeline bottom ${metrics.time?.bottom ?? "none"} past ${view.height}`,
              );
            }
            if (metrics.scrollHeight > metrics.clientHeight + 1) {
              fails.push(
                `${view.name}: page scrolls ${metrics.scrollHeight} > ${metrics.clientHeight}`,
              );
            }
            if (metrics.timeline === null) {
              fails.push(`${view.name}: no timeline track`);
            } else {
              if (metrics.timeline.overlaps > 0) {
                fails.push(
                  `${view.name}: ${metrics.timeline.overlaps} timeline stamps print on top of another (of ${metrics.timeline.count})`,
                );
              }
              if (metrics.timeline.clipped > 0) {
                fails.push(
                  `${view.name}: ${metrics.timeline.clipped} timeline stamps hang outside the track`,
                );
              }
            }
            if (metrics.questions.length === 0) {
              fails.push(`${view.name}: the detail pane asks nothing`);
            }
            for (const q of metrics.questions) {
              if (metrics.paneBottom !== null && q.bottom > metrics.paneBottom + 1) {
                fails.push(
                  `${view.name}: "${q.text}" sits below the pane (${Math.round(q.bottom)} > ${Math.round(metrics.paneBottom)})`,
                );
              }
            }
            // 1360x880 is the product window. Presence alone is not the load:
            // a spend subject still renders the section when approvals are
            // empty, with "not measured" in every field. The gate has to see
            // the amount and the payee or it is measuring the thin pane again.
            // A question inside the pane but below its fold is still a
            // question the reader has to go looking for. The pane is only
            // honest about asking five things if all five fit in it at the
            // size the product opens at.
            if (
              metrics.detailScroll !== null &&
              metrics.detailClient !== null &&
              metrics.detailScroll > metrics.detailClient + 1
            ) {
              fails.push(
                `${view.name}: detail pane scrolls inside itself (${metrics.detailScroll} > ${metrics.detailClient})`,
              );
            }
            if (view.name === "1360") {
              process.stdout.write(
                `layout-f9: .obs-detail scrollHeight=${metrics.detailScroll} clientHeight=${metrics.detailClient}` +
                  ` width=${metrics.detail ? Math.round(metrics.detail.right - metrics.detail.left) : "none"}\n`,
              );
              if (!metrics.spendText) {
                fails.push(`${view.name}: spend-fields missing`);
              } else if (!/240[.,]00/.test(metrics.spendText) || !/example-payee/.test(metrics.spendText)) {
                fails.push(`${view.name}: spend-fields thin (${metrics.spendText.slice(0, 80)})`);
              }
              if (!metrics.pairText) {
                fails.push(`${view.name}: explain-pair missing`);
              }
            }
          } else {
            // A phone is not a narrow desktop. Nothing above applies at 390:
            // the bands are stacked and the page is meant to scroll, so
            // "on the first screen" is not a claim worth making. What does
            // hold is that the screen can be operated with a thumb, and that
            // it still asks its five questions.
            if (metrics.questions.length !== 5) {
              fails.push(`${view.name}: the pane asks ${metrics.questions.length} questions, not five`);
            }
            // 44 CSS pixels is the smallest target a finger hits reliably;
            // measured on 11 Sep 2026 six controls were under it, the
            // language buttons at 26.
            if (metrics.smallTargets.length > 0) {
              const named = metrics.smallTargets
                .map((c) => `${c.text} ${c.w}x${c.h}`)
                .join(", ");
              fails.push(`${view.name}: ${metrics.smallTargets.length} controls under 44px: ${named}`);
            }
          }
          if (pageErrors.length) fails.push(`${view.name}: pageerror ${pageErrors.join(" | ")}`);
          if (consoleErrors.length) fails.push(`${view.name}: console ${consoleErrors.join(" | ")}`);
          for (let t = 0; t < TABS.length; t += 1) {
            await page.getByRole("tab", { name: TABS[t] }).click();
            await page.waitForTimeout(200);
            if (TAB_FILES[t] === "box") {
              // The box mounts into its shadow root one render after the tab.
              await page
                .waitForFunction(() => (window as ScreenWindow).__screenElements(".tape").length > 0, null, { timeout: 15_000 })
                .catch(() => fails.push(`${view.name}/box: the console never drew`));
              const covered = await page.evaluate(() =>
                (window as ScreenWindow).__screenElements(".lane").filter((lane) => {
                  const name = lane.querySelector(".lane-name")!.getBoundingClientRect();
                  return [...lane.querySelectorAll(".mark i")].some((mark) => {
                    const m = mark.getBoundingClientRect();
                    return m.left < name.right && name.left < m.right && m.top < name.bottom && name.top < m.bottom;
                  });
                }).length,
              );
              if (covered > 0) fails.push(`${view.name}/box: ${covered} agent names with a mark of the tape drawn over them`);
            }
            // Every tab, not just the one the panel opens on: the first
            // version of this check read the records tab alone and missed a
            // Turkish word sitting on the status tab.
            const leftover = await page.evaluate((needles: string[]) => {
              // No exemptions any more. The one screen that carried two
              // languages on purpose was a glossary of body-part names that
              // measured nothing, and it is gone; an English screen now has
              // to be English all the way down.
              const text = (window as ScreenWindow).__screenText();
              const hit = needles.find((n) => text.includes(n));
              return hit === undefined ? "" : hit.slice(0, 60);
            }, TURKISH_ONLY);
            if (leftover !== "") {
              fails.push(
                `${view.name}/${TAB_FILES[t]}: Turkish on the English screen: "${leftover}"`,
              );
            }
            // One black ground, as on the public site: the page (#07090d) and the
            // black box's own near-blacks read as bands against each other. A flat
            // fill darker than #242424 that is not black is a seam; the 3D box's
            // faces are an object, not ground.
            const seams = await page.evaluate(() => {
              const w = window as ScreenWindow;
              const out: string[] = [];
              const root = getComputedStyle(document.documentElement).backgroundColor;
              if (root !== "rgb(0, 0, 0)") out.push(`html ${root}`);
              for (const el of w.__screenElements("*")) {
                if (el.closest(".assembly")) continue;
                const m = /rgba?\((\d+), (\d+), (\d+)(?:, ([\d.]+))?\)/.exec(getComputedStyle(el).backgroundColor);
                if (!m) continue;
                const [r, g, b] = [Number(m[1]), Number(m[2]), Number(m[3])];
                if ((m[4] !== undefined && Number(m[4]) === 0) || Math.max(r, g, b) > 0x24 || r + g + b === 0) continue;
                out.push(`${el.tagName.toLowerCase()}.${String(el.className).trim().split(/\s+/).join(".")} ${m[0]}`);
              }
              return [...new Set(out)];
            });
            if (seams.length > 0) {
              fails.push(`${view.name}/${TAB_FILES[t]}: ground not black: ${seams.join(", ")}`);
            }
            // The rail is a way into a record from the status tab, which has
            // no list of its own. On the records tab it is neither that nor a
            // full column of anything else, so it is not drawn there at all.
            // Every tab, not just the one the panel opens on: the first version
            // of this measured the records tab alone and passed while two
            // controls on the other two were still under the touch floor.
            if (view.width <= 800) {
              // Three things the document-level overflow check cannot see, all
              // three measured on this screen on 11 Sep 2026: the sample badge
              // sat on 43x16 of the third tab, the external-source card was a
              // fixed 22rem column whose right edge landed at 438 in a 390
              // window, and six controls were under the touch floor.
              const wide = await page.evaluate(
                (limit: number) =>
                  (window as ScreenWindow).__screenElements("section, p, ul, ol, h1, h2, h3")
                    .map((el) => ({ el, r: el.getBoundingClientRect() }))
                    .filter(({ r }) => r.width > 0 && r.right > limit + 0.5)
                    .slice(0, 4)
                    .map(({ el, r }) => `${el.tagName}.${el.className}`.slice(0, 30) + ` right ${Math.round(r.right)}`),
                view.width,
              );
              if (wide.length > 0) {
                fails.push(`${view.name}/${TAB_FILES[t]}: past the right edge: ${wide.join(", ")}`);
              }
              const overlaps = await page.evaluate(() => {
                const boxes = [...document.querySelectorAll('[role="tab"], .demo-badge, .lang-switch button, .refresh')]
                  .map((el) => ({ name: (el.textContent ?? "").trim().slice(0, 14), r: el.getBoundingClientRect() }))
                  .filter((b) => b.r.width > 0);
                const hits: string[] = [];
                for (let i = 0; i < boxes.length; i += 1) {
                  for (let j = i + 1; j < boxes.length; j += 1) {
                    const a = boxes[i]!.r;
                    const b = boxes[j]!.r;
                    const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
                    const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
                    if (ox > 1 && oy > 1) {
                      hits.push(`${boxes[i]!.name} over ${boxes[j]!.name} (${Math.round(ox)}x${Math.round(oy)})`);
                    }
                  }
                }
                return hits;
              });
              if (overlaps.length > 0) {
                fails.push(`${view.name}/${TAB_FILES[t]}: controls on top of each other: ${overlaps.join(", ")}`);
              }
              const small = await page.evaluate(() =>
                (window as ScreenWindow).__screenElements('button, [role="tab"], summary, select, input')
                  .map((el) => ({ el, r: el.getBoundingClientRect() }))
                  .filter(({ r }) => r.width > 0 && r.height > 0 && r.height < 44)
                  .map(({ el, r }) => `${(el.textContent ?? "").trim().slice(0, 16)} ${Math.round(r.width)}x${Math.round(r.height)}`),
              );
              if (small.length > 0) {
                fails.push(`${view.name}/${TAB_FILES[t]}: ${small.length} controls under 44px: ${small.join(", ")}`);
              }
            }
            const rail = await page.evaluate(() => document.querySelector(".obs-left") !== null);
            if (TAB_FILES[t] === "records" && rail) {
              fails.push(`${view.name}/${TAB_FILES[t]}: the rail is drawn on the records tab`);
            }
            if (TAB_FILES[t] === "status") {
              if (!rail) fails.push(`${view.name}/${TAB_FILES[t]}: no rail, and no other way into a record`);
              // Seven columns that do not wrap are wider than the middle pane
              // at every width the panel opens at. Wider is allowed; wider with
              // no way to reach the far columns is not, so the section has to
              // be the thing that scrolls.
              const agents = await page.evaluate(() => {
                const el = document.querySelector(".agents");
                if (!el) return null;
                const over = el.scrollWidth - el.clientWidth;
                return { over, overflowX: getComputedStyle(el).overflowX };
              });
              if (agents && agents.over > 1 && agents.overflowX !== "auto" && agents.overflowX !== "scroll") {
                fails.push(
                  `${view.name}/${TAB_FILES[t]}: the agents table runs ${agents.over}px past its section and the section does not scroll (overflow-x: ${agents.overflowX})`,
                );
              }
            }
            if (TAB_FILES[t] === "box") {
              // The box takes the whole width; its way into a record is the
              // chain's own button, and it names no product it is not bound to.
              const box = await page.evaluate(() => {
                const w = window as ScreenWindow;
                const text = w.__screenElements(".cx").map((el) => (el as HTMLElement).innerText).join(String.fromCharCode(10));
                const controls = w.__screenElements(".tape .mark")[0]?.getBoundingClientRect();
                return {
                  rail: document.querySelector(".obs-left") !== null,
                  detail: document.querySelector(".obs-detail") !== null,
                  openRecord: w.__screenElements(".chain .open").length,
                  product: /Conarium|Tugra|Tuğra|Cedulon/i.exec(text)?.[0] ?? null,
                  controlsBottom: controls ? Math.round(controls.bottom) : null,
                  strip: document.querySelector(".obs-timeline") !== null,
                };
              });
              // The tape is what the tab is for: its marks are on the first
              // screen at every desktop size, and no second strip repeats them.
              if (view.width > 800 && (box.controlsBottom === null || box.controlsBottom > view.height)) {
                fails.push(`${view.name}/box: the tape's marks end at ${box.controlsBottom}, past the first screen`);
              }
              if (box.strip) fails.push(`${view.name}/box: the timeline repeats the tape`);
              if (box.rail || box.detail) fails.push(`${view.name}/box: rail ${box.rail}, detail ${box.detail} on a full-width tab`);
              if (box.openRecord === 0) fails.push(`${view.name}/box: no rail, and no other way into a record`);
              if (box.product !== null) fails.push(`${view.name}/box: names ${box.product}, which the body is not connected to`);
            }
            await page.screenshot({
              path: join(shotDir, `${view.name}-${TAB_FILES[t]}.png`),
              fullPage: false,
            });
          }
          await page.screenshot({ path: join(shotDir, `${view.name}.png`), fullPage: false });
          await page.close();
        }

        // The address has to survive the issuer round trip in the product, not
        // only in a unit test: main.tsx restores it before the first render,
        // and nothing else would notice if that line were dropped. There is no
        // issuer here, so the session ends in a visible error - the point is
        // that the query and the tab it chooses are already in place by then.
        const returning = await browser.newPage({ viewport: { width: 1360, height: 880 } });
        await returning.addInitScript(() => {
          sessionStorage.setItem("verax-return-query", "seat=g-alpha&tab=status");
        });
        await returning.goto(`${preview.base}/?code=abc&state=st`, { waitUntil: "domcontentloaded" });
        await returning.waitForFunction(() => window.location.search.includes("seat="), null, { timeout: 15_000 })
          .catch(() => undefined);
        // The check reads this page only once the session has given up on it.
        // A body answering the preview proxy hands the page an issuer, and the
        // page leaves for /authorize: reading it then raced the navigation and
        // failed now and then with "execution context was destroyed".
        const settled = await returning
          .waitForSelector('[data-status="error"]', { timeout: 15_000 })
          .then(() => true, () => false);
        if (!settled || !returning.url().startsWith(preview.base)) {
          fails.push(`round-trip: the page did not stay to show the session error; it is at ${returning.url()}`);
        } else {
          const back = await returning.evaluate(() => ({
            search: window.location.search,
            open: document.querySelector('[role="tab"][aria-selected="true"]')?.textContent ?? null,
          }));
          if (!back.search.includes("seat=g-alpha")) {
            fails.push(`round-trip: the restored address is ${back.search || "(empty)"}`);
          }
          if (back.open === null || !/Status|Sistem durumu/.test(back.open)) {
            fails.push(`round-trip: the open tab is ${back.open ?? "none"}, not the status tab the address named`);
          }
        }
        await returning.close();
      } finally {
        await browser.close();
        stopBrowser();
      }
    } finally {
      preview.stop();
    }
    if (fails.length) assert.fail(fails.join("\n"));
  });

  it("keeps the Turkish screen free of English interface words the copy table did not supply", { timeout: 120_000 }, async () => {
    const shotTr = shotDirFor("VERAX_EKRAN_DILI_20260910");
    mkdirSync(shotTr, { recursive: true });
    const preview = await startPreview({ viteJs, cwd: root, port: 4190, label: "panel-layout-tr", env: NO_BODY });
    const ready = `${preview.base}/?demo=1&lang=tr`;
    const fails: string[] = [];
    try {
      const { browser, stopBrowser } = await launchBrowser(["--use-gl=swiftshader"]);
      try {
        const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
        await page.addInitScript(installScreenReaders);
        await page.goto(ready, { waitUntil: "domcontentloaded" });
        await page.getByRole("tab", { name: "Sistem durumu" }).waitFor({ state: "visible", timeout: 30_000 });
        const trTabs = ["Genel bakış", "Kayıtlar", "Kara kutu", "Sistem durumu"] as const;
        const tabFiles = TAB_FILES;
        for (let t = 0; t < trTabs.length; t += 1) {
          await page.getByRole("tab", { name: trTabs[t] }).click();
          await page.waitForTimeout(200);
          if (tabFiles[t] === "box") {
            await page
              .waitForFunction(() => (window as ScreenWindow).__screenElements(".tape").length > 0, null, { timeout: 15_000 })
              .catch(() => fails.push("box: the console never drew"));
          }
          const text = await page.evaluate(() => (window as ScreenWindow).__screenText());
          const leftover = englishInterfaceLeftovers(text);
          if (leftover.length > 0) {
            fails.push(`${tabFiles[t]}: English interface leftover: ${leftover.join(", ")}`);
          }
          if (tabFiles[t] === "status") {
            await page.screenshot({
              path: join(shotTr, "1360-status-tr.png"),
              fullPage: false,
            });
          }
        }
      } finally {
        await browser.close();
        stopBrowser();
      }
    } finally {
      preview.stop();
    }
    if (fails.length) assert.fail(fails.join("\n"));
  });

  it("at 390, tapping a waiting record puts the approve control on screen", { timeout: 120_000 }, async () => {
    const shot = shotDirFor("VERAX_ONAY_KAYIT_20260912");
    mkdirSync(shot, { recursive: true });
    const preview = await startPreview({ viteJs, cwd: root, port: 4191, label: "panel-approve-390", env: NO_BODY });
    const ready = `${preview.base}/?demo=1&lang=tr&tab=records`;
    try {
      const { browser, stopBrowser } = await launchBrowser(["--use-gl=swiftshader"]);
      try {
        const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
        await page.goto(ready, { waitUntil: "domcontentloaded" });
        await page.getByRole("tab", { name: "Kayıtlar" }).waitFor({ state: "visible", timeout: 30_000 });
        const waiting = page.locator(".record-row.defer").first();
        await waiting.waitFor({ state: "visible", timeout: 15_000 });
        await waiting.click();
        const approve = page.getByTestId("record-approve").getByRole("button", { name: "Onayla", exact: true });
        await approve.waitFor({ state: "visible", timeout: 10_000 });
        const box = await approve.evaluate((el) => {
          const r = el.getBoundingClientRect();
          return { top: r.top, bottom: r.bottom, left: r.left, right: r.right };
        });
        const view = { width: 390, height: 844 };
        assert.equal(
          box.top >= 0 && box.bottom <= view.height && box.left >= 0 && box.right <= view.width,
          true,
          `approve box ${JSON.stringify(box)} is not inside ${view.width}x${view.height}`,
        );
        await page.screenshot({ path: join(shot, "390-records-waiting-tr.png"), fullPage: false });
      } finally {
        await browser.close();
        stopBrowser();
      }
    } finally {
      preview.stop();
    }
  });
  it("at 390, the approve control does not pull the page back once the operator scrolls away", { timeout: 120_000 }, async () => {
    const preview = await startPreview({ viteJs, cwd: root, port: 4192, label: "panel-approve-stays", env: NO_BODY });
    try {
      const { browser, stopBrowser } = await launchBrowser(["--use-gl=swiftshader"]);
      try {
        const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
        await page.goto(`${preview.base}/?demo=1&lang=tr&tab=records`, { waitUntil: "domcontentloaded" });
        await page.getByRole("tab", { name: "Kayıtlar" }).waitFor({ state: "visible", timeout: 30_000 });
        const waiting = page.locator(".record-row.defer").first();
        await waiting.waitFor({ state: "visible", timeout: 15_000 });
        await waiting.click();
        const approve = page.getByTestId("record-approve").getByRole("button", { name: "Onayla", exact: true });
        await approve.waitFor({ state: "visible", timeout: 10_000 });
        await page.evaluate(() => {
          window.scrollTo(0, 0);
          for (const el of Array.from(document.querySelectorAll<HTMLElement>("*"))) {
            if (el.scrollTop > 0) el.scrollTop = 0;
          }
        });
        const top = () => approve.evaluate((el) => el.getBoundingClientRect().top);
        const away = await top();
        // Without this the check below would pass on a page that never moved.
        assert.ok(away > 844, `scrolling to the top left the control on screen (top ${away})`);
        // The screen redraws every second; wait past two redraws.
        await page.waitForTimeout(2_500);
        const later = await top();
        assert.ok(later > 844, `the page pulled back to the approve control on its own: top ${away} -> ${later}`);
      } finally {
        await browser.close();
        stopBrowser();
      }
    } finally {
      preview.stop();
    }
  });
});
