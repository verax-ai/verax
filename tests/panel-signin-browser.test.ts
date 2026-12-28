/**
 * The panel's page in Chromium, against a body with the panel's listener on,
 * with Chromium's virtual authenticator as the operator's passkey. The page
 * does every enrolment, sign-in, approval, stop and resume itself, and the
 * ledger's own checks say afterwards what came of them.
 */
import { strict as assert } from "node:assert";
import { rmSync } from "node:fs";
import { after, describe, it } from "node:test";

import type { Page } from "playwright";

import { verifyApprovalSignatures } from "../packages/body/src/approval-signature.ts";
import { readOperatorPanel } from "../packages/body/src/config.ts";
import { verifyControlSignatures } from "../packages/body/src/control-signature.ts";
import { readCredentials, removeCredential } from "../packages/body/src/operator-credentials.ts";
import { beginPairing } from "../packages/body/src/operator-pairing.ts";
import { killStragglers, launchBrowser } from "../scripts/test-preview.ts";
import { freePort } from "./loopback-ports.ts";
import { holdSpend, holdTool, openBody, type Body } from "./operator-door-fixture.ts";

after(killStragglers);

const PAYEE = "sample-merchant";
const KEYS = { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } as const;

type Rig = {
  body: Body;
  page: Page;
  origin: string;
  /** What the page may never have done by the end. */
  faults: string[];
  origins: Set<string>;
  refusals: string[];
  tokens: Set<string>;
};

async function withPanel(run: (rig: Rig) => Promise<void>): Promise<void> {
  const port = await freePort();
  const read = readOperatorPanel({ VERAX_OPERATOR_PANEL_PORT: String(port) }, { mainPort: 0, door: null });
  assert.ok(read.ok);
  const body = await openBody(null, false, read.value);
  let launched: Awaited<ReturnType<typeof launchBrowser>> | undefined;
  try {
    launched = await launchBrowser();
    const context = await launched.browser.newContext({ locale: "en-US" });
    const page = await context.newPage();
    const rig: Rig = { body, page, origin: `http://localhost:${port}`, faults: [], origins: new Set(), refusals: [], tokens: new Set() };
    await page.exposeFunction("cspRefused", (what: string) => rig.faults.push(`csp: ${what}`));
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (event) => {
        (window as unknown as { cspRefused: (what: string) => void }).cspRefused(`${event.effectiveDirective} ${event.blockedURI}`);
      });
    });
    page.on("pageerror", (err) => rig.faults.push(`pageerror: ${err.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) rig.faults.push(`console: ${msg.text()}`);
    });
    page.on("request", (req) => {
      rig.origins.add(new URL(req.url()).origin);
      const bearer = req.headers().authorization;
      if (bearer) rig.tokens.add(bearer.replace("Bearer ", ""));
    });
    page.on("response", (res) => {
      if (res.status() >= 400) rig.refusals.push(`${res.status()} ${new URL(res.url()).pathname}`);
    });
    const client = await context.newCDPSession(page);
    await client.send("WebAuthn.enable");
    await client.send("WebAuthn.addVirtualAuthenticator", { options: KEYS });
    await run(rig);
    assert.deepEqual(rig.faults, []);
  } finally {
    await launched?.browser.close();
    launched?.stopBrowser();
    await body.close();
    rmSync(body.stateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
}

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const heading = (page: Page, name: string) => page.getByRole("heading", { level: 1, name, exact: true }).waitFor({ timeout: 20_000 });

/** Everything the page holds, the black box's shadow tree with it. */
const everything = (page: Page): Promise<string> =>
  page.evaluate(() => {
    const deep = [...document.querySelectorAll("*")].map((el) => el.shadowRoot?.innerHTML ?? "");
    return [document.documentElement.outerHTML, ...deep].join("\n");
  });

/** Letters that run right to left need no hidden character to move what stands beside them. */
const laidOut = (page: Page): Promise<string> =>
  page.getByTestId("held-request").locator("pre").evaluate((el) => {
    const style = getComputedStyle(el);
    return `${style.direction} ${style.unicodeBidi}`;
  });

async function enroll(rig: Rig): Promise<void> {
  await heading(rig.page, "Set up your passkey");
  await rig.page.getByLabel("Type the code").fill(beginPairing(rig.body.stateDir, Date.now(), "panel").code);
  await button(rig.page, "Enroll passkey").click();
  await heading(rig.page, "Sign in");
}

async function signIn(page: Page): Promise<void> {
  await button(page, "Sign in with passkey").click();
  await button(page, "Sign out").waitFor({ timeout: 20_000 });
}

/** Asked of the listener without the page. */
async function sessionStatus(origin: string, token: string): Promise<number> {
  return (await fetch(`${origin}/api/session`, { headers: { authorization: `Bearer ${token}` } })).status;
}

describe("signing in at the panel", () => {
  it("B1 a code enrolls a passkey, the passkey signs in, and what it approves, stops and resumes verifies in the ledger", { timeout: 180_000 }, async () => {
    await withPanel(async (rig) => {
      const { body, page, origin } = rig;
      // A passkey made for localhost works there only, so the numbered address goes to the name.
      await page.goto(origin.replace("localhost", "127.0.0.1"));
      await heading(page, "Set up your passkey");
      assert.equal(new URL(page.url()).origin, origin);
      rig.origins.clear();

      // The sample opens in a tab of its own and asks nobody for anything.
      const [sample] = await Promise.all([page.waitForEvent("popup"), page.getByRole("link", { name: "Show sample scenario" }).click()]);
      const asked: string[] = [];
      // On a busy machine the tab is there before its page is.
      await sample.getByText("SAMPLE SCENARIO").first().waitFor();
      sample.on("request", (req) => asked.push(new URL(req.url()).pathname));
      await sample.reload();
      await sample.getByText("SAMPLE SCENARIO").first().waitFor();
      await sample.getByRole("tab", { name: "Status" }).click();
      await sample.waitForTimeout(6_000);
      assert.deepEqual(asked.filter((path) => path !== "/" && !path.startsWith("/assets/") && !path.startsWith("/black-box/")), []);
      assert.ok(asked.length > 1);
      await sample.close();

      // A code made for the door is not one here.
      const code = page.getByLabel("Type the code");
      await code.fill(beginPairing(body.stateDir).code);
      await button(page, "Enroll passkey").click();
      await page.getByRole("alert").getByText("The code was not accepted.").waitFor();
      assert.deepEqual(readCredentials(body.stateDir, "panel"), []);
      await enroll(rig);
      assert.equal(readCredentials(body.stateDir, "panel").length, 1);
      assert.equal(rig.tokens.size, 0, "enrolling signs nobody in");
      assert.deepEqual(rig.refusals.splice(0), ["403 /api/signin/options", "403 /api/enroll/options"]);

      await signIn(page);
      await page.getByRole("heading", { name: "Verax is running. Connect your agent." }).waitFor();
      const [token] = [...rig.tokens];
      assert.ok(token !== undefined && [...rig.tokens].length === 1);
      assert.equal((await everything(page)).includes(token), false);
      const kept = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie, location.href]));
      assert.equal(kept.includes(token), false);

      // The agent asks for a payment. The page finds it by itself.
      await holdSpend(body, { amountMinor: 1250, currency: "USD", payee: PAYEE, reference: "inv-7" });
      // And for a write whose text runs backwards from its middle on.
      const note = "keep \u202egnihtyreve\u202c\u200b";
      await holdTool(body, "verax:memory", "memory.put", {
        id: "panel-1",
        body: { note },
        source: { uri: "file://t", retrievedAtMs: 1 },
        validUntilMs: Date.now() + 60_000,
      });
      // The first screen says so without being asked.
      await page.getByTestId("over-first").getByText("The first call has arrived").waitFor({ timeout: 20_000 });
      const card = (id: string) => page.getByTestId(`over-${id}`);
      await card("waiting").getByText("Requests waiting for your answer: 2").waitFor({ timeout: 20_000 });
      assert.doesNotMatch((await card("waiting").textContent())!, /[\p{Cf}\p{Zl}\p{Zp}]/u);
      await page.getByRole("tab", { name: "Status" }).click();
      const waiting = (text: string) => page.getByTestId("pending-approvals").locator("li", { hasText: text });
      const approve = (text: string) => waiting(text).getByRole("button", { name: "Approve", exact: true });
      await approve("memory.put").waitFor({ timeout: 20_000 });
      await page.getByTestId("health-decisions").getByText("The ledger holds 2 decisions.").waitFor();
      await approve("memory.put").click();
      const shown = (await waiting("memory.put").getByTestId("held-request").locator("pre").textContent())!;
      assert.doesNotMatch(shown, /[\p{Cf}\p{Zl}\p{Zp}]/u);
      assert.equal((JSON.parse(shown) as { body: { note: string } }).body.note, note);
      assert.match((await waiting("memory.put").getByTestId("held-request").textContent())!, /agent-1/);
      await waiting("memory.put").getByRole("button", { name: "Cancel" }).click();
      await approve(PAYEE).click();
      assert.match((await page.getByTestId("approve-confirm").textContent()) ?? "", new RegExp(`12\\.50.*${PAYEE}|${PAYEE}.*12\\.50`, "s"));
      await button(page, "Yes, approve").click();
      await page.getByTestId("approve-outcome").getByText("Approved. New record:").waitFor({ timeout: 20_000 });
      const approvals = await verifyApprovalSignatures(body.stateDir);
      assert.deepEqual([approvals.ok, approvals.signedVerified, approvals.signedFailed], [true, 1, 0]);

      // The body checks its own ledger when a person asks it to, and the page says what it found.
      await page.getByRole("tab", { name: "Overview" }).click();
      await card("intact").getByText("The records have not been checked in this session.").waitFor();
      await button(page, "Check now").click();
      await card("intact").getByText("The records that were read are consistent with each other.").waitFor({ timeout: 60_000 });
      const [report] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), button(page, "Download the report").click()]);
      assert.match(report.suggestedFilename(), /^verax-report-\d{4}-\d\d-01-to-\d{4}-\d\d-\d\d\.html$/);

      await button(page, "Stop everything").click();
      await button(page, "Yes, stop").click();
      await page.getByTestId("stop-halted").waitFor();
      await button(page, "Resume").click();
      await page.getByTestId("resume-confirm").getByRole("button").first().click();
      await page.getByTestId("stop-bar").waitFor({ timeout: 20_000 });
      const controls = await verifyControlSignatures(body.stateDir);
      assert.deepEqual([controls.ok, controls.signedVerified], [true, 1]);

      // Another page load knows no session, and the old one is still the body's until it ends.
      await page.reload();
      await heading(page, "Sign in");
      assert.equal((await everything(page)).includes(PAYEE), false);
      await signIn(page);
      assert.equal(rig.tokens.size, 2);
      const second = [...rig.tokens][1]!;
      assert.equal(await sessionStatus(origin, second), 200);
      await button(page, "Sign out").click();
      await heading(page, "Sign in");
      await page.getByText("You are signed out.").waitFor();
      for (let n = 0; n < 40 && (await sessionStatus(origin, second)) !== 401; n += 1) await new Promise((done) => setTimeout(done, 50));
      assert.equal(await sessionStatus(origin, second), 401);
      assert.deepEqual([[...rig.origins], rig.refusals], [[origin], []]);
    });
  });

  it("B2 when the session ends nothing of the ledger is left on the page, whatever was open", { timeout: 180_000 }, async () => {
    await withPanel(async (rig) => {
      const { body, page, origin } = rig;
      await page.clock.install();
      await page.goto(origin);
      await enroll(rig);
      await holdSpend(body, { amountMinor: 1250, currency: "USD", payee: PAYEE, reference: "inv-7" });
      const [row] = (await import("@verax-ai/proxy")).loadApprovalLinesFromDir(body.stateDir).rows;
      assert.ok(row);
      const traces = [PAYEE, row.ref, row.requestHash, "agent-1", "inv-7"];
      const left = async () => {
        const all = await everything(page);
        return traces.filter((trace) => all.includes(trace));
      };

      for (const [tab, open] of [
        ["Overview", async () => {
          await page.getByTestId("over-held").getByRole("button", { name: "Approve" }).click();
          await page.getByTestId("held-request").waitFor();
          assert.equal(await laidOut(page), "ltr bidi-override");
        }],
        ["Records", async () => {
          await page.getByText(PAYEE).first().waitFor({ timeout: 20_000 });
          // The record read again, with its answer on screen.
          const scope = page.getByTestId("scope-signature");
          const before = await scope.textContent();
          const [read] = await Promise.all([
            page.waitForResponse((res) => new URL(res.url()).pathname.startsWith("/api/contest/")),
            button(page, "Inspect record").click(),
          ]);
          assert.equal(read.status(), 200);
          for (let n = 0; n < 100 && (await scope.textContent()) === before; n += 1) await new Promise((done) => setTimeout(done, 50));
          assert.notEqual(await scope.textContent(), before);
        }],
        ["Black box", async () => {
          await page.getByTestId("black-box").getByRole("button", { name: "Approve" }).click();
          await page.getByTestId("held-request").waitFor();
          assert.equal(await laidOut(page), "ltr bidi-override");
        }],
        ["Status", async () => {
          await button(page, "Approve").click();
          await page.getByTestId("approve-confirm").waitFor();
          assert.equal(await laidOut(page), "ltr bidi-override");
        }],
      ] as const) {
        await signIn(page);
        await page.getByRole("tab", { name: tab }).click();
        await open();
        for (let n = 0; n < 100 && (await left()).length === 0; n += 1) await new Promise((done) => setTimeout(done, 100));
        assert.ok((await left()).length > 0, `the ${tab} tab shows the record`);
        // As after a night with the lid closed: the clock is past the end at once.
        await page.clock.fastForward(16 * 60_000);
        await heading(page, "Sign in");
        assert.deepEqual([tab, await left()], [tab, []]);
        await page.getByText("Your session ended.").waitFor();
      }

      // The passkey is taken out of use while a session is open.
      await signIn(page);
      await page.getByText(PAYEE).first().waitFor({ timeout: 20_000 });
      const [held] = readCredentials(body.stateDir, "panel");
      removeCredential(body.stateDir, held!.id);
      await heading(page, "Sign in");
      assert.deepEqual(await left(), []);
      await button(page, "Sign in with passkey").click();
      await heading(page, "Set up your passkey");
      await page.getByText("No passkey for this panel is in use any more.").waitFor();
    });
  });
});
