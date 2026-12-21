import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { JSDOM } from "jsdom";

import { DOOR_HTML, DOOR_JS } from "../packages/body/src/operator-door-page.ts";

const ORIGIN = "http://localhost:4174";
const CHECKED_AT = "2026-12-21T00:00:00.000Z";

type UpdateAnswer = Record<string, unknown>;

type PageHandle = {
  window: JSDOM["window"];
  close: () => void;
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function hanging(): Promise<Response> {
  return new Promise(() => undefined);
}

function ownOrigin(value: string, origin: string): boolean {
  try {
    return new URL(value, `${origin}/`).origin === origin;
  } catch {
    return false;
  }
}

function assertNoOutsideAddress(document: Document, origin: string): void {
  assert.equal(document.querySelectorAll("a").length, 0);
  for (const el of document.querySelectorAll("[href], [src], [action]")) {
    for (const attr of ["href", "src", "action"] as const) {
      const value = el.getAttribute(attr);
      if (value === null || value === "") continue;
      assert.equal(ownOrigin(value, origin), true, `${attr}=${value}`);
    }
  }
}

async function waitUntil(ok: () => boolean, why: string, ms = 5_000): Promise<void> {
  const started = Date.now();
  while (!ok()) {
    if (Date.now() - started > ms) assert.fail(why);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

async function openDoor(opts: {
  update?: UpdateAnswer | "hang" | "fail";
  waiting?: unknown[];
  first?: "signin" | "enroll" | "hang";
}): Promise<PageHandle> {
  const first = opts.first ?? "signin";
  const update = opts.update ?? { enabled: false, installed: "0.13.1" };
  const waiting = opts.waiting ?? [];
  const dom = new JSDOM(DOOR_HTML, {
    url: `${ORIGIN}/`,
    runScripts: "outside-only",
    pretendToBeVisual: true,
  });
  const { window } = dom;
  window.PublicKeyCredential = function PublicKeyCredential() {
    return undefined;
  } as unknown as typeof PublicKeyCredential;
  Object.defineProperty(window.navigator, "credentials", {
    configurable: true,
    value: {
      get: async () => ({
        id: "cred-1",
        rawId: Uint8Array.from([1, 2, 3]).buffer,
        type: "public-key",
        response: {
          clientDataJSON: Uint8Array.from([1]).buffer,
          authenticatorData: Uint8Array.from([2]).buffer,
          signature: Uint8Array.from([3]).buffer,
          userHandle: null,
        },
        getClientExtensionResults: () => ({}),
      }),
    },
  });
  window.fetch = (async (input: RequestInfo) => {
    const path = String(input);
    if (path === "/api/signin/options") {
      if (first === "hang") return hanging();
      if (first === "enroll") return json({ error: "no-operator" }, 403);
      return json({ challenge: "YQ", rpId: "localhost", allowCredentials: [] });
    }
    if (path === "/api/signin") {
      return json({ token: "tok", sub: "operator-1", expiresAtMs: Date.now() + 60 * 60_000 });
    }
    if (path === "/api/halt") return json({ halted: false });
    if (path === "/api/waiting") return json({ waiting });
    if (path === "/api/signout") return json({});
    if (path === "/api/update") {
      if (update === "hang") return hanging();
      if (update === "fail") return json({ error: "fault" }, 500);
      return json(update);
    }
    return json({ error: "not-found" }, 404);
  }) as typeof window.fetch;
  window.eval(DOOR_JS);
  return {
    window,
    close: () => window.close(),
  };
}

async function signIn(window: JSDOM["window"]): Promise<void> {
  const signin = window.document.querySelector('[data-test="signin"]') as HTMLButtonElement | null;
  assert.ok(signin);
  await waitUntil(
    () => !signin.disabled && !window.document.querySelector('[data-test="screen-signin"]')?.hasAttribute("hidden"),
    "sign-in screen did not appear",
  );
  signin.click();
}

async function drawn(answer: UpdateAnswer): Promise<{ text: string; href: string | null; document: Document }> {
  const page = await openDoor({ update: answer });
  try {
    await signIn(page.window);
    const line = page.window.document.querySelector('[data-test="update-line"]');
    await waitUntil(() => Boolean(line && (line.textContent ?? "").trim() !== ""), "update line did not appear");
    const shown = page.window.document.querySelector('[data-test="update-line"]');
    assert.ok(shown);
    const link = shown.querySelector("a");
    return {
      text: shown.textContent ?? "",
      href: link?.getAttribute("href") ?? null,
      document: page.window.document,
    };
  } finally {
    page.close();
  }
}

describe("operator door page update line", () => {
  it("off: installed version and the setting that turns the check on", async () => {
    const line = await drawn({ enabled: false, installed: "0.13.1" });
    assert.match(line.text, /0\.13\.1/);
    assert.match(line.text, /Update check off/);
    assert.match(line.text, /VERAX_UPDATE_CHECK=1 in verax\.env turns it on/);
    assert.equal(line.href, null);
    assert.equal(/npm |npx |upgrade|install /i.test(line.text), false);
    assertNoOutsideAddress(line.document, ORIGIN);
  });

  it("on and updateAvailable true: latest is available as text and the page has no link", async () => {
    const line = await drawn({
      enabled: true,
      installed: "0.13.1",
      result: "ok",
      checkedAt: CHECKED_AT,
      latest: "0.14.0",
      updateAvailable: true,
    });
    assert.equal(line.text, "Installed 0.13.1 — 0.14.0 is available");
    assert.equal(line.href, null);
    assert.equal(line.text.includes("Release notes"), false);
    assertNoOutsideAddress(line.document, ORIGIN);
  });

  it("on and updateAvailable false: up to date with the check time", async () => {
    const line = await drawn({
      enabled: true,
      installed: "0.13.1",
      result: "ok",
      checkedAt: CHECKED_AT,
      latest: "0.13.1",
      updateAvailable: false,
    });
    assert.equal(line.text, `Installed 0.13.1 — Up to date (${CHECKED_AT})`);
    assert.equal(line.href, null);
    assertNoOutsideAddress(line.document, ORIGIN);
  });

  it("on and updateAvailable null: newest version and installed version not comparable", async () => {
    const line = await drawn({
      enabled: true,
      installed: "unknown",
      result: "ok",
      checkedAt: CHECKED_AT,
      latest: "0.14.0",
      updateAvailable: null,
    });
    assert.match(line.text, /unknown/);
    assert.match(line.text, /0\.14\.0/);
    assert.match(line.text, /installed version not comparable/);
    assert.equal(line.href, null);
    assert.equal(line.text.includes("Release notes"), false);
    assertNoOutsideAddress(line.document, ORIGIN);
  });

  it("unreachable and unreadable: update check could not complete", async () => {
    for (const result of ["unreachable", "unreadable"] as const) {
      const line = await drawn({
        enabled: true,
        installed: "0.13.1",
        result,
        checkedAt: CHECKED_AT,
      });
      assert.match(line.text, /0\.13\.1/);
      assert.match(line.text, /Update check could not complete/);
      assert.equal(line.href, null);
      assertNoOutsideAddress(line.document, ORIGIN);
    }
  });

  it("a failing latest renders no link and no version text from the answer", async () => {
    const line = await drawn({
      enabled: true,
      installed: "0.13.1",
      result: "ok",
      checkedAt: CHECKED_AT,
      latest: "0.14.0-beta.1",
      updateAvailable: true,
    });
    assert.equal(line.href, null);
    assert.equal(line.text.includes("0.14.0-beta.1"), false);
    assert.equal(line.text.includes("Release notes"), false);
    assertNoOutsideAddress(line.document, ORIGIN);
  });

  it("every rendered state has no a element and no href, src or action outside the door origin", async () => {
    const loading = await openDoor({ first: "hang" });
    try {
      await waitUntil(
        () => loading.window.document.querySelector('[data-test="screen-loading"]')?.hasAttribute("hidden") === false,
        "loading screen did not appear",
      );
      assertNoOutsideAddress(loading.window.document, ORIGIN);
    } finally {
      loading.close();
    }

    const enroll = await openDoor({ first: "enroll" });
    try {
      await waitUntil(
        () => enroll.window.document.querySelector('[data-test="screen-enroll"]')?.hasAttribute("hidden") === false,
        "enroll screen did not appear",
      );
      assertNoOutsideAddress(enroll.window.document, ORIGIN);
    } finally {
      enroll.close();
    }

    const signin = await openDoor({ first: "signin" });
    try {
      await waitUntil(
        () => signin.window.document.querySelector('[data-test="screen-signin"]')?.hasAttribute("hidden") === false,
        "sign-in screen did not appear",
      );
      assertNoOutsideAddress(signin.window.document, ORIGIN);
    } finally {
      signin.close();
    }

    const answers: UpdateAnswer[] = [
      { enabled: false, installed: "0.13.1" },
      {
        enabled: true,
        installed: "0.13.1",
        result: "ok",
        checkedAt: CHECKED_AT,
        latest: "0.14.0",
        updateAvailable: true,
      },
      {
        enabled: true,
        installed: "0.13.1",
        result: "ok",
        checkedAt: CHECKED_AT,
        latest: "0.13.1",
        updateAvailable: false,
      },
      {
        enabled: true,
        installed: "unknown",
        result: "ok",
        checkedAt: CHECKED_AT,
        latest: "0.14.0",
        updateAvailable: null,
      },
      { enabled: true, installed: "0.13.1", result: "unreachable", checkedAt: CHECKED_AT },
      { enabled: true, installed: "0.13.1", result: "unreadable", checkedAt: CHECKED_AT },
    ];
    for (const answer of answers) {
      const line = await drawn(answer);
      assertNoOutsideAddress(line.document, ORIGIN);
    }
  });

  it("a never-ending /api/update leaves Stop the body enabled and the waiting list drawn", async () => {
    const page = await openDoor({
      update: "hang",
      waiting: [
        {
          ref: "hold-1",
          requestHash: "abc",
          tool: "memory.get",
          agent: "brain-1",
          rule: null,
          args: { id: "n1" },
          expiresAtMs: Date.now() + 60_000,
        },
      ],
    });
    try {
      await signIn(page.window);
      await waitUntil(
        () => page.window.document.querySelector('[data-test="screen-main"]')?.hasAttribute("hidden") === false,
        "main screen did not appear",
      );
      await waitUntil(
        () => page.window.document.querySelector('[data-test="waiting-row"]') !== null,
        "waiting list was not drawn",
      );
      const halt = page.window.document.querySelector('[data-test="halt"]') as HTMLButtonElement | null;
      assert.ok(halt);
      await waitUntil(() => halt.disabled === false, "Stop the body stayed locked while /api/update did not answer");
      assert.equal(halt.disabled, false);
      assert.equal(page.window.document.querySelector('[data-test="waiting-list"]')?.children.length, 1);
      assertNoOutsideAddress(page.window.document, ORIGIN);
    } finally {
      page.close();
    }
  });

  it("a late answer from an ended session does not replace the next session's update line", async () => {
    const held: Array<(res: Response) => void> = [];
    const page = await openHeldDoor(held);
    try {
      await signIn(page.window);
      await waitUntil(() => held.length === 1, "first /api/update was not asked");
      await signOut(page.window);
      await signIn(page.window);
      await waitUntil(() => held.length === 2, "second /api/update was not asked");
      held[1]!(
        json({
          enabled: true,
          installed: "0.13.1",
          result: "ok",
          checkedAt: CHECKED_AT,
          latest: "0.14.0",
          updateAvailable: true,
        }),
      );
      const line = page.window.document.querySelector('[data-test="update-line"]');
      await waitUntil(
        () => (line?.textContent ?? "").includes("0.14.0 is available"),
        "second session did not draw 0.14.0 is available",
      );
      held[0]!(json({ error: "fault" }, 500));
      await new Promise((resolve) => setTimeout(resolve, 100));
      assert.equal(line?.textContent, "Installed 0.13.1 — 0.14.0 is available");
      assert.equal((line?.textContent ?? "").includes("Update check could not complete"), false);
      assertNoOutsideAddress(page.window.document, ORIGIN);
    } finally {
      page.close();
    }
  });

  it("after sign-out the update line is empty and hidden", async () => {
    const page = await openDoor({
      update: {
        enabled: true,
        installed: "0.13.1",
        result: "ok",
        checkedAt: CHECKED_AT,
        latest: "0.14.0",
        updateAvailable: true,
      },
    });
    try {
      await signIn(page.window);
      const line = page.window.document.querySelector('[data-test="update-line"]') as HTMLElement | null;
      await waitUntil(() => Boolean(line && (line.textContent ?? "").trim() !== ""), "update line did not appear");
      await signOut(page.window);
      const shown = page.window.document.querySelector('[data-test="update-line"]') as HTMLElement | null;
      assert.ok(shown);
      assert.equal(shown.textContent, "");
      assert.equal(shown.hidden, true);
    } finally {
      page.close();
    }
  });
});

async function openHeldDoor(held: Array<(res: Response) => void>): Promise<PageHandle> {
  const page = await openDoor({ update: "hang" });
  const inner = page.window.fetch.bind(page.window);
  page.window.fetch = (async (input: RequestInfo, init?: RequestInit) => {
    const path = String(input);
    if (path === "/api/update") {
      return new Promise<Response>((resolve) => {
        held.push(resolve);
      });
    }
    return inner(input, init);
  }) as typeof page.window.fetch;
  return page;
}

async function signOut(window: JSDOM["window"]): Promise<void> {
  const signout = window.document.querySelector('[data-test="signout"]') as HTMLButtonElement | null;
  assert.ok(signout);
  await waitUntil(() => signout.disabled === false, "sign-out stayed locked");
  signout.click();
  await waitUntil(
    () => window.document.querySelector('[data-test="screen-signin"]')?.hasAttribute("hidden") === false,
    "sign-in screen did not return after sign-out",
  );
}
