import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { bodyVersion } from "../packages/body/src/body-version.ts";
import { NPM_REGISTRY } from "../packages/body/src/npm-registry.ts";
import {
  UPDATE_CHECK_URL,
  createUpdateCheck,
  updateCheckEnabled,
  type UpdateFetch,
} from "../packages/body/src/update-check.ts";

const DIST_TAGS = `${NPM_REGISTRY}-/package/@verax-ai%2fbody/dist-tags`;

type Call = { url: string; init: RequestInit | undefined };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function recordingFetch(
  handler: (url: string, init: RequestInit | undefined) => Promise<Response> | Response,
): { fetch: UpdateFetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetchFn: UpdateFetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return handler(String(url), init);
  };
  return { fetch: fetchFn, calls };
}

function headerMap(init: RequestInit | undefined): Headers {
  return new Headers(init?.headers);
}

describe("update check setting", () => {
  it("is on only when VERAX_UPDATE_CHECK trimmed is exactly 1", () => {
    assert.equal(updateCheckEnabled({ VERAX_UPDATE_CHECK: "1" }), true);
    assert.equal(updateCheckEnabled({ VERAX_UPDATE_CHECK: " 1 " }), true);
    for (const value of ["true", "yes", "0", "", undefined]) {
      assert.equal(
        updateCheckEnabled(value === undefined ? {} : { VERAX_UPDATE_CHECK: value }),
        false,
        String(value),
      );
    }
  });
});

describe("update check fetch", () => {
  it("off: the injected fetch is never called", async () => {
    const recorded = recordingFetch(() => jsonResponse({ latest: "0.14.0" }));
    const check = createUpdateCheck({
      env: {},
      fetch: recorded.fetch,
      installed: () => "0.13.1",
    });
    const answer = await check.ask();
    assert.deepEqual(answer, { enabled: false, installed: "0.13.1" });
    assert.equal(recorded.calls.length, 0);
  });

  it("on: exactly one call with the exact URL, redirect error, and no authorization or cookie", async () => {
    const recorded = recordingFetch(() => jsonResponse({ latest: "0.14.0" }));
    const check = createUpdateCheck({
      env: { VERAX_UPDATE_CHECK: "1" },
      fetch: recorded.fetch,
      installed: () => "0.13.1",
      now: () => 1_700_000_000_000,
    });
    const answer = await check.ask();
    assert.equal(recorded.calls.length, 1);
    assert.equal(recorded.calls[0]!.url, DIST_TAGS);
    assert.equal(UPDATE_CHECK_URL, DIST_TAGS);
    assert.equal(recorded.calls[0]!.init?.redirect, "error");
    const headers = headerMap(recorded.calls[0]!.init);
    assert.equal(headers.get("accept"), "application/json");
    assert.equal(headers.has("authorization"), false);
    assert.equal(headers.has("cookie"), false);
    assert.equal([...headers.keys()].length, 1);
    assert.equal(answer.enabled, true);
    if (answer.enabled) {
      assert.equal(answer.result, "ok");
      assert.equal(answer.latest, "0.14.0");
      assert.equal(answer.updateAvailable, true);
      assert.equal(answer.installed, "0.13.1");
    }
  });

  it("status 404 and 500 are unreachable", async () => {
    for (const status of [404, 500]) {
      const recorded = recordingFetch(() => jsonResponse({ latest: "0.14.0" }, status));
      const check = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: recorded.fetch,
        installed: () => "0.13.1",
      });
      const answer = await check.ask();
      assert.equal(answer.enabled, true);
      if (answer.enabled) {
        assert.equal(answer.result, "unreachable");
        assert.equal("latest" in answer, false);
        assert.equal("updateAvailable" in answer, false);
      }
    }
  });

  it("status 404 and 500 cancel the response stream", async () => {
    for (const status of [404, 500]) {
      let cancelled = 0;
      const recorded = recordingFetch(() => {
        const stream = new ReadableStream<Uint8Array>({
          start() {},
          cancel() {
            cancelled += 1;
          },
        });
        return new Response(stream, { status, headers: { "content-type": "application/json" } });
      });
      const check = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: recorded.fetch,
        installed: () => "0.13.1",
      });
      const answer = await check.ask();
      assert.equal(answer.enabled, true);
      if (answer.enabled) assert.equal(answer.result, "unreachable");
      assert.equal(cancelled, 1, `status ${status} cancelled ${cancelled} times`);
    }
  });

  it("a deadline during a slow body is unreachable", async () => {
    const recorded = recordingFetch((_url, init) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const onAbort = () => controller.error(new DOMException("aborted", "AbortError"));
          if (init?.signal?.aborted) {
            onAbort();
            return;
          }
          init?.signal?.addEventListener("abort", onAbort, { once: true });
        },
      });
      return new Response(stream, { status: 200, headers: { "content-type": "application/json" } });
    });
    const check = createUpdateCheck({
      env: { VERAX_UPDATE_CHECK: "1" },
      fetch: recorded.fetch,
      installed: () => "0.13.1",
      deadlineMs: 40,
    });
    const answer = await check.ask();
    assert.equal(answer.enabled, true);
    if (answer.enabled) assert.equal(answer.result, "unreachable");
  });

  it("valid JSON of 16 384 bytes is ok and 16 385 bytes is unreadable, in one chunk and in two", async () => {
    const padded = (bytes: number): Uint8Array => {
      const head = '{"latest":"0.14.0","pad":"';
      const tail = '"}';
      const pad = bytes - head.length - tail.length;
      assert.ok(pad >= 0, `cannot pad to ${bytes}`);
      const text = `${head}${"x".repeat(pad)}${tail}`;
      const encoded = new TextEncoder().encode(text);
      assert.equal(encoded.byteLength, bytes);
      assert.equal((JSON.parse(text) as { latest: string }).latest, "0.14.0");
      return encoded;
    };
    const respond = (body: Uint8Array, split: boolean): Response => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          if (split) {
            const mid = Math.floor(body.byteLength / 2);
            controller.enqueue(body.subarray(0, mid));
            controller.enqueue(body.subarray(mid));
          } else {
            controller.enqueue(body);
          }
          controller.close();
        },
      });
      return new Response(stream, { status: 200, headers: { "content-type": "application/json" } });
    };
    for (const split of [false, true]) {
      const okBody = padded(16_384);
      const okFetch = recordingFetch(() => respond(okBody, split));
      const okCheck = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: okFetch.fetch,
        installed: () => "0.13.1",
      });
      const okAnswer = await okCheck.ask();
      assert.equal(okAnswer.enabled, true, `ok split=${split}`);
      if (okAnswer.enabled) {
        assert.equal(okAnswer.result, "ok", `ok split=${split}`);
        assert.equal(okAnswer.latest, "0.14.0", `ok split=${split}`);
      }

      const overBody = padded(16_385);
      const overFetch = recordingFetch(() => respond(overBody, split));
      const overCheck = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: overFetch.fetch,
        installed: () => "0.13.1",
      });
      const overAnswer = await overCheck.ask();
      assert.equal(overAnswer.enabled, true, `over split=${split}`);
      if (overAnswer.enabled) {
        assert.equal(overAnswer.result, "unreadable", `over split=${split}`);
        assert.equal("latest" in overAnswer, false, `over split=${split}`);
      }
    }
  });

  it("edge-case latest values are unreadable", async () => {
    const cases: unknown[] = [
      "0.14.0-beta.1",
      "0.14",
      "0.014.0",
      "1234567890.0.0",
      14,
      null,
      undefined,
      "v0.14.0",
      " 0.14.0",
    ];
    for (const latest of cases) {
      const body = latest === undefined ? {} : { latest };
      const recorded = recordingFetch(() => jsonResponse(body));
      const check = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: recorded.fetch,
        installed: () => "0.13.1",
      });
      const answer = await check.ask();
      assert.equal(answer.enabled, true, JSON.stringify(latest));
      if (answer.enabled) assert.equal(answer.result, "unreadable", JSON.stringify(latest));
    }
  });
});

describe("update check comparison", () => {
  const table: Array<{ latest: string; updateAvailable: boolean }> = [
    { latest: "0.13.0", updateAvailable: false },
    { latest: "0.13.1", updateAvailable: false },
    { latest: "0.13.2", updateAvailable: true },
    { latest: "0.14.0", updateAvailable: true },
    { latest: "1.0.0", updateAvailable: true },
  ];

  for (const row of table) {
    it(`installed 0.13.1 against latest ${row.latest} is ${row.updateAvailable}`, async () => {
      const recorded = recordingFetch(() => jsonResponse({ latest: row.latest }));
      const check = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: recorded.fetch,
        installed: () => "0.13.1",
      });
      const answer = await check.ask();
      assert.equal(answer.enabled, true);
      if (answer.enabled && answer.result === "ok") {
        assert.equal(answer.latest, row.latest);
        assert.equal(answer.updateAvailable, row.updateAvailable);
      } else {
        assert.fail(JSON.stringify(answer));
      }
    });
  }

  for (const installed of ["unknown", "0.14.0-rc.1"]) {
    it(`installed ${installed} leaves updateAvailable null`, async () => {
      const recorded = recordingFetch(() => jsonResponse({ latest: "0.14.0" }));
      const check = createUpdateCheck({
        env: { VERAX_UPDATE_CHECK: "1" },
        fetch: recorded.fetch,
        installed: () => installed,
      });
      const answer = await check.ask();
      assert.equal(answer.enabled, true);
      if (answer.enabled && answer.result === "ok") {
        assert.equal(answer.installed, installed);
        assert.equal(answer.updateAvailable, null);
      } else {
        assert.fail(JSON.stringify(answer));
      }
    });
  }

  it("the default installed version is bodyVersion()", async () => {
    const recorded = recordingFetch(() => jsonResponse({ latest: "0.13.1" }));
    const check = createUpdateCheck({
      env: {},
      fetch: recorded.fetch,
    });
    const answer = await check.ask();
    assert.equal(answer.installed, bodyVersion());
  });
});

describe("update check cache", () => {
  it("after ok, no new request for 24 hours; after a failure, none for 1 hour", async () => {
    let now = 1_000_000;
    const recorded = recordingFetch(() => jsonResponse({ latest: "0.14.0" }));
    const check = createUpdateCheck({
      env: { VERAX_UPDATE_CHECK: "1" },
      fetch: recorded.fetch,
      installed: () => "0.13.1",
      now: () => now,
    });
    await check.ask();
    assert.equal(recorded.calls.length, 1);
    now += 24 * 60 * 60 * 1000 - 1;
    await check.ask();
    assert.equal(recorded.calls.length, 1);
    now += 1;
    await check.ask();
    assert.equal(recorded.calls.length, 2);

    const failing = recordingFetch(() => jsonResponse({}, 500));
    now = 2_000_000;
    const failCheck = createUpdateCheck({
      env: { VERAX_UPDATE_CHECK: "1" },
      fetch: failing.fetch,
      installed: () => "0.13.1",
      now: () => now,
    });
    await failCheck.ask();
    assert.equal(failing.calls.length, 1);
    now += 60 * 60 * 1000 - 1;
    await failCheck.ask();
    assert.equal(failing.calls.length, 1);
    now += 1;
    await failCheck.ask();
    assert.equal(failing.calls.length, 2);
  });

  it("two concurrent calls share one fetch", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const recorded = recordingFetch(async () => {
      await gate;
      return jsonResponse({ latest: "0.14.0" });
    });
    const check = createUpdateCheck({
      env: { VERAX_UPDATE_CHECK: "1" },
      fetch: recorded.fetch,
      installed: () => "0.13.1",
    });
    const first = check.ask();
    const second = check.ask();
    await Promise.resolve();
    assert.equal(recorded.calls.length, 1);
    release!();
    const [a, b] = await Promise.all([first, second]);
    assert.deepEqual(a, b);
    assert.equal(recorded.calls.length, 1);
  });
});
