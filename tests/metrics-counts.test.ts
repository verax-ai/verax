// The counts in metrics.json: anybody can add to them, and nobody takes one away by sending a request.
import { strict as assert } from "node:assert";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { bumpMetric } from "../packages/body/src/metrics.ts";
import { listen } from "../packages/body/src/server.ts";
import { startDevIssuer } from "./issuer-helper.ts";

const policyFile = fileURLToPath(new URL("../packages/proxy/policy/default.json", import.meta.url));
const AUDIENCE = "http://127.0.0.1/verax-test";

describe("the counts of a body", () => {
  let stateDir: string;
  let file: string;
  let url: string;
  let end: () => Promise<void>;
  const counts = (): Record<string, number> => JSON.parse(readFileSync(file, "utf8")) as Record<string, number>;
  const withoutToken = async (): Promise<string> => {
    const res = await fetch(url, { method: "POST", body: "{}", headers: { "content-type": "application/json" } });
    await res.text();
    return `${res.status} ${res.headers.has("www-authenticate")}`;
  };

  before(async () => {
    stateDir = mkdtempSync(join(tmpdir(), "verax-counts-"));
    file = join(stateDir, "metrics.json");
    const issuer = await startDevIssuer(0, AUDIENCE);
    const server = await listen({ issuer: issuer.issuer, jwksUrl: issuer.jwksUrl, audience: AUDIENCE, stateDir, policyFile, bindHost: "127.0.0.1", bindPort: 0, tlsTerminated: false });
    const address = server.address();
    assert.ok(address !== null && typeof address === "object");
    url = `http://127.0.0.1:${address.port}/mcp`;
    end = async () => {
      await new Promise((resolve) => server.close(resolve));
      await issuer.close();
    };
  });
  after(async () => {
    await end();
    rmSync(stateDir, { recursive: true, force: true });
  });
  beforeEach(() => rmSync(file, { recursive: true, force: true }));

  it("requests without a token at the same moment are all counted, and leave the refusals without a record", async () => {
    writeFileSync(file, '{"disk_deny_unrecorded":5}\n');
    const said = await Promise.all(Array.from({ length: 40 }, withoutToken));
    assert.deepEqual([...new Set(said)], ["401 true"]);
    assert.deepEqual(counts(), { disk_deny_unrecorded: 5, unauthenticated_requests: 40 });
  });

  it("whoever reads the file meanwhile finds counts in it, and never fewer than before", async () => {
    await bumpMetric(stateDir, "a");
    let ended = false;
    const all = Promise.all(Array.from({ length: 300 }, async (_, i) => {
      await new Promise((resolve) => setTimeout(resolve, i));
      await bumpMetric(stateDir, "a");
    })).finally(() => {
      ended = true;
    });
    let last = 0;
    let reads = 0;
    try {
      while (!ended) {
        const { a } = counts();
        assert.ok(a! >= last, `${a} after ${last}`);
        last = a!;
        reads += 1;
        await new Promise((resolve) => setImmediate(resolve));
      }
    } finally {
      await all;
    }
    assert.ok(reads > 20, `${reads}`);
    assert.deepEqual(counts(), { a: 301 });
  });

  for (const held of ["null", "7", '"x"', "[]", "{", '{"unauthenticated_requests":"x"}', '{"unauthenticated_requests":null}']) {
    it(`a file that holds ${held} changes no answer, and counting starts again`, async () => {
      writeFileSync(file, held);
      assert.equal(await withoutToken(), "401 true");
      assert.deepEqual(counts(), { unauthenticated_requests: 1 });
    });
  }

  it("what the file could not take is in it after the next one", async () => {
    mkdirSync(file);
    assert.equal(await withoutToken(), "401 true");
    await bumpMetric(stateDir, "disk_deny_unrecorded");
    rmSync(file, { recursive: true });
    assert.equal(await withoutToken(), "401 true");
    assert.deepEqual(counts(), { disk_deny_unrecorded: 1, unauthenticated_requests: 2 });
    assert.deepEqual(readdirSync(stateDir).filter((name) => name.startsWith("metrics.json.")), []);
  });
});
