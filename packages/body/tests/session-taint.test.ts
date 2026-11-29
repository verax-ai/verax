import { strict as assert } from "node:assert";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { FileLedger } from "../../proxy/src/ledger.ts";
import { loadPolicy } from "../../proxy/src/policy.ts";
import { createProxy } from "../../proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "../../proxy/tests/helpers.ts";
import { runCli } from "../src/cli.ts";
import { doctorExit, runDoctor } from "../src/doctor.ts";
import { parseDownstreamJson } from "../src/downstream.ts";

const POLICY = {
  version: 1,
  default: "deny",
  egress: ["mail.example"],
  rules: [
    {
      id: "message-read",
      tool: "message.read",
      requires: ["verax:read"],
      text: "Reading the inbox needs the read scope.",
    },
    {
      id: "message-send",
      tool: "message.send",
      requires: ["verax:act"],
      text: "Sending a message needs the act scope.",
      egress: true,
    },
  ],
};

function capture() {
  let out = "";
  let err = "";
  return {
    stdout: { write: (s: string) => { out += s; } },
    stderr: { write: (s: string) => { err += s; } },
    text: () => out,
    err: () => err,
  };
}

describe("session taint doctor and cli", () => {
  it("names an unlabelled downstream tool and not one the policy labelled", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-doc-"));
    const downstream = join(dir, "downstream.json");
    const policy = join(dir, "policy.json");
    writeFileSync(
      downstream,
      `${JSON.stringify({
        prefix: "web",
        url: "http://127.0.0.1:9",
        tools: ["fetch", "post"],
        labels: { fetch: ["reads-untrusted"] },
      })}\n`,
      "utf8",
    );
    writeFileSync(
      policy,
      `${JSON.stringify({
        version: 1,
        default: "deny",
        rules: [{ id: "r", tool: "memory.get", requires: [], text: "read" }],
        toolLabels: { "web.post": ["egress"] },
      })}\n`,
      "utf8",
    );
    // fetch is labelled in the document. Drop that label for the assertion below
    // by writing a second document where only post is labelled, in the policy.
    writeFileSync(
      downstream,
      `${JSON.stringify({
        prefix: "web",
        url: "http://127.0.0.1:9",
        tools: ["fetch", "post"],
      })}\n`,
      "utf8",
    );
    const checks = runDoctor(
      {
        VERAX_ISSUER: "http://127.0.0.1:8790",
        VERAX_JWKS_URL: "http://127.0.0.1:8790/.well-known/jwks.json",
        VERAX_AUDIENCE: "http://127.0.0.1:8787",
        VERAX_STATE_DIR: dir,
        VERAX_POLICY_FILE: policy,
        VERAX_DOWNSTREAM: downstream,
      },
      ["node", "cli.ts", "doctor"],
    );
    const fetch = checks.find((c) => c.id === "downstream-unlabelled:web.fetch");
    assert.equal(fetch?.level, "warn");
    assert.match(fetch?.detail ?? "", /reads-untrusted and egress/);
    assert.equal(checks.some((c) => c.id === "downstream-unlabelled:web.post"), false);
    assert.equal(doctorExit(checks), 0);
    assert.throws(
      () =>
        parseDownstreamJson(
          JSON.stringify({
            prefix: "web",
            url: "http://127.0.0.1:9",
            tools: ["fetch"],
            labels: { fetch: ["sends"] },
          }),
        ),
      /downstream-labels-invalid/,
    );
    assert.throws(
      () =>
        parseDownstreamJson(
          JSON.stringify({
            prefix: "web",
            url: "http://127.0.0.1:9",
            tools: ["fetch"],
            labels: { other: ["egress"] },
          }),
        ),
      /downstream-labels-unknown:other/,
    );
  });

  it("explain and taint clear do not take a path from --help", async () => {
    const missing = join(tmpdir(), "verax-taint-help-does-not-exist");
    assert.equal(existsSync(missing), false);
    const explain = capture();
    assert.equal(
      await runCli(["explain", "--help"], { elevated: () => false, stdout: explain.stdout, stderr: explain.stderr }),
      0,
    );
    assert.match(explain.text(), /verax explain/);
    const taint = capture();
    assert.equal(
      await runCli(["taint", "--help"], { elevated: () => false, stdout: taint.stdout, stderr: taint.stderr }),
      0,
    );
    assert.match(taint.text(), /verax taint clear/);
    assert.equal(existsSync(missing), false);
    assert.equal(existsSync(join(process.cwd(), "--help")), false);
  });

  it("prints the taint source for a held call and appends a clear without the ledger lock", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-cli-"));
    const ledger = new FileLedger(dir);
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: queuedNonce(["read-1"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const principal = { brain: "brain-1", scopes: new Set(["verax:act", "verax:read"]), jti: "tok-cli" };
    await proxy.call({ name: "message.read", arguments: {} }, principal);
    const held = await proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-1" } },
      principal,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:send-1/);
    ledger.close();

    const shown = capture();
    const code = await runCli(["explain", dir, "send-1"], {
      elevated: () => false,
      stdout: shown.stdout,
      stderr: shown.stderr,
    });
    assert.equal(code, 0, shown.err());
    assert.match(shown.text(), /reason: session-tainted/);
    assert.match(shown.text(), /rule: message-send/);
    assert.match(shown.text(), /taint source ref: read-1/);
    assert.match(shown.text(), /taint source: [0-9a-f]{64}/);

    const cleared = capture();
    assert.equal(
      await runCli(["taint", "clear", dir, "--session", "tok-cli"], {
        elevated: () => false,
        stdout: cleared.stdout,
        stderr: cleared.stderr,
      }),
      0,
      cleared.err(),
    );
    assert.match(readFileSync(join(dir, "taint-clear.jsonl"), "utf8"), /"session":"tok-cli"/);
    const before = readFileSync(join(dir, "taint-clear.jsonl"), "utf8");
    const bad = capture();
    assert.notEqual(
      await runCli(["taint", "clear", dir, "--session", "bad\nsession"], {
        elevated: () => false,
        stdout: bad.stdout,
        stderr: bad.stderr,
      }),
      0,
    );
    assert.equal(readFileSync(join(dir, "taint-clear.jsonl"), "utf8"), before);
  });
});
