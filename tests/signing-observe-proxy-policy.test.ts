/**
 * Real-proxy confirmation of programmatic Policy.evaluate reasons.
 *
 * These product signatures run in a child whose own env points both
 * VERAX_SIGNING_OBSERVE_DIR and VERAX_SIGNING_OBSERVE_RUN_DIR at a temporary
 * directory. The test reads that directory itself. They are the only product
 * signatures in this suite that do not reach the main unit run's final check:
 * two of the STATUS examples would fail that check (one is unclassified, and
 * the verax.control record is appended by the proxy, not by the halt-resume
 * family's writer), and the multiline result-class-block confirmation is
 * unclassified.
 *
 * The parent counts every observation in the child's directory. An unexpected
 * product signature from another file, or a record with an unknown owner,
 * fails the test.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { asArray, decodeCbor, isCborMap, mapGet } from "@cedulon/cose";
import { signingCoverageMatrix } from "../packages/body/src/signing-coverage.ts";
import { checkObservedCoverage } from "./signing-observe-check.ts";
import { classifySignedBytes } from "./signing-observe-classify.ts";
import { readObservations } from "./signing-observe-io.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const preload = pathToFileURL(join(root, "tests", "signing-observe-preload.mjs")).href;
const child = join(root, "tests", "signing-observe-proxy-policy-child.ts");
const LEDGER_SIGN_PATH = "packages/proxy/src/signing-profile.ts";

type Case = {
  name: string;
  decision: "deny";
  reasonCode: string;
  expect: string | null;
};

const CASES: Case[] = [
  { name: "tool", decision: "deny", reasonCode: "result-class-block:abc\nxyz", expect: null },
  { name: "tool", decision: "deny", reasonCode: "result-class-error", expect: "result-decision" },
  { name: "tool", decision: "deny", reasonCode: "halt-history-mismatch", expect: null },
  { name: "verax.control", decision: "deny", reasonCode: "halt-history-mismatch", expect: "halt-resume-control" },
];

function decisionClaims(bytes: Buffer): { subject: string; decision: string; reasonCode: string } {
  const decoded = asArray(decodeCbor(bytes));
  const payloadBytes = decoded[3];
  assert.ok(payloadBytes instanceof Uint8Array, "decision payload bytes");
  const payload = decodeCbor(payloadBytes);
  assert.equal(isCborMap(payload), true);
  const subject = isCborMap(payload) ? mapGet(payload, -70502) : undefined;
  const decision = isCborMap(payload) ? mapGet(payload, -70506) : undefined;
  const reasonCode = isCborMap(payload) ? mapGet(payload, -70507) : undefined;
  assert.equal(typeof subject, "string");
  assert.equal(typeof decision, "string");
  assert.equal(typeof reasonCode, "string");
  return { subject: subject as string, decision: decision as string, reasonCode: reasonCode as string };
}

describe("signing observe programmatic policy", () => {
  it("classifies real proxy decisions from a child observation directory", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-policy-"));
    const startedDir = process.env.VERAX_SIGNING_OBSERVE_DIR;
    const startedRun = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;
    try {
      const env = {
        ...process.env,
        VERAX_SIGNING_OBSERVE_DIR: dir,
        VERAX_SIGNING_OBSERVE_RUN_DIR: dir,
        VERAX_PROXY_POLICY_CASES: JSON.stringify(CASES.map(({ name, decision, reasonCode }) => ({ name, decision, reasonCode }))),
      };
      const ran = spawnSync(
        process.execPath,
        ["--experimental-strip-types", "--import", preload, child],
        { encoding: "utf8", env, windowsHide: true },
      );
      assert.equal(ran.status, 0, `${ran.stderr}\n${ran.stdout}`);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_DIR, startedDir);
      assert.equal(process.env.VERAX_SIGNING_OBSERVE_RUN_DIR, startedRun);
      const observed = readObservations(dir);
      assert.equal(
        observed.some((row) => row.ownerKind === "unknown" || row.owner == null),
        false,
        JSON.stringify(observed.map((row) => ({ kind: row.kind, ownerKind: row.ownerKind, owner: row.owner }))),
      );
      for (const row of observed) {
        if (row.kind === "sign" && (row.product || row.ownerKind === "product")) {
          assert.equal(row.owner?.path, LEDGER_SIGN_PATH, JSON.stringify({ owner: row.owner, recordType: row.recordType }));
        }
      }
      const productSigns = observed.filter((row) => row.kind === "sign" && row.owner?.path === LEDGER_SIGN_PATH);
      assert.equal(observed.length, CASES.length, JSON.stringify(observed.map((row) => [row.kind, row.ownerKind, row.owner?.path, row.recordType])));
      assert.equal(productSigns.length, CASES.length, JSON.stringify(productSigns.map((row) => row.recordType)));
      const files = readdirSync(dir).filter((name) => name.endsWith(".jsonl"));
      const raw = files.flatMap((name) =>
        readFileSync(join(dir, name), "utf8")
          .split(/\r?\n/)
          .filter((line) => line.trim() !== "")
          .map((line) => JSON.parse(line) as { kind?: string; bytesBase64?: string; messageDigest?: string }),
      );
      for (const [index, item] of CASES.entries()) {
        const row = productSigns[index];
        assert.ok(row, `missing observation ${index}`);
        const signed = raw.find((entry) => entry.kind === "sign" && entry.messageDigest === row.messageDigest);
        assert.ok(signed?.bytesBase64, `missing bytes for ${item.reasonCode}`);
        const bytes = Buffer.from(signed.bytesBase64, "base64");
        const claims = decisionClaims(bytes);
        assert.equal(claims.subject, item.name, JSON.stringify({ item, claims }));
        assert.equal(claims.decision, item.decision, JSON.stringify({ item, claims }));
        assert.equal(claims.reasonCode, item.reasonCode, JSON.stringify({ item, claims }));
        const classified = classifySignedBytes(bytes, {
          site: row.site,
          callers: row.callers,
        });
        assert.equal(classified.recordType, item.expect, JSON.stringify({ item, classified, observed: row.recordType }));
        assert.deepEqual(row.decisionWriter, {
          kind: "product",
          writer: "packages/proxy/src/proxy.ts:381",
          hasResultOf: false,
        });
      }
      const checked = checkObservedCoverage(root, signingCoverageMatrix(), observed);
      assert.equal(checked.ok, false);
      assert.equal(
        checked.failures.some(
          (f) =>
            f.reason === "proxy-module-unprepared" ||
            f.reason === "proxy-module-load-missing" ||
            f.reason === "decision-writer-unknown",
        ),
        false,
        JSON.stringify(checked.failures),
      );
      const mismatches = checked.failures.filter((f) => f.reason === "decision-writer-mismatch");
      assert.deepEqual(
        mismatches.flatMap((f) => f.missingRecordTypes).sort(),
        ["halt-resume-control", "result-decision"],
        JSON.stringify(mismatches),
      );
      const unclassified = checked.failures.filter((f) => f.reason === "unclassified-signature");
      assert.equal(unclassified.length, 2, JSON.stringify(unclassified));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
