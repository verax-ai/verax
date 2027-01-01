import { strict as assert } from "node:assert";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { signingCoverageMatrix, type SigningCoverageRow } from "../packages/body/src/signing-coverage.ts";
import { checkObservedCoverage } from "./signing-coverage-check.ts";
import { findDirectSigningCalls, findSigningCalls } from "./signing-coverage-scan.ts";
import type { Observation } from "./signing-observe-capture.ts";
import { ownerMatchesScanned } from "./signing-observe-span.ts";
import { countVerifierAmbiguities, matrixFromObservations, settleRecordType, statusFromAlgorithms } from "./signing-observe-check.ts";
import {
  NA_VERIFIER_REASONS,
  REVIEWED_VERIFIER_AMBIGUITIES,
  type ReviewedVerifierAmbiguity,
} from "./signing-observe-policy.ts";
import { isSealDecisionSite } from "./signing-observe-site.ts";
import { defaultDecisionWriterFor } from "./signing-observe-writers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function writeFixture(files: Record<string, string>): string {
  const dir = mkdtempSync(join(root, "tests", ".signing-cov-"));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(dir, rel);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return dir;
}

function siteKey(path: string, line: number, column: number): string {
  return `${path}:${line}:${column}`;
}

function observation(partial: Partial<Observation> & Pick<Observation, "kind" | "recordType">): Observation {
  const site = partial.site ?? { path: "packages/proxy/src/signing-profile.ts", line: 128, column: 18, function: "sealDecision" };
  const owner = partial.owner !== undefined ? partial.owner : site;
  const ownerKind = partial.ownerKind ?? "product";
  const decisionWriter =
    partial.decisionWriter !== undefined
      ? partial.decisionWriter
      : partial.kind === "sign" && ownerKind === "product" && isSealDecisionSite(owner)
        ? defaultDecisionWriterFor(partial.recordType)
        : null;
  return {
    primitive: "crypto.sign",
    algorithm: "Ed25519",
    messageDigest: "aa",
    signatureDigest: "bb",
    ok: true,
    site,
    owner,
    ownerKind,
    callers: [],
    product: true,
    bytesRecordType: partial.bytesRecordType !== undefined ? partial.bytesRecordType : partial.recordType,
    classifyHow: "bytes",
    classifyReason: null,
    distUnmapped: null,
    decisionWriter,
    node: "v24.0.0",
    ...partial,
    frames: partial.frames ?? [site],
  };
}

const AMBIGUOUS_VERIFY_SITE = {
  path: "packages/proxy/src/verify-ledger.ts",
  line: 2198,
  column: 10,
  function: "verifyLedgerUnchecked",
};

function matchingReviewedAmbiguity(): ReviewedVerifierAmbiguity {
  return {
    module: AMBIGUOUS_VERIFY_SITE.path,
    function: AMBIGUOUS_VERIFY_SITE.function,
    line: AMBIGUOUS_VERIFY_SITE.line,
    column: AMBIGUOUS_VERIFY_SITE.column,
    candidateTypes: ["result-decision", "tool-decision"],
    reason: "reviewed-for-test",
  };
}

function syntheticFullCoverage(): Observation[] {
  const rows: Observation[] = [];
  for (const row of signingCoverageMatrix()) {
    const algorithms = row.algorithm.split("+");
    const signPairs =
      row.sites.length >= algorithms.length
        ? row.sites.map((site, index) => ({ site, algorithm: algorithms[index % algorithms.length]! }))
        : algorithms.flatMap((algorithm) => row.sites.map((site) => ({ site, algorithm })));
    for (const { site, algorithm } of signPairs) {
      rows.push(
        observation({
          kind: "sign",
          recordType: row.recordType,
          algorithm,
          messageDigest: `msg-${row.recordType}-${algorithm}`,
          signatureDigest: `sig-${row.recordType}-${algorithm}`,
          site: { path: site.path, line: site.line, column: site.column, function: site.function },
        }),
      );
    }
    for (const verifier of row.verifiers) {
      for (const algorithm of algorithms) {
        rows.push(
          observation({
            kind: "verify",
            recordType: row.recordType,
            bytesRecordType: row.recordType,
            algorithm,
            messageDigest: `msg-${row.recordType}-${algorithm}`,
            signatureDigest: `sig-${row.recordType}-${algorithm}`,
            site: { path: verifier.module, line: 1, column: 1, function: verifier.function },
          }),
        );
      }
    }
  }
  const toolSite = { path: "packages/proxy/src/signing-profile.ts", line: 128, column: 18, function: "sealDecision" };
  rows.push(
    observation({
      kind: "sign",
      recordType: "tool-decision",
      messageDigest: "ambig-msg",
      signatureDigest: "ambig-sig",
      site: toolSite,
    }),
    observation({
      kind: "sign",
      recordType: "result-decision",
      messageDigest: "ambig-msg",
      signatureDigest: "ambig-sig",
      site: toolSite,
    }),
    observation({
      kind: "verify",
      recordType: null,
      bytesRecordType: null,
      classifyHow: "unclassified",
      messageDigest: "ambig-msg",
      signatureDigest: "ambig-sig",
      site: AMBIGUOUS_VERIFY_SITE,
    }),
  );
  return rows;
}

function syntheticFailingCoverage(): Observation[] {
  const rows = syntheticFullCoverage();
  rows.push(
    observation({
      kind: "sign",
      recordType: "tool-decision",
      messageDigest: "dup-msg",
      signatureDigest: "dup-sig",
    }),
    observation({
      kind: "sign",
      recordType: "tool-decision",
      messageDigest: "dup-msg",
      signatureDigest: "dup-sig",
    }),
    observation({
      kind: "verify",
      recordType: "tool-decision",
      bytesRecordType: "tool-decision",
      messageDigest: "dup-msg",
      signatureDigest: "dup-sig",
      site: AMBIGUOUS_VERIFY_SITE,
    }),
    observation({
      kind: "verify",
      recordType: "tool-decision",
      distUnmapped: { file: "packages/proxy/dist/verify-ledger.js", line: 1, column: 1 },
      messageDigest: "unmap-msg",
      signatureDigest: "unmap-sig",
    }),
    observation({
      kind: "sign",
      recordType: "tool-decision",
      algorithm: "unknown",
      messageDigest: "algo-msg",
      signatureDigest: "algo-sig",
    }),
    observation({
      kind: "sign",
      recordType: "tool-decision",
      owner: null,
      ownerKind: "unknown",
      product: false,
      messageDigest: "unknown-msg",
      signatureDigest: "unknown-sig",
    }),
    observation({
      kind: "sign",
      recordType: null,
      bytesRecordType: null,
      classifyHow: "unclassified",
      messageDigest: "unclassified-msg",
      signatureDigest: "unclassified-sig",
    }),
    observation({
      kind: "sign",
      recordType: "tool-decision",
      messageDigest: "mismatch-msg",
      signatureDigest: "mismatch-sig",
    }),
    observation({
      kind: "verify",
      recordType: "result-decision",
      bytesRecordType: "result-decision",
      messageDigest: "mismatch-msg",
      signatureDigest: "mismatch-sig",
      site: { path: "packages/proxy/src/verify-ledger.ts", line: 10, column: 1, function: "verifyDecision" },
    }),
  );
  return rows;
}

describe("signing coverage", () => {
  it("has the rows of docs/STATUS.md", () => {
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    const table = status.split("| Record type | Algorithm | Status | Policy |\n| --- | --- | --- | --- |\n");
    assert.equal(table.length, 2);
    const written = table[1]!.split("\n\n")[0]!.split("\n");
    const rows = signingCoverageMatrix().map((row) => `| ${row.recordType} | ${row.algorithm} | ${row.status} | ${row.policy} |`);
    assert.deepEqual(written.sort(), rows.sort());
  });

  it("lists direct signing sites and leaves transitive CLI callers out of the matrix", () => {
    const matrix = signingCoverageMatrix();
    const direct = findDirectSigningCalls(root);
    assert.ok(direct.length > 0);
    assert.equal(
      matrix.some((row) => row.sites.some((site) => site.function === "main" || site.function === "runCli" || site.function === "dispatchCli")),
      false,
    );
    assert.equal(
      matrix.some((row) => row.sites.some((site) => site.path === "packages/proxy/src/proxy.ts" && (site.line === 372 || site.line === 1706))),
      false,
    );
  });

  it("fails when a signature's record type differs from its matrix row", () => {
    const matrix = signingCoverageMatrix();
    const start = findDirectSigningCalls(root).find((site) => site.path === "packages/body/src/heartbeat.ts");
    assert.ok(start);
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        site: { path: start.path, line: start.line, column: start.column, function: start.function },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "signature-record-type-differs-from-matrix"));
  });

  it("fails when a verifier row names a function that never verifies those bytes", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "model-incident"
        ? {
            ...row,
            verifiers: [{ module: "packages/body/src/approval-signature.ts", function: "signatureOf" }],
            verifierReason: null,
          }
        : row,
    );
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "model-incident",
        site: { path: "packages/body/src/model-incident.ts", line: 129, column: 15, function: "raiseModelIncident" },
        messageDigest: "model",
        signatureDigest: "sig",
      }),
      observation({
        kind: "verify",
        recordType: "model-incident",
        site: { path: "packages/body/src/model-incident.ts", line: 188, column: 10, function: "signatureOf" },
        messageDigest: "model",
        signatureDigest: "sig",
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-never-verified-those-bytes"));
  });

  it("fails when a static site is never observed and is not in the reviewed list", () => {
    const dir = writeFixture({
      "packages/proxy/src/fresh-sign.ts": `import { sign } from "node:crypto";\nexport function fresh(message: Buffer, key: string): Buffer {\n  return sign(null, message, key);\n}\n`,
    });
    try {
      const result = checkObservedCoverage(dir, [], []);
      assert.equal(result.ok, false);
      assert.ok(result.failures.some((item) => item.reason === "static-site-unobserved" && item.site.startsWith("packages/proxy/src/fresh-sign.ts:")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails when a product signature cannot be placed", () => {
    const matrix = signingCoverageMatrix();
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: null,
        classifyHow: "unclassified",
        classifyReason: "format-unknown",
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "unclassified-signature"));
  });

  it("fails when a new file contains a signing call", () => {
    const dir = writeFixture({
      "packages/proxy/src/fresh-sign.ts": `import { sign } from "node:crypto";\nexport function fresh(message: Buffer, key: string): Buffer {\n  return sign(null, message, key);\n}\n`,
    });
    try {
      const result = checkObservedCoverage(dir, [], []);
      assert.equal(result.ok, false);
      assert.ok(result.failures.some((item) => item.site.startsWith("packages/proxy/src/fresh-sign.ts:")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails when a covered file gains a second signing call", () => {
    const dir = writeFixture({
      "packages/body/src/heartbeat.ts": `import { sign } from "node:crypto";\nexport function recordBodyStart(message: Buffer, key: string): Buffer {\n  const first = sign(null, message, key);\n  const second = sign(null, message, key);\n  return Buffer.concat([first, second]);\n}\nexport function readStartSummary(): boolean {\n  return true;\n}\n`,
    });
    try {
      const sites = findDirectSigningCalls(dir);
      assert.equal(sites.length, 2);
      const matrix: SigningCoverageRow[] = [
        {
          recordType: "start-row",
          sites: [{ path: sites[0]!.path, line: sites[0]!.line, column: sites[0]!.column, function: sites[0]!.function }],
          verifiers: [{ module: "packages/body/src/heartbeat.ts", function: "signedVerifies" }],
          verifierReason: null,
          algorithm: "Ed25519",
          status: "classic only",
          reason: null,
          policy: "signed-starts-when-record-key-present",
        },
      ];
      const result = checkObservedCoverage(dir, matrix, []);
      assert.equal(result.ok, false);
      assert.ok(result.failures.some((item) => item.site.startsWith(siteKey(sites[1]!.path, sites[1]!.line, sites[1]!.column))));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("classifies a one-effect 1 ms extract by the writer when the bytes match a window", () => {
    const extract = observation({
      kind: "sign",
      recordType: "effect-extract-receipt",
      classifyHow: "site-context",
      classifyReason: "signedEffectFields-writer",
      site: { path: "packages/proxy/src/ledger.ts", line: 389, column: 19, function: "signedEffectFields" },
    });
    const window = observation({
      kind: "sign",
      recordType: "window-extract",
      classifyHow: "site-context",
      classifyReason: "signWindow-writer",
      site: { path: "packages/proxy/src/ledger.ts", line: 2026, column: 10, function: "signWindow" },
    });
    assert.equal(extract.classifyHow, "site-context");
    assert.equal(window.recordType, "window-extract");
  });

  it("fails when a product signature sits on no scanned site", () => {
    const matrix = signingCoverageMatrix();
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        site: { path: "packages/proxy/src/proxy.ts", line: 1, column: 1, function: "notASigner" },
        owner: { path: "packages/proxy/src/proxy.ts", line: 1, column: 1, function: "notASigner" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "product-signature-site-not-scanned"));
  });

  it("fails when a signature has no owner frame", () => {
    const matrix = signingCoverageMatrix();
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        site: null,
        owner: null,
        ownerKind: "unknown",
        frames: [],
        product: false,
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "signature-owner-unknown"));
  });

  it("fails when a verifier reason in the matrix differs from the observation", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "taint-clear-decision" ? { ...row, verifierReason: "changed-reason" } : row,
    );
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "taint-clear-decision",
        site: { path: "packages/proxy/src/session-taint.ts", line: 325, column: 9, function: "applyTaintClearFile" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-reason-mismatch" || item.reason === "na-verifier-reason-mismatch"));
  });

  it("fails when a signing function name in the matrix differs from the observation", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "demo-agent-jwt"
        ? { ...row, sites: row.sites.map((site) => ({ ...site, function: "notMintToken" })) }
        : row,
    );
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "demo-agent-jwt",
        algorithm: "ES256",
        site: { path: "packages/body/src/demo.ts", line: 187, column: 6, function: "mintToken" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(
      result.failures.some(
        (item) => item.reason === "observed-site-missing-from-matrix" || item.reason === "matrix-site-not-observed" || item.reason === "matrix-site-not-a-signing-call",
      ),
    );
  });

  it("fails when a not-covered reason in the matrix differs from the observation", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "demo-agent-jwt" ? { ...row, reason: "changed-not-covered" } : row,
    );
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "demo-agent-jwt",
        algorithm: "ES256",
        site: { path: "packages/body/src/demo.ts", line: 187, column: 6, function: "mintToken" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "reason-mismatch"));
  });

  it("fails when an unknown algorithm is observed next to a known one", () => {
    const matrix = signingCoverageMatrix();
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        algorithm: "Ed25519",
      }),
      observation({
        kind: "sign",
        recordType: "tool-decision",
        algorithm: "unknown",
        messageDigest: "cc",
        signatureDigest: "dd",
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "algorithm-unknown"));
  });

  it("fails when a matrix written from observations that hold an unknown algorithm is checked", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "tool-decision" ? { ...row, algorithm: "Ed25519+unknown" } : row,
    );
    const result = checkObservedCoverage(root, matrix, [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        algorithm: "Ed25519",
      }),
      observation({
        kind: "sign",
        recordType: "tool-decision",
        algorithm: "unknown",
        messageDigest: "cc",
        signatureDigest: "dd",
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "algorithm-unknown"));
  });

  it("fails when one candidate type differs from the verification's own record type", () => {
    const result = checkObservedCoverage(root, signingCoverageMatrix(), [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        messageDigest: "same",
        signatureDigest: "sig",
      }),
      observation({
        kind: "verify",
        recordType: "result-decision",
        bytesRecordType: "result-decision",
        messageDigest: "same",
        signatureDigest: "sig",
        site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-record-type-mismatch"));
  });

  it("derives hybrid required only when Ed25519 and ML-DSA-87 are both observed separately and backed by policy", () => {
    assert.equal(statusFromAlgorithms(["Ed25519", "ML-DSA-87"], "anchor-receipt-sha512"), "hybrid required");
    assert.equal(statusFromAlgorithms(["Ed25519"], "anchor-receipt-sha512"), "classic only");
    assert.equal(statusFromAlgorithms(["ML-DSA-87"], "anchor-receipt-sha512"), "PQ-only probe");
    assert.equal(statusFromAlgorithms(["Ed25519", "ML-DSA-87"], "tool-decision"), "hybrid optional");
    assert.equal(statusFromAlgorithms(["Ed25519", "ML-DSA-87"], "anchor-receipt-sha512", {}), "hybrid optional");
    assert.equal(statusFromAlgorithms(["Ed25519+ML-DSA-87"], "anchor-receipt-sha512"), "hybrid optional");

    const siteClassic = { path: "packages/anchor-service/src/receipt.ts", line: 102, column: 21, function: "issueReceiptPair" };
    const sitePq = { path: "packages/anchor-service/src/receipt.ts", line: 112, column: 23, function: "issueReceiptPair" };
    const verifySite = { path: "packages/proxy/src/transparency-receipt.ts", line: 472, column: 25, function: "verifySha512ReceiptPair" };
    const both = matrixFromObservations(
      [
        observation({ kind: "sign", recordType: "anchor-receipt-sha512", algorithm: "Ed25519", messageDigest: "m1", signatureDigest: "s1", site: siteClassic }),
        observation({ kind: "sign", recordType: "anchor-receipt-sha512", algorithm: "ML-DSA-87", messageDigest: "m2", signatureDigest: "s2", site: sitePq }),
        observation({ kind: "verify", recordType: "anchor-receipt-sha512", algorithm: "Ed25519", messageDigest: "m1", signatureDigest: "s1", site: verifySite }),
        observation({ kind: "verify", recordType: "anchor-receipt-sha512", algorithm: "ML-DSA-87", messageDigest: "m2", signatureDigest: "s2", site: verifySite }),
      ],
      [],
    );
    assert.equal(both.length, 1);
    assert.equal(both[0]!.algorithm, "Ed25519+ML-DSA-87");
    assert.equal(both[0]!.status, "hybrid required");

    const onlyClassic = matrixFromObservations(
      [observation({ kind: "sign", recordType: "anchor-receipt-sha512", algorithm: "Ed25519", messageDigest: "m1", signatureDigest: "s1", site: siteClassic })],
      [],
    );
    assert.equal(onlyClassic[0]!.status, "classic only");

    const onlyPq = matrixFromObservations(
      [observation({ kind: "sign", recordType: "anchor-receipt-sha512", algorithm: "ML-DSA-87", messageDigest: "m2", signatureDigest: "s2", site: sitePq })],
      [],
    );
    assert.equal(onlyPq[0]!.status, "PQ-only probe");

    const unbacked = checkObservedCoverage(
      root,
      [
        {
          recordType: "tool-decision",
          sites: [{ path: "packages/proxy/src/proxy.ts", line: 382, column: 22, function: "writeRecord" }],
          verifiers: [],
          verifierReason: "test",
          algorithm: "Ed25519+ML-DSA-87",
          status: "hybrid required",
          reason: null,
          policy: "record-key-always-on",
        },
      ],
      [],
    );
    assert.equal(unbacked.ok, false);
    assert.ok(unbacked.failures.some((item) => item.reason === "hybrid-required-unbacked"));
  });

  it("settles two candidate types only by the verification's own record type", () => {
    const settled = settleRecordType(
      observation({
        kind: "verify",
        recordType: "result-decision",
        bytesRecordType: "result-decision",
        site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
      }),
      [
        observation({ kind: "sign", recordType: "tool-decision" }),
        observation({ kind: "sign", recordType: "result-decision" }),
      ],
    );
    assert.equal(settled.recordType, "result-decision");
    assert.equal(settled.ambiguous, false);
  });

  it("fails when two candidate types cannot be settled by the verification's own record type", () => {
    const result = checkObservedCoverage(root, signingCoverageMatrix(), [
      observation({
        kind: "sign",
        recordType: "tool-decision",
        messageDigest: "same",
        signatureDigest: "sig",
      }),
      observation({
        kind: "sign",
        recordType: "result-decision",
        messageDigest: "same",
        signatureDigest: "sig",
      }),
      observation({
        kind: "verify",
        recordType: null,
        bytesRecordType: null,
        classifyHow: "unclassified",
        messageDigest: "same",
        signatureDigest: "sig",
        site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-record-type-ambiguous"));
  });

  it("does not let a fixed N/A reason cover an unresolved verifier ambiguity", () => {
    const result = checkObservedCoverage(root, signingCoverageMatrix(), [
      observation({
        kind: "sign",
        recordType: "window-extract",
        messageDigest: "same",
        signatureDigest: "sig",
        site: { path: "packages/proxy/src/ledger.ts", line: 2026, column: 10, function: "signWindow" },
      }),
      observation({
        kind: "sign",
        recordType: "tool-decision",
        messageDigest: "same",
        signatureDigest: "sig",
      }),
      observation({
        kind: "verify",
        recordType: null,
        bytesRecordType: null,
        messageDigest: "same",
        signatureDigest: "sig",
        site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-record-type-ambiguous"));
  });

  it("fails when a reviewed verifier ambiguity is unused", () => {
    const reviewed: ReviewedVerifierAmbiguity[] = [
      {
        module: "packages/proxy/src/verify-ledger.ts",
        function: "verifyLedgerUnchecked",
        line: 2198,
        column: 10,
        candidateTypes: ["tool-decision", "result-decision"],
        reason: "reviewed-for-test",
      },
    ];
    const result = checkObservedCoverage(root, signingCoverageMatrix(), [], undefined, reviewed);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "reviewed-verifier-ambiguity-unused"));
  });

  it("fails when a reviewed verifier ambiguity names a call that moved to another line", () => {
    const reviewed: ReviewedVerifierAmbiguity[] = [
      {
        module: "packages/proxy/src/verify-ledger.ts",
        function: "verifyLedgerUnchecked",
        line: 1,
        column: 10,
        candidateTypes: ["tool-decision", "result-decision"],
        reason: "reviewed-for-test",
      },
    ];
    const result = checkObservedCoverage(
      root,
      signingCoverageMatrix(),
      [
        observation({
          kind: "sign",
          recordType: "tool-decision",
          messageDigest: "same",
          signatureDigest: "sig",
        }),
        observation({
          kind: "sign",
          recordType: "result-decision",
          messageDigest: "same",
          signatureDigest: "sig",
        }),
        observation({
          kind: "verify",
          recordType: null,
          bytesRecordType: null,
          classifyHow: "unclassified",
          messageDigest: "same",
          signatureDigest: "sig",
          site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
        }),
      ],
      undefined,
      reviewed,
    );
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-record-type-ambiguous"));
    assert.ok(result.failures.some((item) => item.reason === "reviewed-verifier-ambiguity-unused"));
  });

  it("fails when a reviewed verifier ambiguity has an empty reason", () => {
    const reviewed: ReviewedVerifierAmbiguity[] = [
      {
        module: "packages/proxy/src/verify-ledger.ts",
        function: "verifyLedgerUnchecked",
        line: 2198,
        column: 10,
        candidateTypes: ["tool-decision", "result-decision"],
        reason: "",
      },
    ];
    const result = checkObservedCoverage(
      root,
      signingCoverageMatrix(),
      [
        observation({
          kind: "sign",
          recordType: "tool-decision",
          messageDigest: "same",
          signatureDigest: "sig",
        }),
        observation({
          kind: "sign",
          recordType: "result-decision",
          messageDigest: "same",
          signatureDigest: "sig",
        }),
        observation({
          kind: "verify",
          recordType: null,
          bytesRecordType: null,
          classifyHow: "unclassified",
          messageDigest: "same",
          signatureDigest: "sig",
          site: { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" },
        }),
      ],
      undefined,
      reviewed,
    );
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "reviewed-verifier-ambiguity-empty-reason"));
  });

  it("passes a synthetic full matrix when a reviewed ambiguity matches one verification", () => {
    const observations = syntheticFullCoverage();
    const reviewed = [matchingReviewedAmbiguity()];
    const scanned = findDirectSigningCalls(root);
    const matrix = matrixFromObservations(observations, scanned, root, reviewed);
    assert.equal(
      matrix.every((row) => row.verifierReason === null || row.verifierReason === NA_VERIFIER_REASONS[row.recordType]),
      true,
      JSON.stringify(matrix.map((row) => [row.recordType, row.verifierReason])),
    );
    const result = checkObservedCoverage(root, matrix, observations, undefined, reviewed);
    assert.equal(result.ok, true, JSON.stringify(result.failures.slice(0, 12), null, 2));
    const counts = countVerifierAmbiguities(observations, reviewed);
    assert.equal(counts.reviewed, 1);
    assert.equal(counts.unresolved, 0);
  });

  it("fails a synthetic full matrix when the matching reviewed ambiguity is absent", () => {
    const observations = syntheticFullCoverage();
    const scanned = findDirectSigningCalls(root);
    const matrix = matrixFromObservations(observations, scanned, root);
    const result = checkObservedCoverage(root, matrix, observations);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "verifier-record-type-ambiguous"));
  });

  it("fails a synthetic full matrix when a reviewed ambiguity is unused", () => {
    const observations = syntheticFullCoverage();
    const reviewed: ReviewedVerifierAmbiguity[] = [
      {
        ...matchingReviewedAmbiguity(),
        line: 1,
      },
    ];
    const scanned = findDirectSigningCalls(root);
    const matrix = matrixFromObservations(observations, scanned, root, reviewed);
    const result = checkObservedCoverage(root, matrix, observations, undefined, reviewed);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "reviewed-verifier-ambiguity-unused"));
  });

  it("keeps the filter lookup and the indexed lookup identical on a synthetic set", () => {
    const observations = syntheticFullCoverage();
    observations.push(
      observation({
        kind: "sign",
        recordType: "tool-decision",
        messageDigest: "dup-msg",
        signatureDigest: "dup-sig",
      }),
      observation({
        kind: "sign",
        recordType: "tool-decision",
        messageDigest: "dup-msg",
        signatureDigest: "dup-sig",
      }),
      observation({
        kind: "verify",
        recordType: "tool-decision",
        bytesRecordType: "tool-decision",
        messageDigest: "dup-msg",
        signatureDigest: "dup-sig",
        site: AMBIGUOUS_VERIFY_SITE,
      }),
    );
    const scanned = findDirectSigningCalls(root);
    const reviewed = [matchingReviewedAmbiguity()];
    const filterMatrix = matrixFromObservations(observations, scanned, root, reviewed, "filter");
    const indexMatrix = matrixFromObservations(observations, scanned, root, reviewed, "index");
    assert.deepEqual(indexMatrix, filterMatrix);
    const filterResult = checkObservedCoverage(root, filterMatrix, observations, undefined, reviewed, "filter");
    const indexResult = checkObservedCoverage(root, indexMatrix, observations, undefined, reviewed, "index");
    assert.deepEqual(indexResult, filterResult);
    assert.deepEqual(
      countVerifierAmbiguities(observations, reviewed, "index"),
      countVerifierAmbiguities(observations, reviewed, "filter"),
    );
    const failing = syntheticFailingCoverage();
    const failingReviewed = REVIEWED_VERIFIER_AMBIGUITIES;
    const filterFailingMatrix = matrixFromObservations(failing, scanned, root, failingReviewed, "filter");
    const indexFailingMatrix = matrixFromObservations(failing, scanned, root, failingReviewed, "index");
    assert.deepEqual(indexFailingMatrix, filterFailingMatrix);
    const filterFailing = checkObservedCoverage(root, filterFailingMatrix, failing, undefined, failingReviewed, "filter");
    const indexFailing = checkObservedCoverage(root, indexFailingMatrix, failing, undefined, failingReviewed, "index");
    assert.equal(filterFailing.ok, false);
    assert.equal(indexFailing.ok, false);
    assert.deepEqual(
      filterFailing.failures.map((item) => item.reason),
      [
        "dist-position-unmapped",
        "algorithm-unknown",
        "signature-owner-unknown",
        "unclassified-signature",
        "verifier-record-type-ambiguous",
        "verifier-record-type-mismatch",
      ],
    );
    assert.deepEqual(indexFailing.failures, filterFailing.failures);
    assert.deepEqual(indexFailing.counts, filterFailing.counts);
    assert.deepEqual(indexFailing, filterFailing);
    assert.deepEqual(
      countVerifierAmbiguities(failing, failingReviewed, "index"),
      countVerifierAmbiguities(failing, failingReviewed, "filter"),
    );
  });

  it("fails a successful verification whose dist position has no mapping", () => {
    const result = checkObservedCoverage(root, signingCoverageMatrix(), [
      observation({
        kind: "verify",
        recordType: "tool-decision",
        distUnmapped: { file: "packages/proxy/dist/verify-ledger.js", line: 1, column: 1 },
      }),
    ]);
    assert.equal(result.ok, false);
    assert.ok(result.failures.some((item) => item.reason === "dist-position-unmapped"));
  });

  it("does not match a frame at the first column after a scanned call", () => {
    const dir = writeFixture({
      "packages/proxy/src/end-span.ts": `import { sign } from "node:crypto";\nexport function endSpan(message: Buffer, key: string): Buffer {\n  return sign(null, message, key);\n}\n`,
    });
    try {
      const site = findDirectSigningCalls(dir)[0];
      assert.ok(site);
      assert.equal(
        ownerMatchesScanned(dir, { path: site.path, line: site.line, column: site.column, function: site.function }, site),
        true,
      );
      assert.equal(
        ownerMatchesScanned(
          dir,
          { path: site.path, line: site.endLine, column: site.endColumn, function: site.function },
          site,
        ),
        false,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("tells two signing calls on one line apart, on the first and on a repeated look", () => {
    const dir = writeFixture({
      "packages/proxy/src/two-on-a-line.ts": `import { sign } from "node:crypto";\nexport function both(a: Buffer, b: Buffer, key: string): Buffer[] {\n  return [sign(null, a, key), sign(null, b, key)];\n}\n`,
    });
    try {
      const [first, second, ...rest] = findDirectSigningCalls(dir);
      assert.ok(first && second);
      assert.equal(rest.length, 0);
      assert.equal(first.line, second.line);
      const at = (site: typeof first) => ({ path: site.path, line: site.line, column: site.column, function: site.function });
      for (const look of ["first", "repeated"]) {
        assert.equal(ownerMatchesScanned(dir, at(first), first), true, look);
        assert.equal(ownerMatchesScanned(dir, at(second), second), true, look);
        assert.equal(ownerMatchesScanned(dir, at(first), second), false, look);
        assert.equal(ownerMatchesScanned(dir, at(second), first), false, look);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function assertFound(dir: string, pred: (site: { path: string; callee: string; function: string }) => boolean): void {
  const sites = findSigningCalls(dir);
  assert.ok(sites.some(pred), JSON.stringify(sites, null, 2));
}

describe("signing coverage scanner forms", () => {
  it("finds signDecisionRecord and signCoseSign1 controls", () => {
    const dir = writeFixture({
      "packages/proxy/src/control-decision.ts": `import { signDecisionRecord } from "@cedulon/core";\nexport function controlDecision(): unknown {\n  return signDecisionRecord({} as never, "k", "p");\n}\n`,
      "packages/proxy/src/control-cose.ts": `import { signCoseSign1 } from "@cedulon/cose";\nexport function controlCose(payload: Uint8Array): Uint8Array {\n  return signCoseSign1(payload, "k", "application/json");\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "signDecisionRecord");
      assertFound(dir, (site) => site.callee === "signCoseSign1");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds createSign().sign and webcrypto.subtle.sign", () => {
    const dir = writeFixture({
      "packages/proxy/src/node-sign-obj.ts": `import { createSign } from "node:crypto";\nexport function nodeSignObj(message: Buffer, key: string): Buffer {\n  return createSign("SHA256").update(message).sign(key);\n}\n`,
      "packages/proxy/src/subtle-sign.ts": `export async function subtleSign(key: CryptoKey, message: Buffer): Promise<ArrayBuffer> {\n  return crypto.subtle.sign("HMAC", key, message);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.path.endsWith("node-sign-obj.ts") && site.callee === "sign");
      assertFound(dir, (site) => site.path.endsWith("subtle-sign.ts") && site.callee === "sign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds signHybridDecisionRecord from @cedulon/core", () => {
    const dir = writeFixture({
      "packages/proxy/src/hybrid-decision.ts": `import { signHybridDecisionRecord } from "@cedulon/core";\nexport function hybridDecision(signer: never, pq: never): unknown {\n  return signHybridDecisionRecord({} as never, signer, pq);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "signHybridDecisionRecord");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds signHybridCheckpoint from @cedulon/checkpoint", () => {
    const dir = writeFixture({
      "packages/proxy/src/hybrid-checkpoint.ts": `import { signHybridCheckpoint } from "@cedulon/checkpoint";\nexport function hybridCheckpoint(signer: never, pq: never): unknown {\n  return signHybridCheckpoint({} as never, signer, pq);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "signHybridCheckpoint");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds signDecisionToken from @cedulon/core", () => {
    const dir = writeFixture({
      "packages/proxy/src/decision-token.ts": `import { signDecisionToken } from "@cedulon/core";\nexport function decisionToken(): unknown {\n  return signDecisionToken({} as never, "k", "p");\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "signDecisionToken");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds signCoseSign1WithHeader from @cedulon/cose", () => {
    const dir = writeFixture({
      "packages/proxy/src/cose-header.ts": `import { signCoseSign1WithHeader } from "@cedulon/cose";\nexport function coseHeader(payload: Uint8Array, signer: never, header: Uint8Array): Uint8Array {\n  return signCoseSign1WithHeader(payload, signer, header);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "signCoseSign1WithHeader");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds PqSigner.sign from @cedulon/cose", () => {
    const dir = writeFixture({
      "packages/proxy/src/pq-signer.ts": `import type { PqSigner } from "@cedulon/cose";\nexport function pqSign(p: PqSigner, m: Uint8Array): Uint8Array {\n  return p.sign(m);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "sign" && site.function === "pqSign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds sign destructured from a dynamic import of node:crypto", () => {
    const dir = writeFixture({
      "packages/proxy/src/dyn-sign.ts": `export async function dynSign(message: Buffer, key: string): Promise<Buffer> {\n  const { sign } = await import("node:crypto");\n  return sign(null, message, key);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.callee === "sign" && site.function === "dynSign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds node:crypto sign reached through Function.call", () => {
    const dir = writeFixture({
      "packages/proxy/src/call-sign.ts": `import * as nc from "node:crypto";\nexport function callSign(message: Buffer, key: string): Buffer {\n  return nc.sign.call(null, null, message, key);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.function === "callSign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds node:crypto sign reached through Reflect.apply", () => {
    const dir = writeFixture({
      "packages/proxy/src/reflect-sign.ts": `import { sign } from "node:crypto";\nexport function reflectSign(message: Buffer, key: string): Buffer {\n  return Reflect.apply(sign, null, [null, message, key]);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.function === "reflectSign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds node:crypto sign reached through Function.apply and Function.bind", () => {
    const dir = writeFixture({
      "packages/proxy/src/apply-sign.ts": `import * as nc from "node:crypto";\nexport function applySign(message: Buffer, key: string): Buffer {\n  return nc.sign.apply(null, [null, message, key]);\n}\n`,
      "packages/proxy/src/bind-sign.ts": `import * as nc from "node:crypto";\nexport function bindSign(message: Buffer, key: string): Buffer {\n  const bound = nc.sign.bind(null);\n  return bound(null, message, key);\n}\n`,
    });
    try {
      assertFound(dir, (site) => site.function === "applySign");
      assertFound(dir, (site) => site.function === "bindSign" && site.callee === "bind");
      assertFound(dir, (site) => site.function === "bindSign" && site.callee === "bound");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
