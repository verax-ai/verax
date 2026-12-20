import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { signingCoverageMatrix } from "../packages/body/src/signing-coverage.ts";
import {
  ML_DSA_MESSAGE_UTF8,
  ML_DSA_SIGNATURE_BASE64,
} from "../packages/body/src/crypto-ml-dsa-vector.ts";
import { checkObservedCoverage } from "./signing-observe-check.ts";
import type { Observation } from "./signing-observe-capture.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const PROBE_VERIFY_OWNER = {
  path: "packages/body/src/crypto-inventory.ts",
  line: 330,
  column: 33,
  function: "probeVerify",
};

const TEST_HELPER_OWNER = {
  path: "tests/crypto-inventory.test.ts",
  line: 644,
  column: 18,
  function: "verifyMlDsaFixedSelfTestVector",
};

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function selfTestDigests(): { message: string; flipped: string; signature: string } {
  const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
  const flipped = Buffer.from(message);
  flipped[0] = flipped[0]! ^ 0xff;
  return {
    message: sha256Hex(message),
    flipped: sha256Hex(flipped),
    signature: sha256Hex(Buffer.from(ML_DSA_SIGNATURE_BASE64, "base64")),
  };
}

function observation(partial: Partial<Observation> & Pick<Observation, "kind">): Observation {
  const owner = partial.owner ?? PROBE_VERIFY_OWNER;
  return {
    primitive: partial.kind === "verify" ? "crypto.verify" : "crypto.sign",
    algorithm: "unknown",
    messageDigest: "aa",
    signatureDigest: "bb",
    ok: true,
    site: owner,
    owner,
    ownerKind: owner.path.startsWith("packages/") ? "product" : "fixture",
    callers: [],
    frames: [owner],
    product: owner.path.startsWith("packages/"),
    recordType: partial.recordType ?? null,
    bytesRecordType: partial.bytesRecordType ?? partial.recordType ?? null,
    classifyHow: "bytes",
    classifyReason: null,
    distUnmapped: null,
    node: "v22.24.0",
    ...partial,
  };
}

function selfTestVerify(partial: Partial<Observation> = {}): Observation {
  const digests = selfTestDigests();
  return observation({
    kind: "verify",
    primitive: "crypto.verify",
    algorithm: "unknown",
    messageDigest: digests.message,
    signatureDigest: digests.signature,
    ok: true,
    recordType: "pq-mldsa-self-test",
    owner: PROBE_VERIFY_OWNER,
    ...partial,
  });
}

function unknownAlgorithmFailures(observations: Observation[], runtime: string) {
  const result = checkObservedCoverage(
    root,
    signingCoverageMatrix(),
    observations,
    undefined,
    undefined,
    "index",
    runtime,
  );
  return result.failures.filter((item) => item.reason === "algorithm-unknown");
}

describe("signing observe unknown algorithm", () => {
  it("does not fail Node 22 self-test verifies of the fixed ML-DSA vector", () => {
    const digests = selfTestDigests();
    const observations = [
      selfTestVerify({ ok: true, messageDigest: digests.message, owner: PROBE_VERIFY_OWNER }),
      selfTestVerify({
        ok: false,
        messageDigest: digests.flipped,
        recordType: null,
        owner: { ...PROBE_VERIFY_OWNER, line: 333 },
      }),
      selfTestVerify({ ok: true, messageDigest: digests.message, owner: TEST_HELPER_OWNER }),
      selfTestVerify({
        ok: false,
        messageDigest: digests.flipped,
        recordType: null,
        owner: { ...TEST_HELPER_OWNER, column: 74 },
      }),
    ];
    assert.deepEqual(unknownAlgorithmFailures(observations, "22.24.0"), []);
  });

  it("fails a Node 22 unknown algorithm whose signature digest is not the self-test signature", () => {
    const digests = selfTestDigests();
    const failures = unknownAlgorithmFailures(
      [selfTestVerify({ signatureDigest: sha256Hex(Buffer.from("other-signature")) })],
      "22.24.0",
    );
    assert.equal(failures.length, 1);
    assert.equal(digests.signature === sha256Hex(Buffer.from("other-signature")), false);
  });

  it("fails a Node 22 unknown algorithm at a site other than the self-test owners", () => {
    const failures = unknownAlgorithmFailures(
      [
        selfTestVerify({
          owner: {
            path: "packages/body/src/crypto-inventory.ts",
            line: 330,
            column: 33,
            function: "collectCryptoInventory",
          },
        }),
      ],
      "22.24.0",
    );
    assert.equal(failures.length, 1);
  });

  it("fails a Node 22 unknown-algorithm sign even with the self-test digests", () => {
    const digests = selfTestDigests();
    const failures = unknownAlgorithmFailures(
      [
        observation({
          kind: "sign",
          primitive: "crypto.sign",
          algorithm: "unknown",
          messageDigest: digests.message,
          signatureDigest: digests.signature,
          owner: PROBE_VERIFY_OWNER,
        }),
      ],
      "22.24.0",
    );
    assert.equal(failures.length, 1);
  });

  it("fails the same self-test verifies on Node 24", () => {
    const digests = selfTestDigests();
    const observations = [
      selfTestVerify({ ok: true, messageDigest: digests.message }),
      selfTestVerify({ ok: false, messageDigest: digests.flipped, recordType: null }),
    ];
    const failures = unknownAlgorithmFailures(observations, "24.24.0");
    assert.equal(failures.length, 2);
  });
});
