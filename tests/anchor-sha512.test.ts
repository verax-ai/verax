import { strict as assert } from "node:assert";
import nodeCrypto, { createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

import {
  RECEIPT_ACCEPTANCE,
  VDS_RFC9162_SHA512,
  decodeCborItem,
  decodeSign1,
  mlDsa87Supported,
  verifyReceipt,
  verifySha512ReceiptPair,
} from "@verax-ai/proxy";
import { rootFromInclusion, sign1Structure } from "../packages/proxy/src/transparency-receipt.ts";
import { CborTag, encodeCbor } from "../packages/anchor-service/src/cbor.ts";
import {
  MERKLE_HASH,
  MERKLE_HASH_SHA512,
  MerkleLog,
  inclusionPath,
  leafHash,
  leafHashSha512,
  inclusionPathSha512,
  treeHeadSha512,
  treeHead,
} from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt, issueReceiptPair } from "../packages/anchor-service/src/receipt.ts";
import { classifySignedBytes } from "./signing-observe-classify.ts";

const rootDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const REQUIRE_MLDSA = process.env.VERAX_REQUIRE_MLDSA === "1";

function requireMlDsa(t: { skip: (msg?: string) => void }): boolean {
  if (mlDsa87Supported()) return true;
  if (REQUIRE_MLDSA) {
    assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but this runtime does not report ML-DSA-87 support");
  }
  t.skip("runtime does not report ML-DSA-87 key type");
  return false;
}

/** Count direct `node:crypto` `sign` calls during `fn`, restoring the original export afterwards. */
function countSignCalls(fn: () => void): { calls: number; error: unknown } {
  const original = nodeCrypto.sign;
  let calls = 0;
  const wrapped = function (this: unknown, ...args: Parameters<typeof nodeCrypto.sign>) {
    calls += 1;
    return Reflect.apply(original, this, args);
  } as typeof nodeCrypto.sign;
  Object.defineProperty(nodeCrypto, "sign", { value: wrapped, configurable: true, writable: true });
  syncBuiltinESMExports();
  let error: unknown = undefined;
  try {
    fn();
  } catch (err) {
    error = err;
  } finally {
    Object.defineProperty(nodeCrypto, "sign", { value: original, configurable: true, writable: true });
    syncBuiltinESMExports();
  }
  return { calls, error };
}

/** Independent RFC 9162 Merkle reference implementation using node:crypto directly. */
function refHash(alg: "sha256" | "sha512", ...parts: Uint8Array[]): Buffer {
  const h = createHash(alg);
  for (const part of parts) h.update(part);
  return h.digest();
}

function refLeafHash(alg: "sha256" | "sha512", entry: Uint8Array): Buffer {
  return refHash(alg, Uint8Array.of(0x00), entry);
}

function refMth(alg: "sha256" | "sha512", entries: readonly Uint8Array[]): Buffer {
  if (entries.length === 0) return refHash(alg);
  if (entries.length === 1) return refLeafHash(alg, entries[0]!);
  let k = 1;
  while ((k << 1) < entries.length) k <<= 1;
  return refHash(alg, Uint8Array.of(0x01), refMth(alg, entries.slice(0, k)), refMth(alg, entries.slice(k)));
}

function refPath(alg: "sha256" | "sha512", m: number, entries: readonly Uint8Array[]): Buffer[] {
  if (entries.length === 1) return [];
  let k = 1;
  while ((k << 1) < entries.length) k <<= 1;
  if (m < k) {
    return [...refPath(alg, m, entries.slice(0, k)), refMth(alg, entries.slice(k))];
  }
  return [...refPath(alg, m - k, entries.slice(k)), refMth(alg, entries.slice(0, k))];
}

function refRootFromPath(
  alg: "sha256" | "sha512",
  entry: Uint8Array,
  leafIndex: number,
  treeSize: number,
  path: readonly Uint8Array[],
): Buffer {
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = refLeafHash(alg, entry);
  for (const node of path) {
    if (fn % 2 === 1 || fn === sn) {
      r = refHash(alg, Uint8Array.of(0x01), node, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = refHash(alg, Uint8Array.of(0x01), r, node);
    }
    fn >>= 1;
    sn >>= 1;
  }
  assert.equal(sn, 0);
  return r;
}

/** Stored base-measured SHA-256 roots and inclusion paths for sizes 0..9 on entries Buffer.alloc(32, i + 1). */
const BASE_SHA256_PINS: ReadonlyArray<{
  size: number;
  root: string;
  paths: ReadonlyArray<{ leafIndex: number; path: readonly string[] }>;
}> = [
  { size: 0, root: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", paths: [] },
  {
    size: 1,
    root: "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
    paths: [{ leafIndex: 0, path: [] }],
  },
  {
    size: 2,
    root: "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
    paths: [
      { leafIndex: 0, path: ["cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa"] },
      { leafIndex: 1, path: ["dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e"] },
    ],
  },
  {
    size: 3,
    root: "df896896c799531f1fd1e556cea26a6989ab06853bcbfdd3e4f5097a611f658f",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
        ],
      },
      { leafIndex: 2, path: ["3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565"] },
    ],
  },
  {
    size: 4,
    root: "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
        ],
      },
    ],
  },
  {
    size: 5,
    root: "c51042bb8b9d81dfc115ef99d0e2cecf1954cfc078d70032d187b46615f01b90",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
        ],
      },
      { leafIndex: 4, path: ["3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2"] },
    ],
  },
  {
    size: 6,
    root: "d311ded631bcec64c3ed576a3eb8d308cc2578b9985c8721f930229c8b33d5b4",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
        ],
      },
      {
        leafIndex: 4,
        path: [
          "511c6562982c9bfa05ba4145ca5f2bba85a11a178a4131b5cebde26dd9ffe704",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 5,
        path: [
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
    ],
  },
  {
    size: 7,
    root: "a01b0568e97f4a883e53549ff9e936845853334158de367ad483d981b3142f4a",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "385af70fa47037a980072908783b27624b32ab0e73d1c648d8f3f72332334d61",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "385af70fa47037a980072908783b27624b32ab0e73d1c648d8f3f72332334d61",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "385af70fa47037a980072908783b27624b32ab0e73d1c648d8f3f72332334d61",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "385af70fa47037a980072908783b27624b32ab0e73d1c648d8f3f72332334d61",
        ],
      },
      {
        leafIndex: 4,
        path: [
          "511c6562982c9bfa05ba4145ca5f2bba85a11a178a4131b5cebde26dd9ffe704",
          "0a958d726efea0a71eb66b07c78738717b22d1fbd44756e82803a5ed461e13f9",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 5,
        path: [
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
          "0a958d726efea0a71eb66b07c78738717b22d1fbd44756e82803a5ed461e13f9",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 6,
        path: [
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
    ],
  },
  {
    size: 8,
    root: "9a577296efeb0d25599dc9f9adae21a2295e78752ba8d55f85fece7528ef1e81",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
        ],
      },
      {
        leafIndex: 4,
        path: [
          "511c6562982c9bfa05ba4145ca5f2bba85a11a178a4131b5cebde26dd9ffe704",
          "8ff4c89323864c9bc1514b76b2a5018eea89435f8a6aff3c285c348b4280de8d",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 5,
        path: [
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
          "8ff4c89323864c9bc1514b76b2a5018eea89435f8a6aff3c285c348b4280de8d",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 6,
        path: [
          "b4ae265fb769f0f6c8584d58f94e723169226a0c002a5c92dd6189df5cecdd6b",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
      {
        leafIndex: 7,
        path: [
          "0a958d726efea0a71eb66b07c78738717b22d1fbd44756e82803a5ed461e13f9",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
        ],
      },
    ],
  },
  {
    size: 9,
    root: "851a28191e23a3a4643f980fe5d58ac81088556b77aa5bc261e1ef955c0d65b8",
    paths: [
      {
        leafIndex: 0,
        path: [
          "cba8c596120bdb69debbd923d92cba948bde7c7d06a465a1bb7d98d3116038fa",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 1,
        path: [
          "dcffe786ded16d283c663846ad0c4ff26558fccde36ca9d30b2ea19eade9fc0e",
          "67863aa3208102d3a5084f0a23cc6bc72f128adc32b1ba3b953db0b49dac6968",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 2,
        path: [
          "1da033bf8927ed69376d91533748494f7f5e88c20603dede2afc9bfd43d46f17",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 3,
        path: [
          "acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
          "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
          "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 4,
        path: [
          "511c6562982c9bfa05ba4145ca5f2bba85a11a178a4131b5cebde26dd9ffe704",
          "8ff4c89323864c9bc1514b76b2a5018eea89435f8a6aff3c285c348b4280de8d",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 5,
        path: [
          "f3ab555d06a67b08ab25039fdbe2a6fcb305c83bc165492ce81d3dea13ec1fbf",
          "8ff4c89323864c9bc1514b76b2a5018eea89435f8a6aff3c285c348b4280de8d",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 6,
        path: [
          "b4ae265fb769f0f6c8584d58f94e723169226a0c002a5c92dd6189df5cecdd6b",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      {
        leafIndex: 7,
        path: [
          "0a958d726efea0a71eb66b07c78738717b22d1fbd44756e82803a5ed461e13f9",
          "a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
          "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2",
          "49880d6431c9a27f2be4f15a2f46bdecca4ffba7931c63fae61f4964f231e27a",
        ],
      },
      { leafIndex: 8, path: ["9a577296efeb0d25599dc9f9adae21a2295e78752ba8d55f85fece7528ef1e81"] },
    ],
  },
];

/**
 * Stored valid SHA-512 receipt pair (public keys and signed COSE octets only;
 * no private keys) generated on Node 24 for a 3-leaf tree at leafIndex 1.
 */
const STORED_PAIR = {
  entry: Buffer.from(
    "22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222",
    "hex",
  ),
  receipt: Buffer.from(
    "0oRTowEnGQGLOgABE28PoQYaaysoBqEZAYyhIIFYiIMDAYJYQDjEmbHiFkKM/Oayaplg/SprpEvGH0SIDqIFOCF0T12xM0sJzm6ptSUQdqXAVl6kSCaLkmH7YtOejMGuvPL+5+lYQGrpebRje6P6L36+kDIuy683wdgphhTSqUJXTEl8aigLgmLHVuomYvX6WTeVANone+/9liALYsgWFODJ6gAydYX2WEA3P9cIuV1XHwCN2xQSVEWCGJOcVw7uKioDXv4IQQEiR8rxjTwafYCN/mUi8v1fS7tCu+iktcihWlXpjX+wVO0K",
    "base64",
  ),
  pqReceipt: Buffer.from(
    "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",
    "base64",
  ),
  ed25519PublicKeyPem:
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAYqtB77W6tww1XXDPGMkDQrTaHNGpOnMednXHONrBVWA=\n-----END PUBLIC KEY-----\n",
  mlDsa87PublicKeyPem:
    "-----BEGIN PUBLIC KEY-----\n" +
    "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\n" +
    "/jgN/litg0poRZt4iHk7JkyyNdCPoQ==\n" +
    "-----END PUBLIC KEY-----\n",
  expected: {
    ok: true as const,
    root: "7274fbf393079777bbd08e0954b0d89f197b5a87892e3b8ce93691f8e34cd2e4dbaf12c0eb3f3a5ee83b7cca97f214f1e21dd8e5145ea2261362de1c98477c08",
    treeSize: 3,
    leafIndex: 1,
    issuedAtSec: 1797990406,
  },
};

function genEd25519(): { priv: string; pub: string; privateKey: nodeCrypto.KeyObject } {
  const pair = generateKeyPairSync("ed25519");
  return {
    priv: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pub: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey: pair.privateKey,
  };
}

function genMlDsa(type: "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87" = "ml-dsa-87"): {
  priv: string;
  pub: string;
  privateKey: nodeCrypto.KeyObject;
} {
  const gen = generateKeyPairSync as unknown as (t: string) => {
    privateKey: nodeCrypto.KeyObject;
    publicKey: nodeCrypto.KeyObject;
  };
  const pair = gen(type);
  return {
    priv: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pub: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey: pair.privateKey,
  };
}

function signCustomCose(opts: {
  protectedBytes: Uint8Array;
  unprotected: Map<unknown, unknown>;
  payload?: Uint8Array | null;
  toBeSignedPayload: Uint8Array;
  privateKey: nodeCrypto.KeyObject;
  tag?: number | null;
}): Buffer {
  const signature = nodeSign(null, sign1Structure(opts.protectedBytes, opts.toBeSignedPayload), opts.privateKey);
  const body = [opts.protectedBytes, opts.unprotected, opts.payload ?? null, new Uint8Array(signature)];
  if (opts.tag === null) return encodeCbor(body);
  return encodeCbor(new CborTag(opts.tag ?? 18, body));
}

function makeUnprotected(proofBytes: Uint8Array, extra?: Array<[unknown, unknown]>): Map<unknown, unknown> {
  const map = new Map<unknown, unknown>([[396, new Map<unknown, unknown>([[-1, [proofBytes]]])]]);
  if (extra) {
    for (const [k, v] of extra) map.set(k, v);
  }
  return map;
}

describe("SHA-512 Merkle tree", () => {
  it("matches an independent RFC 9162 tree for sizes 0..9 on both hashes and pins SHA-256 to the base", () => {
    assert.equal(MERKLE_HASH, "sha256");
    assert.equal(MERKLE_HASH_SHA512, "sha512");

    const entries32 = Array.from({ length: 9 }, (_, i) => Buffer.alloc(32, i + 1));
    const log256 = new MerkleLog();
    assert.equal(log256.hash, "sha256");
    assert.equal(log256.root().toString("hex"), refMth("sha256", []).toString("hex"));
    assert.equal(log256.root().toString("hex"), BASE_SHA256_PINS[0]!.root);

    for (let size = 1; size <= 9; size += 1) {
      const idx = log256.append({ entry: entries32[size - 1]!, ownerId: "o", atMs: size });
      assert.equal(idx, size - 1);
      const slice = entries32.slice(0, size);
      const expectedRoot = refMth("sha256", slice);
      assert.equal(log256.root().toString("hex"), expectedRoot.toString("hex"));
      assert.equal(log256.root().toString("hex"), BASE_SHA256_PINS[size]!.root);
      for (let m = 0; m < size; m += 1) {
        const proof = log256.proof(m);
        const expectedPath = refPath("sha256", m, slice);
        assert.equal(proof.treeSize, size);
        assert.equal(proof.leafIndex, m);
        assert.equal(proof.root.toString("hex"), expectedRoot.toString("hex"));
        assert.deepEqual(
          proof.path.map((b) => b.toString("hex")),
          expectedPath.map((b) => b.toString("hex")),
        );
        assert.deepEqual(
          proof.path.map((b) => b.toString("hex")),
          [...BASE_SHA256_PINS[size]!.paths[m]!.path],
        );
        assert.equal(
          rootFromInclusion(entries32[m]!, m, size, proof.path).toString("hex"),
          expectedRoot.toString("hex"),
        );
      }
    }

    const entries64 = Array.from({ length: 9 }, (_, i) => Buffer.alloc(64, 0x80 + i));
    const log512 = new MerkleLog("sha512");
    assert.equal(log512.hash, "sha512");
    assert.equal(log512.root().toString("hex"), createHash("sha512").update("").digest("hex"));
    assert.equal(log512.root().toString("hex"), refMth("sha512", []).toString("hex"));
    assert.equal(treeHeadSha512([]).toString("hex"), createHash("sha512").update("").digest("hex"));

    for (let size = 1; size <= 9; size += 1) {
      const idx = log512.append({ entry: entries64[size - 1]!, ownerId: "o", atMs: size });
      assert.equal(idx, size - 1);
      const slice = entries64.slice(0, size);
      const expectedRoot = refMth("sha512", slice);
      assert.equal(log512.root().length, 64);
      assert.equal(log512.root().toString("hex"), expectedRoot.toString("hex"));
      for (let m = 0; m < size; m += 1) {
        const proof = log512.proof(m);
        const expectedPath = refPath("sha512", m, slice);
        assert.equal(proof.treeSize, size);
        assert.equal(proof.leafIndex, m);
        assert.equal(proof.root.toString("hex"), expectedRoot.toString("hex"));
        assert.deepEqual(
          proof.path.map((b) => b.toString("hex")),
          expectedPath.map((b) => b.toString("hex")),
        );
        assert.equal(
          refRootFromPath("sha512", entries64[m]!, m, size, proof.path).toString("hex"),
          expectedRoot.toString("hex"),
        );
      }
    }

    // Domain separation: leaf prefix (0x00) differs from interior node prefix (0x01) for both hashes.
    for (const alg of ["sha256", "sha512"] as const) {
      const w = alg === "sha256" ? 32 : 64;
      const a = Buffer.alloc(w, 0xaa);
      const b = Buffer.alloc(w, 0xbb);
      const lh = (alg === "sha512" ? leafHashSha512 : leafHash)(Buffer.concat([a, b]));
      const th = (alg === "sha512" ? treeHeadSha512 : treeHead)([a, b]);
      assert.notEqual(lh.toString("hex"), th.toString("hex"));
      assert.equal(lh.toString("hex"), refHash(alg, Uint8Array.of(0x00), a, b).toString("hex"));
      assert.equal(th.toString("hex"), refHash(alg, Uint8Array.of(0x01), a, b).toString("hex"));
    }
  });

  it("keeps leafHash, treeHead and inclusionPath usable as callbacks for map", () => {
    // Array.prototype.map gives a callback the index and the array as well; none of these may read them.
    const batches = [1, 2, 3].map((n) => Array.from({ length: n }, (_, i) => Buffer.alloc(32, n * 16 + i)));
    const leaves = batches.map((batch) => batch.map((e) => refLeafHash("sha256", e)));
    assert.deepEqual(
      leaves.map(treeHead).map((h) => h.toString("hex")),
      batches.map((batch) => refMth("sha256", batch).toString("hex")),
    );
    assert.deepEqual(
      leaves.map(inclusionPath.bind(null, 0)).map((path) => path.map((n) => n.toString("hex"))),
      batches.map((batch) => refPath("sha256", 0, batch).map((n) => n.toString("hex"))),
    );
    const batches64 = [1, 2, 3].map((n) => Array.from({ length: n }, (_, i) => Buffer.alloc(64, n * 16 + i)));
    const leaves64 = batches64.map((batch) => batch.map((e) => refLeafHash("sha512", e)));
    assert.deepEqual(
      leaves64.map(treeHeadSha512).map((h) => h.toString("hex")),
      batches64.map((batch) => refMth("sha512", batch).toString("hex")),
    );
    assert.deepEqual(
      leaves64.map(inclusionPathSha512.bind(null, 0)).map((path) => path.map((n) => n.toString("hex"))),
      batches64.map((batch) => refPath("sha512", 0, batch).map((n) => n.toString("hex"))),
    );
    const entries = [1, 2, 3].map((n) => Buffer.alloc(32, n));
    assert.deepEqual(
      entries.map(leafHash).map((h) => h.toString("hex")),
      entries.map((e) => refHash("sha256", Uint8Array.of(0x00), e).toString("hex")),
    );
    const entries64 = [1, 2, 3].map((n) => Buffer.alloc(64, n));
    assert.deepEqual(
      entries64.map(leafHashSha512).map((h) => h.toString("hex")),
      entries64.map((e) => refHash("sha512", Uint8Array.of(0x00), e).toString("hex")),
    );
  });

  it("refuses unknown hash names and blocks changing a log's hash at run time", () => {
    for (const bad of ["sha384", "md5", "", "toString", "__proto__", null, 512]) {
      assert.throws(() => new MerkleLog(bad as never), /^Error: merkle-hash-unsupported$/);
    }

    const log512 = new MerkleLog("sha512");
    assert.throws(() => {
      (log512 as { hash: string }).hash = "sha256";
    }, TypeError);
    assert.throws(() => {
      Object.defineProperty(log512, "hash", { value: "sha256" });
    }, TypeError);
    assert.throws(() => {
      delete (log512 as { hash?: string }).hash;
    }, TypeError);
    assert.equal(log512.hash, "sha512");
    assert.throws(() => log512.append({ entry: Buffer.alloc(32, 1), ownerId: "o", atMs: 1 }), /^Error: leaf-entry-size$/);
    assert.equal(log512.append({ entry: Buffer.alloc(64, 1), ownerId: "o", atMs: 1 }), 0);
  });

  it("keeps the shape of a log and the class of the reader's errors", () => {
    const log = new MerkleLog();
    log.append({ entry: Buffer.alloc(32, 1), ownerId: "o", atMs: 1 });
    assert.equal(new Proxy(log, {}).root().toString("hex"), log.root().toString("hex"));
    assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(log))), ["leaves", "hashes"]);
    for (const [call, message] of [
      [() => decodeCborItem(new Uint8Array(0)), "cbor-eof"],
      [() => decodeSign1(Buffer.of(0x80)), "cose-sign1-shape"],
      [() => rootFromInclusion(Buffer.alloc(32), 1, 1, []), "inclusion-index"],
    ] as const) {
      assert.throws(call, (err: Error) => err.constructor === Error && err.message === message);
    }
  });

  it("leaves a log as it was when append refuses a leaf", () => {
    for (const alg of ["sha256", "sha512"] as const) {
      const width = alg === "sha256" ? 32 : 64;
      const log = new MerkleLog(alg);
      const first = Buffer.alloc(width, 1);
      const second = Buffer.alloc(width, 2);
      log.append({ entry: first, ownerId: "o", atMs: 1 });
      for (const entry of [new Uint16Array(width), "x".repeat(width), Array(width).fill(0), new Proxy(Buffer.alloc(width), {})]) {
        assert.throws(() => log.append({ entry: entry as never, ownerId: "o", atMs: 1 }), /^Error: leaf-entry-size$/);
      }
      let reads = 0;
      const changing = {
        get entry() {
          reads += 1;
          return Buffer.alloc(reads === 1 ? width : width - 1, 2);
        },
        ownerId: "o",
        atMs: 2,
      };
      assert.equal(log.append(changing), 1);
      assert.equal(reads, 1);
      assert.deepEqual([log.size, log.proof(1).treeSize], [2, 2]);
      assert.equal(log.root().toString("hex"), refMth(alg, [first, second]).toString("hex"));
      assert.equal(log.proof(1).root.toString("hex"), refMth(alg, [first, second]).toString("hex"));
      assert.equal(log.findLeaf("o", second.toString("hex")), 1);
      assert.deepEqual(log.leafAt(1), { entry: second, ownerId: "o", atMs: 2 });

      // Neither the octets a caller gave nor the ones it reads back are the log's own.
      const given = Buffer.alloc(width, 3);
      log.append({ entry: given, ownerId: "o", atMs: 3 });
      given.fill(9);
      log.leafAt(2).entry.fill(9);
      const kept = [0, 1, 2].map((i) => log.leafAt(i).entry);
      assert.deepEqual(kept, [first, second, Buffer.alloc(width, 3)]);
      assert.equal(log.root().toString("hex"), refMth(alg, kept).toString("hex"));
    }
  });

  it("enforces entry widths in append for both SHA-256 and SHA-512 logs", () => {
    const log512 = new MerkleLog("sha512");
    for (const len of [32, 63, 65]) {
      assert.throws(() => log512.append({ entry: Buffer.alloc(len, 1), ownerId: "o", atMs: 1 }), /^Error: leaf-entry-size$/);
    }
    const log256 = new MerkleLog();
    for (const len of [31, 33, 64]) {
      assert.throws(() => log256.append({ entry: Buffer.alloc(len, 1), ownerId: "o", atMs: 1 }), /^Error: leaf-entry-size$/);
    }
  });
});

describe("SHA-512 receipt pair — MRK1, octets, pair rules, widths, keys", () => {
  it("verifies every leaf of sizes 1..9 through issueReceiptPair and verifySha512ReceiptPair", (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq = genMlDsa("ml-dsa-87");
    const entries = Array.from({ length: 9 }, (_, i) => Buffer.alloc(64, 0x40 + i));
    const log = new MerkleLog("sha512");
    for (let size = 1; size <= 9; size += 1) {
      log.append({ entry: entries[size - 1]!, ownerId: "o", atMs: size });
      for (let m = 0; m < size; m += 1) {
        const issued = issueReceiptPair(log, m, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq.priv });
        const expectedRoot = refMth("sha512", entries.slice(0, size)).toString("hex");
        assert.deepEqual([issued.root.toString("hex"), issued.treeSize, issued.leafIndex], [expectedRoot, size, m]);
        const check = verifySha512ReceiptPair(
          { receipt: issued.receipt, pqReceipt: issued.pqReceipt },
          entries[m]!,
          { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub },
        );
        assert.equal(check.ok, true, check.ok ? "" : JSON.stringify(check));
        if (!check.ok) return;
        assert.equal(check.root, expectedRoot);
        assert.equal(check.treeSize, size);
        assert.equal(check.leafIndex, m);
        assert.equal(typeof check.issuedAtSec, "number");
      }
    }
  });

  it("MRK1: keeps VDS 1 and VDS_RFC9162_SHA512 strictly separated across both readers", (t) => {
    if (!requireMlDsa(t)) return;
    assert.equal(VDS_RFC9162_SHA512, -70512);
    assert.deepEqual(
      RECEIPT_ACCEPTANCE.map((r) => r.alg),
      [-8, -19, -7, -35],
    );

    const ed = genEd25519();
    const pq = genMlDsa("ml-dsa-87");

    // 1) A receipt with VDS 1 over a SHA-512 proof is refused by verifyReceipt:
    //    (a) with a path -> inclusion-node-size; (b) with one leaf -> receipt-sig.
    const log512Two = new MerkleLog("sha512");
    const e0 = Buffer.alloc(64, 0x01);
    const e1 = Buffer.alloc(64, 0x02);
    log512Two.append({ entry: e0, ownerId: "o", atMs: 1 });
    log512Two.append({ entry: e1, ownerId: "o", atMs: 2 });
    const proof512Two = log512Two.proof(1);
    const vds1Protected = encodeCbor(new Map<unknown, unknown>([[1, -8], [395, 1]]));
    const vds1WithSha512Path = signCustomCose({
      protectedBytes: vds1Protected,
      unprotected: makeUnprotected(encodeCbor([proof512Two.treeSize, proof512Two.leafIndex, proof512Two.path])),
      toBeSignedPayload: proof512Two.root,
      privateKey: ed.privateKey,
    });
    assert.deepEqual(verifyReceipt(vds1WithSha512Path, e1, ed.pub), {
      ok: false,
      stage: "inclusion",
      reason: "inclusion-node-size",
    });

    const log512One = new MerkleLog("sha512");
    log512One.append({ entry: e0, ownerId: "o", atMs: 1 });
    const proof512One = log512One.proof(0);
    const vds1WithSha512OneLeaf = signCustomCose({
      protectedBytes: vds1Protected,
      unprotected: makeUnprotected(encodeCbor([1, 0, []])),
      toBeSignedPayload: proof512One.root,
      privateKey: ed.privateKey,
    });
    assert.deepEqual(verifyReceipt(vds1WithSha512OneLeaf, e0, ed.pub), {
      ok: false,
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });

    // 2) A receipt with VDS_RFC9162_SHA512, right in every other point for SHA-256, gives vds-gate in verifyReceipt.
    const log256 = new MerkleLog();
    const s0 = Buffer.alloc(32, 0x10);
    const s1 = Buffer.alloc(32, 0x20);
    log256.append({ entry: s0, ownerId: "o", atMs: 1 });
    log256.append({ entry: s1, ownerId: "o", atMs: 2 });
    const proof256 = log256.proof(1);
    const vds512Protected = encodeCbor(new Map<unknown, unknown>([[1, -8], [395, VDS_RFC9162_SHA512]]));
    const newVdsOnSha256 = signCustomCose({
      protectedBytes: vds512Protected,
      unprotected: makeUnprotected(encodeCbor([proof256.treeSize, proof256.leafIndex, proof256.path])),
      toBeSignedPayload: proof256.root,
      privateKey: ed.privateKey,
    });
    assert.deepEqual(verifyReceipt(newVdsOnSha256, s1, ed.pub), {
      ok: false,
      stage: "vds-gate",
      reason: `vds ${VDS_RFC9162_SHA512} is not RFC9162_SHA256`,
    });

    // 3) A pair with VDS_RFC9162_SHA512 over a SHA-256 proof is refused by verifySha512ReceiptPair:
    //    (a) with a path (32-octet path nodes); (b) with one leaf (SHA-256 root signed over 64-octet entry).
    const pqVds512Protected = encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512]]));
    const sha256PathUnprot = makeUnprotected(encodeCbor([2, 1, [refLeafHash("sha256", e0)]]));
    const sha256TwoRoot = refMth("sha256", [e0, e1]);
    const pairSha256PathClassic = signCustomCose({
      protectedBytes: vds512Protected,
      unprotected: sha256PathUnprot,
      toBeSignedPayload: sha256TwoRoot,
      privateKey: ed.privateKey,
    });
    const pairSha256PathPq = signCustomCose({
      protectedBytes: pqVds512Protected,
      unprotected: sha256PathUnprot,
      toBeSignedPayload: sha256TwoRoot,
      privateKey: pq.privateKey,
    });
    assert.deepEqual(
      verifySha512ReceiptPair(
        { receipt: pairSha256PathClassic, pqReceipt: pairSha256PathPq },
        e1,
        { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub },
      ),
      { ok: false, half: "pair", stage: "inclusion", reason: "inclusion-node-size" },
    );

    const sha256OneRoot = refLeafHash("sha256", e0);
    const oneUnprot = makeUnprotected(encodeCbor([1, 0, []]));
    const pairSha256OneClassic = signCustomCose({
      protectedBytes: vds512Protected,
      unprotected: oneUnprot,
      toBeSignedPayload: sha256OneRoot,
      privateKey: ed.privateKey,
    });
    const pairSha256OnePq = signCustomCose({
      protectedBytes: pqVds512Protected,
      unprotected: oneUnprot,
      toBeSignedPayload: sha256OneRoot,
      privateKey: pq.privateKey,
    });
    assert.deepEqual(
      verifySha512ReceiptPair(
        { receipt: pairSha256OneClassic, pqReceipt: pairSha256OnePq },
        e0,
        { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub },
      ),
      { ok: false, half: "classic", stage: "receipt-sig", reason: "signature does not verify over the rebuilt root" },
    );

    // 4) Label 395 = 1, 2, 0, "1", or absent in either half is refused at vds-gate (signatures valid for altered octets).
    const validIssued = issueReceiptPair(log512Two, 1, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq.priv });
    const validProofBytes = encodeCbor([proof512Two.treeSize, proof512Two.leafIndex, proof512Two.path]);
    const validUnprot = makeUnprotected(validProofBytes);
    for (const badVds of [1, 2, 0, "1", undefined] as const) {
      for (const half of ["classic", "pq"] as const) {
        // The altered half keeps the other half's iat, so that label 395 is its only fault.
        const other = decodeSign1(half === "classic" ? validIssued.pqReceipt : validIssued.receipt);
        const hdr = new Map<unknown, unknown>([[1, half === "classic" ? -8 : -50]]);
        if (badVds !== undefined) hdr.set(395, badVds);
        hdr.set(15, other.protectedHeader.get(15));
        const altered = signCustomCose({
          protectedBytes: encodeCbor(hdr),
          unprotected: validUnprot,
          toBeSignedPayload: proof512Two.root,
          privateKey: half === "classic" ? ed.privateKey : pq.privateKey,
        });
        const pair =
          half === "classic"
            ? { receipt: altered, pqReceipt: validIssued.pqReceipt }
            : { receipt: validIssued.receipt, pqReceipt: altered };
        assert.deepEqual(
          verifySha512ReceiptPair(pair, e1, { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub }),
          { ok: false, half, stage: "vds-gate", reason: `vds ${String(badVds)} is not RFC9162_SHA512` },
        );
      }
    }
  });

  it("matches hand-written CBOR octets for the protected headers (-70512 = 3a0001136f) and inclusion proof", (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq = genMlDsa("ml-dsa-87");
    const log = new MerkleLog("sha512");
    const entry0 = Buffer.alloc(64, 0x0a);
    const entry1 = Buffer.alloc(64, 0x0b);
    log.append({ entry: entry0, ownerId: "o", atMs: 1 });
    log.append({ entry: entry1, ownerId: "o", atMs: 2 });

    // Fixed timestamp 1_700_000_000 = 0x6553f100.
    const origNow = Date.now;
    Date.now = () => 1_700_000_000_000;
    let issued: ReturnType<typeof issueReceiptPair>;
    try {
      issued = issueReceiptPair(log, 1, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq.priv });
    } finally {
      Date.now = origNow;
    }

    const classicDecoded = decodeSign1(issued.receipt);
    const pqDecoded = decodeSign1(issued.pqReceipt);

    // Hand-written CBOR:
    // a3 (map 3)
    //   01 (1), 27 (-8)              / 01 (1), 38 31 (-50)
    //   19 01 8b (395), 3a 00 01 13 6f (-70512)
    //   0f (15), a1 (map 1) 06 (6) 1a 65 53 f1 00 (1700000000)
    const expectedClassicProtectedHex = "a3012719018b3a0001136f0fa1061a6553f100";
    const expectedPqProtectedHex = "a301383119018b3a0001136f0fa1061a6553f100";
    assert.equal(Buffer.from(classicDecoded.protectedBytes).toString("hex"), expectedClassicProtectedHex);
    assert.equal(Buffer.from(pqDecoded.protectedBytes).toString("hex"), expectedPqProtectedHex);

    // Hand-written proof: [2, 1, [SHA-512(0x00 || entry0)]]
    // 83 (array 3) 02 (2) 01 (1) 81 (array 1) 58 40 (64-byte bstr) <64-byte leaf hash>
    const leaf0HashHex = createHash("sha512").update(Buffer.concat([Buffer.of(0x00), entry0])).digest("hex");
    const expectedProofHex = `830201815840${leaf0HashHex}`;
    const classicProof = ((classicDecoded.unprotected.get(396) as Map<unknown, unknown>).get(-1) as Uint8Array[])[0]!;
    const pqProof = ((pqDecoded.unprotected.get(396) as Map<unknown, unknown>).get(-1) as Uint8Array[])[0]!;
    assert.equal(Buffer.from(classicProof).toString("hex"), expectedProofHex);
    assert.equal(Buffer.from(pqProof).toString("hex"), expectedProofHex);

    // Both receipts start with CBOR tag 18 (0xd2) wrapping a 4-item array (0x84).
    assert.equal(issued.receipt[0], 0xd2);
    assert.equal(issued.receipt[1], 0x84);
    assert.equal(issued.pqReceipt[0], 0xd2);
    assert.equal(issued.pqReceipt[1], 0x84);

    assert.deepEqual(
      verifySha512ReceiptPair(
        { receipt: issued.receipt, pqReceipt: issued.pqReceipt },
        entry1,
        { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub },
      ),
      {
        ok: true,
        root: refMth("sha512", [entry0, entry1]).toString("hex"),
        treeSize: 2,
        leafIndex: 1,
        issuedAtSec: 1_700_000_000,
      },
    );
  });

  it("refuses a classic half without its ML-DSA half", (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq = genMlDsa("ml-dsa-87");
    const log = new MerkleLog("sha512");
    const entry = Buffer.alloc(64, 0x55);
    log.append({ entry, ownerId: "o", atMs: 1 });
    const issued = issueReceiptPair(log, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq.priv });
    const keys = { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub };

    // Positive control beside the missing-half refusals.
    assert.equal(verifySha512ReceiptPair({ receipt: issued.receipt, pqReceipt: issued.pqReceipt }, entry, keys).ok, true);

    assert.deepEqual(verifySha512ReceiptPair({ receipt: issued.receipt } as never, entry, keys), {
      ok: false,
      half: "pq",
      stage: "receipt-decode",
      reason: "receipt-not-bytes",
    });
    assert.deepEqual(verifySha512ReceiptPair({ pqReceipt: issued.pqReceipt } as never, entry, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-decode",
      reason: "receipt-not-bytes",
    });
    for (const bad of [undefined, null, "not-bytes", []]) {
      assert.deepEqual(
        verifySha512ReceiptPair({ receipt: issued.receipt, pqReceipt: bad as never }, entry, keys),
        { ok: false, half: "pq", stage: "receipt-decode", reason: "receipt-not-bytes" },
      );
      assert.deepEqual(
        verifySha512ReceiptPair({ receipt: bad as never, pqReceipt: issued.pqReceipt }, entry, keys),
        { ok: false, half: "classic", stage: "receipt-decode", reason: "receipt-not-bytes" },
      );
    }
  });

  it("enforces all pair, CBOR, iat, header, tag, signature, ordering, proxy and getter rules", (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq = genMlDsa("ml-dsa-87");
    const edOther = genEd25519();
    const pqOther = genMlDsa("ml-dsa-87");
    const keys = { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq.pub };

    const log = new MerkleLog("sha512");
    const e0 = Buffer.alloc(64, 0x31);
    const e1 = Buffer.alloc(64, 0x32);
    const e2 = Buffer.alloc(64, 0x33);
    log.append({ entry: e0, ownerId: "o", atMs: 1 });
    log.append({ entry: e1, ownerId: "o", atMs: 2 });
    const proofSize2 = log.proof(1);
    log.append({ entry: e2, ownerId: "o", atMs: 3 });
    const proofSize3 = log.proof(1);
    const expectedRootSize3 = refMth("sha512", [e0, e1, e2]).toString("hex");

    const iat = 1_750_000_000;
    const makePair = (opts?: {
      classicProtected?: Uint8Array;
      pqProtected?: Uint8Array;
      classicUnprot?: Map<unknown, unknown>;
      pqUnprot?: Map<unknown, unknown>;
      classicPayload?: Uint8Array | null;
      pqPayload?: Uint8Array | null;
      classicRoot?: Buffer;
      pqRoot?: Buffer;
      classicKey?: nodeCrypto.KeyObject;
      pqKey?: nodeCrypto.KeyObject;
      classicTag?: number | null;
      pqTag?: number | null;
    }) => {
      const defaultProof = encodeCbor([proofSize3.treeSize, proofSize3.leafIndex, proofSize3.path]);
      const classicProtected =
        opts?.classicProtected ??
        encodeCbor(new Map<unknown, unknown>([[1, -8], [395, VDS_RFC9162_SHA512], [15, new Map([[6, iat]])]]));
      const pqProtected =
        opts?.pqProtected ??
        encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512], [15, new Map([[6, iat]])]]));
      return {
        receipt: signCustomCose({
          protectedBytes: classicProtected,
          unprotected: opts?.classicUnprot ?? makeUnprotected(defaultProof),
          payload: opts?.classicPayload ?? null,
          toBeSignedPayload: opts?.classicRoot ?? proofSize3.root,
          privateKey: opts?.classicKey ?? ed.privateKey,
          tag: opts?.classicTag === undefined ? 18 : opts.classicTag,
        }),
        pqReceipt: signCustomCose({
          protectedBytes: pqProtected,
          unprotected: opts?.pqUnprot ?? makeUnprotected(defaultProof),
          payload: opts?.pqPayload ?? null,
          toBeSignedPayload: opts?.pqRoot ?? proofSize3.root,
          privateKey: opts?.pqKey ?? pq.privateKey,
          tag: opts?.pqTag === undefined ? 18 : opts.pqTag,
        }),
      };
    };

    const good = makePair();
    assert.deepEqual(verifySha512ReceiptPair(good, e1, keys), {
      ok: true,
      root: expectedRootSize3,
      treeSize: 3,
      leafIndex: 1,
      issuedAtSec: iat,
    });

    // Halves swapped; same half twice.
    assert.deepEqual(verifySha512ReceiptPair({ receipt: good.pqReceipt, pqReceipt: good.receipt }, e1, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-decode",
      reason: "alg -50 is not expected here",
    });
    assert.deepEqual(verifySha512ReceiptPair({ receipt: good.receipt, pqReceipt: good.receipt }, e1, keys), {
      ok: false,
      half: "pq",
      stage: "receipt-decode",
      reason: "alg -8 is not expected here",
    });
    assert.deepEqual(verifySha512ReceiptPair({ receipt: good.pqReceipt, pqReceipt: good.pqReceipt }, e1, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-decode",
      reason: "alg -50 is not expected here",
    });

    // Two proofs, each valid by itself for e1, of different tree sizes (2 vs 3) with the same iat.
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicUnprot: makeUnprotected(encodeCbor([proofSize2.treeSize, proofSize2.leafIndex, proofSize2.path])),
          classicRoot: proofSize2.root,
        }),
        e1,
        keys,
      ),
      { ok: false, half: "pair", stage: "inclusion", reason: "proof-mismatch" },
    );

    // Two proofs with different tree sizes (3 vs 4) but identical leafIndex (0) and identical path [p0, p1]:
    // both rebuild the exact same root H(0x01 || H(0x01 || leaf(e0) || p0) || p1), so only the treeSize check catches it.
    const proof0Size3 = log.proof(0);
    const samePathRoot = refRootFromPath("sha512", e0, 0, 4, proof0Size3.path);
    assert.equal(samePathRoot.toString("hex"), proof0Size3.root.toString("hex"));
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicUnprot: makeUnprotected(encodeCbor([3, 0, proof0Size3.path])),
          pqUnprot: makeUnprotected(encodeCbor([4, 0, proof0Size3.path])),
          classicRoot: proof0Size3.root,
          pqRoot: samePathRoot,
        }),
        e0,
        keys,
      ),
      { ok: false, half: "pair", stage: "inclusion", reason: "proof-mismatch" },
    );

    // Two leaf indexes for the same entry (appended twice at indices 0 and 1, same tree size 2, same iat).
    const dupLog = new MerkleLog("sha512");
    dupLog.append({ entry: e1, ownerId: "o", atMs: 1 });
    dupLog.append({ entry: e1, ownerId: "o", atMs: 2 });
    const dupP0 = dupLog.proof(0);
    const dupP1 = dupLog.proof(1);
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicUnprot: makeUnprotected(encodeCbor([dupP0.treeSize, dupP0.leafIndex, dupP0.path])),
          pqUnprot: makeUnprotected(encodeCbor([dupP1.treeSize, dupP1.leafIndex, dupP1.path])),
          classicRoot: dupP0.root,
          pqRoot: dupP1.root,
        }),
        e1,
        keys,
      ),
      { ok: false, half: "pair", stage: "inclusion", reason: "proof-mismatch" },
    );

    // Equal size and index with one path node different (each half signed over its own rebuilt root).
    const altPath = proofSize3.path.map((n, idx) => (idx === 0 ? Buffer.from(n.map((b, j) => (j === 0 ? b ^ 0xff : b))) : n));
    const altRoot = refRootFromPath("sha512", e1, proofSize3.leafIndex, proofSize3.treeSize, altPath);
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          pqUnprot: makeUnprotected(encodeCbor([proofSize3.treeSize, proofSize3.leafIndex, altPath])),
          pqRoot: altRoot,
        }),
        e1,
        keys,
      ),
      { ok: false, half: "pair", stage: "inclusion", reason: "proof-mismatch" },
    );

    // Equal proofs written in two CBOR forms (non-minimal 18 03 for treeSize=3 and 18 01 for leafIndex=1) -> verifies!
    const nonMinimalProof = Buffer.concat([
      Buffer.from([0x83, 0x18, 0x03, 0x18, 0x01, 0x82]),
      encodeCbor(proofSize3.path[0]),
      encodeCbor(proofSize3.path[1]),
    ]);
    assert.deepEqual(decodeCborItem(nonMinimalProof), [3, 1, proofSize3.path]);
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ pqUnprot: makeUnprotected(nonMinimalProof) }), e1, keys),
      {
        ok: true,
        root: expectedRootSize3,
        treeSize: 3,
        leafIndex: 1,
        issuedAtSec: iat,
      },
    );

    // iat different, absent in one, absent in both (verifies), iat = 0 (verifies), string, negative, fraction, label 15 not a map.
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          pqProtected: encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512], [15, new Map([[6, iat + 1]])]])),
        }),
        e1,
        keys,
      ),
      { ok: false, half: "pair", stage: "receipt-decode", reason: "iat-mismatch" },
    );
    const noIatClassic = encodeCbor(new Map<unknown, unknown>([[1, -8], [395, VDS_RFC9162_SHA512]]));
    const noIatPq = encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512]]));
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicProtected: noIatClassic }), e1, keys),
      { ok: false, half: "pair", stage: "receipt-decode", reason: "iat-mismatch" },
    );
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ pqProtected: noIatPq }), e1, keys),
      { ok: false, half: "pair", stage: "receipt-decode", reason: "iat-mismatch" },
    );
    const bothNoIat = verifySha512ReceiptPair(makePair({ classicProtected: noIatClassic, pqProtected: noIatPq }), e1, keys);
    assert.deepEqual(bothNoIat, {
      ok: true,
      root: expectedRootSize3,
      treeSize: 3,
      leafIndex: 1,
    });
    assert.equal("issuedAtSec" in bothNoIat, false);

    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicProtected: encodeCbor(new Map<unknown, unknown>([[1, -8], [395, VDS_RFC9162_SHA512], [15, new Map([[6, 0]])]])),
          pqProtected: encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512], [15, new Map([[6, 0]])]])),
        }),
        e1,
        keys,
      ),
      { ok: true, root: expectedRootSize3, treeSize: 3, leafIndex: 1, issuedAtSec: 0 },
    );

    for (const half of ["classic", "pq"] as const) {
      const alg = half === "classic" ? -8 : -50;
      const badStr = encodeCbor(new Map<unknown, unknown>([[1, alg], [395, VDS_RFC9162_SHA512], [15, new Map([[6, "1750000000"]])]]));
      assert.deepEqual(
        verifySha512ReceiptPair(
          makePair(half === "classic" ? { classicProtected: badStr } : { pqProtected: badStr }),
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "iat-malformed" },
      );

      const badNeg = encodeCbor(new Map<unknown, unknown>([[1, alg], [395, VDS_RFC9162_SHA512], [15, new Map([[6, -1]])]]));
      assert.deepEqual(
        verifySha512ReceiptPair(
          makePair(half === "classic" ? { classicProtected: badNeg } : { pqProtected: badNeg }),
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "iat-malformed" },
      );

      // Hand-written CBOR protected header with float64 1.5 (fb 3f f8 00 00 00 00 00 00) as claim 6: refused in step 2.
      const algHex = half === "classic" ? "27" : "3831";
      const floatProtected = Buffer.from(`a301${algHex}19018b3a0001136f0fa106fb3ff8000000000000`, "hex");
      assert.deepEqual(
        verifySha512ReceiptPair(
          makePair(half === "classic" ? { classicProtected: floatProtected } : { pqProtected: floatProtected }),
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "cbor-simple-or-float" },
      );

      const badCwt = encodeCbor(new Map<unknown, unknown>([[1, alg], [395, VDS_RFC9162_SHA512], [15, "not-a-map"]]));
      assert.deepEqual(
        verifySha512ReceiptPair(
          makePair(half === "classic" ? { classicProtected: badCwt } : { pqProtected: badCwt }),
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "cwt-claims-malformed" },
      );
    }

    // One signature changed in each half alone.
    const flipLast = (buf: Buffer): Buffer => {
      const copy = Buffer.from(buf);
      copy[copy.length - 1] = copy[copy.length - 1]! ^ 0x01;
      return copy;
    };
    assert.deepEqual(verifySha512ReceiptPair({ receipt: flipLast(good.receipt), pqReceipt: good.pqReceipt }, e1, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });
    assert.deepEqual(verifySha512ReceiptPair({ receipt: good.receipt, pqReceipt: flipLast(good.pqReceipt) }, e1, keys), {
      ok: false,
      half: "pq",
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });

    // Good signature under another key of the same type.
    assert.deepEqual(verifySha512ReceiptPair(makePair({ classicKey: edOther.privateKey }), e1, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });
    assert.deepEqual(verifySha512ReceiptPair(makePair({ pqKey: pqOther.privateKey }), e1, keys), {
      ok: false,
      half: "pq",
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });

    // The two public keys swapped.
    assert.deepEqual(
      verifySha512ReceiptPair(good, e1, { ed25519PublicKeyPem: pq.pub, mlDsa87PublicKeyPem: ed.pub }),
      { ok: false, half: "classic", stage: "receipt-key", reason: "key-type" },
    );

    // Path one node too long and one node too short (positive control `good` verified above).
    const tooLongUnprot = makeUnprotected(
      encodeCbor([proofSize3.treeSize, proofSize3.leafIndex, [...proofSize3.path, Buffer.alloc(64, 0x99)]]),
    );
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicUnprot: tooLongUnprot, pqUnprot: tooLongUnprot }), e1, keys),
      { ok: false, half: "pair", stage: "inclusion", reason: "inclusion-path-too-long" },
    );
    const tooShortUnprot = makeUnprotected(
      encodeCbor([proofSize3.treeSize, proofSize3.leafIndex, proofSize3.path.slice(0, 1)]),
    );
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicUnprot: tooShortUnprot, pqUnprot: tooShortUnprot }), e1, keys),
      { ok: false, half: "pair", stage: "inclusion", reason: "inclusion-path-too-short" },
    );

    // Two proofs at 396 / -1.
    const proofBytes = encodeCbor([proofSize3.treeSize, proofSize3.leafIndex, proofSize3.path]);
    const twoProofsUnprot = new Map<unknown, unknown>([[396, new Map<unknown, unknown>([[-1, [proofBytes, proofBytes]]])]]);
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicUnprot: twoProofsUnprot }), e1, keys),
      { ok: false, half: "classic", stage: "receipt-decode", reason: "no single inclusion proof at 396/-1" },
    );
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ pqUnprot: twoProofsUnprot }), e1, keys),
      { ok: false, half: "pq", stage: "receipt-decode", reason: "no single inclusion proof at 396/-1" },
    );

    // Index equal to tree size.
    const indexEqSizeUnprot = makeUnprotected(encodeCbor([proofSize3.treeSize, proofSize3.treeSize, proofSize3.path]));
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicUnprot: indexEqSizeUnprot, pqUnprot: indexEqSizeUnprot }), e1, keys),
      { ok: false, half: "pair", stage: "inclusion", reason: "inclusion-index" },
    );

    // crit: understood [395] verifies; unknown [999], empty [], and in unprotected header are refused.
    assert.equal(
      verifySha512ReceiptPair(
        makePair({
          classicProtected: encodeCbor(new Map<unknown, unknown>([[1, -8], [395, VDS_RFC9162_SHA512], [2, [395]], [15, new Map([[6, iat]])]])),
          pqProtected: encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512], [2, [395]], [15, new Map([[6, iat]])]])),
        }),
        e1,
        keys,
      ).ok,
      true,
    );
    for (const half of ["classic", "pq"] as const) {
      const alg = half === "classic" ? -8 : -50;
      for (const badCrit of [[999], []]) {
        const hdr = encodeCbor(new Map<unknown, unknown>([[1, alg], [395, VDS_RFC9162_SHA512], [2, badCrit], [15, new Map([[6, iat]])]]));
        assert.deepEqual(
          verifySha512ReceiptPair(makePair(half === "classic" ? { classicProtected: hdr } : { pqProtected: hdr }), e1, keys),
          { ok: false, half, stage: "receipt-decode", reason: "a critical header this reader does not understand" },
        );
      }
      const critUnprot = makeUnprotected(proofBytes, [[2, [395]]]);
      assert.deepEqual(
        verifySha512ReceiptPair(makePair(half === "classic" ? { classicUnprot: critUnprot } : { pqUnprot: critUnprot }), e1, keys),
        { ok: false, half, stage: "receipt-decode", reason: "crit in the unprotected header" },
      );

      // Attached payload.
      assert.deepEqual(
        verifySha512ReceiptPair(
          makePair(half === "classic" ? { classicPayload: proofSize3.root } : { pqPayload: proofSize3.root }),
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "receipt payload is not detached" },
      );

      // Untagged, and another tag (tag 17).
      assert.deepEqual(
        verifySha512ReceiptPair(makePair(half === "classic" ? { classicTag: null } : { pqTag: null }), e1, keys),
        { ok: false, half, stage: "receipt-decode", reason: "cose-untagged" },
      );
      assert.deepEqual(
        verifySha512ReceiptPair(makePair(half === "classic" ? { classicTag: 17 } : { pqTag: 17 }), e1, keys),
        { ok: false, half, stage: "receipt-decode", reason: "cose-tag-17" },
      );

      // Octets after the receipt.
      const trailing = Buffer.concat([half === "classic" ? good.receipt : good.pqReceipt, Buffer.of(0x00)]);
      assert.deepEqual(
        verifySha512ReceiptPair(
          half === "classic" ? { receipt: trailing, pqReceipt: good.pqReceipt } : { receipt: good.receipt, pqReceipt: trailing },
          e1,
          keys,
        ),
        { ok: false, half, stage: "receipt-decode", reason: "cbor-trailing" },
      );
    }

    // Two faults at once, in different halves and steps:
    // (1) Wrong alg in classic half + untagged pq half -> classic step 3 wins.
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicProtected: encodeCbor(new Map<unknown, unknown>([[1, -7], [395, VDS_RFC9162_SHA512], [15, new Map([[6, iat]])]])),
          pqTag: null,
        }),
        e1,
        keys,
      ),
      { ok: false, half: "classic", stage: "receipt-decode", reason: "alg -7 is not expected here" },
    );
    // (2) Fault of step 4 in pq half + different proofs -> pq step 4 wins over step 5.
    assert.deepEqual(
      verifySha512ReceiptPair(
        makePair({
          classicUnprot: makeUnprotected(encodeCbor([proofSize2.treeSize, proofSize2.leafIndex, proofSize2.path])),
          classicRoot: proofSize2.root,
          pqProtected: encodeCbor(new Map<unknown, unknown>([[1, -50], [395, VDS_RFC9162_SHA512], [15, new Map([[6, -5]])]])),
        }),
        e1,
        keys,
      ),
      { ok: false, half: "pq", stage: "receipt-decode", reason: "iat-malformed" },
    );

    // Each argument is read once.
    const reads: string[] = [];
    const watched = <T extends object>(target: T): T =>
      new Proxy(target, { get: (o, key, self) => (reads.push(String(key)), Reflect.get(o, key, self)) });
    assert.equal(verifySha512ReceiptPair(watched(good), e1, watched(keys)).ok, true);
    assert.deepEqual(reads, ["receipt", "pqReceipt", "ed25519PublicKeyPem", "mlDsa87PublicKeyPem"]);

    // Accessors that throw in each argument object.
    const throwingPairReceipt = {
      get receipt(): Uint8Array {
        throw new Error("boom-receipt");
      },
      pqReceipt: good.pqReceipt,
    };
    const throwingPairPq = {
      receipt: good.receipt,
      get pqReceipt(): Uint8Array {
        throw new Error("boom-pq");
      },
    };
    const throwingKeysEd = {
      get ed25519PublicKeyPem(): string {
        throw new Error("boom-ed-key");
      },
      mlDsa87PublicKeyPem: pq.pub,
    };
    const throwingKeysPq = {
      ed25519PublicKeyPem: ed.pub,
      get mlDsa87PublicKeyPem(): string {
        throw new Error("boom-pq-key");
      },
    };
    for (const [p, k] of [
      [throwingPairReceipt, keys],
      [throwingPairPq, keys],
      [good, throwingKeysEd],
      [good, throwingKeysPq],
      [null as never, keys],
      [good, null as never],
    ] as const) {
      assert.deepEqual(verifySha512ReceiptPair(p, e1, k), {
        ok: false,
        half: "pair",
        stage: "receipt-decode",
        reason: "input-malformed",
      });
    }

    // Proxy around Uint8Array in place of each receipt and the leaf entry (instanceof is true, types.isUint8Array is false).
    const receiptProxy = new Proxy(new Uint8Array(good.receipt), {});
    const pqProxy = new Proxy(new Uint8Array(good.pqReceipt), {});
    const entryProxy = new Proxy(new Uint8Array(e1), {});
    assert.equal(receiptProxy instanceof Uint8Array, true);
    assert.equal(entryProxy instanceof Uint8Array, true);
    assert.deepEqual(verifySha512ReceiptPair({ receipt: receiptProxy, pqReceipt: good.pqReceipt }, e1, keys), {
      ok: false,
      half: "classic",
      stage: "receipt-decode",
      reason: "receipt-not-bytes",
    });
    assert.deepEqual(verifySha512ReceiptPair({ receipt: good.receipt, pqReceipt: pqProxy }, e1, keys), {
      ok: false,
      half: "pq",
      stage: "receipt-decode",
      reason: "receipt-not-bytes",
    });
    assert.deepEqual(verifySha512ReceiptPair(good, entryProxy, keys), {
      ok: false,
      half: "pair",
      stage: "inclusion",
      reason: "leaf-entry-size",
    });

    // Invalid UTF-8 in a CBOR text string must not expose a native TextDecoder error message.
    const invalidUtf8Protected = Buffer.from("a3012719018b3a0001136f186362fffe", "hex");
    assert.deepEqual(
      verifySha512ReceiptPair(makePair({ classicProtected: invalidUtf8Protected }), e1, keys),
      { ok: false, half: "pair", stage: "receipt-decode", reason: "input-malformed" },
    );

    // Widths in the pair reader: entries of 32, 63, 65 octets; path nodes of 32, 63, 65 octets.
    for (const len of [32, 63, 65]) {
      assert.deepEqual(verifySha512ReceiptPair(good, Buffer.alloc(len, 1), keys), {
        ok: false,
        half: "pair",
        stage: "inclusion",
        reason: "leaf-entry-size",
      });
      const badNodeUnprot = makeUnprotected(encodeCbor([2, 1, [Buffer.alloc(len, 2)]]));
      assert.deepEqual(
        verifySha512ReceiptPair(makePair({ classicUnprot: badNodeUnprot, pqUnprot: badNodeUnprot }), e1, keys),
        { ok: false, half: "pair", stage: "inclusion", reason: "inclusion-node-size" },
      );
    }
  });

  it("refuses wrong key types and malformed keys in both issuers and the reader, and wrong logs in both issuers, with 0 signing calls by the issuers", (t) => {
    if (!requireMlDsa(t)) return;
    const ed = genEd25519();
    const pq87 = genMlDsa("ml-dsa-87");
    const pq44 = genMlDsa("ml-dsa-44");
    const pq65 = genMlDsa("ml-dsa-65");
    const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const p256Priv = p256.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const p256Pub = p256.publicKey.export({ type: "spki", format: "pem" }).toString();
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPriv = rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const rsaPub = rsa.publicKey.export({ type: "spki", format: "pem" }).toString();

    const log256 = new MerkleLog();
    log256.append({ entry: Buffer.alloc(32, 1), ownerId: "o", atMs: 1 });
    const log512 = new MerkleLog("sha512");
    const entry64 = Buffer.alloc(64, 2);
    log512.append({ entry: entry64, ownerId: "o", atMs: 1 });

    const validPair = issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq87.priv });
    assert.equal(
      verifySha512ReceiptPair(
        { receipt: validPair.receipt, pqReceipt: validPair.pqReceipt },
        entry64,
        { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pq87.pub },
      ).ok,
      true,
    );

    // Wrong key types in the ML-DSA-87 slot: RSA, P-256, Ed25519, ML-DSA-44, ML-DSA-65.
    for (const [label, priv, pub] of [
      ["rsa", rsaPriv, rsaPub],
      ["p256", p256Priv, p256Pub],
      ["ed25519", ed.priv, ed.pub],
      ["ml-dsa-44", pq44.priv, pq44.pub],
      ["ml-dsa-65", pq65.priv, pq65.pub],
    ] as const) {
      const issued = countSignCalls(() => {
        issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: priv });
      });
      assert.equal(issued.calls, 0, `issueReceiptPair signed with wrong pq key ${label}`);
      assert.ok(issued.error instanceof Error && issued.error.message === "receipt-key-type", `${label}: ${String(issued.error)}`);

      assert.deepEqual(
        verifySha512ReceiptPair(
          { receipt: validPair.receipt, pqReceipt: validPair.pqReceipt },
          entry64,
          { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: pub },
        ),
        { ok: false, half: "pq", stage: "receipt-key", reason: "key-type" },
        label,
      );
    }

    // Wrong key types in the Ed25519 slot: ML-DSA-87, P-256, RSA.
    for (const [label, priv, pub] of [
      ["ml-dsa-87", pq87.priv, pq87.pub],
      ["p256", p256Priv, p256Pub],
      ["rsa", rsaPriv, rsaPub],
    ] as const) {
      const single = countSignCalls(() => {
        issueReceipt(log256, 0, priv);
      });
      assert.equal(single.calls, 0, `issueReceipt signed with wrong key ${label}`);
      assert.ok(single.error instanceof Error && single.error.message === "receipt-key-type", `${label}: ${String(single.error)}`);

      const pairCall = countSignCalls(() => {
        issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: priv, mlDsa87PrivateKeyPem: pq87.priv });
      });
      assert.equal(pairCall.calls, 0, `issueReceiptPair signed with wrong ed25519 key ${label}`);
      assert.ok(pairCall.error instanceof Error && pairCall.error.message === "receipt-key-type", `${label}: ${String(pairCall.error)}`);

      assert.deepEqual(
        verifySha512ReceiptPair(
          { receipt: validPair.receipt, pqReceipt: validPair.pqReceipt },
          entry64,
          { ed25519PublicKeyPem: pub, mlDsa87PublicKeyPem: pq87.pub },
        ),
        { ok: false, half: "classic", stage: "receipt-key", reason: "key-type" },
        label,
      );
    }

    // Malformed PEM in both issuers and reader.
    const badPem = "not-a-pem";
    const singleBad = countSignCalls(() => {
      issueReceipt(log256, 0, badPem);
    });
    assert.equal(singleBad.calls, 0);
    assert.ok(singleBad.error instanceof Error && singleBad.error.message === "receipt-key-malformed");

    const pairBadEd = countSignCalls(() => {
      issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: badPem, mlDsa87PrivateKeyPem: pq87.priv });
    });
    assert.equal(pairBadEd.calls, 0);
    assert.ok(pairBadEd.error instanceof Error && pairBadEd.error.message === "receipt-key-malformed");

    const pairBadPq = countSignCalls(() => {
      issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: badPem });
    });
    assert.equal(pairBadPq.calls, 0);
    assert.ok(pairBadPq.error instanceof Error && pairBadPq.error.message === "receipt-key-malformed");

    assert.deepEqual(
      verifySha512ReceiptPair(
        { receipt: validPair.receipt, pqReceipt: validPair.pqReceipt },
        entry64,
        { ed25519PublicKeyPem: badPem, mlDsa87PublicKeyPem: pq87.pub },
      ),
      { ok: false, half: "classic", stage: "receipt-key", reason: "key-malformed" },
    );
    assert.deepEqual(
      verifySha512ReceiptPair(
        { receipt: validPair.receipt, pqReceipt: validPair.pqReceipt },
        entry64,
        { ed25519PublicKeyPem: ed.pub, mlDsa87PublicKeyPem: badPem },
      ),
      { ok: false, half: "pq", stage: "receipt-key", reason: "key-malformed" },
    );

    // Wrong log to either issuer: distinct error (`receipt-log-hash`), 0 signing calls.
    const singleWrongLog = countSignCalls(() => {
      issueReceipt(log512, 0, ed.priv);
    });
    assert.equal(singleWrongLog.calls, 0);
    assert.ok(singleWrongLog.error instanceof Error && singleWrongLog.error.message === "receipt-log-hash");

    const pairWrongLog = countSignCalls(() => {
      issueReceiptPair(log256, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: pq87.priv });
    });
    assert.equal(pairWrongLog.calls, 0);
    assert.ok(pairWrongLog.error instanceof Error && pairWrongLog.error.message === "receipt-log-hash");

    // Distinct error names across malformed key, wrong key type, and wrong log.
    assert.equal(
      new Set([
        (singleBad.error as Error).message,
        "receipt-key-type",
        (singleWrongLog.error as Error).message,
      ]).size,
      3,
    );
  });
});

describe("SHA-512 receipt pair — runtime support and base pins", () => {
  it("refuses an oversized half before it copies it", () => {
    const big = new Uint8Array(32 * 1024 * 1024);
    const keys = {
      ed25519PublicKeyPem: STORED_PAIR.ed25519PublicKeyPem,
      mlDsa87PublicKeyPem: STORED_PAIR.mlDsa87PublicKeyPem,
    };
    for (const [half, pair] of [
      ["classic", { receipt: big, pqReceipt: STORED_PAIR.pqReceipt }],
      ["pq", { receipt: STORED_PAIR.receipt, pqReceipt: big }],
    ] as const) {
      const before = process.memoryUsage().arrayBuffers;
      assert.deepEqual(verifySha512ReceiptPair(pair, STORED_PAIR.entry, keys), {
        ok: false,
        half,
        stage: "receipt-decode",
        reason: "cbor-too-large",
      });
      assert.ok(process.memoryUsage().arrayBuffers - before < big.length / 2);
    }
    const limit = (length: number) =>
      verifySha512ReceiptPair({ receipt: new Uint8Array(length), pqReceipt: STORED_PAIR.pqReceipt }, STORED_PAIR.entry, keys);
    assert.equal((limit(65_537) as { reason?: string }).reason, "cbor-too-large");
    assert.notEqual((limit(65_536) as { reason?: string }).reason, "cbor-too-large");
  });

  it("reports ML-DSA-87 support as key generation shows it", () => {
    let generated = true;
    try {
      generateKeyPairSync("ml-dsa-87" as never);
    } catch {
      generated = false;
    }
    assert.equal(mlDsa87Supported(), generated);
  });

  it("reads a pair whose octets come from another realm", () => {
    const foreign = (bytes: Uint8Array): Uint8Array =>
      (runInNewContext("(list) => new Uint8Array(list)") as (list: number[]) => Uint8Array)([...bytes]);
    const local = { receipt: STORED_PAIR.receipt, pqReceipt: STORED_PAIR.pqReceipt };
    const keys = {
      ed25519PublicKeyPem: STORED_PAIR.ed25519PublicKeyPem,
      mlDsa87PublicKeyPem: STORED_PAIR.mlDsa87PublicKeyPem,
    };
    const other = { receipt: foreign(local.receipt), pqReceipt: foreign(local.pqReceipt) };
    assert.equal(other.receipt instanceof Uint8Array, false);
    assert.deepEqual(
      verifySha512ReceiptPair(other, foreign(STORED_PAIR.entry), keys),
      verifySha512ReceiptPair(local, STORED_PAIR.entry, keys),
    );
  });

  it("handles the stored valid pair on both ML-DSA-capable and Node 22 runtimes", () => {
    const check = verifySha512ReceiptPair(
      { receipt: STORED_PAIR.receipt, pqReceipt: STORED_PAIR.pqReceipt },
      STORED_PAIR.entry,
      {
        ed25519PublicKeyPem: STORED_PAIR.ed25519PublicKeyPem,
        mlDsa87PublicKeyPem: STORED_PAIR.mlDsa87PublicKeyPem,
      },
    );
    if (mlDsa87Supported()) {
      assert.deepEqual(check, STORED_PAIR.expected);
    } else {
      if (REQUIRE_MLDSA) {
        assert.fail("VERAX_REQUIRE_MLDSA=1 is set, but mlDsa87Supported() is false");
      }
      assert.deepEqual(check, {
        ok: false,
        half: "pq",
        stage: "receipt-key",
        reason: "ml-dsa-87-unavailable",
      });
    }
  });

  it("refuses issueReceiptPair with ml-dsa-87-unavailable and 0 signing calls when ML-DSA-87 is unsupported", (t) => {
    if (mlDsa87Supported()) {
      t.skip("runtime supports ML-DSA-87; unavailability path runs on Node 22");
      return;
    }
    const ed = genEd25519();
    const log512 = new MerkleLog("sha512");
    log512.append({ entry: Buffer.alloc(64, 0x77), ownerId: "o", atMs: 1 });
    const res = countSignCalls(() => {
      issueReceiptPair(log512, 0, { ed25519PrivateKeyPem: ed.priv, mlDsa87PrivateKeyPem: ed.priv });
    });
    assert.equal(res.calls, 0);
    assert.ok(res.error instanceof Error && res.error.message === "ml-dsa-87-unavailable");
  });

  it("pins verifyReceipt results on test-vectors/v1/valid-anchored and tests/anchor.test.ts receipts", () => {
    const vaRow = JSON.parse(
      readFileSync(join(rootDir, "test-vectors", "v1", "valid-anchored", "ledger", "checkpoint-anchors.jsonl"), "utf8").trim(),
    ) as { entryHash: string; receiptB64: string };
    const vaKey = readFileSync(join(rootDir, "test-vectors", "v1", "valid-anchored", "pins", "anchor-key.pem"), "utf8");
    assert.deepEqual(
      verifyReceipt(Buffer.from(vaRow.receiptB64, "base64"), Buffer.from(vaRow.entryHash, "hex"), vaKey),
      {
        ok: true,
        root: "de55d183c99d2535c6c235dd14b98be3383d1c2d19a37c6f7c55ffe83799900a",
        treeSize: 2543,
        leafIndex: 2542,
        issuedAtSec: 1791013146,
      },
    );

    const acRow = JSON.parse(
      readFileSync(join(rootDir, "tests", "fixtures", "anchor-capsule", "checkpoint-anchors.jsonl"), "utf8").trim(),
    ) as { entryHash: string; receiptB64: string };
    const acKey = readFileSync(join(rootDir, "tests", "fixtures", "anchor-capsule", "service-key.pem"), "utf8");
    assert.deepEqual(
      verifyReceipt(Buffer.from(acRow.receiptB64, "base64"), Buffer.from(acRow.entryHash, "hex"), acKey),
      {
        ok: true,
        root: "23ef24eedecd5be62a649278e7052446061c6dec2489736dc3eb25ec3976d278",
        treeSize: 2,
        leafIndex: 1,
        issuedAtSec: 1790976340,
      },
    );
    assert.deepEqual(verifyReceipt(Buffer.from(acRow.receiptB64, "base64"), Buffer.alloc(32, 7), acKey), {
      ok: false,
      stage: "receipt-sig",
      reason: "signature does not verify over the rebuilt root",
    });

    // verifyReceipt still accepts an untagged COSE_Sign1 for VDS 1.
    const ed = genEd25519();
    const log = new MerkleLog();
    const entry = Buffer.alloc(32, 0x09);
    log.append({ entry, ownerId: "o", atMs: 1 });
    const issued = issueReceipt(log, 0, ed.priv);
    const decoded = decodeSign1(issued.receipt);
    const untagged = encodeCbor([decoded.protectedBytes, decoded.unprotected, null, decoded.signature]);
    const check = verifyReceipt(untagged, entry, ed.pub);
    assert.equal(check.ok, true);

    // issueReceipt still takes the PEM as a Buffer, and a log that offers no more than proof().
    const adapter = { proof: (index: number) => log.proof(index) };
    for (const again of [issueReceipt(log, 0, Buffer.from(ed.priv) as never), issueReceipt(adapter as never, 0, ed.priv)]) {
      assert.equal(verifyReceipt(again.receipt, entry, ed.pub).ok, true);
    }
  });

  it("classifies both halves of a SHA-512 receipt pair as anchor-receipt-sha512 from the signed bytes", () => {
    const classic = decodeSign1(STORED_PAIR.receipt);
    const pq = decodeSign1(STORED_PAIR.pqReceipt);
    const root = Buffer.from(STORED_PAIR.expected.root, "hex");
    assert.deepEqual(
      classifySignedBytes(sign1Structure(classic.protectedBytes, root), { site: null, callers: [] }),
      { recordType: "anchor-receipt-sha512", how: "bytes", reason: null },
    );
    assert.deepEqual(
      classifySignedBytes(sign1Structure(pq.protectedBytes, root), { site: null, callers: [] }),
      { recordType: "anchor-receipt-sha512", how: "bytes", reason: null },
    );
  });
});
