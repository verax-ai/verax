import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { signingCoverageMatrix } from "../packages/body/src/signing-coverage.ts";
import { findDirectSigningCalls } from "./signing-coverage-scan.ts";
import { applyProxyDecisionInsertions } from "./signing-observe-insert.mjs";
import { ensureObserveMaps, observePlacesPath, replaceFileWhole } from "./signing-observe-maps.ts";
import {
  computeProxyDecisionPlaces,
  findAppendDecisionChainedMentions,
  type AppendMentionKind,
} from "./signing-observe-places.ts";
import { isSealDecisionSite, normalizePreparedKey } from "./signing-observe-site.ts";
import { DECISION_WRITER_TABLE } from "./signing-observe-writers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const preloadUrl = pathToFileURL(join(root, "tests", "signing-observe-preload.mjs")).href;

type PinnedMention = {
  file: string;
  line: number;
  enclosing: string;
  kind: AppendMentionKind;
};

const PINNED_WRITER_SITES = [
  "packages/proxy/src/approvals.ts:751",
  "packages/proxy/src/approvals.ts:830",
  "packages/proxy/src/approvals.ts:889",
  "packages/proxy/src/control-sync.ts:534",
  "packages/proxy/src/operator-removal-sync.ts:187",
  "packages/proxy/src/proxy.ts:429",
  "packages/proxy/src/proxy.ts:439",
  "packages/proxy/src/revoke-sync.ts:214",
  "packages/proxy/src/session-taint.ts:349",
  "packages/proxy/src/take-up.ts:48",
] as const;

const PINNED_MENTIONS: readonly PinnedMention[] = [
  { file: "packages/body/src/explain-cli.ts", line: 212, enclosing: "readOnlyLedger", kind: "refusing" },
  { file: "packages/proxy/src/approvals.ts", line: 484, enclosing: "ApprovalAppend", kind: "declaration" },
  { file: "packages/proxy/src/approvals.ts", line: 510, enclosing: "withResolutionWrite", kind: "declaration" },
  { file: "packages/proxy/src/approvals.ts", line: 510, enclosing: "withResolutionWrite", kind: "forwarding" },
  { file: "packages/proxy/src/approvals.ts", line: 517, enclosing: "withResolutionWrite", kind: "declaration" },
  { file: "packages/proxy/src/approvals.ts", line: 517, enclosing: "withResolutionWrite", kind: "forwarding" },
  { file: "packages/proxy/src/approvals.ts", line: 751, enclosing: "writeExpired", kind: "writer" },
  { file: "packages/proxy/src/approvals.ts", line: 830, enclosing: "approvePendingUnlocked", kind: "writer" },
  { file: "packages/proxy/src/approvals.ts", line: 889, enclosing: "approvePendingUnlocked", kind: "writer" },
  { file: "packages/proxy/src/control-sync.ts", line: 534, enclosing: "writeDecision", kind: "writer" },
  { file: "packages/proxy/src/ledger.ts", line: 128, enclosing: "LedgerWriter", kind: "declaration" },
  { file: "packages/proxy/src/ledger.ts", line: 777, enclosing: "inOneTurn", kind: "declaration" },
  { file: "packages/proxy/src/ledger.ts", line: 777, enclosing: "inOneTurn", kind: "forwarding" },
  { file: "packages/proxy/src/ledger.ts", line: 844, enclosing: "MemoryLedger.appendDecisionChained", kind: "ledger" },
  { file: "packages/proxy/src/ledger.ts", line: 880, enclosing: "MemoryLedger.exclusive", kind: "ledger" },
  { file: "packages/proxy/src/ledger.ts", line: 2062, enclosing: "FileLedger.appendDecisionChained", kind: "ledger" },
  { file: "packages/proxy/src/ledger.ts", line: 2128, enclosing: "FileLedger.exclusive", kind: "ledger" },
  { file: "packages/proxy/src/operator-removal-sync.ts", line: 187, enclosing: "writeRemoval", kind: "writer" },
  { file: "packages/proxy/src/proxy.ts", line: 429, enclosing: "writeRecord", kind: "writer" },
  { file: "packages/proxy/src/proxy.ts", line: 439, enclosing: "writeRecord", kind: "writer" },
  { file: "packages/proxy/src/proxy.ts", line: 932, enclosing: "syncControlRecords", kind: "declaration" },
  { file: "packages/proxy/src/proxy.ts", line: 932, enclosing: "syncControlRecords", kind: "forwarding" },
  { file: "packages/proxy/src/revoke-sync.ts", line: 214, enclosing: "writeRevoke", kind: "writer" },
  { file: "packages/proxy/src/session-taint.ts", line: 349, enclosing: "applyTaintClearFile", kind: "writer" },
  { file: "packages/proxy/src/take-up.ts", line: 48, enclosing: "recordTakeUp", kind: "writer" },
  { file: "packages/proxy/src/types.ts", line: 197, enclosing: "Ledger", kind: "declaration" },
];

function formatMention(m: PinnedMention): string {
  return `${m.file}:${m.line} (${m.enclosing}, ${m.kind})`;
}

describe("signing observe decision places and pinned mentions", () => {
  it("finds the ten writer places and sealDecision places in both src and dist", () => {
    ensureObserveMaps(root);
    const computed = computeProxyDecisionPlaces(root);
    assert.equal(Object.keys(computed.files).length, 16);
    for (const layer of ["src", "dist"] as const) {
      const writers: string[] = [];
      for (const entry of Object.values(computed.files)) {
        if (entry.layer !== layer) continue;
        assert.equal(entry.places.length, entry.expectedPlaces, entry.canonicalRel);
        assert.match(entry.sha256, /^[0-9a-f]{64}$/);
        if (entry.name === "signing-profile") {
          assert.deepEqual(
            entry.places.map((p) => p.kind),
            ["seal-body", "seal-build-call"],
            entry.canonicalRel,
          );
        } else {
          for (const place of entry.places) {
            assert.equal(place.kind, "writer");
            writers.push(place.writerSite);
          }
        }
      }
      assert.deepEqual(writers.sort(), [...PINNED_WRITER_SITES].sort(), `writers mismatch in ${layer}`);
    }
  });

  it("pins every identifier and string-literal mention of appendDecisionChained in packages/*/src", () => {
    const found = findAppendDecisionChainedMentions(root).map(({ file, line, enclosing, kind }) => ({
      file,
      line,
      enclosing,
      kind,
    }));
    const foundSet = new Set(found.map(formatMention));
    const pinnedSet = new Set(PINNED_MENTIONS.map(formatMention));
    const unexpected = found.filter((m) => !pinnedSet.has(formatMention(m))).map(formatMention);
    const missing = PINNED_MENTIONS.filter((m) => !foundSet.has(formatMention(m))).map(formatMention);
    assert.equal(found.length, 26, `unexpected=${JSON.stringify(unexpected)} missing=${JSON.stringify(missing)}`);
    assert.deepEqual(unexpected, [], `unexpected mentions: ${unexpected.join(", ")}`);
    assert.deepEqual(missing, [], `missing mentions: ${missing.join(", ")}`);
    assert.deepEqual(found, [...PINNED_MENTIONS]);
  });

  it("captures non-call mentions, string literals, and two entries on one line while ignoring longer names", () => {
    const dir = mkdtempSync(join(root, "tests", ".signing-places-"));
    try {
      const file = join(dir, "packages", "demo", "src", "sample.ts");
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(
        file,
        [
          'type Picked = Pick<{ appendDecisionChained(): void }, "appendDecisionChained">;',
          "export function demo(w: any) {",
          "  const ref = w.appendDecisionChained;",
          '  const byKey = w["appendDecisionChained"];',
          "  const longer = w.appendDecisionChainedUnlocked;",
          "  const forward = { appendDecisionChained: (p: any, e: any, b: any) => w.appendDecisionChained(p, e, b) };",
          "  return { ref, byKey, longer, forward };",
          "}",
          "",
        ].join("\n"),
      );
      const mentions = findAppendDecisionChainedMentions(dir);
      assert.equal(mentions.length, 6, JSON.stringify(mentions));
      assert.deepEqual(
        mentions.map((m) => [m.line, m.kind]),
        [
          [1, "declaration"],
          [1, "declaration"],
          [3, "other"],
          [4, "other"],
          [6, "declaration"],
          [6, "forwarding"],
        ],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("inserts on the same line without moving any matrix signing or verifying line or column in src or dist", () => {
    ensureObserveMaps(root);
    const placesPath = observePlacesPath(root);
    const computed = computeProxyDecisionPlaces(root);
    const matrix = signingCoverageMatrix();
    const matrixSignLinesByPath = new Map<string, Set<number>>();
    for (const row of matrix) {
      for (const site of row.sites) {
        const set = matrixSignLinesByPath.get(site.path) ?? new Set<number>();
        set.add(site.line);
        matrixSignLinesByPath.set(site.path, set);
      }
    }
    const matrixVerifierPaths = new Set(matrix.flatMap((row) => row.verifiers.map((v) => v.module)));

    for (const entry of Object.values(computed.files)) {
      const absPath = join(root, entry.canonicalRel);
      const original = readFileSync(absPath, "utf8");
      const applied = applyProxyDecisionInsertions(absPath, original, placesPath);
      assert.equal(applied.matched, true, entry.canonicalRel);
      assert.equal(applied.prepared, true, `${entry.canonicalRel}: ${applied.reason}`);
      assert.equal(applied.actualPlaces, entry.expectedPlaces, entry.canonicalRel);

      const origLines = original.split("\n");
      const nextLines = applied.source.split("\n");
      assert.equal(nextLines.length, origLines.length, `line count moved in ${entry.canonicalRel}`);

      const srcRel = entry.canonicalRel.replace("/dist/", "/src/").replace(/\.js$/, ".ts");
      assert.equal(matrixVerifierPaths.has(srcRel), false, `unexpected matrix verifier in ${srcRel}`);

      const signLines = matrixSignLinesByPath.get(srcRel);
      if (signLines) {
        if (entry.layer === "src") {
          for (const line of signLines) {
            assert.equal(nextLines[line - 1], origLines[line - 1], `line ${line} moved in ${entry.canonicalRel}`);
          }
        } else {
          const signIdx = origLines.findIndex((text) => text.includes("signDecisionRecord("));
          assert.ok(signIdx >= 0, `signDecisionRecord not found in ${entry.canonicalRel}`);
          assert.equal(nextLines[signIdx], origLines[signIdx], `dist sign line ${signIdx + 1} moved in ${entry.canonicalRel}`);
        }
      }
    }
  });

  it("keeps typescript out of preload and hook modules", () => {
    for (const rel of [
      "tests/signing-observe-preload.mjs",
      "tests/signing-observe-hooks.mjs",
      "tests/signing-observe-insert.mjs",
      "tests/signing-observe-decision.mjs",
    ]) {
      const text = readFileSync(join(root, rel), "utf8");
      assert.equal(/["']typescript["']/.test(text), false, `${rel} must not load typescript`);
    }
  });

  it("uses the table the scanner computes, and knows a module under another spelling of its name", () => {
    ensureObserveMaps(root);
    assert.deepEqual(JSON.parse(readFileSync(observePlacesPath(root), "utf8")), computeProxyDecisionPlaces(root));
    const rel = "packages/proxy/dist/proxy.js";
    const text = readFileSync(join(root, rel), "utf8");
    const applied = applyProxyDecisionInsertions(join(root, "packages", "Proxy", "dist", "Proxy.js"), text, observePlacesPath(root));
    assert.ok(applied.matched);
    assert.equal(applied.canonicalRel, rel);
    assert.equal(applied.prepared, true, applied.reason ?? "");
  });

  it("keeps # and ? of a real path in the key of a prepared module", () => {
    const keys = ["C:/Work#A/proxy.js", "C:/Work#A/signing-profile.js", "/srv/a?b/proxy.js", "/srv/a?c/proxy.js"].map(normalizePreparedKey);
    assert.equal(new Set(keys).size, keys.length, JSON.stringify(keys));
  });

  it("replaces the places file whole or not at all", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-replace-"));
    try {
      const target = join(dir, "places.json");
      replaceFileWhole(target, "one");
      replaceFileWhole(target, "two");
      assert.equal(readFileSync(target, "utf8"), "two");
      const blocked = join(dir, "blocked");
      mkdirSync(join(blocked, "child"), { recursive: true });
      assert.throws(() => replaceFileWhole(blocked, "three", 2));
      assert.deepEqual(readdirSync(dir).sort(), ["blocked", "places.json"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("holds the seam's file to one signing call, since the file alone marks a decision signature", () => {
    const calls = findDirectSigningCalls(root).filter((site) => isSealDecisionSite(site));
    assert.deepEqual(calls.map((site) => site.function), ["sealDecision"]);
  });

  it("prepares proxy src and dist through module.registerHooks", () => {
    ensureObserveMaps(root);
    for (const layer of ["src", "dist"] as const) {
      const dir = mkdtempSync(join(tmpdir(), `verax-observe-hook-${layer}-`));
      try {
        const entryUrl = pathToFileURL(
          join(root, "packages", "proxy", layer, layer === "src" ? "index.ts" : "index.js"),
        ).href;
        const script = [
          `import { generateKeyPairSync } from "node:crypto";`,
          `const m = await import(${JSON.stringify(entryUrl)});`,
          `const key = () => { const k = generateKeyPairSync("ed25519"); return { publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), privateKeyPem: k.privateKey.export({ type: "pkcs8", format: "pem" }) }; };`,
          `const ledger = new m.MemoryLedger({ recordSigner: key() });`,
          `const policy = m.loadPolicy({ version: 1, default: "deny", rules: [] });`,
          `const proxy = m.createProxy({ policy, effectSigner: key(), ledger, now: () => 1000, nonce: () => "n1", inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }) });`,
          `await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b", scopes: new Set() });`,
          `const p = ledger.signingProfile(); const inputs = { principal: { brain: "b", scopes: [] }, inputs: [] }; const inputsHash = p.digest(inputs); const h = "0".repeat(64);`,
          `await ledger.appendDecisionChained(p, { ref: "t1", inputs, inputsHash }, () => ({ decider: "verax-proxy", subject: "memory.get", ref: "t1", nonce: "n-t1", timestampMs: 1, decision: "allow", reasonCode: "allow", requestHash: h, policyHash: h, inputsHash, effectHash: h, effectClass: "memory.get" }));`,
        ].join("\n");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          VERAX_SIGNING_OBSERVE_DIR: dir,
          VERAX_SIGNING_OBSERVE_RUN_DIR: dir,
        };
        const ran = spawnSync(
          process.execPath,
          ["--experimental-strip-types", "--import", preloadUrl, "--input-type=module", "-e", script],
          { encoding: "utf8", env, windowsHide: true, timeout: 15_000 },
        );
        assert.equal(ran.status, 0, `${layer}: ${ran.stderr}\n${ran.stdout}`);
        const loadRows = readdirSync(dir)
          .filter((name) => name.endsWith(".meta.ndjson"))
          .flatMap((name) =>
            readFileSync(join(dir, name), "utf8")
              .split(/\r?\n/)
              .filter((line) => line.trim() !== "")
              .map((line) => JSON.parse(line) as Record<string, unknown>),
          );
        const signRows = readdirSync(dir)
          .filter((name) => name.endsWith(".jsonl"))
          .flatMap((name) =>
            readFileSync(join(dir, name), "utf8")
              .split(/\r?\n/)
              .filter((line) => line.trim() !== "")
              .map((line) => JSON.parse(line) as Record<string, unknown>),
          );
        const loads = loadRows.filter((r) => r.kind === "module-load");
        assert.ok(loads.length >= 2, `${layer}: expected module-load rows, got ${JSON.stringify(loads)}`);
        assert.equal(
          loads.every((r) => r.prepared === true),
          true,
          `${layer}: unprepared module: ${JSON.stringify(loads)}`,
        );
        const signs = signRows.filter((r) => r.kind === "sign");
        assert.equal(signs.length, 2, `${layer}: expected 2 signs, got ${signs.length}`);
        assert.deepEqual(signs[0]?.decisionWriter, {
          kind: "product",
          writer: "packages/proxy/src/proxy.ts:439",
          hasResultOf: false,
        });
        assert.deepEqual(signs[1]?.decisionWriter, { kind: "fixture" });
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("holds every line of DECISION_WRITER_TABLE to the computed writer places and sealDecision matrix rows", () => {
    ensureObserveMaps(root);
    const computed = computeProxyDecisionPlaces(root);
    const placeWriters = new Set<string>();
    for (const entry of Object.values(computed.files)) {
      if (entry.layer !== "src") continue;
      for (const place of entry.places) {
        if (place.kind === "writer") placeWriters.add(place.writerSite);
      }
    }
    const tableWriters = new Set<string>();
    for (const rule of DECISION_WRITER_TABLE) {
      assert.ok(rule.writers.length > 0, rule.recordType);
      for (const w of rule.writers) {
        assert.equal(placeWriters.has(w), true, `table writer ${w} for ${rule.recordType} is not in computed places`);
        tableWriters.add(w);
      }
    }
    assert.deepEqual([...tableWriters].sort(), [...placeWriters].sort());

    const matrixDecisionTypes = signingCoverageMatrix()
      .filter((row) => row.sites.some((site) => isSealDecisionSite(site)))
      .map((row) => row.recordType)
      .sort();
    const tableTypes = DECISION_WRITER_TABLE.map((rule) => rule.recordType).sort();
    assert.deepEqual(tableTypes, matrixDecisionTypes);
  });
});
