/**
 * The signed explain answer and the witness request stop when a member name
 * is repeated. A checkpoint request reads each of its files once.
 */
import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
  cpSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { pendingAnchors } from "../packages/body/src/anchor-cli.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { listen } from "../packages/body/src/server.ts";
import { auditExplain } from "../packages/body/src/tools/audit.ts";
import {
  readWitnessListen,
  startWitnessServer,
  witnessFileRead,
  witnessSigners,
  type WitnessServer,
} from "../packages/body/src/witness.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { ledgerFileRead } from "../packages/proxy/dist/ledger-manifest.js";
import { explain } from "../packages/proxy/src/explain.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, queuedNonce, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { giveKeys } from "./ledger-keys.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policy = loadPolicy(readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8"));
const validFull = join(root, "test-vectors", "v1", "valid-full", "ledger");

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];
const ANCHOR_ENV = [
  "VERAX_ANCHOR_SERVICE",
  "VERAX_ANCHOR_SERVICE_KEY",
  "VERAX_ANCHOR_X5CHAIN",
  "VERAX_ANCHOR_TOKEN_FILE",
] as const;

type Snap = Map<string, Buffer>;

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-b3a-${label}-`));
}

function copyLedger(label: string): string {
  const dir = tempDir(label);
  cpSync(validFull, dir, { recursive: true });
  return dir;
}

function poisonLine(line: string, kind: Kind): string {
  assert.equal(line.startsWith("{"), true, line.slice(0, 40));
  const rest = line.slice(1);
  if (kind === "plain") return `{"ref":"a","ref":"b",${rest}`;
  if (kind === "escaped") return `{"ref":"a","\\u0072ef":"b",${rest}`;
  return `{"wrap":{"ref":"a","ref":"b"},${rest}`;
}

function poisonText(text: string, kind: Kind): string {
  const lines = text.split("\n");
  const at = lines.findIndex((line) => line !== "");
  assert.ok(at >= 0, text.slice(0, 40));
  lines[at] = poisonLine(lines[at]!, kind);
  return lines.join("\n");
}

function snapshot(dir: string): Snap {
  const out: Snap = new Map();
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      const path = join(current, name);
      const rel = relative(dir, path).replaceAll("\\", "/");
      if (statSync(path).isDirectory()) walk(path);
      else out.set(rel, readFileSync(path));
    }
  };
  if (existsSync(dir)) walk(dir);
  return out;
}

function changedNames(before: Snap, after: Snap): string[] {
  const names = new Set([...before.keys(), ...after.keys()]);
  const changed: string[] = [];
  for (const name of names) {
    const left = before.get(name);
    const right = after.get(name);
    if (!left || !right || !left.equals(right)) changed.push(name);
  }
  return changed.sort();
}

function sameSnapshot(before: Snap, after: Snap): string | null {
  const names = changedNames(before, after);
  return names.length === 0 ? null : names.join(",");
}

function decisionRef(dir: string): string {
  const line = readFileSync(join(dir, "decisions.jsonl"), "utf8").split("\n").filter((row) => row !== "")[2]!;
  return (JSON.parse(line) as { claims: { ref: string } }).claims.ref;
}

const owner = {
  brain: "agent-1",
  iss: "http://127.0.0.1:51376",
  scopes: new Set(["verax:read", "verax:memory"]),
};

function manifestText(): string {
  return `${JSON.stringify({
    version: 1,
    countedAtMs: [],
    pieces: [
      {
        id: "a",
        decisions: "pieces/a/decisions.jsonl",
        effects: "pieces/a/effects.jsonl",
        inputs: "pieces/a/inputs.jsonl",
        n: 0,
        effectN: 0,
        firstMs: null,
        lastMs: null,
        lastHash: null,
        closed: true,
      },
      {
        id: "b",
        decisions: "pieces/b/decisions.jsonl",
        effects: "pieces/b/effects.jsonl",
        inputs: "pieces/b/inputs.jsonl",
        n: 0,
        effectN: 0,
        firstMs: null,
        lastMs: null,
        lastHash: null,
        closed: false,
      },
    ],
  })}\n`;
}

const sharedWitness = generateKeyPairSync("ed25519");
const sharedExtract = generateKeyPairSync("ed25519");

function writeKeys(dir: string): void {
  const keys = join(dir, "keys");
  mkdirSync(keys, { recursive: true });
  writeFileSync(join(keys, "witness.private.pem"), sharedWitness.privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(join(keys, "witness.public.pem"), sharedWitness.publicKey.export({ type: "spki", format: "pem" }));
  writeFileSync(
    join(keys, "witness-extract.private.pem"),
    sharedExtract.privateKey.export({ type: "pkcs8", format: "pem" }),
  );
  writeFileSync(join(keys, "witness-extract.public.pem"), sharedExtract.publicKey.export({ type: "spki", format: "pem" }));
}

function checkpointRow(): string {
  return `${JSON.stringify({ claims: { epoch: 0 }, coseHex: "aa" })}\n`;
}

async function withoutAnchor<T>(fn: () => Promise<T>): Promise<T> {
  const saved = new Map(ANCHOR_ENV.map((key) => [key, process.env[key]]));
  for (const key of ANCHOR_ENV) delete process.env[key];
  try {
    return await fn();
  } finally {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

async function postRaw(port: number, path: string, text: string): Promise<{ status: number; body: string }> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: text,
  });
  return { status: res.status, body: await res.text() };
}

type ReadCounts = Map<string, number>;

function noteRead(dir: string, counts: ReadCounts, path: unknown): void {
  const rel = relative(dir, String(path)).replaceAll("\\", "/");
  counts.set(rel, (counts.get(rel) ?? 0) + 1);
}

describe("signed explain and the witness request stop on a repeated member", { concurrency: 1 }, () => {
  it("explain stops, the report still counts, and a clean ledger still explains", async () => {
    const refDir = copyLedger("ref");
    const ref = decisionRef(refDir);
    const stop = "checkpoint-line-repeated-member:checkpoints.jsonl:1";
    const cleanDir = copyLedger("explain-clean");
    const cleanLedger = new FileLedger(cleanDir, { recordSigner: RECORD_SIGNER });
    let cleanNames: string[] = [];
    const cleanBytes = new Map<string, Buffer>();
    try {
      const shown = await explain(cleanLedger, ref);
      assert.equal(shown.unreadLines, undefined);
      const before = snapshot(cleanDir);
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger: cleanLedger,
        now: tickingNow(1_700_000_000_000, 10),
        nonce: queuedNonce(["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"]),
        inner: (call) => auditExplain(call, cleanLedger, undefined, { principal: owner, stateDir: cleanDir }),
      });
      const result = await proxy.call({ name: "audit.explain", arguments: { ref } }, owner);
      assert.equal(result.isError, false, result.content[0]?.text);
      cleanNames = changedNames(before, snapshot(cleanDir));
      for (const name of cleanNames) {
        if (name === "heartbeat.json" || name === "ledger.lock") continue;
        cleanBytes.set(name, readFileSync(join(cleanDir, ...name.split("/"))));
      }
    } finally {
      cleanLedger.close();
    }
    const again = copyLedger("explain-clean-2");
    const againLedger = new FileLedger(again, { recordSigner: RECORD_SIGNER });
    try {
      const before = snapshot(again);
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger: againLedger,
        now: tickingNow(1_700_000_000_000, 10),
        nonce: queuedNonce(["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"]),
        inner: (call) => auditExplain(call, againLedger, undefined, { principal: owner, stateDir: again }),
      });
      const result = await proxy.call({ name: "audit.explain", arguments: { ref } }, owner);
      assert.equal(result.isError, false, result.content[0]?.text);
      assert.deepEqual(changedNames(before, snapshot(again)), cleanNames);
      for (const [name, bytes] of cleanBytes) {
        assert.ok(readFileSync(join(again, ...name.split("/"))).equals(bytes), name);
      }
    } finally {
      againLedger.close();
    }

    const cliA = copyLedger("cli-a");
    const cliB = copyLedger("cli-b");
    const outA: string[] = [];
    const outB: string[] = [];
    const sinkA = { write: (s: string) => void outA.push(s) };
    const sinkB = { write: (s: string) => void outB.push(s) };
    assert.equal(await runExplain([cliA, ref], sinkA, sinkA), await runExplain([cliB, ref], sinkB, sinkB));
    assert.equal(outA.join(""), outB.join(""));

    const failures: string[] = [];
    let checkpointSigns = 0;
    let witnessSigns = 0;
    const origCheckpoint = witnessSigners.signCheckpoint;
    const origEffect = witnessSigners.signEffectAttestation;
    witnessSigners.signCheckpoint = ((...args: Parameters<typeof origCheckpoint>) => {
      checkpointSigns += 1;
      return origCheckpoint(...args);
    }) as typeof origCheckpoint;
    witnessSigners.signEffectAttestation = ((...args: Parameters<typeof origEffect>) => {
      witnessSigns += 1;
      return origEffect(...args);
    }) as typeof origEffect;
    try {
      for (const kind of KINDS) {
        const dir = copyLedger(`explain-${kind}`);
        const original = readFileSync(join(dir, "checkpoints.jsonl"));
        writeFileSync(join(dir, "checkpoints.jsonl"), poisonText(original.toString("utf8"), kind));
        const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
        const before = snapshot(dir);
        try {
          await assert.rejects(
            () => explain(ledger, ref),
            (err: unknown) => err instanceof Error && err.message === stop,
          );
          const proxy = createProxy({
            policy,
            effectSigner: EFFECT_SIGNER,
            ledger,
            now: tickingNow(1_700_000_000_000, 10),
            nonce: queuedNonce(["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"]),
            inner: (call) => auditExplain(call, ledger, undefined, { principal: owner, stateDir: dir }),
          });
          const result = await proxy.call({ name: "audit.explain", arguments: { ref } }, owner);
          const answer = JSON.parse(result.content[0]?.text ?? "{}") as { error?: string; finding?: unknown };
          const { effectReceipt, ...signedAnswer } = result;
          const effects = await ledger.effects();
          const row = [...effects].reverse().find((e) => e.row.effectClass === "audit.explain");
          const names = changedNames(before, snapshot(dir));
          const status = snapshot(dir).get("witness-status.jsonl");
          if (
            result.isError !== true ||
            answer.error !== stop ||
            answer.finding !== undefined ||
            effectReceipt !== undefined ||
            row?.resultHash !== sha256Canonical(signedAnswer) ||
            row.row.effectClass !== "audit.explain" ||
            names.join(",") !== cleanNames.join(",") ||
            status !== undefined ||
            checkpointSigns !== 0 ||
            witnessSigns !== 0
          ) {
            failures.push(
              `${kind}: error ${result.isError} ${answer.error} finding ${String(answer.finding)} class ${row?.row.effectClass} hash ${row?.resultHash === sha256Canonical(signedAnswer)} names ${names.join(",")} status ${status ? "yes" : "no"} signs ${checkpointSigns}/${witnessSigns}`,
            );
          }
        } catch (err) {
          failures.push(`${kind}: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
          ledger.close();
        }
        const cliOut: string[] = [];
        const cli = { write: (s: string) => void cliOut.push(s) };
        const code = await runExplain([dir, ref], cli, cli);
        const text = cliOut.join("");
        if (code !== 1 || !/unread-lines: 1/.test(text) || text.includes("checkpoint-line-repeated-member")) {
          failures.push(`${kind} cli: ${code} ${text}`);
        }
      }
    } finally {
      witnessSigners.signCheckpoint = origCheckpoint;
      witnessSigners.signEffectAttestation = origEffect;
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });

  it("the contest answers 409 and writes nothing; a clean contest matches itself", async () => {
    const savedHeartbeat = process.env.VERAX_HEARTBEAT_EVERY_MS;
    process.env.VERAX_HEARTBEAT_EVERY_MS = "600000";
    const stateDir = copyLedger("contest");
    giveKeys(stateDir);
    const ref = decisionRef(stateDir);
    const original = readFileSync(join(stateDir, "checkpoints.jsonl"));
    const audience = "http://127.0.0.1/verax-b3a";
    const issuer = await startDevIssuer(0, audience);
    const server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: join(root, "packages", "proxy", "policy", "default.json"),
      tlsTerminated: false,
    });
    const port = (server.address() as { port: number }).port;
    const failures: string[] = [];
    try {
      const token = await issuer.sign({ scope: "verax:read verax:audit" });
      const ask = async (): Promise<{ status: number; body: Record<string, unknown> }> => {
        const res = await fetch(`http://127.0.0.1:${port}/api/contest/${encodeURIComponent(ref)}`, {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
        });
        return { status: res.status, body: (await res.json()) as Record<string, unknown> };
      };
      writeFileSync(join(stateDir, "checkpoints.jsonl"), original);
      const first = await ask();
      const second = await ask();
      const strip = (body: Record<string, unknown>): Record<string, unknown> => {
        const copy = { ...body };
        delete copy.reAuditedAt;
        return copy;
      };
      if (first.status !== 200 || second.status !== 200 || JSON.stringify(strip(first.body)) !== JSON.stringify(strip(second.body))) {
        failures.push(`clean ${first.status}/${second.status}`);
      }
      for (const kind of KINDS) {
        writeFileSync(join(stateDir, "checkpoints.jsonl"), poisonText(original.toString("utf8"), kind));
        const before = snapshot(stateDir);
        const answer = await ask();
        const drift = sameSnapshot(before, snapshot(stateDir));
        if (
          answer.status !== 409 ||
          answer.body.error !== "checkpoint-line-repeated-member:checkpoints.jsonl:1" ||
          drift
        ) {
          failures.push(`${kind}: ${answer.status} ${JSON.stringify(answer.body)} ${drift ?? ""}`);
        }
      }
    } finally {
      writeFileSync(join(stateDir, "checkpoints.jsonl"), original);
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
      await issuer.close();
      if (savedHeartbeat === undefined) delete process.env.VERAX_HEARTBEAT_EVERY_MS;
      else process.env.VERAX_HEARTBEAT_EVERY_MS = savedHeartbeat;
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });

  it("a witness body with a repeated member is refused before a state file is read", async () => {
    await withoutAnchor(async () => {
      const dir = tempDir("body");
      writeKeys(dir);
      writeFileSync(join(dir, "decisions.jsonl"), "");
      writeFileSync(join(dir, "checkpoints.jsonl"), checkpointRow());
      writeFileSync(join(dir, "witness-status.jsonl"), `{"atMs":1,"result":"checkpoint"}\n`);
      const server = await startWitnessServer(dir);
      const failures: string[] = [];
      const origCheckpoint = witnessSigners.signCheckpoint;
      const origEffect = witnessSigners.signEffectAttestation;
      let checkpointSigns = 0;
      let witnessSigns = 0;
      witnessSigners.signCheckpoint = ((...args: Parameters<typeof origCheckpoint>) => {
        checkpointSigns += 1;
        return origCheckpoint(...args);
      }) as typeof origCheckpoint;
      witnessSigners.signEffectAttestation = ((...args: Parameters<typeof origEffect>) => {
        witnessSigns += 1;
        return origEffect(...args);
      }) as typeof origEffect;
      const origRead = witnessFileRead.readFileSync;
      const origOpen = ledgerFileRead.openSync;
      try {
        const listen = readWitnessListen(dir);
        assert.ok(listen);
        const signBody = JSON.stringify({
          token: listen.token,
          row: { ref: "r1", effectHash: "ab".repeat(32), effectClass: "audit.explain", timestampMs: 5 },
          resultHash: null,
        });
        const checkpointBody = JSON.stringify({ token: listen.token, startMs: 0, endMs: 1 });
        for (const kind of KINDS) {
          for (const [path, text] of [
            ["/sign", signBody],
            ["/checkpoint", checkpointBody],
          ] as const) {
            checkpointSigns = 0;
            witnessSigns = 0;
            const counts: ReadCounts = new Map();
            witnessFileRead.readFileSync = ((pathName: string, ...rest: unknown[]) => {
              noteRead(dir, counts, pathName);
              return (origRead as (...args: unknown[]) => string)(pathName, ...rest);
            }) as typeof origRead;
            ledgerFileRead.openSync = ((pathName: string, flags: number) => {
              noteRead(dir, counts, pathName);
              return origOpen(pathName, flags);
            }) as typeof origOpen;
            const before = snapshot(dir);
            const answer = await postRaw(server.port, path, poisonLine(text, kind));
            const drift = sameSnapshot(before, snapshot(dir));
            let error = "";
            try {
              error = (JSON.parse(answer.body) as { error?: string }).error ?? "";
            } catch {
              error = answer.body;
            }
            if (
              answer.status !== 400 ||
              error !== "request-repeated-member" ||
              drift ||
              checkpointSigns !== 0 ||
              witnessSigns !== 0 ||
              counts.size !== 0
            ) {
              failures.push(
                `${kind} ${path}: ${answer.status} ${error} drift ${drift ?? ""} signs ${checkpointSigns}/${witnessSigns} reads ${[...counts.keys()].join(",")} body ${answer.body.slice(0, 160)}`,
              );
            }
          }
        }
      } finally {
        witnessFileRead.readFileSync = origRead;
        ledgerFileRead.openSync = origOpen;
        witnessSigners.signCheckpoint = origCheckpoint;
        witnessSigners.signEffectAttestation = origEffect;
        await server.close();
      }
      assert.deepEqual(failures, [], failures.join("\n"));
    });
  });

  it("one checkpoint request reads the manifest, each decisions file, the checkpoint and the status once", async () => {
    await withoutAnchor(async () => {
      const dir = tempDir("once");
      writeKeys(dir);
      mkdirSync(join(dir, "pieces", "a"), { recursive: true });
      mkdirSync(join(dir, "pieces", "b"), { recursive: true });
      writeFileSync(join(dir, "ledger-manifest.json"), manifestText());
      writeFileSync(join(dir, "pieces", "a", "decisions.jsonl"), "");
      writeFileSync(join(dir, "pieces", "b", "decisions.jsonl"), "");
      writeFileSync(join(dir, "checkpoints.jsonl"), checkpointRow());
      writeFileSync(join(dir, "witness-status.jsonl"), `{"atMs":1,"result":"checkpoint"}\n`);
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `{"v":1,"checkpointHash":"${"ab".repeat(32)}"}\n`);
      const server = await startWitnessServer(dir);
      const counts: ReadCounts = new Map();
      let atSign: ReadCounts | null = null;
      const origRead = witnessFileRead.readFileSync;
      const origOpen = ledgerFileRead.openSync;
      const origSign = witnessSigners.signCheckpoint;
      witnessFileRead.readFileSync = ((pathName: string, ...rest: unknown[]) => {
        noteRead(dir, counts, pathName);
        return (origRead as (...args: unknown[]) => string)(pathName, ...rest);
      }) as typeof origRead;
      ledgerFileRead.openSync = ((pathName: string, flags: number) => {
        noteRead(dir, counts, pathName);
        return origOpen(pathName, flags);
      }) as typeof origOpen;
      witnessSigners.signCheckpoint = ((...args: Parameters<typeof origSign>) => {
        atSign = new Map(counts);
        return origSign(...args);
      }) as typeof origSign;
      try {
        const listen = readWitnessListen(dir);
        assert.ok(listen);
        const answer = await postRaw(
          server.port,
          "/checkpoint",
          JSON.stringify({ token: listen.token, startMs: 0, endMs: 1 }),
        );
        assert.equal(answer.status, 200, answer.body);
        const shown = [...(atSign ?? new Map()).entries()]
          .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
          .map(([name, n]) => `${name}=${n}`);
        assert.deepEqual(shown, [
          "checkpoint-anchors.jsonl=1",
          "checkpoints.jsonl=1",
          "ledger-manifest.json=1",
          "pieces/a/decisions.jsonl=1",
          "pieces/b/decisions.jsonl=1",
          "witness-status.jsonl=1",
        ]);
      } finally {
        witnessFileRead.readFileSync = origRead;
        ledgerFileRead.openSync = origOpen;
        witnessSigners.signCheckpoint = origSign;
        await server.close();
      }
    });
  });

  it("the same witness files without a repeated member still sign", async () => {
    await withoutAnchor(async () => {
      const signed: Buffer[] = [];
      const attested: string[] = [];
      for (const label of ["one", "two"]) {
        const dir = tempDir(`clean-${label}`);
        writeKeys(dir);
        const server: WitnessServer = await startWitnessServer(dir);
        try {
          const listen = readWitnessListen(dir);
          assert.ok(listen, label);
          const checkpoint = await postRaw(
            server.port,
            "/checkpoint",
            JSON.stringify({ token: listen.token, startMs: 0, endMs: 1 }),
          );
          assert.equal(checkpoint.status, 200, `${label} ${checkpoint.body}`);
          signed.push(readFileSync(join(dir, "checkpoints.jsonl")));
          const sign = await postRaw(
            server.port,
            "/sign",
            JSON.stringify({
              token: listen.token,
              row: { ref: "r1", effectHash: "ab".repeat(32), effectClass: "audit.explain", timestampMs: 5 },
              resultHash: null,
            }),
          );
          assert.equal(sign.status, 200, `${label} ${sign.body}`);
          attested.push(sign.body);
          assert.equal(pendingAnchors(dir, "http://127.0.0.1:9").problems.length, 0, label);
        } finally {
          await server.close();
        }
      }
      assert.ok(signed[0]!.equals(signed[1]!), "checkpoint bytes");
      assert.equal(attested[0], attested[1], "sign bytes");
    });
  });
});
