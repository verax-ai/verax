/**
 * The witness's checkpoint request, the registration that follows it, and
 * `verax anchor` stop before they sign, append, or register when a file they
 * read repeats a member name. Doctor names those lines and does not write.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { createServer, type Server } from "node:http";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { anchorEntryHash } from "@verax-ai/proxy";

import { pendingAnchors, runAnchor } from "../packages/body/src/anchor-cli.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { anchorPendingCheckpoints, readWitnessListen } from "../packages/body/src/witness.ts";
import { skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const SERVICE = "http://127.0.0.1:9";

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];

type Snap = Map<string, Buffer>;

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "verax-b2a-"));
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

function sameSnapshot(before: Snap, after: Snap, label: string): string | null {
  const beforeNames = [...before.keys()].sort();
  const afterNames = [...after.keys()].sort();
  if (beforeNames.join("\n") !== afterNames.join("\n")) {
    return `${label} files ${beforeNames.join(",")} -> ${afterNames.join(",")}`;
  }
  for (const [name, bytes] of before) {
    if (!after.get(name)!.equals(bytes)) return `${label} bytes ${name}`;
  }
  return null;
}

function restore(dir: string, snap: Snap): void {
  const current = snapshot(dir);
  for (const name of current.keys()) {
    if (snap.has(name)) continue;
    unlinkSync(join(dir, ...name.split("/")));
  }
  for (const [name, bytes] of snap) {
    const path = join(dir, ...name.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    const now = current.get(name);
    if (!now || !now.equals(bytes)) writeFileSync(path, bytes);
  }
}

function decisionLines(): string {
  return `{"claims":{"timestampMs":10}}\n{"claims":{"timestampMs":11}}\n`;
}

function checkpointLines(): string {
  const row = JSON.stringify({ claims: { epoch: 0 }, coseHex: "aa" });
  return `${row}\n${row}\n`;
}

function statusLines(): string {
  return `{"atMs":1,"result":"checkpoint"}\n{"atMs":2,"result":"checkpoint"}\n`;
}

function anchorLines(hash: string): string {
  const row = {
    v: 1,
    route: "register",
    service: "other",
    checkpointHash: hash,
    entryHash: "b".repeat(64),
    leafIndex: 0,
    treeSize: 1,
    receiptB64: "AA==",
    atMs: 1,
  };
  const line = JSON.stringify(row);
  return `${line}\n${line}\n`;
}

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
        n: 1,
        effectN: 0,
        firstMs: 10,
        lastMs: 11,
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

function signerCount(before: Snap, after: Snap, body: string): number {
  const prev = before.get("checkpoints.jsonl");
  const next = after.get("checkpoints.jsonl");
  const wrote = prev && next && !prev.equals(next) ? 1 : 0;
  return Math.max(wrote, body.includes("coseHex") ? 1 : 0);
}

function appendCount(before: Snap, after: Snap): number {
  const prev = before.get("checkpoint-anchors.jsonl");
  const next = after.get("checkpoint-anchors.jsonl");
  if (prev && next && prev.equals(next)) return 0;
  if (!prev && !next) return 0;
  return 1;
}

function doctorText(dir: string): string {
  return runDoctor({ VERAX_STATE_DIR: dir }, [])
    .map((check) => `${check.level}\t${check.id}\t${check.detail}`)
    .join("\n");
}

function ledgerDetail(text: string): string {
  const line = text.split("\n").find((row) => row.includes("\tledger-lines\t"));
  return line ?? "";
}

async function listenServer(): Promise<{ server: Server; url: string; hits: () => number; reset: () => void }> {
  let hits = 0;
  const server = createServer((_req, res) => {
    hits += 1;
    res.writeHead(500, { "content-type": "text/plain" });
    res.end("no");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("anchor-bind");
  return {
    server,
    url: `http://127.0.0.1:${address.port}`,
    hits: () => hits,
    reset: () => {
      hits = 0;
    },
  };
}

async function startWitness(dir: string, service: string): Promise<{ child: ChildProcess; stderr: () => string }> {
  let stderr = "";
  const env: NodeJS.ProcessEnv = { ...process.env, VERAX_ANCHOR_SERVICE: service };
  delete env.VERAX_ANCHOR_SERVICE_KEY;
  delete env.VERAX_ANCHOR_X5CHAIN;
  delete env.VERAX_ANCHOR_TOKEN_FILE;
  const child = spawn(process.execPath, ["--experimental-strip-types", cli, "witness", dir], {
    env,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  child.stdout?.on("data", () => undefined);
  child.stderr?.on("data", (buf: Buffer) => {
    stderr += String(buf);
  });
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (existsSync(join(dir, "witness.listen.json")) && readWitnessListen(dir)?.pid === child.pid) {
      return { child, stderr: () => stderr };
    }
    if (child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}:${stderr}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  child.kill("SIGTERM");
  throw new Error(`listen-timeout:${stderr}`);
}

async function stopWitness(child: ChildProcess | null): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise((resolve) => child.once("close", resolve));
}

async function postCheckpoint(dir: string): Promise<{ status: number; body: string }> {
  const listen = readWitnessListen(dir);
  if (!listen) return { status: 0, body: "no-listen" };
  const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: listen.token, startMs: 0, endMs: 1 }),
  });
  return { status: res.status, body: await res.text() };
}

const sharedWitness = generateKeyPairSync("ed25519");
const sharedExtract = generateKeyPairSync("ed25519");

function writeKeys(dir: string): void {
  const keys = join(dir, "keys");
  mkdirSync(keys, { recursive: true });
  writeFileSync(join(keys, "witness.private.pem"), sharedWitness.privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(join(keys, "witness.public.pem"), sharedWitness.publicKey.export({ type: "spki", format: "pem" }));
  writeFileSync(join(keys, "witness-extract.private.pem"), sharedExtract.privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(join(keys, "witness-extract.public.pem"), sharedExtract.publicKey.export({ type: "spki", format: "pem" }));
}

describe("the witness and verax anchor stop before a repeated member name takes effect", () => {
  it("POST /checkpoint checks each file it will read, then does nothing", async (t) => {
    if (skipIfElevated(t)) return;
    const dir = tempDir();
    writeKeys(dir);
    writeFileSync(join(dir, "decisions.jsonl"), decisionLines());
    writeFileSync(join(dir, "checkpoints.jsonl"), checkpointLines());
    writeFileSync(join(dir, "witness-status.jsonl"), statusLines());
    const hash = pendingAnchors(dir, SERVICE).pending[0];
    assert.ok(hash, "checkpoint hash");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), anchorLines(hash!));
    const anchor = await listenServer();
    const witness = await startWitness(dir, anchor.url);
    const failures: string[] = [];
    const cases: { file: string; kind: Kind; error: string }[] = [];
    for (const kind of KINDS) {
      cases.push(
        { file: "decisions.jsonl", kind, error: "ledger-line-repeated-member:decisions.jsonl:1" },
        { file: "checkpoints.jsonl", kind, error: "checkpoint-line-repeated-member:checkpoints.jsonl:1" },
        { file: "witness-status.jsonl", kind, error: "witness-status-line-repeated-member:witness-status.jsonl:1" },
        { file: "checkpoint-anchors.jsonl", kind, error: "anchor-line-repeated-member:checkpoint-anchors.jsonl:1" },
      );
    }
    try {
      let baseline = snapshot(dir);
      for (const item of cases) {
        const path = join(dir, ...item.file.split("/"));
        const original = readFileSync(path);
        writeFileSync(path, poisonText(original.toString("utf8"), item.kind));
        anchor.reset();
        const before = snapshot(dir);
        const answer = await postCheckpoint(dir);
        await new Promise((resolve) => setTimeout(resolve, 80));
        const after = snapshot(dir);
        const drift = sameSnapshot(before, after, `${item.kind} ${item.file}`);
        const signs = signerCount(before, after, answer.body);
        const appends = appendCount(before, after);
        let error = "";
        try {
          error = (JSON.parse(answer.body) as { error?: string }).error ?? "";
        } catch {
          error = answer.body;
        }
        if (answer.status !== 409 || error !== item.error || signs !== 0 || anchor.hits() !== 0 || appends !== 0 || drift) {
          failures.push(
            `${item.kind} ${item.file}: status ${answer.status} error ${error} signs ${signs} fetch ${anchor.hits()} appends ${appends} ${drift ?? ""} body ${answer.body.slice(0, 180)}`,
          );
        }
        restore(dir, baseline);
      }
      mkdirSync(join(dir, "pieces", "a"), { recursive: true });
      mkdirSync(join(dir, "pieces", "b"), { recursive: true });
      writeFileSync(join(dir, "ledger-manifest.json"), manifestText());
      writeFileSync(join(dir, "pieces", "a", "decisions.jsonl"), decisionLines());
      writeFileSync(join(dir, "pieces", "b", "decisions.jsonl"), decisionLines());
      baseline = snapshot(dir);
      const pieceCases = [
        { file: "ledger-manifest.json", error: "ledger-manifest-repeated-member:ledger-manifest.json" },
        { file: "pieces/a/decisions.jsonl", error: "ledger-line-repeated-member:pieces/a/decisions.jsonl:1" },
        { file: "pieces/b/decisions.jsonl", error: "ledger-line-repeated-member:pieces/b/decisions.jsonl:1" },
      ];
      for (const kind of KINDS) {
        for (const item of pieceCases) {
          const path = join(dir, ...item.file.split("/"));
          const original = readFileSync(path);
          writeFileSync(path, poisonText(original.toString("utf8"), kind));
          anchor.reset();
          const before = snapshot(dir);
          const answer = await postCheckpoint(dir);
          await new Promise((resolve) => setTimeout(resolve, 80));
          const after = snapshot(dir);
          const drift = sameSnapshot(before, after, `${kind} ${item.file}`);
          const signs = signerCount(before, after, answer.body);
          const appends = appendCount(before, after);
          let error = "";
          try {
            error = (JSON.parse(answer.body) as { error?: string }).error ?? "";
          } catch {
            error = answer.body;
          }
          if (answer.status !== 409 || error !== item.error || signs !== 0 || anchor.hits() !== 0 || appends !== 0 || drift) {
            failures.push(
              `${kind} ${item.file}: status ${answer.status} error ${error} signs ${signs} fetch ${anchor.hits()} appends ${appends} ${drift ?? ""}`,
            );
          }
          restore(dir, baseline);
        }
      }
    } finally {
      await stopWitness(witness.child);
      await new Promise<void>((resolve, reject) => anchor.server.close((err) => (err ? reject(err) : resolve())));
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });

  it("the registration loop and verax anchor stop before the first request", async () => {
    const failures: string[] = [];
    for (const kind of KINDS) {
      for (const file of ["checkpoints.jsonl", "checkpoint-anchors.jsonl"] as const) {
        const dir = tempDir();
        writeFileSync(join(dir, "checkpoints.jsonl"), checkpointLines());
        const hash = pendingAnchors(dir, SERVICE).pending[0]!;
        writeFileSync(join(dir, "checkpoint-anchors.jsonl"), anchorLines(hash));
        const target = join(dir, file);
        writeFileSync(target, poisonText(readFileSync(target, "utf8"), kind));
        const before = snapshot(dir);
        let fetches = 0;
        const fetchImpl: typeof fetch = async () => {
          fetches += 1;
          return new Response("no", { status: 500 });
        };
        const expected =
          file === "checkpoints.jsonl"
            ? "checkpoint-line-repeated-member:checkpoints.jsonl:1"
            : "anchor-line-repeated-member:checkpoint-anchors.jsonl:1";
        const read = pendingAnchors(dir, SERVICE);
        await anchorPendingCheckpoints(
          dir,
          { serviceName: SERVICE, serviceKey: null, chainPem: null, token: null },
          fetchImpl,
        );
        const out: string[] = [];
        const code = await runAnchor([dir, "--service", SERVICE], (line) => out.push(line), fetchImpl, () => 1);
        const after = snapshot(dir);
        const drift = sameSnapshot(before, after, `${kind} ${file}`);
        const status = after.get("witness-status.jsonl");
        if (
          read.problems[0] !== expected ||
          read.pending.length !== 0 ||
          fetches !== 0 ||
          status !== undefined ||
          code !== 1 ||
          !out.join("\n").includes(expected) ||
          drift
        ) {
          failures.push(
            `${kind} ${file}: problems ${read.problems.join("|")} pending ${read.pending.length} fetch ${fetches} status ${status ? "yes" : "no"} code ${code} out ${out.join(" | ")} ${drift ?? ""}`,
          );
        }
      }
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });

  it("a /register answer with a repeated member is a failed registration and is not kept", async () => {
    const failures: string[] = [];
    for (const kind of KINDS) {
      const dir = tempDir();
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify({ claims: { epoch: 0 }, coseHex: "aa" })}\n`);
      const hash = pendingAnchors(dir, SERVICE).pending[0]!;
      const entry = anchorEntryHash(hash, "register");
      const answer = poisonText(
        `${JSON.stringify({ receipt_b64: "AA==", entry_hash: entry, leaf_index: 0, tree_size: 1 })}\n`,
        kind,
      ).trim();
      let fetches = 0;
      const fetchImpl: typeof fetch = async () => {
        fetches += 1;
        return new Response(answer, { status: 200, headers: { "content-type": "application/json" } });
      };
      const anchor = {
        serviceName: SERVICE,
        serviceKey: null,
        chainPem: null,
        token: null,
      };
      const checkpointsBefore = readFileSync(join(dir, "checkpoints.jsonl"));
      await anchorPendingCheckpoints(dir, anchor, fetchImpl);
      const statusPath = join(dir, "witness-status.jsonl");
      const status = existsSync(statusPath) ? readFileSync(statusPath, "utf8").trim().split("\n") : [];
      const row = JSON.parse(status[0] ?? "{}") as { result?: string; reason?: string };
      const anchors = existsSync(join(dir, "checkpoint-anchors.jsonl"));
      const checkpointsSame = readFileSync(join(dir, "checkpoints.jsonl")).equals(checkpointsBefore);
      const witnessFetches = fetches;
      const out: string[] = [];
      const other = tempDir();
      writeFileSync(join(other, "checkpoints.jsonl"), readFileSync(join(dir, "checkpoints.jsonl")));
      const code = await runAnchor([other, "--service", SERVICE], (line) => out.push(line), async () => {
        fetches += 1;
        return new Response(answer, { status: 200, headers: { "content-type": "application/json" } });
      });
      const kept = existsSync(join(other, "checkpoint-anchors.jsonl"));
      if (
        witnessFetches !== 1 ||
        fetches !== 2 ||
        anchors ||
        !checkpointsSame ||
        status.length !== 1 ||
        row.result !== "anchor-failed" ||
        row.reason !== "register-answer-repeated-member" ||
        code !== 1 ||
        !out.join("\n").includes("register-answer-repeated-member") ||
        kept
      ) {
        failures.push(
          `${kind}: witnessFetch ${witnessFetches} totalFetch ${fetches} anchors ${anchors} checkpoints ${checkpointsSame} status ${status.join(" | ")} code ${code} out ${out.join(" | ")} kept ${kept}`,
        );
      }
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });

  it("the same files without the line still sign and register", async (t) => {
    const anchorBody = (hash: string): string =>
      JSON.stringify({
        receipt_b64: "AA==",
        entry_hash: anchorEntryHash(hash, "register"),
        leaf_index: 0,
        tree_size: 1,
      });
    const registered: Buffer[] = [];
    for (const label of ["one", "two"]) {
      const dir = tempDir();
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify({ claims: { epoch: 0 }, coseHex: "aa" })}\n`);
      const hash = pendingAnchors(dir, SERVICE).pending[0]!;
      const code = await runAnchor(
        [dir, "--service", SERVICE],
        () => undefined,
        async () => new Response(anchorBody(hash), { status: 200, headers: { "content-type": "application/json" } }),
        () => 50,
      );
      assert.equal(code, 0, label);
      registered.push(readFileSync(join(dir, "checkpoint-anchors.jsonl")));
    }
    assert.ok(registered[0]!.equals(registered[1]!), "verax anchor bytes");

    if (skipIfElevated(t)) return;
    const signed: Buffer[] = [];
    for (const label of ["one", "two"]) {
      const dir = tempDir();
      writeKeys(dir);
      const witness = await startWitness(dir, SERVICE);
      try {
        const answer = await postCheckpoint(dir);
        assert.equal(answer.status, 200, `${label} ${answer.body}`);
        signed.push(readFileSync(join(dir, "checkpoints.jsonl")));
        const status = readFileSync(join(dir, "witness-status.jsonl"), "utf8");
        assert.match(status, /"result":"checkpoint"/, label);
      } finally {
        await stopWitness(witness.child);
      }
    }
    assert.ok(signed[0]!.equals(signed[1]!), "checkpoint bytes");
  });

  it("doctor names a checkpoint, an anchor and a status line, and stops at 20", () => {
    for (const kind of KINDS) {
      for (const file of ["checkpoints.jsonl", "checkpoint-anchors.jsonl", "witness-status.jsonl"]) {
        const dir = tempDir();
        writeFileSync(join(dir, file), poisonText(`{"ok":1}\n`, kind));
        const before = snapshot(dir);
        const text = doctorText(dir);
        const detail = ledgerDetail(text);
        assert.match(detail, new RegExp(`${file.replaceAll(".", "\\.")}:1`), `${kind} ${file} ${text}`);
        assert.equal(sameSnapshot(before, snapshot(dir), file), null);
      }
    }
    const named = tempDir();
    writeFileSync(named + "/checkpoints.jsonl", poisonText(`{"ok":1}\n`, "plain"));
    writeFileSync(named + "/checkpoint-anchors.jsonl", poisonText(`{"ok":1}\n`, "escaped"));
    writeFileSync(named + "/witness-status.jsonl", poisonText(`{"ok":1}\n`, "nested"));
    const together = ledgerDetail(doctorText(named));
    assert.match(together, /3 ledger line\(s\) left out/);
    assert.match(together, /checkpoint-anchors\.jsonl:1/);
    assert.match(together, /checkpoints\.jsonl:1/);
    assert.match(together, /witness-status\.jsonl:1/);

    const running = tempDir();
    writeFileSync(running + "/checkpoints.jsonl", poisonText(`{"ok":1}\n`, "plain"));
    writeFileSync(
      join(running, "witness.listen.json"),
      `${JSON.stringify({ pid: process.ppid, port: 1, token: "t", publicKeyPem: "pem", startedAt: 1, anchorService: "svc" })}\n`,
    );
    const whileRunning = ledgerDetail(doctorText(running));
    assert.match(whileRunning, /checkpoints\.jsonl:1/);

    const many = tempDir();
    const lines = Array.from({ length: 21 }, () => '{"ref":"a","ref":"b"}');
    writeFileSync(join(many, "checkpoints.jsonl"), `${lines.join("\n")}\n`);
    const detail = ledgerDetail(doctorText(many));
    assert.match(detail, /21 ledger line\(s\) left out/);
    assert.match(detail, /checkpoints\.jsonl:1/);
    assert.match(detail, /checkpoints\.jsonl:20/);
    assert.match(detail, /and 1 more/);
    assert.equal(detail.includes("checkpoints.jsonl:21"), false, detail);
  });
});
