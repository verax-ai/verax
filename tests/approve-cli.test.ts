import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { createProxy, FileLedger, loadApprovalsFromDir, loadPolicy, sha256Canonical, verifyLedger } from "@verax-ai/proxy";
import { resolveApproveRef, runApprove } from "../packages/body/src/approve-cli.ts";
import { defaultElevated } from "../packages/body/src/install.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { persistPolicySnapshot } from "../packages/body/src/policy-store.ts";
import { giveKeys } from "./ledger-keys.ts";

const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "body", "src", "cli.ts");
// An elevated test process (the Windows CI runner) runs this checkout's CLI elevated, and an
// elevated approve refuses code the user can change (R14-9). That refusal is what such a run checks.
const ELEVATED = defaultElevated();
function refusedAsElevated(code: number, stderr: string): boolean {
  if (!ELEVATED) return false;
  assert.equal(code, 78, stderr);
  assert.match(stderr, /the verax code at .+ can be changed by/);
  return true;
}

const POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
};

/**
 * A running body that keeps its keys outside the state directory holds the
 * ledger lock over one pending defer. The CLI, given no VERAX_KEYS_DIR, would
 * look for keys in `<state>/keys`.
 */
async function lockedByBodyWithOwnKeys(ref: string): Promise<{ dir: string; lock: FileLedger }> {
  const dir = mkdtempSync(join(tmpdir(), "verax-approve-ownkeys-"));
  const signers = loadOrCreateSigners(dir, mkdtempSync(join(tmpdir(), "verax-approve-bodykeys-")));
  const lock = new FileLedger(dir, { recordSigner: signers.recordSigner });
  const proxy = createProxy({
    policy: loadPolicy(POLICY),
    effectSigner: signers.effectSigner,
    ledger: lock,
    now: () => Date.now(),
    nonce: () => ref,
    inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
  });
  await proxy.call(
    {
      name: "memory.put",
      arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999, _ref: ref },
    },
    { brain: "brain-1", scopes: new Set(["verax:memory"]) },
  );
  return { dir, lock };
}

/** Every file under the key directory with its bytes; null when the directory is absent. */
function keyDirState(keysDir: string): Record<string, string> | null {
  if (!existsSync(keysDir)) return null;
  const out: Record<string, string> = {};
  for (const name of readdirSync(keysDir).sort()) out[name] = readFileSync(join(keysDir, name), "base64");
  return out;
}

/** The queued answer: exit 0, `approve-queued`, nothing on stderr, one queued command for the ref. */
async function assertQueuedOnly(dir: string, ref: string): Promise<void> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runApprove(
    ["approve", "--from-script", dir, ref],
    (s) => err.push(s),
    (s) => out.push(s),
    undefined,
    { elevated: () => false, env: {} },
  );
  assert.equal(err.join(""), "");
  assert.equal(code, 0);
  assert.equal(out.join(""), "approve-queued\n");
  const queued = readFileSync(join(dir, "approval-commands.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { ref: string; via?: string });
  assert.equal(queued.length, 1);
  assert.equal(queued[0]!.ref, ref);
  assert.equal(queued[0]!.via, "cli-script");
}

describe("verax approve CLI", () => {
  it("queues on a locked ledger without creating a key in an empty key directory", async () => {
    const { dir, lock } = await lockedByBodyWithOwnKeys("d-nokeys");
    try {
      const keysDir = join(dir, "keys");
      assert.equal(keyDirState(keysDir), null);
      await assertQueuedOnly(dir, "d-nokeys");
      assert.equal(keyDirState(keysDir), null, "the queued approval made the key directory or a key");
    } finally {
      lock.close();
    }
  });

  it("queues on a locked ledger whatever the key directory holds (empty, partial, broken, whole), and leaves it as it was", async () => {
    // An empty directory would be populated, a partial set would be keys-partial,
    // a broken set unreadable, and a whole set read; the queued path touches none.
    const sets: Record<string, Record<string, string>> = {
      empty: {},
      partial: { "record.public.pem": "-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n" },
      broken: {
        "record.private.pem": "not a key\n",
        "record.public.pem": "not a key\n",
        "effect.private.pem": "not a key\n",
        "effect.public.pem": "not a key\n",
      },
    };
    for (const [name, files] of Object.entries(sets)) {
      const ref = `d-${name}`;
      const { dir, lock } = await lockedByBodyWithOwnKeys(ref);
      try {
        const keysDir = join(dir, "keys");
        mkdirSync(keysDir, { mode: 0o700 });
        for (const [file, text] of Object.entries(files)) writeFileSync(join(keysDir, file), text, { mode: 0o600 });
        const before = keyDirState(keysDir);
        await assertQueuedOnly(dir, ref);
        assert.deepEqual(keyDirState(keysDir), before, `${name}: the key directory changed`);
      } finally {
        lock.close();
      }
    }
    // Whole valid key set in `<state>/keys`: queues with exit 0 and leaves every file untouched.
    const { dir, lock } = await lockedByBodyWithOwnKeys("d-whole");
    try {
      const keysDir = join(dir, "keys");
      giveKeys(dir);
      const before = keyDirState(keysDir);
      assert.ok(before && Object.keys(before).length >= 4);
      await assertQueuedOnly(dir, "d-whole");
      assert.deepEqual(keyDirState(keysDir), before, "whole: the key directory changed");
    } finally {
      lock.close();
    }
  });

  it("says that it failed when the command cannot be queued", async () => {
    const { dir, lock } = await lockedByBodyWithOwnKeys("d-shut");
    try {
      mkdirSync(join(dir, "approval-commands.jsonl"));
      const out: string[] = [];
      const err: string[] = [];
      const code = await runApprove(["approve", "--from-script", dir, "d-shut"], (s) => err.push(s), (s) => out.push(s), undefined, {
        elevated: () => false,
        env: {},
      });
      assert.deepEqual([code, out], [1, []]);
      assert.match(err.join(""), /^approve-failed:E[A-Z]+: .*\n$/);
    } finally {
      lock.close();
    }
  });

  it("writes a chained allow for a pending defer", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-approve-cli-"));
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "d-cli",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      {
        name: "memory.put",
        arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
      },
      { brain: "brain-1", scopes: new Set(["verax:memory"]) },
    );
    ledger.close();
    const child = spawn(process.execPath, ["--experimental-strip-types", cli, "approve", "--from-script", dir, "d-cli"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (buf: Buffer) => {
      stdout += String(buf);
    });
    child.stderr.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    const code = await new Promise<number>((resolve) => {
      child.on("close", (exit) => resolve(exit ?? 1));
    });
    if (refusedAsElevated(code, stderr)) return;
    assert.equal(code, 0, stderr);
    assert.match(stdout, /^approved:/);
    const again = new FileLedger(dir);
    const recs = await again.decisions();
    assert.equal(recs.length, 2);
    assert.equal(recs[0]!.claims.decision, "defer");
    assert.equal(recs[1]!.claims.decision, "allow");
    assert.equal(recs[1]!.claims.reasonCode, "approved-by-operator");
    again.close();
    // The signed inputs name the door: this approval came from `verax approve`.
    const allowRef = recs[1]!.claims.ref;
    const row = readFileSync(join(dir, "inputs.jsonl"), "utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as { ref: string; inputs: { approver?: { via?: string } } })
      .find((r) => r.ref === allowRef);
    assert.equal(row?.inputs.approver?.via, "cli-script");
  });

  it("accepts a raw _ref when exactly one pending row ends with it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-approve-raw-"));
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "d1",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      {
        name: "memory.put",
        arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999, _ref: "d1" },
      },
      { brain: "alice", scopes: new Set(["verax:memory"]), iss: "https://issuer-a.example" },
    );
    ledger.close();
    const child = spawn(process.execPath, ["--experimental-strip-types", cli, "approve", "--from-script", dir, "d1"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (buf: Buffer) => {
      stdout += String(buf);
    });
    child.stderr.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    const code = await new Promise<number>((resolve) => {
      child.on("close", (exit) => resolve(exit ?? 1));
    });
    if (refusedAsElevated(code, stderr)) return;
    assert.equal(code, 0, stderr);
    assert.match(stdout, /^approved:/);
  });

  it("refuses a raw _ref when two tenants share it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-approve-amb-"));
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "d1",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const args = { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999, _ref: "d1" };
    await proxy.call(
      { name: "memory.put", arguments: args },
      { brain: "alice", scopes: new Set(["verax:memory"]), iss: "https://issuer-a.example" },
    );
    await proxy.call(
      { name: "memory.put", arguments: args },
      { brain: "bob", scopes: new Set(["verax:memory"]), iss: "https://issuer-b.example" },
    );
    ledger.close();
    const child = spawn(process.execPath, ["--experimental-strip-types", cli, "approve", "--from-script", dir, "d1"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (buf: Buffer) => {
      stdout += String(buf);
    });
    child.stderr.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    const code = await new Promise<number>((resolve) => {
      child.on("close", (exit) => resolve(exit ?? 1));
    });
    if (refusedAsElevated(code, stderr)) return;
    assert.equal(code, 78, stdout);
    assert.match(stderr, /^ambiguous-ref\n/);
    assert.match(stderr, /:d1\n/);
    const lines = stderr.trim().split("\n");
    assert.equal(lines[0], "ambiguous-ref");
    assert.equal(lines.length, 3);
    assert.equal(stdout, "");
  });

  it("refuses pay-1 when an issuer row and an issuer-less row both match, and approves nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-approve-exact-suffix-"));
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "unused",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      { name: "memory.put", arguments: { id: "a1", body: "issuer-hold", _ref: "pay-1" } },
      { brain: "alice", scopes: new Set(["verax:memory"]), iss: "https://issuer-a.example" },
    );
    await proxy.call(
      { name: "memory.put", arguments: { id: "b1", body: "bare-hold", _ref: "pay-1" } },
      { brain: "bob", scopes: new Set(["verax:memory"]) },
    );
    ledger.close();
    const pending = loadApprovalsFromDir(dir).filter((row) => row.status === "pending");
    assert.equal(pending.length, 2);
    const resolved = resolveApproveRef(pending, "pay-1");
    assert.equal(resolved.ok, false);
    if (!resolved.ok) {
      assert.equal(resolved.reason, "ambiguous-ref");
      assert.deepEqual([...resolved.candidates].sort(), pending.map((row) => row.ref).sort());
    }
    const err: string[] = [];
    const out: string[] = [];
    const code = await runApprove(
      ["approve", "--from-script", dir, "pay-1"],
      (s) => err.push(s),
      (s) => out.push(s),
      undefined,
      { elevated: () => false },
    );
    assert.equal(code, 78, err.join(""));
    const lines = err.join("").trim().split("\n");
    assert.equal(lines[0], "ambiguous-ref");
    assert.deepEqual(lines.slice(1).sort(), pending.map((row) => row.ref).sort());
    assert.equal(out.join(""), "");
    const after = loadApprovalsFromDir(dir);
    assert.equal(after.some((row) => row.status === "approved"), false);
  });

  it("approves a held spend of 100 from an injected terminal and refuses a wrong amount", async () => {
    const spendPolicy = {
      version: 1,
      default: "deny",
      approvalTtlMs: 86_400_000,
      rules: [
        {
          id: "spend",
          tool: "spend",
          requires: ["verax:pay"],
          mode: "approve",
          text: "A payment is held for an operator.",
          spend: {
            maxAmountMinor: 5000,
            currency: "USD",
            payees: ["sample-merchant"],
            dailyMaxMinor: 10_000,
          },
        },
      ],
    };
    const hold = async (prefix: string) => {
      const dir = mkdtempSync(join(tmpdir(), prefix));
      // The body writes the policy snapshot a held spend is approved under; without it the approve refuses (R16-5).
      persistPolicySnapshot(dir, loadPolicy(spendPolicy).hash, spendPolicy);
      const signers = loadOrCreateSigners(dir);
      const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
      const proxy = createProxy({
        policy: loadPolicy(spendPolicy),
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.now(),
        nonce: () => "d-spend",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        {
          name: "spend",
          arguments: {
            amountMinor: 100,
            currency: "USD",
            payee: "sample-merchant",
            reference: "demo-1",
            _ref: "d-spend",
          },
        },
        { brain: "brain-1", scopes: new Set(["verax:pay"]) },
      );
      ledger.close();
      return dir;
    };

    const yesDir = await hold("verax-approve-tty-");
    const yesErr: string[] = [];
    const yesOut: string[] = [];
    const yesCode = await runApprove(
      ["approve", yesDir, "d-spend"],
      (s) => yesErr.push(s),
      (s) => yesOut.push(s),
      { isTTY: true, ask: async () => "100" },
      { elevated: () => false },
    );
    assert.equal(yesCode, 0, yesErr.join(""));
    assert.match(yesOut.join(""), /"tool": "spend"/);
    assert.match(yesOut.join(""), /"amount": "100"/);
    const yesLedger = new FileLedger(yesDir);
    const yesRecs = await yesLedger.decisions();
    yesLedger.close();
    const allow = yesRecs.find((rec) => rec.claims.decision === "allow");
    assert.ok(allow);
    const via = readFileSync(join(yesDir, "inputs.jsonl"), "utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as { ref: string; inputs: { approver?: { via?: string } } })
      .find((row) => row.ref === allow!.claims.ref);
    assert.equal(via?.inputs.approver?.via, "cli");

    const noDir = await hold("verax-approve-tty-miss-");
    const noErr: string[] = [];
    const noCode = await runApprove(
      ["approve", noDir, "d-spend"],
      (s) => noErr.push(s),
      () => undefined,
      { isTTY: true, ask: async () => "5" },
      { elevated: () => false },
    );
    assert.equal(noCode, 1);
    assert.match(noErr.join(""), /approve-amount-mismatch/);
    const still = loadApprovalsFromDir(noDir).filter((row) => row.subject === "spend");
    assert.equal(still.length, 1, JSON.stringify(still));
    assert.equal(still[0]!.status, "pending");
    const noLedger = new FileLedger(noDir);
    const noRecs = await noLedger.decisions();
    noLedger.close();
    assert.equal(
      noRecs.some((rec) => rec.claims.decision === "allow"),
      false,
    );
  });

  describe("with the body stopped", () => {
    const spendPolicy = {
      version: 1,
      default: "deny",
      approvalTtlMs: 86_400_000,
      rules: [
        {
          id: "spend",
          tool: "spend",
          requires: ["verax:pay"],
          mode: "approve",
          text: "A payment is held for an operator.",
          spend: { maxAmountMinor: 5000, currency: "USD", payees: ["sample-merchant"], dailyMaxMinor: 10_000 },
        },
        { id: "note", tool: "memory.put", requires: ["verax:memory"], text: "A note is kept." },
      ],
    };
    /** A held spend, written the way the body writes it, with its keys in `keysDir` or in the state directory. */
    const holdSpend = async (keysDir?: string) => {
      const dir = mkdtempSync(join(tmpdir(), "verax-approve-stopped-"));
      persistPolicySnapshot(dir, loadPolicy(spendPolicy).hash, spendPolicy);
      const signers = loadOrCreateSigners(dir, keysDir);
      const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
      const proxy = createProxy({
        policy: loadPolicy(spendPolicy),
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.now(),
        nonce: () => "d-spend",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        {
          name: "spend",
          arguments: { amountMinor: 100, currency: "USD", payee: "sample-merchant", reference: "demo-1", _ref: "d-spend" },
        },
        { brain: "brain-1", scopes: new Set(["verax:pay"]) },
      );
      await ledger.close();
      return { dir, signers };
    };
    const approve = async (dir: string, env: NodeJS.ProcessEnv = {}, flags: string[] = []) => {
      const err: string[] = [];
      const code = await runApprove(
        ["approve", ...flags, dir, "d-spend"],
        (s) => err.push(s),
        () => undefined,
        { isTTY: true, ask: async () => "100" },
        { elevated: () => false, env },
      );
      return { code, err: err.join("") };
    };
    /** One effect row, bound to the allow by its signature: an effect row that is missing is only a deferred one. */
    const verifiesWithOneEffect = async (dir: string, signers: ReturnType<typeof loadOrCreateSigners>) => {
      const result = await verifyLedger(dir, {
        publicKeyPem: signers.recordSigner.publicKeyPem,
        effectPublicKeyPem: signers.effectSigner.publicKeyPem,
      });
      assert.deepEqual(result.problems, []);
      assert.equal(result.ok, true);
      assert.deepEqual(
        [result.effects, result.effectsBound, result.effectsOrphaned, result.effectsDeferred],
        [1, 1, 0, []],
      );
      const allow = readFileSync(join(dir, "decisions.jsonl"), "utf8")
        .split("\n")
        .filter((line) => line !== "")
        .map((line) => (JSON.parse(line) as { claims: { decision: string; ref: string } }).claims)
        .find((claims) => claims.decision === "allow");
      const effect = JSON.parse(readFileSync(join(dir, "effects.jsonl"), "utf8").trim()) as { row: { ref: string } };
      assert.equal(effect.row.ref, allow?.ref);
    };
    const allows = (dir: string) =>
      readFileSync(join(dir, "decisions.jsonl"), "utf8")
        .split("\n")
        .filter((line) => line !== "" && (JSON.parse(line) as { claims: { decision: string } }).claims.decision === "allow").length;

    it("an approved spend leaves a ledger that verifies", async () => {
      const { dir, signers } = await holdSpend();
      assert.deepEqual(await approve(dir), { code: 0, err: "" });
      await verifiesWithOneEffect(dir, signers);
    });

    it("approves a hold whose index line predates the inputs hash", async () => {
      const { dir, signers } = await holdSpend();
      const path = join(dir, "index.jsonl");
      const older = JSON.parse(readFileSync(path, "utf8").trim()) as { inputsHash?: string };
      assert.equal(typeof older.inputsHash, "string");
      delete older.inputsHash;
      writeFileSync(path, `${JSON.stringify(older)}\n`);
      assert.deepEqual(await approve(dir), { code: 0, err: "" });
      await verifiesWithOneEffect(dir, signers);
    });

    it("approves a hold that stands in a closed piece of the ledger", async () => {
      const { dir, signers } = await holdSpend();
      const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner, pieceMaxRows: 1 });
      const refusing = createProxy({
        policy: loadPolicy(spendPolicy),
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.now(),
        nonce: () => "d-other",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await refusing.call({ name: "nothing", arguments: {} }, { brain: "brain-1", scopes: new Set() });
      await ledger.close();
      const manifest = readdirSync(dir).filter((name) => name.includes("decisions"));
      assert.ok(manifest.length > 1 || existsSync(join(dir, "pieces")), manifest.join());
      assert.deepEqual(await approve(dir), { code: 0, err: "" });
      const result = await verifyLedger(dir, {
        publicKeyPem: signers.recordSigner.publicKeyPem,
        effectPublicKeyPem: signers.effectSigner.publicKeyPem,
      });
      assert.deepEqual([result.problems, result.effects, result.effectsBound], [[], 1, 1]);
    });

    it("keys in a directory of their own: used when it is named, refused and not made anew when it is not", async () => {
      const keysDir = join(mkdtempSync(join(tmpdir(), "verax-approve-keys-")), "k");
      const { dir, signers } = await holdSpend(keysDir);
      const blind = await approve(dir);
      assert.equal(blind.code, 1);
      assert.match(blind.err, /VERAX_KEYS_DIR/);
      assert.equal(existsSync(join(dir, "keys")), false);
      assert.equal(allows(dir), 0);
      assert.deepEqual(await approve(dir, { VERAX_KEYS_DIR: keysDir }), { code: 0, err: "" });
      await verifiesWithOneEffect(dir, signers);
    });

    it("refuses with a record key that did not sign the hold", async () => {
      const { dir } = await holdSpend();
      rmSync(join(dir, "keys"), { recursive: true });
      giveKeys(dir);
      const other = await approve(dir);
      assert.equal(other.code, 1);
      assert.match(other.err, /approve-record-key-mismatch/);
      assert.equal(allows(dir), 0);
    });

    /** The held call with another amount, as an edit of the unsigned approvals row would leave it. */
    const raisedRow = (dir: string) => {
      const row = loadApprovalsFromDir(dir).find((r) => r.ref === "d-spend")!;
      const args = { ...row.args, amountMinor: 4000 };
      return { ...row, args, requestHash: sha256Canonical({ name: row.subject, arguments: args }) };
    };
    const lastLine = (dir: string, file: string) => {
      const lines = readFileSync(join(dir, file), "utf8").trim().split("\n");
      return JSON.parse(lines.at(-1)!) as Record<string, unknown> & { claims: Record<string, unknown> };
    };

    it("refuses a second line of the ref that the record key did not sign", async () => {
      const { dir } = await holdSpend();
      const row = raisedRow(dir);
      const forged = lastLine(dir, "decisions.jsonl");
      forged.claims.requestHash = row.requestHash;
      appendFileSync(join(dir, "decisions.jsonl"), `${JSON.stringify(forged)}\n`);
      const index = lastLine(dir, "index.jsonl");
      appendFileSync(join(dir, "index.jsonl"), `${JSON.stringify({ ...index, requestHash: row.requestHash })}\n`);
      appendFileSync(join(dir, "approvals.jsonl"), `${JSON.stringify(row)}\n`);
      const out = await approve(dir, {}, ["--from-script"]);
      assert.equal(out.code, 1, out.err);
      assert.match(out.err, /approve-record-key-mismatch/);
      assert.equal(allows(dir), 0);
    });

    it("refuses when the index row does not say what the signed hold says", async () => {
      const { dir } = await holdSpend();
      const index = lastLine(dir, "index.jsonl");
      appendFileSync(join(dir, "index.jsonl"), `${JSON.stringify({ ...index, policyHash: "ab".repeat(32) })}\n`);
      const out = await approve(dir, {}, ["--from-script"]);
      assert.equal(out.code, 1, out.err);
      assert.match(out.err, /approve-index-mismatch/);
      assert.equal(allows(dir), 0);
    });

    it("holds a spend to the daily cap of its own rule, whatever rule the unsigned row names", async () => {
      const { dir } = await holdSpend();
      const row = loadApprovalsFromDir(dir).find((r) => r.ref === "d-spend")!;
      // One on this UTC day and one on the next: midnight may fall between here and the approval.
      const now = Date.now();
      for (const [ref, approvedAtMs] of [["d-today", now], ["d-next", now + 86_400_000]] as const) {
        const spent = { ...row, ref, status: "approved", approvedAtMs, args: { ...row.args, amountMinor: 9_950 } };
        appendFileSync(join(dir, "approvals.jsonl"), `${JSON.stringify(spent)}\n`);
      }
      assert.deepEqual(await approve(dir, {}, ["--from-script"]), { code: 1, err: "approve-budget-exceeded\n" });
      appendFileSync(join(dir, "approvals.jsonl"), `${JSON.stringify({ ...row, ruleId: "note" })}\n`);
      assert.deepEqual(await approve(dir, {}, ["--from-script"]), { code: 1, err: "approve-rule-missing\n" });
      assert.equal(allows(dir), 0);
    });

    it("refuses when the record key files are of two different keys", async () => {
      const { dir } = await holdSpend();
      writeFileSync(join(dir, "keys", "record.public.pem"), generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }));
      const mixed = await approve(dir);
      assert.equal(mixed.code, 1);
      assert.match(mixed.err, /record-public-key-mismatch/);
      assert.equal(allows(dir), 0);
    });
  });

  it("checks the amount before queueing while the ledger stays locked", async () => {
    const spendPolicy = {
      version: 1,
      default: "deny",
      approvalTtlMs: 86_400_000,
      rules: [
        {
          id: "spend",
          tool: "spend",
          requires: ["verax:pay"],
          mode: "approve",
          text: "A payment is held for an operator.",
          spend: {
            maxAmountMinor: 5000,
            currency: "USD",
            payees: ["sample-merchant"],
            dailyMaxMinor: 10_000,
          },
        },
      ],
    };
    const dir = mkdtempSync(join(tmpdir(), "verax-approve-locked-"));
    const signers = loadOrCreateSigners(dir);
    const lock = new FileLedger(dir, { recordSigner: signers.recordSigner });
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: signers.effectSigner,
      ledger: lock,
      now: () => Date.now(),
      nonce: () => "d-locked",
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      {
        name: "spend",
        arguments: {
          amountMinor: 100,
          currency: "USD",
          payee: "sample-merchant",
          reference: "demo-1",
          _ref: "d-locked",
        },
      },
      { brain: "brain-1", scopes: new Set(["verax:pay"]) },
    );
    const queue = join(dir, "approval-commands.jsonl");
    const missErr: string[] = [];
    const missCode = await runApprove(
      ["approve", dir, "d-locked"],
      (s) => missErr.push(s),
      () => undefined,
      { isTTY: true, ask: async () => "999" },
      { elevated: () => false },
    );
    assert.equal(missCode, 1);
    assert.match(missErr.join(""), /approve-amount-mismatch/);
    assert.equal(existsSync(queue), false);

    const hitOut: string[] = [];
    const hitErr: string[] = [];
    const hitCode = await runApprove(
      ["approve", dir, "d-locked"],
      (s) => hitErr.push(s),
      (s) => hitOut.push(s),
      { isTTY: true, ask: async () => "100" },
      { elevated: () => false },
    );
    assert.equal(hitCode, 0, hitErr.join(""));
    assert.match(hitOut.join(""), /approve-queued/);
    const queued = readFileSync(queue, "utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as { ref: string; via?: string });
    assert.equal(queued.length, 1);
    assert.equal(queued[0]!.ref, "d-locked");
    assert.equal(queued[0]!.via, "cli");
    lock.close();
  });
});
