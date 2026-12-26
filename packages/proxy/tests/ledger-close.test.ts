import { strict as assert } from "node:assert";
import { existsSync, mkdtempSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvalsLogFor, approvePending, type ApprovalRow } from "../src/approvals.ts";
import { inputsLogFor } from "../src/inputs.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { tenantKey } from "../src/tenant.ts";
import { admitLedgerWrites } from "../src/write-admit.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, TEST_RECORD_INPUTS, queuedNonce, tickingNow } from "./helpers.ts";

function effect(ref: string) {
  return { ref, effectHash: "ab", effectClass: "probe", timestampMs: 1 };
}

function effectsText(dir: string): string {
  const path = join(dir, "effects.jsonl");
  return existsSync(path) ? readFileSync(path, "utf8") : "";
}

function lockPath(dir: string): string {
  return join(dir, "ledger.lock");
}

function lockToken(dir: string): string | undefined {
  const raw = JSON.parse(readFileSync(lockPath(dir), "utf8")) as { token?: string };
  return raw.token;
}

type Gate = {
  entered: () => void;
  release: () => void;
  opened: Promise<void>;
  block: Promise<void>;
};

function gate(): Gate {
  let entered!: () => void;
  let release!: () => void;
  let openedOnce = false;
  const opened = new Promise<void>((resolve) => {
    entered = () => {
      if (openedOnce) return;
      openedOnce = true;
      resolve();
    };
  });
  let released = false;
  const block = new Promise<void>((resolve) => {
    release = () => {
      if (released) return;
      released = true;
      resolve();
    };
  });
  return { entered, release, opened, block };
}

const SPEND_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "spend-true",
      tool: "spend",
      requires: ["verax:pay"],
      mode: "approve",
      text: "Spends need operator approval.",
      spend: { maxAmountMinor: 200_000, currency: "TRY", payees: ["true-ads"] },
    },
  ],
} as const;

describe("FileLedger close waits for accepted writes", () => {
  it("keeps the lock until a write held at close is on disk", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-held-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    let lockWhenWriteProceeded = false;
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      lockWhenWriteProceeded = existsSync(lockPath(dir));
      return null;
    };
    const writing = ledger.appendEffect(effect("held"));
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while the held write had not landed");
      assert.equal(effectsText(dir).includes("held"), false);
      held.release();
      await writing;
      await closing;
      assert.equal(lockWhenWriteProceeded, true, "lock was already gone when the held write proceeded");
      assert.equal(effectsText(dir).includes("held"), true);
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("a second FileLedger cannot take the directory until the first close has drained", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-second-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("held"));
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.throws(() => new FileLedger(dir), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /^ledger-locked:/);
        return true;
      });
      held.release();
      await writing;
      await closing;
      const again = new FileLedger(dir);
      again.close();
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("two close calls both resolve after the same drain and the lock is removed once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-twice-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("held"));
    let settled = 0;
    try {
      await held.opened;
      const first = Promise.resolve(ledger.close()).then(() => {
        settled += 1;
      });
      const second = Promise.resolve(ledger.close()).then(() => {
        settled += 1;
      });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(settled, 0, "a close call resolved while the write was still held");
      assert.equal(existsSync(lockPath(dir)), true);
      held.release();
      await writing;
      await first;
      await second;
      assert.equal(settled, 2);
      assert.equal(existsSync(lockPath(dir)), false);
      ledger.close();
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("a second write already queued is on disk before the lock disappears", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-queued-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    const sawLock: boolean[] = [];
    let calls = 0;
    ledger.remoteWitness = async () => {
      calls += 1;
      if (calls === 1) {
        held.entered();
        await held.block;
      }
      sawLock.push(existsSync(lockPath(dir)));
      return null;
    };
    const first = ledger.appendEffect(effect("first"));
    const second = ledger.appendEffect(effect("second"));
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(effectsText(dir).includes("second"), false);
      held.release();
      await first;
      await second;
      await closing;
      assert.deepEqual(sawLock, [true, true]);
      assert.equal(effectsText(dir).includes("first"), true);
      assert.equal(effectsText(dir).includes("second"), true);
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      held.release();
      await first.catch(() => undefined);
      await second.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("a write that starts after close has started is refused by name and is not queued", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-refuse-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("held"));
    let built = false;
    let exclusiveRan = false;
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      const late = ledger.appendEffect(effect("late"));
      const refused = await Promise.race([
        late.then(
          () => "queued",
          (err: unknown) => (err instanceof Error ? err.message : "unknown"),
        ),
        new Promise<string>((resolve) => setTimeout(() => resolve("still-queued"), 500)),
      ]);
      assert.equal(refused, "ledger-closed");
      const profile = ledger.signingProfile();
      const inputsHash = profile.digest(TEST_RECORD_INPUTS);
      await assert.rejects(
        ledger.appendDecisionChained(profile, { ref: "late-dec", inputs: TEST_RECORD_INPUTS, inputsHash }, () => {
          built = true;
          throw new Error("built");
        }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, "ledger-closed");
          return true;
        },
      );
      await assert.rejects(
        ledger.exclusive(async () => {
          exclusiveRan = true;
          return "ran";
        }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, "ledger-closed");
          return true;
        },
      );
      assert.equal(built, false);
      assert.equal(exclusiveRan, false);
      held.release();
      await writing;
      await closing;
      assert.equal(effectsText(dir).includes("late"), false);
      assert.equal(effectsText(dir).includes("held"), true);
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("exclusive work held at close lands before the lock is removed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-exclusive-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    let lockWhenWriteProceeded = false;
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      lockWhenWriteProceeded = existsSync(lockPath(dir));
      return null;
    };
    const writing = ledger.exclusive(async (writer) => {
      await writer.appendEffect(effect("exclusive"), "self");
      return "done";
    });
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while exclusive work was held");
      held.release();
      assert.equal(await writing, "done");
      await closing;
      assert.equal(lockWhenWriteProceeded, true);
      assert.equal(effectsText(dir).includes("exclusive"), true);
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("a lock taken by someone else during the drain is kept and the old owner writes nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-stolen-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("stolen"));
    let next: FileLedger | undefined;
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      if (existsSync(lockPath(dir))) unlinkSync(lockPath(dir));
      next = new FileLedger(dir);
      const token = lockToken(dir);
      held.release();
      await assert.rejects(writing, (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "ledger-lost-lock");
        return true;
      });
      await closing;
      assert.equal(effectsText(dir).includes("stolen"), false, "old owner wrote after losing the lock");
      assert.equal(lockToken(dir), token, "old owner removed or replaced the new lock");
      assert.equal(next.lockStatus(), "held");
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
      next?.close();
    }
  });

  it("an approval already accepted is on disk before close drops the lock", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-approval-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const payer = { brain: "brain-1", scopes: new Set(["verax:pay"]), iss: "https://issuer-a.example" };
    const proxy = createProxy({
      policy: loadPolicy(SPEND_POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: queuedNonce(["defer-1"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1", _ref: "d1" } },
      payer,
    );
    const ref = `${tenantKey(payer)}:d1`;
    const defer = (await ledger.decisions()).find((row) => row.claims.ref === ref);
    assert.ok(defer);
    const held = gate();
    const approval = approvePending({
      ledger,
      now,
      nonce: queuedNonce(["allow-1"]),
      ref,
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
      modelIdentity: async () => {
        held.entered();
        await held.block;
        return null;
      },
    });
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while the approval had not written");
      await assert.rejects(ledger.appendEffect(effect("late")), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "ledger-closed");
        return true;
      });
      held.release();
      const outcome = await approval;
      await closing;
      assert.equal(outcome.ok, true);
      const text = readFileSync(join(dir, "decisions.jsonl"), "utf8");
      assert.match(text, /approved-by-operator/);
      assert.equal(existsSync(lockPath(dir)), false);
      assert.equal(effectsText(dir).includes("late"), false);
    } finally {
      held.release();
      await approval.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("an approval append after close is refused and does not create the file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-approval-after-"));
    const ledger = new FileLedger(dir);
    const log = approvalsLogFor(ledger);
    const row = approvalRow("after-close");
    try {
      await ledger.close();
      await assert.rejects(log.append(row), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "ledger-closed");
        return true;
      });
      assert.equal(existsSync(join(dir, "approvals.jsonl")), false);
    } finally {
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("an approval append already inside its write keeps the lock until the row is on disk", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-approval-held-"));
    const ledger = new FileLedger(dir);
    const log = approvalsLogFor(ledger);
    const held = gate();
    let lockAtWrite = false;
    const orig = ledgerFs.open;
    ledgerFs.open = (async (...args: Parameters<typeof orig>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("approvals.jsonl")) {
        held.entered();
        await held.block;
        lockAtWrite = existsSync(lockPath(dir));
      }
      return orig(...args);
    }) as typeof orig;
    const writing = log.append(approvalRow("held-approval"));
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while the approval write was held");
      held.release();
      await writing;
      await closing;
      assert.equal(lockAtWrite, true, "approval write proceeded after the lock was gone");
      const text = readFileSync(join(dir, "approvals.jsonl"), "utf8");
      assert.equal(text.includes("held-approval"), true);
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      ledgerFs.open = orig;
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("an inputs append after the lock changes hands does not change the file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-inputs-lost-"));
    const ledger = new FileLedger(dir);
    const inputs = inputsLogFor(ledger);
    const inputsPath = join(dir, "inputs.jsonl");
    unlinkSync(lockPath(dir));
    const next = new FileLedger(dir);
    const token = lockToken(dir);
    const before = existsSync(inputsPath) ? readFileSync(inputsPath, "utf8") : "";
    try {
      await assert.rejects(
        inputs.append("lost-in", { principal: { brain: "brain-1", scopes: [] }, inputs: [] }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.equal(err.message, "ledger-lost-lock");
          return true;
        },
      );
      const after = existsSync(inputsPath) ? readFileSync(inputsPath, "utf8") : "";
      assert.equal(after, before, "inputs file changed after the lock changed hands");
      ledger.close();
      assert.equal(lockToken(dir), token, "old owner removed the new lock");
    } finally {
      await Promise.resolve(ledger.close()).catch(() => undefined);
      next.close();
    }
  });

  it("an inputs log created during the drain is refused or finished before the lock goes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-inputs-late-"));
    const ledger = new FileLedger(dir);
    const held = gate();
    const inputsHeld = gate();
    ledger.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("held"));
    const inputsPath = join(dir, "inputs.jsonl");
    let lockAtInputsWrite: boolean | null = null;
    const orig = ledgerFs.open;
    ledgerFs.open = (async (...args: Parameters<typeof orig>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("inputs.jsonl")) {
        inputsHeld.entered();
        await inputsHeld.block;
        lockAtInputsWrite = existsSync(lockPath(dir));
      }
      return orig(...args);
    }) as typeof orig;
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      const appended = inputsLogFor(ledger)
        .append("late-in", { principal: { brain: "brain-1", scopes: [] }, inputs: [] })
        .then(
          () => "written" as const,
          (err: unknown) => (err instanceof Error ? err.message : "unknown"),
        );
      const raced = await Promise.race([appended, inputsHeld.opened.then(() => "opened" as const)]);
      if (raced === "ledger-closed") {
        const text = existsSync(inputsPath) ? readFileSync(inputsPath, "utf8") : "";
        assert.equal(text.includes("late-in"), false, "a refused inputs write still landed");
        assert.equal(lockAtInputsWrite, null, "a refused inputs write still opened the file");
        held.release();
        await writing;
        await closing;
      } else if (raced === "opened") {
        held.release();
        await writing;
        const winner = await Promise.race([
          closing.then(() => "closed" as const),
          new Promise<"waiting">((resolve) => setTimeout(() => resolve("waiting"), 300)),
        ]);
        assert.equal(winner, "waiting", "close finished while the inputs write was still held");
        assert.equal(existsSync(lockPath(dir)), true, "lock removed while the inputs write was still held");
        inputsHeld.release();
        assert.equal(await appended, "written");
        assert.equal(lockAtInputsWrite, true, "inputs write proceeded after the lock was gone");
        await closing;
      } else {
        assert.equal(raced, "ledger-closed", `inputs write ended as ${raced} without showing the lock`);
      }
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      ledgerFs.open = orig;
      inputsHeld.release();
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("an inputs log first created during the drain is awaited before the lock goes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-inputs-awaited-"));
    const ledger = new FileLedger(dir);
    const effectHeld = gate();
    const inputsHeld = gate();
    ledger.remoteWitness = async () => {
      effectHeld.entered();
      await effectHeld.block;
      return null;
    };
    const writing = ledger.appendEffect(effect("held-for-late-inputs"));
    const inputsPath = join(dir, "inputs.jsonl");
    let lockAtInputsWrite = false;
    const orig = ledgerFs.open;
    ledgerFs.open = (async (...args: Parameters<typeof orig>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("inputs.jsonl")) {
        inputsHeld.entered();
        await inputsHeld.block;
        lockAtInputsWrite = existsSync(lockPath(dir));
      }
      return orig(...args);
    }) as typeof orig;
    let appended: Promise<unknown> = Promise.resolve();
    try {
      await effectHeld.opened;
      const closing = Promise.resolve(ledger.close());
      // The first drain saw no inputs log. The effect still holds the decision
      // queue, so the second drain has not run. The log is born now, inside an
      // admission, and its write is the one that drain has to wait for.
      await new Promise((resolve) => setImmediate(resolve));
      appended = admitLedgerWrites(ledger, () =>
        inputsLogFor(ledger).append("late-born", {
          principal: { brain: "brain-1", scopes: [] },
          inputs: [],
        }),
      );
      await inputsHeld.opened;
      effectHeld.release();
      await writing;
      const winner = await Promise.race([
        closing.then(() => "closed" as const),
        new Promise<"waiting">((resolve) => setTimeout(() => resolve("waiting"), 300)),
      ]);
      assert.equal(winner, "waiting", "close finished while the late inputs write was still held");
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while the late inputs write was still held");
      inputsHeld.release();
      await appended;
      await closing;
      const text = existsSync(inputsPath) ? readFileSync(inputsPath, "utf8") : "";
      assert.equal(text.includes("late-born"), true, "the awaited inputs write did not land");
      assert.equal(lockAtInputsWrite, true, "inputs write proceeded after the lock was gone");
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      ledgerFs.open = orig;
      inputsHeld.release();
      effectHeld.release();
      await writing.catch(() => undefined);
      await appended.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("an approval append after the lock changes hands does not change the file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-approval-lost-"));
    const ledger = new FileLedger(dir);
    const log = approvalsLogFor(ledger);
    const approvalsPath = join(dir, "approvals.jsonl");
    unlinkSync(lockPath(dir));
    const next = new FileLedger(dir);
    const token = lockToken(dir);
    const before = existsSync(approvalsPath) ? readFileSync(approvalsPath, "utf8") : "";
    try {
      await assert.rejects(log.append(approvalRow("lost-approval")), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "ledger-lost-lock");
        return true;
      });
      const after = existsSync(approvalsPath) ? readFileSync(approvalsPath, "utf8") : "";
      assert.equal(after, before, "approvals file changed after the lock changed hands");
      ledger.close();
      assert.equal(lockToken(dir), token, "old owner removed the new lock");
    } finally {
      await Promise.resolve(ledger.close()).catch(() => undefined);
      next.close();
    }
  });

  it("an index write after the lock changes hands does not record the ref", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-index-lost-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const proxy = createProxy({
      policy: loadPolicy(SPEND_POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: queuedNonce(["idx-lost-nonce", "idx-next-nonce"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const principal = { brain: "brain-1", scopes: new Set<string>(), iss: "https://issuer-a.example" };
    let stolen = false;
    const orig = ledgerFs.writeFileAtomic;
    ledgerFs.writeFileAtomic = (file, text) => {
      orig(file, text);
      if (file.endsWith("heartbeat.json") && !stolen) {
        stolen = true;
        writeFileSync(
          lockPath(dir),
          `${JSON.stringify({ pid: process.pid, startedAt: 1, token: "other-owner" })}\n`,
          "utf8",
        );
      }
    };
    try {
      // The record was safe before the lock went, so its call is answered. The next one is not.
      const said = await proxy.call({ name: "lookup", arguments: { _ref: "idx-lost" } }, principal);
      assert.match(JSON.stringify(said), /denied:/);
      let idxErr = "";
      try {
        await proxy.call({ name: "lookup", arguments: { _ref: "idx-next" } }, principal);
      } catch (err) {
        idxErr = err instanceof Error ? err.message : "unknown";
      }
      const indexPath = join(dir, "index.jsonl");
      const index = existsSync(indexPath) ? readFileSync(indexPath, "utf8") : "";
      assert.equal(stolen, true, "heartbeat seam was not reached, so the lock was not taken");
      assert.equal(idxErr, "ledger-lost-lock");
      assert.equal(index.includes("idx-lost"), false, "index recorded a ref after the lock changed hands");
      assert.equal(lockToken(dir), "other-owner");
      await ledger.close();
      assert.equal(lockToken(dir), "other-owner", "old owner removed the lock it no longer held");
    } finally {
      ledgerFs.writeFileAtomic = orig;
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });

  it("admission from one ledger does not let a write into another ledger that is closing", async () => {
    const dirA = mkdtempSync(join(tmpdir(), "verax-close-admit-a-"));
    const dirB = mkdtempSync(join(tmpdir(), "verax-close-admit-b-"));
    const a = new FileLedger(dirA);
    const b = new FileLedger(dirB);
    const held = gate();
    b.remoteWitness = async () => {
      held.entered();
      await held.block;
      return null;
    };
    const writing = b.appendEffect(effect("held-b"));
    try {
      await held.opened;
      const closing = Promise.resolve(b.close());
      const late = admitLedgerWrites(a, () => b.appendEffect(effect("cross")));
      const raced = await Promise.race([
        late.then(
          () => "accepted",
          (err: unknown) => (err instanceof Error ? err.message : "unknown"),
        ),
        new Promise<string>((resolve) => setTimeout(() => resolve("still-queued"), 300)),
      ]);
      assert.equal(raced, "ledger-closed");
      held.release();
      await writing;
      await closing;
      await late.catch(() => undefined);
      assert.equal(effectsText(dirB).includes("cross"), false, "ledger B took a write admitted for ledger A");
    } finally {
      held.release();
      await writing.catch(() => undefined);
      await Promise.resolve(a.close()).catch(() => undefined);
      await Promise.resolve(b.close()).catch(() => undefined);
    }
  });

  it("an exclusive sync accepted before close still writes its inputs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-close-exclusive-inputs-"));
    writeFileSync(join(dir, "halted"), "");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let n = 0;
    const proxy = createProxy({
      policy: loadPolicy(SPEND_POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: () => `c-${++n}`,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = gate();
    const orig = ledgerFs.readFile;
    ledgerFs.readFile = (async (...args: Parameters<typeof orig>) => {
      const path = args[0];
      if (typeof path === "string" && path.endsWith("decisions.jsonl")) {
        held.entered();
        await held.block;
      }
      return orig(...args);
    }) as typeof orig;
    const syncing = proxy.syncControlRecords();
    try {
      await held.opened;
      const closing = Promise.resolve(ledger.close());
      assert.equal(existsSync(lockPath(dir)), true, "lock removed while the accepted sync was held");
      held.release();
      await syncing;
      await closing;
      const inputsPath = join(dir, "inputs.jsonl");
      const inputs = existsSync(inputsPath) ? readFileSync(inputsPath, "utf8") : "";
      assert.match(inputs, /"action":"halt"/);
      const decisions = readFileSync(join(dir, "decisions.jsonl"), "utf8");
      assert.match(decisions, /operator-halt/);
      assert.equal(existsSync(lockPath(dir)), false);
    } finally {
      ledgerFs.readFile = orig;
      held.release();
      await syncing.catch(() => undefined);
      await Promise.resolve(ledger.close()).catch(() => undefined);
    }
  });
});

function approvalRow(ref: string): ApprovalRow {
  return {
    ref,
    requestHash: "ab",
    subject: "lookup",
    args: {},
    ruleId: null,
    ruleText: null,
    inputsSummary: { count: 0, ids: [] },
    expiresAtMs: 1,
    status: "pending",
    brain: "brain-1",
  };
}
