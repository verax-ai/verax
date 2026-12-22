/**
 * Put-back and unreadable names stay unique in one millisecond, a rename
 * does not replace a file that is already there, and a throw after the
 * claim still lets the next drain of this process take the file.
 */
import { strict as assert } from "node:assert";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import * as approvals from "../packages/proxy/src/approvals.ts";
import { approvalFs, drainApprovalCommands, type ApprovalCommand } from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";

type DrainNames = {
  now: () => number;
  randomHex: () => string;
};

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-drain-names-${label}-`));
}

function unusedPid(): number {
  for (let pid = 900_000; pid < 950_000; pid += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return pid;
    }
  }
  throw new Error("no-unused-pid");
}

function command(ref: string, id: string): ApprovalCommand {
  return { ref, approverId: "op", atMs: 1, via: "cli", id };
}

function namesOf(dir: string): string[] {
  return readdirSync(dir);
}

function processingNames(dir: string): string[] {
  return namesOf(dir).filter((name) => name.startsWith("approval-commands.processing-"));
}

function unreadableNames(dir: string): string[] {
  return namesOf(dir).filter((name) => name.startsWith("approval-commands.unreadable-"));
}

function drainNamesSeam(): DrainNames | undefined {
  return (approvals as { drainNames?: DrainNames }).drainNames;
}

function freezeClock(ms: number): () => void {
  const origDate = Date.now;
  Date.now = () => ms;
  const seam = drainNamesSeam();
  const origSeam = seam?.now;
  if (seam) seam.now = () => ms;
  return () => {
    Date.now = origDate;
    if (seam && origSeam) seam.now = origSeam;
  };
}

function forceRandom(sequence: string[]): () => void {
  const seam = drainNamesSeam();
  if (!seam) return () => undefined;
  const orig = seam.randomHex;
  let i = 0;
  seam.randomHex = () => {
    const value = sequence[Math.min(i, sequence.length - 1)]!;
    i += 1;
    return value;
  };
  return () => {
    seam.randomHex = orig;
  };
}

async function withLedger(dir: string, fn: (ledger: FileLedger) => Promise<void>): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    await fn(ledger);
  } finally {
    await ledger.close();
  }
}

describe("approval drain work-file names", { concurrency: 1 }, () => {
  it("two put-backs in one millisecond keep both work files and every command", async () => {
    const dir = tempDir("putback-ms");
    const first = command("keep-a", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const second = command("keep-b", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    writeFileSync(join(dir, "approval-commands.processing-1-1"), `${JSON.stringify(first)}\n`);
    const origWrite = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("rest-write");
    };
    const thaw = freezeClock(1_700_000_000_000);
    try {
      await withLedger(dir, async (ledger) => {
        await assert.rejects(() => drainApprovalCommands(dir, async () => undefined, ledger));
        writeFileSync(join(dir, "approval-commands.processing-1-1"), `${JSON.stringify(second)}\n`);
        await assert.rejects(() => drainApprovalCommands(dir, async () => undefined, ledger));
        const kept = processingNames(dir);
        assert.equal(kept.length, 2, namesOf(dir).join(","));
        const text = kept.map((name) => readFileSync(join(dir, name), "utf8")).join("");
        assert.equal(text.includes('"ref":"keep-a"'), true, text);
        assert.equal(text.includes('"ref":"keep-b"'), true, text);
      });
    } finally {
      approvalFs.writeFileAtomic = origWrite;
      thaw();
    }
  });

  it("the same random part twice draws a new put-back name instead of replacing the first file", async () => {
    const dir = tempDir("putback-rand");
    const first = command("rand-a", "cccccccccccccccccccccccccccccccc");
    const second = command("rand-b", "dddddddddddddddddddddddddddddddd");
    writeFileSync(join(dir, "approval-commands.processing-1-1"), `${JSON.stringify(first)}\n`);
    const origWrite = approvalFs.writeFileAtomic;
    approvalFs.writeFileAtomic = () => {
      throw new Error("rest-write");
    };
    const thaw = freezeClock(1_700_000_000_001);
    const restoreRand = forceRandom([
      "1111111111111111",
      "1111111111111111",
      "1111111111111111",
      "1111111111111111",
      "2222222222222222",
      "3333333333333333",
      "4444444444444444",
      "5555555555555555",
    ]);
    try {
      await withLedger(dir, async (ledger) => {
        await assert.rejects(() => drainApprovalCommands(dir, async () => undefined, ledger));
        writeFileSync(join(dir, "approval-commands.processing-1-1"), `${JSON.stringify(second)}\n`);
        await assert.rejects(() => drainApprovalCommands(dir, async () => undefined, ledger));
        const kept = processingNames(dir);
        assert.equal(kept.length, 2, namesOf(dir).join(","));
        const text = kept.map((name) => readFileSync(join(dir, name), "utf8")).join("");
        assert.equal(text.includes('"ref":"rand-a"'), true, text);
        assert.equal(text.includes('"ref":"rand-b"'), true, text);
      });
    } finally {
      restoreRand();
      approvalFs.writeFileAtomic = origWrite;
      thaw();
    }
  });

  it("two unreadable names in one millisecond are both kept", async () => {
    const dir = tempDir("unreadable-ms");
    mkdirSync(join(dir, "approval-commands.processing-1-1"));
    mkdirSync(join(dir, "approval-commands.processing-2-2"));
    const thaw = freezeClock(1_700_000_000_002);
    try {
      await withLedger(dir, async (ledger) => {
        await drainApprovalCommands(dir, async () => undefined, ledger);
        const kept = unreadableNames(dir);
        assert.equal(kept.length, 2, namesOf(dir).join(","));
        assert.equal(processingNames(dir).length, 0, namesOf(dir).join(","));
      });
    } finally {
      thaw();
    }
  });

  it("the same random part twice draws a new unreadable name instead of replacing the first file", async () => {
    const dir = tempDir("unreadable-rand");
    mkdirSync(join(dir, "approval-commands.processing-1-1"));
    mkdirSync(join(dir, "approval-commands.processing-2-2"));
    const thaw = freezeClock(1_700_000_000_003);
    const restoreRand = forceRandom([
      "aaaaaaaaaaaaaaaa",
      "aaaaaaaaaaaaaaaa",
      "aaaaaaaaaaaaaaaa",
      "aaaaaaaaaaaaaaaa",
      "bbbbbbbbbbbbbbbb",
      "cccccccccccccccc",
      "dddddddddddddddd",
      "eeeeeeeeeeeeeeee",
    ]);
    try {
      await withLedger(dir, async (ledger) => {
        await drainApprovalCommands(dir, async () => undefined, ledger);
        const kept = unreadableNames(dir);
        assert.equal(kept.length, 2, namesOf(dir).join(","));
      });
    } finally {
      restoreRand();
      thaw();
    }
  });

  it("a throw after the claim lets the next drain of this process take the file and apply each command once", async () => {
    const dir = tempDir("claim-throw");
    const dead = unusedPid();
    const legacy = `approval-commands.drain-${dead}-0123456789abcdef`;
    writeFileSync(
      join(dir, legacy),
      `${JSON.stringify(command("once-a", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"))}\n${JSON.stringify(command("once-b", "ffffffffffffffffffffffffffffffff"))}\n`,
    );
    mkdirSync(join(dir, `${legacy}.owner`));
    await withLedger(dir, async (ledger) => {
      await assert.rejects(() => drainApprovalCommands(dir, async () => undefined, ledger));
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["once-a", "once-b"]);
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["once-a", "once-b"]);
    });
  });
});
