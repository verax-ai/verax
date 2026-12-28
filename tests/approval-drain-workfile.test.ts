/**
 * The command drain takes back only the work-file names the code itself
 * writes, decides ownership from the FileLedger lock token, applies each
 * queued command once, and does nothing without that lock.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import fs, { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { runUnlock } from "../packages/body/src/unlock.ts";
import {
  approvalFs,
  drainApprovalCommands,
  type ApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const approvalsUrl = pathToFileURL(join(root, "packages/proxy/src/approvals.ts")).href;
const ledgerUrl = pathToFileURL(join(root, "packages/proxy/src/ledger.ts")).href;

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-drain-${label}-`));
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

function command(ref: string, atMs = 1): ApprovalCommand {
  return { ref, approverId: "op", atMs, via: "cli" };
}

function namesOf(dir: string): string[] {
  return readdirSync(dir);
}

function workNames(dir: string): string[] {
  return namesOf(dir).filter(
    (name) =>
      /^approval-commands\.processing-\d+-\d+(?:-[0-9a-f]{16})?$/.test(name) ||
      /^approval-commands\.drain-[0-9a-f]+-\d*[0-9a-f]+$/.test(name) ||
      /^approval-commands\.drain-\d+-[0-9a-f]+$/.test(name),
  );
}

async function withLedger(dir: string, fn: (ledger: FileLedger) => Promise<void>): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    await fn(ledger);
  } finally {
    await ledger.close();
  }
}

function captureStderr(): { lines: () => string[]; restore: () => void } {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  return {
    lines: () =>
      chunks
        .join("")
        .split("\n")
        .filter((line) => line !== ""),
    restore: () => {
      process.stderr.write = orig;
    },
  };
}

function spawnModule(code: string, env: Record<string, string> = {}): ChildProcess {
  return spawn(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", code], {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function waitLine(child: ChildProcess, ms: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let out = "";
    let errText = "";
    const timer = setTimeout(() => reject(new Error(`no output in ${ms} ms: ${errText}`)), ms);
    child.stderr!.on("data", (c) => {
      errText += String(c);
    });
    child.stdout!.on("data", (c) => {
      out += String(c);
      const at = out.indexOf("\n");
      if (at !== -1) {
        clearTimeout(timer);
        resolve(out.slice(0, at));
      }
    });
    child.on("close", () => {
      clearTimeout(timer);
      if (!out.includes("\n")) reject(new Error(`child closed: ${errText}`));
    });
  });
}

function waitClose(child: ChildProcess): Promise<number | null> {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
      resolve(child.exitCode);
      return;
    }
    child.on("close", (code) => resolve(code));
  });
}

describe("approval command drain work files", { concurrency: 1 }, () => {
  it("a drain file plus a .tmp crash residue of its rest-write gives each command once", async () => {
    const dir = tempDir("tmp");
    const one = command("one");
    const two = command("two");
    const drain = `approval-commands.drain-${unusedPid()}-0123456789abcdef`;
    writeFileSync(join(dir, drain), `${JSON.stringify(two)}\n`);
    writeFileSync(join(dir, `${drain}.${process.pid}.0123456789abcdef.tmp`), `${JSON.stringify(one)}\n${JSON.stringify(two)}\n`);
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["two"]);
      assert.equal(applied.filter((ref) => ref === "two").length, 1);
    });
  });

  it("a drain without a FileLedger that holds the lock does nothing", async () => {
    const dir = tempDir("nolock");
    writeFileSync(join(dir, "approval-commands.jsonl"), `${JSON.stringify(command("held"))}\n`);
    const applied: string[] = [];
    await drainApprovalCommands(dir, async (cmd) => {
      applied.push(cmd.ref);
    });
    assert.deepEqual(applied, []);
    assert.equal(existsSync(join(dir, "approval-commands.jsonl")), true);
  });

  it("a drain file of an earlier lock holder is taken back once while another process is alive", async () => {
    const dir = tempDir("prev-owner");
    const child = spawnModule(
      `
      const { FileLedger } = await import(${JSON.stringify(ledgerUrl)});
      const { writeFileSync } = await import("node:fs");
      const { join } = await import("node:path");
      const dir = process.env.DRAIN_DIR;
      const ledger = new FileLedger(dir);
      const owner = ledger.lockOwnerDigest();
      const name = "approval-commands.drain-" + owner + "-aaaaaaaaaaaaaaaa";
      writeFileSync(join(dir, name), process.env.DRAIN_LINE + "\\n");
      process.stdout.write(JSON.stringify({ owner, pid: process.pid, name }) + "\\n");
      setInterval(() => {}, 1000);
      `,
      { DRAIN_DIR: dir, DRAIN_LINE: JSON.stringify(command("once")) },
    );
    let owner = "";
    let childPid = 0;
    try {
      const line = await waitLine(child, 15_000);
      const info = JSON.parse(line) as { owner: string; pid: number; name: string };
      owner = info.owner;
      childPid = info.pid;
      child.kill();
      await waitClose(child);
    } catch (err) {
      child.kill();
      throw err;
    }
    const unlocked = runUnlock(dir, () => undefined);
    assert.equal(unlocked, 0);
    const live = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
      stdio: "ignore",
    });
    try {
      await withLedger(dir, async (ledger) => {
        assert.notEqual(ledger.lockOwnerDigest(), owner);
        const applied: string[] = [];
        await drainApprovalCommands(
          dir,
          async (cmd) => {
            applied.push(cmd.ref);
          },
          ledger,
        );
        assert.deepEqual(applied, ["once"]);
        await drainApprovalCommands(
          dir,
          async (cmd) => {
            applied.push(cmd.ref);
          },
          ledger,
        );
        assert.deepEqual(applied, ["once"]);
        assert.equal(
          namesOf(dir).some((name) => name.startsWith("approval-commands.drain-") || name.endsWith(".owner")),
          false,
          namesOf(dir).join(","),
        );
      });
    } finally {
      live.kill();
    }
    assert.equal(typeof childPid, "number");
  });

  it("a drain file of this instance that is not active is taken back", async () => {
    const dir = tempDir("own-idle");
    await withLedger(dir, async (ledger) => {
      const name = `approval-commands.drain-${ledger.lockOwnerDigest()}-bbbbbbbbbbbbbbbb`;
      writeFileSync(join(dir, name), `${JSON.stringify(command("idle"))}\n`);
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["idle"]);
      assert.equal(existsSync(join(dir, name)), false);
    });
  });

  it("an active drain file of this instance is not taken by a second drain", async () => {
    const dir = tempDir("own-active");
    writeFileSync(
      join(dir, `approval-commands.processing-${Date.now()}-${process.pid}`),
      `${JSON.stringify(command("one"))}\n${JSON.stringify(command("two", 2))}\n`,
    );
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      let release!: () => void;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let entered = 0;
      const first = drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
          entered += 1;
          if (entered === 1) await held;
        },
        ledger,
      );
      const start = Date.now();
      while (entered === 0 && Date.now() - start < 5_000) {
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.equal(entered, 1);
      const secondApplied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          secondApplied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(secondApplied, []);
      release();
      await first;
      assert.deepEqual(applied, ["one", "two"]);
    });
  });

  it("a crash between claim and rest-write leaves a file the next lock holder takes back", async () => {
    const dir = tempDir("crash-claim");
    writeFileSync(
      join(dir, "approval-commands.jsonl"),
      `${JSON.stringify(command("one"))}\n${JSON.stringify(command("two", 2))}\n`,
    );
    const child = spawnModule(
      `
      const { FileLedger } = await import(${JSON.stringify(ledgerUrl)});
      const { drainApprovalCommands } = await import(${JSON.stringify(approvalsUrl)});
      const dir = process.env.DRAIN_DIR;
      const ledger = new FileLedger(dir);
      await drainApprovalCommands(dir, async () => {
        process.stdout.write("claimed\\n");
        process.exit(1);
      }, ledger);
      `,
      { DRAIN_DIR: dir },
    );
    try {
      await waitLine(child, 15_000);
      await waitClose(child);
    } catch (err) {
      child.kill();
      throw err;
    }
    const left = namesOf(dir).filter((name) => name.startsWith("approval-commands.drain-") && !name.endsWith(".owner") && !name.endsWith(".tmp"));
    assert.equal(left.length >= 1, true, namesOf(dir).join(","));
    const unlocked = runUnlock(dir, () => undefined);
    assert.equal(unlocked, 0);
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["one", "two"]);
    });
  });

  it("a successful put-back is taken by the next drain of the same process", async () => {
    const dir = tempDir("putback");
    const first = command("a");
    const bad = `{"ref":"x","ref":"y"}`;
    const later = command("b", 2);
    writeFileSync(
      join(dir, `approval-commands.processing-${Date.now()}-${process.pid}`),
      `${JSON.stringify(first)}\n${bad}\n${JSON.stringify(later)}\n`,
    );
    const { openSync } = fs;
    const refusing = (path: unknown, ...rest: unknown[]): unknown => {
      if (path === join(dir, "approval-commands.poison.jsonl")) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
      return (openSync as (...args: unknown[]) => unknown)(path, ...rest);
    };
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      Object.assign(fs, { openSync: refusing });
      syncBuiltinESMExports();
      try {
        await assert.rejects(
          drainApprovalCommands(
            dir,
            async (cmd) => {
              applied.push(cmd.ref);
            },
            ledger,
          ),
          /EIO/,
        );
      } finally {
        Object.assign(fs, { openSync });
        syncBuiltinESMExports();
      }
      assert.deepEqual(applied, ["a"]);
      const processing = namesOf(dir).filter((name) =>
        /^approval-commands\.processing-\d+-\d+(?:-[0-9a-f]{16})?$/.test(name),
      );
      assert.equal(processing.length, 1, namesOf(dir).join(","));
      const again: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          again.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(again, ["b"]);
    });
  });

  it("the drain stops when the instance no longer owns the lock", async () => {
    const dir = tempDir("lost-lock");
    writeFileSync(
      join(dir, "approval-commands.jsonl"),
      `${JSON.stringify(command("one"))}\n${JSON.stringify(command("two", 2))}\n`,
    );
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
          if (cmd.ref === "one") await ledger.close();
        },
        ledger,
      );
      assert.deepEqual(applied, ["one"]);
      const poison = existsSync(join(dir, "approval-commands.poison.jsonl"))
        ? readFileSync(join(dir, "approval-commands.poison.jsonl"), "utf8")
        : "";
      assert.equal(poison.includes("two"), false, poison);
      const leftover = namesOf(dir).filter(
        (name) => name.startsWith("approval-commands.") && !name.endsWith(".jsonl") && !name.endsWith(".owner"),
      );
      assert.equal(leftover.length >= 1, true, namesOf(dir).join(","));
      const text = leftover.map((name) => readFileSync(join(dir, name), "utf8")).join("");
      assert.equal(text.includes('"ref":"two"'), true, text);
    });
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.equal(applied.includes("two"), true);
      assert.equal(applied.filter((ref) => ref === "two").length, 1);
    });
  });

  it("two drains at the same time apply each command once", async () => {
    const dir = tempDir("two");
    writeFileSync(
      join(dir, `approval-commands.processing-${Date.now()}-${process.pid}`),
      `${JSON.stringify(command("one"))}\n${JSON.stringify(command("two", 2))}\n`,
    );
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      const apply = async (cmd: ApprovalCommand): Promise<void> => {
        applied.push(cmd.ref);
        await new Promise((resolve) => setTimeout(resolve, 30));
      };
      await Promise.all([drainApprovalCommands(dir, apply, ledger), drainApprovalCommands(dir, apply, ledger)]);
      assert.deepEqual([...applied].sort(), ["one", "two"]);
    });
  });

  it("an a74ccec drain file whose pid is alive is left, with one stderr line per file per process", async () => {
    const dir = tempDir("legacy-live");
    const name = `approval-commands.drain-${process.pid}-cafebabecafebabe`;
    writeFileSync(join(dir, name), `${JSON.stringify(command("held"))}\n`);
    writeFileSync(join(dir, `${name}.owner`), `${JSON.stringify({ pid: process.pid, startedAt: Date.now() })}\n`);
    await withLedger(dir, async (ledger) => {
      const cap = captureStderr();
      const applied: string[] = [];
      try {
        await drainApprovalCommands(
          dir,
          async (cmd) => {
            applied.push(cmd.ref);
          },
          ledger,
        );
        await drainApprovalCommands(
          dir,
          async (cmd) => {
            applied.push(cmd.ref);
          },
          ledger,
        );
      } finally {
        cap.restore();
      }
      assert.deepEqual(applied, []);
      assert.equal(existsSync(join(dir, name)), true);
      const named = cap.lines().filter((line) => line.includes("verax-drain:") && line.includes(name));
      assert.equal(named.length, 1, cap.lines().join("\n"));
    });
  });

  it("an a74ccec drain file whose pid is dead is taken back once", async () => {
    const dir = tempDir("legacy-dead");
    writeFileSync(
      join(dir, `approval-commands.drain-${unusedPid()}-deadbeefdeadbeef`),
      `${JSON.stringify(command("one"))}\n${JSON.stringify(command("two", 2))}\n`,
    );
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, ["one", "two"]);
    });
  });

  it("a .owner file is never a work file", async () => {
    const dir = tempDir("owner-only");
    const name = `approval-commands.drain-${unusedPid()}-dddddddddddddddd`;
    writeFileSync(join(dir, `${name}.owner`), `${JSON.stringify({ pid: unusedPid() })}\n`);
    await withLedger(dir, async (ledger) => {
      const applied: string[] = [];
      await drainApprovalCommands(
        dir,
        async (cmd) => {
          applied.push(cmd.ref);
        },
        ledger,
      );
      assert.deepEqual(applied, []);
      assert.equal(existsSync(join(dir, `${name}.owner`)), true);
    });
  });

  it("the claim names the lock-token digest and writes no owner file", async () => {
    const dir = tempDir("claim-name");
    writeFileSync(join(dir, "approval-commands.jsonl"), `${JSON.stringify(command("one"))}\n`);
    await withLedger(dir, async (ledger) => {
      const owner = ledger.lockOwnerDigest();
      let seen = "";
      const orig = approvalFs.renameSync;
      approvalFs.renameSync = ((from: Parameters<typeof orig>[0], to: Parameters<typeof orig>[1]) => {
        const result = orig(from, to);
        if (String(to).includes("approval-commands.drain-")) seen = String(to);
        return result;
      }) as typeof approvalFs.renameSync;
      try {
        await drainApprovalCommands(dir, async () => undefined, ledger);
      } finally {
        approvalFs.renameSync = orig;
      }
      assert.match(seen.replaceAll("\\", "/"), new RegExp(`approval-commands\\.drain-${owner}-[0-9a-f]{16}$`));
      assert.equal(
        namesOf(dir).some((name) => name.endsWith(".owner")),
        false,
        namesOf(dir).join(","),
      );
    });
  });
});
