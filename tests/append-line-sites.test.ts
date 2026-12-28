/**
 * Beside its ledger the body keeps files of lines: who halted it, what an operator approved, what the witness signed.
 * Behind half a line and in a file that another program has open, a line still goes in whole. Of one that the disk
 * takes only a part of, nothing stays where `verax verify` or a program that takes the messages would stumble over it.
 */
import assert from "node:assert/strict";
import fs, { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join, resolve } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { appendAnchor, appendTaintClearLine, enqueueApprovalCommand, haltForCanary, tenantKey, type Principal } from "@verax-ai/proxy";
import { listAlarmOutbox, markAlarmDelivered, writeAlarmOutbox } from "../packages/body/src/alarm-outbox.ts";
import { haltBody } from "../packages/body/src/halt.ts";
import { recordBodyStart } from "../packages/body/src/heartbeat.ts";
import { raiseMemoryIntegrityIncident } from "../packages/body/src/incidents.ts";
import { memoryHeadPath, openMemoryStoreSync } from "../packages/body/src/memory-store.ts";
import { messageRead, messageSend } from "../packages/body/src/tools/message.ts";
import { runUnlock } from "../packages/body/src/unlock.ts";
import { requestWitnessCheckpoint, startWitnessServer } from "../packages/body/src/witness.ts";
import { drainApprovalCommands } from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";
import { type Kind, LEFT, moments } from "../packages/proxy/tests/power-cut.ts";
import { privateTempDir } from "./private-temp.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const home = privateTempDir("verax-lines-");
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function stateDir(): string {
  const dir = join(home, String((made += 1)));
  mkdirSync(join(dir, "keys"), { recursive: true, mode: 0o700 });
  return dir;
}

const who: Principal = { brain: "brain-1", scopes: new Set() };
const anchor = { v: 1, checkpointHash: "ab", service: "s", route: "register", entryHash: "cd", leafIndex: 0, treeSize: 1, receiptB64: "", atMs: 1 } as const;
const SITES: [what: string, file: string, mode: number, half: "kept" | "taken back", add: (dir: string) => unknown][] = [
  ["a halt", "halt-history.jsonl", 0o600, "kept", (dir) => haltBody(dir, "op", "cli")],
  ["a halt for a canary", "halt-history.jsonl", 0o600, "kept", (dir) => haltForCanary(dir, 1)],
  ["an approval", "approval-commands.jsonl", 0o600, "kept", (dir) => enqueueApprovalCommand(dir, { ref: "r-1", approverId: "op", atMs: 1 })],
  ["a taint clear", "taint-clear.jsonl", 0o600, "kept", (dir) => appendTaintClearLine(dir, { session: "s-1", by: "op", atMs: 1 })],
  ["an anchor", "checkpoint-anchors.jsonl", 0o666, "taken back", (dir) => appendAnchor(dir, anchor)],
  ["a start", "starts.jsonl", 0o600, "taken back", (dir) => recordBodyStart(dir, 1)],
  ["a delivered alarm", "alarm-history.jsonl", 0o600, "kept", (dir) => markAlarmDelivered(dir, { payload: { eventId: "e1" }, sig: "s" })],
  ["a message", join("tenants", tenantKey(who), "outbox.jsonl"), 0o600, "taken back", (dir) => messageSend({ name: "message.send", arguments: { to: "a@b.example", text: "hi" } }, dir, "r-1", who)],
  ["an unlock", "unlocks.jsonl", 0o666, "kept", (dir) => {
    writeFileSync(join(dir, "ledger.lock"), JSON.stringify({ pid: 999_999_999, startedAt: 1 }));
    assert.equal(runUnlock(dir, () => undefined), 0);
  }],
];

/** `fs`, or a part of it, with these functions in it, for as long as `run` runs. */
async function withFs<T>(fakes: Record<string, unknown>, run: () => T | Promise<T>, on: object = fs): Promise<T> {
  const real = Object.fromEntries(Object.keys(fakes).map((name) => [name, (on as Record<string, unknown>)[name]]));
  Object.assign(on, fakes);
  syncBuiltinESMExports();
  try {
    return await run();
  } finally {
    Object.assign(on, real);
    syncBuiltinESMExports();
  }
}

/** The disk takes five bytes at a time, of what is written by hand and of what `writeFileSync` writes. */
const inPieces = <T>(run: () => T | Promise<T>): Promise<T> => {
  const write = fs.writeSync as (...args: unknown[]) => number;
  return withFs({
    writeSync: (fd: number, what: Buffer | string, ...rest: unknown[]) =>
      typeof what === "string" ? write(fd, what.slice(0, 5), ...rest) : write(fd, what, rest[0], Math.min(5, Number(rest[1] ?? what.length)), rest[2]),
  }, run);
};

/** The file cannot be opened at the first three tries, as when a scanner has it. */
const inUse = <T>(file: string, run: () => T | Promise<T>): Promise<T> => {
  let left = 3;
  const guard = (name: "openSync" | "appendFileSync") => {
    const real = fs[name] as (...args: unknown[]) => unknown;
    return (path: unknown, ...rest: unknown[]) => {
      if (path === file && (left -= 1) >= 0) throw Object.assign(new Error(`EBUSY: resource busy or locked, open '${file}'`), { code: "EBUSY" });
      return real(path, ...rest);
    };
  };
  return withFs({ openSync: guard("openSync"), appendFileSync: guard("appendFileSync") }, run);
};

/** The mode that each file was opened with first while `run` ran. */
async function modesOf(run: () => unknown): Promise<Map<string, number>> {
  const modes = new Map<string, number>();
  const real = fs.openSync;
  const openSync = (path: string, flags: string, mode = 0o666) => {
    if (!modes.has(path)) modes.set(path, mode);
    return real(path, flags, mode);
  };
  await withFs({ openSync }, run);
  return modes;
}

const HALF = '{"half":';
for (const [what, name, mode, half, add] of SITES) {
  describe(`the line of ${what}`, () => {
    const place = (before?: string): [dir: string, file: string] => {
      const dir = stateDir();
      const file = join(dir, name);
      mkdirSync(dirname(file), { recursive: true });
      if (before !== undefined) writeFileSync(file, before);
      return [dir, file];
    };
    /** An unlock is two lines, the try and what came of it. The others are one. */
    const whole = (lines: string[]): void => {
      assert.equal(lines.pop(), "");
      assert.ok(lines.length > 0);
      for (const line of lines) assert.equal(typeof JSON.parse(line), "object");
    };
    const lines = (file: string): string[] => readFileSync(file, "utf8").split("\n");

    it("stands on a line of its own behind half a line", async () => {
      const [dir, file] = place(HALF);
      await add(dir);
      const [half, ...rest] = lines(file);
      assert.equal(half, HALF);
      whole(rest);
    });

    it(`fails when the disk takes only a part, which is ${half}`, async () => {
      const [dir, file] = place();
      await assert.rejects(inPieces(async () => add(dir)));
      const now = readFileSync(file, "utf8");
      if (half === "kept") assert.match(now, /^\{"[^\n]{3}$/);
      else assert.equal(now, "\n".repeat(5));
    });

    it("goes into a new file that the same accounts can read as up to 0.13.1", async () => {
      const [dir, file] = place();
      assert.equal((await modesOf(() => add(dir))).get(file), mode);
    });

    it("waits for a program that has the file open", async () => {
      const [dir, file] = place("");
      await inUse(file, () => add(dir));
      whole(lines(file));
    });

    it("is still there after a power cut, once whoever adds it goes on", async () => {
      const dir = stateDir();
      const { left } = (await moments(dir, {}, () => add(dir))).at(-1)!;
      for (const kind of Object.keys(LEFT) as Kind[]) {
        const found = left[kind].get(name.replaceAll("\\", "/"))?.toString();
        assert.ok(found, `${kind}: ${String(found)}`);
        whole(found.split("\n"));
      }
    });
  });
}

describe("a queued command and a power cut", () => {
  const command = { ref: "r-1", approverId: "op", atMs: 1 };
  for (const [what, apply] of [
    ["is refused", async () => ({ ok: false, reason: "budget-exceeded" }) as const],
    ["cannot be applied", async () => Promise.reject(new Error("no luck"))],
  ] as const) {
    it(`leaves the command or its answer when it ${what}, at every step, and the answer at the end`, async () => {
      const dir = stateDir();
      const ledger = new FileLedger(dir);
      enqueueApprovalCommand(dir, command);
      const seen = await moments(dir, {}, () => drainApprovalCommands(dir, apply, ledger)).finally(() => ledger.close());
      const says = (name: string, bytes: Buffer): boolean => name.startsWith("approval-commands") && bytes.includes("r-1");
      for (const kind of Object.keys(LEFT) as Kind[]) {
        for (const { step, left } of seen) assert.ok([...left[kind]].some((file) => says(...file)), `${kind}, ${step}: ${[...left[kind].keys()].join()}`);
        const told = [...seen.at(-1)!.left[kind]].filter((file) => says(...file)).map(([name]) => name);
        assert.ok(told.includes(what === "is refused" ? "approval-commands.applied.jsonl" : "approval-commands.poison.jsonl"), `${kind}: ${told.join()}`);
      }
    });
  }
});

describe("a line that root may write in a directory of another account", () => {
  /** `run` as on Linux. Right after `file` is opened the first time, `then` runs. */
  const opened = async (file: string, then: () => void, run: () => unknown): Promise<void> => {
    const real = fs.openSync as (...args: unknown[]) => number;
    const platform = process.platform;
    let times = 0;
    const openSync = (path: unknown, ...rest: unknown[]): number => {
      const fd = real(path, ...rest);
      if (path === file && (times += 1) === 1) then();
      return fd;
    };
    Object.defineProperty(process, "platform", { value: "linux" });
    try {
      await withFs({ openSync }, run);
    } finally {
      Object.defineProperty(process, "platform", { value: platform });
    }
  };

  for (const [what, name, , , add] of SITES.filter(([what]) => what === "a halt" || what === "an approval")) {
    /** Another file that has the name of this one too. */
    const place = (): [dir: string, file: string, other: string] => {
      const dir = stateDir();
      const other = join(stateDir(), "other");
      writeFileSync(other, "theirs\n");
      fs.linkSync(other, join(dir, name));
      return [dir, join(dir, name), other];
    };

    it(`does not go through a second name of another file: ${what}`, async () => {
      const [dir, file, other] = place();
      await assert.rejects(opened(file, () => undefined, async () => add(dir)), /is not a single-link file/);
      assert.equal(readFileSync(other, "utf8"), "theirs\n");
    });

    it(`does not go into a file that had the name when it was opened and has only another now: ${what}`, async () => {
      for (const next of [undefined, ""]) {
        const [dir, file, other] = place();
        const change = (): void => {
          fs.unlinkSync(file);
          if (next !== undefined) writeFileSync(file, next);
        };
        await opened(file, change, () => add(dir));
        assert.equal(readFileSync(other, "utf8"), "theirs\n");
        assert.equal(typeof JSON.parse(readFileSync(file, "utf8")), "object");
      }
    });
  }
});

describe("a file that is replaced on a disk that takes a few bytes at a time", () => {
  it("is whole: an alarm, an incident and the memory head", async () => {
    const dir = stateDir();
    const store = openMemoryStoreSync({ stateDir: dir, headDir: join(dir, "keys"), ...RECORD_SIGNER });
    await inPieces(async () => {
      writeAlarmOutbox(dir, { payload: { eventId: "e1" }, sig: "s" });
      await store.put({
        tenantKey: "a".repeat(64),
        id: "n1",
        body: { text: "n1" },
        source: { uri: "note://a", retrievedAtMs: 1 },
        validFromMs: 0,
        validUntilMs: 9_000_000_000_000,
        putRef: "r-1",
        quotaBytes: 1_000_000,
      });
    });
    assert.deepEqual(listAlarmOutbox(dir).map((row) => row.payload.eventId), ["e1"]);
    JSON.parse(readFileSync(memoryHeadPath(dir, join(dir, "keys")), "utf8"));
    const other = stateDir();
    const incident = { stateDir: other, ...RECORD_SIGNER, alarmWebhookUrl: "https://alarm.example/hook" };
    const raised = await inPieces(() => raiseMemoryIntegrityIncident({ ...incident, reason: "memory-integrity-mismatch" }));
    const kept = readFileSync(join(other, "incidents", `${String(raised!.payload.eventId)}.json`), "utf8");
    assert.equal(JSON.parse(kept).eventId, raised!.payload.eventId);
  });
});

describe("a witness whose last line was cut short", () => {
  /** The epochs of the checkpoints that a witness of this directory signs for windows that begin at `from`. */
  const epochs = async (dir: string, from: number[], during = <T>(sign: () => Promise<T>, _at: number): Promise<T> => sign()) => {
    const witness = await startWitnessServer(dir);
    try {
      const got: (number | null)[] = [];
      for (const [at, startMs] of from.entries()) {
        const signed = await during(() => requestWitnessCheckpoint(dir, { epoch: 0, startMs, endMs: startMs + 1 }), at);
        got.push(signed?.claims.epoch ?? null);
      }
      return got;
    } finally {
      await witness.close();
    }
  };

  it("makes files that the same accounts can read as up to 0.13.1", async () => {
    const dir = stateDir();
    await epochs(dir, [1], async (sign) => {
      let signed!: Awaited<ReturnType<typeof sign>>;
      const modes = await modesOf(async () => (signed = await sign()));
      assert.deepEqual(["checkpoints.jsonl", "witness-status.jsonl"].map((name) => modes.get(join(dir, name))), [0o666, 0o666]);
      return signed;
    });
  });

  it("signs on after a start, and keeps what was cut", async () => {
    for (const name of ["checkpoints.jsonl", "checkpoint-anchors.jsonl"]) {
      const dir = stateDir();
      assert.deepEqual(await epochs(dir, [1]), [0]);
      fs.appendFileSync(join(dir, name), HALF);
      assert.deepEqual(await epochs(dir, [2, 3]), [1, 2], name);
      assert.equal(readFileSync(join(dir, `${name}.torn`), "utf8"), `${HALF}\n`);
      assert.ok(!readFileSync(join(dir, name), "utf8").includes(HALF));
    }
  });

  it("signs its first one after a start, when that was the line that was cut", async () => {
    const dir = stateDir();
    await epochs(dir, []);
    writeFileSync(join(dir, "checkpoints.jsonl"), HALF);
    assert.deepEqual(await epochs(dir, [1, 2]), [0, 1]);
    assert.equal(readFileSync(join(dir, "checkpoints.jsonl.torn"), "utf8"), `${HALF}\n`);
  });

  it("signs on at once when a full disk had cut it", async () => {
    const real = fs.writeSync as (...args: unknown[]) => number;
    for (const [full, wanted] of [[1, [0, null, 1]], [0, [null, 0, 1]]] as const) {
      let taken = 0;
      const writeSync = (fd: number, what: Buffer, ...rest: unknown[]) => {
        if (!Buffer.isBuffer(what) || !what.includes("coseHex")) return real(fd, what, ...rest);
        taken += 1;
        return real(fd, what, 0, 5);
      };
      const signed = await epochs(stateDir(), [1, 2, 2], (sign, at) => (at === full ? withFs({ writeSync }, sign) : sign()));
      assert.deepEqual([signed, taken], [wanted, 1]);
    }
  });

  it("signs none when the file is empty and one was signed before, or when it cannot be known whether one was", async () => {
    const dir = stateDir();
    const file = join(dir, "checkpoints.jsonl");
    assert.deepEqual(await epochs(dir, [1]), [0]);
    for (const nothing of ["", "\n\n"]) {
      writeFileSync(file, nothing);
      assert.deepEqual(await epochs(dir, [2]), [null], JSON.stringify(nothing));
      assert.equal(readFileSync(file, "utf8"), nothing);
    }
    const other = stateDir();
    await epochs(other, []);
    writeFileSync(join(other, "checkpoints.jsonl"), "");
    mkdirSync(join(other, "witness-status.jsonl"));
    assert.deepEqual(await epochs(other, [1]), [null]);
  });

  it("has a checkpoint on the disk before it answers with it", async () => {
    const dir = stateDir();
    const file = join(dir, "checkpoints.jsonl");
    const real = fs.fsyncSync;
    const safe: string[] = [];
    const fsyncSync = (fd: number) => {
      real(fd);
      if (fs.existsSync(file)) safe.push(readFileSync(file, "utf8"));
    };
    assert.deepEqual(await epochs(dir, [1, 2], (sign) => withFs({ fsyncSync }, sign)), [0, 1]);
    const [first, second] = readFileSync(file, "utf8").trimEnd().split("\n");
    assert.ok(safe.includes(`${first}\n`) && safe.includes(`${first}\n${second}\n`));
  });
});

describe("an outbox", () => {
  it("takes messages up to the last byte of its room, also when they come together", async () => {
    const dir = stateDir();
    const send = async (): Promise<unknown> => {
      const { content } = await messageSend({ name: "message.send", arguments: { to: "a@b.example", text: "ş" } }, dir, "r-1", who);
      return JSON.parse((content[0] as { text: string }).text);
    };
    const size = (): number => readFileSync(join(dir, "tenants", tenantKey(who), "outbox.jsonl")).length;
    const before = process.env.VERAX_MESSAGE_QUOTA_BYTES;
    try {
      await send();
      const one = size();
      // Behind half a line a message needs a byte more, for the line it begins.
      writeFileSync(join(dir, "tenants", tenantKey(who), "outbox.jsonl"), HALF);
      process.env.VERAX_MESSAGE_QUOTA_BYTES = String(HALF.length + one);
      assert.deepEqual(await send(), { error: "message-quota" });
      assert.equal(size(), HALF.length);
      process.env.VERAX_MESSAGE_QUOTA_BYTES = String(HALF.length + 1 + one);
      assert.deepEqual(await send(), { queued: true, ref: "r-1" });
      writeFileSync(join(dir, "tenants", tenantKey(who), "outbox.jsonl"), "");
      delete process.env.VERAX_MESSAGE_QUOTA_BYTES;
      await send();
      for (const [room, fit] of [[2 * one - 1, 1], [2 * one, 2], [4 * one, 4]] as const) {
        process.env.VERAX_MESSAGE_QUOTA_BYTES = String(room);
        const answers = await Promise.all([send(), send(), send()]);
        assert.equal(size(), fit * one);
        assert.ok(answers.some((answer) => JSON.stringify(answer) === '{"error":"message-quota"}'));
      }
    } finally {
      if (before === undefined) delete process.env.VERAX_MESSAGE_QUOTA_BYTES;
      else process.env.VERAX_MESSAGE_QUOTA_BYTES = before;
    }
  });
});

describe("an inbox", () => {
  const inbox = (text: string): [dir: string, file: string] => {
    const dir = stateDir();
    const file = join(dir, "tenants", tenantKey(who), "inbox.jsonl");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
    return [dir, file];
  };
  const read = async (dir: string): Promise<unknown> => {
    const { content, isError } = await messageRead({ name: "message.read", arguments: {} }, dir, who);
    assert.equal(isError, false);
    return JSON.parse((content[0] as { text: string }).text);
  };

  it("is read around a line that is no JSON, which is named", async () => {
    const [dir] = inbox('{"text":"1"}\n{"te\n\n{"text":"4"}\n{"te');
    assert.deepEqual(await read(dir), [{ text: "1" }, { error: "unreadable-line", line: 2 }, { text: "4" }, { error: "unreadable-line", line: 5 }]);
  });

  it("is read once the program that has it open lets go", async () => {
    const [dir, file] = inbox('{"text":"1"}\n');
    const real = fs.promises.readFile as (...args: unknown[]) => Promise<unknown>;
    let left = 3;
    const readFile = async (path: unknown, ...rest: unknown[]) => {
      if (path === file && (left -= 1) >= 0) throw Object.assign(new Error(`EBUSY: resource busy or locked, open '${file}'`), { code: "EBUSY" });
      return real(path, ...rest);
    };
    assert.deepEqual(await withFs({ readFile }, () => read(dir), fs.promises), [{ text: "1" }]);
    assert.equal(left, -1);
  });
});

/** The lines of the source that say `what`, as `<how many> <file>`. */
function sources(what: RegExp, dirs = ["proxy", "body"]): string[] {
  const found = new Map<string, number>();
  for (const dir of dirs) {
    for (const name of readdirSync(join(root, "packages", dir, "src"), { recursive: true }).map(String)) {
      if (!name.endsWith(".ts")) continue;
      const lines = readFileSync(join(root, "packages", dir, "src", name), "utf8").split("\n").filter((line) => what.test(line)).length;
      if (lines > 0) found.set(`${dir}/${name.replaceAll("\\", "/")}`, lines);
    }
  }
  return [...found].map(([name, lines]) => `${lines} ${name}`).sort();
}
const EVERY = ["proxy", "body", "anchor-service", "inventory"];

describe("what is written by hand", () => {
  it("is no line, but where one is mended or where no line is meant", () => {
    const names = sources(/\bappendFile(Sync)?\(|\bwriteSync\(/).map((one) => one.split(" ")[1]);
    assert.deepEqual(names.sort(), ["body/body-log.ts", "body/memory-store.ts", "proxy/append-line.ts", "proxy/ledger.ts"]);
  });

  it("is not flushed by Node but in `writeSynced`, since it passes over that for text", () => {
    assert.deepEqual(sources(/\bflush(: |\s*\})/, EVERY), ["1 proxy/append-line.ts"]);
  });

  // One that a power cut takes away goes with everything in it. `makeDir` and `makeDirs` wait for the name.
  it("is no directory, but one that nobody misses", () => {
    assert.deepEqual(sources(/\bmkdir(Sync)?\(/, EVERY), [
      // The lock of its store.
      "1 anchor-service/store-lock.ts",
      // Marks of calls at work, which a start clears.
      "1 proxy/in-flight-log.ts",
      "1 proxy/append-line.ts",
      // The child that has nothing but Node, and the scratch directory.
      "2 body/install.ts",
    ].sort());
  });

  // Every other line is on the disk before anybody goes on.
  it("leaves two kinds of lines to luck: the index, which a start makes again, and a note of the witness", () => {
    assert.deepEqual(sources(/\bsync: false\b/, EVERY), ["1 body/witness.ts", "1 proxy/ledger.ts"]);
  });

  // `writeFileAtomic` waits for the name that it gives. Whoever renames a file has to do that by itself.
  it("gets its place from a rename in few places", () => {
    assert.deepEqual(sources(/\brename(Sync|WhenLetGo|LaterWhenLetGo)\(/, EVERY), [
      "2 body/install.ts",
      "2 body/memory-store.ts",
      "1 body/metrics.ts",
      "1 body/unlock.ts",
      "4 proxy/approvals.ts",
      "1 proxy/atomic-write.ts",
      "4 body/atomic-write.ts",
    ].sort());
  });
});
