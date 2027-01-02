// 0.14.0 and 0.14.1 on the same starts of the simulated Windows. What may differ is one list in this file.
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import crypto, { createHash } from "node:crypto";
import fs, { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync, type Stats } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";

import { loopbackPortFree, planInstall } from "../packages/body/src/install.ts";
import { DEFAULT_PANEL_PORT } from "../packages/body/src/env-upgrade.ts";
import { ipv6LoopbackPortFree } from "../packages/body/src/loopback.ts";
import { LOCK_EXCLUSIVE } from "../packages/body/src/windows-service-stop.ts";
import { namesUnder } from "./install-machine.ts";
import { CALLS, callMatcher } from "./install-windows-calls.ts";
import { type Extra, type Fake, type Product, type Shot, SWITCHED_OFF, TREE_PRODUCT, windowsInstall } from "./install-windows.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
const BASE = process.env.VERAX_BASE;
const ALL = process.env.VERAX_COMPARE === "all";
const PART = process.env.VERAX_PART;
const NEED_BASE = ALL || Boolean(PART);
const SKIP = ON_WINDOWS || (!BASE && "VERAX_BASE is not set");
const LOCK = "verax-command-6f0c1be2a94d7358.lock";
const DESCRIPTION = "Verax body service account";
const QUIET_LINE = "The service is stopped and its account is disabled since before the last restart.";
const K_REMOVED = "removed: registry key HKLM\\SOFTWARE\\Verax\\ServiceStopped\n";
const OWNERS = new Set(["S-1-5-32-544", "S-1-5-18"]);
const WRITERS = new Set(["BA", "SY", "S-1-5-32-544", "S-1-5-18"]);
const READ_ONLY = new Set(["KR", "GR", "0x20019"]);

type Writes = ["stdout" | "stderr", string][];
type ShotNow = {
  files: string[];
  rights: string;
  account: Fake["account"];
  task: Fake["task"];
  program: ReturnType<Fake["program"]>;
  left: string | null;
  passwords: string;
  secretAccount: string | null;
  secretTask: string | null;
  registry: string;
  writes: Writes;
  code: number;
  version: string | undefined;
};

type Who = "none" | "ours" | "foreign" | "unread";
type Stop = "QUIET" | "WAIT" | "ONE";

/** What 0.14.1 has to do, from the machine before the command. Not from the name of the start. */
type Rule = {
  asked: boolean;
  who: Who;
  answer: Stop | null;
  firstHalf: boolean;
  quietFirst: boolean;
  quietLast: boolean;
  codeStands: boolean;
  panelLook: boolean;
  failedLines: boolean;
  fromTarballs: boolean;
  lockBusy: boolean;
  lockForeign: boolean;
  otherDescription: boolean;
  unreadAccount: boolean;
  unreadRecord: boolean;
  byDescription: boolean;
  newAccount: boolean;
  keepState: boolean;
  recordRights: boolean;
  removeK: boolean;
  stepPassword: boolean;
  order: boolean;
  /** The line that names the copies of the settings which stay after a full uninstall, or nothing. */
  copies: string;
};

type Allowed = {
  why: string;
  holds: (rule: Rule, command: string) => boolean;
  command: string;
  line: string;
  file: string;
  what: string;
  used: boolean;
};

/** What may differ, and why. Each entry holds by the state, not by the name of the start. */
const ALLOWED: Allowed[] = [
  {
    why: "Step one, in this order, then the text of the restart, 3010.",
    holds: (rule) => rule.firstHalf,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "Nothing has been removed. The service is stopped.",
    file: "streams, code",
    what: "3010",
    used: false,
  },
  {
    why: "The lock of the commands: EBUSY gives 75.",
    holds: (rule) => rule.lockBusy,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "Another verax install or uninstall is running.",
    file: "code",
    what: "75",
    used: false,
  },
  {
    why: "A standing code directory. For the same version, one line instead of upgrade is not needed / To reinstall; the order of the two lines behind the second one.",
    holds: (rule, command) => rule.codeStands && command.startsWith("install"),
    command: "install|install --force",
    line: "If its install did not end well, or to install it again:",
    file: "stderr",
    what: "code-stands",
    used: false,
  },
  {
    why: "The panel port at the last look names both ways.",
    holds: (rule, command) => rule.panelLook && command === "install",
    command: "install",
    line: "To have the panel at this port, free it and add --panel-port",
    file: "stderr",
    what: "panel-look",
    used: false,
  },
  {
    why: "Every run that goes on because of QUIET, with an account of ours there, begins with one line.",
    holds: (rule) => rule.quietFirst || rule.quietLast,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "The service is stopped and its account is disabled since before the last restart.",
    file: "stderr",
    what: "quiet",
    used: false,
  },
  {
    why: "A full uninstall removes K last.",
    holds: (rule, command) => rule.removeK && command === "uninstall",
    command: "uninstall",
    line: "K",
    file: "registry",
    what: "K",
    used: false,
  },
  {
    why: "At the end of a full uninstall one line names the copies of the settings that stay.",
    holds: (rule) => rule.copies !== "",
    command: "uninstall",
    line: "Files with the name of a settings copy are at",
    file: "stdout",
    what: "copies",
    used: false,
  },
  {
    why: "The same line: the word after --from-tarballs is its full path.",
    holds: (rule) => rule.fromTarballs,
    command: "install|install --force",
    line: "--from-tarballs",
    file: "stderr",
    what: "from-tarballs",
    used: false,
  },
  {
    why: "One exception to the order, for all three commands on ONE and WAIT.",
    holds: (rule) => rule.order,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "a link in the state",
    file: "stderr",
    what: "order",
    used: false,
  },
  {
    why: "The lock is held, its name is taken, or it cannot be opened; the same line.",
    holds: (rule) => rule.lockBusy || rule.lockForeign,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "Another verax install or uninstall is running.",
    file: "stderr",
    what: "lock-busy",
    used: false,
  },
  {
    why: "An install that failed from the enabling on.",
    holds: (rule, command) => rule.failedLines && command.startsWith("install"),
    command: "install|install --force",
    line: "Save the two lines below.",
    file: "stderr",
    what: "failed-lines",
    used: false,
  },
  {
    why: "The record is readable and not writable for the account after an install and after an upgrade.",
    holds: (rule, command) => rule.recordRights && command.startsWith("install"),
    command: "install|install --force",
    line: "install.json FR",
    file: "install.json",
    what: "record-rights",
    used: false,
  },
  {
    why: "Step one: the account gets a new random password that is kept nowhere.",
    holds: (rule) => rule.stepPassword,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "a new password that is kept nowhere",
    file: "passwords",
    what: "step-one-password",
    used: false,
  },
  {
    why: "No account, and a state stands: step one makes ours, disabled, and goes on as with any other.",
    holds: (rule) => rule.newAccount,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "There was no such account, so one was made for this.",
    file: "account",
    what: "new-account",
    used: false,
  },
  {
    why: "A file with content, an empty directory, and a link under the name of the lock: 1, the text is not of Verax, and it stays as it is.",
    holds: (rule) => rule.lockForeign,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "is not of Verax",
    file: "lock",
    what: "lock-not-ours",
    used: false,
  },
  {
    why: "The description changed after a healthy install: 78, and with the line of the text the uninstall ends well.",
    holds: (rule) => rule.otherDescription,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "neither its description nor the registry",
    file: "stderr",
    what: "other-description",
    used: false,
  },
  {
    why: "Ours is the local account whose SID is that of K, or whose description is the one that the install gives. The record is not asked. One of ours without a record goes, too.",
    holds: (rule) => rule.byDescription,
    command: "install|install --force|uninstall|uninstall --keep-state",
    line: "the record is not asked",
    file: "account",
    what: "account-by-description",
    used: false,
  },
  {
    why: "Step one disables the account. An uninstall that keeps the state leaves it disabled.",
    holds: (rule, command) => rule.keepState && command === "uninstall --keep-state",
    command: "uninstall --keep-state",
    line: "Its account verax-svc is disabled",
    file: "account",
    what: "keep-state-account",
    used: false,
  },
  {
    why: "An uninstall that cannot read the account: that it is not known whose it is, then the same line. 0.14.0 said that it could not be read and went on or stopped with its own words.",
    holds: (rule) => rule.unreadAccount,
    command: "uninstall|uninstall --keep-state|install|install --force",
    line: "The account verax-svc could not be read.",
    file: "stderr",
    what: "unread-account",
    used: false,
  },
];

const blob = (file: string): string => {
  const ran = spawnSync("git", ["hash-object", file], { encoding: "utf8", windowsHide: true });
  assert.equal(ran.status, 0, ran.stderr);
  return ran.stdout.trim();
};

const baseBlob = (path: string): string => {
  const ran = spawnSync("git", ["rev-parse", `a9072273:${path}`], { encoding: "utf8", windowsHide: true, cwd: process.cwd() });
  assert.equal(ran.status, 0, ran.stderr);
  return ran.stdout.trim();
};

async function loadOld(dir = BASE): Promise<Product> {
  assert.ok(dir, "VERAX_BASE");
  const root = existsSync(join(dir, "packages", "body", "src", "install.ts")) ? dir : join(dir, "..");
  const install = join(root, "packages", "body", "src", "install.ts");
  const operator = join(root, "packages", "body", "src", "operator-cli.ts");
  assert.equal(existsSync(install), true, install);
  const mods = join(root, "node_modules");
  if (!existsSync(mods)) symlinkSync(join(process.cwd(), "node_modules"), mods, "junction");
  const loaded = (await import(pathToFileURL(install).href)) as {
    runInstall: Product["runInstall"];
    runUninstall: Product["runUninstall"];
  };
  return { version: "0.14.0", runInstall: loaded.runInstall, runUninstall: loaded.runUninstall, operator, install };
}

function whoIsWho(old: Product, now: Product): void {
  assert.equal(blob(old.install), baseBlob("packages/body/src/install.ts"), "the old install.ts is not a9072273");
  assert.notEqual(blob(now.install), blob(old.install), "the new install.ts has the blob of a9072273");
}

function refuseSame(a: Product, b: Product): void {
  if (blob(a.install) === blob(b.install)) throw new Error("the same sources were given in as both");
}

/** The story clock and the drawn values of one comparison. Off for every other test. */
const story = {
  on: false,
  part: "start",
  t0: Date.UTC(2026, 0, 1, 0, 0, 0),
  counts: new Map<string, number>(),
  keys: [] as { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject }[],
  subtle: new Map<string, CryptoKeyPair>(),
  signs: new Map<string, Buffer>(),
  times: new Map<string, number>(),
  slots: [0, 0, 0, 0, 0],
  reads: [] as { part: string; asker: string; n: number; at: number }[],
  events: [] as string[],
  passwordRows: new Map<string, string>(),
};

const PART_AT: Record<string, number> = { start: 0, "run-1": 1, "run-2": 2, "run-3": 3, last: 4 };

const askerOf = (): string => {
  const stack = new Error().stack ?? "";
  return stack
    .split("\n")
    .slice(2)
    .filter((line) => /packages[/\\]body[/\\]/.test(line))
    .map((line) => /at (?:async )?([^\s(]+)/.exec(line)?.[1] ?? "")
    .filter((name) => name !== "")
    .join("<");
};

const nextCount = (kind: string): number => {
  const key = `${story.part}|${askerOf()}|${kind}`;
  const n = story.counts.get(key) ?? 0;
  story.counts.set(key, n + 1);
  return n;
};

const bytesOf = (kind: string, size: number): Buffer => {
  const asker = askerOf();
  const n = nextCount(kind);
  const hash = createHash("sha256").update(`${story.part}|${asker}|${kind}|${n}`).digest();
  const out = Buffer.alloc(size);
  for (let i = 0; i < size; i += 1) out[i] = hash[i % hash.length]!;
  if (kind === "randomBytes" && size === 32) {
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const digit = "23456789";
    const all = lower + upper + digit;
    const password = [...out]
      .map((b, i) => {
        if (i === 0) return upper[b % upper.length]!;
        if (i === 1) return lower[b % lower.length]!;
        if (i === 2) return digit[b % digit.length]!;
        return all[b % all.length]!;
      })
      .join("");
    const row = `${story.part}|${asker}|${n}`;
    const had = story.passwordRows.get(row);
    if (had !== undefined) assert.equal(had, password);
    else {
      assert.equal([...story.passwordRows.values()].includes(password), false, "two passwords of the story are the same");
      story.passwordRows.set(row, password);
    }
  }
  return out;
};

const healthWait = (): boolean => {
  const stack = new Error().stack ?? "";
  return /at (?:async )?(?:waitHealth|waitPanel|healthOnce|begin|early) /.test(stack);
};

const RealDate = Date;
const realNow = Date.now.bind(Date);
let patched = false;
const realRandom = {
  randomBytes: crypto.randomBytes.bind(crypto),
  randomInt: crypto.randomInt.bind(crypto),
  randomUUID: crypto.randomUUID.bind(crypto),
  generateKeyPairSync: crypto.generateKeyPairSync.bind(crypto),
};

function makeKeys(): void {
  if (story.keys.length > 0) return;
  for (let i = 0; i < 64; i += 1) story.keys.push(realRandom.generateKeyPairSync("ed25519"));
}

function clock(): number {
  if (!story.on || healthWait()) return realNow();
  const asker = askerOf();
  const n = nextCount("clock");
  const id = `${story.part}|${asker}|${n}`;
  let at = story.times.get(id);
  if (at === undefined) {
    const idx = PART_AT[story.part] ?? 4;
    const slot = story.slots[idx]!;
    story.slots[idx] = slot + 1;
    at = story.t0 + idx * 1_000_000_000 + slot * 1000;
    story.times.set(id, at);
  }
  story.reads.push({ part: story.part, asker, n, at });
  story.events.push(`clock ${story.part} ${asker} ${n}`);
  return at;
}

function patchStory(): void {
  if (patched) return;
  patched = true;
  makeKeys();
  crypto.randomBytes = ((size: number, cb?: (err: Error | null, buf: Buffer) => void) => {
    if (!story.on) return realRandom.randomBytes(size, cb as never);
    const buf = bytesOf("randomBytes", size);
    if (cb) {
      cb(null, buf);
      return;
    }
    return buf;
  }) as typeof crypto.randomBytes;
  crypto.randomInt = ((a: number, b?: number) => {
    if (!story.on) return b === undefined ? realRandom.randomInt(a) : realRandom.randomInt(a, b);
    const max = b === undefined ? a : b - a;
    const min = b === undefined ? 0 : a;
    return min + (bytesOf("randomInt", 4).readUInt32BE(0) % max);
  }) as typeof crypto.randomInt;
  crypto.randomUUID = (() => {
    if (!story.on) return realRandom.randomUUID();
    const hex = bytesOf("randomUUID", 16).toString("hex");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
  }) as typeof crypto.randomUUID;
  crypto.generateKeyPairSync = ((type: string, opts?: unknown) => {
    if (!story.on) return realRandom.generateKeyPairSync(type as "ed25519", opts as never);
    const n = nextCount("generateKeyPairSync");
    return story.keys[n % story.keys.length]!;
  }) as typeof crypto.generateKeyPairSync;
  const subtle = crypto.webcrypto.subtle;
  const realGen = subtle.generateKey.bind(subtle);
  const realSign = subtle.sign.bind(subtle);
  subtle.generateKey = (async (algorithm: AlgorithmIdentifier, extractable: boolean, keyUsages: KeyUsage[]) => {
    if (!story.on) return realGen(algorithm, extractable, keyUsages);
    const n = nextCount("subtle.generateKey");
    const id = `${story.part}|${askerOf()}|${n}|${JSON.stringify(algorithm)}`;
    const had = story.subtle.get(id);
    if (had) return had;
    const made = (await realGen(algorithm, extractable, keyUsages)) as CryptoKeyPair;
    story.subtle.set(id, made);
    return made;
  }) as SubtleCrypto["generateKey"];
  subtle.sign = (async (alg: AlgorithmIdentifier, key: CryptoKey, data: BufferSource) => {
    if (!story.on) return realSign(alg, key, data);
    const raw = Buffer.from(await crypto.webcrypto.subtle.exportKey("pkcs8", key).catch(() => new ArrayBuffer(0)));
    const bytes = Buffer.from(ArrayBuffer.isView(data) ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) : data);
    const id = `${createHash("sha256").update(raw).digest("hex")}|${JSON.stringify(alg)}|${createHash("sha256").update(bytes).digest("hex")}`;
    const had = story.signs.get(id);
    if (had) return had.buffer.slice(had.byteOffset, had.byteOffset + had.byteLength);
    const made = Buffer.from(await realSign(alg, key, data));
    story.signs.set(id, made);
    return made.buffer.slice(made.byteOffset, made.byteOffset + made.byteLength);
  }) as SubtleCrypto["sign"];
  class StoryDate extends RealDate {
    constructor(...args: [] | [number | string | Date]) {
      if (!story.on || args.length > 0 || healthWait()) super(...(args as [number]));
      else super(clock());
    }
    static override now(): number {
      return clock();
    }
  }
  globalThis.Date = StoryDate as DateConstructor;
  Date.now = clock;
  syncBuiltinESMExports();
}

function resetStory(part: string): void {
  story.part = part;
  story.counts = new Map();
}

function note(event: string): void {
  if (story.on) story.events.push(event);
}

async function lookPort(port: number, on?: { v4: boolean; v6: boolean }): Promise<boolean> {
  const v4 = on?.v4 ?? true;
  const v6 = on?.v6 ?? false;
  return (!v4 || (await loopbackPortFree(port))) && (!v6 || (await ipv6LoopbackPortFree(port)));
}

/** Only the two ports of this machine are looked at. What another program of the computer holds changes no answer. */
function portsOf(on: Fake, extra: Extra): NonNullable<Extra["portFree"]> {
  return extra.portFree ?? (async (port, listener) => (port !== on.port && port !== on.panelPort) || (await lookPort(port, listener)));
}

function watched(on: Fake, extra: Extra): Extra {
  let ports = 0;
  on.watch({
    write: (step) => {
      note(`file ${step} ${counted(files, step)}`);
      return undefined;
    },
    change: (step) => {
      note(`file ${step} ${counted(files, step)}`);
      return undefined;
    },
  });
  const tools = new Map<string, number>();
  const files = new Map<string, number>();
  const looks = new Map<string, number>();
  const portFree = portsOf(on, extra);
  const counted = (map: Map<string, number>, key: string): number => {
    const n = (map.get(key) ?? 0) + 1;
    map.set(key, n);
    return n;
  };
  return {
    ...extra,
    seen: (n, when, argv) => {
      extra.seen?.(n, when, argv);
      if (when === "after") {
        const key = (argv ?? []).join(" ");
        note(`tool ${key} ${counted(tools, key)}`);
      }
    },
    portFree: async (port, listener) => {
      const v4 = listener?.v4 ?? true;
      const v6 = listener?.v6 ?? false;
      const key = `${port} v4=${v4} v6=${v6}`;
      const n = counted(looks, key);
      note(`port begin ${key} ${n}`);
      const free = await portFree(port, listener);
      note(`port end ${key} ${n} ${free ? "free" : "taken"}`);
      return free;
    },
  };
}

function commonEvents(a: readonly string[], b: readonly string[]): string[] {
  const left = a.filter((one) => !one.startsWith("clock "));
  const right = b.filter((one) => !one.startsWith("clock "));
  const rows = left.length + 1;
  const cols = right.length + 1;
  const grid = Array.from({ length: rows }, () => Array<number>(cols).fill(0));
  for (let i = 1; i < rows; i += 1) {
    for (let j = 1; j < cols; j += 1) {
      grid[i]![j] = left[i - 1] === right[j - 1] ? grid[i - 1]![j - 1]! + 1 : Math.max(grid[i - 1]![j]!, grid[i]![j - 1]!);
    }
  }
  const out: string[] = [];
  let i = left.length;
  let j = right.length;
  while (i > 0 && j > 0) {
    if (left[i - 1] === right[j - 1]) {
      out.push(left[i - 1]!);
      i -= 1;
      j -= 1;
    } else if (grid[i - 1]![j]! >= grid[i]![j - 1]!) i -= 1;
    else j -= 1;
  }
  return out.reverse();
}

function neighborsOf(events: readonly string[], common: ReadonlySet<string>): Map<string, { before: string | null; after: string | null }> {
  const places = new Map<string, { before: string | null; after: string | null }>();
  let before: string | null = null;
  const pending: string[] = [];
  for (const event of events) {
    if (event.startsWith("clock ")) {
      pending.push(event);
      continue;
    }
    if (!common.has(event)) continue;
    for (const clock of pending) places.set(clock, { before, after: event });
    pending.length = 0;
    before = event;
  }
  for (const clock of pending) places.set(clock, { before, after: null });
  return places;
}

function sameClockPlaces(start: string, oldEvents: readonly string[], newEvents: readonly string[], oldReads: typeof story.reads, newReads: typeof story.reads): void {
  const common = commonEvents(oldEvents, newEvents);
  const set = new Set(common);
  const oldPlaces = neighborsOf(oldEvents, set);
  const newPlaces = neighborsOf(newEvents, set);
  const shared = oldReads.filter((one) => newReads.some((two) => two.asker === one.asker && two.n === one.n && two.part === one.part));
  for (let i = 1; i < shared.length; i += 1) {
    assert.equal(shared[i]!.at > shared[i - 1]!.at, true, `${start}: a clock reading moved ${shared[i - 1]!.asker} ${shared[i - 1]!.n} ${shared[i - 1]!.at} then ${shared[i]!.asker} ${shared[i]!.n} ${shared[i]!.at}`);
  }
  for (const read of shared) {
    const key = `clock ${read.part} ${read.asker} ${read.n}`;
    const a = oldPlaces.get(key);
    const b = newPlaces.get(key);
    if (!a || !b) continue;
    assert.equal(b.before, a.before, `${start}: clock ${read.asker} ${read.n} moved before ${a.before} / ${b.before}`);
    assert.equal(b.after, a.after, `${start}: clock ${read.asker} ${read.n} moved after ${a.after} / ${b.after}`);
  }
}

function recordRightsOnly(a: string, b: string): boolean {
  const linesA = a.split("\n");
  const linesB = b.split("\n");
  if (linesA.length !== linesB.length) return false;
  let saw = false;
  for (let i = 0; i < linesA.length; i += 1) {
    const la = linesA[i]!;
    const lb = linesB[i]!;
    if (la === lb) continue;
    if (!/[/\\]install\.json /i.test(la) || !/[/\\]install\.json /i.test(lb)) return false;
    if (!la.includes("(A;ID;FA;;;") || !lb.includes("(A;ID;FR;;;")) return false;
    if (la.replace("(A;ID;FA;;;", "(A;ID;FR;;;") !== lb) return false;
    saw = true;
  }
  return saw;
}

function rightsOf(on: Fake): string {
  const paths = ["data", "files"]
    .flatMap((top) => {
      const dir = join(on.root, top);
      if (!existsSync(dir)) return [];
      return namesUnder(dir).map((name) => join(dir, name));
    })
    .filter((path) => {
      try {
        return lstatSync(path).isFile() || lstatSync(path).isDirectory();
      } catch {
        return false;
      }
    })
    .slice(0, 80);
  const matcher = callMatcher(on.root);
  const batch = CALLS.find((call) => call.form === 6)!;
  const argv = [batch.tool, ...batch.words];
  const known = paths.filter((path) => matcher.find(argv, JSON.stringify([path]), on.account.sid, true).length === 1);
  return known
    .map((path) => {
      const said = on.does(argv, JSON.stringify([path]));
      return `${path} ${said.status} ${said.stdout ?? ""}`;
    })
    .join("\n");
}

function waitBrief(): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
}

function bytesOfFile(path: string): Buffer | null {
  for (let i = 0; ; i += 1) {
    try {
      return readFileSync(path);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "EBUSY" && code !== "ENOENT") throw err;
      if (i === 7) {
        if (code === "ENOENT") return null;
        throw err;
      }
      waitBrief();
    }
  }
}

function statOf(path: string): Stats | null {
  for (let i = 0; ; i += 1) {
    try {
      return lstatSync(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      if (i === 7) return null;
      waitBrief();
    }
  }
}

function filesOf(on: Fake): string[] {
  const out: string[] = [];
  for (const top of ["data", "files"] as const) {
    const dir = join(on.root, top);
    if (!existsSync(dir)) continue;
    for (const name of namesUnder(dir).sort()) {
      const path = join(dir, name);
      const st = statOf(path);
      if (st === null) continue;
      if (st.isSymbolicLink()) out.push(`${top}/${name} -> ${readlinkSync(path)}`);
      else if (st.isDirectory()) out.push(`${top}/${name}/`);
      else {
        const bytes = bytesOfFile(path);
        if (bytes !== null) out.push(`${top}/${name} ${createHash("sha256").update(bytes).digest("hex")}`);
      }
    }
  }
  return out;
}

/** The lock file of the commands is made by the first command and stays. */
const besidesLock = (line: string): boolean => !line.startsWith(`files/${LOCK} `);

function passwordsPlace(on: Fake, shot: Shot): string {
  const list = shot.passwords ?? [];
  const place = (n: number | undefined): string => (n !== undefined && n > 0 && n <= list.length ? `place ${n}` : "none");
  return `account ${place(on.account.passwordLastSet)} task ${on.task.password === undefined ? "none" : place(on.task.password)} count ${list.length}`;
}

function secretAt(list: readonly string[], n: number | undefined): string | null {
  if (n === undefined || n <= 0 || n > list.length) return null;
  return list[n - 1] ?? null;
}

function take(on: Fake, said: { code: number; writes?: Writes; out: string; err: string; version?: string }): ShotNow {
  const shot = on.picture();
  const list = shot.passwords ?? [];
  return {
    files: filesOf(on),
    rights: rightsOf(on),
    account: { ...on.account },
    task: { ...on.task },
    program: on.program(),
    left: on.staying(),
    passwords: passwordsPlace(on, shot),
    secretAccount: secretAt(list, on.account.passwordLastSet),
    secretTask: on.task.password === undefined ? null : secretAt(list, on.task.password),
    registry: JSON.stringify(on.registry.now()),
    writes: said.writes ?? [
      ["stdout", said.out],
      ["stderr", said.err],
    ],
    code: said.code,
    version: said.version,
  };
}

function replaceSource(text: string, from: string, to: string): string {
  return text.split(from).join(to);
}

function commandFits(allowed: string, command: string): boolean {
  return allowed === command || allowed.split("|").includes(command);
}

function allow(rule: Rule, command: string, what: string): boolean {
  const hit = ALLOWED.find((one) => one.what === what && commandFits(one.command, command) && one.holds(rule, command));
  if (!hit) return false;
  hit.used = true;
  return true;
}

function onlyOursWrite(list: string): boolean {
  const head = /^D:(?:P|AR|AI)*/.exec(list);
  if (!head) return false;
  let rest = list.slice(head[0].length);
  while (rest !== "") {
    const entry = /^\(([^()]*)\)/.exec(rest);
    if (!entry) return false;
    rest = rest.slice(entry[0].length);
    const fields = entry[1]!.split(";");
    if (fields.length !== 6) return false;
    const [type, , rights, , , who] = fields as [string, string, string, string, string, string];
    if (type === "A" && !WRITERS.has(who) && !READ_ONLY.has(rights)) return false;
  }
  return true;
}

function kOurs(key: { owner: string; accessList: string } | null): boolean {
  return key !== null && OWNERS.has(key.owner) && onlyOursWrite(key.accessList);
}

function kValue(key: { values: Record<string, { kind?: string; data?: unknown }> } | null, name: string): unknown {
  if (!key) return undefined;
  const found = Object.keys(key.values).find((one) => one.toLowerCase() === name.toLowerCase());
  return found === undefined ? undefined : key.values[found]?.data;
}

/** After a stop: the key is whole, only its owners write it, and it names this account with this date. The mark of the start is `mark`. */
function stopNoted(where: string, shot: ShotNow, mark: boolean): void {
  const { K, V } = JSON.parse(shot.registry) as { K: Parameters<typeof kOurs>[0] & Parameters<typeof kValue>[0]; V: unknown };
  assert.equal(kOurs(K), true, `${where}: another one can write the key\n${shot.registry}`);
  assert.deepEqual(
    { names: Object.keys(K!.values).sort(), format: kValue(K, "Format"), complete: kValue(K, "Complete"), sid: String(kValue(K, "Sid")), date: String(kValue(K, "PasswordLastSet")) },
    { names: ["Complete", "Format", "PasswordLastSet", "Sid"], format: 1, complete: 1, sid: shot.account.sid, date: String(shot.account.passwordLastSet) },
    `${where}: what the key says`,
  );
  assert.equal(V !== null, mark, `${where}: the mark of this start\n${shot.registry}`);
}

function recordPath(on: Fake): string {
  return join(on.data, "Verax", "install.json");
}

function recordUnread(on: Fake): boolean {
  const file = recordPath(on);
  if (!existsSync(file)) return false;
  try {
    if (!lstatSync(file).isFile()) return false;
    readFileSync(file);
    return false;
  } catch {
    try {
      return lstatSync(file).isFile();
    } catch {
      return true;
    }
  }
}

function recordSid(on: Fake): string | undefined {
  try {
    const text = JSON.parse(readFileSync(recordPath(on), "utf8")) as { accountSid?: unknown };
    return typeof text.accountSid === "string" ? text.accountSid : undefined;
  } catch {
    return undefined;
  }
}

/** 0.14.0 knows the Windows account only from the record: `createdAccount`, and the SID when the record has one. */
function recordKnowsAccount(on: Fake): boolean {
  try {
    const text = JSON.parse(readFileSync(recordPath(on), "utf8")) as { createdAccount?: unknown; accountSid?: unknown };
    if (text.createdAccount !== true) return false;
    if (typeof text.accountSid !== "string") return true;
    return text.accountSid.toUpperCase() === on.account.sid.toUpperCase();
  } catch {
    return false;
  }
}

function recordVersion(on: Fake): string | undefined {
  try {
    const text = JSON.parse(readFileSync(recordPath(on), "utf8")) as { version?: unknown };
    return typeof text.version === "string" ? text.version : undefined;
  } catch {
    return undefined;
  }
}

function codeSeen(on: Fake): boolean {
  const pack = join(on.codeDir, "node_modules", "@verax-ai", "body", "package.json");
  const list = join(on.codeDir, "MANIFEST.sha256");
  try {
    if (existsSync(pack) && readFileSync(pack, "utf8").includes('"@verax-ai/body"')) return true;
    if (existsSync(list) && readFileSync(list, "utf8").includes("node_modules/@verax-ai/body/")) return true;
  } catch {
    return false;
  }
  try {
    const env = join(on.state, "verax.env");
    if (existsSync(env) && /^\s*(export\s+)?VERAX_STATE_DIR\s*=/m.test(readFileSync(env, "utf8"))) return true;
  } catch {
    return false;
  }
  try {
    const marker = recordPath(on);
    if (existsSync(marker) && lstatSync(marker).isFile()) {
      const text = JSON.parse(readFileSync(marker, "utf8")) as { version?: unknown; codeDir?: unknown };
      if (typeof text.version === "string" && typeof text.codeDir === "string") return true;
    }
  } catch {
    return false;
  }
  return false;
}

function linkIn(dir: string): boolean {
  try {
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) return true;
    if (!st.isDirectory()) return false;
    for (const name of readdirSync(dir)) {
      if (linkIn(join(dir, name))) return true;
    }
  } catch {
    return false;
  }
  return false;
}

/** A junction or symlink on the path itself or on an ancestor. Children are not looked at. */
function reparseOn(path: string): boolean {
  let cur = path;
  for (let i = 0; i < 64; i += 1) {
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      // A missing path is not a link.
    }
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return false;
}

function markerThere(on: Fake): boolean {
  try {
    return lstatSync(recordPath(on)).isFile();
  } catch {
    return false;
  }
}

/**
 * What a Windows uninstall refuses without a look into the state, on ONE and WAIT.
 * A link inside the token directory is a look into that directory and comes after the restart.
 */
function earlyUninstallOf(on: Fake, keep: boolean): boolean {
  const codeThere = existsSync(on.codeDir);
  if (keep && codeThere && foreignIn(on.codeDir)) return true;
  const inside = (keep && markerThere(on)) || codeSeen(on);
  if (reparseOn(on.codeDir) || (inside && codeThere && linkIn(on.codeDir))) return true;
  return reparseOn(on.tokenDir);
}

function foreignIn(dir: string): boolean {
  try {
    if (!existsSync(dir) || !lstatSync(dir).isDirectory()) return false;
    for (const name of readdirSync(dir)) {
      if (name === "company.txt" || name === "kept-link" || name === "readme.txt") return true;
    }
  } catch {
    return false;
  }
  return false;
}

function lockKind(on: Fake, held: boolean): "free" | "held" | "foreign" {
  if (held) return "held";
  const path = join(on.files, LOCK);
  if (!existsSync(path)) return "free";
  try {
    const st = lstatSync(path);
    if (st.isFile() && st.size === 0) return "free";
    return "foreign";
  } catch {
    return "foreign";
  }
}

function whoOf(on: Fake, unread: boolean): Who {
  if (unread) return "unread";
  if (!on.account.exists) return "none";
  if (on.account.description === DESCRIPTION) return "ours";
  const k = on.registry.now().K;
  if (kOurs(k) && String(kValue(k, "Sid") ?? "") === on.account.sid) return "ours";
  return "foreign";
}

function answerOf(on: Fake, who: Who): Stop {
  const stateThere = existsSync(on.state);
  if ((who === "none" || who === "foreign") && !stateThere) return "QUIET";
  const { K, V } = on.registry.now();
  const taskOn = on.task.there && (on.task.enabled || on.task.runs);
  const live = on.account.exists ? on.account : null;
  let against = 0;
  let onlyStart = false;
  if (who === "unread" || who === "foreign" || who === "none") against += 1;
  if (live !== null && live.enabled) against += 1;
  if (taskOn) against += 1;
  if (K === null) against += 1;
  else {
    if (!kOurs(K)) against += 1;
    if (kValue(K, "Format") !== 1 || kValue(K, "Complete") !== 1) against += 1;
    if (live !== null && String(kValue(K, "Sid") ?? "") !== live.sid) against += 1;
    if (live !== null && String(kValue(K, "PasswordLastSet") ?? "") !== String(live.passwordLastSet)) against += 1;
  }
  if (V !== null) {
    against += 1;
    onlyStart = against === 1;
  }
  if (against === 0) return "QUIET";
  if (onlyStart) return "WAIT";
  return "ONE";
}

async function namedPortBusy(extra: Extra): Promise<boolean> {
  if (!extra.portFree) return false;
  return !(await extra.portFree(1));
}

function unreadAccountAsked(extra: Extra): boolean {
  if (!extra.fails) return false;
  return extra.fails("powershell", ["powershell", "-NoProfile", "-Command", "VERAX_STOP_QUESTION"]) === true
    || extra.fails("powershell", ["powershell", "foreach ($user in Get-LocalUser)"]) === true;
}

function rootsUnread(extra: Extra): boolean {
  return extra.machineRoots === "product" && extra.fails?.("reg.exe", ["reg.exe"]) === true;
}

function failEnableAsked(extra: Extra): boolean {
  if (!extra.fails) return false;
  const argv = ["powershell.exe", "-NoProfile", "-Command", "Enable-LocalUser"];
  return Boolean(extra.fails(argv.join("\n"), argv));
}

/** Its words are written out here, so that a change of the product does not change them too. */
function copiesLineOf(on: Fake): string {
  const root = join(on.data, "Verax");
  const copies = existsSync(root)
    ? readdirSync(root).filter((name) => /^verax\.env\.before-\d{8}T\d{6}Z-[0-9a-f]{16}$/.test(name) && lstatSync(join(root, name)).isFile()).sort()
    : [];
  if (copies.length === 0) return "";
  return `Files with the name of a settings copy are at ${copies.map((name) => join(root, name)).join(", ")}. Verax does not use them. Look into them before you remove them.\n`;
}

async function ruleOf(on: Fake, start: Start, argv: string[], extra: Extra, held: boolean): Promise<Rule> {
  const install = argv[0] === "install" || start.command.startsWith("install");
  const keep = argv.includes("--keep-state") || start.command === "uninstall --keep-state";
  const lock = lockKind(on, held);
  const unread = unreadAccountAsked(extra);
  const who = whoOf(on, unread);
  const stateThere = existsSync(on.state);
  const codeThere = existsSync(on.codeDir);
  const seen = codeThere && codeSeen(on);
  const version = recordVersion(on);
  const newer = version !== undefined && version > "0.14.0";
  const elevated = extra.elevated ? extra.elevated() : true;
  const badFlag = argv.includes("--no-such");
  const noProfile = extra.env?.USERPROFILE === "";
  const roots = rootsUnread(extra);
  const namedBusy = install && !codeThere && argv.includes("--port") && (await namedPortBusy(extra));
  const lockStop = lock !== "free";
  const standingInstall = install && codeThere;
  const unreadRec = !install && recordUnread(on);
  const beforeStanding = !elevated || badFlag || noProfile || roots || namedBusy || lockStop;
  const refusedBefore = beforeStanding || standingInstall || unreadRec;
  const foreignHere = who === "foreign" && (stateThere || on.task.there || codeThere || existsSync(recordPath(on)));
  const asked = !refusedBefore;
  const answer = asked && who !== "unread" && !foreignHere ? answerOf(on, who) : asked ? answerOf(on, who) : null;
  const earlyUninstall = !install && asked && (answer === "ONE" || answer === "WAIT") && earlyUninstallOf(on, keep);
  const missingForce = install && stateThere && !argv.includes("--force");
  const taskAlone = install && !codeThere && on.task.there;
  const firstHalf = asked && who !== "unread" && !foreignHere && (answer === "ONE" || answer === "WAIT") && !earlyUninstall && !missingForce && !taskAlone;
  const goesQuiet = asked && who !== "unread" && !foreignHere && answer === "QUIET";
  const quietFirst = goesQuiet && who === "ours";
  const quietLast = firstHalf ? who === "ours" || (who === "none" && stateThere) : quietFirst;
  const same = version === "0.14.0";
  const codeStands = install && seen && !newer && !beforeStanding;
  const panelLook = install && !argv.includes("--panel-port") && !argv.includes("--no-panel") && extra.portFree !== undefined && !namedBusy && !codeThere;
  const failedKept = who === "ours" && !on.account.enabled && existsSync(join(on.state, "verax.env")) && codeThere;
  const reachesEnable = install && !beforeStanding && !standingInstall && !missingForce && !taskAlone && asked && who !== "unread" && !foreignHere;
  const failedLines = Boolean((failEnableAsked(extra) && reachesEnable) || (install && failedKept && !beforeStanding && !codeStands && failEnableAsked(extra)));
  const fromTarballs = argv.includes("--from-tarballs");
  const otherDescription = who === "foreign" && on.account.exists && on.account.description !== DESCRIPTION && (stateThere || on.task.there || codeThere || existsSync(recordPath(on)));
  const byDescription = who === "ours" && on.account.exists && !recordKnowsAccount(on);
  const newAccount = firstHalf && who === "none" && stateThere;
  const keepState = keep && (firstHalf || quietFirst || who === "ours" || on.account.exists);
  const recordRights = install && !standingInstall && !refusedBefore && (goesQuiet || firstHalf || (!stateThere && who === "none"));
  const removeK = !install && !keep && (firstHalf || (goesQuiet && on.registry.now().K !== null) || on.registry.now().K !== null);
  const stepPassword = firstHalf;
  const order = (answer === "ONE" || answer === "WAIT") && (linkIn(on.state) || foreignIn(on.state));
  return {
    asked,
    who,
    answer,
    firstHalf,
    quietFirst,
    quietLast,
    codeStands,
    panelLook: Boolean(panelLook),
    failedLines: Boolean(failedLines && install && !codeStands),
    fromTarballs,
    lockBusy: lock === "held",
    lockForeign: lock === "foreign",
    otherDescription,
    unreadAccount: asked && who === "unread",
    unreadRecord: unreadRec,
    byDescription,
    newAccount,
    keepState: Boolean(keepState && on.account.exists),
    recordRights: Boolean(recordRights),
    removeK: Boolean(removeK && !keep),
    stepPassword,
    order: Boolean(order && asked),
    copies: !install && !keep && !refusedBefore ? copiesLineOf(on) : "",
  };
}

function textOf(writes: readonly (readonly [string, string])[]): string {
  return writes.map((one) => one[1]).join("");
}

/** A line that a person is to run begins with `Run:`, at the start of a writing or after a line break. */
function runLine(text: string): boolean {
  return text.startsWith("Run:") || text.includes("\nRun:");
}

/** Nothing is written to stdout after the last line that a person is to run. */
function stdoutAfterRun(where: string, writes: Writes): void {
  let last = -1;
  for (let i = 0; i < writes.length; i += 1) {
    if (runLine(writes[i]![1])) last = i;
  }
  if (last < 0) return;
  for (let i = last + 1; i < writes.length; i += 1) {
    assert.notEqual(writes[i]![0], "stdout", `${where}: stdout behind the last Run:\n${writes[i]![1]}`);
  }
}

/** After an install of 0.14.1 that writes the record, the account can read install.json and cannot write it. */
function recordReadOnly(where: string, rights: string): void {
  const line = rights.split("\n").find((one) => /[/\\]install\.json /i.test(one));
  assert.notEqual(line, undefined, `${where}: install.json rights`);
  assert.equal(line!.includes("(A;ID;FR;;;"), true, `${where}: install.json FR\n${line}`);
  assert.equal(/\(A;ID;FA;;;S-1-5-21-/.test(line!), false, `${where}: install.json FA\n${line}`);
}

const streamOf = (writes: readonly (readonly [string, string])[], name: string): string =>
  writes.filter(([stream]) => stream === name).map((one) => one[1]).join("");

/**
 * 0.14.1 says every word of 0.14.0. Its own are the line of QUIET before them, at the end of a full uninstall that K is removed
 * and which copies of the settings stay, and that the account is removed where 0.14.0 finds none: step one had made it.
 */
function sameWordsBesidesItsOwn(where: string, rule: Rule, command: string, code: number, writesA: readonly (readonly [string, string])[], writesB: readonly (readonly [string, string])[]): void {
  const quiet = textOf(writesB).includes(QUIET_LINE);
  assert.equal(textOf(writesB).startsWith(`${QUIET_LINE}\n`), quiet, `${where}: the line of QUIET is not the first\n${textOf(writesB)}`);
  const own = (name: string): string => streamOf(writesB, name).slice(quiet && writesB.find(([, text]) => text !== "")![0] === name ? QUIET_LINE.length + 1 : 0);
  let outA = streamOf(writesA, "stdout");
  let outB = own("stdout");
  if (rule.copies !== "" && code === 0) {
    assert.equal(allow(rule, command, "copies"), true, `${where}: copies of the settings\n${outB}`);
    assert.equal(outB.endsWith(rule.copies), true, `${where}: the copies of the settings are not named at the end\n${outB}`);
    outB = outB.slice(0, -rule.copies.length);
  }
  if (command === "uninstall" && rule.removeK && code === 0) {
    assert.equal(outB.split(K_REMOVED).length, 2, `${where}: that K is removed stands there once\n${outB}`);
    outB = outB.replace(K_REMOVED, "");
  }
  if (command === "uninstall" && rule.newAccount) outA = outA.replace("already absent: account verax-svc\n", "removed: account verax-svc\n");
  assert.equal(own("stderr"), streamOf(writesA, "stderr"), `${where}: stderr besides its own words`);
  assert.equal(outB, outA, `${where}: stdout besides its own words`);
}

/** The files and the rights after the two versions, where one of them differs. What the registry holds is judged by itself. */
function otherFiles(where: string, rule: Rule, command: string, a: ShotNow, b: ShotNow): void {
  if (rule.failedLines) {
    // 0.14.0 takes everything away again and 0.14.1 leaves it, so `compareStart` holds what stays against an install that ends well.
    assert.equal(allow(rule, command, "failed-lines"), true, `${where}: files of a failed install`);
  } else if (a.code === 3010 || b.code === 3010) {
    assert.equal(allow(rule, command, "3010"), true, `${where}: files after restart half`);
  } else if (a.rights !== b.rights && recordRightsOnly(a.rights, b.rights)) {
    assert.equal(allow(rule, command, "record-rights"), true, `${where}: record rights`);
    assert.deepEqual(b.files, a.files, `${where}: files`);
  } else if (allow(rule, command, "lock-not-ours") || allow(rule, command, "other-description") || allow(rule, command, "account-by-description") || allow(rule, command, "75") || allow(rule, command, "lock-busy") || allow(rule, command, "unread-account")) {
    // One of the two went on, and the other refused. What stands afterwards is that of the two answers.
    assert.notEqual(a.code, b.code, `${where}: the same code, and other files`);
  } else if (a.rights.replaceAll("S-1-5-21-6", "S-1-5-21-5") === b.rights.replaceAll("S-1-5-21-6", "S-1-5-21-5") && a.rights !== b.rights) {
    assert.equal(allow(rule, command, "new-account"), true, `${where}: new account`);
    assert.equal(
      JSON.stringify(b.files).replaceAll("S-1-5-21-6", "S-1-5-21-5"),
      JSON.stringify(a.files).replaceAll("S-1-5-21-6", "S-1-5-21-5"),
      `${where}: files`,
    );
  } else {
    assert.deepEqual(b.files, a.files, `${where}: files`);
    assert.equal(b.rights, a.rights, `${where}: rights`);
  }
}

function sameShot(start: string, command: string, a: ShotNow, b: ShotNow, oldPath: string, newPath: string, listOn: boolean, rule?: Rule, phase: "first" | "last" = "last"): void {
  const writesA = a.writes.map(([stream, text]) => [stream, replaceSource(text, oldPath, "<product>")] as const);
  const writesB = b.writes.map(([stream, text]) => [stream, replaceSource(text, newPath, "<product>")] as const);
  const where = `${start} ${command}`;
  const textA = textOf(writesA);
  const textB = textOf(writesB);
  if (listOn && rule) {
    if (phase === "first") {
      assert.equal(b.code, 3010, `${where}: first half ${b.code}\n${textB}`);
      assert.equal(textB.includes(QUIET_LINE), false, `${where}: QUIET line on the first half\n${textB}`);
      allow(rule, command, "3010");
    } else {
      assert.equal(b.code === 3010, false, `${where}: 3010 after the last run\n${textB}`);
      const wantQuiet = rule.firstHalf ? rule.quietLast : rule.quietFirst;
      assert.equal(textB.includes(QUIET_LINE), wantQuiet, `${where}: QUIET line ${wantQuiet}\n${textB}`);
      if (wantQuiet) allow(rule, command, "quiet");
      if (command === "uninstall" && b.code === 0) assert.equal((JSON.parse(b.registry) as { K: unknown }).K, null, `${where}: K stays after a full uninstall`);
      if (rule.codeStands) {
        assert.equal(textB.includes("Save both lines first."), true, `${where}: code stands\n${textB}`);
        allow(rule, command, "code-stands");
      }
      assert.equal(textB.includes("Save the two lines below."), rule.failedLines, `${where}: failed lines ${rule.failedLines}\n${textB}`);
      if (rule.failedLines) {
        allow(rule, command, "failed-lines");
        assert.equal(b.account.exists, true, `${where}: a failed install left the account`);
        assert.equal(b.account.enabled, false, `${where}: a failed install left the account disabled`);
      }
    }
  }
  if (a.code !== b.code) {
    if (!listOn) assert.equal(a.code, b.code, `${where}: codes ${a.code} and ${b.code}`);
    else if (!rule) assert.equal(a.code, b.code, `${where}: codes ${a.code} and ${b.code}`);
    else if (a.code === 3010 || b.code === 3010) assert.equal(allow(rule, command, "3010"), true, `${where}: codes ${a.code} and ${b.code}`);
    else if (a.code === 75 || b.code === 75) {
      assert.equal(allow(rule, command, "75"), true, `${where}: codes ${a.code} and ${b.code}`);
      allow(rule, command, "lock-busy");
    } else if (textB.includes("is not of Verax") || rule.lockForeign) assert.equal(allow(rule, command, "lock-not-ours") || allow(rule, command, "lock-busy"), true, `${where}: codes ${a.code} and ${b.code}\n${textB}`);
    else if (textB.includes("neither its description nor the registry")) assert.equal(allow(rule, command, "other-description"), true, `${where}: codes ${a.code} and ${b.code}`);
    else if (textA.includes("no record of verax install matches") || rule.byDescription) assert.equal(allow(rule, command, "account-by-description"), true, `${where}: codes ${a.code} and ${b.code}`);
    else if (rule.unreadAccount) assert.equal(allow(rule, command, "unread-account"), true, `${where}: codes ${a.code} and ${b.code}`);
    else assert.equal(a.code, b.code, `${where}: codes ${a.code} and ${b.code}\n${JSON.stringify(writesA)}\n${JSON.stringify(writesB)}`);
  }
  if (JSON.stringify(writesA) !== JSON.stringify(writesB)) {
    if (listOn && rule) {
      if (textB.includes("To have the panel at this port")) allow(rule, command, "panel-look");
      if (textA.includes("--from-tarballs") && textB.includes("--from-tarballs")) allow(rule, command, "from-tarballs");
      if (textB.includes("Another verax install or uninstall is running.")) allow(rule, command, "lock-busy");
    }
    if (!listOn) assert.deepEqual(writesB, writesA, `${where}: streams`);
    else if (!rule) assert.deepEqual(writesB, writesA, `${where}: streams`);
    else if (textA.includes("upgrade is not needed") || textB.includes("If its install did not end well")) {
      assert.equal(allow(rule, command, "code-stands"), true, `${where}: code stands\n${textA}\n${textB}`);
    } else if (textB.includes("To have the panel at this port")) {
      assert.equal(allow(rule, command, "panel-look"), true, `${where}: panel look\n${textB}`);
    } else if (textB.includes(QUIET_LINE) && JSON.stringify(writesA) !== JSON.stringify(writesB) && textA.replace(QUIET_LINE, "") === textB.replace(`${QUIET_LINE}\n`, "").replace(QUIET_LINE, "")) {
      assert.equal(allow(rule, command, "quiet"), true, `${where}: QUIET\n${textB}`);
    } else if (textB.includes("Save the two lines below") || textB.includes("Save both lines first")) {
      assert.equal(allow(rule, command, "failed-lines") || allow(rule, command, "code-stands"), true, `${where}: failed lines\n${textB}`);
    } else if (a.code === 3010 || b.code === 3010 || textB.includes("Nothing has been removed")) {
      assert.equal(allow(rule, command, "3010"), true, `${where}: restart text\n${textA}\n${textB}`);
    } else if (a.code === 75 || b.code === 75 || textB.includes("Another verax install or uninstall is running")) {
      assert.equal(allow(rule, command, "75") || allow(rule, command, "lock-busy"), true, `${where}: lock\n${textB}`);
    } else if (textA.includes("--from-tarballs") && textB.includes("--from-tarballs")) {
      assert.equal(allow(rule, command, "from-tarballs"), true, `${where}: from-tarballs\n${textA}\n${textB}`);
    } else if (textB.includes("is not of Verax")) {
      assert.equal(allow(rule, command, "lock-not-ours"), true, `${where}: lock not ours\n${textB}`);
    } else if (textB.includes("neither its description nor the registry")) {
      assert.equal(allow(rule, command, "other-description"), true, `${where}: other description\n${textB}`);
    } else if (textA.includes("no record of verax install matches") || rule.byDescription) {
      assert.equal(allow(rule, command, "account-by-description"), true, `${where}: account by description\n${textA}\n${textB}`);
    } else if (rule.unreadAccount) {
      assert.equal(allow(rule, command, "unread-account"), true, `${where}: unread account\n${textA}\n${textB}`);
    } else if (textB.includes(QUIET_LINE) || rule.copies !== "") {
      if (textB.includes(QUIET_LINE)) assert.equal(allow(rule, command, "quiet"), true, `${where}: QUIET\n${textB}`);
      sameWordsBesidesItsOwn(where, rule, command, b.code, writesA, writesB);
    } else {
      assert.deepEqual(writesB, writesA, `${where}: streams`);
    }
  }
  if (JSON.stringify(a.files) !== JSON.stringify(b.files) || a.rights !== b.rights || a.registry !== b.registry) {
    if (!listOn) {
      assert.deepEqual(b.files, a.files, `${where}: files`);
      assert.equal(b.rights, a.rights, `${where}: rights`);
      assert.equal(b.registry, a.registry, `${where}: registry`);
    } else if (!rule) {
      assert.deepEqual(b.files, a.files, `${where}: files`);
      assert.equal(b.rights, a.rights, `${where}: rights`);
      assert.equal(b.registry, a.registry, `${where}: registry`);
    } else {
      if (a.registry !== b.registry) {
        assert.equal(allow(rule, command, "K") || allow(rule, command, "3010") || allow(rule, command, "failed-lines"), true, `${where}: registry\n${a.registry}\n${b.registry}`);
      }
      if (JSON.stringify(a.files) !== JSON.stringify(b.files) || a.rights !== b.rights) otherFiles(where, rule, command, a, b);
    }
  }
  const refused =
    listOn &&
    rule !== undefined &&
    ((rule.lockForeign && allow(rule, command, "lock-not-ours")) ||
      (rule.otherDescription && allow(rule, command, "other-description")) ||
      ((a.code !== b.code || a.account.exists !== b.account.exists || a.account.enabled !== b.account.enabled) && allow(rule, command, "account-by-description")) ||
      rule.lockBusy ||
      ((a.code === 3010 || b.code === 3010) && allow(rule, command, "3010")) ||
      (rule.newAccount && allow(rule, command, "new-account")) ||
      (rule.unreadAccount && allow(rule, command, "unread-account")) ||
      (rule.failedLines && allow(rule, command, "failed-lines")) ||
      (allow(rule, command, "order") && a.account.enabled !== b.account.enabled));
  if (!refused) {
    const heldOff =
      listOn &&
      rule !== undefined &&
      (rule.firstHalf || rule.quietFirst) &&
      command.startsWith("uninstall") &&
      b.code !== 0 &&
      b.account.exists &&
      !b.account.enabled;
    const keepDisabled =
      listOn &&
      rule !== undefined &&
      command === "uninstall --keep-state" &&
      a.account.enabled !== b.account.enabled &&
      (allow(rule, command, "keep-state-account") || heldOff);
    assert.deepEqual(
      { exists: b.account.exists, enabled: keepDisabled || heldOff ? a.account.enabled : b.account.enabled, description: b.account.description, sid: rule?.newAccount ? "sid" : b.account.sid },
      { exists: a.account.exists, enabled: a.account.enabled, description: a.account.description, sid: rule?.newAccount ? "sid" : a.account.sid },
      `${where}: account`,
    );
    if (heldOff && b.task.there) {
      assert.equal(b.task.enabled, false, `${where}: task still enabled after the stop`);
      assert.equal(b.task.runs, false, `${where}: task still running after the stop`);
    }
    assert.deepEqual(
      { there: b.task.there, enabled: heldOff ? a.task.enabled : b.task.enabled, runs: heldOff ? a.task.runs : b.task.runs },
      { there: a.task.there, enabled: a.task.enabled, runs: a.task.runs },
      `${where}: task`,
    );
    if (!heldOff) assert.deepEqual(b.program, a.program, `${where}: program`);
    if (!heldOff) assert.equal(b.left, a.left, `${where}: left over`);
    const stepPassword = listOn && rule !== undefined && (a.passwords !== b.passwords || a.secretAccount !== b.secretAccount || a.secretTask !== b.secretTask) && (allow(rule, command, "step-one-password") || allow(rule, command, "3010") || allow(rule, command, "keep-state-account"));
    if (a.passwords !== b.passwords) {
      if (!listOn) assert.equal(b.passwords, a.passwords, `${where}: password places`);
      else assert.equal(stepPassword, true, `${where}: password places ${a.passwords} / ${b.passwords}`);
    }
    if (!stepPassword) {
      assert.equal(b.secretAccount === a.secretAccount, true, `${where}: the password of the account differs at its place`);
      assert.equal(b.secretTask === a.secretTask, true, `${where}: the password of the task differs at its place`);
    }
  }
}

async function runOnce(on: Fake, argv: string[], product: Product, extra: Extra = {}): Promise<ShotNow> {
  const said = await on.run(argv, { ...extra, product });
  return take(on, said);
}

async function runNew(
  on: Fake,
  argv: string[],
  product: Product,
  extra: Extra = {},
): Promise<{ first: ShotNow; last: ShotNow; runs: number; firstEvents: string[]; lastEvents: string[]; firstReads: typeof story.reads; lastReads: typeof story.reads }> {
  let first: ShotNow | undefined;
  let last: ShotNow | undefined;
  let firstEvents: string[] = [];
  let lastEvents: string[] = [];
  let firstReads: typeof story.reads = [];
  let lastReads: typeof story.reads = [];
  let runs = 0;
  for (;;) {
    runs += 1;
    const numbered = product.version !== "0.14.0" && !on.safe().q;
    resetStory(numbered ? (runs === 1 ? "run-1" : runs === 2 ? "run-2" : "run-3") : "last");
    story.reads = [];
    story.events = [];
    const said = await on.run(argv, { ...extra, product });
    last = take(on, said);
    lastEvents = [...story.events];
    lastReads = [...story.reads];
    first ??= last;
    if (runs === 1) {
      firstEvents = lastEvents;
      firstReads = lastReads;
    }
    if (said.code !== 3010 || runs >= 4) return { first, last, runs, firstEvents, lastEvents, firstReads, lastReads };
    on.power.restart();
  }
}

type Start = {
  name: string;
  kind: string;
  command: string;
  argv: (on: Fake) => string[];
  make: (on: Fake, old: Product) => Promise<void>;
  extra?: Extra | ((on: Fake) => Extra);
};

async function withPair(body: (on: Fake, old: Product, empty: Shot) => Promise<void>): Promise<void> {
  patchStory();
  const old = await loadOld();
  whoIsWho(old, TREE_PRODUCT);
  const on = await windowsInstall({ panel: true });
  const empty = on.picture();
  try {
    await body(on, old, empty);
  } finally {
    story.on = false;
    await on.close();
  }
}

function extraOf(start: Start, on: Fake): Extra {
  return typeof start.extra === "function" ? start.extra(on) : (start.extra ?? {});
}

async function compareStart(on: Fake, old: Product, empty: Shot, start: Start, listOn: boolean): Promise<void> {
  await on.putBack(empty);
  patchStory();
  story.on = true;
  story.times = new Map();
  story.slots = [0, 0, 0, 0, 0];
  resetStory("start");
  await start.make(on, old);
  const picture = on.picture();
  const standing = { files: filesOf(on).filter(besidesLock), allFiles: filesOf(on), rights: rightsOf(on), registry: JSON.stringify(on.registry.now()) };
  const argv = start.argv(on);
  const held = existsSync(join(on.files, LOCK)) ? undefined : start.name === "held-lock" ? fs.openSync(join(on.files, LOCK), fs.constants.O_RDWR | fs.constants.O_CREAT | LOCK_EXCLUSIVE) : undefined;
  const holding = held !== undefined || (start.name === "held-lock" && existsSync(join(on.files, LOCK)));
  try {
    const rule = listOn ? await ruleOf(on, start, argv, extraOf(start, on), holding) : undefined;
    try {
      resetStory("last");
      story.reads = [];
      story.events = [];
      const oldShot = await runOnce(on, argv, old, watched(on, extraOf(start, on)));
      const oldReads = [...story.reads];
      const oldEvents = [...story.events];
      on.watch(null);
      const oldPicture = on.picture();

      let whole: ShotNow | undefined;
      if (rule?.failedLines) {
        await on.putBack(picture);
        resetStory("last");
        whole = await runOnce(on, argv, old, watched(on, { ...extraOf(start, on), fails: undefined }));
        on.watch(null);
        assert.equal(whole.code, 0, `${start.name} ${start.command}: 0.14.0 without the failure`);
      }

      await on.putBack(picture);
      resetStory("last");
      story.reads = [];
      story.events = [];
      const neu = await runNew(on, argv, TREE_PRODUCT, watched(on, extraOf(start, on)));
      on.watch(null);

      if (listOn && rule) {
        if (rule.firstHalf) assert.equal(neu.runs, 2, `${start.name} ${start.command}: the first half is followed by one restart`);
        else assert.equal(neu.runs, 1, `${start.name} ${start.command}: a restart without ONE or WAIT`);
      }
      if (neu.runs > 1) {
        sameShot(start.name, start.command, oldShot, neu.first, old.install, TREE_PRODUCT.install, listOn, rule, "first");
        assert.deepEqual(neu.first.files.filter(besidesLock), standing.files, `${start.name} ${start.command}: the half before the restart changed a file`);
        // An account that was made anew has another number, and the made-up Windows shows every right under the number of now.
        const byAccount = (rights: string): string => (rule?.newAccount ? rights.replaceAll("S-1-5-21-6", "S-1-5-21-5") : rights);
        assert.equal(byAccount(neu.first.rights), byAccount(standing.rights), `${start.name} ${start.command}: the half before the restart changed a right`);
        assert.equal(neu.first.version, "0.14.1");
        if (neu.first.code === 3010) stopNoted(`${start.name} ${start.command} first`, neu.first, true);
        if (neu.last.code === 0 && start.command === "uninstall --keep-state") {
          stopNoted(`${start.name} ${start.command} last`, neu.last, false);
          assert.deepEqual((JSON.parse(neu.last.registry) as { K: unknown }).K, (JSON.parse(neu.first.registry) as { K: unknown }).K, `${start.name} ${start.command}: the key is another one after the restart`);
        }
        stdoutAfterRun(`${start.name} ${start.command} first`, neu.first.writes);
        sameClockPlaces(`${start.name} first`, oldEvents, neu.firstEvents, oldReads, neu.firstReads);
      } else {
        sameClockPlaces(start.name, oldEvents, neu.lastEvents, oldReads, neu.lastReads);
      }
      if (whole) {
        assert.deepEqual(neu.last.files.filter(besidesLock), whole.files.filter(besidesLock), `${start.name} ${start.command}: a failed install left other files than one that ends well`);
        stopNoted(`${start.name} ${start.command}: a failed install`, neu.last, true);
        assert.equal(recordRightsOnly(whole.rights, neu.last.rights), true, `${start.name} ${start.command}: a failed install left other rights than one that ends well\n${whole.rights}\n${neu.last.rights}`);
      }
      // Whatever 0.14.1 refuses, it leaves the computer as it stood.
      const foreign = rule?.lockForeign === true && neu.last.code === 1;
      if (neu.runs === 1 && neu.last.code !== 0 && !rule?.failedLines) {
        if (foreign) assert.deepEqual(neu.last.files, standing.allFiles, `${start.name} ${start.command}: a refusal changed a file, or the one that is not of Verax`);
        else assert.deepEqual(neu.last.files.filter(besidesLock), standing.files, `${start.name} ${start.command}: a refusal changed a file`);
        assert.equal(neu.last.registry, standing.registry, `${start.name} ${start.command}: a refusal changed the registry`);
        assert.equal(neu.last.rights, standing.rights, `${start.name} ${start.command}: a refusal changed a right`);
      }
      sameShot(start.name, start.command, oldShot, neu.last, old.install, TREE_PRODUCT.install, listOn, rule, "last");
      stdoutAfterRun(`${start.name} ${start.command}`, neu.last.writes);
      if (listOn && rule?.recordRights && neu.last.code === 0) recordReadOnly(`${start.name} ${start.command}`, neu.last.rights);
      void oldPicture;
    } catch (err) {
      throw new Error(`${start.name} ${start.command}: ${(err as Error).message}`, { cause: err });
    }
  } finally {
    on.watch(null);
    if (held !== undefined) {
      fs.closeSync(held);
      rmSync(join(on.files, LOCK), { force: true });
    }
    story.on = false;
  }
}

const installOf = (on: Fake, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--no-panel", ...extra];
const panelOf = (on: Fake, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--panel-port", String(on.panelPort), ...extra];

async function healthy(on: Fake, old: Product): Promise<void> {
  const said = await on.run(installOf(on), { product: old });
  assert.equal(said.code, 0, said.err);
}

async function healthyNew(on: Fake): Promise<void> {
  const said = await runNew(on, installOf(on), TREE_PRODUCT);
  assert.equal(said.last.code, 0, said.last.writes.map((one) => one[1]).join(""));
}

async function stepOneUninstall(on: Fake): Promise<void> {
  await healthyNew(on);
  const said = await on.run(["uninstall"], { product: TREE_PRODUCT });
  assert.equal(said.code, 3010, said.err);
}

async function cutAt(on: Fake, argv: string[], product: Product, call: number): Promise<void> {
  let reached = 0;
  try {
    await on.run(argv, {
      product,
      cutAt: {
        call,
        event: () => {
          reached += 1;
        },
      },
    });
  } catch (err) {
    assert.equal((err as Error).message, SWITCHED_OFF);
  }
  assert.equal(reached, 1, "the cut did not happen");
  on.power.restart();
}

async function cutFile(on: Fake, argv: string[], product: Product, nth: number, how: "write" | "change"): Promise<void> {
  let seen = 0;
  let reached = 0;
  let shot: Shot | undefined;
  const hit = (): never => {
    if (reached === 0) {
      reached = 1;
      shot = on.picture();
    }
    throw Object.assign(new Error(SWITCHED_OFF), { code: "CUT" });
  };
  on.watch({
    write:
      how === "write"
        ? () => {
            seen += 1;
            if (seen >= nth) hit();
            return undefined;
          }
        : undefined,
    change:
      how === "change"
        ? () => {
            seen += 1;
            if (seen >= nth) hit();
            return undefined;
          }
        : undefined,
  });
  try {
    await on.run(argv, { product });
  } catch (err) {
    assert.equal((err as Error).message, SWITCHED_OFF);
  } finally {
    on.watch(null);
  }
  assert.equal(reached, 1, "the cut did not happen");
  assert.ok(shot);
  await on.putBack(shot);
  on.power.restart();
}

const STARTS: Start[] = [
  { name: "nothing", kind: "empty", command: "install", argv: (on) => installOf(on), make: async () => undefined },
  { name: "nothing", kind: "empty", command: "install --force", argv: (on) => installOf(on, ["--force"]), make: async () => undefined },
  { name: "nothing", kind: "empty", command: "uninstall", argv: () => ["uninstall"], make: async () => undefined },
  { name: "nothing", kind: "empty", command: "uninstall --keep-state", argv: () => ["uninstall", "--keep-state"], make: async () => undefined },
  { name: "nothing-panel", kind: "empty-panel", command: "install", argv: (on) => panelOf(on), make: async () => undefined },
  { name: "healthy", kind: "healthy", command: "install", argv: (on) => installOf(on), make: healthy },
  { name: "healthy", kind: "healthy", command: "uninstall --keep-state", argv: () => ["uninstall", "--keep-state"], make: healthy },
  { name: "healthy", kind: "healthy", command: "uninstall", argv: () => ["uninstall"], make: healthy },
  {
    name: "kept",
    kind: "kept",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: old })).code, 0);
    },
  },
  {
    name: "kept",
    kind: "kept",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: old })).code, 0);
    },
  },
  {
    name: "cut-install",
    kind: "cut",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await cutAt(on, installOf(on), old, 3);
    },
  },
  {
    name: "cut-uninstall",
    kind: "cut",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      await cutAt(on, ["uninstall"], old, 2);
    },
  },
  {
    name: "cut-before-settings",
    kind: "cut-settings",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await cutAt(on, installOf(on), old, 1);
      await cutAt(on, ["uninstall"], old, 1);
    },
  },
  {
    name: "failed-0141",
    kind: "failed",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on) => {
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(installOf(on), { product: TREE_PRODUCT });
      assert.notEqual(failed.code, 0, failed.err);
    },
  },
  {
    name: "fail-enable",
    kind: "fail-enable",
    command: "install",
    argv: (on) => installOf(on),
    extra: { fails: (_, argv) => argv.join("\n").includes("Enable-LocalUser") },
    make: async () => undefined,
  },
  {
    name: "wait",
    kind: "wait",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
    },
  },
  {
    name: "after-restart",
    kind: "quiet",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
      on.power.restart();
    },
  },
  {
    name: "stopped",
    kind: "stopped",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      on.stop();
    },
  },
  {
    name: "deleted-task",
    kind: "deleted-task",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      on.stop();
    },
  },
  {
    name: "deleted-account",
    kind: "deleted-account",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      on.accounts.remove();
    },
  },
  {
    name: "busy-lock",
    kind: "lock",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      mkdirSync(join(on.files, LOCK), { recursive: true });
    },
  },
  {
    name: "lock-taken",
    kind: "lock-taken",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      writeFileSync(join(on.files, LOCK), "taken");
    },
  },
  {
    name: "named-port-and-roots",
    kind: "refusal",
    command: "install",
    argv: (on) => installOf(on),
    extra: { machineRoots: "product", portFree: async () => false, fails: (_, argv) => argv[0]?.toLowerCase().includes("reg.exe") === true },
    make: async () => undefined,
  },
  {
    name: "not-elevated",
    kind: "not-elevated",
    command: "install",
    argv: (on) => installOf(on),
    extra: { elevated: () => false },
    make: async () => undefined,
  },
  {
    name: "bad-flag",
    kind: "bad-flag",
    command: "install",
    argv: () => ["install", "--no-such"],
    make: async () => undefined,
  },
  {
    name: "no-profile",
    kind: "no-profile",
    command: "install",
    argv: (on) => installOf(on),
    extra: { env: { USERPROFILE: "" } },
    make: async () => undefined,
  },
  {
    name: "roots-unread",
    kind: "roots",
    command: "install",
    argv: (on) => installOf(on),
    extra: { machineRoots: "product", fails: (_, argv) => argv[0]?.toLowerCase().includes("reg.exe") === true },
    make: async () => undefined,
  },
  {
    name: "kept-no-force",
    kind: "kept-no-force",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: old })).code, 0);
    },
  },
  {
    name: "task-alone",
    kind: "task-alone",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      Object.assign(on.task, { there: true, enabled: true });
    },
  },
  {
    name: "foreign-file",
    kind: "foreign",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.codeDir, "company.txt"), "x");
    },
  },
  {
    name: "code-not-ours",
    kind: "code-not-ours",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      mkdirSync(on.codeDir, { recursive: true });
      writeFileSync(join(on.codeDir, "readme.txt"), "x");
    },
  },
  {
    name: "broken-record",
    kind: "record",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.root, "data", "Verax", "install.json"), "{");
    },
  },
  {
    name: "missing-record",
    kind: "record-missing",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      rmSync(join(on.root, "data", "Verax", "install.json"));
    },
  },
  {
    name: "env-without",
    kind: "env",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      rmSync(join(on.state, "verax.env"));
    },
  },
  {
    name: "unread-account",
    kind: "unread-account",
    command: "install",
    argv: (on) => installOf(on),
    extra: {
      fails: (_, argv) => {
        const text = argv.join(" ");
        return text.includes("VERAX_STOP_QUESTION") || text.includes("foreach ($user in Get-LocalUser)");
      },
    },
    make: async () => undefined,
  },
  {
    name: "uninstall-bad-flag",
    kind: "uninstall-flag",
    command: "uninstall",
    argv: () => ["uninstall", "--no-such"],
    make: async () => undefined,
  },
  {
    name: "panel-busy",
    kind: "panel-busy",
    command: "install",
    argv: (on) => ["install", "--port", String(on.port)],
    extra: () => {
      let seen = 0;
      return {
        portFree: async (port) => {
          if (port !== DEFAULT_PANEL_PORT) return true;
          seen += 1;
          return seen === 1;
        },
      };
    },
    make: async () => undefined,
  },
  {
    name: "named-port",
    kind: "named-port",
    command: "install",
    argv: (on) => installOf(on),
    extra: { portFree: async () => false },
    make: async () => undefined,
  },
  {
    name: "pair-elevated-port",
    kind: "pair",
    command: "install",
    argv: (on) => installOf(on),
    extra: { elevated: () => false, portFree: async () => false },
    make: async () => undefined,
  },
  {
    name: "k-without-v",
    kind: "k-without-v",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      await stepOneUninstall(on);
      on.registry.remove("V");
    },
  },
  {
    name: "other-description",
    kind: "description",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      on.account.description = "somebody else";
    },
  },
  {
    name: "from-tarballs",
    kind: "from-tarballs",
    command: "install",
    argv: (on) => installOf(on, ["--from-tarballs", relative(process.cwd(), join(on.root, "packs"))]),
    make: async (on, old) => {
      mkdirSync(join(on.root, "packs"), { recursive: true });
      writeFileSync(join(on.root, "packs", "body.tgz"), "x");
      await healthy(on, old);
    },
  },
  {
    name: "held-lock",
    kind: "lock-held",
    command: "install",
    argv: (on) => installOf(on),
    make: async () => undefined,
  },
  {
    name: "failed-0141",
    kind: "failed",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on) => {
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(installOf(on), { product: TREE_PRODUCT });
      assert.notEqual(failed.code, 0, failed.err);
    },
  },
  {
    name: "foreign-state",
    kind: "foreign-state",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.state, "company.txt"), "x");
    },
  },
  {
    name: "foreign-root",
    kind: "foreign-root",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.root, "data", "Verax", "company.txt"), "x");
    },
  },
  {
    name: "link-state",
    kind: "link-state",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.state, "kept-link"), "junction");
    },
  },
  {
    name: "order-wait",
    kind: "order-wait",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.state, "kept-link"), "junction");
    },
  },
  {
    name: "env-there",
    kind: "env-there",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: healthy,
  },
  {
    name: "cut-install",
    kind: "cut",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await cutAt(on, installOf(on), old, 5);
    },
  },
  {
    name: "cut-uninstall",
    kind: "cut",
    command: "uninstall --keep-state",
    argv: () => ["uninstall", "--keep-state"],
    make: async (on, old) => {
      await healthy(on, old);
      await cutAt(on, ["uninstall"], old, 4);
    },
  },
  {
    name: "older-version",
    kind: "older",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      const file = join(on.root, "data", "Verax", "install.json");
      const marker = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      marker.version = "0.13.1";
      writeFileSync(file, `${JSON.stringify(marker)}\n`);
    },
  },
  {
    name: "newer-version",
    kind: "newer",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      const file = join(on.root, "data", "Verax", "install.json");
      const marker = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      marker.version = "0.15.0";
      writeFileSync(file, `${JSON.stringify(marker)}\n`);
    },
  },
  {
    name: "env-not-taken",
    kind: "env-not-taken",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.state, "verax.env"), "PATH=x\n");
    },
  },
  {
    name: "record-foreign",
    kind: "record-foreign",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      const file = join(on.root, "data", "Verax", "install.json");
      const marker = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      marker.accountSid = "S-1-5-21-99";
      writeFileSync(file, `${JSON.stringify(marker)}\n`);
    },
  },
  {
    name: "record-unread",
    kind: "record-unread",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      const file = join(on.root, "data", "Verax", "install.json");
      rmSync(file);
      mkdirSync(file);
    },
  },
  {
    name: "foreign-code",
    kind: "foreign-code",
    command: "install",
    argv: (on) => installOf(on),
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.codeDir, "company.txt"), "x");
    },
  },
  {
    name: "foreign-token",
    kind: "foreign-token",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      mkdirSync(on.tokenDir, { recursive: true });
      writeFileSync(join(on.tokenDir, "company.txt"), "x");
    },
  },
  {
    name: "link-root",
    kind: "link-root",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.root, "data", "Verax", "kept-link"), "junction");
    },
  },
  {
    name: "link-code",
    kind: "link-code",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.codeDir, "kept-link"), "junction");
    },
  },
  {
    name: "link-token",
    kind: "link-token",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on, old) => {
      await healthy(on, old);
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      mkdirSync(on.tokenDir, { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.tokenDir, "kept-link"), "junction");
    },
  },
  {
    name: "k-other-account",
    kind: "k-other-account",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
      on.registry.write("K", "Sid", "string", "S-1-5-21-99");
      on.registry.flush();
    },
  },
  {
    name: "k-other-password",
    kind: "k-other-password",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
      on.registry.write("K", "PasswordLastSet", "string", "1");
      on.registry.flush();
    },
  },
  {
    name: "settings-copy",
    kind: "settings-copy",
    command: "install --force",
    argv: (on) => installOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      writeFileSync(join(on.root, "data", "Verax", "verax.env.before-20261229T141500Z-0123456789abcdef"), "VERAX_PORT=1\n");
    },
  },
  {
    name: "wait-not-elevated",
    kind: "wait-refusal",
    command: "install",
    argv: (on) => installOf(on),
    extra: { elevated: () => false },
    make: async (on) => {
      await stepOneUninstall(on);
    },
  },
  {
    name: "quiet-not-elevated",
    kind: "quiet-refusal",
    command: "install",
    argv: (on) => installOf(on),
    extra: { elevated: () => false },
    make: async (on) => {
      await stepOneUninstall(on);
      on.power.restart();
    },
  },
  {
    name: "wait-bad-flag",
    kind: "wait-flag",
    command: "install",
    argv: () => ["install", "--no-such"],
    make: async (on) => {
      await stepOneUninstall(on);
    },
  },
  {
    name: "quiet-bad-flag",
    kind: "quiet-flag",
    command: "install",
    argv: () => ["install", "--no-such"],
    make: async (on) => {
      await stepOneUninstall(on);
      on.power.restart();
    },
  },
  {
    name: "wait-named-port",
    kind: "wait-port",
    command: "install",
    argv: (on) => installOf(on),
    extra: { portFree: async () => false },
    make: async (on) => {
      await stepOneUninstall(on);
    },
  },
  {
    name: "quiet-link-state",
    kind: "quiet-link",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await stepOneUninstall(on);
      on.power.restart();
      mkdirSync(join(on.root, "link-target"), { recursive: true });
      writeFileSync(join(on.root, "link-target", "x.txt"), "x");
      symlinkSync(join(on.root, "link-target"), join(on.state, "kept-link"), "junction");
    },
  },
  {
    name: "pair-flag-port",
    kind: "pair-flag-port",
    command: "install",
    argv: () => ["install", "--no-such"],
    extra: { portFree: async () => false },
    make: async () => undefined,
  },
  {
    name: "pair-profile-roots",
    kind: "pair-profile-roots",
    command: "install",
    argv: (on) => installOf(on),
    extra: { env: { USERPROFILE: "" }, machineRoots: "product", fails: (_, argv) => argv[0]?.toLowerCase().includes("reg.exe") === true },
    make: async () => undefined,
  },
  {
    name: "healthy-panel",
    kind: "healthy-panel",
    command: "install",
    argv: (on) => panelOf(on),
    make: healthy,
  },
  {
    name: "kept-panel",
    kind: "kept-panel",
    command: "install --force",
    argv: (on) => panelOf(on, ["--force"]),
    make: async (on, old) => {
      await healthy(on, old);
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: old })).code, 0);
    },
  },
  {
    name: "cut-step-one",
    kind: "cut-step-one",
    command: "uninstall",
    argv: () => ["uninstall"],
    make: async (on) => {
      await healthyNew(on);
      on.stopAt({ script: "account-off", operation: "set-password", how: "before" });
      const said = await on.run(["uninstall"], { product: TREE_PRODUCT });
      assert.notEqual(said.code, 0, said.err);
    },
  },
];

const FOUR: { command: string; argv: (on: Fake, start: Start) => string[] }[] = [
  { command: "install", argv: (on, start) => (start.command.includes("panel") || start.name.includes("panel") ? panelOf(on) : installOf(on, start.name === "from-tarballs" ? ["--from-tarballs", relative(process.cwd(), join(on.root, "packs"))] : [])) },
  { command: "install --force", argv: (on, start) => (start.command.includes("panel") || start.name.includes("panel") ? panelOf(on, ["--force"]) : installOf(on, ["--force", ...(start.name === "from-tarballs" ? ["--from-tarballs", relative(process.cwd(), join(on.root, "packs"))] : [])])) },
  { command: "uninstall", argv: () => ["uninstall"] },
  { command: "uninstall --keep-state", argv: () => ["uninstall", "--keep-state"] },
];

function withCommands(starts: Start[]): Start[] {
  const out: Start[] = [];
  for (const start of starts) {
    out.push(start);
    for (const one of FOUR) {
      if (one.command === start.command) continue;
      out.push({ ...start, command: one.command, argv: (on) => one.argv(on, start) });
    }
  }
  return out;
}

function beginStory(): void {
  patchStory();
  story.on = true;
  story.times = new Map();
  story.slots = [0, 0, 0, 0, 0];
  resetStory("start");
}

async function counted(on: Fake, argv: string[], product: Product, start: Shot): Promise<{ tools: number; writes: number; changes: number }> {
  beginStory();
  await on.putBack(start);
  let tools = 0;
  await on.run(argv, {
    product,
    seen: (_n, when) => {
      if (when === "before") tools += 1;
    },
  });
  beginStory();
  await on.putBack(start);
  let writes = 0;
  on.watch({
    write: () => {
      writes += 1;
      return undefined;
    },
  });
  try {
    await on.run(argv, { product });
  } finally {
    on.watch(null);
  }
  beginStory();
  await on.putBack(start);
  let changes = 0;
  on.watch({
    change: () => {
      changes += 1;
      return undefined;
    },
  });
  try {
    await on.run(argv, { product });
  } finally {
    on.watch(null);
  }
  return { tools, writes, changes };
}

async function cutStarts(on: Fake, old: Product, empty: Shot): Promise<Start[]> {
  const out: Start[] = [];
  await on.putBack(empty);
  beginStory();
  assert.equal((await on.run(installOf(on), { product: old })).code, 0);
  const install = await counted(on, installOf(on), old, empty);
  await on.putBack(empty);
  beginStory();
  assert.equal((await on.run(installOf(on), { product: old })).code, 0);
  const kept = on.picture();
  const uninstall = await counted(on, ["uninstall"], old, kept);
  const commands = FOUR;
  const add = (name: string, kind: string, make: Start["make"]) => {
    for (const one of commands) out.push({ name, kind, command: one.command, argv: (machine) => one.argv(machine, { name, kind, command: one.command, argv: () => [], make }), make });
  };
  for (let call = 0; call < install.tools; call += 1) {
    add(`cut-install-tool-${call}`, "cut-install-tool", async (machine, product) => {
      await cutAt(machine, installOf(machine), product, call);
    });
  }
  for (let nth = 1; nth <= install.writes; nth += 1) {
    add(`cut-install-write-${nth}`, "cut-install-write", async (machine, product) => {
      await cutFile(machine, installOf(machine), product, nth, "write");
    });
  }
  for (let nth = 1; nth <= install.changes; nth += 1) {
    add(`cut-install-change-${nth}`, "cut-install-change", async (machine, product) => {
      await cutFile(machine, installOf(machine), product, nth, "change");
    });
  }
  for (let call = 0; call < uninstall.tools; call += 1) {
    add(`cut-uninstall-tool-${call}`, "cut-uninstall-tool", async (machine, product) => {
      await healthy(machine, product);
      await cutAt(machine, ["uninstall"], product, call);
    });
  }
  for (let nth = 1; nth <= uninstall.changes; nth += 1) {
    add(`cut-uninstall-change-${nth}`, "cut-uninstall-change", async (machine, product) => {
      await healthy(machine, product);
      await cutFile(machine, ["uninstall"], product, nth, "change");
    });
  }
  await on.putBack(empty);
  beginStory();
  await cutAt(on, installOf(on), old, 1);
  const cut = on.picture();
  const after = await counted(on, ["uninstall"], old, cut);
  for (let call = 0; call < after.tools; call += 1) {
    add(`cut-before-settings-tool-${call}`, "cut-before-settings-tool", async (machine, product) => {
      await cutAt(machine, installOf(machine), product, 1);
      await cutAt(machine, ["uninstall"], product, call);
    });
  }
  await on.putBack(empty);
  return out;
}

async function everyStart(on: Fake, old: Product, empty: Shot): Promise<Start[]> {
  return [...withCommands(STARTS), ...(await cutStarts(on, old, empty))];
}

function chosen(starts: Start[]): Start[] {
  if (ALL) return starts;
  if (PART) {
    const [n, of] = PART.split("/").map(Number);
    assert.ok(n && of && n >= 1 && n <= of, PART);
    return starts.filter((_, i) => i % of === n - 1);
  }
  const seen = new Set<string>();
  return starts.filter((one) => {
    if (seen.has(one.kind)) return false;
    seen.add(one.kind);
    return true;
  });
}

describe("VERAX_BASE", { skip: ON_WINDOWS }, () => {
  it("VERAX_COMPARE=all or a part without VERAX_BASE ends red", { skip: Boolean(BASE) || (!ALL && !PART) }, () => {
    assert.fail("VERAX_BASE is not set: 0.14.0 is taken from that directory");
  });
});

describe("who is who", { skip: SKIP }, () => {
  it("the old files have the blob ids of a9072273, and the new install.ts has not", async () => {
    patchStory();
    const old = await loadOld();
    whoIsWho(old, TREE_PRODUCT);
    assert.throws(() => refuseSame(old, old), /the same sources/);
    assert.throws(() => refuseSame(TREE_PRODUCT, { ...TREE_PRODUCT }), /the same sources/);
    const again = await loadOld();
    assert.throws(() => refuseSame(old, again), /the same sources/);
  });
});

describe("the comparison by itself", { skip: SKIP }, () => {
  it("the same version twice from the same start shows no difference", { timeout: 180_000 }, () =>
    withPair(async (on, old, empty) => {
      for (const product of [old, TREE_PRODUCT]) {
        for (const start of chosen(STARTS)) {
          await on.putBack(empty);
          story.on = true;
          story.times = new Map();
          story.slots = [0, 0, 0, 0, 0];
          resetStory("start");
          await start.make(on, old);
          const picture = on.picture();
          const argv = start.argv(on);
          const answers = (): Extra => {
            const extra = extraOf(start, on);
            return { ...extra, portFree: portsOf(on, extra) };
          };
          resetStory("last");
          const a = product.version === "0.14.1" ? (await runNew(on, argv, product, answers())).last : await runOnce(on, argv, product, answers());
          await on.putBack(picture);
          resetStory("last");
          const b = product.version === "0.14.1" ? (await runNew(on, argv, product, answers())).last : await runOnce(on, argv, product, answers());
          sameShot(start.name, start.command, a, b, product.install, product.install, false);
        }
      }
      story.on = false;
    }));

  it("install --force over a kept state draws other nonce, token and keys than the start", { timeout: 180_000 }, () =>
    withPair(async (on, old) => {
      story.on = true;
      resetStory("start");
      assert.equal((await on.run(installOf(on), { product: old })).code, 0);
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: old })).code, 0);
      const nonce = existsSync(join(on.state, "install-health-nonce")) ? readFileSync(join(on.state, "install-health-nonce"), "utf8") : "";
      const token = namesUnder(on.state).find((name) => name.endsWith("agent.token"));
      const tokenBytes = token ? readFileSync(join(on.state, token), "utf8") : "";
      const jwks = namesUnder(on.state).find((name) => name.endsWith("jwks.json"));
      const jwksBytes = jwks ? readFileSync(join(on.state, jwks), "utf8") : "";
      resetStory("last");
      const said = await on.run(installOf(on, ["--force"]), { product: old });
      assert.equal(said.code, 0, said.err);
      const nonce2 = existsSync(join(on.state, "install-health-nonce")) ? readFileSync(join(on.state, "install-health-nonce"), "utf8") : "";
      const token2 = token ? readFileSync(join(on.state, token), "utf8") : "";
      const jwks2 = jwks ? readFileSync(join(on.state, jwks), "utf8") : "";
      assert.notEqual(nonce, "");
      assert.notEqual(nonce2, nonce);
      assert.notEqual(tokenBytes, "");
      assert.notEqual(token2, tokenBytes);
      assert.notEqual(jwksBytes, "");
      assert.notEqual(jwks2, jwksBytes);
      story.on = false;
    }));
});

describe("0.14.0 and 0.14.1 on the same starts", { skip: SKIP }, () => {
  it("each kind of start once, by default", { timeout: 180_000 }, () =>
    withPair(async (on, old, empty) => {
      const starts = chosen(STARTS);
      assert.ok(starts.length > 0);
      for (const start of starts) await compareStart(on, old, empty, start, true);
      await on.putBack(empty);
    }));

  it("every start, and each entry of the list was used", { skip: !ALL && "VERAX_COMPARE is not all", timeout: 1_800_000 }, () =>
    withPair(async (on, old, empty) => {
      for (const one of ALLOWED) one.used = false;
      const starts = await everyStart(on, old, empty);
      assert.ok(starts.length > STARTS.length);
      for (const start of starts) await compareStart(on, old, empty, start, true);
      assert.deepEqual(
        ALLOWED.filter((one) => !one.used).map((one) => one.what),
        [],
      );
    }));

  it("one part of the starts", { skip: !PART && "VERAX_PART is not set", timeout: 1_800_000 }, () =>
    withPair(async (on, old, empty) => {
      const starts = chosen(await everyStart(on, old, empty));
      assert.ok(starts.length > 0);
      for (const start of starts) await compareStart(on, old, empty, start, true);
    }));
});

describe("the port is said, and no lock was opened", { skip: SKIP }, () => {
  it("without the busy port the same start ends with the error about the directories", { timeout: 60_000 }, () =>
    withPair(async (on, old) => {
      const roots = await on.run(installOf(on), {
        product: old,
        machineRoots: "product",
        fails: (_, argv) => argv[0]?.toLowerCase().includes("reg.exe") === true,
      });
      assert.equal(roots.err.includes("could not be read") || roots.err.includes("ProgramData") || roots.err.includes("ProgramFiles"), true, roots.err);
      const said = await on.run(installOf(on), {
        product: TREE_PRODUCT,
        machineRoots: "product",
        portFree: async () => false,
        fails: (_, argv) => argv[0]?.toLowerCase().includes("reg.exe") === true,
      });
      assert.equal(said.err.startsWith("port-busy:"), true, said.err);
      assert.equal(existsSync(join(on.files, LOCK)), false);
    }));
});

describe("mixed versions", { skip: SKIP }, () => {
  it("keep-state of 0.14.1, install --force of 0.14.0, keep-state of 0.14.1", { timeout: 180_000 }, () =>
    withPair(async (on, old) => {
      const first = await runNew(on, installOf(on), TREE_PRODUCT);
      assert.equal(first.last.code, 0, "install 0.14.1");
      const kept = await runNew(on, ["uninstall", "--keep-state"], TREE_PRODUCT);
      assert.equal(kept.last.code, 0);
      const up = await on.run(installOf(on, ["--force"]), { product: old });
      assert.equal(up.code, 0, up.err);
      const again = await on.run(["uninstall", "--keep-state"], { product: TREE_PRODUCT });
      assert.equal(again.code, 3010, again.err);
      on.power.restart();
      assert.equal((await on.run(["uninstall", "--keep-state"], { product: TREE_PRODUCT })).code, 0);
    }));

  it("the same with a full uninstall of 0.14.0, then a clean install of 0.14.1", { timeout: 180_000 }, () =>
    withPair(async (on, old) => {
      assert.equal((await runNew(on, installOf(on), TREE_PRODUCT)).last.code, 0);
      assert.equal((await runNew(on, ["uninstall", "--keep-state"], TREE_PRODUCT)).last.code, 0);
      assert.equal((await on.run(installOf(on, ["--force"]), { product: old })).code, 0);
      assert.equal((await on.run(["uninstall"], { product: old })).code, 0);
      const clean = await on.run(installOf(on), { product: TREE_PRODUCT });
      assert.equal(clean.code, 0, clean.err);
    }));

  it("a failed install of 0.14.1, then each uninstall of 0.14.0, then an install of 0.14.1", { timeout: 180_000 }, () =>
    withPair(async (on, old, empty) => {
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(installOf(on), { product: TREE_PRODUCT });
      assert.notEqual(failed.code, 0, failed.err);
      const picture = on.picture();
      const kept = await on.run(["uninstall", "--keep-state"], { product: old });
      assert.equal(kept.code === 0 || kept.code === 78 || kept.code === 1, true, kept.err);
      await on.putBack(picture);
      const full = await on.run(["uninstall"], { product: old });
      assert.equal(full.code === 0 || full.code === 78 || full.code === 1, true, full.err);
      await on.putBack(empty);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      assert.notEqual((await on.run(installOf(on), { product: TREE_PRODUCT })).code, 0);
      await on.run(["uninstall"], { product: old });
      const again = await runNew(on, installOf(on), TREE_PRODUCT);
      assert.equal(again.last.code === 0 || again.last.code === 78, true, "install of 0.14.1 after 0.14.0 uninstall");
    }));
});

describe("the first start takes 45 s", { skip: SKIP }, () => {
  it("the install ends well, and the product waits 60 s", { timeout: 120_000 }, async () => {
    story.on = false;
    const on = await windowsInstall({ readyAfterMs: { health: 45_000, panel: 45_000 }, panel: true });
    try {
      const said = await runNew(on, ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)], TREE_PRODUCT, { healthTimeoutMs: "product" });
      assert.equal(said.last.code, 0, said.last.writes.map((one) => one[1]).join(""));
      const text = said.last.writes.map((one) => one[1]).join("") + said.first.writes.map((one) => one[1]).join("");
      assert.equal(text.includes("waiting for the body (40 s)"), true, text);
      const planned = planInstall("win32", { ProgramFiles: "C:\\Program Files", ProgramData: "C:\\ProgramData", USERPROFILE: "C:\\Users\\operator" }, {
        port: on.port,
        days: 30,
        force: false,
        execPath: "C:\\Program Files\\nodejs\\node.exe",
        bodyVersion: "0.14.1",
        npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
        stateExists: false,
        userSid: "S-1-5-21-1",
        panelPort: on.panelPort,
        panelRecord: { origin: `http://localhost:${on.panelPort}`, publicKey: { kty: "OKP", crv: "Ed25519", x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }, version: 1 },
        windowsMachineRoots: { programData: "C:\\ProgramData", programFiles: "C:\\Program Files" },
      });
      assert.equal(planned.ok, true, planned.ok ? "" : planned.message);
      if (!planned.ok) return;
      const health = planned.ops.find((op) => op.op === "wait-healthz");
      const panel = planned.ops.find((op) => op.op === "wait-panel");
      assert.ok(health && health.op === "wait-healthz");
      assert.ok(panel && panel.op === "wait-panel");
      assert.equal(health.timeoutMs, 60_000);
      assert.equal(panel.timeoutMs, 60_000);
    } finally {
      await on.close();
    }
  });
});
