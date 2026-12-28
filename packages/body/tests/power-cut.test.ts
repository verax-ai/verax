// Somebody is told that a passkey is out of use, that a pairing code is spent,
// that a policy is another one, or gets a row that new keys signed. A power cut
// right behind that must not take it back, and one at any earlier step must not
// leave a file that is half there. The body syncs what it writes, and the name
// it writes it under, before it goes on.
import assert from "node:assert/strict";
import fs, { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { makeHaltSwitch, markProcessHalted, operatorRemovalMark, persistHaltedSwitch, writeCanaryFile } from "@verax-ai/proxy";
import { haltForCanary, writeCanaryIncident } from "../../proxy/src/canary.ts";
import { RECORD_SIGNER } from "../../proxy/tests/helpers.ts";
import { type Files, type Kind, LEFT, moments } from "../../proxy/tests/power-cut.ts";
import { markAlarmDelivered, writeAlarmOutbox } from "../src/alarm-outbox.ts";
import { putBackAtomic, writeFileAtomic, writeNamed } from "../src/atomic-write.ts";
import { haltBody } from "../src/halt.ts";
import { raiseMemoryIntegrityIncident } from "../src/incidents.ts";
import { writeAgentTokenFile } from "../src/install.ts";
import { loadOrCreateSigners, writeNewKeys } from "../src/keys.ts";
import { raiseModelIncident } from "../src/model-incident.ts";
import { createModelGate, runModelPin } from "../src/model-pin.ts";
import { loadOrCreateWitnessKeys } from "../src/witness.ts";
import { removeCredential } from "../src/operator-credentials.ts";
import { consumePairing } from "../src/operator-pairing.ts";

const KEYS = ["record.private.pem", "record.public.pem"];

/** The disk fails when the names in `dir` are to reach it, and whoever writes there is told. */
function unnamed(dir: string, run: () => unknown): void {
  const { openSync } = fs;
  Object.assign(fs, {
    openSync: (...args: Parameters<typeof openSync>) => {
      if (args[0] === dir) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
      return openSync(...args);
    },
  });
  syncBuiltinESMExports();
  try {
    assert.throws(run, /EIO/);
  } finally {
    Object.assign(fs, { openSync });
    syncBuiltinESMExports();
  }
}

const ALARM = { payload: { eventId: "00000000-0000-4000-8000-000000000001", triggerCode: "memory-integrity-mismatch" }, sig: "AA" };
const BRAIN = { id: "b", label: "b", groupId: "g", kind: "worker", lastRunMs: 1, state: "live", model: { id: "local-1" } };
const ROSTER = JSON.stringify({ takenAtMs: 1, source: "test", groups: [{ id: "g", label: "G" }], agents: [BRAIN], orphans: [] });

/** Pins the model of `ROSTER`, and gives back the roster that names the pin. */
async function pinned(dir: string): Promise<string> {
  let said = "";
  assert.equal(await runModelPin({ file: join(dir, "roster.json"), brain: "b" }, { out: (line) => void (said += line), ask: async () => "yes" }), 0);
  return ROSTER.replace('"id":"local-1"', `"id":"local-1",${/"pin": "[^"]+"/.exec(said)![0]}`);
}

/**
 * `was`: what stands there before. `work`: what is done. `now`: what a start finds once that was told. `loose`: a file
 * that the next start writes again.
 */
const WRITTEN: { what: string; was: Record<string, string>; work: (dir: string) => unknown; now: Record<string, string | RegExp>; loose?: string }[] = [
  { what: "a file that is replaced", was: { "a.json": "old" }, work: (dir) => writeFileAtomic(join(dir, "a.json"), "new"), now: { "a.json": "new" } },
  { what: "a file that is put back", was: { "a.json": "new" }, work: (dir) => putBackAtomic(join(dir, "a.json"), { bytes: Buffer.from("old"), mode: 0o600 }), now: { "a.json": "old" } },
  { what: "a pairing code that is spent", was: { "operator-pairing.json": "{}" }, work: consumePairing, now: { "operator-pairing.json": /"hash":""/ } },
  {
    what: "a passkey that is taken out of use",
    was: { "operator-credentials.json": JSON.stringify({ credentials: [{ id: "one", publicKey: "AA", counter: 0, sub: "operator-1" }] }) },
    work: (dir) => assert.equal(removeCredential(dir, "one"), "removed"),
    // The name is the mark, whatever is in the file.
    now: { [`operator-removed/${operatorRemovalMark("one")}`]: /^/ },
  },
  {
    what: "new keys",
    was: {},
    work: (dir) => {
      fs.mkdirSync(join(dir, "keys"));
      assert.equal(writeNewKeys(KEYS.map((name) => [join(dir, "keys", name), name] as const)), true);
    },
    now: Object.fromEntries(KEYS.map((name) => [`keys/${name}`, name])),
  },
  { what: "a list of canaries", was: {}, work: (dir) => writeCanaryFile(dir, []), now: { "canaries.json": /"canaries":\[\]/ } },
  // The switch is an empty file: its name is all that it says.
  { what: "a halt", was: {}, work: (dir) => haltBody(dir, "operator-1", "cli"), now: { halted: "" } },
  {
    what: "a halt that the disk did not take at first",
    was: {},
    work: (dir) => {
      markProcessHalted(dir);
      assert.equal(persistHaltedSwitch(dir), true);
    },
    now: { halted: "" },
  },
  // The first time the file has its name, and the disk fails then. Who asks again is told that all is well.
  {
    what: "a halt that is asked for again",
    was: {},
    work: (dir) => {
      unnamed(dir, () => haltBody(dir, "operator-1", "cli"));
      haltBody(dir, "operator-1", "cli");
    },
    now: { halted: "" },
  },
  {
    what: "keys that the start before this one made",
    was: {},
    work: (dir) => {
      fs.mkdirSync(join(dir, "keys"));
      unnamed(join(dir, "keys"), () => loadOrCreateSigners(dir));
      loadOrCreateSigners(dir);
    },
    now: Object.fromEntries(KEYS.map((name) => [`keys/${name}`, /-----END/])),
  },
  // A new directory is a name in the one above it.
  { what: "a file in new directories", was: {}, work: (dir) => writeFileAtomic(join(dir, "a", "b", "c.json"), "new"), now: { "a/b/c.json": "new" } },
  { what: "a halt in a new directory", was: {}, work: (dir) => haltBody(join(dir, "state"), "operator-1", "cli"), now: { "state/halted": "" } },
  // Made by hand, or by a run that ended right there.
  { what: "a file in directories that it found", was: {}, work: (dir) => (fs.mkdirSync(join(dir, "a", "b"), { recursive: true }), writeFileAtomic(join(dir, "a", "b", "c.json"), "new")), now: { "a/b/c.json": "new" } },
  { what: "a halt in a directory that it found", was: {}, work: (dir) => (fs.mkdirSync(join(dir, "state")), haltBody(join(dir, "state"), "operator-1", "cli")), now: { "state/halted": "" } },
  { what: "a halt for a canary in a directory that it found", was: {}, work: (dir) => (fs.mkdirSync(join(dir, "state")), haltForCanary(join(dir, "state"), 1)), now: { "state/halted": "" } },
  // It ended right behind the switch, or the file, and the directory is as new as that.
  ...[
    { what: "a halt", again: (state: string) => haltBody(state, "operator-1", "cli") },
    { what: "a halt for a canary", again: (state: string) => haltForCanary(state, 1) },
    { what: "a halt that the body remembers", again: (state: string) => (markProcessHalted(state), assert.equal(persistHaltedSwitch(state), true)) },
  ].map(({ what, again }) => ({
    what: `${what} that ended in the middle, asked for again`,
    was: {},
    work: (dir: string) => (fs.mkdirSync(join(dir, "state")), makeHaltSwitch(join(dir, "state")), again(join(dir, "state"))),
    now: { "state/halted": "" },
  })),
  {
    what: "a file named by what it holds that ended in the middle, asked for again",
    was: {},
    work: (dir) => {
      const file = join(dir, "definitions", "ab.json");
      fs.mkdirSync(join(dir, "definitions"));
      fs.writeFileSync(`${file}.tmp`, Buffer.from("new"), { flush: true });
      fs.renameSync(`${file}.tmp`, file);
      assert.equal(writeNamed(file, Buffer.from("new")), true);
    },
    now: { "definitions/ab.json": "new" },
  },
  { what: "the keys of a new directory", was: {}, work: (dir) => loadOrCreateSigners(join(dir, "state")), now: Object.fromEntries(KEYS.map((name) => [`state/keys/${name}`, /-----END/])) },
  { what: "a file that is named by what it holds", was: {}, work: (dir) => assert.equal(writeNamed(join(dir, "definitions", "ab.json"), Buffer.from("new")), true), now: { "definitions/ab.json": "new" } },
  { what: "a file that another run named so", was: { "ab.json": "new" }, work: (dir) => assert.equal(writeNamed(join(dir, "ab.json"), Buffer.from("new")), true), now: { "ab.json": "new" } },
  { what: "the pin of a model", was: { "roster.json": ROSTER }, work: pinned, now: { "roster.json": ROSTER } },
  {
    what: "a model that a start looked at",
    was: { "roster.json": ROSTER },
    work: async (dir) => {
      fs.writeFileSync(join(dir, "roster.json"), Buffer.from(await pinned(dir)), { flush: true });
      await createModelGate({ inventoryFile: join(dir, "roster.json"), stateDir: join(dir, "state"), ...RECORD_SIGNER }).assertStart();
    },
    now: {},
    loose: "state/model-inventory.path",
  },
  { what: "an incident of a model", was: {}, work: (dir) => raiseModelIncident({ stateDir: dir, ...RECORD_SIGNER, brain: "b", code: "model-weights-changed:b", pinned: "p", measured: "m" }), now: {} },
  { what: "an incident of the memory", was: {}, work: (dir) => raiseMemoryIntegrityIncident({ stateDir: dir, ...RECORD_SIGNER, reason: "memory-integrity-mismatch" }), now: { halted: "" } },
  { what: "an alarm that waits", was: {}, work: (dir) => writeAlarmOutbox(dir, ALARM), now: { [`alarm-outbox/${ALARM.payload.eventId}.json`]: `${JSON.stringify(ALARM)}\n` } },
  { what: "an alarm that got through", was: {}, work: (dir) => markAlarmDelivered(dir, ALARM), now: {} },
  { what: "a canary that was seen", was: {}, work: (dir) => writeCanaryIncident(dir, { id: "c", where: "w", enforcement: "halt", observedAt: 1 }), now: {} },
  {
    what: "a halt for a canary that is asked for again",
    was: {},
    work: (dir) => {
      unnamed(dir, () => haltForCanary(dir, 1));
      haltForCanary(dir, 2);
    },
    now: { halted: "" },
  },
];

const texts = (files: Iterable<[string, Buffer]>): Record<string, string> => Object.fromEntries([...files].map(([name, bytes]): [string, string] => [name, bytes.toString()]).sort());

/** What each step leaves, and what stands there at the end. */
async function cut({ was, work }: Pick<(typeof WRITTEN)[number], "was" | "work">) {
  const dir = mkdtempSync(join(tmpdir(), "verax-body-cut-"));
  try {
    for (const [name, text] of Object.entries(was)) writeFileSync(join(dir, name), text);
    const seen = await moments(dir, {}, () => work(dir));
    const names = fs.readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((name) => fs.statSync(join(dir, name)).isFile());
    return { seen, there: texts(names.map((name) => [name.replaceAll("\\", "/"), fs.readFileSync(join(dir, name))])) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const says = (files: Files, name: string, text: string | RegExp): boolean => {
  const found = files.get(name)?.toString();
  return found !== undefined && (typeof text === "string" ? found === text : text.test(found));
};

describe("a power cut behind what the body writes", () => {
  for (const one of WRITTEN) {
    it(`${one.what}: there as soon as that was told, and never in part`, async () => {
      const { seen, there } = await cut(one);
      if (one.loose !== undefined) delete there[one.loose];
      for (const kind of Object.keys(LEFT) as Kind[]) {
        // Nothing that it left there needs luck, whatever its name is.
        const kept = texts(seen.at(-1)!.left[kind]);
        if (one.loose !== undefined) delete kept[one.loose];
        assert.deepEqual(kept, there, kind);
        for (const [name, text] of Object.entries(one.now)) {
          const last = seen.at(-1)!.left[kind];
          assert.ok(says(last, name, text), `${kind}: ${name} is ${JSON.stringify(last.get(name)?.toString())}`);
          for (const { step, left } of seen) {
            const before = one.was[name];
            const fine = left[kind].has(name) ? says(left[kind], name, text) || left[kind].get(name)!.toString() === before : before === undefined;
            assert.ok(fine, `${kind}, ${step}: ${name} is ${JSON.stringify(left[kind].get(name)?.toString())}`);
          }
        }
      }
    });
  }

  // Nobody was told anything while it is half there, and the next install writes it again.
  it("the token of an account is there as soon as that was told", async () => {
    const { seen } = await cut({ was: {}, work: (dir) => assert.deepEqual(writeAgentTokenFile(join(dir, ".verax"), join(dir, ".verax", "agent.token"), "new"), { ok: true }) });
    for (const kind of Object.keys(LEFT) as Kind[]) assert.deepEqual(texts(seen.at(-1)!.left[kind]), { ".verax/agent.token": "new" }, kind);
  });

  it("what another run left there is not taken for safe", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-body-left-"));
    const { symlinkSync } = fs;
    try {
      writeFileSync(join(dir, "ab.json"), "new");
      unnamed(dir, () => writeNamed(join(dir, "ab.json"), Buffer.from("new")));
      const keys = loadOrCreateWitnessKeys(dir);
      unnamed(join(dir, "keys"), () => loadOrCreateWitnessKeys(dir));
      assert.deepEqual(loadOrCreateWitnessKeys(dir), keys);
      // A link needs an administrator on Windows. Whatever stands for it here, its name is waited for.
      Object.assign(fs, { symlinkSync: (target: Buffer, path: string) => writeFileSync(path, target) });
      syncBuiltinESMExports();
      unnamed(dir, () => putBackAtomic(join(dir, "policy.json"), { link: Buffer.from("elsewhere") }));
    } finally {
      Object.assign(fs, { symlinkSync });
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a file beside the one that it was to replace is named when it stays", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-body-stays-"));
    const { renameSync, rmSync: remove } = fs;
    const { write } = process.stderr;
    let said = "";
    const refuse = (code: string) => (): never => {
      throw Object.assign(new Error(`${code}: refused`), { code });
    };
    Object.assign(fs, { renameSync: refuse("EIO"), rmSync: refuse("EBUSY") });
    syncBuiltinESMExports();
    process.stderr.write = ((text: string) => Boolean((said += text))) as typeof write;
    try {
      assert.throws(() => writeFileAtomic(join(dir, "key.pem"), "a key"), { code: "EIO" });
    } finally {
      process.stderr.write = write;
      Object.assign(fs, { renameSync, rmSync: remove });
      syncBuiltinESMExports();
    }
    const [left] = fs.readdirSync(dir);
    assert.equal(said, `verax: ${join(dir, left!)} could not be removed; take it away\n`);
    rmSync(dir, { recursive: true, force: true });
  });

  it("a halt is written before anything else, also where the name of its directory does not reach the disk", () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-body-halt-"));
    const dir = join(parent, "state");
    fs.mkdirSync(dir);
    const { openSync } = fs;
    const { write } = process.stderr;
    let [said, halted] = ["", [] as boolean[]];
    const refused = (fail: boolean): void => {
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof openSync>) => {
          if (args[0] !== parent) return openSync(...args);
          halted.push(fs.existsSync(join(dir, "halted")));
          if (fail) throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
          return openSync(...args);
        },
      });
      syncBuiltinESMExports();
    };
    process.stderr.write = ((text: string) => Boolean((said += text))) as typeof write;
    try {
      refused(true);
      assert.equal(haltBody(dir, "operator-1", "cli").halted, true);
      writeFileAtomic(join(dir, "a"), "new");
      // Said once: a body writes there with every call.
      assert.equal(said, `verax: the name of ${dir} may not be on the disk: Error: EIO: i/o error, open\n`);
      // It is tried again, and once it is there nobody asks again.
      refused(false);
      const looks = ["a", "b"].map((name) => (writeFileAtomic(join(dir, name), "new"), halted.length));
      assert.ok(halted.length > 1 && halted.every(Boolean), String(halted));
      assert.equal(looks[0], looks[1]);
      assert.equal(said.split("\n").length, 2);
    } finally {
      process.stderr.write = write;
      Object.assign(fs, { openSync });
      syncBuiltinESMExports();
      rmSync(parent, { recursive: true, force: true });
    }
  });

  it("a disk that fails at that sync is told of, and one that cannot sync a directory is not", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-body-cut-"));
    const { fsyncSync, openSync } = fs;
    const directory = openSync(process.execPath, "r");
    const failing = (code: string, opens = true): void => {
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof openSync>) => {
          if (args[0] !== dir) return openSync(...args);
          if (opens) return directory;
          throw Object.assign(new Error(code), { code });
        },
        fsyncSync: (fd: number) => {
          if (fd === directory) throw Object.assign(new Error(code), { code });
          fsyncSync(fd);
        },
        closeSync: (fd: number) => void (fd === directory || closeSync(fd)),
      });
      syncBuiltinESMExports();
    };
    const { closeSync } = fs;
    try {
      writeFileSync(join(dir, "operator-credentials.json"), JSON.stringify({ credentials: ["one", "two"].map((id) => ({ id, publicKey: "AA", counter: 0, sub: "operator-1" })) }));
      failing("EIO");
      // A directory for the marks whose own name is not safe goes again, and the mark is not made.
      assert.throws(() => removeCredential(dir, "one"), /EIO/);
      assert.equal(fs.existsSync(join(dir, "operator-removed")), false);
      Object.assign(fs, { openSync, fsyncSync, closeSync });
      syncBuiltinESMExports();
      assert.equal(removeCredential(dir, "two"), "removed");
      failing("EIO");
      assert.throws(() => writeFileAtomic(join(dir, "a.json"), "new"), /EIO/);
      // The mark stands there after the first of them, and whoever asks again wants to know that it stays there.
      for (let n = 0; n < 2; n += 1) assert.throws(() => removeCredential(dir, "one"), /EIO/);
      failing("EINVAL");
      assert.equal(removeCredential(dir, "one"), "already-removed");
      for (const code of ["EBADF", "EINVAL", "ENOSYS", "ENOTSUP"]) {
        failing(code);
        writeFileAtomic(join(dir, "a.json"), code);
      }
      // Windows opens no directory, and whoever makes the keys may not read the one above theirs.
      for (const code of ["EACCES", "EISDIR", "EPERM"]) {
        failing(code, false);
        writeFileAtomic(join(dir, "a.json"), code);
      }
    } finally {
      Object.assign(fs, { openSync, fsyncSync, closeSync });
      syncBuiltinESMExports();
      closeSync(directory);
    }
    assert.equal(fs.readFileSync(join(dir, "a.json"), "utf8"), "EPERM");
    rmSync(dir, { recursive: true, force: true });
  });
});
