/**
 * Two commands at the same moment on one state directory. The second one gets
 * its turn inside the first, at the call where it hurts: a plain race would
 * find these once in a thousand runs.
 */
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { runInitLocal } from "../packages/body/src/init-local.ts";
import { KeysPartialError, loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { listen } from "../packages/body/src/server.ts";
import { approvePolicyFile } from "./operator-door-fixture.ts";

const home = mkdtempSync(join(tmpdir(), "verax-two-at-once-"));
after(() => rmSync(home, { recursive: true, force: true }));

type Call = "mkdirSync" | "openSync" | "writeFileSync";

/** Runs `other` once, just before the first `call` on a path that `at` picks. */
async function meanwhile<T>(call: Call, at: (path: string) => boolean, other: () => void, run: () => T | Promise<T>): Promise<T> {
  const real = fs[call];
  let done = false;
  (fs as unknown as Record<string, unknown>)[call] = (...args: unknown[]) => {
    if (!done && typeof args[0] === "string" && at(args[0])) {
      done = true;
      other();
    }
    return (real as (...a: unknown[]) => unknown)(...args);
  };
  syncBuiltinESMExports();
  try {
    return await run();
  } finally {
    (fs as unknown as Record<string, unknown>)[call] = real;
    syncBuiltinESMExports();
    assert.ok(done, `${call} was never asked there`);
  }
}

async function init(dir: string): Promise<{ code: number; said: string }> {
  let said = "";
  const io = { stdout: { write: (s: string) => (said += s) }, stderr: { write: (s: string) => (said += s) } };
  return { code: await runInitLocal(["--local", dir], io), said };
}

describe("two commands at once on one state directory", () => {
  it("a setup that comes second leaves the files of the first", async () => {
    for (const part of ["", "local-issuer"]) {
      const dir = join(home, `second-${part || "state"}`);
      const theirs = join(dir, "local-issuer", "key.pem");
      const { code, said } = await meanwhile("mkdirSync", (path) => path === join(dir, part), () => {
        mkdirSync(join(dir, "local-issuer"), { recursive: true });
        writeFileSync(theirs, "theirs");
      }, () => init(dir));
      assert.notEqual(code, 0, said);
      assert.equal(readFileSync(theirs, "utf8"), "theirs", part || "the state directory");
      assert.deepEqual(readdirSync(dir), ["local-issuer"]);
    }
  });

  it("a setup that fails alone leaves nothing", async () => {
    const dir = join(home, "alone");
    let reached = false;
    const { code } = await meanwhile("writeFileSync", (path) => /agent\.token\.[^\\/]+\.tmp$/.test(path), () => {
      reached = true;
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    }, () => init(dir)).catch((err: Error) => ({ code: err.message }));
    assert.equal(reached, true);
    assert.notEqual(code, 0);
    assert.equal(existsSync(dir), false);
  });

  // Windows keeps the name of a removed file for as long as somebody reads it, and its directory is not empty until then.
  it("a setup that fails while a scanner still reads its files leaves nothing either", async () => {
    const dir = join(home, "scanned");
    const real = { rmSync: fs.rmSync, rmdirSync: fs.rmdirSync, writeFileSync: fs.writeFileSync };
    const held = { rmSync: 2, rmdirSync: 2 };
    for (const name of ["rmSync", "rmdirSync"] as const) {
      (fs as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
        if (held[name]-- > 0) throw Object.assign(new Error(name), { code: name === "rmSync" ? "EBUSY" : "ENOTEMPTY" });
        return (real[name] as (...a: unknown[]) => unknown)(...args);
      };
    }
    fs.writeFileSync = ((path: string, ...rest: unknown[]) => {
      if (/agent\.token\.[^\\/]+\.tmp$/.test(path)) throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      return (real.writeFileSync as (...a: unknown[]) => unknown)(path, ...rest);
    }) as typeof fs.writeFileSync;
    syncBuiltinESMExports();
    try {
      const { code, said } = await init(dir);
      assert.equal(code, 1);
      assert.match(said, /ENOSPC/);
    } finally {
      Object.assign(fs, real);
      syncBuiltinESMExports();
    }
    assert.ok(held.rmSync < 0 && held.rmdirSync < 0);
    assert.equal(existsSync(dir), false);
  });

  it("two bodies that start for the first time have the same keys, and the disk has them", async () => {
    const dir = join(home, "keys");
    const disk = (name: string) => readFileSync(join(dir, "keys", `${name}.pem`), "utf8");
    let first: ReturnType<typeof loadOrCreateSigners> | undefined;
    const second = await meanwhile("writeFileSync", (path) => path.includes("record.private.pem"), () => {
      first = loadOrCreateSigners(dir);
    }, () => loadOrCreateSigners(dir));
    assert.deepEqual(second, first);
    for (const who of ["record", "effect"] as const) {
      assert.equal(second[`${who}Signer`].privateKeyPem, disk(`${who}.private`));
      assert.equal(second[`${who}Signer`].publicKeyPem, disk(`${who}.public`));
    }
  });

  const names = ["record.private.pem", "record.public.pem", "effect.private.pem", "effect.public.pem"] as const;
  const held = (dir: string) => readdirSync(dir).sort().map((name) => [name, readFileSync(join(dir, name), "utf8")]);

  it("keys that stay partial are still refused, and nothing is written over them", () => {
    const partial = (at: string, lost: readonly string[], more: (dir: string) => void = () => undefined, keysDir?: string): void => {
      const dir = join(home, at);
      loadOrCreateSigners(dir, keysDir);
      const keys = keysDir ?? join(dir, "keys");
      for (const name of lost) rmSync(join(keys, name));
      more(dir);
      const before = held(keys);
      assert.throws(() => loadOrCreateSigners(dir, keysDir), KeysPartialError, at);
      assert.deepEqual(held(keys), before, at);
    };
    // Beside anything that was signed, the lost key is a loss that a person has to see.
    for (const signed of ["decisions.jsonl", "effects.jsonl", "starts.jsonl"]) {
      partial(`partial-${signed}`, ["effect.public.pem"], (dir) => writeFileSync(join(dir, signed), ""));
    }
    partial("partial-pieces", ["effect.private.pem", "effect.public.pem"], (dir) => mkdirSync(join(dir, "pieces")));
    // Not what a first start leaves: it writes them in one order.
    partial("partial-middle", ["effect.private.pem"]);
    partial("partial-first", ["record.private.pem"]);
    // A directory of the operator's own is theirs to put right.
    partial("partial-own", ["effect.public.pem"], undefined, join(home, "own-keys"));
    // A first file that is empty: no release has left one, and to take it away could hit another start's key.
    partial("partial-empty", names.slice(1), (dir) => writeFileSync(join(dir, "keys", names[0]), ""));
    // A first file with something in it that is no key.
    partial("partial-odd", names.slice(1), (dir) => writeFileSync(join(dir, "keys", names[0]), "not a key"));
  });

  it("a body starts on the keys that a first start left half written", async () => {
    const stateDir = join(home, "cut-body");
    loadOrCreateSigners(stateDir);
    const kept = readFileSync(join(stateDir, "keys", names[0]), "utf8");
    for (const name of names.slice(1)) rmSync(join(stateDir, "keys", name));
    const server = await listen({
      issuer: "http://127.0.0.1:9",
      jwksUrl: "http://127.0.0.1:9/jwks.json",
      audience: "http://127.0.0.1:9",
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile: approvePolicyFile(stateDir),
      tlsTerminated: false,
    });
    await new Promise((resolve) => server.close(resolve));
    assert.equal(readFileSync(join(stateDir, "keys", names[0]), "utf8"), kept);
    for (const name of names) assert.ok(existsSync(join(stateDir, "keys", name)), name);
  });

  it("a first start that was ended while it wrote its keys is finished by the next one, with the keys that are there", () => {
    for (let written = 1; written < names.length; written += 1) {
      const dir = join(home, `cut-${written}`);
      const first = loadOrCreateSigners(dir);
      for (const name of names.slice(written)) rmSync(join(dir, "keys", name));
      const second = loadOrCreateSigners(dir);
      assert.deepEqual(loadOrCreateSigners(dir), second);
      assert.equal(held(join(dir, "keys")).length, 4);
      assert.deepEqual(second.recordSigner, first.recordSigner);
      if (written > 2) assert.deepEqual(second.effectSigner, first.effectSigner);
      for (const { privateKeyPem, publicKeyPem } of [second.recordSigner, second.effectSigner]) {
        assert.equal(createPublicKey(privateKeyPem).export({ type: "spki", format: "pem" }), publicKeyPem);
      }
    }
  });
});
