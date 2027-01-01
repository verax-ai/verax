import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import fs from "node:fs";
import { createServer } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { operatorRemovalMark } from "@verax-ai/proxy";

import { keptSettingsRefusal, prepareSettings } from "../packages/body/src/env-upgrade.ts";
import { runOperator } from "../packages/body/src/operator-cli.ts";
import { PANEL_IDENTITY_FILE, PANEL_RECORD_FILE, panelIdentityBytes, panelPublicFromPrivate, readPanelRecord } from "../packages/body/src/panel-identity.ts";
import { type Extra, back, free, installed, stops, typedAgain, uninstalled, windowsInstall } from "./install-windows.ts";
import { freePort, V4 } from "./loopback-ports.ts";

function prepDir(): { dir: string; envPath: string; jwks: string } {
  const dir = mkdtempSync(join(tmpdir(), "verax-panel-prep-"));
  mkdirSync(join(dir, "local-issuer"), { recursive: true });
  writeFileSync(join(dir, "policy.json"), "{}\n");
  const jwks = join(dir, "local-issuer", "jwks.json");
  writeFileSync(jwks, '{"keys":[{"kty":"EC"}]}\n');
  return { dir, envPath: join(dir, "verax.env"), jwks };
}

function writeKeptEnv(dir: string, jwks: string, extra: string[] = []): void {
  writeFileSync(
    join(dir, "verax.env"),
    [
      "VERAX_ISSUER=verax-local",
      `VERAX_JWKS_FILE=${jwks}`,
      "VERAX_AUDIENCE=http://127.0.0.1:8801",
      `VERAX_STATE_DIR=${dir}`,
      `VERAX_POLICY_FILE=${join(dir, "policy.json")}`,
      "VERAX_BIND=127.0.0.1:8801",
      "VERAX_INSTALLED=1",
      ...extra,
      "",
    ].join("\n"),
  );
}

/** After a failed install from the enabling on: the two lines, with the restart that the first asks for. */
async function fromFailed(on: Awaited<ReturnType<typeof windowsInstall>>, install: string[]): Promise<void> {
  const first = await uninstalled(on, ["uninstall", "--keep-state"]);
  if (first.code === 3010) on.power.restart();
  if (first.code === 3010) assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0, first.err);
  else assert.equal(first.code, 0, first.err);
  const again = await installed(on, install.includes("--force") ? install : [...install, "--force"]);
  assert.equal(again.code, 0, again.err);
}

describe("prepareSettings panel flags", () => {
  it("opens 8790 on a new install, and a localhost door keeps the panel shut", () => {
    const { dir, envPath, jwks } = prepDir();
    try {
      const fresh = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: false,
        flags: {},
      });
      if (!fresh.ok) throw new Error(fresh.error);
      assert.equal(fresh.panelPort, 8790);
      assert.match(fresh.text, /VERAX_OPERATOR_PANEL_PORT=8790/);

      const door = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: false,
        flags: { operatorDoor: { origin: "http://localhost:18788", rpID: "localhost", bindHost: "127.0.0.1", bindPort: 18788, bothLoopbacks: true } },
      });
      if (!door.ok) throw new Error(door.error);
      assert.equal(door.panelPort, null);
      assert.equal(door.text.includes("VERAX_OPERATOR_PANEL_PORT"), false);

      const httpsDoor = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: false,
        flags: { operatorDoor: { origin: "https://localhost:18788", rpID: "localhost", bindHost: "127.0.0.1", bindPort: 18788, bothLoopbacks: true } },
      });
      if (!httpsDoor.ok) throw new Error(httpsDoor.error);
      assert.equal(httpsDoor.panelPort, null);

      const beside = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: false,
        flags: {
          panelPort: 18790,
          operatorDoor: { origin: "http://localhost:18788", rpID: "localhost", bindHost: "127.0.0.1", bindPort: 18788, bothLoopbacks: true },
        },
      });
      assert.equal(beside.ok, false);

      const both = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: false,
        flags: { port: 8790, operatorDoor: { origin: "https://approve.example", rpID: "approve.example", bindHost: "127.0.0.1", bindPort: 8791 } },
      });
      if (!both.ok) throw new Error(both.error);
      assert.deepEqual([both.panelPort, both.panelByDefault], [8792, true], "neither the service's port nor the door's");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps an upgrade shut unless the file or a flag opens the panel", () => {
    const { dir, envPath, jwks } = prepDir();
    try {
      writeKeptEnv(dir, jwks);
      const shut = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: true,
        flags: {},
      });
      if (!shut.ok) throw new Error(shut.error);
      assert.equal(shut.panelPort, null);

      writeKeptEnv(dir, jwks, ["VERAX_OPERATOR_PANEL_PORT=18790"]);
      const kept = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"),
        policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: true,
        flags: {},
      });
      if (!kept.ok) throw new Error(kept.error);
      assert.equal(kept.panelPort, 18790);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("an upgrade leaves a panel line it cannot read to the check, and a flag puts it right", () => {
    const { dir, envPath, jwks } = prepDir();
    const ask = (flags: { panelPort?: number | null }) =>
      prepareSettings({ envPath, stateDir: dir, codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"), localJwksFile: jwks, tokenFile: join(dir, "agent.token"), force: true, flags });
    try {
      writeKeptEnv(dir, jwks, ["VERAX_OPERATOR_PANEL_PORT=87900"]);
      const said = ask({});
      assert.match(said.ok ? "" : said.error, /VERAX_OPERATOR_PANEL_PORT needs a port from 1024 to 65535/);
      const moved = ask({ panelPort: 18790 });
      const shut = ask({ panelPort: null });
      if (!moved.ok || !shut.ok) throw new Error("refused");
      assert.deepEqual([moved.panelPort, moved.text.match(/PANEL_PORT/g)?.length], [18790, 1]);
      assert.deepEqual([shut.panelPort, shut.text.includes("PANEL_PORT"), shut.panelByDefault], [null, false, false]);
      // A door elsewhere is no door at localhost, whatever its path says.
      writeKeptEnv(dir, jwks, ["VERAX_OPERATOR_DOOR=https://approve.example", "VERAX_OPERATOR_BIND=127.0.0.1:19000"]);
      const beside = ask({ panelPort: 18790 });
      if (!beside.ok) throw new Error(beside.error);
      assert.deepEqual([beside.doorGoes, beside.door?.origin, beside.door?.bindPort], [false, "https://approve.example", 19000]);
      // Settings that fill the file to its limit are kept by an install without a flag, so the uninstall before it goes on.
      writeKeptEnv(dir, jwks, ["#"]);
      const small = ask({});
      if (!small.ok) throw new Error(small.error);
      writeKeptEnv(dir, jwks, [`#${"x".repeat(64 * 1024 - Buffer.byteLength(small.text))}`]);
      const whole = readFileSync(envPath, "utf8");
      // Its last line may have no end, and another port would give it one.
      for (const text of [whole, `${small.text}#${"x".repeat(64 * 1024 - 1 - Buffer.byteLength(small.text))}`]) {
        writeFileSync(envPath, text);
        const full = ask({});
        assert.equal(full.ok && Buffer.byteLength(full.text), 64 * 1024);
        assert.equal(ask({ panelPort: 18790 }).ok, false);
        assert.equal(keptSettingsRefusal({ envPath, stateDir: dir, codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"), localJwksFile: jwks, tokenFile: join(dir, "agent.token") }), null);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("drops both refused localhost door forms when --panel-port is given", () => {
    const { dir, envPath, jwks } = prepDir();
    try {
      for (const extra of [
        ["VERAX_OPERATOR_DOOR=http://localhost"],
        ["VERAX_OPERATOR_DOOR=http://localhost:18788", "VERAX_OPERATOR_BIND=127.0.0.1:19000"],
      ]) {
        writeKeptEnv(dir, jwks, extra);
        const refused = prepareSettings({
          envPath,
          stateDir: dir,
          codeRoot: join(tmpdir(), "verax-no-code"),
          policyFile: join(dir, "policy.json"),
          localJwksFile: jwks,
          tokenFile: join(dir, "agent.token"),
          force: true,
          flags: {},
        });
        assert.equal(refused.ok, false, extra.join(" "));
        if (!refused.ok) assert.match(refused.error, /--operator-door http:\/\/localhost:/);

        const opened = prepareSettings({
          envPath,
          stateDir: dir,
          codeRoot: join(tmpdir(), "verax-no-code"),
          policyFile: join(dir, "policy.json"),
          localJwksFile: jwks,
          tokenFile: join(dir, "agent.token"),
          force: true,
          flags: { panelPort: 18790 },
        });
        if (!opened.ok) throw new Error(`${extra.join(" ")}: ${opened.error}`);
        assert.equal(opened.panelPort, 18790);
        assert.equal(opened.doorGoes, true);
        assert.equal(opened.text.includes("VERAX_OPERATOR_DOOR"), false);
        assert.equal(opened.text.includes("VERAX_OPERATOR_BIND"), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("protected install panel", { skip: process.platform !== "win32" }, () => {
  it("opens the panel on a new install and writes the two identity files", async () => {
    const on = await windowsInstall();
    try {
      const said = await installed(on, ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)]);
      assert.equal(said.code, 0, said.err);
      assert.match(said.out, new RegExp(`panel http://localhost:${on.panelPort}`));
      assert.match(said.out, /In a normal window, type verax panel/);
      assert.equal(existsSync(join(on.state, PANEL_IDENTITY_FILE)), true);
      const record = readPanelRecord(join(on.tokenDir, PANEL_RECORD_FILE));
      assert.ok(record);
      assert.equal(record.origin, `http://localhost:${on.panelPort}`);
      const key = createPrivateKey(readFileSync(join(on.state, PANEL_IDENTITY_FILE), "utf8"));
      assert.deepEqual(record.publicKey, panelPublicFromPrivate(key));
      assert.match(readFileSync(join(on.state, "verax.env"), "utf8"), new RegExp(`VERAX_OPERATOR_PANEL_PORT=${on.panelPort}`));
    } finally {
      await on.close();
    }
  });

  it("picks the next free default port, and a named busy port writes nothing", async () => {
    const on = await windowsInstall();
    try {
      const busy = new Set([8790]);
      const said = await installed(on, ["install", "--port", String(on.port)], { ...({
        portFree: async (port) => !busy.has(port),
      }), second: {
        portFree: async (port) => !busy.has(port),
      } });
      assert.equal(said.code, 0, said.err);
      assert.match(said.out, /panel http:\/\/localhost:8791/);
      assert.match(readFileSync(join(on.state, "verax.env"), "utf8"), /VERAX_OPERATOR_PANEL_PORT=8791/);
    } finally {
      await on.close();
    }

    const named = await windowsInstall();
    try {
      const before = existsSync(named.state);
      const said = await installed(named, ["install", "--port", String(named.port), "--panel-port", String(named.panelPort)], { ...({
        portFree: async (port) => port !== named.panelPort,
      }), second: {
        portFree: async (port) => port !== named.panelPort,
      } });
      assert.equal(said.code, 78, said.err);
      assert.match(said.err, new RegExp(`port-busy:${named.panelPort}`));
      assert.equal(existsSync(named.state), before);
      assert.equal(existsSync(named.codeDir), false);
    } finally {
      await named.close();
    }
  });

  it("a panel that is not this install's undoes a first install whole, and an upgrade keeps no key of it", async () => {
    const seat: { panel?: boolean; answerIdentity?: boolean } = { answerIdentity: false };
    const on = await windowsInstall(seat);
    const install = ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)];
    try {
      const first = await installed(on, install, { ...({ healthTimeoutMs: 1_500 }), second: { healthTimeoutMs: 1_500 } });
      assert.equal(first.code, 1, first.err);
      assert.match(first.err, new RegExp(`install-panel-timeout:${on.panelPort}\n`));
      assert.equal(first.err.includes("It is not taken back."), true, first.err);
      assert.deepEqual([existsSync(join(on.data, "Verax")), existsSync(on.codeDir), on.account.enabled, on.task.runs], [true, true, false, false]);
      seat.answerIdentity = true;
      await fromFailed(on, install);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      seat.answerIdentity = false;
      const settings = readFileSync(join(on.state, "verax.env"), "utf8");
      const other = await freePort(on.port, on.panelPort);
      const upgrade = await installed(on, ["install", "--force", "--panel-port", String(other)], { healthTimeoutMs: 1_500, second: { healthTimeoutMs: 1_500 } });
      assert.equal(upgrade.code, 1, upgrade.err);
      assert.match(upgrade.err, new RegExp(`install-panel-timeout:${other}\n`));
      assert.equal(upgrade.err.includes("It is not taken back."), true, upgrade.err);
      assert.equal(existsSync(join(on.state, "policy.json")), true);
      // The settings of the failed install stay: the earlier text is in a copy, and the next install uses the file as it stands.
      assert.notEqual(readFileSync(join(on.state, "verax.env"), "utf8"), settings);
      assert.equal(upgrade.err.includes("This install wrote verax.env and has not put the earlier settings back."), true, upgrade.err);
      assert.deepEqual([existsSync(join(on.state, PANEL_IDENTITY_FILE)), existsSync(join(on.tokenDir, PANEL_RECORD_FILE))], [true, true]);
      assert.deepEqual([on.account.enabled, on.task.runs], [false, false]);
      assert.equal(upgrade.err.includes("EBUSY: resource busy or locked"), false, upgrade.err);

      // A failed install does not take the panel identity away. The same hold is put on the install that still removes it.
      seat.answerIdentity = true;
      await fromFailed(on, ["install", "--force", "--panel-port", String(other)]);
      const keptShut = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(keptShut.code, 0, keptShut.err);
      const { renameSync: rename, rmSync: remove } = fs;
      const holds = (step: string, at: string): void => {
        if (at.endsWith(PANEL_IDENTITY_FILE)) throw Object.assign(new Error(`EBUSY: resource busy or locked, ${step} '${at}'`), { code: "EBUSY" });
      };
      Object.assign(fs, {
        renameSync: (...args: Parameters<typeof rename>) => (holds("rename", String(args[0])), rename(...args)),
        rmSync: (...args: Parameters<typeof remove>) => (holds("unlink", String(args[0])), remove(...args)),
      });
      syncBuiltinESMExports();
      let held: Awaited<ReturnType<typeof installed>>;
      try {
        held = await installed(on, ["install", "--force", "--no-panel"]);
      } finally {
        Object.assign(fs, { renameSync: rename, rmSync: remove });
        syncBuiltinESMExports();
      }
      assert.equal(held.code, 1, held.err);
      assert.equal(existsSync(join(on.state, PANEL_IDENTITY_FILE)), true);
      assert.ok(held.err.includes(`verax install stopped: EBUSY: resource busy or locked, unlink '${join(on.state, PANEL_IDENTITY_FILE)}'`), held.err);
    } finally {
      await on.close();
    }
  });

  it("asks npm again when it could not check a signature, and never installs without a clean answer", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    try {
      for (const bad of [3, 2, 1]) {
        const asked: string[] = [];
        const done = await installed(on, install, { ...({
          fails: (command) => {
            asked.push(command);
            return command.includes("signatures") && asked.filter((one) => one.includes("signatures")).length <= bad;
          },
        }), second: {
          fails: (command) => {
            asked.push(command);
            return command.includes("signatures") && asked.filter((one) => one.includes("signatures")).length <= bad;
          },
        } });
        const audits = asked.filter((one) => one.includes("signatures"));
        assert.equal(done.code, bad === 3 ? 1 : 0, done.err);
        // The same question each time, and the packages are not fetched again for it.
        assert.deepEqual([audits.length, new Set(audits).size], [Math.min(bad + 1, 3), 1], done.err);
        assert.equal(asked.filter((one) => one.includes("--omit=dev")).length, 1);
        assert.equal(done.err.match(/npm could not confirm every signature; asking again \(\d of 3\)/g)?.length, Math.min(bad, 2), done.err);
        if (bad === 3) {
          assert.match(done.err, /npm exit 1/);
          assert.deepEqual([existsSync(on.codeDir), existsSync(join(on.data, "Verax")), on.account.exists], [false, false, false]);
          continue;
        }
        on.stop();
        for (const dir of [join(on.data, "Verax"), on.codeDir]) rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        on.account.exists = false;
      }
    } finally {
      await on.close();
    }
  });

  it("names the packages npm stumbled over, and does not ask an npm again that was stopped from outside", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    const audits = (asked: string[]) => asked.filter((one) => one.includes("signatures")).length;
    // As npm 10.9.3 prints it.
    const said = (name: string) => ({
      status: 1,
      stdout: `audited 109 packages in 3s\n\n1 package has an invalid attestation:\n\n${name} (https://registry.npmjs.org/)\n\nSomeone might have tampered with this package since it was published on the registry!\n\n`,
      stderr: "",
    });
    try {
      const names = ["re2js@2.8.7", "@cedulon/cose@0.19.0"];
      const asked: string[] = [];
      const failed = await installed(on, install, { ...({
        fails: (command) => (asked.push(command), command.includes("signatures") && said(names[audits(asked) - 1] ?? names[1]!)),
      }), second: {
        fails: (command) => (asked.push(command), command.includes("signatures") && said(names[audits(asked) - 1] ?? names[1]!)),
      } });
      assert.equal(failed.code, 1, failed.err);
      assert.match(failed.err, /npm could not confirm re2js@2\.8\.7; asking again \(2 of 3\)\nnpm could not confirm @cedulon\/cose@0\.19\.0; asking again \(3 of 3\)\n/);
      assert.match(failed.err, /might have tampered/);
      asked.length = 0;
      const stopped = await installed(on, install, { ...({
        fails: (command) => (asked.push(command), command.includes("signatures") && { status: null, stdout: "", stderr: "" }),
      }), second: {
        fails: (command) => (asked.push(command), command.includes("signatures") && { status: null, stdout: "", stderr: "" }),
      } });
      assert.equal(stopped.code, 1, stopped.err);
      assert.equal(audits(asked), 1);
      assert.deepEqual([existsSync(on.codeDir), existsSync(join(on.data, "Verax")), on.account.exists], [false, false, false]);
    } finally {
      await on.close();
    }
  });

  it("a first install that failed at any step can be typed again", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    try {
      const steps: string[] = [];
      const good = await installed(on, install, { ...({ fails: (command) => (steps.push(command), false) }), second: { fails: (command) => (steps.push(command), false) } });
      assert.equal(good.code, 0, good.err);
      const stuck: string[] = [];
      for (const [i, step] of steps.entries()) {
        on.stop();
        for (const dir of [join(on.data, "Verax"), on.codeDir]) rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        on.account.exists = false;
        const audit = step.includes("signatures");
        const fail = () => {
          let n = 0;
          return installed(on, install, { ...({ fails: (command) => n++ === i || (audit && command.includes("signatures")), healthTimeoutMs: 1_500 }), second: { fails: (command) => n++ === i || (audit && command.includes("signatures")), healthTimeoutMs: 1_500 } });
        };
        let failed = await fail();
        // A scanner's own copy of a file that was just removed can end the install before the step that is meant to fail.
        for (let tries = 0; tries < 5 && /\.tmp appeared in /i.test(failed.err); tries += 1) {
          await free(join(on.data, "Verax"));
          failed = await fail();
        }
        if (audit) assert.equal(failed.code, 1, failed.err);
        if (failed.code === 0) continue;
        // A scanner's own copy of a file that was just removed can be there at that moment.
        if (/ stays: \S+\.tmp /i.test(failed.err)) rmSync(join(on.data, "Verax"), { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        if (failed.err.includes("It is not taken back.")) {
          assert.equal(failed.code, 1, `${step}\n${failed.err}`);
          assert.deepEqual([existsSync(on.codeDir), existsSync(on.state), on.account.exists, on.account.enabled], [true, true, true, false], `${step}\n${failed.err}`);
          await fromFailed(on, install);
        } else {
          assert.deepEqual([existsSync(join(on.data, "Verax")), on.account.exists, on.task.there], [false, false, false], `${step}\n${failed.err}`);
          await free(join(on.data, "Verax"));
          const again = await installed(on, install, { as: "typedAgain" });
          if (again.code !== 0) stuck.push(`${step.slice(0, 200)} -> ${again.err}`);
        }
      }
      assert.deepEqual(stuck, []);
    } finally {
      await on.close();
    }
  });

  it("settings that somebody saves during a first install are kept where they do not stop the next one", async () => {
    const on = await windowsInstall();
    try {
      let saved = false;
      const failed = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (!command.includes("Register-ScheduledTask")) return false;
          writeFileSync(join(on.state, "verax.env"), "# mine\n");
          saved = true;
          return true;
        },
      }), second: {
        fails: (command) => {
          if (!command.includes("Register-ScheduledTask")) return false;
          writeFileSync(join(on.state, "verax.env"), "# mine\n");
          saved = true;
          return true;
        },
      } });
      on.stop();
      assert.equal(saved, true);
      assert.equal(failed.code, 1, failed.err);
      assert.equal(failed.err.includes("It is not taken back."), true, failed.err);
      assert.equal(readFileSync(join(on.state, "verax.env"), "utf8"), "# mine\n");
      assert.deepEqual(readdirSync(on.data).filter((name) => name.startsWith("Verax-kept.")), []);
      await fromFailed(on, ["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(readFileSync(join(on.state, "verax.env"), "utf8").includes("# mine"), true);
    } finally {
      await on.close();
    }
  });

  it("a file that another program puts there and takes away does not end the install, nor is it listed", async () => {
    const on = await windowsInstall();
    const theirs = join(on.codeDir, "scanned.tmp");
    const { readFileSync: read } = fs;
    let gone = false;
    const patched = fs as unknown as Record<string, unknown>;
    patched.readFileSync = (...args: Parameters<typeof read>) => {
      if (String(args[0]) === theirs && !gone) {
        gone = true;
        rmSync(theirs);
      }
      return read(...args);
    };
    syncBuiltinESMExports();
    try {
      const done = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (command.includes("signatures")) writeFileSync(theirs, "");
          return false;
        },
      }), second: {
        fails: (command) => {
          if (command.includes("signatures")) writeFileSync(theirs, "");
          return false;
        },
      } });
      assert.deepEqual([done.code, gone], [0, true], done.err);
      assert.doesNotMatch(readFileSync(join(on.codeDir, "MANIFEST.sha256"), "utf8"), /scanned/);
    } finally {
      patched.readFileSync = read;
      syncBuiltinESMExports();
      await on.close();
    }
  });

  it("a file that another program holds for a moment does not stay behind, and one it keeps does not undo the install", async () => {
    const on = await windowsInstall();
    const holders: ReturnType<typeof spawn>[] = [];
    // Opened without sharing, as a scanner does. It is let go after `ms`.
    const hold = (file: string, ms: number): void => {
      const script = `$f = [IO.File]::Open('${file}', 'OpenOrCreate', 'ReadWrite', 'None'); [IO.File]::WriteAllText('${file}.held', ''); Start-Sleep -Milliseconds ${ms}; $f.Close()`;
      holders.push(spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { stdio: "ignore", windowsHide: true }));
      const until = Date.now() + 20_000;
      while (!existsSync(`${file}.held`) && Date.now() < until) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      assert.equal(existsSync(`${file}.held`), true, "the file was not held");
    };
    try {
      let held = false;
      // Put there before the root was closed, and held by the program that put it there, while the root cannot be opened again.
      const theirs = join(on.data, "Verax", "install.json");
      const refused = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (!held && command.includes("/setowner")) {
            held = true;
            hold(theirs, 60_000);
          }
          return command.includes("/reset");
        },
      }), second: {
        fails: (command) => {
          if (!held && command.includes("/setowner")) {
            held = true;
            hold(theirs, 60_000);
          }
          return command.includes("/reset");
        },
      } });
      assert.equal(refused.code, 78, refused.err);
      assert.match(refused.err, /install\.json is not from this install and could not be moved away\. Remove .+Verax before the next install/);
      holders.pop()?.kill();
      rmSync(join(on.data, "Verax"), { recursive: true, force: true, maxRetries: 40, retryDelay: 100 });
      await free(join(on.data, "Verax"));
      // One that nobody holds gets another name, and is somebody's all the same.
      let put = false;
      const moved = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (!put && command.includes("/setowner")) writeFileSync(theirs, "theirs\n");
          put ||= command.includes("/setowner");
          return command.includes("/reset");
        },
      }), second: {
        fails: (command) => {
          if (!put && command.includes("/setowner")) writeFileSync(theirs, "theirs\n");
          put ||= command.includes("/setowner");
          return command.includes("/reset");
        },
      } });
      const kept = / is kept as (.+?): it is not from this install$/m.exec(moved.err)?.[1] ?? "";
      assert.deepEqual([moved.code, existsSync(theirs), readFileSync(kept, "utf8")], [78, false, "theirs\n"], moved.err);
      rmSync(join(on.data, "Verax"), { recursive: true, force: true, maxRetries: 40, retryDelay: 100 });
      held = false;
      const failed = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (!command.includes("signatures")) return false;
          if (!held) hold(join(on.codeDir, "scanned"), 1_500);
          held = true;
          return true;
        },
      }), second: {
        fails: (command) => {
          if (!command.includes("signatures")) return false;
          if (!held) hold(join(on.codeDir, "scanned"), 1_500);
          held = true;
          return true;
        },
      } });
      assert.equal(failed.code, 1, failed.err);
      assert.equal(held, true);
      assert.doesNotMatch(failed.err, /rm exit/);
      assert.deepEqual([existsSync(on.codeDir), existsSync(join(on.data, "Verax"))], [false, false]);
      held = false;
      const good = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (command) => {
          if (held || !command.includes("signatures")) return false;
          held = true;
          const temp = readdirSync(join(on.data, "Verax")).find((name) => name.startsWith("install-tmp-")) ?? "";
          hold(join(on.data, "Verax", temp, "scanned"), 30_000);
          return false;
        },
      }), second: {
        fails: (command) => {
          if (held || !command.includes("signatures")) return false;
          held = true;
          const temp = readdirSync(join(on.data, "Verax")).find((name) => name.startsWith("install-tmp-")) ?? "";
          hold(join(on.data, "Verax", temp, "scanned"), 30_000);
          return false;
        },
      } });
      assert.equal(good.code, 0, good.err);
      assert.match(good.err, /rm exit 1: /);
      assert.equal(existsSync(on.codeDir), true);
    } finally {
      for (const holder of holders) holder.kill();
      await on.close();
    }
  });

  it("an account that somebody else made after a stopped install is not taken over", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    const marker = join(on.data, "Verax", "install.json");
    try {
      const shots = await stops(on, install);
      // The root is this install's, and the account is not made yet.
      const early = shots.find(({ at, account }) => !account.exists && existsSync(join(at, "data", "Verax", "install.json")));
      assert.ok(early);
      await back(on, early);
      const said = readFileSync(marker, "utf8");
      assert.doesNotMatch(said, /createdAccount/);
      on.account.exists = true;
      const asked: string[] = [];
      const again = await installed(on, install, { ...({ fails: (command) => (asked.push(command), false) }), second: { fails: (command) => (asked.push(command), false) } });
      assert.equal(again.code, 78, again.err);
      assert.ok(again.err.includes("\nSet-LocalUser -Name verax-svc -Description 'Verax body service account'\n"), again.err);
      assert.deepEqual(asked.filter((command) => /LocalUser -Name 'verax-svc' -Password|\/delete/.test(command)), []);
      assert.equal(readFileSync(marker, "utf8"), said);
      const gone = await uninstalled(on, ["uninstall"]);
      assert.deepEqual([gone.code, on.account.exists], [78, true], gone.err);
      assert.ok(gone.err.includes("\nSet-LocalUser -Name verax-svc -Description 'Verax body service account'\n"), gone.err);
      // When it was the stopped install's after all, the two lines of the refusal are enough.
      await back(on, early);
      on.account.exists = false;
      const then = await installed(on, install);
      assert.equal(then.code, 0, then.err);
      assert.match(readFileSync(marker, "utf8"), new RegExp(`"createdAccount": true[^]+"accountSid": "${on.account.sid}"`));
      // The record outlives an uninstall, and the account it names does not.
      on.stop();
      const over = await uninstalled(on, ["uninstall"]);
      assert.deepEqual([over.code, on.account.exists], [0, false], over.err);
      assert.match(readFileSync(marker, "utf8"), /"createdAccount": true/);
      Object.assign(on.account, { exists: true, sid: "S-1-5-21-2" });
      asked.length = 0;
      const theirs = await installed(on, install, { ...({ fails: (command) => (asked.push(command), false) }), second: { fails: (command) => (asked.push(command), false) } });
      assert.equal(theirs.code, 78, theirs.err);
      assert.ok(theirs.err.includes("\nSet-LocalUser -Name verax-svc -Description 'Verax body service account'\n"), theirs.err);
      assert.deepEqual(asked.filter((command) => /LocalUser -Name 'verax-svc' -Password|\/delete/.test(command)), []);
      Object.assign(on.account, { exists: false, sid: "S-1-5-21-3" });
      const anew = await installed(on, install);
      assert.equal(anew.code, 0, anew.err);
      // An account that is made again has another number, and the record says that one.
      assert.notEqual(on.account.sid, "S-1-5-21-3");
      assert.match(readFileSync(marker, "utf8"), new RegExp(`"accountSid": "${on.account.sid}"`));
    } finally {
      await on.close();
    }
  });

  it("an install.json put there before the root is closed is not taken for this install's", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    const root = join(on.data, "Verax");
    const marker = join(root, "install.json");
    const planted = JSON.stringify({ version: "0.14.0", codeDir: on.codeDir, createdAccount: true, createdTask: true });
    try {
      // The root is closed after it, or a tool that closes it fails.
      for (const [when, breaks] of [["/setowner", false], ["/setowner", true], ["/inheritance:r", true]] as const) {
        let put = false;
        const failed = await installed(on, install, { ...({
          fails: (command) => {
            if (put || !command.includes(when)) return false;
            put = true;
            writeFileSync(marker, planted);
            mkdirSync(join(root, "state"));
            return breaks;
          },
        }), second: {
          fails: (command) => {
            if (put || !command.includes(when)) return false;
            put = true;
            writeFileSync(marker, planted);
            mkdirSync(join(root, "state"));
            return breaks;
          },
        } });
        assert.equal(failed.code, 78, failed.err);
        assert.equal(readFileSync(marker, "utf8"), planted);
        on.account.exists = true;
        const asked: string[] = [];
        const again = await installed(on, install, { ...({ fails: (command) => (asked.push(command), false) }), second: { fails: (command) => (asked.push(command), false) } });
        assert.equal(again.code, 78, `${when} ${breaks}: ${again.err}`);
        assert.ok(again.err.includes("\nSet-LocalUser -Name verax-svc -Description 'Verax body service account'\n"), again.err);
        const forced = await installed(on, [...install, "--force"], { fails: (command) => (asked.push(command), false), second: { fails: (command) => (asked.push(command), false) } });
        assert.equal(forced.code, 78, forced.err);
        const gone = await uninstalled(on, ["uninstall"], { fails: (command) => (asked.push(command), false), second: { fails: (command) => (asked.push(command), false) } });
        assert.equal(on.account.exists, true, gone.err);
        assert.deepEqual(asked.filter((command) => /LocalUser -Name 'verax-svc' -Password|\/setowner|\/grant|user\s+verax-svc\s+\/delete/i.test(command)), []);
        on.account.exists = false;
        rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        await free(root);
      }
      // The root cannot be opened again: then the file gets another name, and the next install finds none.
      let put = false;
      const shut = await installed(on, install, { ...({
        fails: (command) => {
          if (!put && command.includes("/setowner")) {
            put = true;
            writeFileSync(marker, planted);
            writeFileSync(join(root, "notes.txt"), "theirs");
          }
          return command.includes("/reset");
        },
      }), second: {
        fails: (command) => {
          if (!put && command.includes("/setowner")) {
            put = true;
            writeFileSync(marker, planted);
            writeFileSync(join(root, "notes.txt"), "theirs");
          }
          return command.includes("/reset");
        },
      } });
      assert.equal(shut.code, 78, shut.err);
      assert.doesNotMatch(shut.err, /could not be removed/);
      const [beside = "", ...others] = readdirSync(root).filter((name) => !name.endsWith(".tmp"));
      assert.match(beside, /^install\.json\.[0-9a-f]{8}$/);
      assert.deepEqual([others, readFileSync(join(root, beside), "utf8")], [["notes.txt"], planted]);
      assert.ok(shut.err.includes(`${marker} is kept as ${join(root, beside)}: it is not from this install\n`), shut.err);
      on.account.exists = true;
      const next = await installed(on, install);
      assert.equal(next.code, 78, next.err);
      assert.match(next.err, /Verax was not created by verax install/);
      on.account.exists = false;
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await free(root);
      // A directory of that name is nobody's record, and nothing in it is touched.
      put = false;
      const dir = await installed(on, install, { ...({
        fails: (command) => {
          if (!put && command.includes("/setowner")) {
            put = true;
            mkdirSync(marker);
            writeFileSync(join(marker, "notes.txt"), "theirs");
          }
          return command.includes("/reset");
        },
      }), second: {
        fails: (command) => {
          if (!put && command.includes("/setowner")) {
            put = true;
            mkdirSync(marker);
            writeFileSync(join(marker, "notes.txt"), "theirs");
          }
          return command.includes("/reset");
        },
      } });
      assert.equal(dir.code, 78, dir.err);
      assert.equal(readFileSync(join(marker, "notes.txt"), "utf8"), "theirs");
      assert.equal((await installed(on, install)).code, 78);
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await free(root);
      const good = await installed(on, install);
      assert.equal(good.code, 0, good.err);
    } finally {
      await on.close();
    }
  });

  it("an install that fails leaves what its task still needs, and names the command for an account that stays", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    const marker = join(on.data, "Verax", "install.json");
    const there = () => [existsSync(marker), on.task.there, on.account.exists, existsSync(on.codeDir), existsSync(on.state)];
    const failed = (refused: RegExp) => installed(on, install, { as: "typedAgain", ...({ fails: (blob) => blob.includes("Start-ScheduledTask") || refused.test(blob) }), second: { fails: (blob) => blob.includes("Start-ScheduledTask") || refused.test(blob) } });
    try {
      const asked: string[] = [];
      const started = await installed(on, install, {
        as: "typedAgain",
        fails: (blob) => (asked.push(blob), blob.includes("Start-ScheduledTask") || /user\nverax-svc\n\/delete$/.test(blob)),
        second: { fails: (blob) => blob.includes("Start-ScheduledTask") || /user\nverax-svc\n\/delete$/.test(blob) },
      });
      assert.equal(started.code, 1, started.err);
      assert.equal(started.err.includes("It is not taken back."), true, started.err);
      assert.equal(asked.some((blob) => /user\nverax-svc\n\/delete$/.test(blob)), false, asked.join("\n"));
      assert.deepEqual([existsSync(marker), on.task.there, on.account.exists, existsSync(on.codeDir), existsSync(on.state), on.account.enabled], [true, true, true, true, true, false], started.err);
      const heldDelete = await uninstalled(on, ["uninstall"], { fails: (blob) => /user\nverax-svc\n\/delete$/.test(blob), second: { fails: (blob) => /user\nverax-svc\n\/delete$/.test(blob) } });
      assert.equal(on.account.exists, true, heldDelete.err);
      assert.match(`${heldDelete.out}${heldDelete.err}`, /verax-svc/);
      on.account.exists = false;
      if (heldDelete.code === 3010) on.power.restart();
      const gone = await uninstalled(on, ["uninstall"]);
      if (gone.code === 3010) on.power.restart();
      assert.equal((await installed(on, install, { as: "typedAgain" })).code, 0);
      assert.equal((await uninstalled(on, ["uninstall"])).code, 0);
      for (const refused of [/\/DISABLE$/, /\/Delete\n/]) {
        const seen: string[] = [];
        const { code, err } = await installed(on, install, {
          as: "typedAgain",
          fails: (blob) => (seen.push(blob), blob.includes("Start-ScheduledTask") || refused.test(blob)),
          second: { fails: (blob) => blob.includes("Start-ScheduledTask") || refused.test(blob) },
        });
        assert.equal(code, 1, err);
        assert.equal(err.includes("It is not taken back."), true, err);
        if (refused.source.includes("Delete")) assert.equal(seen.some((blob) => /\/Delete\n/.test(blob)), false, seen.join("\n"));
        assert.deepEqual(there(), [true, true, true, true, true], err);
        const then = await uninstalled(on, ["uninstall"], { fails: (blob) => refused.test(blob), second: { fails: (blob) => refused.test(blob) } });
        if (then.code === 3010) on.power.restart();
        const after = await uninstalled(on, ["uninstall"]);
        if (after.code === 3010) on.power.restart();
        assert.deepEqual([on.task.there, on.account.exists, existsSync(on.codeDir), existsSync(on.state)], [false, false, false, false], `${then.err}${after.err}`);
      }
      assert.equal((await installed(on, install)).code, 0);
    } finally {
      await on.close();
    }
  });

  it("a task that was registered though the command for it failed is taken back", async () => {
    const on = await windowsInstall();
    try {
      const failed = await installed(on, ["install", "--port", String(on.port), "--no-panel"], { ...({
        fails: (blob) => {
          if (!blob.includes("Register-ScheduledTask")) return false;
          Object.assign(on.task, { there: true, enabled: true, runs: false });
          return true;
        },
      }), second: {
        fails: (blob) => {
          if (!blob.includes("Register-ScheduledTask")) return false;
          Object.assign(on.task, { there: true, enabled: true, runs: false });
          return true;
        },
      } });
      assert.equal(failed.code, 1, failed.err);
      assert.equal(failed.err.includes("It is not taken back."), true, failed.err);
      assert.deepEqual([on.task.there, on.task.enabled, on.account.exists, on.account.enabled, existsSync(on.codeDir)], [true, false, true, false, true], failed.err);
      await fromFailed(on, ["install", "--port", String(on.port), "--no-panel"]);
    } finally {
      await on.close();
    }
  });

  it("a file that is not this install's stays when a first install is taken back", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    const root = join(on.data, "Verax");
    const theirs = join(root, "notes.txt");
    try {
      // While the packages come, and in the moment before the root is closed to others.
      for (const [when, code] of [["audit", 1], ["/setowner", 78]] as const) {
        let put = false;
        const failed = await installed(on, install, { ...({
          fails: (command) => {
            if (!command.includes(when)) return false;
            if (!put) writeFileSync(theirs, "theirs");
            put = true;
            return when === "audit";
          },
        }), second: {
          fails: (command) => {
            if (!command.includes(when)) return false;
            if (!put) writeFileSync(theirs, "theirs");
            put = true;
            return when === "audit";
          },
        } });
        assert.equal(failed.code, code, failed.err);
        assert.deepEqual(readdirSync(root).filter((name) => !name.endsWith(".tmp")), ["notes.txt"], when);
        assert.equal(readFileSync(theirs, "utf8"), "theirs");
        assert.match(failed.err, /notes\.txt .+If nothing in it is yours, remove /);
        const refused = await installed(on, install);
        assert.equal(refused.code, 78);
        assert.match(refused.err, /If nothing in it is yours, remove it, then run the same command/);
        rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        await free(root);
      }
      const good = await installed(on, install);
      assert.equal(good.code, 0, good.err);
    } finally {
      await on.close();
    }
  });

  it("an upgrade that is taken back leaves the state it found, also when the disk could not look at it for a moment", async () => {
    const on = await windowsInstall();
    const look = fs.existsSync;
    try {
      const first = await installed(on, ["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(first.code, 0, first.err);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      writeFileSync(join(on.state, "decisions.jsonl"), "a row\n");
      const before = readdirSync(on.state).sort();
      // The directory is there for the plan. It cannot be looked at from the packages on, and the task does not start.
      let fetched = false;
      Object.assign(fs, { existsSync: (at: string) => !(fetched && at === on.state) && look(at) });
      syncBuiltinESMExports();
      const upgrade = await installed(on, ["install", "--force"], { ...({
        fails: (command) => {
          fetched ||= command.includes("--prefix");
          return command.includes("Start-ScheduledTask");
        },
      }), second: {
        fails: (command) => {
          fetched ||= command.includes("--prefix");
          return command.includes("Start-ScheduledTask");
        },
      } });
      Object.assign(fs, { existsSync: look });
      syncBuiltinESMExports();
      assert.deepEqual([upgrade.code, fetched], [1, true], upgrade.err);
      assert.equal(existsSync(on.state), true, "the state directory");
      assert.equal(readFileSync(join(on.state, "decisions.jsonl"), "utf8"), "a row\n");
      assert.deepEqual(readdirSync(on.state).sort(), before);
    } finally {
      Object.assign(fs, { existsSync: look });
      syncBuiltinESMExports();
      await on.close();
    }
  });

  it("an upgrade that is taken back leaves install.json as it was, and does not write over one that it cannot read", async () => {
    const on = await windowsInstall();
    const real = { openSync: fs.openSync, readFileSync: fs.readFileSync };
    try {
      const first = await installed(on, ["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(first.code, 0, first.err);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      const marker = join(on.data, "Verax", "install.json");
      for (const unread of [false, true]) {
        const before = readFileSync(marker, "utf8");
        // The plan has read it. From the packages on it cannot be read, or the task does not start.
        let fetched = false;
        for (const name of ["openSync", "readFileSync"] as const) {
          const call = real[name] as (...args: unknown[]) => unknown;
          (fs as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => {
            if (unread && fetched && args[0] === marker) throw Object.assign(new Error("EIO: i/o error, read"), { code: "EIO" });
            return call(...args);
          };
        }
        syncBuiltinESMExports();
        const upgrade = await installed(on, ["install", "--force"], {
          fails: (command) => {
            fetched ||= command.includes("--prefix");
            return command.includes("Start-ScheduledTask");
          },
          second: {
            fails: (command) => {
              fetched ||= command.includes("--prefix");
              return command.includes("Start-ScheduledTask");
            },
          },
        });
        Object.assign(fs, real);
        syncBuiltinESMExports();
        assert.deepEqual([upgrade.code, fetched], [1, true], upgrade.err);
        if (upgrade.err.includes("It is not taken back.")) {
          assert.equal(existsSync(marker), true, unread ? "unread" : "read");
          if (!unread) assert.equal(JSON.parse(readFileSync(marker, "utf8")).accountSid, on.account.sid);
          await fromFailed(on, ["install", "--force"]);
          const keptAgain = await uninstalled(on, ["uninstall", "--keep-state"]);
          assert.equal(keptAgain.code, 0, keptAgain.err);
        } else {
          assert.equal(existsSync(marker) && readFileSync(marker, "utf8"), before, unread ? "unread" : "read");
        }
      }
    } finally {
      Object.assign(fs, real);
      syncBuiltinESMExports();
      await on.close();
    }
  });

  it("a first install that was stopped at any step is finished by an uninstall and an install, also after an earlier uninstall", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--no-panel"];
    try {
      for (const before of [false, true]) {
        if (before) {
          // `install.json` stays, and names the account that went with the uninstall.
          const over = await uninstalled(on, ["uninstall"]);
          on.stop();
          assert.deepEqual([over.code, on.account.exists], [0, false], over.err);
          assert.match(readFileSync(join(on.data, "Verax", "install.json"), "utf8"), new RegExp(`"accountSid": "${on.account.sid}"`));
        }
        const shots = await stops(on, install);
        // While the packages come, the file that says whose account this is already names it.
        const fetching = shots.find(({ step }) => step.includes("--prefix"));
        assert.match(readFileSync(join(fetching?.at ?? "", "data", "Verax", "install.json"), "utf8"), new RegExp(`"accountSid": "${fetching?.account.sid}"`));
        const stuck: string[] = [];
        const byHand: string[] = [];
        let byItself = 0;
        for (const shot of shots) {
          const { step } = shot;
          await back(on, shot);
          const again = await installed(on, install);
          if (again.code === 0) {
            byItself += 1;
            continue;
          }
          if (again.err.includes("If nothing in it is yours, remove it")) {
            // A scanner on this machine puts its own copy of a removed file there for a moment.
            assert.deepEqual(readdirSync(join(on.data, "Verax")).filter((name) => !name.endsWith(".tmp")), [], step);
            byHand.push(step);
            continue;
          }
          let gone = await uninstalled(on, ["uninstall"]);
          for (let n = 0; n < 5 && gone.err.includes(`${on.codeDir} stays: `); n += 1) {
            // The same copies, in a directory of the code that has nothing else in it.
            const names = existsSync(on.codeDir) ? readdirSync(on.codeDir) : [];
            assert.deepEqual(names.filter((name) => !name.endsWith(".tmp")), [], step);
            await new Promise((resolve) => setTimeout(resolve, 500));
            gone = await uninstalled(on, ["uninstall"]);
          }
          const then = await installed(on, install);
          if (gone.code !== 0 || then.code !== 0) stuck.push(`${step.slice(0, 200)} -> ${again.err} ${gone.err} ${then.err}`);
        }
        assert.deepEqual(stuck, []);
        assert.ok(byItself > 5, String(byItself));
        // Only while the empty root is being closed to others.
        assert.ok(byHand.length <= 3, byHand.join("\n"));
        if (!before) {
          await back(on, { ...shots[0]!, at: "" });
          const good = await installed(on, install);
          assert.equal(good.code, 0, good.err);
        }
      }
    } finally {
      await on.close();
    }
  });

  it("an upgrade that was stopped at any step is finished by the two commands", async () => {
    const on = await windowsInstall();
    const policy = join(on.state, "policy.json");
    const marker = join(on.data, "Verax", "install.json");
    try {
      const first = await installed(on, ["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(first.code, 0, first.err);
      const rules = readFileSync(policy, "utf8").replace("{", "{ ");
      writeFileSync(policy, rules);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      for (const shot of await stops(on, ["install", "--force"])) {
        const { step } = shot;
        await back(on, shot);
        const whose = (JSON.parse(readFileSync(marker, "utf8")) as { accountSid?: string }).accountSid;
        assert.equal(whose, on.account.sid, step);
        const down = await uninstalled(on, ["uninstall", "--keep-state"]);
        assert.equal(down.code, 0, `${step}: ${down.err}`);
        const up = await installed(on, ["install", "--force"]);
        assert.equal(up.code, 0, `${step}: ${up.err}`);
        assert.equal(readFileSync(policy, "utf8"), rules, step);
      }
    } finally {
      await on.close();
    }
  });

  it("turns the panel off and on, and keeps the service when the pairing step cannot print a code", async () => {
    const on = await windowsInstall();
    try {
      assert.equal((await installed(on, ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)])).code, 0);
      assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0);
      assert.equal(existsSync(join(on.state, PANEL_IDENTITY_FILE)), true);
      const shut = await installed(on, ["install", "--force", "--no-panel"]);
      assert.equal(shut.code, 0, shut.err);
      assert.equal(existsSync(join(on.state, PANEL_IDENTITY_FILE)), false);
      assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0);
      const still = await installed(on, ["install", "--force"], { ...({ portFree: async (port) => port !== 8790 }), second: { portFree: async (port) => port !== 8790 } });
      assert.ok(still.out.endsWith("The panel is shut, as it was. To open it, run uninstall --keep-state and then install --force --panel-port 8791.\n"), still.out);
      assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0);
      const again = await installed(on, ["install", "--force", "--panel-port", String(on.panelPort)]);
      assert.equal(again.code, 0, again.err);
      assert.equal(existsSync(join(on.state, PANEL_IDENTITY_FILE)), true);
      assert.match(again.out, /operator enroll --panel --state/);
      assert.equal(/\b\d{8}\b/.test(again.out), false);
    } finally {
      await on.close();
    }
  });

  it("prints the code at a terminal alone, and whatever goes wrong there leaves the install as it is", async () => {
    const on = await windowsInstall();
    const install = ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)];
    const again = async (extra: Extra) => {
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      const said = await installed(on, ["install", "--force"], { ...(extra), second: extra });
      assert.equal(said.code, 0, said.err);
      assert.equal(existsSync(on.codeDir), true);
      return said;
    };
    const command = `& "$env:ProgramFiles\\verax-cli\\verax.cmd" operator enroll --panel --state '${on.state}'`;
    try {
      const first = await installed(on, install, { ...({ terminal: true, enroll: { status: 0, stdout: "12345678\n", stderr: "the earlier pairing code no longer works\n" } }), second: { terminal: true, enroll: { status: 0, stdout: "12345678\n", stderr: "the earlier pairing code no longer works\n" } } });
      assert.equal(first.code, 0, first.err);
      assert.ok(first.out.endsWith(`the earlier pairing code no longer works\nYour pairing code for the panel, good for five minutes: 12345678\nFor another code: ${command}\n`), first.out);
      assert.deepEqual(first.asked.map((line) => line.replace(/^\S.*cli\.js /, "")), [`operator list --state ${on.state}`, `operator enroll --panel --state ${on.state}`]);
      const piped = await again({ terminal: false });
      assert.ok(piped.out.endsWith(`A pairing code for a new panel passkey, good for five minutes: ${command}\n`), piped.out);
      assert.equal(piped.asked.length, 1, "no code is made for a file or a log");
      for (const enroll of [{ status: 78, stdout: "", stderr: "nothing\u001b[2J answers\n" }, { status: null, stdout: "", stderr: "" }, { status: 0, stdout: "12345678 and more\n", stderr: "" }]) {
        const failed = await again({ terminal: true, enroll });
        assert.ok(failed.out.endsWith(`To make one, good for five minutes: ${command}\n`), failed.out);
        assert.doesNotMatch(failed.out, /12345678|\u001b/);
      }
      const passkeys = join(on.state, "operator-credentials.json");
      writeFileSync(passkeys, `${JSON.stringify({ credentials: [{ id: "panel-1", publicKey: "x", counter: 0, sub: "operator-1", for: "panel" }] })}\n`);
      const known = await again({ terminal: true });
      assert.ok(known.out.endsWith("Sign in at the panel with your passkey.\n"), known.out);
      writeFileSync(passkeys, "{");
      const broken = await again({ terminal: true });
      assert.match(broken.out, /No pairing code was made: credentials-unreadable:.*operator-credentials\.json\n/);
      assert.equal(broken.asked.length, 1);
    } finally {
      await on.close();
    }
  });

  it("the panel's flags are refused together with what they rule out, before any tool runs", async () => {
    const on = await windowsInstall();
    try {
      for (const [argv, why] of [
        [["--panel-port", "18790", "--no-panel"], /--panel-port and --no-panel cannot be used together/],
        [["--panel-port", "18790", "--operator-door", "http://localhost:18788"], /--panel-port opens the panel at localhost/],
        [["--panel-port", "18790", "--port", "18790"], /which --port has taken/],
        [["--panel-port", "80"], /from 1024 to 65535/],
      ] as const) {
        const said = await installed(on, ["install", ...argv]);
        assert.match(said.err, why);
        assert.deepEqual([said.code, existsSync(on.data)], [78, false]);
      }
    } finally {
      await on.close();
    }
  });

  it("still offers a panel code when only a door passkey or a removed panel passkey is there", async () => {
    const on = await windowsInstall();
    try {
      assert.equal((await installed(on, ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)])).code, 0);
      writeFileSync(
        join(on.state, "operator-credentials.json"),
        `${JSON.stringify({ credentials: [{ id: "door-1", publicKey: "x", counter: 0, sub: "operator-1" }] })}\n`,
      );
      assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0);
      const doorOnly = await installed(on, ["install", "--force", "--panel-port", String(on.panelPort)]);
      assert.equal(doorOnly.code, 0, doorOnly.err);
      assert.match(doorOnly.out, /operator enroll --panel --state/);

      writeFileSync(
        join(on.state, "operator-credentials.json"),
        `${JSON.stringify({ credentials: [{ id: "panel-1", publicKey: "x", counter: 0, sub: "operator-1", for: "panel" }] })}\n`,
      );
      mkdirSync(join(on.state, "operator-removed"), { recursive: true });
      writeFileSync(join(on.state, "operator-removed", operatorRemovalMark("panel-1")), "panel-1\n");
      assert.equal((await uninstalled(on, ["uninstall", "--keep-state"])).code, 0);
      const removed = await installed(on, ["install", "--force", "--panel-port", String(on.panelPort)]);
      assert.equal(removed.code, 0, removed.err);
      assert.match(removed.out, /operator enroll --panel --state/);
    } finally {
      await on.close();
    }
  });
});

describe("operator enroll --panel identity", () => {
  it("asks the installed panel before it writes a code, and leaves other enroll uses as they were", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-enroll-panel-"));
    const port = await freePort();
    const { makePanelIdentity, panelRecordText } = await import("../packages/body/src/panel-identity.ts");
    const made = makePanelIdentity();
    writeFileSync(join(dir, PANEL_IDENTITY_FILE), made.privateKeyPem);
    writeFileSync(
      join(dir, "verax.env"),
      `VERAX_INSTALLED=1\nVERAX_OPERATOR_PANEL_PORT=${port}\nVERAX_STATE_DIR=${dir}\n`,
    );
    writeFileSync(join(dir, PANEL_RECORD_FILE), panelRecordText({ origin: `http://localhost:${port}`, publicKey: made.publicKey, version: 1 }));
    const silent = await runOperator(["operator", "enroll", "--panel", "--state", dir]);
    assert.equal(silent, 78);
    // No code for a panel nobody vouches for.
    const refused = async (why: RegExp) => {
      const said: string[] = [];
      const stderr = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: string | Uint8Array) => (said.push(String(chunk)), true)) as typeof process.stderr.write;
      try {
        assert.equal(await runOperator(["operator", "enroll", "--panel", "--state", dir]), 78);
      } finally {
        process.stderr.write = stderr;
      }
      assert.match(said.join(""), why);
      assert.equal(existsSync(join(dir, "operator-pairing.json")), false);
    };
    const settings = readFileSync(join(dir, "verax.env"), "utf8");
    for (const [text, why] of [
      [`${settings}PATH=x\n`, /env file refuses PATH; no pairing code was written/],
      [`${settings}#${"x".repeat(70_000)}\n`, /larger than 64 KiB; no pairing code was written/],
      [settings.replace(/^VERAX_OPERATOR_PANEL_PORT.*\n/m, ""), /the panel of this service is shut; no pairing code/],
    ] as const) {
      writeFileSync(join(dir, "verax.env"), text);
      await refused(why);
    }
    writeFileSync(join(dir, "verax.env"), settings);
    rmSync(join(dir, PANEL_IDENTITY_FILE));
    await refused(/panel-identity\.pem cannot be read as an Ed25519 key; no pairing code/);
    writeFileSync(join(dir, PANEL_IDENTITY_FILE), made.privateKeyPem);

    let pem = makePanelIdentity().privateKeyPem;
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(chunk as Buffer));
      req.on("end", () => {
        const posted = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { nonce: string };
        const key = createPrivateKey(pem);
        const origin = `http://localhost:${port}`;
        const signature = sign(null, panelIdentityBytes({ nonce: posted.nonce, origin }), key).toString("base64url");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ signature }));
      });
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, V4, () => resolve());
    });
    // Another program at the panel's port, and then the panel.
    await refused(new RegExp(`what answers at http://localhost:${port} is not the panel of this service; no pairing code`));
    pem = made.privateKeyPem;
    const out: string[] = [];
    const stdout = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      out.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    try {
      const ok = await runOperator(["operator", "enroll", "--panel", "--state", dir]);
      assert.equal(ok, 0);
      assert.match(out.join("").trim(), /^\d{8}$/);
    } finally {
      process.stdout.write = stdout;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    const plain = mkdtempSync(join(tmpdir(), "verax-enroll-plain-"));
    try {
      const code = await runOperator(["operator", "enroll", "--state", plain]);
      assert.equal(code, 0);
    } finally {
      rmSync(plain, { recursive: true, force: true });
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
