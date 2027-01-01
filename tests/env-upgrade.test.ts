import { strict as assert } from "node:assert";
import { linkSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { loadEnvText } from "../packages/body/src/init-local.ts";
import { mergeEnvText, prepareSettings, readEnvFile } from "../packages/body/src/env-upgrade.ts";

const STATE = "/var/lib/verax";
const POLICY = "/var/lib/verax/policy.json";
const JWKS = "/var/lib/verax/local-issuer/jwks.json";

function baseEnv(extra: string[] = []): string {
  return [
    "VERAX_ISSUER=verax-local",
    `VERAX_JWKS_FILE=${JWKS}`,
    "VERAX_AUDIENCE=http://127.0.0.1:8801",
    `VERAX_STATE_DIR=${STATE}`,
    `VERAX_POLICY_FILE=${POLICY}`,
    "VERAX_BIND=127.0.0.1:8801",
    "VERAX_INSTALLED=1",
    "VERAX_AGENT_TOKEN_FILE=/home/runner/.verax/agent.token",
    ...extra,
    "",
  ].join("\n");
}

function wanted(over: Partial<Parameters<typeof mergeEnvText>[1]> = {}): Parameters<typeof mergeEnvText>[1] {
  return {
    stateDir: STATE,
    policyFile: POLICY,
    localJwksFile: JWKS,
    tokenFile: "/home/runner/.verax/agent.token",
    defaultPort: 8787,
    ...over,
  };
}

describe("mergeEnvText", () => {
  it("keeps comments, blank lines, export, quotes, and the last duplicate, and appends a given --port", () => {
    const old = [
      "# operator note",
      "",
      "export VERAX_DOWNSTREAM=/etc/verax/down.json",
      'VERAX_ALARM_RETRY_MS="1500"',
      "VERAX_BIND=127.0.0.1:8801",
      "VERAX_BIND=127.0.0.1:8801",
      "VERAX_AUDIENCE=http://127.0.0.1:8801",
      "",
    ].join("\n");
    const merged = mergeEnvText(old, wanted({ port: 8802 }));
    if ("error" in merged) throw new Error(merged.error);
    assert.equal(merged.text.includes("# operator note"), true);
    assert.equal(merged.text.includes("export VERAX_DOWNSTREAM=/etc/verax/down.json"), true);
    assert.equal(merged.text.includes('VERAX_ALARM_RETRY_MS="1500"'), true);
    assert.equal(merged.text.includes("VERAX_BIND=127.0.0.1:8801"), false);
    assert.match(merged.text, /VERAX_BIND=127\.0\.0\.1:8802/);
    assert.match(merged.text, /VERAX_AUDIENCE=http:\/\/127\.0\.0\.1:8802/);
    assert.ok(merged.replaced.includes("VERAX_BIND"));
    assert.ok(merged.replaced.includes("VERAX_AUDIENCE"));
  });

  it("leaves an unflagged file byte-identical except required missing lines", () => {
    const old = [
      "# keep me",
      "VERAX_ISSUER=verax-local",
      `VERAX_JWKS_FILE=${JWKS}`,
      "VERAX_AUDIENCE=http://127.0.0.1:8801",
      `VERAX_STATE_DIR=${STATE}`,
      `VERAX_POLICY_FILE=${POLICY}`,
      "VERAX_BIND=127.0.0.1:8801",
      "VERAX_DOWNSTREAM=/opt/tools.json",
      "",
    ].join("\n");
    const merged = mergeEnvText(old, wanted());
    if ("error" in merged) throw new Error(merged.error);
    assert.equal(merged.text, `${old}VERAX_INSTALLED=1\nVERAX_AGENT_TOKEN_FILE=/home/runner/.verax/agent.token\n`);
    assert.deepEqual([merged.replaced, merged.added], [[], ["VERAX_INSTALLED", "VERAX_AGENT_TOKEN_FILE"]]);
  });

  it("changes no byte of a file that has every setting, also when the same port and door are named again", () => {
    const door = { origin: "http://localhost:8788", rpID: "localhost", bindHost: "127.0.0.1", bindPort: 8788 };
    const whole = `${baseEnv(["VERAX_OPERATOR_DOOR=http://localhost:8788"])}export VERAX_AUDIENCE='http://127.0.0.1:8801' \n# last note, no line end`;
    for (const old of [whole, `${whole}\n`, whole.replaceAll("\n", "\r\n")]) {
      for (const flags of [{}, { port: 8801 }, { operatorDoor: door }, { port: 8801, operatorDoor: door }]) {
        assert.deepEqual(mergeEnvText(old, wanted(flags)), { text: old, replaced: [], added: [] }, JSON.stringify(flags));
      }
    }
  });

  it("writes each setting once when a port is named for a file without an issuer", () => {
    for (const empty of ["VERAX_ISSUER=\n", "VERAX_JWKS_FILE=\n", "VERAX_AUDIENCE=''\n"]) {
      const filled = mergeEnvText(empty, wanted());
      if ("error" in filled) throw new Error(filled.error);
      const set = filled.text.split("\n").filter((line) => /=[^']/.test(line)).map((line) => line.split("=")[0]);
      assert.deepEqual([...new Set(set)].length, set.length, filled.text);
    }
    const merged = mergeEnvText("# mine", wanted({ port: 8802 }));
    if ("error" in merged) throw new Error(merged.error);
    const names = merged.text.split("\n").filter((line) => line.includes("=")).map((line) => line.split("=")[0]);
    assert.deepEqual([...new Set(names)], names);
    assert.ok(merged.text.startsWith("# mine\n"));
    assert.match(merged.text, /^VERAX_BIND=127\.0\.0\.1:8802$/m);
    assert.match(merged.text, /^VERAX_AUDIENCE=http:\/\/127\.0\.0\.1:8802$/m);
  });

  it("reads a value as the service does: the last one counts, quotes and spaces around it do not", () => {
    const old = baseEnv(["VERAX_BIND=\"127.0.0.1:8803\"", "VERAX_AUDIENCE='http://127.0.0.1:8803'", "VERAX_ISSUER=' verax-local '", "VERAX_JWKS_FILE=/elsewhere/jwks.json"]);
    const same = mergeEnvText(old, wanted({ port: 8803 }));
    if ("error" in same) throw new Error(same.error);
    // The local issuer's key set is made at one path, whatever the file named.
    assert.deepEqual([same.replaced, same.added], [["VERAX_JWKS_FILE"], []]);
    assert.ok(same.text.endsWith(`VERAX_JWKS_FILE=${JWKS}\n`));
    const moved = mergeEnvText(old, wanted({ port: 8804 }));
    if ("error" in moved) throw new Error(moved.error);
    assert.doesNotMatch(moved.text, /880[13]/);
  });

  it("does not rewrite VERAX_AGENT_TOKEN_FILE when the issuer is not verax-local", () => {
    const old = baseEnv().replace("VERAX_ISSUER=verax-local", "VERAX_ISSUER=https://idp.example").replace(
      `VERAX_JWKS_FILE=${JWKS}`,
      "VERAX_JWKS_FILE=/etc/verax/org-jwks.json",
    );
    const merged = mergeEnvText(old, wanted({ tokenFile: "/other/token" }));
    if ("error" in merged) throw new Error(merged.error);
    assert.equal(merged.text.includes("VERAX_AGENT_TOKEN_FILE=/home/runner/.verax/agent.token"), true);
    assert.equal(merged.text.includes("/other/token"), false);
  });

  it("drops VERAX_OPERATOR_BIND when --operator-door is given", () => {
    const old = `${baseEnv(["VERAX_OPERATOR_DOOR=https://approve.example.com", "VERAX_OPERATOR_BIND=127.0.0.1:8788"])}`;
    const merged = mergeEnvText(
      old,
      wanted({
        operatorDoor: {
          origin: "https://other.example.com",
          rpID: "other.example.com",
          bindHost: "127.0.0.1",
          bindPort: 8788,
        },
      }),
    );
    if ("error" in merged) throw new Error(merged.error);
    assert.equal(merged.text.includes("VERAX_OPERATOR_BIND="), false);
    assert.match(merged.text, /VERAX_OPERATOR_DOOR=https:\/\/other\.example\.com/);
  });

  it("refuses a name that does not start with VERAX_ the way loadEnvText does", () => {
    const text = "FOO=1\nVERAX_BIND=127.0.0.1:8787\n";
    const loaded = loadEnvText(text, {});
    assert.equal(loaded.ok, false);
    const merged = mergeEnvText(text, wanted());
    assert.equal("error" in merged, true);
    if ("error" in merged) assert.equal(merged.error, loaded.ok ? "" : loaded.reason);
  });

  it("keeps CRLF line endings on lines that stay", () => {
    const old = "VERAX_BIND=127.0.0.1:8801\r\nVERAX_INSTALLED=1\r\n";
    const merged = mergeEnvText(old, wanted());
    if ("error" in merged) throw new Error(merged.error);
    assert.ok(merged.text.startsWith(old));
    assert.doesNotMatch(merged.text, /(^|[^\r])\n/);
  });
});

describe("readEnvFile", () => {
  it("reads a regular file and refuses a hard link, a large file, and invalid UTF-8", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-env-read-"));
    try {
      const file = join(dir, "verax.env");
      writeFileSync(file, "VERAX_INSTALLED=1\n");
      const ok = readEnvFile(file);
      assert.equal(ok.ok, true);
      if (ok.ok) assert.equal(ok.text, "VERAX_INSTALLED=1\n");

      const linked = join(dir, "other.env");
      linkSync(file, linked);
      const hard = readEnvFile(file);
      assert.equal(hard.ok, false);

      const huge = join(dir, "huge.env");
      writeFileSync(huge, "x".repeat(64 * 1024 + 1));
      assert.equal(readEnvFile(huge).ok, false);

      const bad = join(dir, "bad.env");
      writeFileSync(bad, Buffer.from([0xff, 0xfe, 0xfd]));
      assert.equal(readEnvFile(bad).ok, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a symlink", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-env-sym-"));
    try {
      const file = join(dir, "verax.env");
      writeFileSync(file, "VERAX_INSTALLED=1\n");
      const sym = join(dir, "sym.env");
      try {
        symlinkSync(file, sym);
      } catch (err) {
        t.skip(`symlink not created: ${(err as NodeJS.ErrnoException).code ?? err}`);
        return;
      }
      assert.equal(lstatSync(sym).isSymbolicLink(), true);
      assert.equal(readEnvFile(sym).ok, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("prepareSettings", () => {
  it("keeps port 8801 when --port is omitted and the leftover env names 8801", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-"));
    try {
      mkdirSync(join(dir, "local-issuer"), { recursive: true });
      writeFileSync(join(dir, "policy.json"), "{}\n");
      writeFileSync(join(dir, "local-issuer", "jwks.json"), '{"keys":[{"kty":"EC"}]}\n');
      const envPath = join(dir, "verax.env");
      const text = baseEnv()
        .replaceAll(STATE, dir.replaceAll("\\", "/"))
        .replaceAll(POLICY, join(dir, "policy.json").replaceAll("\\", "/"))
        .replaceAll(JWKS, join(dir, "local-issuer", "jwks.json").replaceAll("\\", "/"));
      writeFileSync(envPath, text);
      const prepared = prepareSettings({
        envPath,
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"),
        localJwksFile: join(dir, "local-issuer", "jwks.json"),
        tokenFile: join(dir, "agent.token"),
        force: true,
        flags: {},
      });
      if (!prepared.ok) throw new Error(prepared.error);
      assert.equal(prepared.port, 8801);
      assert.equal(prepared.bind, "127.0.0.1:8801");
      assert.equal(prepared.issuerKind, "local");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a bind that is not 127.0.0.1, a taken door port, and an organisation JWKS that is the local issuer file", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-bad-"));
    try {
      mkdirSync(join(dir, "local-issuer"), { recursive: true });
      writeFileSync(join(dir, "policy.json"), "{}\n");
      const jwks = join(dir, "local-issuer", "jwks.json");
      writeFileSync(jwks, '{"keys":[{"kty":"EC"}]}\n');
      const envPath = join(dir, "verax.env");
      const write = (body: string) => writeFileSync(envPath, body);
      const prep = (flags: Parameters<typeof prepareSettings>[0]["flags"] = {}) =>
        prepareSettings({
          envPath,
          stateDir: dir,
          codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"),
          localJwksFile: jwks,
          tokenFile: join(dir, "agent.token"),
          force: true,
          flags,
        });

      write(baseEnv().replaceAll(STATE, dir).replaceAll(POLICY, join(dir, "policy.json")).replaceAll(JWKS, jwks).replace("VERAX_BIND=127.0.0.1:8801", "VERAX_BIND=[::1]:8801"));
      const ipv6 = prep();
      assert.equal(ipv6.ok, false);

      write(
        `${baseEnv()
          .replaceAll(STATE, dir)
          .replaceAll(POLICY, join(dir, "policy.json"))
          .replaceAll(JWKS, jwks)}VERAX_OPERATOR_DOOR=https://approve.example.com\nVERAX_OPERATOR_BIND=127.0.0.1:8801\n`,
      );
      const clash = prep();
      assert.equal(clash.ok, false);

      write(
        [
          "VERAX_ISSUER=https://idp.example",
          `VERAX_JWKS_FILE=${jwks}`,
          "VERAX_AUDIENCE=http://127.0.0.1:8801",
          `VERAX_STATE_DIR=${dir}`,
          `VERAX_POLICY_FILE=${join(dir, "policy.json")}`,
          "VERAX_BIND=127.0.0.1:8801",
          "VERAX_INSTALLED=1",
          "",
        ].join("\n"),
      );
      const same = prep();
      assert.equal(same.ok, false);
      if (!same.ok) assert.match(same.error, /VERAX_JWKS_FILE|jwks\.json|local-issuer/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names a 0.13.1 localhost door without a port and gives the --operator-door fix", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-door-"));
    try {
      mkdirSync(join(dir, "local-issuer"), { recursive: true });
      writeFileSync(join(dir, "policy.json"), "{}\n");
      const jwks = join(dir, "local-issuer", "jwks.json");
      writeFileSync(jwks, '{"keys":[{"kty":"EC"}]}\n');
      writeFileSync(
        join(dir, "verax.env"),
        `${baseEnv()
          .replaceAll(STATE, dir)
          .replaceAll(POLICY, join(dir, "policy.json"))
          .replaceAll(JWKS, jwks)}VERAX_OPERATOR_DOOR=http://localhost\nVERAX_OPERATOR_BIND=127.0.0.1:8788\n`,
      );
      const prepared = prepareSettings({
        envPath: join(dir, "verax.env"),
        stateDir: dir,
        codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"),
        localJwksFile: jwks,
        tokenFile: join(dir, "agent.token"),
        force: true,
        flags: {},
      });
      assert.equal(prepared.ok, false);
      if (!prepared.ok) {
        assert.match(prepared.error, /http:\/\/localhost/);
        assert.match(prepared.error, /--operator-door http:\/\/localhost:8788/);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("moves the local key set back to the path it is made at, and keeps an audience of the administrator's own", () => {
    const merged = mergeEnvText(`${baseEnv().replace(JWKS, "/elsewhere/jwks.json").replace("VERAX_AUDIENCE=http://127.0.0.1:8801", "VERAX_AUDIENCE=https://verax.example")}`, {
      stateDir: STATE,
      policyFile: POLICY,
      localJwksFile: JWKS,
      tokenFile: "",
      port: 8802,
    });
    if ("error" in merged) throw new Error(merged.error);
    const values = merged.text.split(/\r?\n/);
    assert.ok(values.includes(`VERAX_JWKS_FILE=${JWKS}`));
    assert.ok(!merged.text.includes("/elsewhere/"));
    assert.ok(values.includes("VERAX_AUDIENCE=https://verax.example"));
    assert.ok(values.includes("VERAX_BIND=127.0.0.1:8802"));
  });

  it("says what else is wrong while the local issuer's key set is still to be made", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-later-"));
    try {
      const envPath = join(dir, "verax.env");
      const prep = (line: string) => {
        writeFileSync(envPath, line);
        return prepareSettings({ envPath, stateDir: dir, codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"), localJwksFile: join(dir, "jwks.json"), tokenFile: "", force: true, flags: {} });
      };
      assert.equal(prep("").ok, true);
      const door = prep("VERAX_OPERATOR_DOOR=http://example.com\n");
      assert.ok(!door.ok && /VERAX_OPERATOR_DOOR/.test(door.error), JSON.stringify(door));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("opens no share, device or directory that a kept file names", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-path-"));
    try {
      const envPath = join(dir, "verax.env");
      const prep = (line: string) => {
        writeFileSync(envPath, `${line}\n`);
        return prepareSettings({ envPath, stateDir: dir, codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"), localJwksFile: join(dir, "jwks.json"), tokenFile: "", force: true, flags: {} });
      };
      writeFileSync(join(dir, "policy.json"), "{}\n");
      const hostile = process.platform === "win32" ? ["\\\\host\\share\\p.json", "//host/share/p.json", "\\\\.\\pipe\\p", "\\\\?\\UNC\\host\\p", "p.json", "C:p.json", `${dir}\\missing\\..\\policy.json`, `${dir}/./policy.json`, `${dir}\\\\policy.json`] : ["//host/p.json", "p.json", "../p.json", `${dir}/missing/../policy.json`, `${dir}//policy.json`];
      for (const value of hostile) {
        const policy = prep(`VERAX_POLICY_FILE=${value}`);
        assert.ok(!policy.ok && policy.error === "VERAX_POLICY_FILE needs the full path of a file on this computer", `${value} ${JSON.stringify(policy)}`);
        const keys = prep(`VERAX_ISSUER=https://idp.example\nVERAX_AUDIENCE=a\nVERAX_JWKS_FILE=${value}`);
        assert.ok(!keys.ok && keys.error === "VERAX_JWKS_FILE needs the full path of a file on this computer", `${value} ${JSON.stringify(keys)}`);
      }
      if (process.platform === "win32") {
        // A junction needs no rights to make, and may lead anywhere.
        mkdirSync(join(dir, "real"));
        writeFileSync(join(dir, "real", "policy.json"), "{}\n");
        symlinkSync(join(dir, "real"), join(dir, "way"), "junction");
        for (const between of ["\\", "/"]) {
          const through = prep(`VERAX_POLICY_FILE=${join(dir, "way")}${between}policy.json`);
          assert.ok(!through.ok && through.error === "VERAX_POLICY_FILE goes through a link: give the path it leads to", JSON.stringify(through));
        }
      }
      assert.equal(prep(`VERAX_POLICY_FILE=${dir.replaceAll("\\", "/")}/policy.json`).ok, true);
      if (process.platform !== "win32") {
        const through = prep(`VERAX_POLICY_FILE=${dir}/verax.env/policy.json`);
        assert.ok(!through.ok && through.error === "VERAX_POLICY_FILE could not be looked at", JSON.stringify(through));
      }
      const folder = prep(`VERAX_POLICY_FILE=${dir}`);
      assert.ok(!folder.ok && folder.error === "VERAX_POLICY_FILE is not a regular file", JSON.stringify(folder));
      assert.equal(prep(`VERAX_POLICY_FILE=${join(dir, "policy.json")}`).ok, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("never takes settings it cannot read for settings that are not there", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-prep-unread-"));
    try {
      const envPath = join(dir, "verax.env");
      const prep = (force: boolean, at = envPath) =>
        prepareSettings({ envPath: at, stateDir: dir, codeRoot: join(tmpdir(), "verax-no-code"), policyFile: join(dir, "policy.json"), localJwksFile: join(dir, "jwks.json"), tokenFile: "", force, flags: {} });
      writeFileSync(join(dir, "policy.json"), "{}\n");
      mkdirSync(envPath);
      const unread = prep(true);
      assert.ok(!unread.ok && unread.error === `refusing: ${envPath} is not a regular file. Put the settings there as one plain text file, or move it away, then run the same command`, JSON.stringify(unread));
      rmSync(envPath, { recursive: true });
      // Any failure but "not there": this name cannot be looked up at all.
      const failed = prep(true, `${envPath}\0`);
      assert.ok(!failed.ok && /could not be read\. Run the same command again, /.test(failed.error), JSON.stringify(failed));
      const gone = prep(true);
      assert.ok(gone.ok && gone.port === 8787, JSON.stringify(gone));
      // Without --force nothing is kept, so nothing is read.
      writeFileSync(envPath, "VERAX_BIND=127.0.0.1:8801\n");
      const fresh = prep(false);
      assert.ok(fresh.ok && fresh.port === 8787, JSON.stringify(fresh));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
