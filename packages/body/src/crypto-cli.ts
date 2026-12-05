import { readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { ConnectionOptions } from "node:tls";

import { loadEnvText } from "./init-local.ts";
import { collectCryptoInventoryObservation, CRYPTO_JSON_LIMIT, presentCryptoReport, type CryptoOutputFormat } from "./crypto-inventory.ts";
import { readEnvFile, withStateRoot } from "./crypto-state-file.ts";
import { applyTlsProbes } from "./crypto-tls.ts";

const USAGE = "crypto-usage\n";
const ENV_FILE = "crypto-env-file\n";
const STATE_DIR = "crypto-state-dir\n";
const REFUSED = "crypto-output-refused\n";

export type CryptoIo = {
  stdout: { write(s: string): unknown };
  stderr: { write(s: string): unknown };
  /** Test seam. The command uses `presentCryptoReport`. */
  present?: (report: Parameters<typeof presentCryptoReport>[0], format: CryptoOutputFormat) => ReturnType<typeof presentCryptoReport>;
  /**
   * Test trust anchor for `--probe-tls`. Not a command flag. Left unset, the
   * connection uses the process trust store and still verifies the certificate.
   */
  tlsCa?: ConnectionOptions["ca"];
};

type Parsed =
  | { ok: true; state: string | null; envFile: string | null; format: CryptoOutputFormat; probeTls: boolean }
  | { ok: false };

/**
 * A selected state directory this command will read. A missing path, a
 * regular file, or a directory that cannot be listed is not usable.
 */
export function cryptoStateDirUsable(dir: string): boolean {
  try {
    if (!statSync(dir).isDirectory()) return false;
    readdirSync(dir);
    return true;
  } catch {
    return false;
  }
}

function parseCryptoArgs(argv: readonly string[]): Parsed {
  let state: string | null = null;
  let envFile: string | null = null;
  let json = false;
  let cbom = false;
  let probeTls = false;
  const seen = new Set<string>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--json") {
      if (seen.has(arg)) return { ok: false };
      seen.add(arg);
      json = true;
      continue;
    }
    if (arg === "--format") {
      if (seen.has(arg)) return { ok: false };
      seen.add(arg);
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) return { ok: false };
      i += 1;
      if (value !== "cbom") return { ok: false };
      cbom = true;
      continue;
    }
    if (arg === "--probe-tls") {
      if (seen.has(arg)) return { ok: false };
      seen.add(arg);
      probeTls = true;
      continue;
    }
    if (arg === "--state" || arg === "--env-file") {
      if (seen.has(arg)) return { ok: false };
      seen.add(arg);
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-") || (arg === "--state" && value.trim() === "")) return { ok: false };
      i += 1;
      if (arg === "--state") state = value;
      else envFile = value;
      continue;
    }
    return { ok: false };
  }
  if (json && cbom) return { ok: false };
  const format: CryptoOutputFormat = json ? "json" : cbom ? "cbom" : "text";
  return { ok: true, state, envFile, format, probeTls };
}

function selectedState(flag: string | null, env: NodeJS.ProcessEnv): string | null {
  const raw = (flag ?? env.VERAX_STATE_DIR ?? "").trim();
  return raw === "" ? null : raw;
}

/**
 * Windows environment names are case-insensitive. A spread copy is not, so
 * `verax_state_dir` would disappear. The copy used here folds those names
 * on Windows and leaves every other platform case-sensitive.
 */
function copyEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const target: NodeJS.ProcessEnv = { ...env };
  if (process.platform !== "win32") return target;
  return new Proxy(target, {
    get(obj, prop, receiver) {
      if (typeof prop !== "string") return Reflect.get(obj, prop, receiver);
      if (Object.prototype.hasOwnProperty.call(obj, prop)) return obj[prop];
      const folded = prop.toUpperCase();
      const found = Object.keys(obj).find((key) => key.toUpperCase() === folded);
      return found === undefined ? undefined : obj[found];
    },
    set(obj, prop, value) {
      if (typeof prop !== "string") return Reflect.set(obj, prop, value);
      const folded = prop.toUpperCase();
      for (const key of Object.keys(obj)) {
        if (key !== prop && key.toUpperCase() === folded) delete obj[key];
      }
      obj[prop] = typeof value === "string" ? value : undefined;
      return true;
    },
    deleteProperty(obj, prop) {
      if (typeof prop !== "string") return Reflect.deleteProperty(obj, prop);
      const folded = prop.toUpperCase();
      for (const key of Object.keys(obj)) {
        if (key.toUpperCase() === folded) delete obj[key];
      }
      return true;
    },
    has(obj, prop) {
      if (typeof prop !== "string") return Reflect.has(obj, prop);
      const folded = prop.toUpperCase();
      return Object.keys(obj).some((key) => key.toUpperCase() === folded);
    },
  });
}

/**
 * `verax crypto`. Copies `env`, applies an env file to that copy, then lets
 * `--state` override `VERAX_STATE_DIR`. Does not read private keys or tokens,
 * and does not discover an installed service. `--probe-tls` is the only path
 * that opens a connection, and that connection sends no application data.
 */
export async function runCrypto(args: readonly string[], env: NodeJS.ProcessEnv, io: CryptoIo): Promise<number> {
  const parsed = parseCryptoArgs(args);
  if (!parsed.ok) {
    io.stderr.write(USAGE);
    return 64;
  }
  const copied = copyEnv(env);
  const cwd = process.cwd();
  if (parsed.envFile !== null) {
    const read = readEnvFile(resolve(cwd, parsed.envFile), CRYPTO_JSON_LIMIT);
    const loaded = read.ok ? loadEnvText(read.text, copied) : { ok: false as const };
    if (!loaded.ok) {
      io.stderr.write(ENV_FILE);
      return 78;
    }
  }
  const stateRaw = selectedState(parsed.state, copied);
  let presented: ReturnType<typeof presentCryptoReport>;
  try {
    let collected: ReturnType<typeof collectCryptoInventoryObservation>;
    if (stateRaw === null) {
      collected = collectCryptoInventoryObservation({ env: copied, stateDir: null, cwd });
    } else {
      const held = withStateRoot(resolve(cwd, stateRaw), (root) => {
        if (!cryptoStateDirUsable(root)) return null;
        copied.VERAX_STATE_DIR = root;
        return collectCryptoInventoryObservation({ env: copied, stateDir: root, cwd });
      });
      if (held === null) {
        io.stderr.write(STATE_DIR);
        return 77;
      }
      collected = held;
    }
    const report = parsed.probeTls
      ? await applyTlsProbes(collected.report, collected.tlsTargets, io.tlsCa === undefined ? {} : { ca: io.tlsCa })
      : collected.report;
    presented = (io.present ?? presentCryptoReport)(report, parsed.format);
  } catch {
    io.stderr.write(REFUSED);
    return 1;
  }
  if (!presented.ok) {
    io.stderr.write(REFUSED);
    return 1;
  }
  io.stdout.write(presented.text);
  return 0;
}
