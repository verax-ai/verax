import { readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";

import { loadEnvFile } from "./init-local.ts";
import { collectCryptoInventory, presentCryptoReport, type CryptoOutputFormat } from "./crypto-inventory.ts";

const USAGE = "crypto-usage\n";
const ENV_FILE = "crypto-env-file\n";
const STATE_DIR = "crypto-state-dir\n";
const REFUSED = "crypto-output-refused\n";

export type CryptoIo = {
  stdout: { write(s: string): unknown };
  stderr: { write(s: string): unknown };
  /** Test seam. The command uses `presentCryptoReport`. */
  present?: (report: Parameters<typeof presentCryptoReport>[0], format: CryptoOutputFormat) => ReturnType<typeof presentCryptoReport>;
};

type Parsed =
  | { ok: true; state: string | null; envFile: string | null; format: CryptoOutputFormat }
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
    if (arg === "--state" || arg === "--env-file") {
      if (seen.has(arg)) return { ok: false };
      seen.add(arg);
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) return { ok: false };
      i += 1;
      if (arg === "--state") state = value;
      else envFile = value;
      continue;
    }
    return { ok: false };
  }
  if (json && cbom) return { ok: false };
  const format: CryptoOutputFormat = json ? "json" : cbom ? "cbom" : "text";
  return { ok: true, state, envFile, format };
}

function selectedState(flag: string | null, env: NodeJS.ProcessEnv): string | null {
  const raw = (flag ?? env.VERAX_STATE_DIR ?? "").trim();
  return raw === "" ? null : raw;
}

/**
 * `verax crypto`. Copies `env`, applies an env file to that copy, then lets
 * `--state` override `VERAX_STATE_DIR`. Does not read private keys or tokens,
 * and does not discover an installed service.
 */
export async function runCrypto(args: readonly string[], env: NodeJS.ProcessEnv, io: CryptoIo): Promise<number> {
  const parsed = parseCryptoArgs(args);
  if (!parsed.ok) {
    io.stderr.write(USAGE);
    return 64;
  }
  const copied: NodeJS.ProcessEnv = { ...env };
  const cwd = process.cwd();
  if (parsed.envFile !== null) {
    const loaded = loadEnvFile(resolve(cwd, parsed.envFile), copied);
    if (!loaded.ok) {
      io.stderr.write(ENV_FILE);
      return 78;
    }
  }
  const stateRaw = selectedState(parsed.state, copied);
  let stateDir: string | null = null;
  if (stateRaw !== null) {
    stateDir = resolve(cwd, stateRaw);
    if (!cryptoStateDirUsable(stateDir)) {
      io.stderr.write(STATE_DIR);
      return 77;
    }
    copied.VERAX_STATE_DIR = stateDir;
  }
  let presented: ReturnType<typeof presentCryptoReport>;
  try {
    const report = collectCryptoInventory({ env: copied, stateDir, cwd });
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
