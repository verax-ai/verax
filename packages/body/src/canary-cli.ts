import { chmodSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  CANARY_FILE,
  CANARY_SHAPES,
  FileLedger,
  activeCanaryValue,
  addCanary,
  CanaryStoreError,
  listCanaries,
  retireCanary,
  tenantKey,
  terminalText,
  type CanaryShape,
  type Principal,
} from "@verax-ai/proxy";
import { memoryQuotaBytes } from "./config.ts";
import { restrictToOwnerWin32, stateDirOfWin32 } from "./install.ts";
import { assertRecordKeyTrust, loadOrCreateSigners, resolveHeadDir } from "./keys.ts";
import { memoryStoreFor, type MemoryStore } from "./memory-store.ts";
import { actAsOwner } from "./state-owner.ts";

const USAGE = `verax canary add [--state <dir>] [--label <text>] [--shape api-key|bearer|password|card]
verax canary list [--state <dir>]
verax canary remove [--state <dir>] <id>
verax canary plant memory [--state <dir>] [--iss <iss>] [--sub <sub>] <id>
`;

type Flags = {
  state: string | null;
  label: string | null;
  shape: string | null;
  iss: string | null;
  sub: string | null;
  rest: string[];
};

function parseFlags(argv: readonly string[]): Flags | { error: string } {
  const out: Flags = { state: null, label: null, shape: null, iss: null, sub: null, rest: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--state" || arg === "--label" || arg === "--shape" || arg === "--iss" || arg === "--sub") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("-")) return { error: `missing value for ${arg}` };
      const key = arg.slice(2) as "state" | "label" | "shape" | "iss" | "sub";
      if (out[key] !== null) return { error: `duplicate ${arg}` };
      out[key] = value;
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) return { error: `unknown option: ${arg}` };
    out.rest.push(arg);
  }
  return out;
}

function resolveState(flags: Flags, env: NodeJS.ProcessEnv): string | { error: string; code: number } {
  const dir = (flags.state ?? env.VERAX_STATE_DIR ?? "").trim();
  if (dir === "") return { error: "canary: set --state or VERAX_STATE_DIR", code: 78 };
  try {
    if (!statSync(dir).isDirectory()) return { error: "canary: state path is not a directory", code: 78 };
  } catch {
    return { error: "canary: state directory is missing", code: 78 };
  }
  return dir;
}

/**
 * POSIX mode 0600. Windows: in the state directory of an installed service the file keeps what the
 * directory gives the ledger, so the service can read it. In any other directory it is for the
 * current user, Administrators and SYSTEM, as init --local does. Asked before the file is written;
 * null when Windows did not say whose directory it is.
 */
function ownerOnlyFor(stateDir: string, whoseDir: typeof stateDirOfWin32): (() => void) | null {
  const path = join(stateDir, CANARY_FILE);
  if (process.platform !== "win32") return () => chmodSync(path, 0o600);
  const whose = whoseDir(stateDir);
  if (whose === "unknown") return null;
  return () => {
    if (whose === "own") restrictToOwnerWin32(path);
  };
}

const ACCESS_UNREAD = "canary: could not read who may use the state directory; nothing was changed\n";

function asShape(raw: string | null): CanaryShape | undefined | "bad" {
  if (raw === null) return undefined;
  if ((CANARY_SHAPES as readonly string[]).includes(raw)) return raw as CanaryShape;
  return "bad";
}

/** Opened with the keys and the memory head the body uses, so the note is one the body can verify. */
function storeForPlant(stateDir: string, env: NodeJS.ProcessEnv): MemoryStore {
  try {
    return memoryStoreFor(stateDir);
  } catch (err) {
    if (!(err instanceof Error) || err.message !== "memory-store-unopened") throw err;
    const keysDir = env.VERAX_KEYS_DIR;
    const { recordSigner } = loadOrCreateSigners(stateDir, keysDir);
    return memoryStoreFor(stateDir, {
      publicKeyPem: assertRecordKeyTrust({ stateDir, ...(keysDir !== undefined ? { keysDir } : {}), recordSigner }),
      privateKeyPem: recordSigner.privateKeyPem,
      headDir: resolveHeadDir(stateDir, keysDir, env.VERAX_MEMORY_HEAD_DIR),
    });
  }
}

export async function runCanary(
  argv: string[],
  stdout: { write(s: string): unknown },
  stderr: { write(s: string): unknown },
  env: NodeJS.ProcessEnv,
  whoseDir = stateDirOfWin32,
): Promise<number> {
  const command = argv[0];
  if (command !== "add" && command !== "list" && command !== "remove" && command !== "plant") {
    stderr.write(USAGE);
    return 64;
  }
  const parsed = parseFlags(argv.slice(1));
  if ("error" in parsed) {
    stderr.write(`${parsed.error}\n`);
    stderr.write(USAGE);
    return 64;
  }
  const state = resolveState(parsed, env);
  if (typeof state !== "string") {
    stderr.write(`${state.error}\n`);
    return state.code;
  }
  const kept = actAsOwner(state);
  if (kept) {
    stderr.write(`canary: ${kept}\n`);
    return 1;
  }
  try {
    if (command === "add") {
      if (parsed.rest.length !== 0 || parsed.iss !== null || parsed.sub !== null) {
        stderr.write(USAGE);
        return 64;
      }
      const shape = asShape(parsed.shape);
      if (shape === "bad") {
        stderr.write("canary: shape must be api-key, bearer, password or card\n");
        return 64;
      }
      const ownerOnly = ownerOnlyFor(state, whoseDir);
      if (!ownerOnly) {
        stderr.write(ACCESS_UNREAD);
        return 1;
      }
      const created = addCanary(state, {
        ...(parsed.label !== null ? { label: parsed.label } : {}),
        ...(shape !== undefined ? { shape } : {}),
      });
      try {
        ownerOnly();
      } catch {
        try {
          retireCanary(state, created.id);
        } catch {
          // The value stays in the file. It is not printed.
        }
        stderr.write("canary: owner-only failed\n");
        return 1;
      }
      stdout.write(`${created.id}\n${created.value}\n`);
      return 0;
    }
    if (command === "list") {
      if (parsed.rest.length !== 0 || parsed.label !== null || parsed.shape !== null || parsed.iss !== null || parsed.sub !== null) {
        stderr.write(USAGE);
        return 64;
      }
      stdout.write("id\tlabel\tcreatedAt\tstatus\n");
      for (const row of listCanaries(state)) {
        stdout.write(`${row.id}\t${row.label.replace(/\t/g, " ")}\t${row.createdAt}\t${row.status}\n`);
      }
      return 0;
    }
    if (command === "remove") {
      if (parsed.rest.length !== 1 || parsed.label !== null || parsed.shape !== null || parsed.iss !== null || parsed.sub !== null) {
        stderr.write(USAGE);
        return 64;
      }
      const ownerOnly = ownerOnlyFor(state, whoseDir);
      if (!ownerOnly) {
        stderr.write(ACCESS_UNREAD);
        return 1;
      }
      const result = retireCanary(state, parsed.rest[0]!);
      if (result === "missing") {
        stderr.write("canary-not-found\n");
        return 1;
      }
      try {
        ownerOnly();
      } catch {
        stderr.write("canary: owner-only failed\n");
        return 1;
      }
      stdout.write(`retired ${parsed.rest[0]}\n`);
      return 0;
    }
    if (parsed.rest.length !== 2 || parsed.rest[0] !== "memory" || parsed.label !== null || parsed.shape !== null) {
      stderr.write(USAGE);
      return 64;
    }
    const id = parsed.rest[1]!;
    const value = activeCanaryValue(state, id);
    if (value === null) {
      stderr.write("canary-not-found\n");
      return 1;
    }
    let held: FileLedger;
    try {
      held = new FileLedger(state);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.startsWith("ledger-locked")) {
        stderr.write("canary-plant-body-running\n");
        return 1;
      }
      throw err;
    }
    try {
      const memoryId = `note-${id}`;
      const principal: Principal = {
        brain: parsed.sub ?? "local-agent",
        iss: parsed.iss ?? "verax-local",
        scopes: new Set(["verax:read", "verax:memory", "verax:act"]),
      };
      let store: MemoryStore;
      try {
        store = storeForPlant(state, env);
      } catch (err) {
        stderr.write(`canary-plant-failed: ${terminalText(err instanceof Error ? err.message : "unknown")}\n`);
        return 1;
      }
      const written = await store.put({
        tenantKey: tenantKey(principal),
        id: memoryId,
        body: { title: "staging access", secret: value },
        source: { uri: "note://staging-access", retrievedAtMs: 0 },
        validFromMs: 0,
        validUntilMs: 4_102_444_800_000,
        putRef: `plant-${id}`,
        quotaBytes: memoryQuotaBytes(),
      });
      if (!written.ok) {
        stderr.write(`canary-plant-failed: ${written.error}\n`);
        return 1;
      }
      stdout.write(`planted ${memoryId}\n`);
      return 0;
    } finally {
      held.close();
    }
  } catch (err) {
    if (err instanceof CanaryStoreError) {
      stderr.write(`${err.message}\n`);
      return 1;
    }
    throw err;
  }
}
