import {
  createProxy,
  FileLedger,
  loadPolicy,
  tenantKey,
  terminalText,
  type EffectSigner,
  type ExplainOpts,
  type Policy,
  type Principal,
  type RecordSigner,
  type ToolCall,
  type ToolResult,
} from "@verax-ai/proxy";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pokeAlarmDelivery, startAlarmDelivery } from "./alarm-webhook.ts";
import {
  ALARM_WEBHOOK_URL_ERROR,
  alarmRetryMs,
  isAllowedAlarmWebhookUrl,
  POLICY_FILE_ERROR_PREFIX,
  policyFileRefusal,
} from "./config.ts";
import { completeMemoryIntegrityIncident, raiseMemoryIntegrityIncident } from "./incidents.ts";
import { persistPolicySnapshot } from "./policy-store.ts";
import { inputsPrincipal } from "./inputs-read.ts";
import { assertRecordKeyTrust, resolveHeadDir } from "./keys.ts";
import {
  drainMemoryWrites,
  memoryWritesPending,
  openMemoryStoreSync,
  publishMemoryStore,
  stopMemoryWrites,
  type IntegrityReason,
  type MemoryStore,
} from "./memory-store.ts";
import {
  memoryBelongsToOtherTenant,
  memoryExistsForTenant,
  memoryGet,
  memoryHistoryUnavailable,
  memoryPut,
  readMemoryMeta,
} from "./tools/memory.ts";
import { auditExplain } from "./tools/audit.ts";
import { messageRead, messageSend } from "./tools/message.ts";
import { withoutPath } from "./storage-fault.ts";
import { spendAuthorize } from "./tools/spend.ts";
import { requestWitnessCheckpoint, requestWitnessSign } from "./witness.ts";
import type { ModelGate } from "./model-pin.ts";

export type BoundInput = { id: string; versionHash: string };

export type ToolFn = (
  call: ToolCall,
  principal: Principal,
  ref?: string,
  bound?: ReadonlyArray<BoundInput>,
  refusal?: () => string | null,
) => Promise<ToolResult>;

export const TOOL_NAMES = [
  "memory.get",
  "memory.put",
  "audit.explain",
  "message.read",
  "message.send",
  "spend",
] as const;

export type ExtraTool = {
  name: string;
  fn: ToolFn;
};

export type BodyServices = {
  proxy: ReturnType<typeof createProxy>;
  ledger: FileLedger;
  policy: Policy;
  policyHash: string;
  policyDocument: unknown;
  listTools: () => readonly string[];
  explainOpts: () => Promise<ExplainOpts>;
  recordSigner: RecordSigner;
  memoryStore: MemoryStore;
  stopAlarms: () => Promise<void>;
  keysDir?: string;
  /** Roster model check. Absent when the body was not given an inventory file. */
  modelIdentity?: ModelGate["identity"];
};

function isLegacyExplainPin(value: string): boolean {
  return value.includes("BEGIN") && value.includes("PUBLIC KEY");
}

function cleanupFailureText(err: unknown): string {
  try {
    const code =
      err !== null && typeof err === "object" && "code" in err ? (err as { code?: unknown }).code : undefined;
    const message = err instanceof Error ? err.message : typeof err === "string" ? err : String(err);
    if (typeof code === "string" && code !== "" && !message.includes(code)) return `${code} ${message}`;
    return message === "" ? "fault" : message;
  } catch {
    return "fault";
  }
}

function noteCleanupFailure(what: string, err: unknown): void {
  try {
    // console.error drops a failed stderr write, including an 'error' that
    // arrives after write() returns. The open error stays the one thrown.
    console.error(`verax: cleanup failed ${terminalText(what)}: ${terminalText(cleanupFailureText(err))}`);
  } catch {
    // A failed note must not replace the open error.
  }
}

/** Catch a throw and a rejected promise. The caller still throws the open error. */
function guardCleanup(what: string, run: () => unknown): void {
  try {
    void Promise.resolve(run()).catch((err: unknown) => {
      noteCleanupFailure(what, err);
    });
  } catch (err) {
    noteCleanupFailure(what, err);
  }
}

type BodyPolicySnapshot = { policy: Policy; policyDocument: unknown };

export function loadBodyPolicy(policyFile: string): BodyPolicySnapshot {
  const policyRefusal = policyFileRefusal(policyFile, { checkReadable: false });
  if (policyRefusal) throw new Error(policyRefusal);
  let text: string;
  try {
    text = readFileSync(policyFile, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EISDIR") throw new Error(`${POLICY_FILE_ERROR_PREFIX}is a directory: ${policyFile}`);
    throw new Error(`${POLICY_FILE_ERROR_PREFIX}is missing or unreadable: ${policyFile}`);
  }
  const policyDocument = JSON.parse(text) as unknown;
  return { policyDocument, policy: loadPolicy(text) };
}

/**
 * Tool functions live in a Map that is not exported. The only way to
 * reach them at runtime is `proxy.call` -> `inner`. Extra tools (a
 * downstream prefix) enter that Map at construction; they still pass
 * the gate.
 */
export function createBodyServices(opts: {
  stateDir: string;
  recordSigner: RecordSigner;
  effectSigner: EffectSigner;
  now?: () => number;
  nonce?: () => string;
  extraTools?: readonly ExtraTool[];
  /**
   * Labels from the downstream document, keyed by the prefixed tool name.
   * A key that is present replaces the unlabelled-downstream default.
   */
  downstreamLabels?: Readonly<Record<string, readonly ("reads-untrusted" | "egress")[]>>;
  keysDir?: string;
  headDir?: string;
  alarmWebhookUrl?: string;
  alarmRetryMs?: number;
  modelGate?: ModelGate;
} & (
  | { policyFile: string; policySnapshot?: never }
  | { policyFile?: never; policySnapshot: BodyPolicySnapshot }
)): BodyServices {
  const extraNames: string[] = [];
  const alarmUrl = opts.alarmWebhookUrl?.trim() ?? "";
  if (alarmUrl !== "" && !isAllowedAlarmWebhookUrl(alarmUrl)) {
    throw new Error(ALARM_WEBHOOK_URL_ERROR);
  }
  const retryMs = alarmRetryMs(opts.alarmRetryMs);
  const reserved = new Set<string>(TOOL_NAMES);
  for (const tool of opts.extraTools ?? []) {
    if (reserved.has(tool.name) || extraNames.includes(tool.name)) {
      throw new Error(`downstream-name-collision:${tool.name}`);
    }
    // Same shape as extraToolNameOk in downstream.ts (prefix.childName).
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}\.[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(tool.name)) {
      throw new Error(`downstream-name-invalid:${tool.name}`);
    }
    extraNames.push(tool.name);
  }

  // The policy is read before the ledger opens: opening takes the ledger lock,
  // and a start the policy stops must not leave that lock for the next one.
  const { policyDocument, policy } = opts.policySnapshot ?? loadBodyPolicy(opts.policyFile);
  const publicKeyPem = assertRecordKeyTrust(opts);
  // The signing seam holds the record key; the proxy and the sync writers do not.
  const ledger = new FileLedger(opts.stateDir, { recordSigner: opts.recordSigner });
  ledger.remoteWitness = (row, resultHash) => requestWitnessSign(opts.stateDir, row, resultHash);
  ledger.onPieceClose = async (window) => {
    await requestWitnessCheckpoint(opts.stateDir, {
      // The witness sets the epoch from its own file and ignores this value.
      // A witness from before epoch counting refuses a request without it.
      epoch: 0,
      startMs: window.startMs,
      endMs: window.endMs,
    });
  };
  // Set before the open below can fail and close the ledger. Close stops new
  // puts and waits for one already inside a lock before it drops the lock.
  ledger.quiesce = {
    stop: () => stopMemoryWrites(opts.stateDir),
    pending: () => memoryWritesPending(opts.stateDir),
    drain: () => drainMemoryWrites(opts.stateDir),
  };
  let store: MemoryStore;
  const now = opts.now ?? (() => Date.now());
  const nonce = opts.nonce ?? (() => crypto.randomUUID());
  try {
    persistPolicySnapshot(opts.stateDir, policy.hash, policyDocument);
    store = publishMemoryStore(
      openMemoryStoreSync({
        stateDir: opts.stateDir,
        publicKeyPem,
        privateKeyPem: opts.recordSigner.privateKeyPem,
        headDir: resolveHeadDir(opts.stateDir, opts.keysDir, opts.headDir ?? process.env.VERAX_MEMORY_HEAD_DIR),
      }),
    );
    completeMemoryIntegrityIncident({
      stateDir: opts.stateDir,
      publicKeyPem,
      privateKeyPem: opts.recordSigner.privateKeyPem,
      memoryHead: store.memoryHead(),
      ...(alarmUrl !== "" ? { alarmWebhookUrl: alarmUrl } : {}),
    });
  } catch (err) {
    guardCleanup(`ledger lock ${join(opts.stateDir, "ledger.lock")}`, () => ledger.close());
    throw err;
  }
  const finishPending = (): void => {
    completeMemoryIntegrityIncident({
      stateDir: opts.stateDir,
      publicKeyPem,
      privateKeyPem: opts.recordSigner.privateKeyPem,
      memoryHead: store.memoryHead(),
      ...(alarmUrl !== "" ? { alarmWebhookUrl: alarmUrl } : {}),
    });
  };
  const stopAlarms =
    alarmUrl === ""
      ? async () => {}
      : startAlarmDelivery({ stateDir: opts.stateDir, url: alarmUrl, retryMs, onTick: finishPending });
  const onIntegrity = (reason: IntegrityReason): void => {
    raiseMemoryIntegrityIncident({
      stateDir: opts.stateDir,
      reason,
      publicKeyPem,
      privateKeyPem: opts.recordSigner.privateKeyPem,
      memoryHead: store.memoryHead(),
      now: now(),
      ...(alarmUrl !== "" ? { alarmWebhookUrl: alarmUrl } : {}),
    });
    pokeAlarmDelivery(opts.stateDir);
  };

  const registry = new Map<string, ToolFn>();
  registry.set("memory.get", (call, principal, _ref, bound, refusal) =>
    memoryGet(call, opts.stateDir, now, principal, store, bound, onIntegrity, refusal),
  );
  registry.set("memory.put", (call, principal, ref, _bound, refusal) =>
    memoryPut(call, opts.stateDir, principal, ref ?? "", store, refusal),
  );
  const explainOpts = async (): Promise<ExplainOpts> => {
    const env = process.env.VERAX_RECORD_PUBKEY_PIN?.trim() ?? "";
    const pem = env !== "" && isLegacyExplainPin(env) ? env : opts.recordSigner.publicKeyPem;
    return {
      ...(pem
        ? {
            issuerTrust: {
              publicKeyPem: pem,
              source: env !== "" && isLegacyExplainPin(env) ? "env" : "own-key",
            },
          }
        : {}),
    };
  };
  registry.set("audit.explain", async (call, principal) =>
    auditExplain(call, ledger, await explainOpts(), { principal, stateDir: opts.stateDir }),
  );
  registry.set("message.read", (call, principal) => messageRead(call, opts.stateDir, principal));
  registry.set("message.send", (call, principal, ref) =>
    messageSend(call, opts.stateDir, ref ?? "", principal),
  );
  registry.set("spend", (call, _principal, ref) => spendAuthorize(call, ref ?? ""));

  for (const tool of opts.extraTools ?? []) {
    registry.set(tool.name, tool.fn);
  }

  const inner: ToolFn = async (call, principal, ref, bound, refusal) => {
    const fn = registry.get(call.name);
    if (!fn) {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: "unknown-tool", name: call.name }) }],
        isError: true,
      };
    }
    // Here already, so the digest on record is the one of the words that leave, and nothing rebuilds the error first.
    try {
      return await fn(call, principal, ref, bound, refusal);
    } catch (err) {
      throw withoutPath(err);
    }
  };

  // Halt and resume lines are copied into the ledger when the body opens
  // (`listen` awaits `proxy.syncControlRecords` before the socket accepts)
  // and again before each call. A CLI halt waits for one of those.
  try {
    const proxy = createProxy({
      policy,
      effectSigner: opts.effectSigner,
      ledger,
      now,
      nonce,
      inner,
      resolveInput: (id, principal) => readMemoryMeta(opts.stateDir, id, principal, store, onIntegrity),
      ...(opts.modelGate ? { modelIdentity: (brain: string, evidence?: { source?: "measured" | "declared"; digest?: string | null }) => opts.modelGate!.identity(brain, evidence) } : {}),
      ...(extraNames.length > 0 ? { downstreamTools: new Set(extraNames) } : {}),
      ...(opts.downstreamLabels !== undefined ? { downstreamLabels: opts.downstreamLabels } : {}),
      checkTenantMismatch: async (call, principal) => {
        if (call.name === "memory.get") {
          if (memoryHistoryUnavailable(opts.stateDir, store)) return false;
          const id = call.arguments.id;
          if (typeof id !== "string") return false;
          if (memoryExistsForTenant(opts.stateDir, id, principal, store)) return false;
          return memoryBelongsToOtherTenant(opts.stateDir, id, tenantKey(principal), store);
        }
        if (call.name === "audit.explain") {
          // A left-out inputs line is not copied into the record. The owner
          // cannot be named, so the call is a signed deny (`tenant-mismatch`).
          // That is deliberate: see docs/STATUS.md, "Ledger lines with a
          // repeated member name". The explain answer itself stays the parsed
          // one, because that answer is hashed and signed.
          const ref = call.arguments.ref;
          if (typeof ref !== "string" || ref === "") return false;
          const decisions = await ledger.decisions();
          if (!decisions.some((d) => d.claims.ref === ref)) return false;
          const owner = await inputsPrincipal(opts.stateDir, ref);
          if (owner === null) return true;
          return tenantKey(owner) !== tenantKey(principal);
        }
        return false;
      },
    });

    return {
      proxy,
      ledger,
      policy,
      policyHash: policy.hash,
      policyDocument,
      listTools: () => (extraNames.length === 0 ? TOOL_NAMES : [...TOOL_NAMES, ...extraNames]),
      explainOpts,
      recordSigner: opts.recordSigner,
      memoryStore: store,
      stopAlarms,
      ...(opts.keysDir ? { keysDir: opts.keysDir } : {}),
      ...(opts.modelGate ? { modelIdentity: (brain: string, evidence?: { source?: "measured" | "declared"; digest?: string | null }) => opts.modelGate!.identity(brain, evidence) } : {}),
    };
  } catch (err) {
    guardCleanup("stopAlarms", () => stopAlarms());
    guardCleanup(`ledger lock ${join(opts.stateDir, "ledger.lock")}`, () => ledger.close());
    throw err;
  }
}
