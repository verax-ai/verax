import { createPrivateKey, createPublicKey, randomBytes, randomUUID, sign, verify } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { canonical } from "@cedulon/core";
import { isAlarmEventId, markAlarmDelivered, writeAlarmOutbox } from "./alarm-outbox.ts";
import { pokeAlarmDelivery, postAlarmWebhook } from "./alarm-webhook.ts";
import { renameWhenLetGo } from "./atomic-write.ts";
import { isAllowedAlarmWebhookUrl } from "./config.ts";
import { recordKeyId, tryLoadRecordKeys } from "./incidents.ts";
import { resolveKeysDir } from "./keys.ts";

/** Algorithm argument of the model-incident `sign` call. Null selects the record key type. */
export const MODEL_INCIDENT_SIGN_ALG: null = null;

/**
 * A model incident is not `verax.incident.v1`. That purpose is a global
 * memory-integrity halt. This one is a brain-scoped refusal: the body does
 * not write `halted`, and other brains keep running. The envelope is signed
 * with the record key and, when a webhook is configured, copied into the
 * same alarm outbox.
 */
export const MODEL_INCIDENT_PURPOSE = "verax.model-incident.v1";
export const MODEL_INCIDENTS_DIR = "model-incidents";

const TRIGGERS = new Set(["model-weights-changed", "model-pin-invalid"]);
const SHA_RE = /^[0-9a-f]{64}$/;

export type ModelIncidentPayload = {
  v: 1;
  purpose: typeof MODEL_INCIDENT_PURPOSE;
  eventId: string;
  observedAt: number;
  triggerCode: "model-weights-changed" | "model-pin-invalid";
  brain: string;
  scopeKind: "brain";
  enforcementState: "refused";
  keyId: string;
  finding: string;
  pinned: string;
  measured: string | null;
};

export type ModelIncidentSignature = "verifies" | "does-not-verify" | "unreadable";

export type ReadModelIncident = {
  eventId: string;
  signature: ModelIncidentSignature;
  payload: ModelIncidentPayload | null;
};

function oneLine(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return text.replace(/[\r\n]+/g, " ").slice(0, 300);
}

function writeDurable(path: string, body: string): void {
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, body, { encoding: "utf8", mode: 0o600 });
  renameWhenLetGo(tmp, path);
  try {
    chmodSync(path, 0o600);
  } catch {
    // Windows may refuse chmod; the file is already written.
  }
}

function triggerOf(code: string): ModelIncidentPayload["triggerCode"] {
  return code.startsWith("model-pin-invalid:") ? "model-pin-invalid" : "model-weights-changed";
}

function payloadOf(opts: {
  eventId: string;
  observedAt: number;
  code: string;
  brain: string;
  pinned: string;
  measured: string | null;
  publicKeyPem: string;
}): ModelIncidentPayload {
  const triggerCode = triggerOf(opts.code);
  return {
    v: 1,
    purpose: MODEL_INCIDENT_PURPOSE,
    eventId: opts.eventId,
    observedAt: opts.observedAt,
    triggerCode,
    brain: opts.brain,
    scopeKind: "brain",
    enforcementState: "refused",
    keyId: recordKeyId(opts.publicKeyPem),
    finding: opts.code,
    pinned: opts.pinned,
    measured: opts.measured,
  };
}

/** Sign, keep the envelope, and post it when a webhook is configured. */
export async function raiseModelIncident(opts: {
  stateDir: string;
  brain: string;
  code: string;
  pinned: string;
  measured: string | null;
  publicKeyPem?: string;
  privateKeyPem?: string;
  alarmWebhookUrl?: string;
  now?: number;
}): Promise<void> {
  const keys =
    opts.publicKeyPem && opts.privateKeyPem
      ? { publicKeyPem: opts.publicKeyPem, privateKeyPem: opts.privateKeyPem }
      : tryLoadRecordKeys(opts.stateDir);
  if (!keys) {
    process.stderr.write("verax: model-incident: record key unavailable\n");
    return;
  }
  const eventId = randomUUID();
  if (!isAlarmEventId(eventId)) throw new Error("model-incident-event-id");
  const payload = payloadOf({
    eventId,
    observedAt: opts.now ?? Date.now(),
    code: opts.code,
    brain: opts.brain,
    pinned: opts.pinned,
    measured: opts.measured,
    publicKeyPem: keys.publicKeyPem,
  });
  const sig = sign(MODEL_INCIDENT_SIGN_ALG, Buffer.from(canonical(payload), "utf8"), createPrivateKey(keys.privateKeyPem)).toString(
    "base64",
  );
  const envelope = { payload, sig };
  writeDurable(join(opts.stateDir, MODEL_INCIDENTS_DIR, `${eventId}.json`), `${JSON.stringify(envelope)}\n`);
  const url = opts.alarmWebhookUrl?.trim() ?? "";
  if (url === "") return;
  if (!isAllowedAlarmWebhookUrl(url)) {
    process.stderr.write("verax: model-incident: alarm webhook url refused\n");
    return;
  }
  writeAlarmOutbox(opts.stateDir, envelope);
  const delivered = await postAlarmWebhook(url, envelope);
  if (delivered) markAlarmDelivered(opts.stateDir, envelope);
  else pokeAlarmDelivery(opts.stateDir);
}

function isPayload(value: unknown, eventId: string): value is ModelIncidentPayload {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  if (row.v !== 1 || row.purpose !== MODEL_INCIDENT_PURPOSE) return false;
  if (row.eventId !== eventId || row.scopeKind !== "brain" || row.enforcementState !== "refused") return false;
  if (typeof row.triggerCode !== "string" || !TRIGGERS.has(row.triggerCode)) return false;
  if (typeof row.brain !== "string" || row.brain === "") return false;
  if (typeof row.finding !== "string" || row.finding === "") return false;
  if (typeof row.pinned !== "string" || row.pinned === "") return false;
  if (typeof row.keyId !== "string" || row.keyId === "") return false;
  if (typeof row.observedAt !== "number" || !Number.isFinite(row.observedAt)) return false;
  if (row.measured !== null && (typeof row.measured !== "string" || !SHA_RE.test(row.measured))) return false;
  return true;
}

function publicPems(stateDir: string, keysDir?: string | null): string[] {
  const pems: string[] = [];
  const add = (dir: string): void => {
    try {
      const pem = readFileSync(join(dir, "record.public.pem"), "utf8");
      if (pem.trim() !== "" && !pems.includes(pem)) pems.push(pem);
    } catch {
      // That directory has no record public key.
    }
  };
  add(resolveKeysDir(stateDir, keysDir));
  add(resolveKeysDir(stateDir));
  return pems;
}

function signatureOf(payload: ModelIncidentPayload, sig: string, pems: readonly string[]): ModelIncidentSignature {
  let bytes: Buffer;
  let sigBuf: Buffer;
  try {
    bytes = Buffer.from(canonical(payload), "utf8");
    sigBuf = Buffer.from(sig, "base64");
  } catch {
    return "does-not-verify";
  }
  for (const pem of pems) {
    try {
      if (payload.keyId !== recordKeyId(pem)) continue;
      if (verify(null, bytes, createPublicKey(pem), sigBuf)) return "verifies";
    } catch {
      // The next key, if there is one.
    }
  }
  return "does-not-verify";
}

/** Signed model incidents in the state directory. A missing directory is none. */
export function readModelIncidents(stateDir: string, keysDir?: string | null): ReadModelIncident[] {
  const dir = join(stateDir, MODEL_INCIDENTS_DIR);
  let names: string[];
  try {
    if (!existsSync(dir)) return [];
    if (!statSync(dir).isDirectory()) return [{ eventId: MODEL_INCIDENTS_DIR, signature: "unreadable", payload: null }];
    names = readdirSync(dir).filter((name) => name.endsWith(".json")).sort();
  } catch (err) {
    process.stderr.write(`verax: model-incident: ${oneLine(err)}\n`);
    return [{ eventId: MODEL_INCIDENTS_DIR, signature: "unreadable", payload: null }];
  }
  const pems = publicPems(stateDir, keysDir);
  const rows: ReadModelIncident[] = [];
  for (const name of names) {
    const eventId = name.slice(0, -".json".length);
    if (!isAlarmEventId(eventId)) {
      rows.push({ eventId: name, signature: "unreadable", payload: null });
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(join(dir, name), "utf8")) as unknown;
    } catch {
      rows.push({ eventId, signature: "unreadable", payload: null });
      continue;
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      rows.push({ eventId, signature: "unreadable", payload: null });
      continue;
    }
    const envelope = parsed as { payload?: unknown; sig?: unknown };
    if (typeof envelope.sig !== "string" || envelope.sig === "" || !isPayload(envelope.payload, eventId)) {
      rows.push({ eventId, signature: "unreadable", payload: null });
      continue;
    }
    rows.push({
      eventId,
      payload: envelope.payload,
      signature: signatureOf(envelope.payload, envelope.sig, pems),
    });
  }
  return rows;
}

export function modelIncidentLine(row: ReadModelIncident): string {
  if (!row.payload) return `model-incident ${row.eventId} could not be read`;
  const measured = row.payload.measured === null ? "none" : row.payload.measured;
  const signature = row.signature === "verifies" ? "signature verifies" : "signature does not verify";
  return `model-incident ${row.eventId} ${row.payload.triggerCode} brain ${row.payload.brain} measured ${measured} ${signature}`;
}

export function modelIncidentRecord(row: ReadModelIncident): Record<string, unknown> {
  if (!row.payload) return { eventId: row.eventId, signature: row.signature };
  return {
    eventId: row.eventId,
    purpose: row.payload.purpose,
    triggerCode: row.payload.triggerCode,
    brain: row.payload.brain,
    finding: row.payload.finding,
    pinned: row.payload.pinned,
    measured: row.payload.measured,
    signature: row.signature,
  };
}
