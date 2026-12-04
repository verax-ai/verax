/**
 * Direct TLS observations for HTTPS targets the collector already selected.
 * Host and port stay on that internal target and are not copied onto the
 * report. The key-exchange group is read only from getEphemeralKeyInfo()
 * on an authorized socket. A hybrid name is the group this probe negotiated.
 */
import { X509Certificate, type KeyObject } from "node:crypto";
import { isIP } from "node:net";
import tls from "node:tls";

import { classForAlgorithm, type AlgorithmClass } from "./crypto-algorithms.ts";
import type { CryptoDetails, CryptoInventoryReport, CryptoInventoryRow, CryptoTlsTarget } from "./crypto-inventory.ts";

export const TLS_PROBE_LIMIT = 16;
export const TLS_PROBE_CONCURRENCY = 4;
export const TLS_PROBE_DEADLINE_MS = 3_000;

const TOKEN = /^[A-Za-z0-9._:+/-]+$/;

/**
 * Names Node reports from getEphemeralKeyInfo().name. Only X25519MLKEM768 is
 * a recognized hybrid. Other ML-KEM group names stay unclassified.
 */
const GROUP = new Map<string, { algorithm: string; class: "hybrid" | "classical" }>([
  ["X25519MLKEM768", { algorithm: "X25519MLKEM768", class: "hybrid" }],
  ["x25519mlkem768", { algorithm: "X25519MLKEM768", class: "hybrid" }],
  ["X25519", { algorithm: "X25519", class: "classical" }],
  ["x25519", { algorithm: "X25519", class: "classical" }],
  ["X448", { algorithm: "X448", class: "classical" }],
  ["x448", { algorithm: "X448", class: "classical" }],
  ["prime256v1", { algorithm: "prime256v1", class: "classical" }],
  ["secp256r1", { algorithm: "secp256r1", class: "classical" }],
  ["P-256", { algorithm: "P-256", class: "classical" }],
  ["secp384r1", { algorithm: "secp384r1", class: "classical" }],
  ["P-384", { algorithm: "P-384", class: "classical" }],
  ["secp521r1", { algorithm: "secp521r1", class: "classical" }],
  ["P-521", { algorithm: "P-521", class: "classical" }],
  ["ffdhe2048", { algorithm: "ffdhe2048", class: "classical" }],
  ["ffdhe3072", { algorithm: "ffdhe3072", class: "classical" }],
  ["ffdhe4096", { algorithm: "ffdhe4096", class: "classical" }],
  ["ffdhe6144", { algorithm: "ffdhe6144", class: "classical" }],
  ["ffdhe8192", { algorithm: "ffdhe8192", class: "classical" }],
]);

const UNTRUSTED = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_REVOKED",
  "CERT_SIGNATURE_FAILURE",
  "CERT_REJECTED",
]);

export type TlsProbeSocket = {
  authorized: boolean;
  destroy(): void;
  once(event: "secureConnect", listener: () => void): unknown;
  once(event: "error", listener: (err: Error) => void): unknown;
  getEphemeralKeyInfo?: () => unknown;
  getCipher?: () => { name?: string; standardName?: string; version?: string };
  getProtocol?: () => string | null;
  getPeerCertificate?: (detailed?: boolean) => object | null;
};

export type TlsProbeOptions = {
  /** Test trust anchor. The command has no CA flag and does not set one. */
  ca?: tls.ConnectionOptions["ca"];
  deadlineMs?: number;
  connect?: (options: tls.ConnectionOptions) => TlsProbeSocket;
};

export type TlsGroupClass = {
  algorithm: string | null;
  class: "hybrid" | "classical" | null;
  reason: "group-unavailable" | "group-unrecognized" | null;
};

/** Classify getEphemeralKeyInfo(). The cipher and the TLS version are not inputs. */
export function classifyEphemeralGroup(info: unknown): TlsGroupClass {
  if (info === null || info === undefined || typeof info !== "object") {
    return { algorithm: null, class: null, reason: "group-unavailable" };
  }
  const name = (info as { name?: unknown }).name;
  if (typeof name !== "string" || name === "") {
    return { algorithm: null, class: null, reason: "group-unavailable" };
  }
  const known = GROUP.get(name);
  if (!known) return { algorithm: null, class: null, reason: "group-unrecognized" };
  return { algorithm: known.algorithm, class: known.class, reason: null };
}

function token(value: unknown): string | undefined {
  if (typeof value !== "string" || !TOKEN.test(value)) return undefined;
  return value;
}

function handshakeDetails(socket: TlsProbeSocket): CryptoDetails | undefined {
  const details: CryptoDetails = {};
  try {
    const cipher = socket.getCipher?.();
    if (cipher && typeof cipher === "object") {
      const version = token(cipher.version);
      if (version) details.protocolVersion = version;
      const name = token(cipher.standardName) ?? token(cipher.name);
      if (name) details.cipher = name;
    }
  } catch {
    // An unreadable cipher is omitted. It is not a guess at the group.
  }
  try {
    const protocol = token(socket.getProtocol?.());
    if (protocol) details.protocolVersion = protocol;
  } catch {
    // Keep the version that came with the cipher, when that one was readable.
  }
  return Object.keys(details).length === 0 ? undefined : details;
}

function asBuffer(value: unknown): Buffer | null {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  return null;
}

const SIGNATURE_USES = new Set(["digitalSignature", "nonRepudiation", "contentCommitment", "keyCertSign", "cRLSign"]);
const KEY_USAGE_OID = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x0f]);

function derLength(buf: Buffer, index: number): { length: number; next: number } | null {
  const first = buf[index];
  if (first === undefined) return null;
  if ((first & 0x80) === 0) return { length: first, next: index + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 2 || index + 1 + count > buf.length) return null;
  let length = 0;
  for (let i = 0; i < count; i += 1) length = (length << 8) | buf[index + 1 + i]!;
  return { length, next: index + 1 + count };
}

/**
 * RFC 5280 keyUsage bits. Node's `keyUsage` list on this runtime carries the
 * extended-key-usage OID, so the signature bits are read from the extension.
 * Absent means the certificate does not state a key usage.
 */
function signatureKeyUsage(raw: Buffer): boolean | undefined {
  const at = raw.indexOf(KEY_USAGE_OID);
  if (at < 0) return undefined;
  let index = at + KEY_USAGE_OID.length;
  if (raw[index] === 0x01) {
    const booleanLength = derLength(raw, index + 1);
    if (!booleanLength) return undefined;
    index = booleanLength.next + booleanLength.length;
  }
  if (raw[index] !== 0x04) return undefined;
  const octet = derLength(raw, index + 1);
  if (!octet) return undefined;
  const body = raw.subarray(octet.next, octet.next + octet.length);
  if (body[0] !== 0x03) return undefined;
  const bitLength = derLength(body, 1);
  if (!bitLength || bitLength.length < 1) return undefined;
  const unused = body[bitLength.next] ?? 0;
  const data = body[bitLength.next + 1] ?? 0;
  const mask = unused === 0 ? 0xff : (0xff << unused) & 0xff;
  const bits = data & mask;
  return (bits & 0x80) !== 0 || (bits & 0x40) !== 0 || (bits & 0x04) !== 0 || (bits & 0x02) !== 0;
}

const NAMED_CURVE: Record<string, { curve: string; signature: string; bare: string }> = {
  prime256v1: { curve: "P-256", signature: "ECDSA-P256", bare: "P-256" },
  secp256r1: { curve: "P-256", signature: "ECDSA-P256", bare: "P-256" },
  "P-256": { curve: "P-256", signature: "ECDSA-P256", bare: "P-256" },
  secp384r1: { curve: "P-384", signature: "ECDSA-P384", bare: "P-384" },
  "P-384": { curve: "P-384", signature: "ECDSA-P384", bare: "P-384" },
  secp521r1: { curve: "P-521", signature: "ECDSA-P521", bare: "P-521" },
  "P-521": { curve: "P-521", signature: "ECDSA-P521", bare: "P-521" },
};

const RSA_BITS: Record<number, string> = {
  2048: "RSA-2048",
  3072: "RSA-3072",
  7680: "RSA-7680",
  15360: "RSA-15360",
};

type PeerKey = {
  algorithm: string | null;
  class: AlgorithmClass | null;
  reason: string | null;
  status: "measured" | "error";
  details?: CryptoDetails;
};

function measuredKey(algorithm: string, details?: CryptoDetails): PeerKey {
  const present = details && Object.keys(details).length > 0 ? details : undefined;
  return { algorithm, class: classForAlgorithm(algorithm), reason: null, status: "measured", details: present };
}

/** Key type, and the curve or modulus the certificate itself states. */
export function peerKeyFromCertificate(raw: Buffer): PeerKey {
  try {
    const certificate = new X509Certificate(raw);
    const key: KeyObject = certificate.publicKey;
    const type = key.asymmetricKeyType;
    const usage = certificate.keyUsage;
    const signs = (usage?.some((name) => SIGNATURE_USES.has(name)) ?? false) || signatureKeyUsage(raw) === true;
    if (type === "ed25519") return measuredKey("Ed25519");
    if (type === "ed448") return measuredKey("Ed448");
    if (type === "ec") {
      const rawCurve = key.asymmetricKeyDetails?.namedCurve;
      const known = typeof rawCurve === "string" ? NAMED_CURVE[rawCurve] : undefined;
      if (!known) {
        const details: CryptoDetails = {};
        const curve = token(rawCurve);
        if (curve) details.namedCurve = curve;
        return measuredKey("ec", details);
      }
      return measuredKey(signs ? known.signature : known.bare, { namedCurve: known.curve });
    }
    if (type === "rsa" || type === "rsa-pss") {
      const modulus = key.asymmetricKeyDetails?.modulusLength;
      const details: CryptoDetails = {};
      if (typeof modulus === "number" && Number.isInteger(modulus) && modulus > 0 && modulus % 8 === 0) details.keyBytes = modulus / 8;
      if (type === "rsa-pss") return measuredKey("RSASSA-PSS", details);
      const named = typeof modulus === "number" ? RSA_BITS[modulus] : undefined;
      return measuredKey(named ?? "rsa", details);
    }
    return { algorithm: null, class: null, reason: "peer-key-unrecognized", status: "measured" };
  } catch {
    return { algorithm: null, class: null, reason: "peer-key-unreadable", status: "error" };
  }
}

function peerMetadata(socket: TlsProbeSocket): PeerKey {
  let raw: Buffer | null = null;
  try {
    const cert = socket.getPeerCertificate?.(false);
    if (cert && typeof cert === "object" && "raw" in cert) raw = asBuffer((cert as { raw?: unknown }).raw);
  } catch {
    raw = null;
  }
  if (!raw) return { algorithm: null, class: null, reason: "peer-key-unreadable", status: "error" };
  return peerKeyFromCertificate(raw);
}

function connectRow(
  target: CryptoTlsTarget,
  status: CryptoInventoryRow["status"],
  reason: string | null,
  algorithm: string | null,
  groupClass: CryptoInventoryRow["class"],
  details?: CryptoDetails,
): CryptoInventoryRow {
  const built: CryptoInventoryRow = {
    id: target.id,
    component: "tls",
    role: target.role,
    operation: "connect",
    algorithm,
    identifier: null,
    class: groupClass,
    status,
    source: "tls-handshake",
    scope: "direct-tls",
    reason,
  };
  if (details) built.details = details;
  return built;
}

function peerRow(target: CryptoTlsTarget, peer: ReturnType<typeof peerMetadata>): CryptoInventoryRow {
  const built: CryptoInventoryRow = {
    id: `${target.id}.peer-key`,
    component: "tls",
    role: target.role,
    operation: "peer-key",
    algorithm: peer.algorithm,
    identifier: null,
    class: peer.class,
    status: peer.status,
    source: "tls-handshake",
    scope: "direct-tls",
    reason: peer.reason,
  };
  if (peer.details) built.details = peer.details;
  return built;
}

function failureReason(err: unknown): string {
  const code = err && typeof err === "object" && "code" in err ? (err as { code?: unknown }).code : undefined;
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID" || code === "CERT_ALTNAME_INVALID") return "tls-hostname";
  if (typeof code === "string" && UNTRUSTED.has(code)) return "tls-untrusted";
  return "tls-error";
}

function connectionOptions(target: CryptoTlsTarget, ca: TlsProbeOptions["ca"]): tls.ConnectionOptions {
  const options: tls.ConnectionOptions = {
    host: target.host,
    port: target.port,
    rejectUnauthorized: true,
  };
  if (isIP(target.host) === 0) options.servername = target.host;
  if (ca !== undefined) options.ca = ca;
  return options;
}

let rejectUnauthorizedWarningCaptured = false;

/**
 * Node prints this when NODE_TLS_REJECT_UNAUTHORIZED=0, including under
 * --trace-warnings, and the stack names this file. The socket still sets
 * rejectUnauthorized. The variable is left as it was.
 */
function captureRejectUnauthorizedWarning(): void {
  if (rejectUnauthorizedWarningCaptured) return;
  rejectUnauthorizedWarningCaptured = true;
  const original = process.emitWarning;
  process.emitWarning = ((warning: string | Error, ...args: unknown[]) => {
    const message = typeof warning === "string" ? warning : warning.message;
    if (message.includes("NODE_TLS_REJECT_UNAUTHORIZED")) return;
    return (original as (...values: unknown[]) => void).call(process, warning, ...args);
  }) as typeof process.emitWarning;
}

function defaultConnect(options: tls.ConnectionOptions): TlsProbeSocket {
  captureRejectUnauthorizedWarning();
  return tls.connect(options);
}

/** One connection per host, port, and SNI. An address with no DNS name has no SNI. */
function endpointKey(target: CryptoTlsTarget): string {
  const sni = isIP(target.host) === 0 ? target.host : "";
  return JSON.stringify([target.host, target.port, sni]);
}

function attachObservation(
  target: CryptoTlsTarget,
  row: CryptoInventoryRow,
  peer: CryptoInventoryRow | undefined,
): { row: CryptoInventoryRow; peer?: CryptoInventoryRow } {
  const next: CryptoInventoryRow = { ...row, id: target.id, role: target.role };
  if (row.details) next.details = { ...row.details };
  if (!peer) return { row: next };
  const copied: CryptoInventoryRow = { ...peer, id: `${target.id}.peer-key`, role: target.role };
  if (peer.details) copied.details = { ...peer.details };
  return { row: next, peer: copied };
}

function probeOne(target: CryptoTlsTarget, options: TlsProbeOptions): Promise<{ row: CryptoInventoryRow; peer?: CryptoInventoryRow }> {
  const connect = options.connect ?? defaultConnect;
  const deadline = options.deadlineMs ?? TLS_PROBE_DEADLINE_MS;
  return new Promise((resolve) => {
    let socket: TlsProbeSocket | undefined;
    let settled = false;
    const started = Date.now();
    const expired = () => Date.now() - started >= deadline;
    const timeoutRow = () => connectRow(target, "error", "tls-timeout", null, null);
    const finish = (row: CryptoInventoryRow, peer?: CryptoInventoryRow) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket) {
        try {
          socket.destroy();
        } catch {
          // Already closed. The row does not change.
        }
      }
      resolve(peer ? { row, peer } : { row });
    };
    const timer = setTimeout(() => finish(timeoutRow()), deadline);
    let opened: TlsProbeSocket;
    try {
      opened = connect(connectionOptions(target, options.ca));
    } catch {
      finish(connectRow(target, "error", "tls-error", null, null));
      return;
    }
    socket = opened;
    if (settled) {
      try {
        opened.destroy();
      } catch {
        // The deadline already destroyed it, or it was already closed.
      }
      return;
    }
    if (expired()) {
      finish(timeoutRow());
      return;
    }
    opened.once("secureConnect", () => {
      if (expired()) {
        finish(timeoutRow());
        return;
      }
      if (!opened.authorized) {
        finish(connectRow(target, "error", "tls-untrusted", null, null));
        return;
      }
      try {
        let group: TlsGroupClass;
        try {
          group = classifyEphemeralGroup(opened.getEphemeralKeyInfo?.());
        } catch {
          group = { algorithm: null, class: null, reason: "group-unavailable" };
        }
        finish(connectRow(target, "measured", group.reason, group.algorithm, group.class, handshakeDetails(opened)), peerRow(target, peerMetadata(opened)));
      } catch {
        finish(connectRow(target, "error", "tls-error", null, null));
      }
    });
    opened.once("error", (err) => {
      finish(connectRow(target, "error", failureReason(err), null, null));
    });
  });
}

async function probePool(
  targets: readonly CryptoTlsTarget[],
  options: TlsProbeOptions,
): Promise<Array<{ row: CryptoInventoryRow; peer?: CryptoInventoryRow }>> {
  const results = new Array<{ row: CryptoInventoryRow; peer?: CryptoInventoryRow }>(targets.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(TLS_PROBE_CONCURRENCY, targets.length) }, async () => {
    while (cursor < targets.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await probeOne(targets[index]!, options);
    }
  });
  await Promise.all(workers);
  return results;
}

function byId(a: { id: string }, b: { id: string }): number {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function limited(existing: CryptoInventoryRow): CryptoInventoryRow {
  const next: CryptoInventoryRow = {
    ...existing,
    algorithm: null,
    identifier: null,
    class: null,
    status: "not-measured",
    reason: "probe-limit",
  };
  delete next.details;
  return next;
}

/**
 * Probe the collector's HTTPS targets. At most 16, four at a time, each under
 * one deadline that starts before connect and therefore includes DNS. The same
 * host, port, and SNI is contacted once, and that observation is copied onto
 * every selected row that names it. Targets past the limit are not-measured.
 * A failed handshake stays a row and does not fail the command.
 */
export async function applyTlsProbes(
  report: CryptoInventoryReport,
  targets: readonly CryptoTlsTarget[],
  options: TlsProbeOptions = {},
): Promise<CryptoInventoryReport> {
  const ordered = [...targets].sort(byId);
  const selected = ordered.slice(0, TLS_PROBE_LIMIT);
  const skipped = ordered.slice(TLS_PROBE_LIMIT);
  const groups = new Map<string, CryptoTlsTarget[]>();
  for (const target of selected) {
    const key = endpointKey(target);
    const group = groups.get(key);
    if (group) group.push(target);
    else groups.set(key, [target]);
  }
  const representatives = [...groups.values()].map((group) => group[0]!);
  const probed = representatives.length === 0 ? [] : await probePool(representatives, options);
  const rows = new Map(report.rows.map((item) => [item.id, item]));
  for (const target of skipped) {
    const existing = rows.get(target.id);
    if (existing) rows.set(target.id, limited(existing));
  }
  const extra: CryptoInventoryRow[] = [];
  let index = 0;
  for (const group of groups.values()) {
    const result = probed[index];
    index += 1;
    if (!result) continue;
    for (const target of group) {
      const attached = attachObservation(target, result.row, result.peer);
      rows.set(attached.row.id, attached.row);
      if (attached.peer) extra.push(attached.peer);
    }
  }
  return {
    schemaVersion: report.schemaVersion,
    observedAt: report.observedAt,
    observer: report.observer,
    rows: [...rows.values(), ...extra].sort(byId),
  };
}
