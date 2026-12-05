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
  /** SSL_get_shared_sigalgs. Empty on a TLS 1.3 client that was not asked for a certificate. */
  getSharedSigalgs?: () => unknown;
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

/** RFC 5280 section 4.2.1.3. id-ce-keyUsage is 2.5.29.15. */
const KEY_USAGE_OID = Buffer.from([0x55, 0x1d, 0x0f]);
/** digitalSignature, nonRepudiation (contentCommitment), keyCertSign, cRLSign. */
const SIGNATURE_KEY_USAGE_BITS = [0, 1, 5, 6];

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

function readTlv(buf: Buffer, offset: number): { tag: number; valueStart: number; end: number } | undefined {
  if (offset < 0 || offset >= buf.length) return undefined;
  const tag = buf[offset];
  if (tag === undefined) return undefined;
  let cursor = offset + 1;
  if (cursor >= buf.length) return undefined;
  const first = buf[cursor];
  if (first === undefined) return undefined;
  cursor += 1;
  let length = first;
  if ((first & 0x80) !== 0) {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || cursor + count > buf.length) return undefined;
    length = 0;
    for (let index = 0; index < count; index += 1) length = length * 256 + (buf[cursor + index] ?? 0);
    cursor += count;
  }
  const end = cursor + length;
  if (end > buf.length) return undefined;
  return { tag, valueStart: cursor, end };
}

function keyUsageBit(payload: Buffer, unused: number, bit: number): boolean {
  const width = payload.length * 8 - unused;
  if (bit < 0 || bit >= width || unused > 7) return false;
  const byte = payload[Math.floor(bit / 8)];
  if (byte === undefined) return false;
  return (byte & (1 << (7 - (bit % 8)))) !== 0;
}

/**
 * RFC 5280 keyUsage bits from the certificate's extension, walked as DER.
 * `X509Certificate.keyUsage` on Node 24.22.1 is the extended-key-usage OID
 * list (`ncrypto` reads `NID_ext_key_usage`), so a leaf with digitalSignature
 * and serverAuth reports the serverAuth OID from that property.
 *
 * `signature` is a signature bit. `other` is a keyUsage extension without
 * one. `absent` is a certificate that has no keyUsage extension. A walker
 * that cannot finish does not claim the extension is absent.
 */
type KeyUsageState = "signature" | "other" | "absent";

function keyUsageState(raw: Buffer): KeyUsageState {
  const certificate = readTlv(raw, 0);
  if (!certificate || certificate.tag !== 0x30) return "other";
  const tbs = readTlv(raw, certificate.valueStart);
  if (!tbs || tbs.tag !== 0x30 || tbs.end > certificate.end) return "other";
  let extensions: { valueStart: number; end: number } | undefined;
  for (let offset = tbs.valueStart; offset < tbs.end; ) {
    const field = readTlv(raw, offset);
    if (!field || field.end <= offset) return "other";
    if (field.tag === 0xa3) {
      const inner = readTlv(raw, field.valueStart);
      if (!inner || inner.tag !== 0x30 || inner.end > field.end) return "other";
      extensions = inner;
      break;
    }
    offset = field.end;
  }
  if (!extensions) return "absent";
  for (let offset = extensions.valueStart; offset < extensions.end; ) {
    const extension = readTlv(raw, offset);
    if (!extension || extension.tag !== 0x30 || extension.end <= offset) return "other";
    offset = extension.end;
    const id = readTlv(raw, extension.valueStart);
    if (!id || id.tag !== 0x06 || id.end > extension.end) continue;
    if (!raw.subarray(id.valueStart, id.end).equals(KEY_USAGE_OID)) continue;
    let cursor = id.end;
    const marker = readTlv(raw, cursor);
    if (marker && marker.tag === 0x01 && marker.end <= extension.end) cursor = marker.end;
    const value = readTlv(raw, cursor);
    if (!value || value.tag !== 0x04 || value.end > extension.end) return "other";
    const bits = readTlv(raw, value.valueStart);
    if (!bits || bits.tag !== 0x03 || bits.end > value.end || bits.valueStart >= bits.end) return "other";
    const unused = raw[bits.valueStart];
    if (unused === undefined || unused > 7) return "other";
    const payload = raw.subarray(bits.valueStart + 1, bits.end);
    return SIGNATURE_KEY_USAGE_BITS.some((bit) => keyUsageBit(payload, unused, bit)) ? "signature" : "other";
  }
  return "absent";
}

function signatureKeyUsage(raw: Buffer): boolean {
  return keyUsageState(raw) === "signature";
}

/**
 * Key type and curve or modulus come from `X509Certificate.publicKey`.
 * An EC key whose keyUsage extension has a signature bit is the signature
 * entry for that curve. Absent that bit, the EC key stays the curve.
 * The probe applies the handshake scheme only when keyUsage itself is absent.
 */
export function peerKeyFromCertificate(raw: Buffer): PeerKey {
  try {
    const certificate = new X509Certificate(raw);
    const key: KeyObject = certificate.publicKey;
    const type = key.asymmetricKeyType;
    const signs = signatureKeyUsage(raw);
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

/**
 * Node's getSharedSigalgs formats ECDSA as "ECDSA+" and the hash short name.
 * The TLS 1.3 names are the IANA schemes from RFC 8446 section 4.2.3.
 */
const HANDSHAKE_CURVE: Readonly<Record<string, { signature: string; schemes: readonly string[] }>> = {
  "P-256": { signature: "ECDSA-P256", schemes: ["ECDSA+SHA256", "ecdsa_secp256r1_sha256"] },
  "P-384": { signature: "ECDSA-P384", schemes: ["ECDSA+SHA384", "ecdsa_secp384r1_sha384"] },
  "P-521": { signature: "ECDSA-P521", schemes: ["ECDSA+SHA512", "ecdsa_secp521r1_sha512"] },
};

function sharedSigalgs(socket: TlsProbeSocket): string[] | undefined {
  if (typeof socket.getSharedSigalgs !== "function") return undefined;
  let value: unknown;
  try {
    value = socket.getSharedSigalgs();
  } catch {
    return undefined;
  }
  if (!Array.isArray(value) || value.length === 0) return undefined;
  const names = value.filter((entry): entry is string => typeof entry === "string" && entry.length > 0 && entry.length <= 64);
  return names.length === 0 ? undefined : names;
}

function negotiatedProtocol(socket: TlsProbeSocket): string | undefined {
  if (typeof socket.getProtocol !== "function") return undefined;
  try {
    const value = socket.getProtocol();
    return typeof value === "string" && value.length > 0 ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A certificate with no keyUsage extension does not say whether the key
 * signs. In TLS 1.3 the client still verifies CertificateVerify with that
 * key (RFC 8446 section 4.4.3). Section 4.2.3 allows one ECDSA scheme for
 * each of these curves.
 *
 * getSharedSigalgs() is SSL_get_shared_sigalgs. On a TLS 1.3 client the
 * list is empty: the server sends signature_algorithms only in
 * CertificateRequest, and this probe does not offer a client certificate.
 * OpenSSL keeps the CertificateVerify scheme for
 * SSL_get_peer_signature_type_nid. Node's socket does not expose that call.
 *
 * An empty or missing list is not a read of the scheme. The negotiated
 * protocol is the value this socket does expose. TLSv1.3 and one of these
 * curves fix the scheme, so the row is the signature entry. A non-empty
 * list is used as given: a matching name selects that entry, and any other
 * list leaves the curve with signature-scheme-unrecognized. When the list
 * is missing and the protocol is not TLSv1.3, the curve stays and the
 * reason is signature-scheme-unreadable. A keyUsage extension that is
 * present is the certificate's answer and is not replaced.
 */
function applyHandshakeScheme(socket: TlsProbeSocket, raw: Buffer, peer: PeerKey): PeerKey {
  if (peer.status !== "measured" || peer.algorithm === null) return peer;
  if (keyUsageState(raw) !== "absent") return peer;
  const known = HANDSHAKE_CURVE[peer.algorithm];
  if (!known) return peer;
  const schemes = sharedSigalgs(socket);
  if (schemes) {
    if (schemes.some((name) => known.schemes.includes(name))) return measuredKey(known.signature, peer.details);
    return { ...peer, reason: "signature-scheme-unrecognized" };
  }
  if (negotiatedProtocol(socket) === "TLSv1.3") return measuredKey(known.signature, peer.details);
  return { ...peer, reason: "signature-scheme-unreadable" };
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
  return applyHandshakeScheme(socket, raw, peerKeyFromCertificate(raw));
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

/**
 * Node emits its certificate warning once per process, from tls.connect, when
 * NODE_TLS_REJECT_UNAUTHORIZED is "0". The stack names this file. The socket
 * still sets rejectUnauthorized. The variable is cleared for that call and
 * restored before this function returns, so the one-shot warning remains for
 * a later connection. The probe also filters the warning, and that filter is
 * removed when applyTlsProbes returns.
 */
function defaultConnect(options: tls.ConnectionOptions): TlsProbeSocket {
  const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  if (previous === "0") delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  try {
    return tls.connect(options);
  } finally {
    if (previous === "0") process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
  }
}

function suppressRejectUnauthorizedWarning(): () => void {
  const original = process.emitWarning;
  process.emitWarning = ((warning: string | Error, ...args: unknown[]) => {
    const message = typeof warning === "string" ? warning : warning.message;
    if (message.includes("NODE_TLS_REJECT_UNAUTHORIZED")) return;
    return (original as (...values: unknown[]) => void).call(process, warning, ...args);
  }) as typeof process.emitWarning;
  return () => {
    process.emitWarning = original;
  };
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
      finish(connectRow(target, "error", expired() ? "tls-timeout" : "tls-error", null, null));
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
      if (expired()) {
        finish(timeoutRow());
        return;
      }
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
 * Probe the collector's HTTPS targets. At most 16 distinct host, port, and
 * SNI values, four at a time. The deadline starts before connect and therefore
 * includes DNS. One observation is copied onto every row of a probed endpoint.
 * Rows of an endpoint past the limit are not-measured. A failed handshake
 * stays a row and does not fail the command.
 */
export async function applyTlsProbes(
  report: CryptoInventoryReport,
  targets: readonly CryptoTlsTarget[],
  options: TlsProbeOptions = {},
): Promise<CryptoInventoryReport> {
  const restoreWarnings = suppressRejectUnauthorizedWarning();
  try {
    const ordered = [...targets].sort(byId);
    const groups = new Map<string, CryptoTlsTarget[]>();
    for (const target of ordered) {
      const key = endpointKey(target);
      const group = groups.get(key);
      if (group) group.push(target);
      else groups.set(key, [target]);
    }
    const grouped = [...groups.values()];
    const selected = grouped.slice(0, TLS_PROBE_LIMIT);
    const skipped = grouped.slice(TLS_PROBE_LIMIT);
    const representatives = selected.map((group) => group[0]!);
    const probed = representatives.length === 0 ? [] : await probePool(representatives, options);
    const rows = new Map(report.rows.map((item) => [item.id, item]));
    for (const group of skipped) {
      for (const target of group) {
        const existing = rows.get(target.id);
        if (existing) rows.set(target.id, limited(existing));
      }
    }
    const extra: CryptoInventoryRow[] = [];
    let index = 0;
    for (const group of selected) {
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
  } finally {
    restoreWarnings();
  }
}
