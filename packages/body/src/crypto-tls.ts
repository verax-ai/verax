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

/**
 * RFC 5280 section 4.2.1.3 bit names. Node 24.22.1's `X509Certificate.keyUsage`
 * is the extended-key-usage OID list: `ncrypto` `X509View::getKeyUsage` calls
 * `X509_get_ext_d2i` with `NID_ext_key_usage`
 * (https://github.com/nodejs/node/blob/v24.22.1/deps/ncrypto/ncrypto.cc).
 * A leaf with digitalSignature and serverAuth therefore reports
 * `1.3.6.1.5.5.7.3.1`, and a keyAgreement-only leaf reports nothing. Those
 * two are the same result here: the key-usage extension was not read. A
 * runtime that returns these bit names is honored, and a name that is not a
 * signature use is not replaced by the handshake.
 */
const SIGNATURE_KEY_USAGE = new Set(["digitalSignature", "nonRepudiation", "contentCommitment", "keyCertSign", "cRLSign"]);
const KEY_USAGE_NAMES = new Set([
  ...SIGNATURE_KEY_USAGE,
  "keyEncipherment",
  "dataEncipherment",
  "keyAgreement",
  "encipherOnly",
  "decipherOnly",
]);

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

/**
 * `signature` is a documented RFC 5280 bit name on `certificate.keyUsage`.
 * `other` is a documented bit name that is not a signature use. `absent` is
 * an empty property, or a property that contains only OIDs. The serverAuth
 * OID is not a signature use.
 */
type KeyUsageState = "signature" | "other" | "absent";

function nodeKeyUsage(certificate: X509Certificate): KeyUsageState {
  const reported = certificate.keyUsage;
  if (!reported || reported.length === 0) return "absent";
  const names = reported.filter((entry) => KEY_USAGE_NAMES.has(entry));
  if (names.length === 0) return "absent";
  return names.some((entry) => SIGNATURE_KEY_USAGE.has(entry)) ? "signature" : "other";
}

/**
 * Key type and curve or modulus come from `X509Certificate.publicKey`.
 * An EC key is the signature entry for its curve only when Node reports a
 * signature key-usage name. Otherwise the EC key stays the curve. The probe
 * then applies the TLS 1.3 rule, which does not read a signature-algorithm list.
 */
export function peerKeyFromCertificate(raw: Buffer): PeerKey {
  try {
    const certificate = new X509Certificate(raw);
    const key: KeyObject = certificate.publicKey;
    const type = key.asymmetricKeyType;
    const signs = nodeKeyUsage(certificate) === "signature";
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
 * RFC 8446 section 4.2.3. In TLS 1.3 these curves sign CertificateVerify with
 * one scheme each: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
 * ecdsa_secp521r1_sha512. Any other protocol version keeps the bare curve.
 */
const TLS13_CURVE: Readonly<Record<string, { bare: string; signature: string }>> = {
  "P-256": { bare: "P-256", signature: "ECDSA-P256" },
  "ECDSA-P256": { bare: "P-256", signature: "ECDSA-P256" },
  "P-384": { bare: "P-384", signature: "ECDSA-P384" },
  "ECDSA-P384": { bare: "P-384", signature: "ECDSA-P384" },
  "P-521": { bare: "P-521", signature: "ECDSA-P521" },
  "ECDSA-P521": { bare: "P-521", signature: "ECDSA-P521" },
};

/**
 * The peer list of signature algorithms is not an input. TLS 1.3 maps the
 * curve to its one CertificateVerify scheme. Every other protocol version,
 * including a missing one, keeps the bare curve and says so.
 */
function applyProtocolScheme(socket: TlsProbeSocket, peer: PeerKey): PeerKey {
  if (peer.status !== "measured" || peer.algorithm === null) return peer;
  const known = TLS13_CURVE[peer.algorithm];
  if (!known) return peer;
  let protocol: string | null = null;
  try {
    const value = socket.getProtocol?.();
    protocol = typeof value === "string" ? value : null;
  } catch {
    protocol = null;
  }
  if (protocol === "TLSv1.3") return measuredKey(known.signature, peer.details);
  return { ...measuredKey(known.bare, peer.details), reason: "protocol-not-tls13" };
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
  return applyProtocolScheme(socket, peerKeyFromCertificate(raw));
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
 * NODE_TLS_REJECT_UNAUTHORIZED is "0". Node 24.22.1's getAllowUnauthorized
 * passes that sentence and no code. The socket still sets rejectUnauthorized.
 * The variable is cleared for this call and restored before this function
 * returns, so the one-shot warning remains for a later connection. The filter
 * is installed for the first overlapping probe and removed when the last one
 * returns. It swallows only the warning this function's own tls.connect
 * triggers: the code NODE_TLS_REJECT_UNAUTHORIZED when a runtime sets one,
 * otherwise that exact sentence, and only while this function is on the stack.
 * Every other warning reaches the process as before.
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

let warningDepth = 0;
let savedEmitWarning: typeof process.emitWarning | undefined;

/** The sentence Node 24.22.1 emits, and the code a runtime may attach to it. */
const FORCED_VALIDATION_WARNING =
  "Setting the NODE_TLS_REJECT_UNAUTHORIZED environment variable to '0' makes TLS connections and HTTPS requests insecure by disabling certificate verification.";
const FORCED_VALIDATION_CODE = "NODE_TLS_REJECT_UNAUTHORIZED";

function warningCode(warning: string | Error, args: unknown[]): string | undefined {
  const type = args[0];
  const code = args[1];
  if (typeof code === "string" && code.length > 0) return code;
  if (type && typeof type === "object" && !Array.isArray(type)) {
    const named = (type as { code?: unknown }).code;
    if (typeof named === "string" && named.length > 0) return named;
  }
  if (typeof warning !== "string") {
    const named = (warning as { code?: unknown }).code;
    if (typeof named === "string" && named.length > 0) return named;
  }
  return undefined;
}

function isForcedValidationWarning(warning: string | Error, args: unknown[]): boolean {
  const stack = new Error().stack ?? "";
  if (!stack.includes("defaultConnect")) return false;
  const named = warningCode(warning, args);
  if (named !== undefined) return named === FORCED_VALIDATION_CODE;
  const message = typeof warning === "string" ? warning : warning.message;
  return message === FORCED_VALIDATION_WARNING;
}

function suppressRejectUnauthorizedWarning(): () => void {
  if (warningDepth === 0) {
    savedEmitWarning = process.emitWarning;
    const original = process.emitWarning;
    process.emitWarning = ((warning: string | Error, ...args: unknown[]) => {
      if (isForcedValidationWarning(warning, args)) return;
      return (original as (...values: unknown[]) => void).call(process, warning, ...args);
    }) as typeof process.emitWarning;
  }
  warningDepth += 1;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    warningDepth -= 1;
    if (warningDepth > 0 || savedEmitWarning === undefined) return;
    process.emitWarning = savedEmitWarning;
    savedEmitWarning = undefined;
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
