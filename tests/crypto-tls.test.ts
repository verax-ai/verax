import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { createSign, generateKeyPairSync, X509Certificate, type KeyObject } from "node:crypto";
import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createNetServer, type Server as NetServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect as tlsConnect, createSecureContext, createServer as createTlsServer, type TLSSocket } from "node:tls";
import { describe, it } from "node:test";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

import { runCrypto } from "../packages/body/src/crypto-cli.ts";
import { renderCryptoCbom } from "../packages/body/src/crypto-cbom.ts";
import {
  collectCryptoInventoryObservation,
  presentCryptoReport,
  renderCryptoJson,
  renderCryptoText,
  type CryptoInventoryReport,
  type CryptoInventoryRow,
  type CryptoTlsTarget,
} from "../packages/body/src/crypto-inventory.ts";
import {
  TLS_PROBE_CONCURRENCY,
  TLS_PROBE_DEADLINE_MS,
  TLS_PROBE_LIMIT,
  applyTlsProbes,
  classifyEphemeralGroup,
  peerKeyFromCertificate,
  type TlsProbeSocket,
} from "../packages/body/src/crypto-tls.ts";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";

const require = createRequire(import.meta.url);
type Validator = ((data: unknown) => boolean) & { errors?: unknown };
const Ajv = require("ajv") as new (options: object) => { addSchema(schema: object): void; compile(schema: object): Validator };
const addFormats = require("ajv-formats") as (ajv: InstanceType<typeof Ajv>) => void;
const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const schemaDir = join(root, "tests", "fixtures", "cyclonedx-1.6");

const NODE_MAJOR = Number(process.versions.node.split(".")[0]);
const SIGNATURE_USE = new Set(["digitalSignature", "nonRepudiation", "contentCommitment", "keyCertSign", "cRLSign"]);

/** What `X509Certificate.keyUsage` itself lists. Not a scan of the certificate bytes. */
function nodeSignatureUse(raw: Buffer): boolean {
  const usage = new X509Certificate(raw).keyUsage ?? [];
  return usage.some((name) => SIGNATURE_USE.has(name));
}

const CN = "sentinel-cn-pqv0";
const PASS = "sentinel-pass-pqv0";
const HOST = "sentinel-host-pqv0.invalid";
const PATH = "sentinel-path-pqv0";
const QUERY = "sk-sentinel-query-pqv0";

function cleanEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return keepSigningObserveEnv({ ...env, ...extra });
}

function derLen(length: number): Buffer {
  if (length < 128) return Buffer.from([length]);
  const bytes: number[] = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function seq(...parts: Buffer[]): Buffer {
  return der(0x30, Buffer.concat(parts));
}

function oid(dotted: string): Buffer {
  const parts = dotted.split(".").map(Number);
  const encoded = [40 * parts[0]! + parts[1]!];
  for (const part of parts.slice(2)) {
    let value = part;
    const chunk = [value & 0x7f];
    value = Math.floor(value / 128);
    while (value > 0) {
      chunk.unshift((value & 0x7f) | 0x80);
      value = Math.floor(value / 128);
    }
    encoded.push(...chunk);
  }
  return der(0x06, Buffer.from(encoded));
}

function utf8(value: string): Buffer {
  return der(0x0c, Buffer.from(value, "utf8"));
}

function utc(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const text = `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return der(0x17, Buffer.from(text, "ascii"));
}

function bitString(payload: Buffer): Buffer {
  return der(0x03, Buffer.concat([Buffer.from([0x00]), payload]));
}

function intBytes(buf: Buffer): Buffer {
  const body = buf.length === 0 || (buf[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return der(0x02, body);
}

function pem(label: string, body: Buffer): string {
  const lines = body.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

const ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const COMMON_NAME = "2.5.4.3";
const BASIC_CONSTRAINTS = "2.5.29.19";
const SUBJECT_ALT_NAME = "2.5.29.17";
const KEY_USAGE = "2.5.29.15";
const EXTENDED_KEY_USAGE = "2.5.29.37";
const SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

function algorithmId(): Buffer {
  return seq(oid(ECDSA_SHA256));
}

function directoryName(commonName: string): Buffer {
  return seq(der(0x31, seq(oid(COMMON_NAME), utf8(commonName))));
}

function extension(id: string, critical: boolean, value: Buffer): Buffer {
  const parts = [oid(id)];
  if (critical) parts.push(der(0x01, Buffer.from([0xff])));
  parts.push(der(0x04, value));
  return seq(...parts);
}

type Issued = { cert: string; key: string; der: Buffer };

function issue(
  subject: string,
  issuer: Buffer,
  signer: KeyObject,
  extensions: Buffer[],
  serial: number,
  subjectKey?: { publicKey: KeyObject; privateKey: KeyObject },
): Issued {
  const { publicKey, privateKey } = subjectKey ?? generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const now = Date.now();
  const fields = [
    der(0xa0, der(0x02, Buffer.from([0x02]))),
    intBytes(Buffer.from([serial])),
    algorithmId(),
    issuer,
    seq(utc(new Date(now - 60_000)), utc(new Date(now + 24 * 60 * 60 * 1000))),
    directoryName(subject),
    spki,
  ];
  if (extensions.length > 0) fields.push(der(0xa3, seq(...extensions)));
  const tbs = seq(...fields);
  const signature = createSign("SHA256").update(tbs).sign(signer);
  const certificate = seq(tbs, algorithmId(), bitString(signature));
  return {
    cert: pem("CERTIFICATE", certificate),
    key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    der: certificate,
  };
}

type Material = { ca: string; otherCa: string; cert: string; key: string; leafDer: Buffer };

function issueMaterial(subject = CN, subjectKey?: { publicKey: KeyObject; privateKey: KeyObject }, leafExtensions?: Buffer[]): Material {
  const caName = directoryName("verax-probe-ca");
  const caKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const caSpki = caKey.publicKey.export({ type: "spki", format: "der" });
  const now = Date.now();
  const caTbs = seq(
    der(0xa0, der(0x02, Buffer.from([0x02]))),
    intBytes(Buffer.from([0x01])),
    algorithmId(),
    caName,
    seq(utc(new Date(now - 60_000)), utc(new Date(now + 24 * 60 * 60 * 1000))),
    caName,
    caSpki,
    der(0xa3, seq(
      extension(BASIC_CONSTRAINTS, true, seq(der(0x01, Buffer.from([0xff])))),
      extension(KEY_USAGE, true, bitString(Buffer.from([0x06]))),
    )),
  );
  const caSignature = createSign("SHA256").update(caTbs).sign(caKey.privateKey);
  const caDer = seq(caTbs, algorithmId(), bitString(caSignature));
  const leaf = issue(subject, caName, caKey.privateKey, leafExtensions ?? [
    extension(BASIC_CONSTRAINTS, true, seq(der(0x01, Buffer.from([0x00])))),
    extension(KEY_USAGE, true, bitString(Buffer.from([0x80]))),
    extension(EXTENDED_KEY_USAGE, false, seq(oid(SERVER_AUTH))),
    extension(SUBJECT_ALT_NAME, false, seq(der(0x82, Buffer.from("localhost", "ascii")))),
  ], 2, subjectKey);
  const otherName = directoryName("verax-probe-other");
  const otherKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const otherSpki = otherKey.publicKey.export({ type: "spki", format: "der" });
  const otherTbs = seq(
    der(0xa0, der(0x02, Buffer.from([0x02]))),
    intBytes(Buffer.from([0x03])),
    algorithmId(),
    otherName,
    seq(utc(new Date(now - 60_000)), utc(new Date(now + 24 * 60 * 60 * 1000))),
    otherName,
    otherSpki,
    der(0xa3, seq(extension(BASIC_CONSTRAINTS, true, seq(der(0x01, Buffer.from([0xff])))))),
  );
  const otherSignature = createSign("SHA256").update(otherTbs).sign(otherKey.privateKey);
  return {
    ca: pem("CERTIFICATE", caDer),
    otherCa: pem("CERTIFICATE", seq(otherTbs, algorithmId(), bitString(otherSignature))),
    cert: leaf.cert,
    key: leaf.key,
    leafDer: leaf.der,
  };
}

function blankReport(rows: CryptoInventoryRow[]): CryptoInventoryReport {
  return {
    schemaVersion: 1,
    observedAt: "2026-12-04T00:00:00.000Z",
    observer: { process: "verax crypto", node: "24.22.1", openssl: "3.5.9", bodyVersion: "0.11.0" },
    rows,
    signingCoverage: [],
  };
}

function tlsPlaceholder(id: string): CryptoInventoryRow {
  return {
    id,
    component: "tls",
    role: "downstream",
    operation: "connect",
    algorithm: null,
    identifier: null,
    class: null,
    status: "not-measured",
    source: "config",
    scope: "direct-tls",
    reason: "tls-not-probed",
  };
}

function byId(report: CryptoInventoryReport, id: string): CryptoInventoryRow {
  const found = report.rows.find((row) => row.id === id);
  assert.ok(found, id);
  return found;
}

class FakeSocket extends EventEmitter implements TlsProbeSocket {
  authorized = true;
  destroyed = false;
  destroyCount = 0;
  info: unknown;
  raw: Buffer | undefined;
  boom: Error | undefined;
  protocol: string | null = "TLSv1.3";
  sigalgs: readonly string[] | undefined = undefined;
  constructor(info: unknown, raw?: Buffer, boom?: Error) {
    super();
    this.info = info;
    this.raw = raw;
    this.boom = boom;
  }
  destroy(): void {
    this.destroyed = true;
    this.destroyCount += 1;
  }
  getEphemeralKeyInfo(): unknown {
    if (this.boom) throw this.boom;
    return this.info;
  }
  getCipher(): { name: string; standardName: string; version: string } {
    return { name: "TLS_AES_256_GCM_SHA384", standardName: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" };
  }
  getProtocol(): string | null {
    return this.protocol;
  }
  getSharedSigalgs(): readonly string[] | undefined {
    return this.sigalgs;
  }
  getPeerCertificate(): object {
    return this.raw ? { raw: this.raw, subject: { CN } } : {};
  }
}

function timeouts(): number {
  return process.getActiveResourcesInfo().filter((name) => name === "Timeout").length;
}

type Listening = {
  port: number;
  appBytes: number;
  connections: number;
  secure: number;
  closes: number;
  sni: string[];
  close(): Promise<void>;
  /** Resolves after every accepted socket has closed, then one turn. */
  settled(): Promise<void>;
};

function listen(material: Material, groups?: string): Promise<Listening> {
  let notify: (() => void) | undefined;
  const state: Listening = {
    port: 0,
    appBytes: 0,
    connections: 0,
    secure: 0,
    closes: 0,
    sni: [],
    close: async () => undefined,
    settled: () =>
      new Promise((resolve) => {
        const finish = () => resolve();
        const timer = setTimeout(finish, 1_000);
        const check = () => {
          if (state.connections > 0 && state.closes >= state.connections) {
            clearTimeout(timer);
            setImmediate(finish);
          }
        };
        notify = check;
        check();
      }),
  };
  const context = createSecureContext({ cert: material.cert, key: material.key });
  const server = createTlsServer({
    cert: material.cert,
    key: material.key,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    SNICallback: (servername, cb) => {
      state.sni.push(servername);
      cb(null, context);
    },
    ...(groups ? { ecdhCurve: groups } : {}),
  });
  server.on("connection", (socket) => {
    state.connections += 1;
    socket.on("close", () => {
      state.closes += 1;
      notify?.();
    });
  });
  server.on("secureConnection", (socket: TLSSocket) => {
    state.secure += 1;
    socket.on("data", (chunk: Buffer) => {
      state.appBytes += chunk.length;
    });
    socket.on("error", () => undefined);
  });
  server.on("tlsClientError", () => undefined);
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      state.port = address && typeof address === "object" ? address.port : 0;
      state.close = () =>
        new Promise((done) => {
          server.close(() => done());
        });
      resolve(state);
    });
  });
}

function anchorEnv(port: number, host: string): NodeJS.ProcessEnv {
  return cleanEnv({ VERAX_ANCHOR_SERVICE: `https://${host}:${port}/anchor` });
}

async function probeService(port: number, host: string, ca: string | undefined): Promise<CryptoInventoryReport> {
  const observed = collectCryptoInventoryObservation({ env: anchorEnv(port, host), stateDir: null, cwd: process.cwd() });
  assert.equal(observed.tlsTargets.length, 1);
  assert.equal(observed.tlsTargets[0]?.host, host);
  assert.equal(observed.tlsTargets[0]?.port, port);
  assert.equal(JSON.stringify(observed.report).includes(String(port)), false);
  return applyTlsProbes(observed.report, observed.tlsTargets, ca === undefined ? {} : { ca });
}

describe("verax crypto TLS probe", () => {
  it("does not read key usage and does not walk the certificate DER", () => {
    const source = readFileSync(join(root, "packages", "body", "src", "crypto-tls.ts"), "utf8");
    assert.equal(source.includes("function readTlv"), false);
    assert.equal(source.includes("function keyUsageBit"), false);
    assert.equal(source.includes("function keyUsageState"), false);
    assert.equal(source.includes("keyUsage"), false);
    assert.equal(source.includes("digitalSignature"), false);
  });

  it("leaves a signature-use EC leaf on its curve until the TLS 1.3 rule", async () => {
    const signer = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
    const leaf = issue("signed-leaf", directoryName("verax-probe-ca"), signer, [
      extension(KEY_USAGE, true, bitString(Buffer.from([0x80]))),
    ], 29);
    const described = peerKeyFromCertificate(leaf.der);
    assert.equal(described.algorithm, "P-256");
    assert.equal(described.reason, null);
    assert.equal(described.details?.namedCurve, "P-256");
    const id = "outbound-tls.anchor.anchor-1";
    const probe = async (socket: FakeSocket) =>
      applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "localhost", port: 443 }], {
        connect: () => {
          setTimeout(() => socket.emit("secureConnect"), 0);
          return socket;
        },
      });
    const current = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, leaf.der);
    const report = await probe(current);
    assert.equal(byId(report, `${id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(report, `${id}.peer-key`).reason, null);
    current.protocol = "TLSv1.2";
    const older = await probe(current);
    assert.equal(byId(older, `${id}.peer-key`).algorithm, "P-256");
    assert.equal(byId(older, `${id}.peer-key`).reason, "protocol-not-tls13");
  });

  it("classifies only the ephemeral group name", () => {
    assert.equal(TLS_PROBE_LIMIT, 16);
    assert.equal(TLS_PROBE_CONCURRENCY, 4);
    assert.equal(TLS_PROBE_DEADLINE_MS, 3_000);
    assert.deepEqual(classifyEphemeralGroup({ type: "TLSGroup", name: "X25519MLKEM768" }), {
      algorithm: "X25519MLKEM768",
      class: "hybrid",
      reason: null,
    });
    assert.deepEqual(classifyEphemeralGroup({ type: "ECDH", name: "X25519", size: 253 }), {
      algorithm: "X25519",
      class: "classical",
      reason: null,
    });
    assert.equal(classifyEphemeralGroup({ type: "ECDH", name: "prime256v1", size: 256 }).class, "classical");
    assert.equal(classifyEphemeralGroup({ type: "ECDH", name: "secp384r1" }).class, "classical");
    assert.equal(classifyEphemeralGroup({ type: "DH", name: "ffdhe2048", size: 2048 }).class, "classical");
    assert.deepEqual(classifyEphemeralGroup({ type: "TLSGroup", name: "SecP256r1MLKEM768" }), {
      algorithm: null,
      class: null,
      reason: "group-unrecognized",
    });
    assert.deepEqual(classifyEphemeralGroup({ type: "ECDH", size: 256 }), {
      algorithm: null,
      class: null,
      reason: "group-unavailable",
    });
    assert.deepEqual(classifyEphemeralGroup({}), {
      algorithm: null,
      class: null,
      reason: "group-unavailable",
    });
    assert.deepEqual(classifyEphemeralGroup(null), {
      algorithm: null,
      class: null,
      reason: "group-unavailable",
    });
    assert.deepEqual(classifyEphemeralGroup(undefined), {
      algorithm: null,
      class: null,
      reason: "group-unavailable",
    });
  });

  it("keeps an unavailable group unclassified when the cipher is known", async () => {
    const material = issueMaterial();
    const socket = new FakeSocket(undefined, material.leafDer, new Error(CN));
    const id = "outbound-tls.anchor.anchor-1";
    const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: HOST, port: 443 }], {
      connect: () => {
        setTimeout(() => socket.emit("secureConnect"), 0);
        return socket;
      },
    });
    const row = byId(report, id);
    assert.equal(row.status, "measured");
    assert.equal(row.algorithm, null);
    assert.equal(row.class, null);
    assert.equal(row.reason, "group-unavailable");
    assert.equal(row.details?.cipher, "TLS_AES_256_GCM_SHA384");
    assert.equal(row.details?.protocolVersion, "TLSv1.3");
    assert.equal(row.source, "tls-handshake");
    const peer = byId(report, `${id}.peer-key`);
    assert.equal(peer.algorithm, "ECDSA-P256");
    assert.equal(peer.class, "classical");
    assert.equal(peer.reason, null);
    assert.equal(peer.details?.namedCurve, "P-256");
    const rendered = `${renderCryptoText(report)}${renderCryptoJson(report)}`;
    assert.equal(rendered.includes(CN), false);
    assert.equal(rendered.includes(HOST), false);
    assert.equal(rendered.includes("-----BEGIN"), false);
    assert.equal(socket.destroyCount, 1);
  });

  it("labels a socket that reports X25519MLKEM768 as this probe's hybrid group", async () => {
    const id = "outbound-tls.alarm.alarm-1";
    const socket = new FakeSocket({ type: "TLSGroup", name: "X25519MLKEM768" }, issueMaterial().leafDer);
    const seen: { rejectUnauthorized?: boolean; servername?: string; cert?: unknown; key?: unknown; session?: unknown; ALPNProtocols?: unknown; ecdhCurve?: unknown }[] = [];
    const before = timeouts();
    const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "alarm", host: "localhost", port: 8443 }], {
      ca: "test-ca",
      connect: (options) => {
        seen.push(options);
        setTimeout(() => socket.emit("secureConnect"), 0);
        return socket;
      },
    });
    assert.equal(timeouts(), before);
    assert.equal(seen[0]?.rejectUnauthorized, true);
    assert.equal(seen[0]?.servername, "localhost");
    assert.equal(seen[0]?.cert, undefined);
    assert.equal(seen[0]?.key, undefined);
    assert.equal(seen[0]?.session, undefined);
    assert.equal(seen[0]?.ALPNProtocols, undefined);
    assert.equal(seen[0]?.ecdhCurve, undefined);
    const row = byId(report, id);
    assert.equal(row.algorithm, "X25519MLKEM768");
    assert.equal(row.class, "hybrid");
    assert.equal(row.reason, null);
    assert.equal(row.details?.cipher, "TLS_AES_256_GCM_SHA384");
    assert.notEqual(row.algorithm, row.details?.cipher);
    const ip = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 });
    const ipSeen: { servername?: string }[] = [];
    await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "alarm", host: "127.0.0.1", port: 443 }], {
      connect: (options) => {
        ipSeen.push(options);
        setTimeout(() => ip.emit("secureConnect"), 0);
        return ip;
      },
    });
    assert.equal(ipSeen[0]?.servername, undefined);
    assert.equal(ip.destroyCount, 1);
  });

  it("uses fixed reasons and destroys the socket when the handshake fails", async () => {
    const id = "outbound-tls.jwks.jwks-1";
    const secret = new Error(`connect ${HOST} ${PASS} ${QUERY}`);
    Object.assign(secret, { code: "ECONNREFUSED" });
    const failed = new FakeSocket(null);
    const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "jwks", host: HOST, port: 443 }], {
      deadlineMs: 1_000,
      connect: () => {
        setTimeout(() => failed.emit("error", secret), 0);
        return failed;
      },
    });
    const row = byId(report, id);
    assert.equal(row.status, "error");
    assert.equal(row.reason, "tls-error");
    assert.equal(row.class, null);
    assert.equal(report.rows.some((item) => item.id.endsWith(".peer-key")), false);
    assert.equal(JSON.stringify(report).includes(HOST), false);
    assert.equal(JSON.stringify(report).includes(PASS), false);
    assert.equal(failed.destroyCount, 1);

    const mismatch = new FakeSocket(null);
    const hostReport = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "jwks", host: "127.0.0.1", port: 9 }], {
      connect: () => {
        const err = new Error(`Hostname/IP does not match certificate's altnames: Host: ${HOST}`);
        Object.assign(err, { code: "ERR_TLS_CERT_ALTNAME_INVALID" });
        setTimeout(() => mismatch.emit("error", err), 0);
        return mismatch;
      },
    });
    assert.equal(byId(hostReport, id).reason, "tls-hostname");
    assert.equal(JSON.stringify(hostReport).includes(HOST), false);
    assert.equal(mismatch.destroyCount, 1);

    const untrusted = new FakeSocket(null);
    untrusted.authorized = false;
    const trustReport = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "jwks", host: "localhost", port: 443 }], {
      connect: () => {
        const err = new Error("unable to verify the first certificate");
        Object.assign(err, { code: "UNABLE_TO_VERIFY_LEAF_SIGNATURE" });
        setTimeout(() => untrusted.emit("error", err), 0);
        return untrusted;
      },
    });
    assert.equal(byId(trustReport, id).reason, "tls-untrusted");
    assert.equal(untrusted.destroyCount, 1);
  });

  it("stops at sixteen targets and keeps four handshakes in flight", async () => {
    const ids = Array.from({ length: 17 }, (_, index) => `outbound-tls.downstream.downstream-${index + 1}`);
    const ordered = [...ids].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const targets: CryptoTlsTarget[] = ids.map((id, index) => ({ id, role: "downstream", host: "127.0.0.1", port: 4430 + index }));
    let active = 0;
    let max = 0;
    let calls = 0;
    const report = await applyTlsProbes(
      blankReport(ids.map(tlsPlaceholder)),
      targets,
      {
        connect: () => {
          calls += 1;
          active += 1;
          max = Math.max(max, active);
          const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
          setTimeout(() => {
            active -= 1;
            socket.emit("secureConnect");
          }, 30);
          return socket;
        },
      },
    );
    assert.equal(calls, 16);
    assert.ok(max <= 4, `in flight ${max}`);
    assert.ok(max >= 2, `in flight ${max}`);
    const skipped = ordered[16]!;
    assert.equal(byId(report, skipped).reason, "probe-limit");
    assert.equal(byId(report, skipped).status, "not-measured");
    assert.equal(report.rows.some((row) => row.id === `${skipped}.peer-key`), false);
    for (const id of ordered.slice(0, 16)) {
      assert.equal(byId(report, id).algorithm, "X25519");
      assert.equal(byId(report, id).class, "classical");
      assert.equal(byId(report, `${id}.peer-key`).operation, "peer-key");
    }
  });

  it("schedules only discovered HTTPS targets, and a file or pin schedules no JWKS probe", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-crypto-tls-"));
    try {
      const file = join(dir, "down.json");
      writeFileSync(
        file,
        JSON.stringify([
          { prefix: "stdio-child", command: "sentinel-command-pqv0", trust: "same-user" },
          { prefix: "plain", url: `http://${HOST}/${PATH}` },
          { prefix: "secure", url: `https://user:${PASS}@${HOST}:8443/${PATH}?${QUERY}` },
        ]),
      );
      const pin = JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA" }] });
      const jwksFile = join(dir, "jwks.json");
      writeFileSync(jwksFile, pin);
      const downstream = collectCryptoInventoryObservation({
        env: cleanEnv({ VERAX_DOWNSTREAM: file, VERAX_JWKS_URL: `https://${HOST}/jwks`, VERAX_JWKS_PIN: pin }),
        stateDir: null,
        cwd: dir,
      });
      assert.deepEqual(
        downstream.tlsTargets.map((target) => target.id),
        ["outbound-tls.downstream.downstream-3"],
      );
      assert.equal(downstream.tlsTargets[0]?.host, HOST);
      assert.equal(downstream.tlsTargets[0]?.port, 8443);
      assert.equal(JSON.stringify(downstream.tlsTargets).includes(PASS), false);
      assert.equal(JSON.stringify(downstream.tlsTargets).includes(PATH), false);
      assert.equal(JSON.stringify(downstream.tlsTargets).includes(QUERY), false);
      assert.equal(JSON.stringify(downstream.report).includes(HOST), false);
      assert.equal(byId(downstream.report, "outbound-tls.downstream.downstream-1").reason, "stdio");
      assert.equal(byId(downstream.report, "outbound-tls.downstream.downstream-2").reason, "plaintext-http");
      assert.equal(byId(downstream.report, "outbound-tls.jwks.jwks-1").status, "not-configured");
      const fromFile = collectCryptoInventoryObservation({
        env: cleanEnv({ VERAX_JWKS_FILE: jwksFile, VERAX_JWKS_URL: `https://${HOST}/jwks` }),
        stateDir: null,
        cwd: dir,
      });
      assert.equal(fromFile.tlsTargets.some((target) => target.id.includes("jwks")), false);
      assert.equal(byId(fromFile.report, "jwks-source").reason, "jwks-file-and-url");
      const remote = collectCryptoInventoryObservation({
        env: cleanEnv({
          VERAX_JWKS_URL: `https://user:${PASS}@${HOST}/jwks?${QUERY}`,
          VERAX_ANCHOR_SERVICE: "https://[::1]/anchor",
          VERAX_ALARM_WEBHOOK_URL: "http://127.0.0.1/hook",
        }),
        stateDir: null,
        cwd: dir,
      });
      assert.deepEqual(
        remote.tlsTargets.map((target) => [target.id, target.host, target.port]),
        [
          ["outbound-tls.anchor.anchor-1", "::1", 443],
          ["outbound-tls.jwks.jwks-1", HOST, 443],
        ],
      );
      assert.equal(byId(remote.report, "outbound-tls.alarm.alarm-1").reason, "plaintext-http");
      assert.equal(JSON.stringify(remote.report).includes(HOST), false);
      assert.equal(JSON.stringify(remote.report).includes(PASS), false);
      assert.deepEqual(Object.keys(remote.report).sort(), ["observedAt", "observer", "rows", "schemaVersion", "signingCoverage"]);
      assert.ok(remote.report.signingCoverage.length > 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("opens no connection without the flag and sends no HTTP bytes with it", async (t) => {
    const material = issueMaterial();
    const server = await listen(material, "X25519");
    try {
      const env = anchorEnv(server.port, "localhost");
      const idle = collectCryptoInventoryObservation({ env, stateDir: null, cwd: process.cwd() });
      assert.equal(server.connections, 0);
      assert.equal(byId(idle.report, "outbound-tls.anchor.anchor-1").reason, "tls-not-probed");
      let stdout = "";
      let stderr = "";
      const skipped = await runCrypto(["--json"], env, {
        stdout: { write: (chunk: string) => (stdout += chunk) },
        stderr: { write: (chunk: string) => (stderr += chunk) },
        tlsCa: material.ca,
      });
      assert.equal(skipped, 0, stderr);
      assert.equal(server.connections, 0);
      assert.equal(JSON.parse(stdout).rows.find((row: CryptoInventoryRow) => row.id === "outbound-tls.anchor.anchor-1").reason, "tls-not-probed");
      stdout = "";
      stderr = "";
      const ran = await runCrypto(["--probe-tls", "--json"], env, {
        stdout: { write: (chunk: string) => (stdout += chunk) },
        stderr: { write: (chunk: string) => (stderr += chunk) },
        tlsCa: material.ca,
      });
      assert.equal(ran, 0, stderr);
      assert.equal(stderr, "");
      await server.settled();
      assert.ok(server.connections >= 1);
      assert.ok(server.closes >= server.connections);
      assert.equal(server.appBytes, 0);
      assert.ok(server.connections >= 1);
      assert.equal(server.sni.includes("localhost"), true);
      const report = JSON.parse(stdout) as CryptoInventoryReport;
      assert.ok(report.signingCoverage.length > 0);
      assert.ok(report.signingCoverage.some((item) => item.recordType === "tool-decision"));
      const row = byId(report, "outbound-tls.anchor.anchor-1");
      assert.equal(row.status, "measured");
      assert.equal(row.source, "tls-handshake");
      assert.equal(row.scope, "direct-tls");
      assert.notEqual(row.class, "hybrid");
      if (NODE_MAJOR >= 24) {
        assert.equal(row.algorithm, "X25519");
        assert.equal(row.class, "classical");
        assert.equal(row.reason, null);
      } else if (row.algorithm === "X25519") {
        assert.equal(row.class, "classical");
        assert.equal(row.reason, null);
      } else {
        assert.equal(row.algorithm, null);
        assert.equal(row.class, null);
        assert.equal(row.reason, "group-unavailable");
      }
      assert.equal(row.details?.protocolVersion, "TLSv1.3");
      assert.equal(typeof row.details?.cipher, "string");
      assert.notEqual(row.algorithm, row.details?.cipher);
      t.diagnostic(`x25519-loopback:algorithm=${row.algorithm ?? "-"} class=${row.class ?? "-"} reason=${row.reason ?? "-"}`);
      const peer = byId(report, "outbound-tls.anchor.anchor-1.peer-key");
      const peerName: "P-256" | "ECDSA-P256" = "ECDSA-P256";
      assert.equal(peer.algorithm, peerName);
      assert.equal(peer.reason, null);
      assert.equal(peer.details?.namedCurve, "P-256");
      assert.equal(stdout.includes(CN), false);
      assert.equal(stdout.includes("localhost"), false);
      assert.equal(stdout.includes("-----BEGIN"), false);
      assert.equal(byId(report, "inbound-tls").reason, "external-termination-unobserved");
      const text = renderCryptoText(report);
      const json = renderCryptoJson(report);
      const cbom = renderCryptoCbom(report);
      assert.ok(text && json && cbom);
      const textLines = text.trimEnd().split("\n");
      const coverageAt = textLines.indexOf("signing-coverage");
      assert.ok(coverageAt > 0);
      const probedJson = JSON.parse(json) as CryptoInventoryReport;
      assert.ok(probedJson.signingCoverage.length > 0);
      assert.equal(textLines.length, coverageAt + 1 + probedJson.signingCoverage.length);
      const coverageLines = textLines.slice(coverageAt + 1);
      assert.deepEqual(
        coverageLines,
        probedJson.signingCoverage.map((row) => {
          const sites = row.sites.map((site) => `${site.path}:${site.line}:${site.column}:${site.function}`).join(",");
          const verifier =
            row.verifiers.length === 0
              ? `N/A:${row.verifierReason}`
              : row.verifiers.map((item) => `${item.module}:${item.function}`).join(",");
          return [
            `recordType=${row.recordType}`,
            `algorithm=${row.algorithm}`,
            `status="${row.status}"`,
            `reason=${row.reason ?? "-"}`,
            `policy=${row.policy}`,
            `verifier=${verifier}`,
            `sites=${sites}`,
          ].join(" ");
        }),
      );
      const textRows = textLines
        .slice(1, coverageAt)
        .map((line) => {
          const field = (name: string) => line.split(" ").find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1);
          return [field("id"), field("status"), field("algorithm"), field("class"), field("reason")];
        });
      const jsonRows = (JSON.parse(json) as CryptoInventoryReport).rows;
      assert.deepEqual(
        textRows,
        jsonRows.map((item) => [item.id, item.status, item.algorithm ?? "-", item.class ?? "-", item.reason ?? "-"]),
      );
      const ajv = new Ajv({ strict: false, allErrors: true, validateSchema: false, logger: false });
      addFormats(ajv);
      ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, "spdx.schema.json"), "utf8")) as object);
      ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, "jsf-0.82.schema.json"), "utf8")) as object);
      const validate = ajv.compile(JSON.parse(readFileSync(join(schemaDir, "bom-1.6.schema.json"), "utf8")) as object);
      const bom = JSON.parse(cbom) as {
        specVersion: string;
        components: { name: string; "bom-ref": string; cryptoProperties: { assetType?: string; oid?: string; algorithmProperties?: { primitive?: string; cryptoFunctions?: string[]; classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number; curve?: string } } }[];
        metadata: { properties: { name: string; value: string }[] };
      };
      assert.equal(bom.specVersion, "1.6");
      assert.equal(validate(bom), true, JSON.stringify(validate.errors));
      const stored = bom.metadata.properties.filter((property) => property.name.startsWith("verax:crypto:row:")).map((property) => JSON.parse(property.value) as CryptoInventoryRow);
      assert.deepEqual(stored, jsonRows);
      if (row.algorithm === "X25519") {
        const asset = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1");
        const props = asset?.cryptoProperties.algorithmProperties;
        assert.equal(asset?.cryptoProperties.assetType, "algorithm");
        assert.equal(asset?.cryptoProperties.oid, "1.3.101.110");
        assert.equal(props?.primitive, "key-agree");
        assert.deepEqual(props?.cryptoFunctions, ["keygen"]);
        assert.equal(props?.curve, "curve25519");
        assert.equal(props?.classicalSecurityLevel, undefined);
        assert.equal(props?.nistQuantumSecurityLevel, undefined);
      }
      const peerAsset = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1.peer-key");
      assert.equal(peerAsset?.name, peerName);
      assert.equal(peerAsset?.cryptoProperties.algorithmProperties?.primitive, "signature");
      assert.deepEqual(peerAsset?.cryptoProperties.algorithmProperties?.cryptoFunctions, ["verify"]);
      assert.equal(peerAsset?.cryptoProperties.oid, "1.2.840.10045.2.1");
      assert.notEqual(peerAsset?.cryptoProperties.oid, "1.2.840.10045.3.1.7");
      assert.notEqual(peerAsset?.cryptoProperties.oid, "1.2.840.10045.4.3.2");
      assert.equal(peerAsset?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, 128);
      assert.equal(peerAsset?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
      assert.equal(peerAsset?.cryptoProperties.algorithmProperties?.curve, "P-256");
    } finally {
      await server.close();
    }
  });

  it("records a hybrid loopback group only when the handshake exposes it", async (t) => {
    const material = issueMaterial();
    let detail = "not-negotiated";
    let server: Listening | undefined;
    try {
      server = await listen(material, "X25519MLKEM768");
      const report = await probeService(server.port, "localhost", material.ca);
      await server.settled();
      assert.ok(server.connections >= 1);
      assert.ok(server.closes >= server.connections);
      assert.equal(server.appBytes, 0);
      const row = byId(report, "outbound-tls.anchor.anchor-1");
      assert.equal(row.status, "measured");
      const negotiated = row.algorithm === "X25519MLKEM768";
      if (NODE_MAJOR >= 24) {
        assert.equal(row.algorithm, "X25519MLKEM768");
        assert.equal(row.class, "hybrid");
        assert.equal(row.reason, null);
      }
      if (negotiated || NODE_MAJOR >= 24) {
        assert.equal(row.class, "hybrid");
        assert.equal(row.reason, null);
        const cbom = renderCryptoCbom(report);
        assert.ok(cbom);
        const bom = JSON.parse(cbom) as {
          dependencies?: { ref: string; dependsOn: string[] }[];
          components: { name?: string; "bom-ref": string; cryptoProperties: { oid?: string; algorithmProperties?: { primitive?: string; parameterSetIdentifier?: string; cryptoFunctions?: string[]; classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number; curve?: string } } }[];
        };
        const asset = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1");
        const mlkem = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1#ML-KEM-768");
        const x25519 = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1#X25519");
        assert.equal(asset?.cryptoProperties.algorithmProperties?.primitive, "key-agree");
        assert.deepEqual(asset?.cryptoProperties.algorithmProperties?.cryptoFunctions, ["keygen", "decapsulate"]);
        assert.equal(asset?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, undefined);
        assert.equal(asset?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, undefined);
        assert.equal(asset?.cryptoProperties.algorithmProperties?.curve, undefined);
        assert.equal(asset?.cryptoProperties.oid, undefined);
        assert.equal(mlkem?.name, "ML-KEM-768");
        assert.equal(mlkem?.cryptoProperties.algorithmProperties?.primitive, "kem");
        assert.equal(mlkem?.cryptoProperties.algorithmProperties?.parameterSetIdentifier, "ML-KEM-768");
        assert.deepEqual(mlkem?.cryptoProperties.algorithmProperties?.cryptoFunctions, ["keygen", "decapsulate"]);
        assert.equal(mlkem?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 3);
        assert.equal(mlkem?.cryptoProperties.oid, "2.16.840.1.101.3.4.4.2");
        assert.equal(x25519?.name, "X25519");
        assert.equal(x25519?.cryptoProperties.oid, "1.3.101.110");
        assert.equal(x25519?.cryptoProperties.algorithmProperties?.curve, "curve25519");
        assert.equal(x25519?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, undefined);
        assert.deepEqual(bom.dependencies, [
          {
            ref: "verax:crypto:outbound-tls.anchor.anchor-1",
            dependsOn: ["verax:crypto:outbound-tls.anchor.anchor-1#ML-KEM-768", "verax:crypto:outbound-tls.anchor.anchor-1#X25519"],
          },
        ]);
        detail = "verified";
      } else {
        assert.notEqual(row.class, "hybrid");
        detail = `not-negotiated algorithm=${row.algorithm ?? "-"} class=${row.class ?? "-"} reason=${row.reason ?? "-"}`;
      }
      const rendered = presentCryptoReport(report, "text");
      assert.equal(rendered.ok, true);
      if (rendered.ok) {
        assert.equal(rendered.text.includes(CN), false);
        assert.equal(rendered.text.includes("localhost"), false);
      }
    } catch (err) {
      if (err && typeof err === "object" && "code" in err && (err as { code?: unknown }).code === "ERR_ASSERTION") throw err;
      const code = err && typeof err === "object" && "code" in err ? String((err as { code?: unknown }).code ?? "") : "";
      detail = code === "" ? "not-negotiated" : `not-negotiated code=${code}`;
    } finally {
      await server?.close();
    }
    t.diagnostic(`hybrid-loopback:${detail}`);
  });

  it("rejects a bad trust anchor and a wrong host, including a permissive environment", async () => {
    const material = issueMaterial();
    const server = await listen(material, "X25519");
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    try {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
      assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, "0");
      const wrongHost = await probeService(server.port, "127.0.0.1", material.ca);
      assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, "0");
      assert.equal(byId(wrongHost, "outbound-tls.anchor.anchor-1").reason, "tls-hostname");
      assert.equal(byId(wrongHost, "outbound-tls.anchor.anchor-1").status, "error");
      assert.equal(wrongHost.rows.some((row) => row.id.endsWith(".peer-key")), false);
      assert.equal(JSON.stringify(wrongHost).includes(CN), false);
      assert.equal(server.appBytes, 0);

      const badTrust = await probeService(server.port, "localhost", material.otherCa);
      assert.equal(byId(badTrust, "outbound-tls.anchor.anchor-1").reason, "tls-untrusted");
      assert.equal(byId(badTrust, "outbound-tls.anchor.anchor-1").class, null);
      const stillChecked = await probeService(server.port, "localhost", material.ca);
      const row = byId(stillChecked, "outbound-tls.anchor.anchor-1");
      assert.equal(row.status, "measured");
      assert.notEqual(row.reason, "tls-untrusted");
    } finally {
      if (previous === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
      await server.close();
    }
  });

  it("destroys a socket that never finishes the handshake", async () => {
    const waiting: Socket[] = [];
    let closed = 0;
    const server: NetServer = createNetServer((socket) => {
      waiting.push(socket);
      socket.resume();
      socket.on("close", () => {
        closed += 1;
      });
      socket.on("error", () => undefined);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    const port = address && typeof address === "object" ? address.port : 0;
    try {
      const id = "outbound-tls.anchor.anchor-1";
      const started = Date.now();
      const outcome = await Promise.race([
        applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port }], { deadlineMs: 200 }).then((report) => ({ report, hung: false as const })),
        new Promise<{ report: null; hung: true }>((resolve) => setTimeout(() => resolve({ report: null, hung: true }), 1_000)),
      ]);
      const elapsed = Date.now() - started;
      await new Promise((resolve) => setTimeout(resolve, 200));
      assert.ok(closed >= 1, `closed=${closed} accepted=${waiting.length} destroyed=${waiting.map((socket) => socket.destroyed).join(",")} hung=${outcome.hung} elapsed=${elapsed}`);
      assert.equal(outcome.hung, false);
      assert.ok(elapsed < 1_500, `elapsed ${elapsed}`);
      assert.ok(outcome.report);
      assert.equal(byId(outcome.report, id).reason, "tls-timeout");
      assert.equal(byId(outcome.report, id).status, "error");
      assert.equal(JSON.stringify(outcome.report).includes(String(port)), false);
    } finally {
      for (const socket of waiting) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("names the peer key from the curve or modulus the certificate states", () => {
    const signer = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
    const issuer = directoryName("verax-probe-ca");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaLeaf = issue("rsa-leaf", issuer, signer, [extension(KEY_USAGE, true, bitString(Buffer.from([0x80])))], 9, rsa);
    const described = peerKeyFromCertificate(rsaLeaf.der);
    assert.equal(described.algorithm, "RSA-2048");
    assert.equal(described.class, "classical");
    assert.equal(described.details?.keyBytes, 256);
    assert.equal(described.details?.namedCurve, undefined);
    const curveOnly = peerKeyFromCertificate(issue("ec-leaf", issuer, signer, [], 11).der);
    assert.equal(curveOnly.algorithm, "P-256");
    assert.equal(curveOnly.details?.namedCurve, "P-256");
    const row: CryptoInventoryRow = {
      id: "outbound-tls.anchor.anchor-1.peer-key",
      component: "tls",
      role: "anchor",
      operation: "peer-key",
      algorithm: described.algorithm,
      identifier: null,
      class: described.class,
      status: "measured",
      source: "tls-handshake",
      scope: "direct-tls",
      reason: null,
      details: described.details,
    };
    const text = renderCryptoCbom(blankReport([row]));
    assert.ok(text);
    const bom = JSON.parse(text) as { components: { name: string; cryptoProperties: { oid?: string; algorithmProperties?: { classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number; curve?: string } } }[] };
    const asset = bom.components.find((component) => component.name === "RSA-2048");
    assert.equal(asset?.cryptoProperties.oid, "1.2.840.113549.1.1.1");
    assert.equal(asset?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, 112);
    assert.equal(asset?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
    assert.equal(asset?.cryptoProperties.algorithmProperties?.curve, undefined);
    assert.equal(text.includes("rsa-leaf"), false);
    const bait = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02, 0x00, 0x80]);
    const decoy = issue("decoy-leaf", issuer, signer, [
      extension("2.5.29.14", false, bait),
      extension(KEY_USAGE, true, bitString(Buffer.from([0x08]))),
    ], 13);
    assert.equal(nodeSignatureUse(decoy.der), false);
    assert.equal(peerKeyFromCertificate(decoy.der).algorithm, "P-256");
    assert.equal(peerKeyFromCertificate(decoy.der).details?.namedCurve, "P-256");
  });

  it("names an RSA-PSS peer key through the probe", async () => {
    // @types/node types saltLength as a string. Node takes the byte count.
    const pss = generateKeyPairSync("rsa-pss", {
      modulusLength: 2048,
      hashAlgorithm: "sha256",
      mgf1HashAlgorithm: "sha256",
      saltLength: 32,
    } as unknown as import("node:crypto").RSAPSSKeyPairKeyObjectOptions);
    const material = issueMaterial("pss-leaf", pss);
    const server = await listen(material, "X25519");
    try {
      const id = "outbound-tls.anchor.anchor-1";
      const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "localhost", port: server.port }], { ca: material.ca });
      const peer = byId(report, `${id}.peer-key`);
      assert.equal(peer.algorithm, "RSASSA-PSS");
      assert.equal(peer.class, "classical");
      assert.equal(peer.reason, null);
      assert.equal(peer.status, "measured");
      assert.equal(peer.details?.keyBytes, 256);
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = JSON.parse(text) as {
        components: { name?: string; "bom-ref": string; cryptoProperties: { oid?: string; algorithmProperties?: { primitive?: string; cryptoFunctions?: string[]; classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number } } }[];
      };
      const asset = bom.components.find((component) => component["bom-ref"] === `verax:crypto:${id}.peer-key`);
      assert.equal(asset?.name, "RSASSA-PSS");
      assert.equal(asset?.cryptoProperties.oid, "1.2.840.113549.1.1.10");
      assert.equal(asset?.cryptoProperties.algorithmProperties?.primitive, "signature");
      assert.deepEqual(asset?.cryptoProperties.algorithmProperties?.cryptoFunctions, ["verify"]);
      assert.equal(asset?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
      assert.equal(asset?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, undefined);
      assert.equal(text.includes("pss-leaf"), false);
    } finally {
      await server.close();
    }
  });

  it("probes one distinct host, port, and SNI once", async () => {
    const material = issueMaterial();
    let connects = 0;
    const connect = () => {
      connects += 1;
      const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, material.leafDer);
      setTimeout(() => socket.emit("secureConnect"), 0);
      return socket;
    };
    const anchor = { id: "outbound-tls.anchor.anchor-1", role: "anchor", host: "127.0.0.1", port: 8443 };
    const alarm = { id: "outbound-tls.alarm.alarm-1", role: "alarm", host: "127.0.0.1", port: 8443 };
    const shared = await applyTlsProbes(blankReport([tlsPlaceholder(anchor.id), tlsPlaceholder(alarm.id)]), [alarm, anchor], { connect });
    assert.equal(connects, 1);
    assert.equal(byId(shared, anchor.id).algorithm, "X25519");
    assert.equal(byId(shared, anchor.id).class, "classical");
    assert.equal(byId(shared, alarm.id).algorithm, "X25519");
    assert.equal(byId(shared, alarm.id).class, "classical");
    assert.equal(byId(shared, alarm.id).role, "alarm");
    assert.equal(byId(shared, `${anchor.id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(shared, `${anchor.id}.peer-key`).reason, null);
    assert.equal(byId(shared, `${alarm.id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(shared, `${alarm.id}.peer-key`).reason, null);
    assert.equal(byId(shared, `${alarm.id}.peer-key`).role, "alarm");

    connects = 0;
    await applyTlsProbes(blankReport([tlsPlaceholder(anchor.id), tlsPlaceholder(alarm.id)]), [anchor, { ...alarm, port: 8444 }], { connect });
    assert.equal(connects, 2);

    connects = 0;
    const named = { id: anchor.id, role: "anchor", host: "localhost", port: 8443 };
    const alsoNamed = { id: alarm.id, role: "alarm", host: "localhost", port: 8443 };
    await applyTlsProbes(blankReport([tlsPlaceholder(named.id), tlsPlaceholder(alsoNamed.id)]), [named, alsoNamed], { connect });
    assert.equal(connects, 1);

    connects = 0;
    await applyTlsProbes(blankReport([tlsPlaceholder(named.id), tlsPlaceholder(alsoNamed.id)]), [named, { ...alsoNamed, host: "other.localhost" }], { connect });
    assert.equal(connects, 2);
  });

  it("opens one TCP connection when two roles name the same endpoint", async () => {
    const material = issueMaterial();
    const server = await listen(material, "X25519");
    try {
      const base = `https://localhost:${server.port}`;
      let stdout = "";
      let stderr = "";
      const code = await runCrypto(["--probe-tls", "--json"], cleanEnv({ VERAX_ANCHOR_SERVICE: `${base}/anchor`, VERAX_ALARM_WEBHOOK_URL: `${base}/alarm` }), {
        stdout: { write: (chunk: string) => (stdout += chunk) },
        stderr: { write: (chunk: string) => (stderr += chunk) },
        tlsCa: material.ca,
      });
      assert.equal(code, 0, stderr);
      await server.settled();
      assert.equal(server.connections, 1);
      const report = JSON.parse(stdout) as CryptoInventoryReport;
      const anchor = byId(report, "outbound-tls.anchor.anchor-1");
      const alarm = byId(report, "outbound-tls.alarm.alarm-1");
      assert.equal(anchor.status, "measured");
      assert.equal(alarm.status, anchor.status);
      assert.equal(alarm.algorithm, anchor.algorithm);
      assert.equal(alarm.class, anchor.class);
      assert.equal(alarm.reason, anchor.reason);
      assert.equal(server.appBytes, 0);
    } finally {
      await server.close();
    }
  });

  it("counts the deadline from before connect returns", async () => {
    const id = "outbound-tls.anchor.anchor-1";
    const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port: 443 }], {
      deadlineMs: 20,
      connect: () => {
        const start = Date.now();
        while (Date.now() - start < 80) {
          // Hold the caller for longer than the deadline before the socket is returned.
        }
        setTimeout(() => socket.emit("secureConnect"), 0);
        return socket;
      },
    });
    assert.equal(byId(report, id).status, "error");
    assert.equal(byId(report, id).reason, "tls-timeout");
    assert.equal(byId(report, id).algorithm, null);
    assert.equal(byId(report, id).class, null);
    assert.equal(socket.destroyCount, 1);
    assert.equal(report.rows.some((row) => row.id.endsWith(".peer-key")), false);
  });

  it("keeps certificate checks on without printing the permissive-environment warning", async () => {
    const material = issueMaterial();
    const server = await listen(material, "X25519");
    const script = `
      import { runCrypto } from ${JSON.stringify(pathToFileURL(join(root, "packages", "body", "src", "crypto-cli.ts")).href)};
      let stdout = "";
      const status = await runCrypto(["--probe-tls", "--json"], { VERAX_ANCHOR_SERVICE: ${JSON.stringify(`https://localhost:${server.port}/anchor`)} }, {
        stdout: { write(chunk) { stdout += chunk; } },
        stderr: process.stderr,
      });
      process.stdout.write(stdout);
      process.exitCode = status;
    `;
    const env = {
      ...process.env,
      NODE_TLS_REJECT_UNAUTHORIZED: "0",
      NODE_OPTIONS: [process.env.NODE_OPTIONS, "--trace-warnings"].filter((item) => item && item.trim() !== "").join(" "),
    };
    try {
      const ran = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn(process.execPath, ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", "--trace-warnings", "--input-type=module", "-e", script], {
          cwd: root,
          env,
        });
        let stdout = "";
        let stderr = "";
        const timer = setTimeout(() => {
          child.kill();
          reject(new Error("probe child hung"));
        }, 15_000);
        child.stdout.setEncoding("utf8");
        child.stderr.setEncoding("utf8");
        child.stdout.on("data", (chunk: string) => {
          stdout += chunk;
        });
        child.stderr.on("data", (chunk: string) => {
          stderr += chunk;
        });
        child.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        child.on("close", (status) => {
          clearTimeout(timer);
          resolve({ status, stdout, stderr });
        });
      });
      assert.equal(ran.status, 0, ran.stderr);
      assert.equal(ran.stderr.includes("NODE_TLS_REJECT_UNAUTHORIZED"), false, ran.stderr);
      assert.equal(ran.stderr.includes("crypto-tls.ts"), false, ran.stderr);
      assert.equal(/[A-Za-z]:[\\/]/.test(ran.stderr), false, ran.stderr);
      const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
      const row = byId(report, "outbound-tls.anchor.anchor-1");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "tls-untrusted");
      assert.equal(row.algorithm, null);
      assert.equal(row.class, null);
    } finally {
      await server.close();
    }
  });

  it("shares one observation across seventeen rows of one endpoint", async () => {
    const ids = Array.from({ length: 17 }, (_, index) => `outbound-tls.downstream.downstream-${index + 1}`);
    const targets: CryptoTlsTarget[] = ids.map((id) => ({ id, role: "downstream", host: "127.0.0.1", port: 8443 }));
    let calls = 0;
    const report = await applyTlsProbes(blankReport(ids.map(tlsPlaceholder)), targets, {
      connect: () => {
        calls += 1;
        const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
        setTimeout(() => socket.emit("secureConnect"), 0);
        return socket;
      },
    });
    assert.equal(calls, 1);
    for (const id of ids) {
      assert.equal(byId(report, id).status, "measured");
      assert.equal(byId(report, id).algorithm, "X25519");
      assert.equal(byId(report, id).class, "classical");
      assert.notEqual(byId(report, id).reason, "probe-limit");
      assert.equal(byId(report, `${id}.peer-key`).algorithm, "ECDSA-P256");
      assert.equal(byId(report, `${id}.peer-key`).reason, null);
    }
  });

  it("classifies a connect that fails after the deadline as tls-timeout", async () => {
    const id = "outbound-tls.anchor.anchor-1";
    const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port: 9 }], {
      deadlineMs: 20,
      connect: () => {
        const start = Date.now();
        while (Date.now() - start < 80) {
          // The deadline elapses before connect reports the failure.
        }
        throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
      },
    });
    assert.equal(byId(report, id).status, "error");
    assert.equal(byId(report, id).reason, "tls-timeout");
    assert.equal(byId(report, id).algorithm, null);
    assert.equal(byId(report, id).class, null);
    assert.equal(report.rows.some((row) => row.id.endsWith(".peer-key")), false);
  });

  it("restores warning handling so a later connection still receives Node's certificate warning", async () => {
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    const original = process.emitWarning;
    const seen: string[] = [];
    const wrapped = ((warning: string | Error, ...args: unknown[]) => {
      const message = typeof warning === "string" ? warning : warning.message;
      seen.push(message);
      return (original as (...values: unknown[]) => void).call(process, warning, ...args);
    }) as typeof process.emitWarning;
    process.emitWarning = wrapped;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    try {
      const id = "outbound-tls.anchor.anchor-1";
      await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port: 1 }], { deadlineMs: 500 });
      assert.equal(process.emitWarning, wrapped);
      assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, "0");
      assert.equal(seen.some((message) => message.includes("NODE_TLS_REJECT_UNAUTHORIZED")), false);
      await new Promise<void>((resolve, reject) => {
        const socket = tlsConnect({ host: "127.0.0.1", port: 1, rejectUnauthorized: true });
        const timer = setTimeout(() => {
          socket.destroy();
          reject(new Error("later connect hung"));
        }, 1_000);
        socket.once("error", () => {
          clearTimeout(timer);
          socket.destroy();
          resolve();
        });
      });
      assert.equal(seen.some((message) => message.includes("NODE_TLS_REJECT_UNAUTHORIZED")), true);
    } finally {
      process.emitWarning = original;
      if (previous === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
    }
  });

  it("names a TLS 1.3 P-256 peer key by the CertificateVerify scheme", async () => {
    const material = issueMaterial();
    const server = await listen(material, "X25519");
    try {
      const id = "outbound-tls.anchor.anchor-1";
      const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "localhost", port: server.port }], { ca: material.ca });
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = JSON.parse(text) as { components: Record<string, unknown>[] };
      const component = bom.components.find((item) => item["bom-ref"] === `verax:crypto:${id}.peer-key`);
      const peer = byId(report, `${id}.peer-key`);
      assert.equal(peer.algorithm, "ECDSA-P256");
      assert.equal(peer.reason, null);
      assert.deepEqual(component, {
        type: "cryptographic-asset",
        name: "ECDSA-P256",
        "bom-ref": `verax:crypto:${id}.peer-key`,
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            primitive: "signature",
            parameterSetIdentifier: "P-256",
            curve: "P-256",
            cryptoFunctions: ["verify"],
            classicalSecurityLevel: 128,
            nistQuantumSecurityLevel: 0,
          },
          oid: "1.2.840.10045.2.1",
        },
        properties: [
          { name: "verax:crypto:row-id", value: `${id}.peer-key` },
          { name: "verax:crypto:scope", value: "direct-tls" },
        ],
      });
    } finally {
      await server.close();
    }
  });

  it("maps an extensionless TLS 1.3 P-256 peer key to ECDSA-P256", async () => {
    const material = issueMaterial("localhost", undefined, []);
    assert.equal(peerKeyFromCertificate(material.leafDer).algorithm, "P-256");
    assert.equal(peerKeyFromCertificate(material.leafDer).reason, null);
    const server = await listen(material, "X25519");
    try {
      const id = "outbound-tls.alarm.alarm-1";
      const report = await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "alarm", host: "localhost", port: server.port }], { ca: material.ca });
      const row = byId(report, id);
      assert.equal(row.status, "measured");
      assert.equal(row.details?.protocolVersion, "TLSv1.3");
      const peer = byId(report, `${id}.peer-key`);
      assert.equal(peer.algorithm, "ECDSA-P256");
      assert.equal(peer.class, "classical");
      assert.equal(peer.reason, null);
      assert.equal(peer.details?.namedCurve, "P-256");
      assert.equal(JSON.stringify(report).includes("localhost"), false);
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = JSON.parse(text) as { components: Record<string, unknown>[] };
      const component = bom.components.find((item) => item["bom-ref"] === `verax:crypto:${id}.peer-key`);
      assert.deepEqual(component, {
        type: "cryptographic-asset",
        name: "ECDSA-P256",
        "bom-ref": `verax:crypto:${id}.peer-key`,
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            primitive: "signature",
            parameterSetIdentifier: "P-256",
            curve: "P-256",
            cryptoFunctions: ["verify"],
            classicalSecurityLevel: 128,
            nistQuantumSecurityLevel: 0,
          },
          oid: "1.2.840.10045.2.1",
        },
        properties: [
          { name: "verax:crypto:row-id", value: `${id}.peer-key` },
          { name: "verax:crypto:scope", value: "direct-tls" },
        ],
      });
    } finally {
      await server.close();
    }
  });

  it("maps TLS 1.3 curves to their CertificateVerify schemes and leaves every other protocol bare", async () => {
    const material = issueMaterial("localhost", undefined, []);
    const id = "outbound-tls.anchor.anchor-1";
    const probe = async (socket: FakeSocket) =>
      applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "localhost", port: 443 }], {
        connect: () => {
          setTimeout(() => socket.emit("secureConnect"), 0);
          return socket;
        },
      });
    const tlsSource = readFileSync(join(root, "packages", "body", "src", "crypto-tls.ts"), "utf8");
    const table = readFileSync(join(root, "packages", "body", "src", "crypto-algorithms.ts"), "utf8");
    assert.equal(tlsSource.includes("getSharedSigalgs"), false);
    assert.equal(tlsSource.includes("SSL_get_shared_sigalgs"), false);
    assert.equal(table.includes("RFC 8446 section 4.2.3"), true);
    assert.equal(table.includes("ecdsa_secp256r1_sha256"), true);
    assert.equal(table.includes("ecdsa_secp384r1_sha384"), true);
    assert.equal(table.includes("ecdsa_secp521r1_sha512"), true);
    assert.equal(table.includes("shared signature-algorithm list"), false);

    const unread = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, material.leafDer);
    unread.protocol = null;
    const unreadReport = await probe(unread);
    const bare = byId(unreadReport, `${id}.peer-key`);
    assert.equal(bare.algorithm, "P-256");
    assert.equal(bare.class, "classical");
    assert.equal(bare.reason, "protocol-not-tls13");
    assert.equal(bare.details?.namedCurve, "P-256");
    const cbom = renderCryptoCbom(unreadReport);
    assert.ok(cbom);
    const parsed = JSON.parse(cbom) as {
      components: { name?: string; "bom-ref": string; cryptoProperties: { algorithmProperties?: { primitive?: string; cryptoFunctions?: string[] } } }[];
    };
    const asset = parsed.components.find((component) => component["bom-ref"] === `verax:crypto:${id}.peer-key`);
    assert.equal(asset?.name, "P-256");
    assert.equal(asset?.cryptoProperties.algorithmProperties?.primitive, "unknown");
    assert.deepEqual(asset?.cryptoProperties.algorithmProperties?.cryptoFunctions, []);

    const listed = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, material.leafDer);
    listed.protocol = "TLSv1.2";
    listed.sigalgs = ["ECDSA+SHA256", "RSA+SHA256"];
    const listedReport = await probe(listed);
    assert.equal(byId(listedReport, `${id}.peer-key`).algorithm, "P-256");
    assert.equal(byId(listedReport, `${id}.peer-key`).reason, "protocol-not-tls13");

    const other = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, material.leafDer);
    other.protocol = "TLSv1.2";
    other.sigalgs = ["RSA+SHA256"];
    const otherReport = await probe(other);
    assert.equal(byId(otherReport, `${id}.peer-key`).algorithm, "P-256");
    assert.equal(byId(otherReport, `${id}.peer-key`).reason, "protocol-not-tls13");

    const signer = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
    const decoy = issue("decoy-leaf", directoryName("verax-probe-ca"), signer, [
      extension(KEY_USAGE, true, bitString(Buffer.from([0x08]))),
    ], 17);
    const kept = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, decoy.der);
    const keptReport = await probe(kept);
    assert.equal(byId(keptReport, `${id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(keptReport, `${id}.peer-key`).reason, null);

    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" });
    const wide = issue("wide-leaf", directoryName("verax-probe-ca"), p384.privateKey, [], 19, p384);
    assert.equal(peerKeyFromCertificate(wide.der).algorithm, "P-384");
    const wideSocket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, wide.der);
    const wideReport = await probe(wideSocket);
    assert.equal(byId(wideReport, `${id}.peer-key`).algorithm, "ECDSA-P384");
    assert.equal(byId(wideReport, `${id}.peer-key`).reason, null);
    assert.equal(byId(wideReport, `${id}.peer-key`).details?.namedCurve, "P-384");
    wideSocket.protocol = "TLSv1.2";
    const wideOld = await probe(wideSocket);
    assert.equal(byId(wideOld, `${id}.peer-key`).algorithm, "P-384");
    assert.equal(byId(wideOld, `${id}.peer-key`).reason, "protocol-not-tls13");

    const p521 = generateKeyPairSync("ec", { namedCurve: "P-521" });
    const tall = issue("tall-leaf", directoryName("verax-probe-ca"), p521.privateKey, [], 23, p521);
    assert.equal(peerKeyFromCertificate(tall.der).algorithm, "P-521");
    const tallReport = await probe(new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, tall.der));
    assert.equal(byId(tallReport, `${id}.peer-key`).algorithm, "ECDSA-P521");
    assert.equal(byId(tallReport, `${id}.peer-key`).reason, null);
    assert.equal(byId(tallReport, `${id}.peer-key`).details?.namedCurve, "P-521");

    const named = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    named.sigalgs = ["ECDSA+SHA256"];
    const namedReport = await probe(named);
    assert.equal(byId(namedReport, `${id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(namedReport, `${id}.peer-key`).reason, null);

    const empty = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    empty.protocol = "TLSv1.3";
    empty.sigalgs = [];
    const emptyReport = await probe(empty);
    assert.equal(byId(emptyReport, `${id}.peer-key`).algorithm, "ECDSA-P256");
    assert.equal(byId(emptyReport, `${id}.peer-key`).reason, null);
  });

  it("keeps the certificate warning filter until the last overlapping probe finishes", async () => {
    const original = process.emitWarning;
    const seen: string[] = [];
    const wrapped = ((warning: string | Error, ...args: unknown[]) => {
      const message = typeof warning === "string" ? warning : warning.message;
      seen.push(message);
      return (original as (...values: unknown[]) => void).call(process, warning, ...args);
    }) as typeof process.emitWarning;
    process.emitWarning = wrapped;
    const first = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    const second = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    const anchor = { id: "outbound-tls.anchor.anchor-1", role: "anchor", host: "127.0.0.1", port: 1 };
    const alarm = { id: "outbound-tls.alarm.alarm-1", role: "alarm", host: "127.0.0.1", port: 2 };
    const pendingFirst = applyTlsProbes(blankReport([tlsPlaceholder(anchor.id)]), [anchor], { connect: () => first });
    const pendingSecond = applyTlsProbes(blankReport([tlsPlaceholder(alarm.id)]), [alarm], { connect: () => second });
    let releasedSecond = false;
    const releaseSecond = () => {
      if (releasedSecond) return;
      releasedSecond = true;
      second.emit("secureConnect");
    };
    try {
      first.emit("secureConnect");
      await pendingFirst;
      process.emitWarning("NODE_TLS_REJECT_UNAUTHORIZED overlap");
      assert.equal(seen.some((message) => message.includes("overlap")), true);
      assert.notEqual(process.emitWarning, wrapped);
      releaseSecond();
      await pendingSecond;
      assert.equal(process.emitWarning, wrapped);
      process.emitWarning("NODE_TLS_REJECT_UNAUTHORIZED later");
      assert.equal(seen.some((message) => message.includes("later")), true);
    } finally {
      releaseSecond();
      process.emitWarning = original;
      await Promise.allSettled([pendingFirst, pendingSecond]);
    }
  });

  it("passes an unrelated TLS warning through while a probe runs", async () => {
    const original = process.emitWarning;
    const seen: string[] = [];
    const wrapped = ((warning: string | Error, ...args: unknown[]) => {
      const message = typeof warning === "string" ? warning : warning.message;
      seen.push(message);
      return (original as (...values: unknown[]) => void).call(process, warning, ...args);
    }) as typeof process.emitWarning;
    process.emitWarning = wrapped;
    const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    const id = "outbound-tls.anchor.anchor-1";
    try {
      await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port: 1 }], {
        connect: () => {
          const inner = tlsConnect({ host: "127.0.0.1", port: 1, rejectUnauthorized: true });
          inner.on("error", () => undefined);
          inner.destroy();
          process.emitWarning(
            "Setting the NODE_TLS_REJECT_UNAUTHORIZED environment variable to '0' makes TLS connections and HTTPS requests insecure by disabling certificate verification.",
          );
          process.emitWarning("NODE_TLS_REJECT_UNAUTHORIZED overlap");
          process.emitWarning("probe-unrelated", "Warning", "PROBE_UNRELATED");
          setTimeout(() => socket.emit("secureConnect"), 0);
          return socket;
        },
      });
      assert.equal(seen.some((message) => message.includes("overlap")), true);
      assert.equal(seen.some((message) => message === "probe-unrelated"), true);
      assert.equal(
        seen.some((message) => message.startsWith("Setting the NODE_TLS_REJECT_UNAUTHORIZED")),
        true,
      );
    } finally {
      process.emitWarning = original;
      if (previous === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
    }
  });

  it("matches the forced-validation warning by its code only", async () => {
    const source = readFileSync(join(root, "packages", "body", "src", "crypto-tls.ts"), "utf8");
    assert.equal(source.includes("Setting the NODE_TLS_REJECT_UNAUTHORIZED"), false);
    assert.equal(source.includes("stack.includes"), false);
    const original = process.emitWarning;
    const seen: string[] = [];
    const wrapped = ((warning: string | Error, ...args: unknown[]) => {
      const message = typeof warning === "string" ? warning : warning.message;
      seen.push(message);
      return (original as (...values: unknown[]) => void).call(process, warning, ...args);
    }) as typeof process.emitWarning;
    process.emitWarning = wrapped;
    const socket = new FakeSocket({ type: "ECDH", name: "X25519", size: 253 }, issueMaterial().leafDer);
    const id = "outbound-tls.anchor.anchor-1";
    const sentence =
      "Setting the NODE_TLS_REJECT_UNAUTHORIZED environment variable to '0' makes TLS connections and HTTPS requests insecure by disabling certificate verification.";
    try {
      await applyTlsProbes(blankReport([tlsPlaceholder(id)]), [{ id, role: "anchor", host: "127.0.0.1", port: 1 }], {
        connect: () => {
          process.emitWarning(sentence);
          process.emitWarning("coded-forced", "Warning", "NODE_TLS_REJECT_UNAUTHORIZED");
          process.emitWarning("probe-unrelated", "Warning", "PROBE_UNRELATED");
          setTimeout(() => socket.emit("secureConnect"), 0);
          return socket;
        },
      });
      assert.equal(seen.includes(sentence), true);
      assert.equal(seen.includes("coded-forced"), false);
      assert.equal(seen.includes("probe-unrelated"), true);
    } finally {
      process.emitWarning = original;
    }
  });
});
