/**
 * The protected install's panel identity: a key the service holds, a record
 * the invoking account can read, and one question that tells this panel from
 * any other program on the same port.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, type Stats } from "node:fs";
import { request } from "node:http";

import { canonical } from "@cedulon/core";

export const PANEL_IDENTITY_FILE = "panel-identity.pem";
export const PANEL_IDENTITY_TYPE = "verax.panel-identity.v1";
export const PANEL_RECORD_FILE = "panel.json";

const RECORD_LIMIT = 4 * 1024;
const ASK_MS = 3_000;
const NONCE_BYTES = 32;

export type PanelPublicJwk = { kty: "OKP"; crv: "Ed25519"; x: string };
export type PanelRecord = { origin: string; publicKey: PanelPublicJwk; version: 1 };
export type PanelAsk = "yes" | "silent" | "other";

export class PanelIdentityError extends Error {
  constructor(file: string) {
    super(`${file} cannot be read as an Ed25519 key, so the body was not started`);
    this.name = "PanelIdentityError";
  }
}

export function makePanelIdentity(): { privateKeyPem: string; publicKey: PanelPublicJwk } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" }) as { kty?: string; crv?: string; x?: string };
  const parsed = publicJwk(jwk);
  if (!parsed) throw new Error("ed25519");
  return {
    privateKeyPem: String(privateKey.export({ type: "pkcs8", format: "pem" })),
    publicKey: parsed,
  };
}

export function panelRecordText(record: PanelRecord): string {
  return `${JSON.stringify({ origin: record.origin, publicKey: record.publicKey, version: record.version })}\n`;
}

export function panelIdentityBytes(fields: { nonce: string; origin: string }): Buffer {
  return Buffer.from(canonical({ nonce: fields.nonce, origin: fields.origin, type: PANEL_IDENTITY_TYPE }), "utf8");
}

export function signPanelIdentity(privateKey: KeyObject, nonce: string, origin: string): string {
  return sign(null, panelIdentityBytes({ nonce, origin }), privateKey).toString("base64url");
}

function panelIdentityHolds(record: PanelRecord, nonce: string, signature: string): boolean {
  return verify(null, panelIdentityBytes({ nonce, origin: record.origin }), publicFromJwk(record.publicKey), Buffer.from(signature, "base64url"));
}

export function nonceHolds(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 43) return false;
  try {
    const bytes = Buffer.from(value, "base64url");
    return bytes.length === NONCE_BYTES && bytes.toString("base64url") === value;
  } catch {
    return false;
  }
}

function publicJwk(value: unknown): PanelPublicJwk | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const key = value as Record<string, unknown>;
  if ("d" in key) return null;
  if (key.kty !== "OKP" || key.crv !== "Ed25519" || typeof key.x !== "string") return null;
  const names = Object.keys(key);
  if (names.some((name) => name !== "kty" && name !== "crv" && name !== "x")) return null;
  try {
    const bytes = Buffer.from(key.x, "base64url");
    if (bytes.length !== 32 || bytes.toString("base64url") !== key.x) return null;
  } catch {
    return null;
  }
  return { kty: "OKP", crv: "Ed25519", x: key.x };
}

function originHolds(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = /^http:\/\/localhost:([0-9]+)$/.exec(value);
  if (!match) return false;
  const port = Number(match[1]);
  return Number.isInteger(port) && String(port) === match[1] && port >= 1024 && port <= 65535;
}

function regularCapped(path: string, limit: number): string | null {
  let listed: Stats;
  try {
    listed = lstatSync(path);
  } catch {
    return null;
  }
  if (!listed.isFile() || listed.size > limit) return null;
  const nofollow = constants.O_NOFOLLOW ?? 0;
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | nofollow);
  } catch {
    return null;
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > limit) return null;
    const buf = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

/** The install's record. The package's `dist/panel.json` is a different file and is not read here. */
export function readPanelRecord(path: string): PanelRecord | null {
  const text = regularCapped(path, RECORD_LIMIT);
  return text === null ? null : panelRecordOf(text);
}

/** The record that a text is, or null. */
export function panelRecordOf(text: string): PanelRecord | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const row = parsed as Record<string, unknown>;
  const names = Object.keys(row).sort().join(" ");
  if (names !== "origin publicKey version") return null;
  if (row.version !== 1) return null;
  if (!originHolds(row.origin)) return null;
  const publicKey = publicJwk(row.publicKey);
  if (!publicKey) return null;
  return { origin: row.origin, publicKey, version: 1 };
}

export function panelPublicFromPrivate(key: KeyObject): PanelPublicJwk | null {
  const jwk = createPublicKey(key).export({ format: "jwk" }) as { kty?: string; crv?: string; x?: string };
  return publicJwk(jwk);
}

export function loadPanelIdentityKey(path: string): KeyObject {
  const text = regularCapped(path, RECORD_LIMIT);
  if (text === null) throw new PanelIdentityError(path);
  try {
    const key = createPrivateKey(text);
    if (key.asymmetricKeyType !== "ed25519") throw new PanelIdentityError(path);
    return key;
  } catch (err) {
    if (err instanceof PanelIdentityError) throw err;
    throw new PanelIdentityError(path);
  }
}

function publicFromJwk(jwk: PanelPublicJwk): KeyObject {
  return createPublicKey({ key: jwk, format: "jwk" });
}

/**
 * Ask the panel at the record's origin whether it holds this key. A browser
 * asked for `localhost` goes to `[::1]` or to `127.0.0.1`, whichever it likes,
 * so what answers at `[::1]` has to hold it too. Nobody there is no objection:
 * the panel of a host without an IPv6 loopback has the other address alone.
 */
export async function askPanelIdentity(record: PanelRecord): Promise<PanelAsk> {
  const [v4, v6] = await Promise.all([askAt("127.0.0.1", record), askAt("::1", record)]);
  return v4 === "yes" && v6 === "other" ? "other" : v4;
}

function askAt(address: "127.0.0.1" | "::1", record: PanelRecord): Promise<PanelAsk> {
  const nonce = randomBytes(NONCE_BYTES).toString("base64url");
  const origin = record.origin;
  const host = new URL(origin).host;
  const port = Number(new URL(origin).port);
  const body = JSON.stringify({ nonce });
  return new Promise((resolve) => {
    let settled = false;
    const done = (answer: PanelAsk): void => {
      if (settled) return;
      settled = true;
      resolve(answer);
    };
    const req = request(
      {
        host: address,
        port,
        method: "POST",
        path: "/api/identity",
        headers: {
          host,
          origin,
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          connection: "close",
        },
      },
      (res) => {
        if ((res.statusCode ?? 0) >= 300 && (res.statusCode ?? 0) < 400) {
          res.resume();
          done("other");
          return;
        }
        const chunks: Buffer[] = [];
        let seen = 0;
        res.on("data", (chunk: Buffer) => {
          seen += chunk.length;
          if (seen > RECORD_LIMIT) {
            req.destroy();
            done("other");
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (settled) return;
          if (res.statusCode !== 200) {
            done("other");
            return;
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { signature?: unknown };
            if (typeof parsed.signature !== "string") {
              done("other");
              return;
            }
            const ok = panelIdentityHolds(record, nonce, parsed.signature);
            done(ok ? "yes" : "other");
          } catch {
            done("other");
          }
        });
      },
    );
    // No connection at [::1] is nobody there, also where a firewall drops it without a word.
    let connected = address === "127.0.0.1";
    req.on("socket", (socket) => socket.once("connect", () => (connected = true)));
    const cut = (err?: Error): void =>
      done(!connected || (err as NodeJS.ErrnoException | undefined)?.code === "ECONNREFUSED" ? "silent" : "other");
    req.on("error", cut);
    const timer = setTimeout(() => req.destroy(), ASK_MS);
    // Every end comes here, an answer that was cut off in the middle too.
    req.on("close", () => {
      clearTimeout(timer);
      cut();
    });
    req.end(body);
  });
}
