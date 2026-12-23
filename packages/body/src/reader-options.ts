/**
 * Shared readers of option values for `verax verify` and `verax report`.
 * The bound and the key-file read are the same rule in both commands.
 * PEM shape checks used by `report` live here so a private key, a second
 * block, or a non-Ed25519 key is refused before the ledger is read.
 */
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";

export type BoundParse = { ok: true; value: number } | { ok: false };

/** Digits only, not negative, a safe integer. */
export function parseLegacyEpochsUntilMs(raw: string): BoundParse {
  if (!/^[0-9]+$/.test(raw)) return { ok: false };
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) return { ok: false };
  return { ok: true, value };
}

export type KeyFileRead = { ok: true; text: string } | { ok: false; reason: "unreadable" | "empty" };

/** Reads a key file and returns the text, or whether it was unreadable or empty. */
export function readKeyFile(path: string): KeyFileRead {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  if (text.trim() === "") return { ok: false, reason: "empty" };
  return { ok: true, text };
}

export type PublicKeyPemParse =
  | { ok: true; pem: string }
  | { ok: false; reason: "private-key" | "not-one-public-key" | "not-ed25519" };

function spkiDer(pem: string): Buffer {
  return createPublicKey(pem).export({ type: "spki", format: "der" });
}

/** Lowercase hexadecimal SHA-256 of the key's SPKI DER. */
export function publicKeySha256(pem: string): string {
  return createHash("sha256").update(spkiDer(pem)).digest("hex");
}

/**
 * Exactly one PEM block of type PUBLIC KEY that parses as Ed25519 and holds
 * nothing after that key.
 * Allowed around the block: a leading UTF-8 BOM, LF or CRLF, surrounding
 * white space, and leading comment lines that begin with `#`.
 */
export function parseReaderPublicKeyPem(raw: string): PublicKeyPemParse {
  const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) {
    return { ok: false, reason: "private-key" };
  }
  const lines = text.split(/\r\n|\n/);
  let start = 0;
  while (start < lines.length) {
    const line = lines[start]!;
    if (line.trim() === "" || line.startsWith("#")) {
      start += 1;
      continue;
    }
    break;
  }
  let end = lines.length;
  while (end > start && lines[end - 1]!.trim() === "") end -= 1;
  const body = lines.slice(start, end).join("\n").trim();
  const match = /^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PUBLIC KEY-----$/.exec(body);
  if (!match) return { ok: false, reason: "not-one-public-key" };
  const pem = `-----BEGIN PUBLIC KEY-----\n${match[1]}\n-----END PUBLIC KEY-----\n`;
  try {
    if (createPublicKey(pem).asymmetricKeyType !== "ed25519") return { ok: false, reason: "not-ed25519" };
    if (!Buffer.from(match[1]!, "base64").equals(spkiDer(pem))) return { ok: false, reason: "not-one-public-key" };
    return { ok: true, pem };
  } catch {
    return { ok: false, reason: "not-one-public-key" };
  }
}

export function uniqueSortedSha256(hashes: readonly string[]): string[] {
  return [...new Set(hashes)].sort();
}
