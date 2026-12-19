import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { ledgerLineVerdict } from "@verax-ai/proxy";

/**
 * `revoked`: this jti is on a line that was read.
 * `revocation-unreadable`: a line was left out, so every token is refused.
 * The body names that second case `revocation-unreadable` where it reports
 * a refused bearer. A left-out line never lets a token through.
 */
export type RevocationRefusal = "revoked" | "revocation-unreadable";

export function revocationRefusal(stateDir: string, jti: string): RevocationRefusal | null {
  const path = join(stateDir, "revoked-jti.jsonl");
  if (!existsSync(path)) return null;
  const text = readFileSync(path, "utf8");
  let revoked = false;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") return "revocation-unreadable";
    const row = JSON.parse(line) as { jti?: unknown };
    if (row.jti === jti) revoked = true;
  }
  return revoked ? "revoked" : null;
}

/** True when the token is revoked or the revocation log left a line out. */
export function isRevokedJti(stateDir: string, jti: string): boolean {
  return revocationRefusal(stateDir, jti) !== null;
}
