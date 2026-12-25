import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { ledgerLineVerdict } from "@verax-ai/proxy";

/**
 * `revoked`: this jti is on a line that was read.
 * `revocation-unreadable`: the list, or a line of it, cannot be read, so every token is refused.
 * The body names that second case `revocation-unreadable` where it reports
 * a refused bearer. A line that is not read never lets a token through.
 */
export type RevocationRefusal = "revoked" | "revocation-unreadable";

export function revocationRefusal(stateDir: string, jti: string): RevocationRefusal | null {
  const path = join(stateDir, "revoked-jti.jsonl");
  if (!existsSync(path)) return null;
  let revoked = false;
  try {
    for (const line of readFileSync(path, "utf8").split("\n")) {
      if (line.trim() === "") continue;
      if (ledgerLineVerdict(line) === "leave-out") return "revocation-unreadable";
      const row = JSON.parse(line) as { jti?: unknown };
      // A row that names no token was meant to name one, by a member of another name or a value of another kind.
      if (typeof row.jti !== "string" || row.jti === "") return "revocation-unreadable";
      if (row.jti === jti) revoked = true;
    }
  } catch {
    // A line cut off by a power loss is one of these.
    return "revocation-unreadable";
  }
  return revoked ? "revoked" : null;
}

/** True when the token is revoked or the revocation log left a line out. */
export function isRevokedJti(stateDir: string, jti: string): boolean {
  return revocationRefusal(stateDir, jti) !== null;
}
