import { readFileSync } from "node:fs";
import { join } from "node:path";

import { revokedIdOf, whenLetGo } from "@verax-ai/proxy";

/**
 * `revoked`: this jti is on a line that was read.
 * `revocation-unreadable`: the list, or a line of it, cannot be read, so every token is refused.
 * The body names that second case `revocation-unreadable` where it reports
 * a refused bearer. A line that is not read never lets a token through.
 */
export type RevocationRefusal = "revoked" | "revocation-unreadable";

export function revocationRefusal(stateDir: string, jti: string): RevocationRefusal | null {
  const path = join(stateDir, "revoked-jti.jsonl");
  let revoked = false;
  try {
    for (const line of whenLetGo(`read ${path}`, () => readFileSync(path, "utf8")).split("\n")) {
      if (line.trim() === "") continue;
      const named = revokedIdOf(line);
      if (named === null) return "revocation-unreadable";
      if (named === jti) revoked = true;
    }
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? null : "revocation-unreadable";
  }
  return revoked ? "revoked" : null;
}

/** True when the token is revoked or the revocation log left a line out. */
export function isRevokedJti(stateDir: string, jti: string): boolean {
  return revocationRefusal(stateDir, jti) !== null;
}
