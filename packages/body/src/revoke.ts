import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { ledgerLineVerdict } from "@verax-ai/proxy";

/**
 * A line with a repeated member name is not read, and it may be the line that
 * revokes `jti`: with one in the file every token reads as revoked until the
 * line is removed. A left-out line never lets a token through.
 */
export function isRevokedJti(stateDir: string, jti: string): boolean {
  const path = join(stateDir, "revoked-jti.jsonl");
  if (!existsSync(path)) return false;
  const text = readFileSync(path, "utf8");
  for (const line of text.split("\n")) {
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") return true;
    const row = JSON.parse(line) as { jti?: unknown };
    if (row.jti === jti) return true;
  }
  return false;
}
