import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";

/**
 * Keys for a state directory whose ledger a test wrote itself: a body makes none beside signed records.
 * They are made as those of another, empty state directory. Keys that are there stay.
 */
export function giveKeys(stateDir: string, keysDir = join(stateDir, "keys")): void {
  if (existsSync(join(keysDir, "record.private.pem"))) return;
  loadOrCreateSigners(mkdtempSync(join(tmpdir(), "verax-give-keys-")), keysDir);
}
