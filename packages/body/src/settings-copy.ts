import crypto from "node:crypto";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";

import { syncName, whenLetGo } from "@verax-ai/proxy";

import { lookAt, replaceFile, stands } from "./atomic-write.ts";

/** The whole name of a copy of earlier settings, from the first character to the last. */
export const SETTINGS_COPY = /^verax\.env\.before-\d{8}T\d{6}Z-[0-9a-f]{16}$/;

const NAME_TAKEN = Object.assign(new Error("the name of the settings copy is taken"), { code: "EEXIST" });

/** UTC as 20261229T141500Z. */
export function settingsCopyStamp(now = new Date()): string {
  return now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

export function settingsCopyName(now = new Date(), hex = crypto.randomBytes(8).toString("hex")): string {
  return `verax.env.before-${settingsCopyStamp(now)}-${hex}`;
}

/**
 * Writes `bytes` to a new name in `root`. What is read back is compared before the name is taken.
 * A name that is there already is left as it is, and another one is made. The copy is noted as soon as it has its name,
 * and `syncName` comes after that.
 */
export function writeSettingsCopy(root: string, bytes: Buffer, noted: (path: string) => void, now = new Date()): string {
  for (let tries = 0; tries < 16; tries += 1) {
    const dest = path.win32.join(root, settingsCopyName(now));
    try {
      replaceFile(
        dest,
        bytes,
        (tmp) => {
          const back = readFileSync(tmp);
          if (!back.equals(bytes)) throw new Error("the copy of the settings is not what was read");
        },
        0o600,
        () => {
          if (stands(dest)) throw NAME_TAKEN;
        },
      );
    } catch (err) {
      if (err === NAME_TAKEN || (err as NodeJS.ErrnoException).code === "EEXIST") continue;
      throw err;
    }
    noted(dest);
    syncName(dest);
    return dest;
  }
  throw new Error("no free name for the copy of the settings");
}

/** Removes the copy of this run, by its whole path. */
export function removeSettingsCopy(file: string): void {
  whenLetGo(`remove ${file}`, () => rmSync(file));
  syncName(file);
}

/** Files in `root` whose whole name is that of a settings copy. A directory or a link is not one. Null when the directory cannot be listed. */
export function settingsCopiesIn(root: string): string[] | null {
  let names: string[];
  try {
    names = readdirSync(root);
  } catch {
    return null;
  }
  const found: string[] = [];
  for (const name of names.sort()) {
    if (!SETTINGS_COPY.test(name)) continue;
    const at = path.win32.join(root, name);
    let file: boolean;
    try {
      const there = lookAt(at);
      file = there !== undefined && there.isFile() && !there.isSymbolicLink();
    } catch {
      // It has the name, and the disk does not say more. It is named, and an uninstall that is done does not fail for it.
      file = true;
    }
    if (file) found.push(at);
  }
  return found;
}

export function settingsCopiesLine(files: readonly string[]): string {
  return `Files with the name of a settings copy are at ${files.join(", ")}. Verax does not use them. Look into them before you remove them.`;
}
