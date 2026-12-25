/**
 * The operator panel's page, as `scripts/build-panel.mjs` leaves it beside the
 * compiled body: the files in `panel`, and `panel.json`, which lists each one
 * by the path a browser asks for it at. They are read once, when the panel's
 * listener opens, and answered from memory. A request names a row of the list
 * and never a path on the disk, and a file the list does not name is not
 * served.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export type PanelFile = { type: string; body: Buffer };
export type PanelFiles = ReadonlyMap<string, PanelFile>;

export class PanelFilesError extends Error {}

const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

/** Beside this module in the package. Run from source, it is where the build puts it. */
export function panelDist(): string {
  return fileURLToPath(new URL(import.meta.url.endsWith(".ts") ? "../dist/" : "./", import.meta.url));
}

/** Every file of the page, or an error that names the first one missing or changed since it was built. */
export function readPanelFiles(dist: string = panelDist()): PanelFiles {
  try {
    const list = JSON.parse(readFileSync(join(dist, "panel.json"), "utf8")) as {
      sha256: string;
      files: Record<string, { file: string; type: string; sha256: string }>;
    };
    if (sha256(JSON.stringify(list.files)) !== list.sha256) throw new Error("panel.json is not the list that was built");
    const files = new Map<string, PanelFile>();
    for (const [path, row] of Object.entries(list.files)) {
      const body = readFileSync(join(dist, "panel", row.file));
      if (sha256(body) !== row.sha256) throw new Error(`panel/${row.file} is not the file that was built`);
      files.set(path, { type: row.type, body });
    }
    if (!files.has("/")) throw new Error("panel.json lists no page");
    return files;
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    throw new PanelFilesError(`the operator panel's page cannot be read, so the body was not started; install it again: ${why}`);
  }
}
