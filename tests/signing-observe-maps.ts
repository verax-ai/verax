/**
 * Writes source maps beside a test-only tree, never into published dist.
 * Dist frames are mapped with these files after the product build.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PACKAGES = ["proxy", "body", "inventory", "anchor-service"] as const;

export function observeMapsRoot(root: string): string {
  return join(root, "tests", ".signing-maps");
}

function mapsAreCurrent(root: string, name: (typeof PACKAGES)[number]): boolean {
  const marker = join(observeMapsRoot(root), name, "dist", "index.js.map");
  const distIndex = join(root, "packages", name, "dist", "index.js");
  return existsSync(marker) && existsSync(distIndex) && statSync(marker).mtimeMs >= statSync(distIndex).mtimeMs;
}

export function ensureObserveMaps(root: string): void {
  const mapsRoot = observeMapsRoot(root);
  if (PACKAGES.every((name) => mapsAreCurrent(root, name))) return;
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  for (const name of PACKAGES) {
    if (mapsAreCurrent(root, name)) continue;
    const outDir = join(mapsRoot, name, "dist");
    rmSync(join(mapsRoot, name), { recursive: true, force: true });
    mkdirSync(outDir, { recursive: true });
    const ran = spawnSync(
      process.execPath,
      [tsc, "-p", join(root, "packages", name, "tsconfig.build.json"), "--sourceMap", "--declaration", "false", "--outDir", outDir],
      { cwd: root, encoding: "utf8", windowsHide: true },
    );
    if (ran.status !== 0) {
      throw new Error(`observe maps for ${name} failed: ${ran.stderr || ran.stdout}`);
    }
  }
}

export function mapsRootFromMeta(metaUrl: string): string {
  return observeMapsRoot(join(dirname(fileURLToPath(metaUrl)), ".."));
}
