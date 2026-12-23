/**
 * Writes source maps beside a test-only tree, never into published dist.
 * Dist frames are mapped with these files after the product build.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { threadId } from "node:worker_threads";

import { computeProxyDecisionPlaces, PROXY_DECISION_MODULE_NAMES } from "./signing-observe-places.ts";

const PACKAGES = ["proxy", "body", "inventory", "anchor-service"] as const;

export function observeMapsRoot(root: string): string {
  return join(root, "tests", ".signing-maps");
}

export function observePlacesPath(root: string): string {
  return join(observeMapsRoot(root), "proxy-decision-places.json");
}

function mapsAreCurrent(root: string, name: (typeof PACKAGES)[number]): boolean {
  const marker = join(observeMapsRoot(root), name, "dist", "index.js.map");
  const distIndex = join(root, "packages", name, "dist", "index.js");
  return existsSync(marker) && existsSync(distIndex) && statSync(marker).mtimeMs >= statSync(distIndex).mtimeMs;
}

function placesAreCurrent(root: string): boolean {
  const target = observePlacesPath(root);
  if (!existsSync(target)) return false;
  const targetMtime = statSync(target).mtimeMs;
  const scannerFile = join(root, "tests", "signing-observe-places.ts");
  if (existsSync(scannerFile) && statSync(scannerFile).mtimeMs > targetMtime) return false;
  for (const name of PROXY_DECISION_MODULE_NAMES) {
    const srcFile = join(root, "packages", "proxy", "src", `${name}.ts`);
    const distFile = join(root, "packages", "proxy", "dist", `${name}.js`);
    if (!existsSync(srcFile) || !existsSync(distFile)) return false;
    if (statSync(srcFile).mtimeMs > targetMtime || statSync(distFile).mtimeMs > targetMtime) return false;
  }
  try {
    const parsed = JSON.parse(readFileSync(target, "utf8")) as { version?: number; files?: Record<string, unknown> };
    return parsed.version === 1 && !!parsed.files && Object.keys(parsed.files).length === PROXY_DECISION_MODULE_NAMES.length * 2;
  } catch {
    return false;
  }
}

/**
 * Puts `text` at `target` in one step, so a process that reads the file at the
 * same time sees the old one or the new one. Windows can refuse the swap while
 * another process has the file open: it is tried again, and never written in place.
 */
export function replaceFileWhole(target: string, text: string, attempts = 100): void {
  const tmp = `${target}.${process.pid}.${threadId}.${Date.now()}.tmp`;
  writeFileSync(tmp, text, "utf8");
  try {
    for (let attempt = 1; ; attempt += 1) {
      try {
        renameSync(tmp, target);
        return;
      } catch (error) {
        if (attempt >= attempts) throw error;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
    }
  } finally {
    rmSync(tmp, { force: true });
  }
}

export function ensureObserveMaps(root: string): void {
  const mapsRoot = observeMapsRoot(root);
  if (!PACKAGES.every((name) => mapsAreCurrent(root, name))) {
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
  if (!placesAreCurrent(root)) {
    mkdirSync(mapsRoot, { recursive: true });
    replaceFileWhole(observePlacesPath(root), `${JSON.stringify(computeProxyDecisionPlaces(root), null, 2)}\n`);
  }
}

export function mapsRootFromMeta(metaUrl: string): string {
  return observeMapsRoot(join(dirname(fileURLToPath(metaUrl)), ".."));
}
