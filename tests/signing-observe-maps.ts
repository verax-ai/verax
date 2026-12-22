/**
 * Writes source maps beside a test-only tree, never into published dist.
 * Dist frames are mapped with these files after the product build.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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
    const places = computeProxyDecisionPlaces(root);
    const target = observePlacesPath(root);
    const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(places, null, 2)}\n`, "utf8");
    try {
      renameSync(tmp, target);
    } catch {
      writeFileSync(target, `${JSON.stringify(places, null, 2)}\n`, "utf8");
      rmSync(tmp, { force: true });
    }
  }
}

export function mapsRootFromMeta(metaUrl: string): string {
  return observeMapsRoot(join(dirname(fileURLToPath(metaUrl)), ".."));
}
