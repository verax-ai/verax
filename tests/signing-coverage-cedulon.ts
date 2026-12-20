/**
 * Installed @cedulon/* exports read from the TypeScript checker export table.
 * The coverage test compares that table with the reviewed inventory pinned to
 * the installed versions. A new or unclassified signer, or a version change,
 * fails until the inventory is updated.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

import {
  CEDULON_PINNED_VERSIONS,
  CEDULON_SIGNER_INVENTORY,
  type CedulonInventoryEntry,
} from "./signing-coverage-cedulon-inventory.ts";

export type CedulonExport = {
  packageName: string;
  exportName: string;
};

/** Exports whose names match the inventory rule but do not produce a signature. */
export const NOT_A_SIGNER: ReadonlyMap<string, string> = new Map([
  ["@cedulon/cose:signProbeStatus", "returns-cached-ml-dsa-probe-status"],
]);

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function collectPackageRoots(root: string): string[] {
  const found = new Set<string>();
  const visit = (dir: string): void => {
    const scoped = join(dir, "node_modules", "@cedulon");
    if (isDirectory(scoped)) {
      for (const name of readdirSync(scoped)) {
        const pkg = join(scoped, name);
        if (isDirectory(pkg) && statSync(join(pkg, "package.json"), { throwIfNoEntry: false })) {
          found.add(pkg);
          visit(pkg);
        }
      }
    }
    const nested = join(dir, "node_modules");
    if (!isDirectory(nested)) return;
    for (const name of readdirSync(nested)) {
      if (name === "@cedulon" || name.startsWith(".")) continue;
      const child = join(nested, name);
      if (isDirectory(child)) visit(child);
    }
  };
  visit(root);
  return [...found].sort();
}

function packageMeta(pkgRoot: string): { name: string; version: string } {
  const raw = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8")) as { name?: string; version?: string };
  return { name: raw.name ?? pkgRoot, version: raw.version ?? "" };
}

function entryTypes(pkgRoot: string): string | null {
  const pkg = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8")) as {
    types?: string;
    typings?: string;
    exports?: { ["."]?: { types?: string } | string };
  };
  const fromExports = typeof pkg.exports?.["."] === "object" ? pkg.exports["."].types : undefined;
  const rel = fromExports ?? pkg.types ?? pkg.typings ?? "dist/index.d.ts";
  const path = join(pkgRoot, rel);
  try {
    return statSync(path).isFile() ? path : null;
  } catch {
    return null;
  }
}

function checkerExports(typesPath: string): { names: string[]; signMembers: string[] } {
  const program = ts.createProgram({
    rootNames: [typesPath],
    options: {
      module: ts.ModuleKind.Node16,
      moduleResolution: ts.ModuleResolutionKind.Node16,
      skipLibCheck: true,
      noEmit: true,
    },
  });
  const checker = program.getTypeChecker();
  const source = program.getSourceFile(typesPath);
  if (!source) return { names: [], signMembers: [] };
  const moduleSymbol = checker.getSymbolAtLocation(source);
  const exported = moduleSymbol ? checker.getExportsOfModule(moduleSymbol) : [];
  const names = exported.map((item) => item.getName()).sort();
  const signMembers: string[] = [];
  for (const item of exported) {
    const type = checker.getDeclaredTypeOfSymbol(item);
    if (type.getProperty("sign")) signMembers.push(`${item.getName()}.sign`);
  }
  return { names, signMembers: signMembers.sort() };
}

function isSignerName(name: string): boolean {
  return /^(sign|issue)[A-Za-z0-9_]*$/.test(name);
}

export function listCedulonSignAndIssueExports(root: string): CedulonExport[] {
  const out: CedulonExport[] = [];
  const seen = new Set<string>();
  for (const pkgRoot of collectPackageRoots(root)) {
    const { name: packageName } = packageMeta(pkgRoot);
    const typesPath = entryTypes(pkgRoot);
    if (!typesPath) continue;
    const table = checkerExports(typesPath);
    for (const exportName of table.names.filter(isSignerName)) {
      const key = `${packageName}:${exportName}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ packageName, exportName });
    }
  }
  return out.sort((a, b) => `${a.packageName}:${a.exportName}`.localeCompare(`${b.packageName}:${b.exportName}`));
}

export function listCedulonCheckerSigners(root: string): CedulonExport[] {
  const out: CedulonExport[] = [];
  const seen = new Set<string>();
  for (const pkgRoot of collectPackageRoots(root)) {
    const { name: packageName } = packageMeta(pkgRoot);
    const typesPath = entryTypes(pkgRoot);
    if (!typesPath) continue;
    const table = checkerExports(typesPath);
    for (const exportName of [...table.names.filter(isSignerName), ...table.signMembers]) {
      const key = `${packageName}:${exportName}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ packageName, exportName });
    }
  }
  return out.sort((a, b) => `${a.packageName}:${a.exportName}`.localeCompare(`${b.packageName}:${b.exportName}`));
}

export function notASignerReason(entry: CedulonExport): string | undefined {
  return NOT_A_SIGNER.get(`${entry.packageName}:${entry.exportName}`);
}

export type CedulonInventoryResult = {
  ok: boolean;
  failures: string[];
};

function inventoryKey(entry: Pick<CedulonInventoryEntry, "packageName" | "exportName">): string {
  return `${entry.packageName}:${entry.exportName}`;
}

/** Compare the checker export table with the reviewed inventory and pinned versions. */
export function checkCedulonInventory(root: string): CedulonInventoryResult {
  const failures: string[] = [];
  const foundPackages = new Map<string, string>();
  for (const pkgRoot of collectPackageRoots(root)) {
    const meta = packageMeta(pkgRoot);
    foundPackages.set(meta.name, meta.version);
    const pinned = CEDULON_PINNED_VERSIONS[meta.name];
    if (!pinned) {
      failures.push(`unpinned-package:${meta.name}@${meta.version}`);
      continue;
    }
    if (pinned !== meta.version) failures.push(`version-mismatch:${meta.name}:installed=${meta.version}:pinned=${pinned}`);
  }

  const productRoot = Object.keys(CEDULON_PINNED_VERSIONS).some((name) => foundPackages.has(name));
  if (productRoot) {
    for (const [name, version] of Object.entries(CEDULON_PINNED_VERSIONS)) {
      if (!foundPackages.has(name)) failures.push(`missing-package:${name}@${version}`);
    }
  }

  const inventory = new Map(CEDULON_SIGNER_INVENTORY.map((entry) => [inventoryKey(entry), entry]));
  const live = listCedulonCheckerSigners(root);
  for (const entry of live) {
    const key = inventoryKey(entry);
    const reviewed = inventory.get(key);
    const notSigner = notASignerReason(entry);
    if (notSigner) {
      if (!reviewed || reviewed.kind !== "not-a-signer") failures.push(`unclassified-not-a-signer:${key}`);
      continue;
    }
    if (!reviewed) failures.push(`unclassified-signer:${key}`);
  }
  if (productRoot) {
    const liveKeys = new Set(live.map(inventoryKey));
    for (const entry of CEDULON_SIGNER_INVENTORY) {
      if (!liveKeys.has(inventoryKey(entry))) failures.push(`stale-inventory:${inventoryKey(entry)}`);
    }
  }
  return { ok: failures.length === 0, failures };
}
