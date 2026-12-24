#!/usr/bin/env node
// Writes one CycloneDX JSON file for the three packages a customer installs
// plus their production dependencies. npm sbom cannot run against this
// workspace root: it has no version, so the purl type is "range".
// The working path packs the three, installs the tarballs into a temporary
// verax-sbom directory, then runs npm sbom there.
//
// Run: node --experimental-strip-types scripts/sbom.ts

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { runNpm } from "./lib/npm-run.ts";

export const WORKSPACES = [
  { workspace: "@verax-ai/inventory", slug: "inventory" },
  { workspace: "@verax-ai/proxy", slug: "proxy" },
  { workspace: "@verax-ai/body", slug: "body" },
] as const;

type CycloneDx = {
  bomFormat?: unknown;
  components?: unknown;
  metadata?: { component?: unknown };
};

type Component = {
  "bom-ref": string;
  type: string;
  name: string;
  version?: string;
  purl?: string;
  "mime-type"?: string;
  hashes?: { alg: string; content: string }[];
  licenses?: { license: { id: string } }[];
  components?: Component[];
};
type Listed = { components: Component[]; dependencies: { ref: string; dependsOn?: string[] }[] };
/** What this reads of `dist/panel.json`, which `scripts/build-panel.mjs` writes. */
type PanelList = {
  files: Record<string, { file: string; type: string; sha256: string }>;
  bundled: { name: string; version: string; license: string }[];
};

/**
 * npm sees what is installed beside the body. The panel's page carries four
 * packages' code and two font families inside the body's own files, where npm
 * does not look, so they are added here, nested in the body: a component's
 * own components are what it contains.
 */
export function addPanelToSbom<T extends Listed>(bom: T, list: PanelList): T {
  const body = bom.components.find((row) => row.name === "@verax-ai/body");
  const edges = bom.dependencies.find((row) => row.ref === body?.["bom-ref"]);
  if (!body || !edges) throw new Error("the SBOM has no @verax-ai/body to put the panel's page in");
  if (list.bundled.length === 0) throw new Error("the panel's page names no package it was built from");
  const libraries = list.bundled.map((row): Component => ({
    "bom-ref": `${body["bom-ref"]}|panel|${row.name}@${row.version}`,
    type: "library",
    name: row.name,
    version: row.version,
    purl: `pkg:npm/${row.name.replace("@", "%40")}@${row.version}`,
    licenses: [{ license: { id: row.license } }],
  }));
  const fonts = Object.values(list.files)
    .filter((row) => row.type === "font/woff2")
    .map((row): Component => ({
      "bom-ref": `${body["bom-ref"]}|panel|${row.file}`,
      type: "file",
      name: `dist/panel/${row.file}`,
      "mime-type": row.type,
      hashes: [{ alg: "SHA-256", content: row.sha256 }],
      licenses: [{ license: { id: "OFL-1.1" } }],
    }));
  body.components = [...(body.components ?? []), ...libraries, ...fonts];
  edges.dependsOn = [...(edges.dependsOn ?? []), ...libraries.map((row) => row["bom-ref"])];
  return bom;
}

/** Every component has a reference of its own, and every edge leads to one. npm's part of the document is held to it too. */
export function checkSbomRefs(bom: Listed & { metadata?: { component?: unknown } }): void {
  const refs = new Set<string>();
  const add = (row: Component) => {
    if (!row["bom-ref"] || refs.has(row["bom-ref"])) throw new Error(`the SBOM names ${row["bom-ref"] || row.name} twice or not at all`);
    refs.add(row["bom-ref"]);
    row.components?.forEach(add);
  };
  const root = bom.metadata?.component as Component | undefined;
  if (root && !bom.components.includes(root)) add(root);
  bom.components.forEach(add);
  for (const row of bom.dependencies) {
    for (const ref of [row.ref, ...(row.dependsOn ?? [])]) {
      if (!refs.has(ref)) throw new Error(`the SBOM depends on ${ref} and does not list it`);
    }
  }
}

function parseJsonObject(stdout: string): unknown {
  const start = stdout.indexOf("{");
  if (start < 0) {
    throw new Error(`npm sbom printed no json: ${stdout.slice(0, 240)}`);
  }
  return JSON.parse(stdout.slice(start));
}

/** CycloneDX from an already-installed staging tree: `verax-<version>.cdx.json`. */
export function writeSbomFromInstall(destDir: string, staging: string, version: string): string {
  mkdirSync(destDir, { recursive: true });
  // --sbom-format cyclonedx and --omit: docs.npmjs.com/cli/v11/commands/npm-sbom
  const generated = runNpm(["sbom", "--sbom-format", "cyclonedx", "--omit", "dev"], staging);
  if (generated.status !== 0) {
    throw new Error(`npm sbom failed:\n${generated.out.slice(0, 800)}`);
  }
  const bom = parseJsonObject(generated.stdout) as CycloneDx;
  if (bom.bomFormat !== "CycloneDX") {
    throw new Error(`bomFormat is ${JSON.stringify(bom.bomFormat)}, not "CycloneDX"`);
  }
  const listed = Array.isArray(bom.components) ? bom.components : [];
  if (listed.length === 0 && bom.metadata?.component && typeof bom.metadata.component === "object") {
    bom.components = [bom.metadata.component];
  }
  if (!Array.isArray(bom.components) || bom.components.length === 0) {
    throw new Error("CycloneDX component list is empty");
  }
  const list = JSON.parse(readFileSync(join(staging, "node_modules", "@verax-ai", "body", "dist", "panel.json"), "utf8")) as PanelList;
  checkSbomRefs(addPanelToSbom(bom as Listed, list));
  const file = join(destDir, `verax-${version}.cdx.json`);
  writeFileSync(file, `${JSON.stringify(bom, null, 2)}\n`, "utf8");
  return file;
}

export function readShipVersion(repo: string): string {
  const versions = WORKSPACES.map(({ slug, workspace }) => {
    const pkg = JSON.parse(readFileSync(join(repo, "packages", slug, "package.json"), "utf8")) as {
      version?: unknown;
    };
    if (typeof pkg.version !== "string" || pkg.version.length === 0) {
      throw new Error(`${workspace} has no version`);
    }
    return { workspace, version: pkg.version };
  });
  const version = versions[0]!.version;
  for (const row of versions) {
    if (row.version !== version) {
      throw new Error(`${row.workspace} is ${row.version}, expected ${version}`);
    }
  }
  return version;
}

/** Of the three tarballs in `given`, or of three packed here when there is no such directory. */
export function writeSbom(destDir: string, repo: string, given?: string): string {
  const version = readShipVersion(repo);
  mkdirSync(destDir, { recursive: true });
  const staging = mkdtempSync(join(tmpdir(), "verax-sbom-"));
  try {
    const packDir = given ?? join(staging, "p");
    if (!given) {
      mkdirSync(packDir, { recursive: true });
      // -w and --pack-destination: docs.npmjs.com/cli/v11/commands/npm-pack
      const packed = runNpm(
        [
          "pack",
          "-w",
          "@verax-ai/proxy",
          "-w",
          "@verax-ai/inventory",
          "-w",
          "@verax-ai/body",
          "--pack-destination",
          packDir,
          "--ignore-scripts=false",
        ],
        repo,
      );
      if (packed.status !== 0) {
        throw new Error(`npm pack for SBOM failed:\n${packed.out.slice(0, 800)}`);
      }
    }

    writeFileSync(
      join(staging, "package.json"),
      `${JSON.stringify({ name: "verax-sbom", version: "1.0.0", private: true })}\n`,
      "utf8",
    );

    const found = readdirSync(packDir).filter((name) => name.endsWith(".tgz")).sort();
    const expected = WORKSPACES.map(({ slug }) => `verax-ai-${slug}-${version}.tgz`).sort();
    if (found.join(" ") !== expected.join(" ")) {
      throw new Error(`the SBOM is of ${expected.join(", ")}; found ${found.join(", ") || "no tarball"}`);
    }
    const tarballs = found.map((name) => join(packDir, name));

    // --ignore-scripts: docs.npmjs.com/cli/v11/using-npm/config#ignore-scripts
    const installed = runNpm(["install", "--no-audit", "--no-fund", "--ignore-scripts", ...tarballs], staging);
    if (installed.status !== 0) {
      throw new Error(`npm install for SBOM failed:\n${installed.out.slice(0, 1200)}`);
    }

    return writeSbomFromInstall(destDir, staging, version);
  } finally {
    rmSync(staging, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}

const invoked = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invoked) {
  const repo = join(dirname(fileURLToPath(import.meta.url)), "..");
  try {
    const file = writeSbom(join(repo, "sbom"), repo, process.argv[2] ? resolve(process.argv[2]) : undefined);
    process.stdout.write(`wrote ${file}\n`);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : err}\n`);
    process.exit(1);
  }
}
