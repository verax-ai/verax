/**
 * Maps a runtime stack frame onto this repository. Dist frames use a source
 * map written outside dist. A dist position with no mapping is not read as a
 * source position. Path separators `/` and `\` are accepted on every OS.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export type ObservedSite = {
  path: string;
  line: number;
  column: number;
  function: string;
};

export type StackFrame = {
  function: string;
  file: string;
  line: number;
  column: number;
};

export type OwnerKind = "product" | "fixture" | "unknown";

export type DistMapFailure = {
  file: string;
  line: number;
  column: number;
};

const SOURCE_MAP_CACHE = new Map<string, SourceMapIndex | null>();
const DECODED_MAP_CACHE = new Map<string, number[][][]>();

type SourceMapIndex = {
  sources: string[];
  mappings: string;
  sourceRoot: string;
  mapDir: string;
};

/** Convert both separators so a Windows stack parses on POSIX and the reverse. */
export function slashPath(path: string): string {
  return path.replace(/\\/g, "/");
}

export function repoRootFrom(metaUrl: string): string {
  return join(dirname(fileURLToPath(metaUrl)), "..");
}

function fileFromUrl(file: string): string {
  if (file.startsWith("file:")) {
    try {
      return fileURLToPath(file);
    } catch {
      return file;
    }
  }
  return file;
}

export function parseStack(stack: string | undefined): StackFrame[] {
  if (!stack) return [];
  const frames: StackFrame[] = [];
  for (const raw of stack.split("\n")) {
    const line = raw.trim();
    const withName = /^at\s+(?:async\s+)?(.+?)\s+\((.+):(\d+):(\d+)\)$/.exec(line);
    const bare = /^at\s+(?:async\s+)?(.+):(\d+):(\d+)$/.exec(line);
    if (withName) {
      frames.push({
        function: withName[1]!.replace(/^new\s+/, ""),
        file: fileFromUrl(withName[2]!),
        line: Number(withName[3]),
        column: Number(withName[4]),
      });
    } else if (bare) {
      frames.push({
        function: "<anonymous>",
        file: fileFromUrl(bare[1]!),
        line: Number(bare[2]),
        column: Number(bare[3]),
      });
    }
  }
  return frames;
}

function vlqDecode(mappings: string): number[][][] {
  const rows: number[][][] = [];
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (const line of mappings.split(";")) {
    const segments: number[][] = [];
    let i = 0;
    const read = (): number => {
      let result = 0;
      let shift = 0;
      for (;;) {
        const digit = alphabet.indexOf(line[i] ?? "");
        i += 1;
        if (digit < 0) return 0;
        result |= (digit & 31) << shift;
        if ((digit & 32) === 0) break;
        shift += 5;
      }
      const negate = result & 1;
      result >>= 1;
      return negate ? -result : result;
    };
    while (i < line.length) {
      if (line[i] === ",") {
        i += 1;
        continue;
      }
      const segment: number[] = [];
      while (i < line.length && line[i] !== ",") segment.push(read());
      segments.push(segment);
    }
    rows.push(segments);
  }
  return rows;
}

function distRel(absFile: string): string | null {
  const rel = packageRel(absFile);
  if (!rel || !rel.includes("/dist/") || !rel.endsWith(".js")) return null;
  return rel;
}

function sideMapPath(root: string, distFile: string): string | null {
  const rel = distRel(distFile) ?? packageRel(distFile);
  if (!rel) return null;
  const match = /^(packages\/[^/]+)\/dist\/(.+)\.js$/.exec(rel);
  if (!match) return null;
  return join(root, "tests", ".signing-maps", match[1]!.slice("packages/".length), "dist", `${match[2]}.js.map`);
}

function loadSourceMap(root: string, jsPath: string): SourceMapIndex | null {
  const cacheKey = `${root}::${jsPath}`;
  const cached = SOURCE_MAP_CACHE.get(cacheKey);
  if (cached !== undefined) return cached;
  const candidates = [`${jsPath}.map`, sideMapPath(root, jsPath)].filter((item): item is string => !!item);
  for (const mapPath of candidates) {
    if (!existsSync(mapPath)) continue;
    try {
      const parsed = JSON.parse(readFileSync(mapPath, "utf8")) as {
        sources?: string[];
        mappings?: string;
        sourceRoot?: string;
      };
      const index = {
        sources: parsed.sources ?? [],
        mappings: parsed.mappings ?? "",
        sourceRoot: parsed.sourceRoot ?? "",
        mapDir: dirname(mapPath),
      };
      SOURCE_MAP_CACHE.set(cacheKey, index);
      return index;
    } catch {
      // Try the next candidate.
    }
  }
  SOURCE_MAP_CACHE.set(cacheKey, null);
  return null;
}

function decodedMap(jsPath: string, mappings: string): number[][][] {
  const cached = DECODED_MAP_CACHE.get(jsPath);
  if (cached) return cached;
  const rows = vlqDecode(mappings);
  DECODED_MAP_CACHE.set(jsPath, rows);
  return rows;
}

function originalPosition(
  root: string,
  jsPath: string,
  line: number,
  column: number,
): { source: string; line: number; column: number } | null {
  const map = loadSourceMap(root, jsPath);
  if (!map) return null;
  const rows = decodedMap(jsPath, map.mappings);
  let sourceIndex = 0;
  let sourceLine = 0;
  let sourceColumn = 0;
  let best: { source: string; line: number; column: number } | null = null;
  for (let row = 0; row < rows.length; row += 1) {
    let generatedColumn = 0;
    for (const segment of rows[row]!) {
      generatedColumn += segment[0] ?? 0;
      if (segment.length >= 4) {
        sourceIndex += segment[1] ?? 0;
        sourceLine += segment[2] ?? 0;
        sourceColumn += segment[3] ?? 0;
      }
      if (row + 1 > line) break;
      if (row + 1 === line && generatedColumn + 1 <= column) {
        const source = map.sources[sourceIndex];
        if (source) {
          best = {
            source: slashPath(join(map.mapDir, map.sourceRoot, source)),
            line: sourceLine + 1,
            column: sourceColumn + 1,
          };
        }
      }
    }
    if (row + 1 === line && best) return best;
  }
  return best;
}

/** packages/<name>/src|dist/... from any checkout of this repository. */
export function packageRel(absFile: string): string | null {
  const path = slashPath(absFile);
  const marker = "/packages/";
  const at = path.lastIndexOf(marker);
  if (at < 0) return null;
  return path.slice(at + 1);
}

function repoRel(root: string, absFile: string): string {
  const fromPackage = packageRel(absFile);
  if (fromPackage) return fromPackage;
  const path = slashPath(absFile);
  const rootSlash = slashPath(root).replace(/\/$/, "");
  if (path.toLowerCase().startsWith(`${rootSlash.toLowerCase()}/`)) {
    return path.slice(rootSlash.length + 1);
  }
  const testsAt = path.lastIndexOf("/tests/");
  if (testsAt >= 0) return path.slice(testsAt + 1);
  const scriptsAt = path.lastIndexOf("/scripts/");
  if (scriptsAt >= 0) return path.slice(scriptsAt + 1);
  return slashPath(relative(root, absFile));
}

function productSrcPath(rel: string): string | null {
  return /^packages\/[^/]+\/src\/.+\.ts$/.test(rel) ? rel : null;
}

function distJsPath(root: string, frameFile: string): string | null {
  const rel = distRel(frameFile);
  if (!rel) return null;
  if (existsSync(frameFile)) return frameFile;
  const local = join(root, rel);
  if (existsSync(local)) return local;
  return frameFile;
}

export function mapFrame(root: string, frame: StackFrame): ObservedSite | null {
  const mapped = mapFrameDetailed(root, frame);
  return mapped.site;
}

export function mapFrameDetailed(
  root: string,
  frame: StackFrame,
): { site: ObservedSite | null; distUnmapped: DistMapFailure | null } {
  const rel = repoRel(root, frame.file);
  if (rel.startsWith("packages/") && rel.includes("/dist/") && rel.endsWith(".js")) {
    const jsPath = distJsPath(root, frame.file) ?? frame.file;
    const mapped = originalPosition(root, jsPath, frame.line, frame.column);
    if (!mapped) {
      return { site: null, distUnmapped: { file: rel, line: frame.line, column: frame.column } };
    }
    const srcRel = productSrcPath(repoRel(root, mapped.source)) ?? productSrcPath(packageRel(mapped.source) ?? "");
    if (!srcRel) {
      return { site: null, distUnmapped: { file: rel, line: frame.line, column: frame.column } };
    }
    return {
      site: { path: srcRel, line: mapped.line, column: mapped.column, function: frame.function },
      distUnmapped: null,
    };
  }
  const src = productSrcPath(rel);
  if (src) return { site: { path: src, line: frame.line, column: frame.column, function: frame.function }, distUnmapped: null };
  if (rel.startsWith("tests/") || rel.startsWith("scripts/") || /^packages\/[^/]+\/tests\//.test(rel)) {
    return { site: { path: rel, line: frame.line, column: frame.column, function: frame.function }, distUnmapped: null };
  }
  return { site: null, distUnmapped: null };
}

/** Observation files skipped when naming the owner. Exact repo-relative paths. */
export const OBSERVE_OWN_FILES = [
  "tests/signing-observe-preload.mjs",
  "tests/signing-observe-preload.ts",
  "tests/signing-observe-hooks.mjs",
  "tests/signing-observe-als.mjs",
  "tests/signing-observe-jose.mjs",
  "tests/signing-observe-capture.ts",
  "tests/signing-observe-decision.mjs",
  "tests/signing-observe-insert.mjs",
] as const;

export type PreparedModuleMap = ReadonlyMap<string, string>;

/** `file` is a path: `fileURLToPath` has already dropped a URL's query and fragment. */
export function normalizePreparedKey(file: string): string {
  const slashed = slashPath(file);
  return process.platform === "win32" ? slashed.toLowerCase() : slashed;
}

/**
 * Whether a frame is the seam that signs decisions. The file decides, not the
 * frame's function name: V8 writes `sealDecision`, `Module.sealDecision` or
 * `Object.sealDecision` for the same code, by how it was called. A test holds
 * the file to one signing call.
 */
export function isSealDecisionSite(site: Pick<ObservedSite, "path"> | null | undefined): boolean {
  return site?.path === "packages/proxy/src/signing-profile.ts";
}

function skipObserve(root: string, path: string): boolean {
  const slashed = slashPath(path);
  // A mapped site is already repo-relative. `packages/<name>/tests/...` must
  // stay that path: repoRel's `/tests/` fallback would otherwise turn it into
  // `tests/...` and skip a foreign file that only shares a helper's name.
  const rel =
    slashed.startsWith("tests/") || slashed.startsWith("scripts/") || slashed.startsWith("packages/")
      ? slashed
      : repoRel(root, path);
  return (OBSERVE_OWN_FILES as readonly string[]).includes(rel);
}

function skipDependency(file: string): boolean {
  const slashed = slashPath(file);
  if (slashed.startsWith("node:")) return true;
  if (slashed.includes("/node_modules/")) return true;
  return false;
}

export function ownerKindOf(path: string): OwnerKind {
  const rel = slashPath(path);
  if (/^packages\/[^/]+\/src\/.+\.ts$/.test(rel)) return "product";
  if (rel.startsWith("tests/") || rel.startsWith("scripts/") || /^packages\/[^/]+\/tests\//.test(rel)) return "fixture";
  return "unknown";
}

export type OwnerResolution = {
  owner: ObservedSite | null;
  kind: OwnerKind;
  frames: ObservedSite[];
  distUnmapped: DistMapFailure | null;
};

export function resolveOwner(
  root: string,
  stack: string | undefined,
  preparedFiles?: PreparedModuleMap,
): OwnerResolution {
  const frames: ObservedSite[] = [];
  let distUnmapped: DistMapFailure | null = null;
  for (const frame of parseStack(stack)) {
    const preparedRel = preparedFiles?.get(normalizePreparedKey(frame.file));
    if (preparedRel) {
      const mapped = mapFrameDetailed(root, { ...frame, file: join(root, preparedRel) });
      if (mapped.distUnmapped && !distUnmapped) distUnmapped = mapped.distUnmapped;
      if (mapped.site) frames.push(mapped.site);
      continue;
    }
    if (skipDependency(frame.file) || skipObserve(root, frame.file)) continue;
    const mapped = mapFrameDetailed(root, frame);
    if (mapped.distUnmapped && !distUnmapped) distUnmapped = mapped.distUnmapped;
    if (!mapped.site) continue;
    if (skipObserve(root, mapped.site.path)) continue;
    frames.push(mapped.site);
  }
  const owner = frames[0] ?? null;
  if (!owner) {
    return { owner: null, kind: "unknown", frames, distUnmapped };
  }
  return { owner, kind: ownerKindOf(owner.path), frames, distUnmapped };
}

export function productFrames(root: string, stack: string | undefined): ObservedSite[] {
  return resolveOwner(root, stack).frames.filter((frame) => ownerKindOf(frame.path) === "product");
}

export function directProductSite(root: string, stack: string | undefined): ObservedSite | null {
  return productFrames(root, stack)[0] ?? null;
}

export function siteKey(site: Pick<ObservedSite, "path" | "line" | "column" | "function">): string {
  return `${site.path}:${site.line}:${site.column}:${site.function}`;
}

export function siteCoord(site: Pick<ObservedSite, "path" | "line" | "column">): string {
  return `${site.path}:${site.line}:${site.column}`;
}
