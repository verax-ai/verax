/**
 * Exact match of an owner frame to a scanned direct signing call.
 * The owner position must lie inside the scanned call span, and the
 * innermost call that holds that position must be the scanned call.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";

import type { SigningSite } from "./signing-coverage-scan.ts";
import type { ObservedSite } from "./signing-observe-site.ts";

const SOURCE_CACHE = new Map<string, ts.SourceFile>();
/** The innermost call at a position, per parsed source: a run observes the same few positions thousands of times. */
const INNERMOST_CACHE = new WeakMap<ts.SourceFile, Map<string, ts.CallExpression | null>>();

function sourceOf(root: string, path: string): ts.SourceFile | null {
  const key = `${root}::${path}`;
  const cached = SOURCE_CACHE.get(key);
  if (cached) return cached;
  try {
    const text = readFileSync(join(root, path), "utf8");
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
    SOURCE_CACHE.set(key, source);
    return source;
  } catch {
    return null;
  }
}

function contains(site: ObservedSite, startLine: number, startColumn: number, endLine: number, endColumn: number): boolean {
  if (site.line < startLine || site.line > endLine) return false;
  if (site.line === startLine && site.column < startColumn) return false;
  if (site.line === endLine && site.column >= endColumn) return false;
  return true;
}

function callSpan(source: ts.SourceFile, node: ts.CallExpression): {
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
} {
  const start = source.getLineAndCharacterOfPosition(node.getStart(source));
  const end = source.getLineAndCharacterOfPosition(node.getEnd());
  return {
    startLine: start.line + 1,
    startColumn: start.character + 1,
    endLine: end.line + 1,
    endColumn: end.character + 1,
  };
}

function innermostCall(source: ts.SourceFile, owner: ObservedSite): ts.CallExpression | null {
  let byPosition = INNERMOST_CACHE.get(source);
  if (!byPosition) {
    byPosition = new Map();
    INNERMOST_CACHE.set(source, byPosition);
  }
  const position = `${owner.line}:${owner.column}`;
  const known = byPosition.get(position);
  if (known !== undefined) return known;
  const found = findInnermostCall(source, owner);
  byPosition.set(position, found);
  return found;
}

function findInnermostCall(source: ts.SourceFile, owner: ObservedSite): ts.CallExpression | null {
  let best: ts.CallExpression | null = null;
  let bestSize = Number.POSITIVE_INFINITY;
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const span = callSpan(source, node);
      if (contains(owner, span.startLine, span.startColumn, span.endLine, span.endColumn)) {
        const size = node.getEnd() - node.getStart(source);
        if (size < bestSize) {
          best = node;
          bestSize = size;
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return best;
}

export function ownerMatchesScanned(root: string, owner: ObservedSite, scanned: SigningSite): boolean {
  if (owner.path !== scanned.path) return false;
  const startLine = scanned.startLine ?? scanned.line;
  const startColumn = scanned.startColumn ?? scanned.column;
  const endLine = scanned.endLine ?? scanned.line;
  const endColumn = scanned.endColumn ?? scanned.column;
  if (!contains(owner, startLine, startColumn, endLine, endColumn)) return false;
  const source = sourceOf(root, scanned.path);
  if (!source) return false;
  const inner = innermostCall(source, owner);
  if (!inner) return false;
  const span = callSpan(source, inner);
  return (
    span.startLine === startLine &&
    span.startColumn === startColumn &&
    span.endLine === endLine &&
    span.endColumn === endColumn
  );
}

export function scannedSiteForOwner(
  root: string,
  owner: ObservedSite,
  scanned: readonly SigningSite[],
): SigningSite | null {
  const hits = scanned.filter((site) => ownerMatchesScanned(root, owner, site));
  return hits.length === 1 ? hits[0]! : hits[0] ?? null;
}
