/**
 * Parses packages/proxy/src and packages/proxy/dist with TypeScript to locate:
 * - the build argument of each product writer's appendDecisionChained call
 *   (where the entry argument is an object literal),
 * - the body and build(...) call of sealDecision,
 * - every AST mention (identifier or string literal) of appendDecisionChained
 *   across packages/<name>/src.
 *
 * Preload and module load hooks never import this module or typescript.
 */
import { createHash } from "node:crypto";
import { globSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import ts from "typescript";

import { mapFrame } from "./signing-observe-site.ts";

export const PROXY_DECISION_MODULES = {
  approvals: 3,
  "control-sync": 1,
  "operator-removal-sync": 1,
  proxy: 2,
  "revoke-sync": 1,
  "session-taint": 1,
  "take-up": 1,
  "signing-profile": 2,
} as const;

export type ProxyDecisionModuleName = keyof typeof PROXY_DECISION_MODULES;

export const PROXY_DECISION_MODULE_NAMES = Object.keys(PROXY_DECISION_MODULES) as ProxyDecisionModuleName[];

export type WriterPlace = {
  kind: "writer";
  writerSite: string;
  buildStart: number;
  buildEnd: number;
  line: number;
  column: number;
};

export type SealBodyPlace = {
  kind: "seal-body";
  bodyOpen: number;
  bodyClose: number;
  entryParam: string;
};

export type SealBuildCallPlace = {
  kind: "seal-build-call";
  callStart: number;
  callEnd: number;
};

export type ModulePlace = WriterPlace | SealBodyPlace | SealBuildCallPlace;

export type ModulePlacesEntry = {
  canonicalRel: string;
  name: ProxyDecisionModuleName;
  layer: "src" | "dist";
  sha256: string;
  expectedPlaces: number;
  places: ModulePlace[];
};

export type ProxyDecisionPlaces = {
  version: 1;
  files: Record<string, ModulePlacesEntry>;
};

export type AppendMentionKind = "writer" | "forwarding" | "refusing" | "ledger" | "declaration" | "other";

export type AppendDecisionChainedMention = {
  file: string;
  line: number;
  column: number;
  enclosing: string;
  kind: AppendMentionKind;
};

function posix(p: string): string {
  return p.replace(/\\/g, "/").split(sep).join("/");
}

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function isAppendDecisionChainedCallee(expr: ts.Expression): ts.Node | null {
  if (ts.isPropertyAccessExpression(expr) && expr.name.text === "appendDecisionChained") {
    return expr.name;
  }
  if (ts.isIdentifier(expr) && expr.text === "appendDecisionChained") {
    return expr;
  }
  return null;
}

function parseModulePlaces(
  root: string,
  name: ProxyDecisionModuleName,
  layer: "src" | "dist",
): ModulePlacesEntry {
  const ext = layer === "src" ? "ts" : "js";
  const canonicalRel = `packages/proxy/${layer}/${name}.${ext}`;
  const absPath = join(root, canonicalRel);
  const text = readFileSync(absPath, "utf8");
  const sf = ts.createSourceFile(
    absPath,
    text,
    ts.ScriptTarget.Latest,
    true,
    layer === "src" ? ts.ScriptKind.TS : ts.ScriptKind.JS,
  );
  const places: ModulePlace[] = [];

  const visit = (node: ts.Node): void => {
    if (name === "signing-profile") {
      if (ts.isFunctionDeclaration(node) && node.name?.text === "sealDecision" && node.body) {
        const entryParam = node.parameters[2]?.name.getText(sf);
        const buildParam = node.parameters[4]?.name.getText(sf);
        if (!entryParam || !buildParam) {
          throw new Error(`sealDecision parameter signature unexpected in ${canonicalRel}`);
        }
        places.push({
          kind: "seal-body",
          bodyOpen: node.body.getStart(sf) + 1,
          bodyClose: node.body.getEnd() - 1,
          entryParam,
        });
        const findBuildCalls = (inner: ts.Node): void => {
          if (ts.isCallExpression(inner) && ts.isIdentifier(inner.expression) && inner.expression.text === buildParam) {
            places.push({
              kind: "seal-build-call",
              callStart: inner.getStart(sf),
              callEnd: inner.getEnd(),
            });
          }
          ts.forEachChild(inner, findBuildCalls);
        };
        findBuildCalls(node.body);
      }
    } else if (ts.isCallExpression(node)) {
      const calleeNode = isAppendDecisionChainedCallee(node.expression);
      const entryArg = node.arguments[1];
      const buildArg = node.arguments[2];
      if (calleeNode && entryArg && ts.isObjectLiteralExpression(entryArg) && buildArg) {
        const pos = sf.getLineAndCharacterOfPosition(calleeNode.getStart(sf));
        const line = pos.line + 1;
        const column = pos.character + 1;
        let writerSite: string;
        if (layer === "src") {
          writerSite = `packages/proxy/src/${name}.ts:${line}`;
        } else {
          const mapped = mapFrame(root, {
            function: "appendDecisionChained",
            file: absPath,
            line,
            column,
          });
          if (!mapped) {
            throw new Error(`could not map dist writer site ${canonicalRel}:${line}:${column}`);
          }
          writerSite = `${mapped.path}:${mapped.line}`;
        }
        places.push({
          kind: "writer",
          writerSite,
          buildStart: buildArg.getStart(sf),
          buildEnd: buildArg.getEnd(),
          line,
          column,
        });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  return {
    canonicalRel,
    name,
    layer,
    sha256: sha256Text(text),
    expectedPlaces: PROXY_DECISION_MODULES[name],
    places,
  };
}

export function computeProxyDecisionPlaces(root: string): ProxyDecisionPlaces {
  const files: Record<string, ModulePlacesEntry> = {};
  for (const name of PROXY_DECISION_MODULE_NAMES) {
    for (const layer of ["src", "dist"] as const) {
      const entry = parseModulePlaces(root, name, layer);
      if (entry.places.length !== entry.expectedPlaces) {
        throw new Error(
          `unexpected place count in ${entry.canonicalRel}: found ${entry.places.length}, expected ${entry.expectedPlaces}`,
        );
      }
      files[entry.canonicalRel] = entry;
    }
  }
  return { version: 1, files };
}

function enclosingContextName(node: ts.Node): string {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    if (ts.isMethodDeclaration(current) && current.name && ts.isIdentifier(current.name)) {
      const ownerClass = current.parent;
      if (ts.isClassLike(ownerClass) && ownerClass.name) {
        return `${ownerClass.name.text}.${current.name.text}`;
      }
      if (current.name.text !== "appendDecisionChained") return current.name.text;
    }
    if (ts.isFunctionDeclaration(current) && current.name) {
      return current.name.text;
    }
    if (ts.isConstructorDeclaration(current)) {
      const ownerClass = current.parent;
      return ts.isClassLike(ownerClass) && ownerClass.name ? `${ownerClass.name.text}.constructor` : "constructor";
    }
    if (ts.isInterfaceDeclaration(current)) {
      return current.name.text;
    }
    if (ts.isTypeAliasDeclaration(current)) {
      return current.name.text;
    }
    if (ts.isArrowFunction(current) || ts.isFunctionExpression(current)) {
      const parent = current.parent;
      if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
      if (ts.isPropertyAssignment(parent) && ts.isIdentifier(parent.name) && parent.name.text !== "appendDecisionChained") {
        return parent.name.text;
      }
    }
    current = current.parent;
  }
  return "<module>";
}

function isThrowingOnlyBody(body: ts.Block | undefined): boolean {
  if (!body || body.statements.length !== 1) return false;
  return ts.isThrowStatement(body.statements[0]!);
}

function callsUnlockedMethod(expr: ts.Expression): boolean {
  let found = false;
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "appendDecisionChainedUnlocked"
    ) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(expr);
  return found;
}

function classifyMentionKind(node: ts.Node, relFile: string): AppendMentionKind {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) {
    const grand = parent.parent;
    if (ts.isCallExpression(grand) && grand.expression === parent) {
      return grand.arguments[1] && ts.isObjectLiteralExpression(grand.arguments[1]) ? "writer" : "forwarding";
    }
    return "other";
  }
  if (ts.isCallExpression(parent) && parent.expression === node) {
    return parent.arguments[1] && ts.isObjectLiteralExpression(parent.arguments[1]) ? "writer" : "forwarding";
  }
  if (ts.isMethodDeclaration(parent) && parent.name === node) {
    if (isThrowingOnlyBody(parent.body)) return "refusing";
    if (relFile === "packages/proxy/src/ledger.ts") return "ledger";
    return "other";
  }
  if (ts.isMethodSignature(parent) && parent.name === node) {
    return "declaration";
  }
  if (ts.isPropertyAssignment(parent) && parent.name === node) {
    if (relFile === "packages/proxy/src/ledger.ts" && callsUnlockedMethod(parent.initializer)) {
      return "ledger";
    }
    return "declaration";
  }
  if (ts.isStringLiteral(node)) {
    let cur: ts.Node | undefined = parent;
    while (cur) {
      if (ts.isTypeNode(cur) || ts.isTypeAliasDeclaration(cur) || ts.isInterfaceDeclaration(cur)) {
        return "declaration";
      }
      cur = cur.parent;
    }
    return "other";
  }
  return "other";
}

export function findAppendDecisionChainedMentions(root: string): AppendDecisionChainedMention[] {
  const files = globSync("packages/*/src/**/*.ts", { cwd: root })
    .map((rel) => resolve(root, rel))
    .sort();
  const mentions: AppendDecisionChainedMention[] = [];
  for (const absPath of files) {
    const relFile = posix(relative(root, absPath));
    const text = readFileSync(absPath, "utf8");
    const sf = ts.createSourceFile(absPath, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = (node: ts.Node): void => {
      const isExactIdentifier = ts.isIdentifier(node) && node.text === "appendDecisionChained";
      const isExactString =
        (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
        node.text === "appendDecisionChained";
      if (isExactIdentifier || isExactString) {
        const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        mentions.push({
          file: relFile,
          line: pos.line + 1,
          column: pos.character + 1,
          enclosing: enclosingContextName(node),
          kind: classifyMentionKind(node, relFile),
        });
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  mentions.sort(
    (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column,
  );
  return mentions;
}
