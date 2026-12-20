/**
 * Finds signing calls in packages/<name>/src with the TypeScript compiler API.
 * A call is signing when the checker's resolved signature lands on a Cedulon
 * sign* export, Signer/PqSigner.sign, or a Node signing API. Import aliases,
 * namespace imports, object methods, local wrappers, dynamic import()
 * destructuring and Function.call/apply/bind are followed. Two calls on one
 * line stay apart because each site carries line and column.
 */
import { globSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";

import { NOT_A_SIGNER } from "./signing-coverage-cedulon.ts";

export type SigningSite = {
  path: string;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  startLine: number;
  startColumn: number;
  function: string;
  callee: string;
  receiver: string | null;
  owner: string | null;
};

const CALL_FORMS = new Set(["call", "apply", "bind"]);

function posix(path: string): string {
  return path.replace(/\\/g, "/").split(sep).join("/");
}

function siteKey(site: SigningSite): string {
  return `${site.path}:${site.line}:${site.column}:${site.function}`;
}

function declarationKey(decl: ts.Declaration): string {
  const file = decl.getSourceFile().fileName;
  return `${file}:${decl.pos}:${decl.end}`;
}

function unwrapSymbol(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): ts.Symbol | undefined {
  if (!symbol) return undefined;
  const seen = new Set<ts.Symbol>();
  let current: ts.Symbol | undefined = symbol;
  while (current && !seen.has(current)) {
    seen.add(current);
    if ((current.flags & ts.SymbolFlags.Alias) !== 0) {
      const next = checker.getAliasedSymbol(current);
      if (next && next !== current) {
        current = next;
        continue;
      }
    }
    const shorthand: ts.ShorthandPropertyAssignment | undefined = current.declarations?.find(ts.isShorthandPropertyAssignment);
    if (shorthand) {
      const local: ts.Symbol | undefined =
        checker.getShorthandAssignmentValueSymbol(shorthand) ?? checker.getSymbolAtLocation(shorthand.name);
      if (local && local !== current) {
        current = local;
        continue;
      }
    }
    const assigned = current.declarations?.find(ts.isPropertyAssignment);
    if (assigned && ts.isIdentifier(assigned.initializer)) {
      const local = checker.getSymbolAtLocation(assigned.initializer);
      if (local && local !== current) {
        current = local;
        continue;
      }
    }
    break;
  }
  return current;
}

function cedulonPackageOf(fileName: string): string | null {
  const name = posix(fileName);
  const marker = "/node_modules/@cedulon/";
  const at = name.lastIndexOf(marker);
  if (at < 0) return null;
  const pkg = name.slice(at + marker.length).split("/")[0];
  return pkg ? `@cedulon/${pkg}` : null;
}

function declarationFiles(symbol: ts.Symbol | undefined): string[] {
  return (symbol?.declarations ?? []).map((decl) => posix(decl.getSourceFile().fileName));
}

function parentName(symbol: ts.Symbol | undefined): string | null {
  const parent = (symbol as ts.Symbol & { parent?: ts.Symbol } | undefined)?.parent;
  return parent ? parent.getName() : null;
}

function isNodeCryptoFile(file: string): boolean {
  return file.includes("/@types/node/") || file.endsWith("/crypto.d.ts") || file.includes("/typescript/lib/lib.dom.d.ts");
}

function isJoseFile(file: string): boolean {
  return file.includes("/node_modules/jose/") || file.includes("/jose/");
}

function dynamicImportModule(expr: ts.Expression): string | null {
  const inner = ts.isAwaitExpression(expr) ? expr.expression : expr;
  if (!ts.isCallExpression(inner) || inner.expression.kind !== ts.SyntaxKind.ImportKeyword) return null;
  const arg = inner.arguments[0];
  return arg && ts.isStringLiteral(arg) ? arg.text : null;
}

function isDynamicCryptoSign(checker: ts.TypeChecker, callee: ts.Expression): boolean {
  if (ts.isIdentifier(callee)) {
    const symbol = checker.getSymbolAtLocation(callee);
    for (const decl of symbol?.declarations ?? []) {
      if (!ts.isBindingElement(decl) || !ts.isObjectBindingPattern(decl.parent)) continue;
      const name = (decl.propertyName && ts.isIdentifier(decl.propertyName) ? decl.propertyName.text : undefined)
        ?? (ts.isIdentifier(decl.name) ? decl.name.text : undefined);
      if (name !== "sign") continue;
      const variable = decl.parent.parent;
      if (!ts.isVariableDeclaration(variable) || !variable.initializer) continue;
      const mod = dynamicImportModule(variable.initializer);
      if (mod === "node:crypto" || mod === "crypto") return true;
    }
  }
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "sign" && ts.isIdentifier(callee.expression)) {
    const symbol = checker.getSymbolAtLocation(callee.expression);
    for (const decl of symbol?.declarations ?? []) {
      if (!ts.isVariableDeclaration(decl) || !decl.initializer) continue;
      const mod = dynamicImportModule(decl.initializer);
      if (mod === "node:crypto" || mod === "crypto") return true;
    }
  }
  return false;
}

function declaringTypeName(decl: ts.Declaration): string | null {
  let current: ts.Node | undefined = decl.parent;
  while (current) {
    if ((ts.isInterfaceDeclaration(current) || ts.isClassDeclaration(current) || ts.isTypeAliasDeclaration(current)) && current.name) {
      return current.name.text;
    }
    current = current.parent;
  }
  return null;
}

function declarationName(decl: ts.Declaration): string | null {
  const named = decl as ts.NamedDeclaration;
  if (named.name && (ts.isIdentifier(named.name) || ts.isStringLiteral(named.name))) return named.name.text;
  return null;
}

function isPrimitiveSignerDeclaration(checker: ts.TypeChecker, decl: ts.Declaration | undefined): boolean {
  if (!decl) return false;
  const named = decl as ts.NamedDeclaration;
  const symbol =
    (named.name ? checker.getSymbolAtLocation(named.name) : undefined) ??
    (decl as ts.Declaration & { symbol?: ts.Symbol }).symbol;
  if (isPrimitiveSigner(checker, symbol)) return true;
  const exportName = declarationName(decl) ?? symbol?.getName() ?? null;
  if (!exportName) return false;
  const file = posix(decl.getSourceFile().fileName);
  const pkg = cedulonPackageOf(file);
  if (pkg) {
    if (NOT_A_SIGNER.has(`${pkg}:${exportName}`)) return false;
    if (/^sign[A-Za-z0-9_]*$/.test(exportName) || /^issue[A-Za-z0-9_]*$/.test(exportName)) return true;
    if (exportName === "sign") {
      const owner = declaringTypeName(decl) ?? parentName(symbol);
      if (owner === "Signer" || owner === "PqSigner") return true;
    }
  }
  if (exportName === "sign") {
    const owner = declaringTypeName(decl) ?? parentName(symbol);
    if ((owner === "Signer" || owner === "PqSigner") && pkg) return true;
    if (isNodeCryptoFile(file) || file.endsWith("/crypto.d.ts")) {
      if (!owner || owner === "Sign" || owner === "SubtleCrypto" || owner === '"crypto"' || owner === '"node:crypto"' || owner === "crypto") {
        return true;
      }
    }
    if (owner === "SubtleCrypto" || owner === "Sign") return true;
    if (owner === "SignJWT" && isJoseFile(file)) return true;
  }
  return false;
}

function resolvedSignatureIsSigner(checker: ts.TypeChecker, call: ts.CallExpression): boolean {
  const signature = checker.getResolvedSignature(call);
  return isPrimitiveSignerDeclaration(checker, signature?.getDeclaration());
}

function isPrimitiveSigner(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): boolean {
  const resolved = unwrapSymbol(checker, symbol);
  if (!resolved) return false;
  const exportName = resolved.getName();
  const files = declarationFiles(resolved);
  for (const file of files) {
    const pkg = cedulonPackageOf(file);
    if (!pkg) continue;
    if (NOT_A_SIGNER.has(`${pkg}:${exportName}`)) return false;
    if (/^sign[A-Za-z0-9_]*$/.test(exportName) || /^issue[A-Za-z0-9_]*$/.test(exportName)) return true;
    if (exportName === "sign") {
      const owner = parentName(resolved);
      if (owner === "Signer" || owner === "PqSigner") return true;
    }
  }
  if (exportName === "sign") {
    const owner = parentName(resolved);
    if ((owner === "Signer" || owner === "PqSigner") && files.some((file) => cedulonPackageOf(file))) return true;
    if (files.some(isNodeCryptoFile) || files.some((file) => file.endsWith("/crypto.d.ts"))) {
      if (!owner || owner === "Sign" || owner === "SubtleCrypto" || owner === '"crypto"' || owner === '"node:crypto"' || owner === "crypto") {
        return true;
      }
    }
    if (owner === "SubtleCrypto" || owner === "Sign") return true;
    if (owner === "SignJWT" && files.some(isJoseFile)) return true;
    if (files.some(isJoseFile) && /class SignJWT/.test(resolved.declarations?.[0]?.getSourceFile().text ?? "")) return true;
  }
  return false;
}

function calleeSymbol(checker: ts.TypeChecker, callee: ts.Expression): ts.Symbol | undefined {
  if (ts.isIdentifier(callee)) return checker.getSymbolAtLocation(callee);
  if (ts.isPropertyAccessExpression(callee)) {
    const named = checker.getSymbolAtLocation(callee.name);
    if (named) return named;
    const objectType = checker.getTypeAtLocation(callee.expression);
    return objectType.getProperty(callee.name.text);
  }
  if (ts.isElementAccessExpression(callee) && callee.argumentExpression && ts.isStringLiteral(callee.argumentExpression)) {
    return checker.getSymbolAtLocation(callee.argumentExpression);
  }
  const type = checker.getTypeAtLocation(callee);
  const declared = type.getCallSignatures()[0]?.getDeclaration();
  const declaredSymbol = declared ? (declared as ts.Declaration & { symbol?: ts.Symbol }).symbol : undefined;
  return type.getSymbol() ?? type.symbol ?? declaredSymbol;
}

function enclosingFunctionName(node: ts.Node): string {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name && ts.isIdentifier(current.name)) {
      return current.name.text;
    }
    if (ts.isConstructorDeclaration(current)) return "constructor";
    if (ts.isMethodDeclaration(current) && ts.isIdentifier(current.name)) return current.name.text;
    if (ts.isArrowFunction(current) || ts.isFunctionExpression(current)) {
      const parent = current.parent;
      if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
      if (ts.isPropertyAssignment(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
      if (ts.isMethodDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
      if (ts.isPropertyDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
    }
    current = current.parent;
  }
  return "<module>";
}

function enclosingOwner(node: ts.Node): string | null {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    if (ts.isMethodDeclaration(current) || ts.isPropertyAssignment(current) || ts.isMethodSignature(current)) {
      const parent = current.parent;
      if (ts.isObjectLiteralExpression(parent)) {
        const holder = parent.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
      }
    }
    current = current.parent;
  }
  return null;
}

function receiverName(callee: ts.Expression): string | null {
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) return callee.expression.text;
  if (ts.isPropertyAccessExpression(callee) && ts.isPropertyAccessExpression(callee.expression) && ts.isIdentifier(callee.expression.name)) {
    return callee.expression.name.text;
  }
  return null;
}

function calleePosition(source: ts.SourceFile, callee: ts.Expression): { line: number; column: number } {
  const node = ts.isPropertyAccessExpression(callee)
    ? callee.name
    : ts.isElementAccessExpression(callee) && callee.argumentExpression
      ? callee.argumentExpression
      : callee;
  const { line, character } = source.getLineAndCharacterOfPosition(node.getStart(source));
  return { line: line + 1, column: character + 1 };
}

function callName(callee: ts.Expression): string {
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  if (ts.isElementAccessExpression(callee) && callee.argumentExpression && ts.isStringLiteral(callee.argumentExpression)) {
    return callee.argumentExpression.text;
  }
  return "<anonymous>";
}

function functionLikeOf(decl: ts.Declaration): ts.FunctionLikeDeclaration | undefined {
  if (ts.isFunctionDeclaration(decl) || ts.isMethodDeclaration(decl) || ts.isFunctionExpression(decl) || ts.isArrowFunction(decl)) {
    return decl;
  }
  if (ts.isVariableDeclaration(decl) && decl.initializer) {
    if (ts.isFunctionExpression(decl.initializer) || ts.isArrowFunction(decl.initializer)) return decl.initializer;
  }
  if (ts.isPropertyAssignment(decl) && (ts.isFunctionExpression(decl.initializer) || ts.isArrowFunction(decl.initializer))) {
    return decl.initializer;
  }
  return undefined;
}

export function collectSourceFiles(root: string): string[] {
  return globSync("packages/*/src/**/*.ts", { cwd: root })
    .map((rel) => resolve(root, rel))
    .sort();
}

export function createCoverageProgram(root: string, files: string[]): ts.Program {
  const configPath = ts.findConfigFile(root, ts.sys.fileExists, "tsconfig.json");
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.Node16,
    moduleResolution: ts.ModuleResolutionKind.Node16,
    strict: true,
    allowImportingTsExtensions: true,
    noEmit: true,
    skipLibCheck: true,
    types: ["node"],
    lib: ["lib.es2022.d.ts", "lib.dom.d.ts"],
    baseUrl: root,
  };
  if (configPath) {
    const read = ts.readConfigFile(configPath, ts.sys.readFile);
    const parsed = ts.parseJsonConfigFileContent(read.config ?? {}, ts.sys, dirname(configPath));
    Object.assign(options, parsed.options, { noEmit: true, allowImportingTsExtensions: true });
  }
  options.baseUrl = root;
  options.paths = {
    ...(options.paths ?? {}),
    "@verax-ai/proxy": ["packages/proxy/src/index.ts"],
    "@verax-ai/body": ["packages/body/src/index.ts"],
    "@verax-ai/inventory": ["packages/inventory/src/index.ts"],
    "@verax-ai/anchor-service": ["packages/anchor-service/src/index.ts"],
  };
  return ts.createProgram({ rootNames: files, options });
}

type HelperIndex = {
  helpers: Set<string>;
  depth: Map<string, number>;
};

const MAX_HELPER_DEPTH = 4;

function helperDeclarations(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): ts.Declaration[] {
  const resolved = unwrapSymbol(checker, symbol);
  if (!resolved) return [];
  const decls = [...(resolved.declarations ?? [])];
  if (resolved.valueDeclaration) decls.push(resolved.valueDeclaration);
  if (symbol && symbol !== resolved) {
    decls.push(...(symbol.declarations ?? []));
    if (symbol.valueDeclaration) decls.push(symbol.valueDeclaration);
  }
  return decls;
}

function callFormTarget(callee: ts.Expression): ts.Expression | null {
  if (ts.isPropertyAccessExpression(callee) && CALL_FORMS.has(callee.name.text)) return callee.expression;
  return null;
}

function isReflectObject(expr: ts.Expression): boolean {
  return ts.isIdentifier(expr) && expr.text === "Reflect";
}

/** `Reflect.apply(sign, null, [...])` names the signer as the first argument. */
function reflectApplyTarget(call: ts.CallExpression): ts.Expression | null {
  if (!ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "apply") return null;
  if (!isReflectObject(call.expression.expression)) return null;
  return call.arguments[0] ?? null;
}

function callHelperDepth(checker: ts.TypeChecker, call: ts.CallExpression, helpers: HelperIndex): number | null {
  const reflected = reflectApplyTarget(call);
  if (reflected) {
    const inner = calleeHelperDepth(checker, reflected, helpers);
    if (inner !== null) return inner;
  }
  if (isDynamicCryptoSign(checker, call.expression)) return 0;
  if (resolvedSignatureIsSigner(checker, call)) return 0;
  return calleeHelperDepth(checker, call.expression, helpers);
}

function calleeHelperDepth(checker: ts.TypeChecker, callee: ts.Expression, helpers: HelperIndex): number | null {
  const formTarget = callFormTarget(callee);
  if (formTarget) {
    const inner = calleeHelperDepth(checker, formTarget, helpers);
    if (inner !== null) return inner;
  }
  if (isDynamicCryptoSign(checker, callee)) return 0;
  const symbol = calleeSymbol(checker, callee);
  if (isPrimitiveSigner(checker, symbol)) return 0;
  let best: number | null = null;
  for (const decl of helperDeclarations(checker, symbol)) {
    const keys = [declarationKey(decl)];
    const fn = functionLikeOf(decl);
    if (fn) keys.push(declarationKey(fn));
    for (const key of keys) {
      const depth = helpers.depth.get(key);
      if (depth !== undefined && (best === null || depth < best)) best = depth;
    }
  }
  if (best !== null) return best;
  if (ts.isPropertyAccessExpression(callee)) {
    const objectType = checker.getTypeAtLocation(callee.expression);
    const prop = objectType.getProperty(callee.name.text);
    for (const decl of helperDeclarations(checker, prop)) {
      const depth = helpers.depth.get(declarationKey(decl));
      if (depth !== undefined && (best === null || depth < best)) best = depth;
    }
  }
  return best;
}

function functionMinCalleeDepth(
  checker: ts.TypeChecker,
  fn: ts.FunctionLikeDeclaration,
  helpers: HelperIndex,
): number | null {
  let best: number | null = null;
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const depth = callHelperDepth(checker, node, helpers);
      if (depth !== null && (best === null || depth < best)) best = depth;
    }
    ts.forEachChild(node, visit);
  };
  if (fn.body) visit(fn.body);
  return best;
}

function isThirdPartyStoredEffect(call: ts.CallExpression): boolean {
  if (callName(call.expression) !== "asStoredEffect") return false;
  const witness = call.arguments[1];
  if (witness && ts.isStringLiteral(witness) && witness.text === "third-party") return true;
  if (!witness || !ts.isIdentifier(witness)) return false;
  const name = witness.text;
  let current: ts.Node | undefined = call.parent;
  while (current) {
    if (ts.isIfStatement(current)) {
      const cond = current.expression;
      if (
        ts.isBinaryExpression(cond) &&
        cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
        ts.isIdentifier(cond.left) &&
        cond.left.text === name &&
        ts.isStringLiteral(cond.right) &&
        cond.right.text === "third-party" &&
        current.thenStatement.getStart() <= call.getStart() &&
        call.getEnd() <= current.thenStatement.getEnd()
      ) {
        return true;
      }
    }
    current = current.parent;
  }
  return false;
}

function isSigningCall(checker: ts.TypeChecker, call: ts.CallExpression, helpers: HelperIndex): boolean {
  if (isThirdPartyStoredEffect(call)) return false;
  const depth = callHelperDepth(checker, call, helpers);
  return depth !== null && depth <= MAX_HELPER_DEPTH;
}

function markHelper(helpers: HelperIndex, key: string, depth: number): boolean {
  const previous = helpers.depth.get(key);
  if (previous !== undefined && previous <= depth) return false;
  helpers.depth.set(key, depth);
  helpers.helpers.add(key);
  return true;
}

function markSymbol(checker: ts.TypeChecker, helpers: HelperIndex, symbol: ts.Symbol | undefined, depth: number): boolean {
  let changed = false;
  for (const decl of helperDeclarations(checker, symbol)) {
    if (markHelper(helpers, declarationKey(decl), depth)) changed = true;
    const fn = functionLikeOf(decl);
    if (fn && markHelper(helpers, declarationKey(fn), depth)) changed = true;
  }
  return changed;
}

function argumentIsHelper(checker: ts.TypeChecker, expr: ts.Expression, helpers: HelperIndex): number | null {
  if (ts.isIdentifier(expr) || ts.isPropertyAccessExpression(expr)) {
    return calleeHelperDepth(checker, expr, helpers);
  }
  return null;
}

function markPassedHelpers(program: ts.Program, files: readonly string[], helpers: HelperIndex): boolean {
  const checker = program.getTypeChecker();
  let changed = false;
  for (const file of files) {
    const source = program.getSourceFile(file);
    if (!source) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const calleeSym = unwrapSymbol(checker, calleeSymbol(checker, node.expression));
        const decls = helperDeclarations(checker, calleeSym)
          .map(functionLikeOf)
          .filter((fn): fn is ts.FunctionLikeDeclaration => !!fn);
        node.arguments.forEach((arg, index) => {
          if (ts.isObjectLiteralExpression(arg)) {
            for (const prop of arg.properties) {
              if (!ts.isShorthandPropertyAssignment(prop) && !ts.isPropertyAssignment(prop)) continue;
              const value = ts.isShorthandPropertyAssignment(prop)
                ? prop.name
                : ts.isIdentifier(prop.initializer) || ts.isPropertyAccessExpression(prop.initializer)
                  ? prop.initializer
                  : null;
              if (!value || !ts.isIdentifier(prop.name)) continue;
              const depth = argumentIsHelper(checker, value, helpers);
              if (depth === null || depth >= MAX_HELPER_DEPTH) continue;
              for (const fn of decls) {
                const param = fn.parameters[index];
                if (!param) continue;
                const paramType = checker.getTypeAtLocation(param);
                const member = paramType.getProperty(prop.name.text);
                if (markSymbol(checker, helpers, member, depth + 1)) changed = true;
              }
              const firstParam = decls[0]?.parameters[index];
              const paramSymbol = firstParam ? checker.getSymbolAtLocation(firstParam.name) : undefined;
              if (paramSymbol) {
                const member = checker.getTypeOfSymbolAtLocation(paramSymbol, decls[0]!.parameters[index]!).getProperty(prop.name.text);
                if (markSymbol(checker, helpers, member, depth + 1)) changed = true;
              }
            }
          } else {
            const depth = argumentIsHelper(checker, arg, helpers);
            if (depth === null || depth >= MAX_HELPER_DEPTH) return;
            for (const fn of decls) {
              const param = fn.parameters[index];
              if (!param) continue;
              if (markSymbol(checker, helpers, checker.getSymbolAtLocation(param.name), depth + 1)) changed = true;
            }
          }
        });
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return changed;
}

function indexHelpers(program: ts.Program, files: readonly string[]): HelperIndex {
  const checker = program.getTypeChecker();
  const helpers: HelperIndex = { helpers: new Set(), depth: new Map() };
  let changed = true;
  while (changed) {
    changed = false;
    for (const file of files) {
      const source = program.getSourceFile(file);
      if (!source) continue;
      const visit = (node: ts.Node): void => {
        const fn = ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)
          ? node
          : undefined;
        if (fn && fn.body) {
          const calleeDepth = functionMinCalleeDepth(checker, fn, helpers);
          if (calleeDepth !== null && calleeDepth < MAX_HELPER_DEPTH) {
            const depth = calleeDepth + 1;
            if (markHelper(helpers, declarationKey(fn), depth)) changed = true;
            const symbol = (fn as ts.FunctionLikeDeclaration & { symbol?: ts.Symbol }).symbol
              ?? (fn.name ? checker.getSymbolAtLocation(fn.name) : undefined)
              ?? (ts.isVariableDeclaration(fn.parent) ? checker.getSymbolAtLocation(fn.parent.name) : undefined)
              ?? (ts.isPropertyAssignment(fn.parent) ? checker.getSymbolAtLocation(fn.parent.name) : undefined);
            for (const decl of helperDeclarations(checker, symbol)) {
              if (markHelper(helpers, declarationKey(decl), depth)) changed = true;
            }
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    if (markPassedHelpers(program, files, helpers)) changed = true;
  }
  return helpers;
}

const signingCallCache = new Map<string, SigningSite[]>();
const directSigningCallCache = new Map<string, SigningSite[]>();

function scanSigningCalls(root: string, directOnly: boolean): SigningSite[] {
  const files = collectSourceFiles(root);
  if (files.length === 0) return [];
  const program = createCoverageProgram(root, files);
  const checker = program.getTypeChecker();
  const helpers = indexHelpers(program, files);
  const sites: SigningSite[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    const source = program.getSourceFile(file);
    if (!source) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && isSigningCall(checker, node, helpers)) {
        const depth = callHelperDepth(checker, node, helpers);
        if (directOnly && depth !== 0) {
          ts.forEachChild(node, visit);
          return;
        }
        const position = calleePosition(source, node.expression);
        const reflected = reflectApplyTarget(node);
        const calleeExpr = reflected ?? node.expression;
        const calleePos = reflected ? calleePosition(source, reflected) : position;
        const start = source.getLineAndCharacterOfPosition(node.getStart(source));
        const end = source.getLineAndCharacterOfPosition(node.getEnd());
        const site: SigningSite = {
          path: posix(relative(root, file)),
          line: calleePos.line,
          column: calleePos.column,
          startLine: start.line + 1,
          startColumn: start.character + 1,
          endLine: end.line + 1,
          endColumn: end.character + 1,
          function: enclosingFunctionName(node) === "<module>" ? callName(calleeExpr) : enclosingFunctionName(node),
          callee: callName(calleeExpr),
          receiver: receiverName(calleeExpr),
          owner: enclosingOwner(node),
        };
        const key = siteKey(site);
        if (!seen.has(key)) {
          seen.add(key);
          sites.push(site);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  sites.sort((a, b) => (siteKey(a) < siteKey(b) ? -1 : siteKey(a) > siteKey(b) ? 1 : 0));
  return sites;
}

/** Every signing call under `packages/<name>/src` of `root`, including helpers. */
export function findSigningCalls(root: string): SigningSite[] {
  const cached = signingCallCache.get(root);
  if (cached) return cached.map((site) => ({ ...site }));
  const sites = scanSigningCalls(root, false);
  signingCallCache.set(root, sites);
  return sites.map((site) => ({ ...site }));
}

/** Direct signing calls: Node, Cedulon, jose, and the call forms that reach them. */
export function findDirectSigningCalls(root: string): SigningSite[] {
  const cached = directSigningCallCache.get(root);
  if (cached) return cached.map((site) => ({ ...site }));
  const sites = scanSigningCalls(root, true);
  directSigningCallCache.set(root, sites);
  return sites.map((site) => ({ ...site }));
}

export function formatSite(site: SigningSite): string {
  return `${site.path}:${site.line}:${site.column}`;
}

export function readSiteSnippet(root: string, site: SigningSite): string {
  const text = readFileSync(join(root, site.path), "utf8");
  return text.split(/\r?\n/)[site.line - 1] ?? "";
}
