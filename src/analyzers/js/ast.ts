import ts from 'typescript';
import type { SourceLocation } from '../../core/types.js';
import { truncate } from '../../reporting/sanitize.js';

export interface ImportBinding {
  module: string;
  /** 'default', '*' (namespace / whole require), or the imported export name. */
  imported: string;
}

export type ImportMap = Map<string, ImportBinding>;

/** Normalizes `node:fs`, `fs/promises` → `fs` with a path prefix. */
export function normalizeModule(spec: string): { module: string; prefix: string[] } {
  let m = spec.startsWith('node:') ? spec.slice(5) : spec;
  if (m === 'fs/promises') return { module: 'fs', prefix: ['promises'] };
  if (m === 'child_process' || m === 'node:child_process') m = 'child_process';
  return { module: m, prefix: [] };
}

function requireTarget(expr: ts.Expression): string | undefined {
  if (
    ts.isCallExpression(expr) &&
    ts.isIdentifier(expr.expression) &&
    expr.expression.text === 'require' &&
    expr.arguments.length === 1 &&
    ts.isStringLiteralLike(expr.arguments[0]!)
  ) {
    return expr.arguments[0].text;
  }
  return undefined;
}

/** Collects ES imports, `require` bindings and `import x = require()` in a file. */
export function collectImports(sf: ts.SourceFile): ImportMap {
  const map: ImportMap = new Map();
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const module = node.moduleSpecifier.text;
      const clause = node.importClause;
      if (clause?.name) map.set(clause.name.text, { module, imported: 'default' });
      const nb = clause?.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) map.set(nb.name.text, { module, imported: '*' });
      if (nb && ts.isNamedImports(nb)) {
        for (const el of nb.elements) {
          map.set(el.name.text, { module, imported: (el.propertyName ?? el.name).text });
        }
      }
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      const e = node.moduleReference.expression;
      if (ts.isStringLiteral(e)) map.set(node.name.text, { module: e.text, imported: '*' });
    } else if (ts.isVariableDeclaration(node) && node.initializer) {
      let init: ts.Expression = node.initializer;
      while (ts.isAwaitExpression(init) || ts.isParenthesizedExpression(init)) init = init.expression;
      let module = requireTarget(init);
      let member: string | undefined;
      if (!module && ts.isPropertyAccessExpression(init)) {
        module = requireTarget(init.expression);
        member = init.name.text;
      }
      if (!module && ts.isCallExpression(init) && init.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const a = init.arguments[0];
        if (a && ts.isStringLiteralLike(a)) module = a.text;
      }
      // `const run = promisify(exec)` / `util.promisify(cp.exec)` keeps the original binding.
      if (!module && ts.isCallExpression(init) && ts.isIdentifier(node.name)) {
        const callee = memberChain(init.expression);
        const target = init.arguments[0];
        if (callee && callee[callee.length - 1] === 'promisify' && target) {
          const tchain = memberChain(target);
          const base = tchain ? map.get(tchain[0]!) : undefined;
          if (tchain && base) {
            const rest = tchain.slice(1);
            const imported = base.imported === '*' ? rest.join('.') : [base.imported, ...rest].join('.');
            map.set(node.name.text, { module: base.module, imported: imported || '*' });
          }
        }
      }
      // `const run = cp.exec.bind(cp)` keeps the original binding too.
      if (
        !module &&
        ts.isCallExpression(init) &&
        ts.isIdentifier(node.name) &&
        ts.isPropertyAccessExpression(init.expression) &&
        init.expression.name.text === 'bind'
      ) {
        const chain = memberChain(init.expression.expression);
        const base = chain && map.get(chain[0]!);
        if (chain && base) {
          const own = base.imported === '*' || base.imported === 'default' ? [] : [base.imported];
          map.set(node.name.text, {
            module: base.module,
            imported: [...own, ...chain.slice(1)].join('.') || base.imported,
          });
        }
      }
      if (module) {
        if (ts.isIdentifier(node.name)) {
          map.set(node.name.text, { module, imported: member ?? '*' });
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (!ts.isIdentifier(el.name)) continue;
            const prop =
              el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            map.set(el.name.text, { module, imported: member ? `${member}.${prop}` : prop });
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return map;
}

/** `a.b.c` → ['a','b','c']; `this.x.y` → ['this','x','y']; returns undefined for non-static chains. */
export function memberChain(expr: ts.Expression): string[] | undefined {
  const parts: string[] = [];
  let cur: ts.Expression = expr;
  for (;;) {
    cur = skipOuter(cur);
    if (ts.isPropertyAccessExpression(cur)) {
      parts.unshift(cur.name.text);
      cur = cur.expression;
    } else if (ts.isElementAccessExpression(cur) && ts.isStringLiteralLike(cur.argumentExpression)) {
      parts.unshift(cur.argumentExpression.text);
      cur = cur.expression;
    } else if (ts.isIdentifier(cur)) {
      parts.unshift(cur.text);
      return parts;
    } else if (cur.kind === ts.SyntaxKind.ThisKeyword) {
      parts.unshift('this');
      return parts;
    } else if (ts.isCallExpression(cur)) {
      const req = requireTarget(cur);
      if (req) {
        parts.unshift(`require:${req}`);
        return parts;
      }
      // Calls inside chains (e.g. `knex('t').whereRaw`) are represented as `()`.
      const inner = memberChain(cur.expression);
      if (!inner) return undefined;
      return [...inner, '()', ...parts];
    } else {
      return undefined;
    }
  }
}

export interface ResolvedCallee {
  /** Module the root identifier was imported from, when known. */
  module?: string;
  /** Path below the module export (or the full chain when the module is unknown). */
  path: string[];
  /** Raw member chain as written. */
  chain: string[];
}

export function resolveCallee(expr: ts.Expression, imports: ImportMap): ResolvedCallee | undefined {
  const chain = memberChain(expr);
  if (!chain || chain.length === 0) return undefined;
  const [head, ...rest] = chain;
  if (head!.startsWith('require:')) {
    const { module, prefix } = normalizeModule(head!.slice('require:'.length));
    return { module, path: [...prefix, ...rest], chain };
  }
  const binding = imports.get(head!);
  if (binding) {
    const { module, prefix } = normalizeModule(binding.module);
    // A default import of a CommonJS module (every Node builtin, most npm packages) is the
    // module object itself, so `import vm from 'vm'; vm.runInNewContext()` resolves like a namespace.
    const importedPath =
      binding.imported === '*' || binding.imported === 'default' ? [] : binding.imported.split('.');
    return { module, path: [...prefix, ...importedPath, ...rest], chain };
  }
  return { path: chain, chain };
}

export function skipOuter(expr: ts.Expression): ts.Expression {
  let e = expr;
  for (;;) {
    if (
      ts.isParenthesizedExpression(e) ||
      ts.isAsExpression(e) ||
      ts.isNonNullExpression(e) ||
      ts.isTypeAssertionExpression(e) ||
      ts.isSatisfiesExpression(e) ||
      ts.isAwaitExpression(e)
    ) {
      e = e.expression;
    } else {
      return e;
    }
  }
}

export function location(node: ts.Node, sf: ts.SourceFile, file: string): SourceLocation {
  const start = node.getStart(sf);
  const end = node.getEnd();
  const s = sf.getLineAndCharacterOfPosition(start);
  const e = sf.getLineAndCharacterOfPosition(end);
  return { file, line: s.line + 1, column: s.character + 1, endLine: e.line + 1, endColumn: e.character + 1 };
}

export function snippet(node: ts.Node, sf: ts.SourceFile, max = 200): string {
  const text = node.getText(sf).replace(/\s+/g, ' ').trim();
  return truncate(text, max);
}

/** The full source line(s) containing a node, for evidence. */
export function lineSnippet(node: ts.Node, sf: ts.SourceFile): string {
  const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  const lines = sf.getFullText().split(/\r?\n/);
  return truncate((lines[line] ?? '').trim(), 240);
}

export function stringValue(expr: ts.Expression | undefined): string | undefined {
  if (!expr) return undefined;
  const e = skipOuter(expr);
  if (ts.isStringLiteralLike(e)) return e.text;
  return undefined;
}

export function numberValue(expr: ts.Expression | undefined): number | undefined {
  if (!expr) return undefined;
  const e = skipOuter(expr);
  if (ts.isNumericLiteral(e)) return Number(e.text);
  return undefined;
}

export function isLiteralLike(expr: ts.Expression): boolean {
  const e = skipOuter(expr);
  return (
    ts.isStringLiteralLike(e) ||
    ts.isNumericLiteral(e) ||
    e.kind === ts.SyntaxKind.TrueKeyword ||
    e.kind === ts.SyntaxKind.FalseKeyword ||
    e.kind === ts.SyntaxKind.NullKeyword
  );
}

/** Finds a property assignment value by name in an object literal. */
export function objectProp(obj: ts.Expression | undefined, name: string): ts.Expression | undefined {
  if (!obj) return undefined;
  const o = skipOuter(obj);
  if (!ts.isObjectLiteralExpression(o)) return undefined;
  for (const p of o.properties) {
    if (ts.isPropertyAssignment(p) && propName(p.name) === name) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p) && p.name.text === name) return p.name;
  }
  return undefined;
}

export function hasObjectProp(obj: ts.Expression | undefined, name: string): boolean {
  if (!obj) return false;
  const o = skipOuter(obj);
  if (!ts.isObjectLiteralExpression(o)) return false;
  return o.properties.some(
    (p) =>
      ((ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p)) && p.name && propName(p.name) === name) ||
      (ts.isShorthandPropertyAssignment(p) && p.name.text === name),
  );
}

export function propName(name: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text;
  if (ts.isPrivateIdentifier(name)) return name.text;
  return undefined;
}

export function isBooleanLiteral(expr: ts.Expression | undefined, value: boolean): boolean {
  if (!expr) return false;
  const e = skipOuter(expr);
  return e.kind === (value ? ts.SyntaxKind.TrueKeyword : ts.SyntaxKind.FalseKeyword);
}

export function isFunctionLike(node: ts.Node): node is ts.FunctionLikeDeclaration {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** Name of the variable/property/function a node is assigned to, for context heuristics. */
export function assignedName(node: ts.Node): string | undefined {
  let cur: ts.Node | undefined = node.parent;
  for (let depth = 0; cur && depth < 6; depth++, cur = cur.parent) {
    if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) return cur.name.text;
    if (ts.isPropertyAssignment(cur)) return propName(cur.name);
    if (ts.isPropertyDeclaration(cur)) return propName(cur.name);
    if (ts.isBinaryExpression(cur) && cur.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const chain = memberChain(cur.left);
      return chain?.[chain.length - 1];
    }
    if (ts.isReturnStatement(cur)) {
      const fn = enclosingFunction(cur);
      if (fn && fn.name && ts.isIdentifier(fn.name)) return fn.name.text;
      return undefined;
    }
    if (ts.isBlock(cur) || ts.isSourceFile(cur)) return undefined;
  }
  return undefined;
}

export function enclosingFunction(node: ts.Node): ts.FunctionLikeDeclaration | undefined {
  let cur = node.parent;
  while (cur) {
    if (isFunctionLike(cur)) return cur;
    cur = cur.parent;
  }
  return undefined;
}

export function fileHasDirective(sf: ts.SourceFile, directive: string): boolean {
  for (const st of sf.statements) {
    if (ts.isExpressionStatement(st) && ts.isStringLiteral(st.expression)) {
      if (st.expression.text === directive) return true;
      continue;
    }
    break;
  }
  return false;
}
