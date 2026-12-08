/**
 * Taint analysis engine for JavaScript and TypeScript.
 *
 * Model
 * -----
 * - Sources: framework-aware request objects (Express/Koa/Fastify/Hono/Next.js/NestJS),
 *   browser URL state, postMessage/WebSocket data, CLI arguments, server actions.
 * - Propagation: assignments, destructuring, string operations, templates,
 *   concatenation, known propagating functions and methods, closures, array
 *   callbacks, and project functions (via summaries).
 * - Sanitizers: per sink kind (e.g. `escapeHtml` only sanitizes XSS sinks).
 * - Validation: schema validation and allowlist guards (`if (!ALLOWED.includes(x)) return`).
 * - Sinks: see specs.ts.
 *
 * Inter-procedural analysis uses function summaries: for each (function,
 * parameter, shape) the engine records which sinks the parameter reaches and
 * whether it flows to the return value. Summaries resolve calls through the
 * TypeScript checker, so they work across modules and through class methods.
 *
 * The analysis is a may-analysis with weak updates inside branches and loops.
 * Unknown external functions do NOT propagate taint (favoring precision); this
 * is a documented false-negative source.
 */
import ts from 'typescript';
import type { Confidence, RuleMeta, TraceStep } from '../../../core/types.js';
import {
  collectImports,
  isFunctionLike,
  location,
  memberChain,
  objectProp,
  propName,
  resolveCallee,
  skipOuter,
  snippet,
  fileHasDirective,
  stringValue,
  type ImportMap,
  type ResolvedCallee,
} from '../ast.js';
import { PATTERN_RULES, TAINT_RULES } from '../rules-meta.js';
import {
  ASSIGNMENT_SINKS,
  BROWSER_SOURCES,
  CALLBACK_ELEMENT_METHODS,
  HTTP_METHODS,
  IDOR_METHODS,
  MASS_ASSIGNMENT_METHODS,
  MESSAGE_TAINTED_PROPS,
  NEXT_ROUTE_EXPORTS,
  PROPAGATING_METHODS,
  REQUEST_NESTED_PROPS,
  REQUEST_TAINTED_METHODS,
  REQUEST_TAINTED_PROPS,
  SANITIZERS,
  SINKS,
  VALIDATION_SANITIZES,
  VALIDATOR_FN,
  formatModel,
  isCopyMergeCall,
  isPropagatorCall,
  type FormatModel,
  isValidationCall,
  type SinkKind,
  type SanitizerSpec,
  type SinkSpec,
  type SourceKind,
} from './specs.js';

export type TaintOrigin =
  { type: 'source'; label: string; kind: SourceKind } | { type: 'param'; index: number; label: string };

export type Shape = 'request' | 'message';

export interface Taint {
  origin: TaintOrigin;
  steps: TraceStep[];
  sanitized: ReadonlySet<SinkKind>;
  validated?: string;
  /** The whole request body/query object (relevant for mass assignment and NoSQL operator injection). */
  whole?: boolean;
  /** Object-shaped sources: only certain properties are tainted (e.g. `req.query`, not `req.user`). */
  shape?: Shape;
  /**
   * The value was read with an attacker-chosen property name (`obj[input]`), so it may be
   * `Object.prototype` (key `__proto__`). Writing through it is prototype pollution.
   */
  protoRef?: boolean;
  /**
   * Per-property taint of an object literal with statically known keys. A key
   * missing from the map falls back to the whole-object taint (conservative).
   */
  fields?: ReadonlyMap<string, Taint | undefined>;
}

export interface SinkHit {
  rule: RuleMeta;
  kind: SinkKind;
  node: ts.Node;
  file: string;
  sf: ts.SourceFile;
  taint: Taint;
  sinkLabel: string;
  interprocedural: boolean;
  /** Entry handler containing the flow (used by the IDOR heuristic). */
  handler?: ts.FunctionLikeDeclaration;
  note?: string;
  /** Overrides the rule's default confidence for this hit. */
  confidence?: Confidence;
}

interface FileCtx {
  sf: ts.SourceFile;
  file: string;
  imports: ImportMap;
}

interface RunCtx {
  mode: 'direct' | 'summary';
  hits: SinkHit[];
  returns: Taint[];
  conditional: number;
  fctx: FileCtx;
  handler?: ts.FunctionLikeDeclaration;
  /** Function being summarized (summary mode), and the callback flows found in it. */
  summaryFn?: ts.FunctionLikeDeclaration;
  callbacks?: CallbackFlow[];
  fieldWrites?: FieldFlow[];
}

interface Summary {
  hits: SinkHit[];
  returns?: Taint;
  /** The function calls its own parameter `param` with the tainted value as argument `arg`. */
  callbacks?: CallbackFlow[];
  /** The tainted parameter is stored in a field of the enclosing class (`this.v = v`). */
  fieldWrites?: FieldFlow[];
}

interface FieldFlow {
  cls: ts.ClassLikeDeclaration;
  field: string;
  taint: Taint;
}

interface CallbackFlow {
  param: number;
  arg: number;
  taint: Taint;
}

export class AnalysisTimeoutError extends Error {
  override readonly name = 'AnalysisTimeoutError';
}

const EMPTY_SUMMARY: Summary = { hits: [] };
const NO_KINDS: ReadonlySet<SinkKind> = new Set();
const MAX_STEPS = 12;
const MAX_SUMMARY_DEPTH = 8;

class Env {
  private readonly vars = new Map<ts.Symbol, Taint | null>();
  constructor(readonly parent?: Env) {}

  get(sym: ts.Symbol): Taint | undefined {
    if (this.vars.has(sym)) return this.vars.get(sym) ?? undefined;
    return this.parent?.get(sym);
  }

  private owner(sym: ts.Symbol): Env | undefined {
    if (this.vars.has(sym)) return this;
    return this.parent?.owner(sym);
  }

  set(sym: ts.Symbol, t: Taint | undefined, strong: boolean): void {
    const owner = this.owner(sym) ?? this;
    const value = strong ? t : union(owner.vars.get(sym) ?? undefined, t);
    owner.vars.set(sym, value ?? null);
  }

  /** Shadow a variable in this scope only (used for guard narrowing). */
  shadow(sym: ts.Symbol, t: Taint | undefined): void {
    this.vars.set(sym, t ?? null);
  }
}

export function union(a: Taint | undefined, b: Taint | undefined): Taint | undefined {
  if (!a) return b;
  if (!b) return a;
  // Prefer a real source over a parameter marker, then the shorter (more direct) trace.
  const primary = a.origin.type === 'param' && b.origin.type === 'source' ? b : a;
  const other = primary === a ? b : a;
  const sanitized = new Set([...primary.sanitized].filter((k) => other.sanitized.has(k)));
  const merged: Taint = { ...primary, sanitized };
  if (!(primary.validated && other.validated)) delete merged.validated;
  if (primary.shape !== other.shape) delete merged.shape;
  merged.whole = !!(primary.whole && other.whole);
  if (primary.protoRef || other.protoRef) merged.protoRef = true;
  else delete merged.protoRef;
  // Field maps survive a join only when both sides have one (e.g. an object updated in a branch).
  if (primary.fields && other.fields) {
    const fields = new Map<string, Taint | undefined>();
    for (const k of new Set([...primary.fields.keys(), ...other.fields.keys()]))
      fields.set(k, union(primary.fields.get(k), other.fields.get(k)));
    merged.fields = fields;
  } else delete merged.fields;
  return merged;
}

/** A value derived from `t` that is no longer the same object (string, array, copy). */
function derived(t: Taint): Taint {
  const out: Taint = { ...t, whole: false, shape: undefined };
  delete out.fields;
  return out;
}

/** Whole-object taint of an object literal with known per-property taints. */
function objectTaint(fields: ReadonlyMap<string, Taint | undefined>): Taint | undefined {
  let base: Taint | undefined;
  for (const v of fields.values()) base = union(base, v && derived(v));
  return base && { ...base, whole: false, shape: undefined, fields };
}

function trimSteps(steps: TraceStep[]): TraceStep[] {
  if (steps.length <= MAX_STEPS) return steps;
  return [...steps.slice(0, 3), ...steps.slice(steps.length - (MAX_STEPS - 3))];
}

export interface TaintEngineOptions {
  program: ts.Program;
  /** Project-relative path for a source file, or undefined if outside the scan scope. */
  relPath: (sf: ts.SourceFile) => string | undefined;
  frameworks: ReadonlySet<string>;
  /** Sinks and sanitizers of user-defined rules (`rules.custom`). */
  customSinks?: readonly SinkSpec[];
  customSanitizers?: readonly SanitizerSpec[];
  /** Declared dependency ranges (root manifest), for version-dependent sinks. */
  dependencies?: Readonly<Record<string, string>>;
  /** Heap facts discovered by a previous pass (see {@link HeapFacts}). */
  heap?: HeapFacts;
}

/**
 * Flow-insensitive facts about untrusted data stored in the heap, discovered
 * while analyzing the whole program and applied in a following pass.
 */
export interface HeapFacts {
  /** Request properties set from untrusted data (`req.cmd = req.query.c`); tainted on every request object. */
  requestAttributes: ReadonlyMap<string, Taint>;
  /** Class fields assigned untrusted data (`this.v = input`); `this.v` is tainted in every method of the class. */
  classFields: ReadonlyMap<ts.ClassLikeDeclaration, ReadonlyMap<string, Taint>>;
}

export function heapFactCount(h: HeapFacts): number {
  let n = h.requestAttributes.size;
  for (const f of h.classFields.values()) n += f.size;
  return n;
}

export class TaintEngine {
  private readonly checker: ts.TypeChecker;
  private readonly fileCtxs = new Map<ts.SourceFile, FileCtx>();
  private readonly summaries = new Map<string, Summary>();
  private readonly inProgress = new Set<string>();
  private readonly nodeIds = new WeakMap<ts.Node, number>();
  private readonly recursiveMerge = new Map<ts.ParameterDeclaration, boolean>();
  private readonly discoveredAttributes = new Map<string, Taint>();
  private readonly sinks: readonly SinkSpec[];
  private readonly sanitizers: readonly SanitizerSpec[];
  /** Every sink kind in play, including custom rules' kinds ("sanitized for everything"). */
  private readonly allKinds: readonly SinkKind[];
  private readonly discoveredFields = new Map<ts.ClassLikeDeclaration, Map<string, Taint>>();
  private nextNodeId = 1;
  private summaryDepth = 0;
  private deadline = Infinity;
  private ops = 0;

  constructor(private readonly opts: TaintEngineOptions) {
    this.sinks = [...SINKS, ...(opts.customSinks ?? [])];
    this.sanitizers = [...SANITIZERS, ...(opts.customSanitizers ?? [])];
    this.allKinds = [...ALL_KINDS, ...(opts.customSinks ?? []).map((s) => s.kind)];
    this.checker = opts.program.getTypeChecker();
  }

  /** Analyzes every function and top-level statement of one file and returns source→sink hits. */
  /** Heap facts known to this engine plus those it discovered while analyzing. */
  heapFacts(): HeapFacts {
    const classFields = new Map<ts.ClassLikeDeclaration, Map<string, Taint>>();
    for (const src of [this.opts.heap?.classFields ?? new Map(), this.discoveredFields])
      for (const [cls, fields] of src)
        classFields.set(cls, new Map([...(classFields.get(cls) ?? []), ...fields]));
    return {
      requestAttributes: new Map([
        ...(this.opts.heap?.requestAttributes ?? []),
        ...this.discoveredAttributes,
      ]),
      classFields,
    };
  }

  analyzeFile(sf: ts.SourceFile, timeoutMs: number): SinkHit[] {
    const fctx = this.fileCtx(sf);
    if (!fctx) return [];
    this.deadline = Date.now() + timeoutMs;
    this.ops = 0;
    const ctx: RunCtx = { mode: 'direct', hits: [], returns: [], conditional: 0, fctx };
    try {
      this.execStatements(sf.statements, new Env(), ctx);
    } finally {
      this.deadline = Infinity;
    }
    return ctx.hits;
  }

  // ---------------------------------------------------------------------------
  // Infrastructure
  // ---------------------------------------------------------------------------

  private fileCtx(sf: ts.SourceFile): FileCtx | undefined {
    let c = this.fileCtxs.get(sf);
    if (!c) {
      const file = this.opts.relPath(sf);
      if (!file) return undefined;
      c = { sf, file, imports: collectImports(sf) };
      this.fileCtxs.set(sf, c);
    }
    return c;
  }

  private tick(): void {
    if ((++this.ops & 255) === 0 && Date.now() > this.deadline) {
      throw new AnalysisTimeoutError('analysis time budget exceeded');
    }
  }

  private nodeId(n: ts.Node): number {
    let id = this.nodeIds.get(n);
    if (!id) {
      id = this.nextNodeId++;
      this.nodeIds.set(n, id);
    }
    return id;
  }

  private symbolOf(node: ts.Node): ts.Symbol | undefined {
    try {
      if (ts.isShorthandPropertyAssignment(node)) return this.checker.getShorthandAssignmentValueSymbol(node);
      return this.checker.getSymbolAtLocation(node);
    } catch {
      return undefined;
    }
  }

  private step(node: ts.Node, fctx: FileCtx, kind: TraceStep['kind'], description: string): TraceStep {
    return { ...location(node, fctx.sf, fctx.file), kind, description, snippet: snippet(node, fctx.sf, 120) };
  }

  private withStep(t: Taint, s: TraceStep): Taint {
    return { ...t, steps: trimSteps([...t.steps, s]) };
  }

  private sourceTaint(
    node: ts.Node,
    fctx: FileCtx,
    label: string,
    kind: SourceKind,
    extra: Partial<Taint> = {},
  ): Taint {
    return {
      origin: { type: 'source', label, kind },
      steps: [this.step(node, fctx, 'source', `untrusted input: ${label}`)],
      sanitized: NO_KINDS,
      ...extra,
    };
  }

  // ---------------------------------------------------------------------------
  // Statements
  // ---------------------------------------------------------------------------

  private execStatements(statements: readonly ts.Statement[], env: Env, ctx: RunCtx): void {
    for (const st of statements) this.execStatement(st, env, ctx);
  }

  private execStatement(st: ts.Statement, env: Env, ctx: RunCtx): void {
    this.tick();
    if (ts.isVariableStatement(st)) {
      for (const decl of st.declarationList.declarations) {
        const t = decl.initializer ? this.evalExpr(decl.initializer, env, ctx) : undefined;
        this.bindName(decl.name, t, env, ctx, true);
      }
    } else if (ts.isExpressionStatement(st)) {
      this.evalExpr(st.expression, env, ctx);
    } else if (ts.isReturnStatement(st)) {
      if (st.expression) {
        const t = this.evalExpr(st.expression, env, ctx);
        if (t)
          ctx.returns.push(this.withStep(t, this.step(st, ctx.fctx, 'return', 'returned from function')));
      }
    } else if (ts.isIfStatement(st)) {
      this.execIf(st, env, ctx);
    } else if (ts.isBlock(st)) {
      this.execStatements(st.statements, env, ctx);
    } else if (ts.isForOfStatement(st) || ts.isForInStatement(st)) {
      const t = this.evalExpr(st.expression, env, ctx);
      ctx.conditional++;
      if (ts.isVariableDeclarationList(st.initializer)) {
        for (const d of st.initializer.declarations)
          this.bindName(d.name, t && { ...t, shape: undefined, whole: false }, env, ctx, false);
      } else {
        this.assignTo(st.initializer, t, env, ctx);
      }
      this.execStatement(st.statement, env, ctx);
      this.execStatement(st.statement, env, ctx);
      ctx.conditional--;
    } else if (ts.isForStatement(st)) {
      if (st.initializer) {
        if (ts.isVariableDeclarationList(st.initializer)) {
          for (const d of st.initializer.declarations) {
            this.bindName(
              d.name,
              d.initializer ? this.evalExpr(d.initializer, env, ctx) : undefined,
              env,
              ctx,
              true,
            );
          }
        } else this.evalExpr(st.initializer, env, ctx);
      }
      ctx.conditional++;
      if (st.condition) this.evalExpr(st.condition, env, ctx);
      this.execStatement(st.statement, env, ctx);
      if (st.incrementor) this.evalExpr(st.incrementor, env, ctx);
      this.execStatement(st.statement, env, ctx);
      ctx.conditional--;
    } else if (ts.isWhileStatement(st) || ts.isDoStatement(st)) {
      ctx.conditional++;
      this.evalExpr(st.expression, env, ctx);
      this.execStatement(st.statement, env, ctx);
      this.execStatement(st.statement, env, ctx);
      ctx.conditional--;
    } else if (ts.isTryStatement(st)) {
      ctx.conditional++;
      this.execStatements(st.tryBlock.statements, env, ctx);
      if (st.catchClause) this.execStatements(st.catchClause.block.statements, env, ctx);
      ctx.conditional--;
      if (st.finallyBlock) this.execStatements(st.finallyBlock.statements, env, ctx);
    } else if (ts.isSwitchStatement(st)) {
      this.evalExpr(st.expression, env, ctx);
      ctx.conditional++;
      for (const clause of st.caseBlock.clauses) {
        if (ts.isCaseClause(clause)) this.evalExpr(clause.expression, env, ctx);
        this.execStatements(clause.statements, env, ctx);
      }
      ctx.conditional--;
    } else if (ts.isFunctionDeclaration(st)) {
      this.analyzeFunction(st, env, ctx);
    } else if (ts.isClassDeclaration(st)) {
      this.analyzeClass(st, env, ctx);
    } else if (ts.isExportAssignment(st)) {
      this.evalExpr(st.expression, env, ctx);
    } else if (ts.isThrowStatement(st)) {
      if (st.expression) this.evalExpr(st.expression, env, ctx);
    } else if (ts.isLabeledStatement(st)) {
      this.execStatement(st.statement, env, ctx);
    } else if (ts.isModuleDeclaration(st) && st.body && ts.isModuleBlock(st.body)) {
      this.execStatements(st.body.statements, env, ctx);
    }
  }

  private execIf(st: ts.IfStatement, env: Env, ctx: RunCtx): void {
    this.evalExpr(st.expression, env, ctx);
    const guard = this.analyzeGuard(st.expression, env, true);
    ctx.conditional++;
    if (guard && blockTerminates(st.thenStatement)) {
      this.execStatement(st.thenStatement, env, ctx);
      if (st.elseStatement) this.execStatement(st.elseStatement, env, ctx);
      ctx.conditional--;
      // After `if (!valid(x)) return;` x is validated for the rest of the block.
      this.applyGuard(guard, env, st, ctx);
      return;
    }
    if (guard) {
      const thenEnv = new Env(env);
      if (guard.positive) this.applyGuard(guard, thenEnv, st, ctx);
      this.execStatement(st.thenStatement, thenEnv, ctx);
      if (st.elseStatement) {
        const elseEnv = new Env(env);
        if (!guard.positive) this.applyGuard(guard, elseEnv, st, ctx);
        this.execStatement(st.elseStatement, elseEnv, ctx);
      }
    } else {
      this.execStatement(st.thenStatement, env, ctx);
      if (st.elseStatement) this.execStatement(st.elseStatement, env, ctx);
    }
    ctx.conditional--;
  }

  private applyGuard(guard: Guard, env: Env, node: ts.Node, ctx: RunCtx): void {
    for (const sym of guard.symbols) {
      const t = env.get(sym);
      if (!t) continue;
      const sanitized = new Set(t.sanitized);
      for (const k of guard.kinds) sanitized.add(k);
      env.shadow(sym, {
        ...t,
        sanitized,
        steps: trimSteps([
          ...t.steps,
          this.step(node, ctx.fctx, 'validation', `validated by guard (${guard.description})`),
        ]),
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Guards (allowlist / validation checks)
  // ---------------------------------------------------------------------------

  private analyzeGuard(expr: ts.Expression, env: Env, positive: boolean): Guard | undefined {
    const e = skipOuter(expr);
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      return this.analyzeGuard(e.operand, env, !positive);
    }
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
        const l = this.analyzeGuard(e.left, env, positive);
        const r = this.analyzeGuard(e.right, env, positive);
        if (!l) return r;
        if (!r) return l;
        return {
          symbols: [...l.symbols, ...r.symbols],
          kinds: l.kinds.filter((k) => r.kinds.includes(k)).length
            ? l.kinds.filter((k) => r.kinds.includes(k))
            : [...new Set([...l.kinds, ...r.kinds])],
          positive: l.positive,
          description: `${l.description}, ${r.description}`,
        };
      }
      const eq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      const neq =
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
      if (eq || neq) {
        // typeof x === 'string' → x cannot be an object (prevents operator injection)
        for (const [a, b] of [
          [e.left, e.right],
          [e.right, e.left],
        ] as const) {
          const sa = skipOuter(a);
          if (ts.isTypeOfExpression(sa) && stringValue(b)) {
            const syms = this.taintedSymbols(sa.expression, env);
            if (syms.length) {
              return {
                symbols: syms,
                kinds: ['nosql', 'mass-assignment'],
                positive: eq ? positive : !positive,
                description: `typeof check`,
              };
            }
          }
        }
        const lit =
          stringValue(e.right) !== undefined
            ? e.left
            : stringValue(e.left) !== undefined
              ? e.right
              : undefined;
        if (lit) {
          const syms = this.taintedSymbols(lit, env, true);
          const constant = stringValue(e.right) ?? stringValue(e.left);
          // `if (key === '__proto__') continue;` protects the branch where the key is NOT the constant.
          if (syms.length && constant !== undefined && PROTO_KEYS.has(constant))
            return {
              symbols: syms,
              kinds: ['prototype-pollution'],
              positive: eq ? !positive : positive,
              description: `${constant} key check`,
            };
          if (syms.length)
            return {
              symbols: syms,
              kinds: [...this.allKinds],
              positive: eq ? positive : !positive,
              description: 'comparison with a constant',
            };
        }
      }
      return undefined;
    }
    if (ts.isPropertyAccessExpression(e) && ['success', 'ok', 'valid', 'isValid'].includes(e.name.text)) {
      return this.analyzeGuard(e.expression, env, positive);
    }
    if (ts.isCallExpression(e)) {
      const callee = skipOuter(e.expression);
      const name = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isIdentifier(callee)
          ? callee.text
          : undefined;
      if (!name) return undefined;
      // x.startsWith('/') / x.includes('..') — the tainted value is the receiver: only path/URL shape checks.
      if (ts.isPropertyAccessExpression(callee)) {
        const recvSyms = this.taintedSymbols(callee.expression, env, true);
        if (
          recvSyms.length &&
          ['startsWith', 'endsWith', 'includes', 'indexOf', 'match', 'test'].includes(name)
        ) {
          const arg = e.arguments[0];
          const argText = arg ? stringValue(arg) : undefined;
          const negativeCheck =
            (name === 'includes' || name === 'indexOf') &&
            argText !== undefined &&
            /\.\.|\/\/|\\/.test(argText);
          return {
            symbols: recvSyms,
            kinds: ['path', 'redirect', 'ssrf'],
            positive: negativeCheck ? !positive : positive,
            description: `${name}() check`,
          };
        }
      }
      // BLOCKED.includes(key) / BLOCKED.has(key) with a blocklist containing '__proto__'.
      if ((name === 'includes' || name === 'has') && ts.isPropertyAccessExpression(callee)) {
        const syms = e.arguments[0] ? this.taintedSymbols(e.arguments[0], env, true) : [];
        if (syms.length && this.listHasProtoKey(callee.expression))
          return {
            symbols: syms,
            kinds: ['prototype-pollution'],
            positive: !positive,
            description: `${name}() blocklist check`,
          };
      }
      if (VALIDATOR_FN.test(name) || name === 'has') {
        const syms = e.arguments.flatMap((a) => this.taintedSymbols(a, env, false));
        if (syms.length)
          return { symbols: syms, kinds: [...this.allKinds], positive, description: `${name}()` };
      }
    }
    return undefined;
  }

  /** An array/Set literal (inline or a const) that lists `__proto__`. */
  private listHasProtoKey(expr: ts.Expression): boolean {
    let e = skipOuter(expr);
    if (ts.isIdentifier(e)) {
      const decl = this.symbolOf(e)?.valueDeclaration;
      if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer) return false;
      e = skipOuter(decl.initializer);
    }
    if (ts.isNewExpression(e) && e.arguments?.[0]) e = skipOuter(e.arguments[0]);
    return ts.isArrayLiteralExpression(e) && e.elements.some((el) => stringValue(el) === '__proto__');
  }

  /** Tainted identifiers referenced in `expr`. When `direct`, only a bare identifier counts. */
  private taintedSymbols(expr: ts.Expression, env: Env, direct = false): ts.Symbol[] {
    const out: ts.Symbol[] = [];
    const visit = (n: ts.Node) => {
      if (ts.isIdentifier(n)) {
        const sym = this.symbolOf(n);
        if (sym && env.get(sym)) out.push(sym);
        return;
      }
      if (!direct) ts.forEachChild(n, visit);
    };
    const e = skipOuter(expr);
    if (direct && !ts.isIdentifier(e)) return out;
    visit(e);
    return out;
  }

  // ---------------------------------------------------------------------------
  // Bindings
  // ---------------------------------------------------------------------------

  private bindName(
    name: ts.BindingName,
    t: Taint | undefined,
    env: Env,
    ctx: RunCtx,
    isDeclaration: boolean,
  ): void {
    if (ts.isIdentifier(name)) {
      const sym = this.symbolOf(name);
      if (!sym) return;
      const value =
        t && !t.shape
          ? this.withStep(t, this.step(name, ctx.fctx, 'propagation', `assigned to \`${name.text}\``))
          : t;
      env.set(sym, value, isDeclaration || ctx.conditional === 0);
      return;
    }
    if (ts.isObjectBindingPattern(name)) {
      for (const el of name.elements) {
        let elT: Taint | undefined;
        if (el.dotDotDotToken) elT = t;
        else {
          const prop = el.propertyName
            ? propName(el.propertyName)
            : ts.isIdentifier(el.name)
              ? el.name.text
              : undefined;
          elT = t && prop ? this.memberTaint(t, prop, el, ctx.fctx) : undefined;
        }
        if (el.initializer) elT = union(elT, this.evalExpr(el.initializer, env, ctx));
        this.bindName(el.name, elT, env, ctx, isDeclaration);
      }
      return;
    }
    for (const el of name.elements) {
      if (ts.isOmittedExpression(el)) continue;
      const elT = t && !t.shape ? { ...t, whole: false } : undefined;
      this.bindName(el.name, elT, env, ctx, isDeclaration);
    }
  }

  private assignTo(target: ts.Expression, t: Taint | undefined, env: Env, ctx: RunCtx): void {
    const e = skipOuter(target);
    if (ts.isIdentifier(e)) {
      const sym = this.symbolOf(e);
      if (sym)
        env.set(
          sym,
          t
            ? this.withStep(t, this.step(e, ctx.fctx, 'propagation', `assigned to \`${e.text}\``))
            : undefined,
          ctx.conditional === 0,
        );
      return;
    }
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const chain = memberChain(e);
      if (chain?.[0] === 'this' && chain.length === 2 && t && !t.shape) {
        this.recordFieldWrite(e, chain[1]!, t, ctx);
        return;
      }
      const root = chain && chain[0] !== 'this' ? rootIdentifier(e) : undefined;
      const sym = root && this.symbolOf(root);
      if (!sym) return;
      const current = env.get(sym);
      const prop = ts.isPropertyAccessExpression(e) ? e.name.text : stringValue(e.argumentExpression);
      // req.x = untrusted (in middleware or a handler): later reads of req.x anywhere are untrusted.
      if (current?.shape === 'request' && chain!.length === 2 && prop !== undefined) {
        if (t && !t.shape && !REQUEST_TAINTED_PROPS.has(prop) && !this.discoveredAttributes.has(prop))
          this.discoveredAttributes.set(
            prop,
            this.withStep(
              derived(t),
              this.step(e, ctx.fctx, 'propagation', `stored on the request as \`${chain!.join('.')}\``),
            ),
          );
        return;
      }
      // obj.x = v on an object with known fields: update that field precisely.
      if (current?.fields && chain!.length === 2 && prop !== undefined) {
        const fields = new Map(current.fields);
        fields.set(prop, ctx.conditional === 0 ? t : union(current.fields.get(prop), t));
        env.set(sym, objectTaint(fields), true);
        return;
      }
      // Otherwise obj.x = tainted → obj is (weakly) tainted as a whole.
      if (t) env.set(sym, derived(t), false);
      return;
    }
    if (ts.isObjectLiteralExpression(e) || ts.isArrayLiteralExpression(e)) {
      // Destructuring assignment: ({ a } = obj)
      for (const el of ts.isArrayLiteralExpression(e) ? e.elements : e.properties) {
        if (ts.isShorthandPropertyAssignment(el)) {
          const sym = this.symbolOf(el.name);
          if (sym) env.set(sym, t && this.memberTaint(t, el.name.text, el, ctx.fctx), false);
        } else if (ts.isPropertyAssignment(el)) {
          const p = propName(el.name);
          this.assignTo(el.initializer, t && p ? this.memberTaint(t, p, el, ctx.fctx) : undefined, env, ctx);
        } else if (ts.isExpression(el)) {
          this.assignTo(el, t && !t.shape ? t : undefined, env, ctx);
        }
      }
    }
  }

  /** Taint of `obj.prop` given taint of `obj`. */
  private memberTaint(t: Taint, prop: string, node: ts.Node, fctx: FileCtx): Taint | undefined {
    if (t.fields?.has(prop)) return t.fields.get(prop);
    if (!t.shape) return derived(t);
    const tainted = t.shape === 'request' ? REQUEST_TAINTED_PROPS.has(prop) : MESSAGE_TAINTED_PROPS.has(prop);
    const nested = t.shape === 'request' && REQUEST_NESTED_PROPS.has(prop);
    if (!tainted && !nested) {
      const attr = t.shape === 'request' ? this.opts.heap?.requestAttributes.get(prop) : undefined;
      return (
        attr &&
        this.withStep(attr, this.step(node, fctx, 'propagation', `read from the request as \`${prop}\``))
      );
    }
    const label = `${t.origin.label}.${prop}`;
    const origin: TaintOrigin = t.origin.type === 'source' ? { ...t.origin, label } : { ...t.origin, label };
    if (nested) return { ...t, origin };
    return {
      origin,
      steps: trimSteps([...t.steps, this.step(node, fctx, 'source', `untrusted input: ${label}`)]),
      sanitized: t.sanitized,
      whole: true,
    };
  }

  // ---------------------------------------------------------------------------
  // Functions & classes
  // ---------------------------------------------------------------------------

  private analyzeClass(cls: ts.ClassLikeDeclaration, env: Env, ctx: RunCtx): void {
    for (const m of cls.members) {
      if (isFunctionLike(m)) this.analyzeFunction(m, env, ctx);
      else if (ts.isPropertyDeclaration(m) && m.initializer) this.evalExpr(m.initializer, env, ctx);
    }
  }

  private analyzeFunction(
    fn: ts.FunctionLikeDeclaration,
    env: Env,
    ctx: RunCtx,
    seeds?: Map<number, Taint>,
  ): Taint | undefined {
    if (!fn.body) return undefined;
    const child = new Env(env);
    const entry = seeds ?? (ctx.mode === 'direct' ? this.entrySeeds(fn, ctx.fctx) : new Map<number, Taint>());
    fn.parameters.forEach((p, i) => this.bindName(p.name, entry.get(i), child, ctx, true));
    const isHandler = [...entry.values()].some((t) => t.origin.type === 'source' && t.origin.kind === 'http');
    const inner: RunCtx = { ...ctx, returns: [], conditional: 0, handler: isHandler ? fn : ctx.handler };
    if (ts.isBlock(fn.body)) this.execStatements(fn.body.statements, child, inner);
    else {
      const t = this.evalExpr(fn.body, child, inner);
      if (t) inner.returns.push(t);
    }
    return inner.returns.reduce<Taint | undefined>((acc, t) => union(acc, t), undefined);
  }

  /** Framework-aware detection of entry points and their untrusted parameters. */
  private entrySeeds(fn: ts.FunctionLikeDeclaration, fctx: FileCtx): Map<number, Taint> {
    const seeds = new Map<number, Taint>();
    const params = fn.parameters;
    if (params.length === 0) return seeds;
    const req = (i: number, label: string, kind: SourceKind = 'http') => {
      const p = params[i];
      if (p)
        seeds.set(i, {
          origin: { type: 'source', label, kind },
          steps: [],
          sanitized: NO_KINDS,
          shape: 'request',
        });
    };
    const value = (i: number, label: string, kind: SourceKind, whole = false) => {
      const p = params[i];
      if (p) seeds.set(i, { ...this.sourceTaint(p, fctx, label, kind), whole });
    };
    const paramName = (i: number) => {
      const p = params[i];
      return p && ts.isIdentifier(p.name) ? p.name.text : '';
    };

    // NestJS parameter decorators.
    params.forEach((p, i) => {
      for (const d of ts.canHaveDecorators(p) ? (ts.getDecorators(p) ?? []) : []) {
        const call = ts.isCallExpression(d.expression) ? d.expression : undefined;
        const name = call && ts.isIdentifier(call.expression) ? call.expression.text : undefined;
        if (!name) continue;
        if (name === 'Req' || name === 'Request') req(i, paramName(i) || 'request');
        else if (
          ['Body', 'Query', 'Param', 'Headers', 'UploadedFile', 'UploadedFiles', 'Ip', 'HostParam'].includes(
            name,
          )
        ) {
          const arg = call ? stringValue(call.arguments[0]) : undefined;
          value(i, `@${name}(${arg ? `'${arg}'` : ''})`, 'http', name === 'Body' && !arg);
        }
      }
    });
    if (seeds.size) return seeds;

    // Typed request parameters.
    params.forEach((p, i) => {
      const typeText = p.type?.getText(fctx.sf) ?? '';
      if (
        /^(express\.)?Request\b|\b(NextRequest|NextApiRequest|FastifyRequest|IncomingMessage|ExpressRequest|HonoRequest)\b/.test(
          typeText,
        )
      ) {
        req(i, paramName(i) || 'request');
      }
    });
    if (seeds.size) return seeds;

    const fnName = functionName(fn);
    const exported = isExported(fn);

    // Next.js App Router route handlers: export async function GET(request, { params })
    if (
      /(^|\/)route\.[cm]?[jt]sx?$/.test(fctx.file) &&
      fnName &&
      NEXT_ROUTE_EXPORTS.has(fnName) &&
      exported
    ) {
      req(0, paramName(0) || 'request');
      if (params[1]) req(1, 'context');
      return seeds;
    }
    // Next.js pages: export default function Page({ searchParams, params })
    if (/(^|\/)app\/(.*\/)?page\.[cm]?[jt]sx?$/.test(fctx.file) && isDefaultExport(fn)) {
      req(0, 'props');
      return seeds;
    }
    // Next.js server actions: arguments come straight from the client.
    if (exported && (fileHasDirective(fctx.sf, 'use server') || functionHasDirective(fn, 'use server'))) {
      params.forEach((p, i) =>
        value(i, `server action argument \`${p.name.getText(fctx.sf)}\``, 'server-action', true),
      );
      return seeds;
    }

    // Handlers passed to app.get('/path', ...), router.post(...), fastify.get(...), app.use(...)
    const reg = this.routeRegistration(fn);
    if (reg) {
      if (reg === 'error-middleware') req(1, paramName(1) || 'req');
      else req(0, paramName(0) || 'req');
      return seeds;
    }

    // Conventional (req, res) handler signature — controllers defined apart from their routes.
    if (
      params.length >= 2 &&
      /^(req|request)$/.test(paramName(0)) &&
      /^(res|response|reply|resp)$/.test(paramName(1))
    ) {
      req(0, paramName(0));
      return seeds;
    }
    if (params.length >= 4 && /^(err|error)$/.test(paramName(0)) && /^(req|request)$/.test(paramName(1))) {
      req(1, paramName(1));
      return seeds;
    }

    // postMessage / WebSocket / socket.io handlers.
    const parent = fn.parent;
    if (parent && ts.isCallExpression(parent) && parent.arguments.includes(fn as ts.Expression)) {
      const chain = memberChain(parent.expression) ?? [];
      const method = chain[chain.length - 1];
      const event = stringValue(parent.arguments[0]);
      if (method === 'addEventListener' && event === 'message') {
        seeds.set(0, {
          origin: { type: 'source', label: `${paramName(0) || 'event'}`, kind: 'message' },
          steps: [],
          sanitized: NO_KINDS,
          shape: 'message',
        });
        return seeds;
      }
      if (
        method === 'on' &&
        event &&
        ![
          'connection',
          'connect',
          'close',
          'disconnect',
          'error',
          'open',
          'listening',
          'end',
          'finish',
          'exit',
          'ready',
          'request',
          'upgrade',
          'data',
        ].includes(event) &&
        /ws|socket|client|conn|peer|channel/i.test(chain.slice(0, -1).join('.'))
      ) {
        params.forEach((p, i) =>
          value(i, `${event} message \`${p.name.getText(fctx.sf)}\``, 'message', true),
        );
        return seeds;
      }
    }
    if (parent && ts.isBinaryExpression(parent) && parent.right === fn) {
      const chain = memberChain(parent.left);
      if (chain && chain[chain.length - 1] === 'onmessage') {
        seeds.set(0, {
          origin: { type: 'source', label: paramName(0) || 'event', kind: 'message' },
          steps: [],
          sanitized: NO_KINDS,
          shape: 'message',
        });
      }
    }
    return seeds;
  }

  private routeRegistration(fn: ts.FunctionLikeDeclaration): 'handler' | 'error-middleware' | undefined {
    const call = fn.parent;
    if (!call || !ts.isCallExpression(call) || !call.arguments.includes(fn as ts.Expression))
      return undefined;
    const chain = memberChain(call.expression);
    if (!chain || chain.length < 2) return undefined;
    const method = chain[chain.length - 1]!;
    if (!HTTP_METHODS.has(method)) return undefined;
    const first = call.arguments[0];
    const firstText = first ? stringValue(first) : undefined;
    const pathLike =
      (firstText !== undefined && (firstText.startsWith('/') || firstText === '*')) ||
      (first !== undefined && ts.isRegularExpressionLiteral(first));
    const receiver = chain.slice(0, -1).join('.');
    const routerLike =
      /(^|\.)(app|router|server|api|routes?|fastify|instance|r|v\d|admin|auth)$|\(\)$/i.test(receiver) ||
      chain.includes('route');
    if (!pathLike && !routerLike) return undefined;
    if (method === 'use' && fn.parameters.length === 4) return 'error-middleware';
    return 'handler';
  }

  /** Summary of a project function for one tainted parameter. */
  private summarize(fn: ts.FunctionLikeDeclaration, index: number, shape: Shape | undefined): Summary {
    const key = `${this.nodeId(fn)}:${index}:${shape ?? ''}`;
    const cached = this.summaries.get(key);
    if (cached) return cached;
    if (this.inProgress.has(key) || this.summaryDepth >= MAX_SUMMARY_DEPTH || !fn.body) return EMPTY_SUMMARY;
    const fctx = this.fileCtx(fn.getSourceFile());
    if (!fctx) return EMPTY_SUMMARY;

    this.inProgress.add(key);
    this.summaryDepth++;
    try {
      const seeds = new Map<number, Taint>();
      const param = fn.parameters[index];
      if (param) {
        const label = ts.isIdentifier(param.name) ? param.name.text : `argument ${index + 1}`;
        const t: Taint = {
          origin: { type: 'param', index, label },
          steps: [
            this.step(
              param,
              fctx,
              'propagation',
              `received as parameter \`${label}\` of ${functionName(fn) ?? 'function'}()`,
            ),
          ],
          sanitized: NO_KINDS,
        };
        if (shape) t.shape = shape;
        seeds.set(index, t);
      }
      const ctx: RunCtx = {
        mode: 'summary',
        hits: [],
        returns: [],
        conditional: 0,
        fctx,
        summaryFn: fn,
        callbacks: [],
        fieldWrites: [],
      };
      const ret = this.analyzeFunction(fn, new Env(), ctx, seeds);
      const summary: Summary = { hits: ctx.hits };
      if (ctx.callbacks!.length) summary.callbacks = ctx.callbacks!;
      if (ctx.fieldWrites!.length) summary.fieldWrites = ctx.fieldWrites!;
      if (
        ret &&
        ((index >= 0 && ret.origin.type === 'param' && ret.origin.index === index) ||
          (index < 0 && ret.origin.type === 'source'))
      ) {
        summary.returns = ret;
      }
      this.summaries.set(key, summary);
      return summary;
    } finally {
      this.summaryDepth--;
      this.inProgress.delete(key);
    }
  }

  private resolveFunction(callee: ts.Expression): ts.FunctionLikeDeclaration | undefined {
    let sym = this.symbolOf(ts.isPropertyAccessExpression(callee) ? callee.name : callee);
    if (!sym) return undefined;
    try {
      if (sym.flags & ts.SymbolFlags.Alias) sym = this.checker.getAliasedSymbol(sym);
    } catch {
      return undefined;
    }
    for (const decl of sym.declarations ?? []) {
      const sf = decl.getSourceFile();
      if (sf.isDeclarationFile || !this.fileCtx(sf)) continue;
      if (isFunctionLike(decl) && decl.body) return decl;
      if (
        (ts.isVariableDeclaration(decl) || ts.isPropertyAssignment(decl) || ts.isPropertyDeclaration(decl)) &&
        decl.initializer
      ) {
        const init = skipOuter(decl.initializer);
        if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init.body) return init;
      }
    }
    return undefined;
  }

  // ---------------------------------------------------------------------------
  // Expressions
  // ---------------------------------------------------------------------------

  private evalExpr(expr: ts.Expression, env: Env, ctx: RunCtx): Taint | undefined {
    this.tick();
    if (ts.isIdentifier(expr)) {
      const sym = this.symbolOf(expr);
      return sym ? env.get(sym) : undefined;
    }
    if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr))
      return this.evalMember(expr, env, ctx);
    if (ts.isCallExpression(expr)) return this.evalCall(expr, env, ctx);
    if (ts.isNewExpression(expr)) return this.evalNew(expr, env, ctx);
    if (ts.isTemplateExpression(expr)) {
      let t: Taint | undefined;
      for (const span of expr.templateSpans) t = union(t, this.stringOperand(span.expression, env, ctx));
      return t && this.fixedOrigin(expr, derived(t), ctx);
    }
    if (ts.isTaggedTemplateExpression(expr)) {
      this.evalExpr(expr.tag, env, ctx);
      if (ts.isTemplateExpression(expr.template)) {
        for (const span of expr.template.templateSpans) this.evalExpr(span.expression, env, ctx);
      }
      return undefined; // tagged templates (sql``, html``) are parameterized by the tag
    }
    if (ts.isBinaryExpression(expr)) return this.evalBinary(expr, env, ctx);
    if (ts.isConditionalExpression(expr)) {
      this.evalExpr(expr.condition, env, ctx);
      return union(this.evalExpr(expr.whenTrue, env, ctx), this.evalExpr(expr.whenFalse, env, ctx));
    }
    if (
      ts.isParenthesizedExpression(expr) ||
      ts.isAsExpression(expr) ||
      ts.isNonNullExpression(expr) ||
      ts.isTypeAssertionExpression(expr) ||
      ts.isSatisfiesExpression(expr) ||
      ts.isAwaitExpression(expr) ||
      ts.isSpreadElement(expr)
    ) {
      return this.evalExpr(expr.expression, env, ctx);
    }
    if (ts.isArrayLiteralExpression(expr)) {
      let t: Taint | undefined;
      for (const el of expr.elements) t = union(t, this.evalExpr(el, env, ctx));
      return t && derived(t);
    }
    if (ts.isObjectLiteralExpression(expr)) {
      // Statically keyed literal: track each property separately.
      if (
        expr.properties.every(
          (p) =>
            (ts.isPropertyAssignment(p) && propName(p.name) !== undefined) ||
            ts.isShorthandPropertyAssignment(p) ||
            isFunctionLike(p),
        )
      ) {
        const fields = new Map<string, Taint | undefined>();
        for (const p of expr.properties) {
          if (ts.isPropertyAssignment(p))
            fields.set(propName(p.name)!, this.evalExpr(p.initializer, env, ctx));
          else if (ts.isShorthandPropertyAssignment(p)) {
            const sym = this.symbolOf(p);
            fields.set(p.name.text, sym ? env.get(sym) : undefined);
          } else {
            this.analyzeFunction(p as ts.FunctionLikeDeclaration, env, ctx);
            const n = (p as ts.MethodDeclaration).name;
            const key = n && propName(n);
            if (key !== undefined) fields.set(key, undefined);
          }
        }
        return objectTaint(fields);
      }
      let t: Taint | undefined;
      for (const p of expr.properties) {
        if (ts.isPropertyAssignment(p)) t = union(t, this.evalExpr(p.initializer, env, ctx));
        else if (ts.isShorthandPropertyAssignment(p)) {
          const sym = this.symbolOf(p);
          t = union(t, sym ? env.get(sym) : undefined);
        } else if (ts.isSpreadAssignment(p)) t = union(t, this.evalExpr(p.expression, env, ctx));
        else if (isFunctionLike(p)) this.analyzeFunction(p, env, ctx);
      }
      return t && { ...t, whole: false, shape: undefined };
    }
    if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
      this.analyzeFunction(expr, env, ctx);
      return undefined;
    }
    if (ts.isClassExpression(expr)) {
      this.analyzeClass(expr, env, ctx);
      return undefined;
    }
    if (ts.isJsxElement(expr) || ts.isJsxSelfClosingElement(expr) || ts.isJsxFragment(expr)) {
      this.visitJsx(expr, env, ctx);
      return undefined;
    }
    if (ts.isPrefixUnaryExpression(expr) || ts.isPostfixUnaryExpression(expr)) {
      this.evalExpr(expr.operand, env, ctx);
      return undefined;
    }
    if (ts.isTypeOfExpression(expr) || ts.isVoidExpression(expr) || ts.isDeleteExpression(expr)) {
      this.evalExpr(expr.expression, env, ctx);
      return undefined;
    }
    ts.forEachChild(expr, (c) => {
      if (ts.isExpression(c)) this.evalExpr(c, env, ctx);
    });
    return undefined;
  }

  private evalMember(
    expr: ts.PropertyAccessExpression | ts.ElementAccessExpression,
    env: Env,
    ctx: RunCtx,
  ): Taint | undefined {
    const chain = memberChain(expr);
    if (chain) {
      const text = chain.join('.');
      const browser = BROWSER_SOURCES.find((s) => s.chain.join('.') === text);
      if (browser && !this.isShadowedGlobal(expr, chain[0]!))
        return this.sourceTaint(expr, ctx.fctx, browser.label, 'browser');
      if (text === 'process.argv' || (chain[0] === 'process' && chain[1] === 'argv')) {
        return this.sourceTaint(expr, ctx.fctx, 'process.argv', 'cli');
      }
    }
    if (ts.isPropertyAccessExpression(expr) && expr.expression.kind === ts.SyntaxKind.ThisKeyword) {
      const ft = this.fieldTaint(expr, ctx);
      if (ft) return ft;
    }
    const objT = this.evalExpr(expr.expression, env, ctx);
    let prop: string | undefined;
    let protoT: Taint | undefined;
    if (ts.isPropertyAccessExpression(expr)) prop = expr.name.text;
    else {
      const keyT = this.evalExpr(expr.argumentExpression, env, ctx);
      prop = stringValue(expr.argumentExpression);
      if (prop === undefined) protoT = this.protoRefTaint(expr.argumentExpression, keyT, ctx);
    }
    if (!objT) return protoT;
    if (prop === undefined) return union(objT.shape ? undefined : { ...objT, whole: false }, protoT);
    if (prop === 'length') return undefined;
    return this.memberTaint(objT, prop, expr, ctx.fctx);
  }

  /** A local variable named `location`/`document` shadows the browser global. */
  private isShadowedGlobal(expr: ts.Expression, head: string): boolean {
    let root: ts.Expression = expr;
    while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) root = root.expression;
    if (!ts.isIdentifier(root) || root.text !== head) return false;
    const sym = this.symbolOf(root);
    const decl = sym?.declarations?.[0];
    return (
      !!decl &&
      !decl.getSourceFile().isDeclarationFile &&
      (ts.isVariableDeclaration(decl) || ts.isParameter(decl))
    );
  }

  private evalBinary(expr: ts.BinaryExpression, env: Env, ctx: RunCtx): Taint | undefined {
    const op = expr.operatorToken.kind;
    if (op === ts.SyntaxKind.EqualsToken) {
      const rt = this.evalExpr(expr.right, env, ctx);
      this.checkAssignmentSink(expr, rt, env, ctx);
      this.checkPrototypePollution(expr, rt, env, ctx);
      this.assignTo(expr.left, rt, env, ctx);
      return rt;
    }
    if (op === ts.SyntaxKind.PlusEqualsToken) {
      const t = union(this.evalExpr(expr.left, env, ctx), this.evalExpr(expr.right, env, ctx));
      const merged = t && { ...t, whole: false, shape: undefined };
      this.checkAssignmentSink(expr, merged, env, ctx);
      this.assignTo(expr.left, merged, env, ctx);
      return merged;
    }
    if (op === ts.SyntaxKind.BarBarEqualsToken || op === ts.SyntaxKind.QuestionQuestionEqualsToken) {
      const t = union(this.evalExpr(expr.left, env, ctx), this.evalExpr(expr.right, env, ctx));
      this.assignTo(expr.left, t, env, ctx);
      return t;
    }
    if (op === ts.SyntaxKind.PlusToken) {
      const t = union(this.stringOperand(expr.left, env, ctx), this.stringOperand(expr.right, env, ctx));
      return t && this.fixedOrigin(expr, derived(t), ctx);
    }
    const l = this.evalExpr(expr.left, env, ctx);
    const r = this.evalExpr(expr.right, env, ctx);
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) return union(l, r);
    if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.CommaToken) return r;
    return undefined;
  }

  /**
   * `obj[key]` with an attacker-controlled string key may evaluate to `Object.prototype`.
   * The result is only relevant to prototype pollution: it is sanitized for every other sink.
   */
  private protoRefTaint(key: ts.Expression, keyT: Taint | undefined, ctx: RunCtx): Taint | undefined {
    if (!keyT || keyT.shape || keyT.sanitized.has('prototype-pollution') || this.isNonStringType(key))
      return undefined;
    return {
      origin: keyT.origin,
      steps: trimSteps([
        ...keyT.steps,
        this.step(key, ctx.fctx, 'propagation', 'used as a property name (may select `__proto__`)'),
      ]),
      sanitized: new Set(this.allKinds.filter((k) => k !== 'prototype-pollution')),
      protoRef: true,
    };
  }

  /**
   * Prototype pollution sink: a write `R[K] = V` or `R.p = V` where `R` may be
   * `Object.prototype` — read via an attacker-chosen key, or a parameter of a
   * recursive merge that recurses with `R[key]` — and the key or value is attacker-controlled.
   */
  private checkPrototypePollution(
    expr: ts.BinaryExpression,
    valueT: Taint | undefined,
    env: Env,
    ctx: RunCtx,
  ): void {
    const left = skipOuter(expr.left);
    if (!ts.isElementAccessExpression(left) && !ts.isPropertyAccessExpression(left)) return;
    let keyT: Taint | undefined;
    if (ts.isElementAccessExpression(left)) {
      if (
        stringValue(left.argumentExpression) === undefined &&
        !this.isNonStringType(left.argumentExpression)
      ) {
        const k = this.evalExpr(left.argumentExpression, env, ctx);
        if (k && !k.shape && !k.sanitized.has('prototype-pollution')) keyT = k;
      }
    }
    const value =
      valueT && !valueT.protoRef && !valueT.sanitized.has('prototype-pollution') ? valueT : undefined;
    if (!keyT && !value) return;

    let recvT = this.evalExpr(left.expression, env, ctx);
    if (recvT && (!recvT.protoRef || recvT.sanitized.has('prototype-pollution'))) recvT = undefined;
    let note: string | undefined;
    if (!recvT && keyT && this.isRecursiveMergeTarget(left.expression)) {
      recvT = keyT;
      note =
        'recursive merge: the function recurses into `target[key]`, which is `Object.prototype` for the key `__proto__`';
    }
    if (!recvT) return;
    const t = keyT ?? value ?? recvT;
    const label = 'a property write on an object selected by untrusted input';
    const hit: SinkHit = {
      rule: TAINT_RULES.prototypePollution,
      kind: 'prototype-pollution',
      node: expr,
      file: ctx.fctx.file,
      sf: ctx.fctx.sf,
      taint: this.withSink(t, expr, ctx, label),
      sinkLabel: label,
      interprocedural: false,
      // Both the selected object and the written key under attacker control is the exploitable shape.
      confidence: keyT ? 'high' : 'medium',
    };
    if (note) hit.note = note;
    this.recordHit(hit, ctx);
  }

  /** `target` is parameter i of F, and F calls itself with `target[...]` as argument i. */
  private isRecursiveMergeTarget(recv: ts.Expression): boolean {
    const id = skipOuter(recv);
    if (!ts.isIdentifier(id)) return false;
    const decl = this.symbolOf(id)?.valueDeclaration;
    if (!decl || !ts.isParameter(decl) || !isFunctionLike(decl.parent)) return false;
    const fn = decl.parent as ts.FunctionLikeDeclaration;
    const cached = this.recursiveMerge.get(decl);
    if (cached !== undefined) return cached;
    const index = fn.parameters.indexOf(decl);
    const paramSym = this.symbolOf(id);
    let found = false;
    const visit = (n: ts.Node): void => {
      if (found) return;
      if (ts.isCallExpression(n) && this.resolveFunction(n.expression) === fn) {
        const arg = n.arguments[index] && skipOuter(n.arguments[index]!);
        if (arg && ts.isElementAccessExpression(arg)) {
          const base = skipOuter(arg.expression);
          if (ts.isIdentifier(base) && this.symbolOf(base) === paramSym) found = true;
        }
      }
      ts.forEachChild(n, visit);
    };
    if (fn.body) visit(fn.body);
    this.recursiveMerge.set(decl, found);
    return found;
  }

  /**
   * A string built behind a constant prefix that already fixes the scheme and
   * host (`https://api.example.com/…`) cannot redirect a request or a browser to
   * another origin: the input only controls path, query or fragment. Such strings
   * are sanitized for SSRF and open redirects (not for other sinks).
   */
  private fixedOrigin(expr: ts.Expression, t: Taint, ctx: RunCtx): Taint {
    if (t.sanitized.has('ssrf') && t.sanitized.has('redirect')) return t;
    const prefix = this.constantPrefix(expr);
    // '/pet/' + id: a path-absolute reference with a fixed first character after '/'
    // always resolves on the current origin (unlike '/' + input → '//evil.example').
    if (!t.sanitized.has('redirect') && SAME_SITE_PATH.test(prefix))
      return {
        ...t,
        sanitized: new Set([...t.sanitized, 'redirect']),
        steps: trimSteps([
          ...t.steps,
          this.step(
            expr,
            ctx.fctx,
            'sanitizer',
            `redirect target fixed to this site by \`${prefix.slice(0, 40)}\` (redirect)`,
          ),
        ]),
      };
    if (!FIXED_ORIGIN.test(prefix)) return t;
    const origin = /^[^:]+:\/\/[^/?#\\]+/.exec(prefix)?.[0] ?? prefix;
    return {
      ...t,
      sanitized: new Set([...t.sanitized, 'ssrf', 'redirect']),
      steps: trimSteps([
        ...t.steps,
        this.step(
          expr,
          ctx.fctx,
          'sanitizer',
          `URL origin fixed by constant prefix \`${origin}\` (ssrf, redirect)`,
        ),
      ]),
    };
  }

  /** The constant leading part of a string-building expression ('' when unknown). */
  private constantPrefix(expr: ts.Expression): string {
    const e = skipOuter(expr);
    const whole = this.constantString(e);
    if (whole !== undefined) return whole;
    if (ts.isTemplateExpression(e)) {
      let s = e.head.text;
      for (const span of e.templateSpans) {
        const v = this.constantString(skipOuter(span.expression));
        if (v === undefined) return s;
        s += v + span.literal.text;
      }
      return s;
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = this.constantString(skipOuter(e.left));
      return left === undefined ? this.constantPrefix(e.left) : left + this.constantPrefix(e.right);
    }
    return '';
  }

  private constantString(e: ts.Expression): string | undefined {
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
    if (!ts.isIdentifier(e) && !ts.isPropertyAccessExpression(e)) return undefined;
    const type = this.checker.getTypeAtLocation(e);
    return type.isStringLiteral() ? type.value : undefined;
  }

  /** Operand of string building: a number/boolean-typed value cannot inject anything into the result. */
  private stringOperand(expr: ts.Expression, env: Env, ctx: RunCtx): Taint | undefined {
    const t = this.evalExpr(expr, env, ctx);
    return t && this.isNonStringType(expr) ? undefined : t;
  }

  private evalNew(expr: ts.NewExpression, env: Env, ctx: RunCtx): Taint | undefined {
    const argTs = (expr.arguments ?? []).map((a) => this.evalArg(a, env, ctx));
    const c = resolveCallee(expr.expression, ctx.fctx.imports);
    if (c) {
      this.checkSinks(expr, c, argTs, env, ctx);
      const name = c.chain[c.chain.length - 1] ?? '';
      // new Model(req.body)
      if (
        /^[A-Z]/.test(name) &&
        ![
          'URL',
          'URLSearchParams',
          'Error',
          'Date',
          'RegExp',
          'Map',
          'Set',
          'Response',
          'Request',
          'Promise',
          'Buffer',
          'Function',
          'TypeError',
        ].includes(name)
      ) {
        this.checkMassAssignment(expr, argTs, env, ctx, `new ${name}()`);
      }
      if (
        ['URL', 'URLSearchParams', 'String', 'Buffer'].includes(name) ||
        (c.module === 'url' && c.path.join('.') === 'URL')
      ) {
        const t = argTs[0];
        return t && !t.shape ? { ...t, whole: false } : undefined;
      }
    }
    const fn = this.resolveFunction(expr.expression) ?? this.resolveConstructor(expr.expression);
    if (fn) {
      const t = this.applySummaries(expr, fn, argTs, ctx);
      return ts.isConstructorDeclaration(fn) ? undefined : t;
    }
    return undefined;
  }

  private evalArg(arg: ts.Expression, env: Env, ctx: RunCtx, callbackSeed?: Taint): Taint | undefined {
    const a = skipOuter(arg);
    if ((ts.isArrowFunction(a) || ts.isFunctionExpression(a)) && callbackSeed) {
      this.analyzeFunction(a, env, ctx, new Map([[0, callbackSeed]]));
      return undefined;
    }
    return this.evalExpr(arg, env, ctx);
  }

  private evalCall(call: ts.CallExpression, env: Env, ctx: RunCtx): Taint | undefined {
    const callee = skipOuter(call.expression);
    let recvT: Taint | undefined;
    let method: string | undefined;
    if (ts.isPropertyAccessExpression(callee)) {
      method = callee.name.text;
      recvT = this.evalExpr(callee.expression, env, ctx);
    } else if (!ts.isIdentifier(callee)) {
      this.evalExpr(callee, env, ctx);
    }

    const elementSeed =
      method && recvT && !recvT.shape && CALLBACK_ELEMENT_METHODS.has(method)
        ? this.withStep(
            { ...recvT, whole: false },
            this.step(call, ctx.fctx, 'propagation', `element passed to ${method}() callback`),
          )
        : method === 'then' && recvT && !recvT.shape
          ? this.withStep(
              recvT,
              this.step(call, ctx.fctx, 'propagation', 'resolved value passed to then() callback'),
            )
          : undefined;
    const argTs = call.arguments.map((a, i) =>
      this.evalArg(a, env, ctx, method === 'reduce' ? undefined : i === 0 ? elementSeed : undefined),
    );

    this.recordCallbackFlow(callee, argTs, ctx);

    // Request-like methods: req.get('x'), await request.json(), c.req.query('id')
    if (recvT?.shape === 'request' && method && REQUEST_TAINTED_METHODS.has(method)) {
      const label = `${recvT.origin.label}.${method}()`;
      const origin: TaintOrigin =
        recvT.origin.type === 'source' ? { ...recvT.origin, label } : { ...recvT.origin, label };
      return {
        origin,
        steps: trimSteps([...recvT.steps, this.step(call, ctx.fctx, 'source', `untrusted input: ${label}`)]),
        sanitized: recvT.sanitized,
        whole: ['json', 'formData', 'parseBody', 'valid'].includes(method),
      };
    }

    const c = resolveCallee(call.expression, ctx.fctx.imports);
    const anyArg = () => argTs.reduce<Taint | undefined>((acc, t) => union(acc, t), undefined);

    if (c) {
      const sanitizer = this.sanitizers.find((s) => s.match(c));
      if (sanitizer) {
        const t = anyArg();
        if (!t || sanitizer.kinds === 'all') return undefined;
        const sanitized = new Set(t.sanitized);
        for (const k of sanitizer.kinds) sanitized.add(k);
        return {
          ...t,
          shape: undefined,
          sanitized,
          steps: trimSteps([
            ...t.steps,
            this.step(
              call,
              ctx.fctx,
              'sanitizer',
              `sanitized by ${sanitizer.label} (${sanitizer.kinds.join(', ')})`,
            ),
          ]),
        };
      }
      if (isValidationCall(c)) {
        const t = anyArg();
        if (t) {
          const sanitized = new Set(t.sanitized);
          for (const k of VALIDATION_SANITIZES) sanitized.add(k);
          const vlabel = `${c.chain.join('.')}()`;
          return {
            ...t,
            shape: undefined,
            whole: false,
            sanitized,
            validated: vlabel,
            steps: trimSteps([...t.steps, this.step(call, ctx.fctx, 'validation', `validated by ${vlabel}`)]),
          };
        }
      }
      this.checkSinks(call, c, argTs, env, ctx);
      const copyMerge = isCopyMergeCall(c);
      if (method && MASS_ASSIGNMENT_METHODS.has(method) && !copyMerge)
        this.checkMassAssignment(call, argTs, env, ctx, `${c.chain.join('.')}()`);
      if (copyMerge && call.arguments[0]) {
        // Object.assign / _.merge(target, ...sources) mutate target: it now carries the sources' taint.
        const added = argTs
          .slice(1)
          .reduce<Taint | undefined>((acc, t) => union(acc, t && derived(t)), undefined);
        const root = rootIdentifier(skipOuter(call.arguments[0]));
        const sym = root && this.symbolOf(root);
        if (added && sym) env.set(sym, added, false);
      }
      if (copyMerge) {
        const target = call.arguments[0] && skipOuter(call.arguments[0]);
        const freshTarget =
          !!target && ts.isObjectLiteralExpression(target) && target.properties.length === 0;
        // Copying into an existing object (an entity, a model instance) assigns its fields.
        if (target && !freshTarget)
          this.checkMassAssignment(call, [undefined, ...argTs.slice(1)], env, ctx, `${c.chain.join('.')}()`);
        // Copying into a fresh object is a copy: it keeps "whole request body" for later sinks.
        if (freshTarget) {
          const copied = argTs.slice(1).reduce<Taint | undefined>((acc, t) => union(acc, t), undefined);
          if (copied) return { ...copied, shape: undefined };
        }
      }
      if (
        method &&
        (IDOR_METHODS.has(method) ||
          [
            'findOne',
            'findFirst',
            'delete',
            'destroy',
            'update',
            'deleteOne',
            'findOneAndUpdate',
            'findOneAndDelete',
          ].includes(method))
      ) {
        this.checkIdor(call, c, env, ctx);
      }
    }

    const fmt = c && formatModel(c);
    if (fmt) return this.evalFormat(call, fmt, argTs, ctx);

    // Project functions: inter-procedural summaries.
    const fn = this.resolveFunction(call.expression);
    if (fn) return this.applySummaries(call, fn, argTs, ctx);

    if (c && isPropagatorCall(c)) {
      const t = anyArg();
      return t && { ...t, whole: false, shape: undefined };
    }
    if (method && recvT && !recvT.shape && PROPAGATING_METHODS.has(method)) return { ...recvT, whole: false };
    if (method === 'then' && recvT) return recvT;
    return undefined;
  }

  private applySummaries(
    call: ts.CallExpression | ts.NewExpression,
    fn: ts.FunctionLikeDeclaration,
    argTs: Array<Taint | undefined>,
    ctx: RunCtx,
  ): Taint | undefined {
    let result: Taint | undefined;
    const fname = functionName(fn) ?? 'function';
    argTs.forEach((argT, i) => {
      if (!argT || i >= fn.parameters.length) return;
      const summary = this.summarize(fn, i, argT.shape);
      const callStep = this.step(call, ctx.fctx, 'call', `passed to ${fname}() as argument ${i + 1}`);
      for (const h of summary.hits) {
        const combined = this.combine(argT, callStep, h.taint);
        if (combined.sanitized.has(h.kind)) continue;
        this.recordHit(
          { ...h, taint: combined, interprocedural: true, handler: ctx.handler ?? h.handler },
          ctx,
        );
      }
      for (const cb of summary.callbacks ?? []) this.applyCallbackFlow(call, cb, argT, callStep, ctx);
      for (const fw of summary.fieldWrites ?? [])
        this.discoverField(fw.cls, fw.field, this.combine(argT, callStep, fw.taint));
      if (summary.returns) {
        const combined = this.combine(argT, callStep, summary.returns);
        result = union(
          result,
          this.withStep(
            { ...combined, shape: undefined },
            this.step(call, ctx.fctx, 'return', `returned from ${fname}()`),
          ),
        );
      }
    });
    const own = this.summarize(fn, -1, undefined);
    if (own.returns) result = union(result, own.returns);
    return result;
  }

  /** `this.f = t`: untrusted data stored in a class field. Parameter taint is resolved at call sites. */
  private recordFieldWrite(node: ts.Node, field: string, t: Taint, ctx: RunCtx): void {
    const cls = enclosingClass(node);
    if (!cls) return;
    const value = this.withStep(
      derived(t),
      this.step(node, ctx.fctx, 'propagation', `stored in field \`this.${field}\``),
    );
    if (t.origin.type === 'source') this.discoverField(cls, field, value);
    else if (ctx.fieldWrites && !ctx.fieldWrites.some((w) => w.cls === cls && w.field === field))
      ctx.fieldWrites.push({ cls, field, taint: value });
  }

  private discoverField(cls: ts.ClassLikeDeclaration, field: string, t: Taint): void {
    if (t.origin.type !== 'source' || this.opts.heap?.classFields.get(cls)?.has(field)) return;
    let fields = this.discoveredFields.get(cls);
    if (!fields) this.discoveredFields.set(cls, (fields = new Map()));
    if (!fields.has(field)) fields.set(field, t);
  }

  /** `this.f` inside a class whose field `f` was found to hold untrusted data. */
  private fieldTaint(expr: ts.PropertyAccessExpression, ctx: RunCtx): Taint | undefined {
    const cls = enclosingClass(expr);
    const t = cls && this.opts.heap?.classFields.get(cls)?.get(expr.name.text);
    return (
      t &&
      this.withStep(t, this.step(expr, ctx.fctx, 'propagation', `read from field \`this.${expr.name.text}\``))
    );
  }

  /** The constructor of a class referenced by `new X(...)`, when it is project code. */
  private resolveConstructor(callee: ts.Expression): ts.ConstructorDeclaration | undefined {
    let sym = this.symbolOf(ts.isPropertyAccessExpression(callee) ? callee.name : callee);
    if (!sym) return undefined;
    try {
      if (sym.flags & ts.SymbolFlags.Alias) sym = this.checker.getAliasedSymbol(sym);
    } catch {
      return undefined;
    }
    for (const decl of sym.declarations ?? []) {
      if (
        !ts.isClassLike(decl) ||
        decl.getSourceFile().isDeclarationFile ||
        !this.fileCtx(decl.getSourceFile())
      )
        continue;
      return decl.members.find(
        (m): m is ts.ConstructorDeclaration => ts.isConstructorDeclaration(m) && !!m.body,
      );
    }
    return undefined;
  }

  /**
   * Result taint of a formatting call. Each argument's taint is included as its
   * specifier inserts it: raw (`%s`, printf) or escaped for SQL (pg-format `%L`/`%I`,
   * sqlstring values). The format string's own taint always flows through.
   */
  private evalFormat(
    call: ts.CallExpression,
    model: FormatModel,
    argTs: Array<Taint | undefined>,
    ctx: RunCtx,
  ): Taint | undefined {
    const escaped = (t: Taint | undefined, how: string): Taint | undefined =>
      t && {
        ...derived(t),
        sanitized: new Set([...t.sanitized, 'sql']),
        steps: trimSteps([...t.steps, this.step(call, ctx.fctx, 'sanitizer', `escaped for SQL by ${how}`)]),
      };
    const raw = (t: Taint | undefined) => t && derived(t);
    let result = raw(argTs[0]);
    const rest = argTs.slice(1);
    if (model === 'printf' || model === 'printf-array') {
      for (const t of rest) result = union(result, raw(t));
      return result;
    }
    if (model === 'sql-values') {
      for (const t of rest) result = union(result, escaped(t, 'format() placeholders'));
      return result;
    }
    // pg-format: map specifiers to arguments when the format string is known.
    const fmt = call.arguments[0] && this.constantString(skipOuter(call.arguments[0]));
    if (fmt === undefined) {
      for (const t of rest) result = union(result, raw(t));
      return result;
    }
    const argFor = (i: number) => (model === 'pg-array' ? rest[0] : rest[i]);
    let next = 0;
    for (const m of fmt.matchAll(/%(?:(\d+)\$)?([sILQ%])/g)) {
      if (m[2] === '%') continue;
      const i = m[1] ? Number(m[1]) - 1 : next++;
      const t = argFor(i);
      result = union(result, m[2] === 's' ? raw(t) : escaped(t, `pg-format %${m[2]}`));
    }
    return result;
  }

  /** In a summary: `cb(x)` where `cb` is a parameter of the summarized function and `x` is tainted. */
  private recordCallbackFlow(callee: ts.Expression, argTs: Array<Taint | undefined>, ctx: RunCtx): void {
    const fn = ctx.summaryFn;
    if (!fn || !ctx.callbacks || !ts.isIdentifier(callee)) return;
    const decl = this.symbolOf(callee)?.valueDeclaration;
    if (!decl || !ts.isParameter(decl) || decl.parent !== fn) return;
    const param = fn.parameters.indexOf(decl);
    argTs.forEach((t, arg) => {
      if (t && t.origin.type === 'param' && !ctx.callbacks!.some((c) => c.param === param && c.arg === arg))
        ctx.callbacks!.push({ param, arg, taint: t });
    });
  }

  /** At a call site: continue a summarized callback flow into the function passed as that argument. */
  private applyCallbackFlow(
    call: ts.CallExpression | ts.NewExpression,
    cb: CallbackFlow,
    outer: Taint,
    callStep: TraceStep,
    ctx: RunCtx,
  ): void {
    const expr = call.arguments?.[cb.param];
    if (!expr) return;
    const e = skipOuter(expr);
    const cbFn = ts.isArrowFunction(e) || ts.isFunctionExpression(e) ? e : this.resolveFunction(e);
    if (!cbFn || cb.arg >= cbFn.parameters.length) return;
    const passed = this.combine(outer, callStep, cb.taint);
    const cbStep = this.step(
      expr,
      ctx.fctx,
      'call',
      `passed to ${functionName(cbFn) ? `callback ${functionName(cbFn)}()` : 'the callback'} as argument ${cb.arg + 1}`,
    );
    for (const h of this.summarize(cbFn, cb.arg, passed.shape).hits) {
      const combined = this.combine(passed, cbStep, h.taint);
      if (combined.sanitized.has(h.kind)) continue;
      this.recordHit(
        { ...h, taint: combined, interprocedural: true, handler: ctx.handler ?? h.handler },
        ctx,
      );
    }
  }

  /** Joins a caller-side taint with a callee-side (parameter-origin) taint. */
  private combine(outer: Taint, callStep: TraceStep, inner: Taint): Taint {
    const innerLabel = inner.origin.label;
    const origin: TaintOrigin =
      outer.origin.type === 'source'
        ? {
            ...outer.origin,
            label:
              outer.shape && innerLabel.includes('.')
                ? `${outer.origin.label}${innerLabel.slice(innerLabel.indexOf('.'))}`
                : outer.origin.label,
          }
        : { ...outer.origin };
    const sanitized = new Set([...outer.sanitized, ...inner.sanitized]);
    const t: Taint = {
      origin,
      steps: trimSteps([...outer.steps, callStep, ...inner.steps]),
      sanitized,
      whole: inner.whole ?? false,
    };
    const validated = outer.validated ?? inner.validated;
    if (validated) t.validated = validated;
    return t;
  }

  // ---------------------------------------------------------------------------
  // Sinks
  // ---------------------------------------------------------------------------

  private checkSinks(
    call: ts.CallExpression | ts.NewExpression,
    c: ResolvedCallee,
    argTs: Array<Taint | undefined>,
    env: Env,
    ctx: RunCtx,
  ): void {
    const args = call.arguments ?? ts.factory.createNodeArray<ts.Expression>();
    for (const spec of this.sinks) {
      if (
        !spec.match(c, call, { frameworks: this.opts.frameworks, dependencies: this.opts.dependencies ?? {} })
      )
        continue;
      const indexes =
        spec.args === 'all'
          ? args.map((_, i) => i)
          : spec.args === 'last'
            ? args.length
              ? [args.length - 1]
              : []
            : spec.args;
      for (const i of indexes) {
        const arg = args[i];
        if (!arg) continue;
        if (spec.kind === 'nosql') {
          this.checkNoSql(spec, call, arg, argTs[i], c, env, ctx);
          continue;
        }
        if (spec.kind === 'xss-server') {
          const a = skipOuter(arg);
          if (ts.isObjectLiteralExpression(a) || ts.isArrayLiteralExpression(a)) continue; // serialized as JSON
        }
        const targets = spec.focus ? spec.focus(arg) : [arg];
        for (const target of targets) {
          const t =
            target === arg
              ? argTs[i]
              : ts.isShorthandPropertyAssignment(target.parent) && target.parent.name === target
                ? (() => {
                    const sym = this.symbolOf(target.parent);
                    return sym ? env.get(sym) : undefined;
                  })()
                : this.evalExpr(target, env, ctx);
          if (!t || t.shape || t.sanitized.has(spec.kind)) continue;
          if (this.isNonStringType(target)) continue;
          this.recordHit(
            {
              rule: spec.rule,
              kind: spec.kind,
              node: call,
              file: ctx.fctx.file,
              sf: ctx.fctx.sf,
              taint: this.withSink(t, call, ctx, spec.label(c)),
              sinkLabel: spec.label(c),
              interprocedural: false,
            },
            ctx,
          );
        }
      }
    }
  }

  private checkNoSql(
    spec: SinkSpec,
    call: ts.CallExpression | ts.NewExpression,
    arg: ts.Expression,
    argT: Taint | undefined,
    c: ResolvedCallee,
    env: Env,
    ctx: RunCtx,
  ): void {
    const a = skipOuter(arg);
    const hit = (t: Taint, node: ts.Node, note?: string) => {
      if (t.shape || t.sanitized.has('nosql')) return;
      const h: SinkHit = {
        rule: spec.rule,
        kind: 'nosql',
        node: call,
        file: ctx.fctx.file,
        sf: ctx.fctx.sf,
        taint: this.withSink(t, node, ctx, spec.label(c)),
        sinkLabel: spec.label(c),
        interprocedural: false,
      };
      if (note) h.note = note;
      this.recordHit(h, ctx);
    };
    if (ts.isObjectLiteralExpression(a)) {
      for (const p of a.properties) {
        const key =
          ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) ? propName(p.name) : undefined;
        const valueExpr = ts.isPropertyAssignment(p)
          ? p.initializer
          : ts.isShorthandPropertyAssignment(p)
            ? p.name
            : ts.isSpreadAssignment(p)
              ? p.expression
              : undefined;
        if (!valueExpr) continue;
        const v = skipOuter(valueExpr);
        const isStringBuild =
          ts.isTemplateExpression(v) ||
          (ts.isBinaryExpression(v) && v.operatorToken.kind === ts.SyntaxKind.PlusToken);
        // A built string cannot carry query operators — except in $where, where it is JavaScript.
        if (isStringBuild && key !== '$where') continue;
        if (ts.isObjectLiteralExpression(v)) {
          this.checkNoSql(spec, call, v, undefined, c, env, ctx);
          continue;
        }
        const t = ts.isShorthandPropertyAssignment(p)
          ? (() => {
              const s = this.symbolOf(p);
              return s ? env.get(s) : undefined;
            })()
          : this.evalExpr(valueExpr, env, ctx);
        if (!t) continue;
        if (key === '$where') hit(t, valueExpr, '$where executes JavaScript on the database server');
        else if (!this.isNonStringType(valueExpr)) hit(t, valueExpr);
      }
      return;
    }
    if (argT && argT.whole) hit(argT, arg, 'the entire request object is used as a query filter');
  }

  private checkMassAssignment(
    call: ts.CallExpression | ts.NewExpression,
    argTs: Array<Taint | undefined>,
    env: Env,
    ctx: RunCtx,
    sinkLabel: string,
  ): void {
    const chain = memberChain(call.expression) ?? [];
    const receiver = chain.slice(0, -1).join('.');
    if (
      ts.isCallExpression(call) &&
      chain.join('.') !== 'Object.assign' &&
      !chain.includes('merge') &&
      !chain.includes('assign') &&
      !chain.includes('extend')
    ) {
      const plausibleModel =
        /^[A-Z]/.test(chain[0] ?? '') ||
        /prisma|repo|repository|model|db|collection|table|knex|entity|manager|\(\)/i.test(receiver) ||
        chain.length >= 3;
      if (
        !plausibleModel ||
        /^(arr|array|list|items|map|set|cache|params|form|state|this\.state)$/i.test(receiver)
      )
        return;
    }
    const args = call.arguments ?? [];
    args.forEach((arg, i) => {
      const found = this.wholeBodyIn(arg, argTs[i], env, ctx);
      if (!found) return;
      this.recordHit(
        {
          rule: TAINT_RULES.massAssignment,
          kind: 'mass-assignment',
          node: call,
          file: ctx.fctx.file,
          sf: ctx.fctx.sf,
          taint: this.withSink(found, call, ctx, sinkLabel),
          sinkLabel,
          interprocedural: false,
        },
        ctx,
      );
    });
  }

  /** Finds an entire request body passed directly, spread, or as Prisma `data`. */
  private wholeBodyIn(arg: ts.Expression, argT: Taint | undefined, env: Env, ctx: RunCtx): Taint | undefined {
    const ok = (t: Taint | undefined) =>
      t &&
      t.whole &&
      !t.shape &&
      !t.sanitized.has('mass-assignment') &&
      /body|Body|json\(\)|formData|server action|parseBody|valid/.test(t.origin.label)
        ? t
        : undefined;
    const a = skipOuter(arg);
    if (ts.isObjectLiteralExpression(a)) {
      for (const p of a.properties) {
        if (ts.isSpreadAssignment(p)) {
          const t = ok(this.evalExpr(p.expression, env, ctx));
          if (t) return t;
        } else if (
          ts.isPropertyAssignment(p) &&
          ['data', 'values', '$set', 'update'].includes(propName(p.name) ?? '')
        ) {
          const t = this.wholeBodyIn(p.initializer, undefined, env, ctx);
          if (t) return t;
        } else if (ts.isShorthandPropertyAssignment(p) && p.name.text === 'data') {
          const s = this.symbolOf(p);
          const t = ok(s ? env.get(s) : undefined);
          if (t) return t;
        }
      }
      return undefined;
    }
    return ok(argT ?? this.evalExpr(arg, env, ctx));
  }

  private checkIdor(call: ts.CallExpression, c: ResolvedCallee, env: Env, ctx: RunCtx): void {
    const method = c.chain[c.chain.length - 1]!;
    const receiver = c.chain.slice(0, -1).join('.');
    if (
      !/^[A-Z]/.test(c.chain[0] ?? '') &&
      !/prisma|repo|repository|model|db|service|collection|\(\)/i.test(receiver)
    )
      return;
    const idExprs: ts.Expression[] = [];
    call.arguments.forEach((arg, i) => {
      const a = skipOuter(arg);
      if (IDOR_METHODS.has(method) && i === 0 && !ts.isObjectLiteralExpression(a)) {
        idExprs.push(arg);
      } else if (ts.isObjectLiteralExpression(a)) {
        const where = objectProp(a, 'where') ?? a;
        for (const key of ['id', '_id', 'uuid']) {
          const v = objectProp(where, key);
          if (v) idExprs.push(v);
        }
      }
    });
    for (const e of idExprs) {
      const t = this.evalExpr(e, env, ctx);
      if (!t || t.shape || !/params|@Param|context/.test(t.origin.label)) continue;
      this.recordHit(
        {
          rule: PATTERN_RULES.idor,
          kind: 'idor',
          node: call,
          file: ctx.fctx.file,
          sf: ctx.fctx.sf,
          taint: this.withSink(t, call, ctx, `${c.chain.join('.')}()`),
          sinkLabel: `${c.chain.join('.')}()`,
          interprocedural: false,
        },
        ctx,
      );
    }
  }

  private checkAssignmentSink(expr: ts.BinaryExpression, t: Taint | undefined, _env: Env, ctx: RunCtx): void {
    if (!t || t.shape) return;
    const left = skipOuter(expr.left);
    const chain = memberChain(left);
    if (!chain) return;
    const prop = chain[chain.length - 1]!;
    const receiver = chain.slice(0, -1).join('.');
    for (const s of ASSIGNMENT_SINKS) {
      if (s.prop !== prop) continue;
      if (s.receiver && !s.receiver.test(receiver)) continue;
      if (s.prop === 'location' && chain.length !== 2) continue;
      if (t.sanitized.has(s.kind)) continue;
      this.recordHit(
        {
          rule: s.rule,
          kind: s.kind,
          node: expr,
          file: ctx.fctx.file,
          sf: ctx.fctx.sf,
          taint: this.withSink(t, expr, ctx, s.label),
          sinkLabel: s.label,
          interprocedural: false,
        },
        ctx,
      );
    }
  }

  private visitJsx(
    node: ts.JsxElement | ts.JsxSelfClosingElement | ts.JsxFragment,
    env: Env,
    ctx: RunCtx,
  ): void {
    const visitAttrs = (opening: ts.JsxOpeningElement | ts.JsxSelfClosingElement) => {
      const tag = opening.tagName.getText(ctx.fctx.sf);
      for (const attr of opening.attributes.properties) {
        if (ts.isJsxSpreadAttribute(attr)) {
          this.evalExpr(attr.expression, env, ctx);
          continue;
        }
        const name = attr.name.getText(ctx.fctx.sf);
        const init = attr.initializer;
        if (!init || !ts.isJsxExpression(init) || !init.expression) continue;
        if (name === 'dangerouslySetInnerHTML') {
          const html = objectProp(init.expression, '__html');
          const t = html ? this.evalExpr(html, env, ctx) : this.evalExpr(init.expression, env, ctx);
          if (t && !t.shape && !t.sanitized.has('xss-react')) {
            this.recordHit(
              {
                rule: TAINT_RULES.reactXss,
                kind: 'xss-react',
                node: attr,
                file: ctx.fctx.file,
                sf: ctx.fctx.sf,
                taint: this.withSink(t, attr, ctx, 'dangerouslySetInnerHTML'),
                sinkLabel: 'dangerouslySetInnerHTML',
                interprocedural: false,
              },
              ctx,
            );
          }
          continue;
        }
        const t = this.evalExpr(init.expression, env, ctx);
        const urlAttr =
          name === 'href' ||
          (name === 'src' && /^(iframe|embed|object|script)$/.test(tag)) ||
          name === 'action' ||
          name === 'formAction';
        if (urlAttr && t && !t.shape && !t.sanitized.has('xss-dom')) {
          const h: SinkHit = {
            rule: TAINT_RULES.domXss,
            kind: 'xss-dom',
            node: attr,
            file: ctx.fctx.file,
            sf: ctx.fctx.sf,
            taint: this.withSink(t, attr, ctx, `<${tag} ${name}>`),
            sinkLabel: `<${tag} ${name}>`,
            interprocedural: false,
            note: 'a `javascript:` URL in this attribute executes script when activated',
          };
          this.recordHit(h, ctx);
        }
      }
    };
    if (ts.isJsxElement(node)) {
      visitAttrs(node.openingElement);
      for (const ch of node.children) this.visitJsxChild(ch, env, ctx);
    } else if (ts.isJsxSelfClosingElement(node)) {
      visitAttrs(node);
    } else {
      for (const ch of node.children) this.visitJsxChild(ch, env, ctx);
    }
  }

  private visitJsxChild(ch: ts.JsxChild, env: Env, ctx: RunCtx): void {
    if (ts.isJsxExpression(ch)) {
      if (ch.expression) this.evalExpr(ch.expression, env, ctx);
    } else if (ts.isJsxElement(ch) || ts.isJsxSelfClosingElement(ch) || ts.isJsxFragment(ch)) {
      this.visitJsx(ch, env, ctx);
    }
  }

  private withSink(t: Taint, node: ts.Node, ctx: RunCtx, label: string): Taint {
    return this.withStep(t, this.step(node, ctx.fctx, 'sink', `reaches ${label}`));
  }

  private recordHit(hit: SinkHit, ctx: RunCtx): void {
    const fromParam = hit.taint.origin.type === 'param';
    if (ctx.mode === 'summary' ? !fromParam : fromParam) return;
    if (!hit.handler && ctx.handler) hit.handler = ctx.handler;
    ctx.hits.push(hit);
  }

  /** Numbers and booleans cannot carry injection payloads. */
  private isNonStringType(expr: ts.Expression): boolean {
    try {
      const type = this.checker.getTypeAtLocation(expr);
      const safe =
        ts.TypeFlags.NumberLike | ts.TypeFlags.BooleanLike | ts.TypeFlags.BigIntLike | ts.TypeFlags.EnumLike;
      if (type.isUnion()) return type.types.every((t) => (t.flags & safe) !== 0);
      return (type.flags & safe) !== 0;
    } catch {
      return false;
    }
  }
}

const PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

interface Guard {
  symbols: ts.Symbol[];
  kinds: SinkKind[];
  positive: boolean;
  description: string;
}

const ALL_KINDS: SinkKind[] = [
  'sql',
  'nosql',
  'command',
  'code',
  'template',
  'path',
  'ssrf',
  'redirect',
  'xss-server',
  'xss-dom',
  'xss-react',
  'regex',
  'mass-assignment',
  'idor',
  'prototype-pollution',
  'ldap',
  'deserialization',
];

/**
 * `scheme://authority` followed by a path, query or fragment delimiter. The
 * authority may not contain `@` (userinfo tricks) or `\\` (treated as `/` by URL
 * parsers, so it is accepted as a delimiter, not as part of the host).
 */
/** `/x…`: a path on the current origin. A second `/` or `\\` would make it protocol-relative. */
const SAME_SITE_PATH = /^\/[^/\\\s]/;

const FIXED_ORIGIN = /^[a-z][a-z0-9+.-]*:\/\/[^/?#\\@\s]+[/?#\\]/i;

/** The class whose `this` is in scope at `node` (arrow functions inherit `this`; other functions do not). */
function enclosingClass(node: ts.Node): ts.ClassLikeDeclaration | undefined {
  for (let n = node.parent; n; n = n.parent) {
    if (ts.isClassLike(n)) return n;
    if (isFunctionLike(n) && !ts.isArrowFunction(n) && !ts.isClassLike(n.parent)) return undefined;
  }
  return undefined;
}

function blockTerminates(st: ts.Statement): boolean {
  if (
    ts.isReturnStatement(st) ||
    ts.isThrowStatement(st) ||
    ts.isContinueStatement(st) ||
    ts.isBreakStatement(st)
  )
    return true;
  if (ts.isBlock(st)) return st.statements.some((s) => blockTerminates(s));
  if (ts.isIfStatement(st))
    return !!st.elseStatement && blockTerminates(st.thenStatement) && blockTerminates(st.elseStatement);
  if (ts.isExpressionStatement(st)) {
    const chain = ts.isCallExpression(st.expression) ? memberChain(st.expression.expression) : undefined;
    return chain?.join('.') === 'process.exit';
  }
  return false;
}

function rootIdentifier(e: ts.Expression): ts.Identifier | undefined {
  let cur: ts.Expression = e;
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur))
    cur = skipOuter(cur.expression);
  return ts.isIdentifier(cur) ? cur : undefined;
}

export function functionName(fn: ts.FunctionLikeDeclaration): string | undefined {
  if (fn.name && (ts.isIdentifier(fn.name) || ts.isStringLiteral(fn.name))) return fn.name.text;
  const p = fn.parent;
  if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text;
  if (p && (ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p))) return propName(p.name);
  return undefined;
}

function isExported(fn: ts.FunctionLikeDeclaration): boolean {
  const hasExport = (n: ts.Node) =>
    ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  if (hasExport(fn)) return true;
  const p = fn.parent;
  if (p && ts.isVariableDeclaration(p)) return hasExport(p.parent.parent);
  if (p && ts.isExportAssignment(p)) return true;
  return false;
}

function isDefaultExport(fn: ts.FunctionLikeDeclaration): boolean {
  if (
    ts.canHaveModifiers(fn) &&
    (ts.getModifiers(fn) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword)
  )
    return true;
  if (fn.parent && ts.isExportAssignment(fn.parent)) return true;
  const name = functionName(fn);
  if (!name) return false;
  const sf = fn.getSourceFile();
  return sf.statements.some(
    (s) => ts.isExportAssignment(s) && ts.isIdentifier(s.expression) && s.expression.text === name,
  );
}

function functionHasDirective(fn: ts.FunctionLikeDeclaration, directive: string): boolean {
  if (!fn.body || !ts.isBlock(fn.body)) return false;
  const first = fn.body.statements[0];
  return (
    !!first &&
    ts.isExpressionStatement(first) &&
    ts.isStringLiteral(first.expression) &&
    first.expression.text === directive
  );
}
