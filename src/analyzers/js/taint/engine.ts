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
import { hasExponentialBacktracking } from '../redos.js';
import { PATTERN_RULES, TAINT_RULES } from '../rules-meta.js';
import {
  ALL_SINK_KINDS,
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
  isDatabaseRead,
  looksLikeStringHelper,
  isPropagatorCall,
  type FormatModel,
  isRestrictiveSchema,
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
  /** `fields` lists every tainted key: a missing key is clean instead of falling back to the whole object. */
  closed?: boolean;
  /** A path that went through path.resolve/normalize/realpath, so a prefix check on it is meaningful. */
  normalized?: boolean;
  /** A string assembled by concatenation or interpolation. */
  built?: boolean;
  /** The package whose unseen code is assumed to return (a form of) its argument. */
  assumed?: string;
  /** An array (serialized as JSON, not HTML, by `res.send`). */
  collection?: boolean;
  /**
   * Read from a database and not yet placed in HTML. Database values are clean for every sink
   * until they are concatenated with markup, where they become a stored-XSS candidate.
   */
  stored?: boolean;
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
  eventWrites?: EventFlow[];
}

interface Summary {
  hits: SinkHit[];
  returns?: Taint;
  /** The function calls its own parameter `param` with the tainted value as argument `arg`. */
  callbacks?: CallbackFlow[];
  /** The tainted parameter is stored in a field of the enclosing class (`this.v = v`). */
  fieldWrites?: FieldFlow[];
  /** The tainted parameter is passed to `emitter.emit(event, …)`. */
  eventWrites?: EventFlow[];
}

interface EventFlow {
  emitter: ts.Symbol;
  key: string;
  taint: Taint;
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

  set(sym: ts.Symbol, t: Taint | undefined, strong: boolean, local = false): void {
    // A first assignment inside a branch must stay visible after the branch.
    const owner = this.owner(sym) ?? (local ? this : this.root());
    const value = strong ? t : union(owner.vars.get(sym) ?? undefined, t);
    owner.vars.set(sym, value ?? null);
  }

  private root(): Env {
    return this.parent?.root() ?? this;
  }

  private readonly guarded = new Map<ts.Symbol, Array<{ path: string; kinds: ReadonlySet<SinkKind> }>>();

  /** Records that `sym.path` (e.g. `req.body.email`) passed a check, without clearing the rest of the object. */
  guardPath(sym: ts.Symbol, path: string, kinds: ReadonlySet<SinkKind>): void {
    this.guarded.set(sym, [...(this.guarded.get(sym) ?? []), { path, kinds }]);
  }

  guardedKinds(sym: ts.Symbol, path: string): SinkKind[] {
    const own = (this.guarded.get(sym) ?? [])
      .filter((g) => path === g.path || path.startsWith(`${g.path}.`))
      .flatMap((g) => [...g.kinds]);
    return [...own, ...(this.parent?.guardedKinds(sym, path) ?? [])];
  }

  /** Shadow a variable in this scope only (used for guard narrowing). */
  shadow(sym: ts.Symbol, t: Taint | undefined): void {
    this.vars.set(sym, t ?? null);
  }
}

function originRank(t: Taint): number {
  if (t.origin.type === 'param') return 1;
  return t.origin.kind === 'stored' ? 0 : 2;
}

export function union(a: Taint | undefined, b: Taint | undefined): Taint | undefined {
  if (!a) return b;
  if (!b) return a;
  // Prefer a real source over a parameter marker, then the shorter (more direct) trace.
  // A database value is the weakest origin: it must not hide a request value in the same expression.
  const primary = originRank(b) > originRank(a) ? b : a;
  const other = primary === a ? b : a;
  const sanitized = new Set([...primary.sanitized].filter((k) => other.sanitized.has(k)));
  const merged: Taint = { ...primary, sanitized };
  if (!(primary.validated && other.validated)) delete merged.validated;
  if (primary.shape !== other.shape) delete merged.shape;
  merged.whole = !!(primary.whole && other.whole);
  if (primary.protoRef || other.protoRef) merged.protoRef = true;
  else delete merged.protoRef;
  if (primary.stored && other.stored) merged.stored = true;
  else delete merged.stored;
  if (!(primary.normalized && other.normalized)) delete merged.normalized;
  if (primary.built || other.built) merged.built = true;
  if (!(primary.assumed && other.assumed)) delete merged.assumed;
  if (!(primary.collection && other.collection)) delete merged.collection;
  if (!(primary.closed && other.closed)) delete merged.closed;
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
  delete out.closed;
  delete out.normalized;
  delete out.built;
  delete out.collection;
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
  /** Untrusted arguments passed to `emitter.emit(event, …)`, keyed by emitter and `event:argument`. */
  events: ReadonlyMap<ts.Symbol, ReadonlyMap<string, Taint>>;
}

export const EMPTY_HEAP: HeapFacts = {
  requestAttributes: new Map(),
  classFields: new Map(),
  events: new Map(),
};

export function heapFactCount(h: HeapFacts): number {
  let n = h.requestAttributes.size;
  for (const f of h.classFields.values()) n += f.size;
  for (const e of h.events.values()) n += e.size;
  return n;
}

export class TaintEngine {
  private readonly checker: ts.TypeChecker;
  private readonly fileCtxs = new Map<ts.SourceFile, FileCtx>();
  private readonly summaries = new Map<string, Summary>();
  private readonly inProgress = new Set<string>();
  private readonly symbolIds = new WeakMap<ts.Symbol, number>();
  private readonly nodeIds = new WeakMap<ts.Node, number>();
  private readonly recursiveMerge = new Map<ts.ParameterDeclaration, boolean>();
  private readonly discoveredAttributes = new Map<string, Taint>();
  private readonly sinks: readonly SinkSpec[];
  private readonly sanitizers: readonly SanitizerSpec[];
  /** Every sink kind in play, including custom rules' kinds ("sanitized for everything"). */
  private readonly allKinds: readonly SinkKind[];
  private readonly discoveredFields = new Map<ts.ClassLikeDeclaration, Map<string, Taint>>();
  private readonly discoveredEvents = new Map<ts.Symbol, Map<string, Taint>>();
  private readonly ensured = new Map<ts.ParameterDeclaration, ReadonlySet<SinkKind>>();
  private readonly reassigned = new WeakMap<ts.SourceFile, ReadonlySet<ts.Symbol>>();
  private readonly weakValidators = new Map<ts.ParameterDeclaration, boolean>();
  private nextNodeId = 1;
  private summaryDepth = 0;
  private deadline = Infinity;
  private ops = 0;

  constructor(private readonly opts: TaintEngineOptions) {
    this.sinks = [...SINKS, ...(opts.customSinks ?? [])];
    this.sanitizers = [...SANITIZERS, ...(opts.customSanitizers ?? [])];
    this.allKinds = [...ALL_SINK_KINDS, ...(opts.customSinks ?? []).map((s) => s.kind)];
    this.checker = opts.program.getTypeChecker();
  }

  /** Analyzes every function and top-level statement of one file and returns source→sink hits. */
  /** Heap facts known to this engine plus those it discovered while analyzing. */
  heapFacts(): HeapFacts {
    const classFields = new Map<ts.ClassLikeDeclaration, Map<string, Taint>>();
    for (const src of [this.opts.heap?.classFields ?? new Map(), this.discoveredFields])
      for (const [cls, fields] of src)
        classFields.set(cls, new Map([...(classFields.get(cls) ?? []), ...fields]));
    const events = new Map<ts.Symbol, Map<string, Taint>>();
    for (const src of [this.opts.heap?.events ?? new Map(), this.discoveredEvents])
      for (const [sym, args] of src) events.set(sym, new Map([...(events.get(sym) ?? []), ...args]));
    return {
      events,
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
        const g = decl.initializer && this.throwingGuard(decl.initializer, env);
        if (g) this.applyGuard(g, env, st, ctx);
      }
    } else if (ts.isExpressionStatement(st)) {
      this.evalExpr(st.expression, env, ctx);
      const g = this.throwingGuard(st.expression, env);
      if (g) this.applyGuard(g, env, st, ctx);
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
      // When the catch block carries on, a check that threw did not stop anything.
      const swallowed = st.catchClause && !blockTerminates(st.catchClause.block);
      this.execStatements(st.tryBlock.statements, swallowed ? new Env(env) : env, ctx);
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
      const thenEnv = guard.positive && guard.strict ? new Env(env) : env;
      if (thenEnv !== env) this.applyGuard(guard, thenEnv, st, ctx);
      this.execStatement(st.thenStatement, thenEnv, ctx);
      if (st.elseStatement) this.execStatement(st.elseStatement, env, ctx);
      ctx.conditional--;
      // After `if (!valid(x)) return;` x is validated for the rest of the block. After
      // `if (x === '') return;` it is not: the check only holds inside the branch that returned.
      if (thenEnv === env) this.applyGuard(guard, env, st, ctx);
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
      // Checks made in one branch say nothing about the code after it, unless the other branch leaves.
      const scope = (other?: ts.Statement) => (other && blockTerminates(other) ? env : new Env(env));
      this.execStatement(st.thenStatement, scope(st.elseStatement), ctx);
      if (st.elseStatement) this.execStatement(st.elseStatement, scope(st.thenStatement), ctx);
    }
    ctx.conditional--;
  }

  private applyGuard(guard: Guard, env: Env, node: ts.Node, ctx: RunCtx): void {
    const targets = new Map<string, GuardFact[]>();
    for (const f of guard.facts) {
      const key = `${this.symbolId(f.sym)}:${f.path ?? ''}`;
      targets.set(key, [...(targets.get(key) ?? []), f]);
    }
    for (const facts of targets.values()) {
      const { sym, path } = facts[0]!;
      const t = env.get(sym);
      if (!t) continue;
      const kinds = new Set(facts.flatMap((f) => f.kinds));
      // `startsWith('/')` alone also accepts `//evil.example`.
      if (facts.some((f) => f.needsNoDoubleSlash) && !facts.some((f) => f.noDoubleSlash))
        kinds.delete('redirect');
      if (kinds.size === 0) continue;
      if (path !== undefined) {
        env.guardPath(sym, path, kinds);
        continue;
      }
      env.shadow(sym, {
        ...t,
        sanitized: new Set([...t.sanitized, ...kinds]),
        steps: trimSteps([
          ...t.steps,
          this.step(node, ctx.fctx, 'validation', `validated by guard (${guard.description})`),
        ]),
      });
    }
  }

  private symbolId(sym: ts.Symbol): number {
    let id = this.symbolIds.get(sym);
    if (!id) this.symbolIds.set(sym, (id = this.nextNodeId++));
    return id;
  }

  // ---------------------------------------------------------------------------
  // Guards (allowlist / validation checks)
  // ---------------------------------------------------------------------------

  /**
   * Facts established by a condition. `positive` is the polarity in which the condition
   * is being read: `!cond` flips it. The result says in which outcome the facts hold.
   */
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
        const conjunction = (op === ts.SyntaxKind.AmpersandAmpersandToken) === positive;
        if (l && r) return joinGuards(l, r, conjunction);
        const g = l ?? r;
        if (!g || g.positive === conjunction || !g.strict) return g;
        // `if (strict && !valid(x)) return`: x is not checked when `strict` is off. Asking whether
        // x is present at all (`if (x && !valid(x)) return`) is fine: there is nothing to inject.
        return isPresenceTest(l ? e.right : e.left, new Set(g.facts.map((f) => f.sym)), (n) =>
          this.symbolOf(n),
        )
          ? g
          : undefined;
      }
      return this.comparisonGuard(e, env, positive);
    }
    if (ts.isPropertyAccessExpression(e) && ['success', 'ok', 'valid', 'isValid'].includes(e.name.text)) {
      return this.analyzeGuard(e.expression, env, positive);
    }
    if (ts.isCallExpression(e)) return this.callGuard(e, env, positive);
    return undefined;
  }

  /** `assertAllowed(x);`: what a project function that throws on bad input proves about its arguments. */
  private throwingGuard(expr: ts.Expression, env: Env): Guard | undefined {
    const e = skipOuter(expr); // also removes `await`
    const awaited = ts.isAwaitExpression(expr);
    if (!ts.isCallExpression(e) || ts.isOptionalChain(e) || e.arguments.some(ts.isSpreadElement))
      return undefined;
    const targets = e.arguments.map((a) => this.guardTargets(a, env, true));
    if (!targets.some((t) => t.length)) return undefined;
    const fn = this.resolveFunction(e.expression);
    if (!fn) return undefined;
    const isAsync =
      ts.canHaveModifiers(fn) && ts.getModifiers(fn)?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword);
    if (isAsync && !awaited) return undefined;
    const facts = targets.flatMap((ts_, i) => {
      const kinds = ts_.length ? [...this.ensuredKinds(fn, i)] : [];
      return kinds.length ? ts_.map((t) => ({ ...t, kinds })) : [];
    });
    if (!facts.length) return undefined;
    return { facts, positive: true, strict: true, description: `${functionName(fn) ?? 'function'}() throws` };
  }

  /** Sink kinds that parameter `index` is safe for whenever `fn` returns normally. */
  private ensuredKinds(fn: ts.FunctionLikeDeclaration, index: number): ReadonlySet<SinkKind> {
    const param = fn.parameters[index];
    if (!param || param.dotDotDotToken || !ts.isIdentifier(param.name)) return NO_KINDS;
    const cached = this.ensured.get(param);
    if (cached) return cached;
    this.ensured.set(param, NO_KINDS); // recursion
    const body = (fn as { body?: ts.Node }).body;
    const fctx = this.fileCtx(fn.getSourceFile());
    const sym = this.symbolOf(param.name);
    if (!fctx || !sym || !body || !ts.isBlock(body) || this.isReassigned(sym)) return NO_KINDS;
    if ('asteriskToken' in fn && fn.asteriskToken) return NO_KINDS;
    const env = new Env();
    // Every parameter is untrusted: comparing two of them proves nothing.
    fn.parameters.forEach((p, i) => {
      const s = ts.isIdentifier(p.name) && this.symbolOf(p.name);
      const origin: TaintOrigin = { type: 'param', index: i, label: p.name.getText() };
      if (s) env.set(s, { origin, steps: [], sanitized: NO_KINDS, built: true }, true);
    });
    const ctx: RunCtx = { mode: 'summary', hits: [], returns: [], conditional: 0, fctx };
    const statements = body.statements;
    for (const [i, st] of statements.entries()) {
      if (ts.isIfStatement(st) && !st.elseStatement) {
        const g = this.analyzeGuard(st.expression, env, true);
        if (alwaysThrows(st.thenStatement)) {
          if (g && !(g.positive && g.strict)) this.applyGuard(g, env, st, ctx);
          continue;
        }
        // `if (isGood(x)) return; throw …`
        const rest = statements.slice(i + 1);
        if (g?.positive && g.strict && rest.some(alwaysThrows) && !rest.some(containsReturn))
          this.applyGuard(g, env, st, ctx);
      }
      if (containsReturn(st)) break;
      const checks = ts.isExpressionStatement(st)
        ? [st.expression]
        : ts.isVariableStatement(st)
          ? st.declarationList.declarations.flatMap((d) => d.initializer ?? [])
          : [];
      for (const c of checks) {
        const g = this.throwingGuard(c, env);
        if (g) this.applyGuard(g, env, st, ctx);
      }
    }
    const result = env.get(sym)?.sanitized ?? NO_KINDS;
    this.ensured.set(param, result);
    return result;
  }

  /** Whether a variable or parameter is assigned again after its declaration. */
  private isReassigned(sym: ts.Symbol): boolean {
    const sf = sym.valueDeclaration?.getSourceFile();
    if (!sf) return true;
    let assigned = this.reassigned.get(sf);
    if (!assigned) {
      const found = new Set<ts.Symbol>();
      const add = (n: ts.Node): void => {
        if (ts.isIdentifier(n)) {
          const s = ts.isShorthandPropertyAssignment(n.parent) ? this.symbolOf(n.parent) : this.symbolOf(n);
          if (s) found.add(s);
        } else if (ts.isObjectLiteralExpression(n) || ts.isArrayLiteralExpression(n)) {
          ts.forEachChild(n, add);
        } else if (ts.isPropertyAssignment(n)) add(n.initializer);
        else if (ts.isShorthandPropertyAssignment(n)) add(n.name);
        else if (ts.isSpreadElement(n) || ts.isSpreadAssignment(n) || ts.isParenthesizedExpression(n))
          add(n.expression);
        else if (ts.isBinaryExpression(n)) add(n.left);
      };
      const visit = (n: ts.Node): void => {
        if (
          ts.isBinaryExpression(n) &&
          n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
          n.operatorToken.kind <= ts.SyntaxKind.LastAssignment
        )
          add(n.left);
        else if (
          (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
          !ts.isVariableDeclarationList(n.initializer)
        )
          add(n.initializer);
        ts.forEachChild(n, visit);
      };
      visit(sf);
      this.reassigned.set(sf, (assigned = found));
    }
    return assigned.has(sym);
  }

  private comparisonGuard(e: ts.BinaryExpression, env: Env, positive: boolean): Guard | undefined {
    const op = e.operatorToken.kind;
    const sides = [
      [e.left, e.right],
      [e.right, e.left],
    ] as const;
    // `if (x.length > 100) return`: bounds the cost of a slow regular expression.
    const greater = op === ts.SyntaxKind.GreaterThanToken || op === ts.SyntaxKind.GreaterThanEqualsToken;
    if (greater || op === ts.SyntaxKind.LessThanToken || op === ts.SyntaxKind.LessThanEqualsToken) {
      const left = skipOuter(e.left);
      if (!ts.isPropertyAccessExpression(left) || left.name.text !== 'length') return undefined;
      return guard(
        this.guardTargets(left.expression, env, true),
        ['redos'],
        greater ? !positive : positive,
        'length limit',
      );
    }
    const eq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
    const neq =
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
    if (!eq && !neq) return undefined;
    const holds = eq ? positive : !positive;
    for (const [a, b] of sides) {
      // list.indexOf(x) === -1
      const call = skipOuter(a);
      if (
        ts.isCallExpression(call) &&
        ts.isPropertyAccessExpression(call.expression) &&
        call.expression.name.text === 'indexOf' &&
        /^-\s*1$/.test(skipOuter(b).getText())
      )
        return this.callGuard(call, env, !holds);
    }
    for (const [a, b] of sides) {
      // typeof x === 'string' → x cannot be an object (prevents operator injection)
      const sa = skipOuter(a);
      if (ts.isTypeOfExpression(sa) && stringValue(b))
        return guard(
          this.guardTargets(sa.expression, env),
          ['nosql', 'mass-assignment'],
          holds,
          'typeof check',
        );
    }
    for (const [a, b] of sides) {
      const constant = stringValue(b);
      if (constant === undefined && !this.isTrustedReference(b, env)) continue;
      const host = this.hostTargets(a, env);
      if (host.length) return this.hostGuard(a, host, env, holds, 'host comparison');
      const targets = this.guardTargets(a, env, true);
      if (!targets.length) continue;
      // `if (key === '__proto__') continue;` protects the branch where the key is NOT the constant.
      if (constant !== undefined && PROTO_KEYS.has(constant))
        return guard(targets, ['prototype-pollution'], !holds, `${constant} key check`);
      return guard(targets, this.allKinds, holds, 'comparison with a trusted value');
    }
    return undefined;
  }

  /** A variable or property that holds no untrusted data (`x === expected`). */
  private isTrustedReference(expr: ts.Expression, env: Env): boolean {
    const e = skipOuter(expr);
    if (ts.isIdentifier(e) && (e.text === 'undefined' || e.text === 'NaN')) return false;
    return (
      (ts.isIdentifier(e) || ts.isPropertyAccessExpression(e)) &&
      memberChain(e) !== undefined &&
      this.guardTargets(e, env).length === 0
    );
  }

  private callGuard(e: ts.CallExpression, env: Env, positive: boolean): Guard | undefined {
    const callee = skipOuter(e.expression);
    const name = ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : ts.isIdentifier(callee)
        ? callee.text
        : undefined;
    if (!name) return undefined;
    const arg = e.arguments[0];
    if (ts.isPropertyAccessExpression(callee)) {
      // LIST.some((allowed) => host === allowed)
      if (name === 'some' && arg) {
        const cb = skipOuter(arg);
        return ts.isArrowFunction(cb) && !ts.isBlock(cb.body)
          ? this.analyzeGuard(cb.body, env, positive)
          : undefined;
      }
      if (['startsWith', 'endsWith', 'includes', 'indexOf', 'match'].includes(name)) {
        const host = this.hostTargets(callee.expression, env);
        const targets = host.length ? host : this.guardTargets(callee.expression, env, true);
        if (targets.length)
          return name === 'match'
            ? urlKinds(this.regexGuard(arg, targets, positive), host.length > 0)
            : this.substringGuard(name, callee.expression, arg, targets, host.length > 0, env, positive);
      }
      if (name === 'test') {
        const host = arg ? this.hostTargets(arg, env) : [];
        const targets = host.length ? host : arg ? this.wholeTargets(arg, env) : [];
        if (this.regexLiteral(callee.expression))
          return urlKinds(this.regexGuard(callee.expression, targets, positive), host.length > 0);
      }
      if ((name === 'includes' || name === 'has' || name === 'indexOf') && arg) {
        const list = callee.expression;
        // BLOCKED.includes(key) / BLOCKED.has(key) with a blocklist containing '__proto__'.
        const direct = this.guardTargets(arg, env, true);
        if (direct.length && this.listHasProtoKey(list))
          return guard(direct, ['prototype-pollution'], !positive, `${name}() blocklist check`);
        const blocklist = /block|deny|denied|black|forbid|reserved|banned|bad|unsafe|dangerous|invalid/i.test(
          list.getText(),
        );
        const holds = blocklist ? !positive : positive;
        const host = this.hostTargets(arg, env);
        if (host.length) return this.hostGuard(arg, host, env, holds, `${name}()`);
        return guard(this.wholeTargets(arg, env), this.allKinds, holds, `${name}()`);
      }
    }
    if (VALIDATOR_FN.test(name)) {
      const fn = this.resolveFunction(e.expression);
      const facts = e.arguments.flatMap((a, i) =>
        fn && this.isWeakValidator(fn, i) ? [] : this.guardTargets(a, env),
      );
      const g = guard(facts, this.allKinds, positive, `${name}()`);
      e.arguments.forEach((a, i) => {
        if (!g || (fn && this.isWeakValidator(fn, i))) return;
        const host = this.hostTargets(a, env);
        g.facts = g.facts.filter((f) => !host.some((h) => h.sym === f.sym && h.path === f.path));
        g.facts.push(...host.map((h) => ({ ...h, kinds: ['ssrf', 'redirect'] as SinkKind[] })));
      });
      // The meaning of other names is unknown: `if (hasTraversal(x)) return` rejects bad input.
      if (g) g.strict = /^(is)?(allowed|valid|safe|trusted|whitelisted)/i.test(name);
      return g;
    }
    return undefined;
  }

  /** What `x.startsWith(…)`, `x.endsWith(…)` and `x.includes(…)` prove about a URL or path. */
  private substringGuard(
    name: string,
    receiver: ts.Expression,
    arg: ts.Expression | undefined,
    targets: GuardTarget[],
    isHost: boolean,
    env: Env,
    positive: boolean,
  ): Guard | undefined {
    const text = arg && this.constantString(skipOuter(arg));
    const description = `${name}() check`;
    if (name === 'startsWith') {
      if (isHost) return undefined;
      if (text === '/') {
        const g = guard(targets, ['redirect', 'ssrf'], positive, description);
        g?.facts.forEach((f) => (f.needsNoDoubleSlash = true));
        return g;
      }
      if (text === '//') {
        const g = guard(targets, [], !positive, description);
        g?.facts.forEach((f) => (f.noDoubleSlash = true));
        return g;
      }
      const kinds: SinkKind[] = [];
      // `https://example.com` without a delimiter also matches `https://example.com.evil.net`.
      if (text === undefined || FIXED_ORIGIN.test(text) || SAME_SITE_PATH.test(text))
        kinds.push('ssrf', 'redirect');
      const t = this.evalTaintOnly(receiver, env);
      // '/srv/files/../../etc/passwd' starts with '/srv/files/': the path must be normalized first.
      if (t && (t.normalized || (t.origin.type === 'param' && !t.built))) kinds.push('path');
      return kinds.length ? guard(targets, kinds, positive, description) : undefined;
    }
    if (name === 'endsWith') {
      const hostLike = isHost || /host|domain/i.test(receiver.getText());
      return hostLike && (text === undefined || text.startsWith('.'))
        ? guard(targets, ['ssrf', 'redirect'], positive, description)
        : undefined;
    }
    if (text?.includes('..')) return guard(targets, ['path'], !positive, description);
    if (text === '//') {
      const g = guard(targets, [], !positive, description);
      g?.facts.forEach((f) => (f.noDoubleSlash = true));
      return g;
    }
    return undefined;
  }

  private regexGuard(
    regex: ts.Expression | undefined,
    targets: GuardTarget[],
    positive: boolean,
  ): Guard | undefined {
    const re = regex && this.regexLiteral(regex);
    if (!re) return guard(targets, this.allKinds, positive, 'regular expression');
    const { start, end } = regexAnchors(re.source, re.flags);
    // An unanchored pattern finds bad input; passing it proves nothing about the rest of the string.
    // Rejecting every character outside a safe set is sound; rejecting selected characters is
    // not enough for SQL, shell, code or HTML.
    if (!start && !end) {
      const kinds: readonly SinkKind[] = /^\[\^[^\]]*\][+*]?$/.test(re.source)
        ? this.allKinds
        : ['path', 'redirect', 'log', 'prototype-pollution'];
      return guard(targets, kinds, !positive, 'blocklist pattern');
    }
    const urlOnly = guard(targets, ['ssrf', 'redirect'], positive, 'URL prefix pattern');
    if (start && REGEX_FIXED_HOST.test(re.source)) return urlOnly;
    if (start && REGEX_SAME_SITE.test(re.source))
      return guard(targets, ['redirect'], positive, 'relative path pattern');
    if (!start || !end || /(^|[^\\])\.[*+]|\\S[*+]/.test(re.source)) return undefined;
    return guard(targets, this.allKinds, positive, 'anchored pattern');
  }

  /** A regular expression literal, directly or through a `const`. */
  private regexLiteral(expr: ts.Expression): { source: string; flags: string } | undefined {
    let e = skipOuter(expr);
    if (ts.isIdentifier(e)) e = this.constInitializer(e) ?? e;
    if (!ts.isRegularExpressionLiteral(e)) return undefined;
    const end = e.text.lastIndexOf('/');
    return { source: e.text.slice(1, end), flags: e.text.slice(end + 1) };
  }

  /** Initializer of the project `const` that an identifier refers to, following imports. */
  private constInitializer(id: ts.Identifier): ts.Expression | undefined {
    const decl = this.resolvedSymbol(id)?.valueDeclaration;
    if (
      !decl ||
      !ts.isVariableDeclaration(decl) ||
      !decl.initializer ||
      !(ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const)
    )
      return undefined;
    return skipOuter(decl.initializer);
  }

  private resolvedSymbol(node: ts.Node): ts.Symbol | undefined {
    const sym = this.symbolOf(node);
    if (!sym || !(sym.flags & ts.SymbolFlags.Alias)) return sym;
    try {
      return this.checker.getAliasedSymbol(sym);
    } catch {
      return undefined;
    }
  }

  /**
   * A project validator that only searches for a substring in its parameter
   * (`isAllowed = (u) => u.includes('example.com')`), which any attacker URL can contain.
   */
  private isWeakValidator(fn: ts.FunctionLikeDeclaration, index: number): boolean {
    const param = fn.parameters[index];
    if (!param || !ts.isIdentifier(param.name) || !fn.body) return false;
    const cached = this.weakValidators.get(param);
    if (cached !== undefined) return cached;
    const sym = this.symbolOf(param.name);
    let weak = 0;
    let strong = 0;
    const negated = (n: ts.Node) => {
      let p = n.parent;
      while (ts.isParenthesizedExpression(p)) p = p.parent;
      return ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken;
    };
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && this.symbolOf(n) === sym) {
        const p = n.parent;
        if (ts.isTypeOfExpression(p) || ts.isPrefixUnaryExpression(p)) return;
        if (ts.isPropertyAccessExpression(p) && p.expression === n) {
          if (p.name.text === 'length') return;
          const call = ts.isCallExpression(p.parent) && p.parent.expression === p ? p.parent : undefined;
          const text = call?.arguments[0] && this.constantString(skipOuter(call.arguments[0]));
          const substring = ['includes', 'indexOf', 'endsWith'].includes(p.name.text);
          const openPrefix =
            p.name.text === 'startsWith' &&
            text !== undefined &&
            /^https?:/.test(text) &&
            !FIXED_ORIGIN.test(text);
          if (call && (substring || openPrefix) && !negated(call) && !text?.includes('..')) weak++;
          else strong++;
          return;
        }
        if (
          ts.isCallExpression(p) &&
          ts.isPropertyAccessExpression(p.expression) &&
          p.expression.name.text === 'test'
        ) {
          const re = this.regexLiteral(p.expression.expression);
          const anchors = re && regexAnchors(re.source, re.flags);
          if (anchors && !anchors.start && !anchors.end && !negated(p)) weak++;
          else strong++;
          return;
        }
        strong++;
        return;
      }
      ts.forEachChild(n, visit);
    };
    visit(fn.body);
    const result = weak > 0 && strong === 0;
    this.weakValidators.set(param, result);
    return result;
  }

  /** `u.hostname` / `new URL(u).host`: the untrusted URL whose host is being checked. */
  private hostTargets(expr: ts.Expression, env: Env): GuardTarget[] {
    let e = skipOuter(expr);
    if (
      ts.isCallExpression(e) &&
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'toLowerCase'
    )
      e = skipOuter(e.expression.expression);
    let base: ts.Expression | undefined;
    // `const host = new URL(u).hostname` / `const { hostname } = new URL(u)`
    let copied = ts.isIdentifier(e);
    if (ts.isIdentifier(e)) {
      base = this.destructuredHost(e);
      if (!base) e = this.constInitializer(e) ?? e;
    }
    if (!base) {
      if (!ts.isPropertyAccessExpression(e) || !HOST_PROPS.has(e.name.text)) return [];
      base = skipOuter(e.expression);
    }
    const out: GuardTarget[] = [];
    if (ts.isIdentifier(base)) {
      out.push(...this.guardTargets(base, env, true).filter((t) => !env.get(t.sym)?.shape));
      const init = this.constInitializer(base);
      if (init) [base, copied] = [init, true];
    }
    if (ts.isNewExpression(base) && base.arguments?.[0] && /URL$/.test(base.expression.getText()))
      out.push(...this.guardTargets(base.arguments[0], env));
    // The copy says nothing about a variable that was assigned a new value in between.
    return copied ? out.filter((t) => t.path !== undefined || !this.isReassigned(t.sym)) : out;
  }

  /** `u` for `hostname` in `const { hostname } = u`. */
  private destructuredHost(id: ts.Identifier): ts.Expression | undefined {
    const el = this.symbolOf(id)?.valueDeclaration;
    if (!el || !ts.isBindingElement(el) || !ts.isObjectBindingPattern(el.parent)) return undefined;
    const decl = el.parent.parent;
    const prop = el.propertyName ? propName(el.propertyName) : id.text;
    if (!prop || !HOST_PROPS.has(prop) || !ts.isVariableDeclaration(decl) || !decl.initializer)
      return undefined;
    return ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const ? skipOuter(decl.initializer) : undefined;
  }

  /** A host check: the URL is safe to contact, and a variable holding only the host is safe everywhere. */
  private hostGuard(
    expr: ts.Expression,
    host: GuardTarget[],
    env: Env,
    positive: boolean,
    description: string,
  ): Guard | undefined {
    const g = guard(host, ['ssrf', 'redirect'], positive, description);
    const own = guard(this.guardTargets(expr, env, true), this.allKinds, positive, description);
    if (g && own) g.facts.push(...own.facts);
    return g;
  }

  /**
   * Variables whose whole value is `expr`. A check on a part of a value
   * (`new URL(u).protocol`, `path.extname(f)`) does not make the value safe.
   */
  private wholeTargets(expr: ts.Expression, env: Env): GuardTarget[] {
    const e = skipOuter(expr);
    if (ts.isCallExpression(e)) {
      const callee = skipOuter(e.expression);
      if (ts.isIdentifier(callee) && callee.text === 'String' && e.arguments[0])
        return this.wholeTargets(e.arguments[0], env);
      return ts.isPropertyAccessExpression(callee) &&
        /^(trim|toString|toLowerCase|toUpperCase)$/.test(callee.name.text)
        ? this.wholeTargets(callee.expression, env)
        : [];
    }
    const direct = ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e);
    return this.guardTargets(e, env, direct);
  }

  /**
   * Untrusted variables referenced in `expr`. For request objects the target is the property that was
   * read (`req.body.email`), so checking one field does not clear the others. When `direct`, only the
   * whole expression counts, not its parts.
   */
  private guardTargets(expr: ts.Expression, env: Env, direct = false): GuardTarget[] {
    const out: GuardTarget[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
        const root = rootIdentifier(n);
        const sym = root && this.symbolOf(root);
        const t = sym && env.get(sym);
        if (sym && t?.shape) {
          const chain = memberChain(n);
          if (chain && !chain.includes('()')) out.push({ sym, path: chain.slice(1).join('.') });
          return;
        }
        if (direct) return;
      }
      if (ts.isIdentifier(n)) {
        const sym = this.symbolOf(n);
        if (sym && env.get(sym)) out.push({ sym });
        return;
      }
      if (!direct) ts.forEachChild(n, visit);
    };
    visit(skipOuter(expr));
    return out;
  }

  /** Taint of a variable without evaluating anything (used while reading conditions). */
  private evalTaintOnly(expr: ts.Expression, env: Env): Taint | undefined {
    const e = skipOuter(expr);
    const sym = ts.isIdentifier(e) ? this.symbolOf(e) : undefined;
    return sym && env.get(sym);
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
      env.set(sym, value, isDeclaration || ctx.conditional === 0, isDeclaration);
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
      const state = chain && responseStateKey(chain);
      if (state) {
        // res.locals.x = untrusted: later reads of res.locals.x in any handler are untrusted.
        if (
          t &&
          !t.shape &&
          t.origin.type === 'source' &&
          !isStoredOrigin(t) &&
          !this.discoveredAttributes.has(state)
        )
          this.discoveredAttributes.set(
            state,
            this.withStep(
              derived(t),
              this.step(e, ctx.fctx, 'propagation', `stored in \`${chain.join('.')}\``),
            ),
          );
        return;
      }
      const root = chain && chain[0] !== 'this' ? rootIdentifier(e) : undefined;
      const sym = root && this.symbolOf(root);
      if (!sym) return;
      const current = env.get(sym);
      const prop = ts.isPropertyAccessExpression(e) ? e.name.text : stringValue(e.argumentExpression);
      // req.x = untrusted (in middleware or a handler): later reads of req.x anywhere are untrusted.
      if (current?.shape === 'request' && chain!.length === 2 && prop !== undefined) {
        if (
          t &&
          !t.shape &&
          !isStoredOrigin(t) &&
          !REQUEST_TAINTED_PROPS.has(prop) &&
          !this.discoveredAttributes.has(prop)
        )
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
    if (t.closed) return undefined;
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
          [
            'Body',
            'Query',
            'Param',
            'Args',
            'Headers',
            'UploadedFile',
            'UploadedFiles',
            'Ip',
            'HostParam',
          ].includes(name)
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

    // AWS Lambda handlers behind API Gateway, a function URL or an ALB.
    const handlerName = fnName ?? exportsName(fn);
    if (
      /APIGateway\w*Event|LambdaFunctionURLEvent|ALBEvent/.test(params[0]!.type?.getText(fctx.sf) ?? '') ||
      (handlerName === 'handler' && (exported || !fnName) && /^_?(event|evt)$/.test(paramName(0)))
    ) {
      req(0, paramName(0) || 'event');
      return seeds;
    }
    // GraphQL resolvers: { Query: { user(parent, args) {…} } }
    if (params.length >= 2 && isGraphqlResolver(fn)) {
      value(1, 'GraphQL arguments', 'http');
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
      if (method && event && EMITTER_LISTEN.has(method)) {
        const args = this.eventArguments(parent.expression, event);
        for (const [i, t] of args) if (params[i]) seeds.set(i, t);
        if (seeds.size) return seeds;
      }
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
        eventWrites: [],
      };
      const ret = this.analyzeFunction(fn, new Env(), ctx, seeds);
      const summary: Summary = { hits: ctx.hits };
      if (ctx.callbacks!.length) summary.callbacks = ctx.callbacks!;
      if (ctx.eventWrites!.length) summary.eventWrites = ctx.eventWrites!;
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
      if (expr.text === 'Astro' && ctx.fctx.file.endsWith('.astro'))
        return this.sourceTaint(expr, ctx.fctx, 'Astro', 'http', { shape: 'request' });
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
      return t && this.builtString(expr, t, ctx);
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
      const g = this.analyzeGuard(expr.condition, env, true);
      // `ALLOWED.includes(x) ? x : 'default'`
      const branch = (e: ts.Expression, holds: boolean) => {
        const scope = g?.strict && g.positive === holds ? new Env(env) : env;
        if (g && scope !== env) this.applyGuard(g, scope, expr, ctx);
        return this.evalExpr(e, scope, ctx);
      };
      return union(branch(expr.whenTrue, true), branch(expr.whenFalse, false));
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
      return t && { ...derived(t), collection: true };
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
      const state = this.responseState(chain, expr, ctx);
      if (state) return state;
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
      if (prop === undefined && !this.hasNullPrototype(expr.expression))
        protoT = this.protoRefTaint(expr.argumentExpression, keyT, ctx);
    }
    if (!objT) return protoT;
    if (prop === undefined) return union(objT.shape ? undefined : { ...objT, whole: false }, protoT);
    if (prop === 'length') return undefined;
    const t = this.memberTaint(objT, prop, expr, ctx.fctx);
    const root = t && chain ? rootIdentifier(expr) : undefined;
    const sym = root && this.symbolOf(root);
    const checked = sym ? env.guardedKinds(sym, chain!.slice(1).join('.')) : [];
    return t && checked.length ? { ...t, sanitized: new Set([...t.sanitized, ...checked]) } : t;
  }

  /** `res.locals.x`, or `res.locals` with only the properties known to hold untrusted data. */
  private responseState(chain: string[], expr: ts.Expression, ctx: RunCtx): Taint | undefined {
    const attrs = this.opts.heap?.requestAttributes;
    if (!attrs?.size) return undefined;
    const read = (t: Taint) =>
      this.withStep(t, this.step(expr, ctx.fctx, 'propagation', `read from \`${chain.join('.')}\``));
    const key = responseStateKey(chain);
    if (key) {
      const t = attrs.get(key);
      return t && read(t);
    }
    if (chain.length !== 2) return undefined;
    const prefix = responseStateKey([...chain, ''])!;
    if (!prefix) return undefined;
    const fields = new Map<string, Taint>();
    for (const [k, t] of attrs) if (k.startsWith(prefix)) fields.set(k.slice(prefix.length), read(t));
    const t = objectTaint(fields);
    return t && { ...t, closed: true };
  }

  /** `const o = Object.create(null)`: `o['__proto__']` is an ordinary property. */
  private hasNullPrototype(expr: ts.Expression): boolean {
    const e = skipOuter(expr);
    const init = ts.isIdentifier(e) ? this.constInitializer(e) : undefined;
    return (
      !!init &&
      ts.isCallExpression(init) &&
      memberChain(init.expression)?.join('.') === 'Object.create' &&
      init.arguments[0]?.kind === ts.SyntaxKind.NullKeyword
    );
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
      const merged = t && this.builtString(expr, t, ctx);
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
      return t && this.builtString(expr, t, ctx);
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
        let arg = n.arguments[index] && skipOuter(n.arguments[index]!);
        // merge(target[key] || {}, value)
        if (
          arg &&
          ts.isBinaryExpression(arg) &&
          (arg.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
            arg.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
        )
          arg = skipOuter(arg.left);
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

  /** Result of a concatenation or template with an untrusted part. */
  private builtString(expr: ts.Expression, t: Taint, ctx: RunCtx): Taint {
    let out: Taint = { ...derived(t), built: true };
    if (out.stored) {
      const text = expr.getText(ctx.fctx.sf);
      if (/<[a-z!/]/i.test(text)) {
        delete out.stored;
        const html = (k: SinkKind) => k === 'xss-server' || k === 'xss-react';
        out = this.withStep(
          { ...out, sanitized: new Set(this.allKinds.filter((k) => !html(k))) },
          this.step(expr, ctx.fctx, 'propagation', 'inserted into HTML markup'),
        );
      } else if (SQL_TEXT.test(text) && SQL_QUOTED_VALUE.test(text)) {
        // Inside quotes the value is a string; unquoted ones are almost always numeric ids.
        out = this.withStep(
          { ...out, sanitized: new Set([...out.sanitized].filter((k) => k !== 'sql')) },
          this.step(expr, ctx.fctx, 'propagation', 'inserted into a quoted SQL value'),
        );
      }
    }
    return this.fixedOrigin(expr, out, ctx);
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

  private evalArg(
    arg: ts.Expression,
    env: Env,
    ctx: RunCtx,
    callbackSeed?: Map<number, Taint>,
  ): Taint | undefined {
    const a = skipOuter(arg);
    if ((ts.isArrowFunction(a) || ts.isFunctionExpression(a)) && callbackSeed) {
      this.analyzeFunction(a, env, ctx, callbackSeed);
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
    const c = resolveCallee(call.expression, ctx.fctx.imports);
    const rows =
      c && isDatabaseRead(c) && !this.resolveFunction(call.expression)
        ? this.databaseValue(call, c, ctx)
        : undefined;
    const argTs = call.arguments.map((a, i) => {
      let seed: Map<number, Taint> | undefined;
      if (elementSeed && i === 0 && method !== 'reduce') seed = new Map([[0, elementSeed]]);
      // db.query(sql, (err, rows) => …)
      else if (rows && i > 0 && i === call.arguments.length - 1) seed = new Map([[1, rows]]);
      return this.evalArg(a, env, ctx, seed);
    });
    const indirect = this.evalIndirectCall(call, callee, argTs, env, ctx);
    if (indirect) return indirect.result;
    this.checkRedos(call, callee, method, recvT, argTs, ctx);
    this.trackEvents(call, callee, method, argTs, ctx);
    if ((method === 'push' || method === 'unshift') && ts.isPropertyAccessExpression(callee))
      this.addToArray(callee.expression, argTs, env);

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

    // Vue Router (auto-imported by Nuxt): only query, params, hash and path carry user input.
    if (
      c?.path.join('.') === 'useRoute' &&
      (c.module ? /^(vue-router|#imports|#app)$/.test(c.module) : ctx.fctx.file.endsWith('.vue'))
    )
      return this.sourceTaint(call, ctx.fctx, 'useRoute()', 'browser', { shape: 'request' });

    const anyArg = () => argTs.reduce<Taint | undefined>((acc, t) => union(acc, t), undefined);

    if (c) {
      const sanitizer = this.sanitizers.find((s) => s.match(c));
      if (sanitizer) {
        const t = anyArg();
        if (!t || sanitizer.kinds === 'all') return undefined;
        const sanitized = new Set(t.sanitized);
        for (const k of sanitizer.kinds) sanitized.add(k);
        // An encoded database value stays clean when it is placed in markup.
        const encoded = sanitizer.kinds.includes('xss-server') ? { stored: undefined } : {};
        return {
          ...t,
          ...encoded,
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
        if (t && this.isRestrictiveParse(call, c)) return undefined;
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
      if (!t) return undefined;
      const out: Taint = { ...t, whole: false, shape: undefined };
      delete out.normalized;
      if (c.module === 'path' || c.module === 'fs') out.normalized = true;
      if (c.chain.join('.') === 'JSON.stringify') out.sanitized = new Set([...t.sanitized, 'log']);
      return out;
    }
    if (rows) return rows;
    if (method && recvT && !recvT.shape && PROPAGATING_METHODS.has(method)) {
      const out: Taint = { ...recvT, whole: false };
      if (/^(join|toString|pop|shift|find|at|get)$/.test(method)) delete out.collection;
      if (method === 'join') out.built = true;
      const removed = method.startsWith('replace') ? this.replacementSanitizes(call) : [];
      if (removed.length) out.sanitized = new Set([...recvT.sanitized, ...removed]);
      return out;
    }
    if (method === 'then' && recvT) return recvT;
    if (c && looksLikeStringHelper(c)) {
      const t = anyArg();
      if (!t) return undefined;
      const name = `${c.module}${c.path.length ? ` (${c.path.join('.')})` : ''}`;
      return this.withStep(
        { ...derived(t), assumed: name },
        this.step(call, ctx.fctx, 'propagation', `assumed to be returned by ${name}`),
      );
    }
    return undefined;
  }

  /** `fn.call(self, a)` and `fn.apply(self, [a])`: analyzed as `fn(a)`. */
  private evalIndirectCall(
    call: ts.CallExpression,
    callee: ts.Expression,
    argTs: Array<Taint | undefined>,
    env: Env,
    ctx: RunCtx,
  ): { result: Taint | undefined } | undefined {
    if (!ts.isPropertyAccessExpression(callee) || !/^(call|apply)$/.test(callee.name.text)) return undefined;
    const target = callee.expression;
    const c = resolveCallee(target, ctx.fctx.imports);
    const fn = this.resolveFunction(target);
    if (!c && !fn) return undefined;
    let args: readonly ts.Expression[] = call.arguments.slice(1);
    let taints = argTs.slice(1);
    const list = args[0] && skipOuter(args[0]);
    if (callee.name.text === 'apply' && list && ts.isArrayLiteralExpression(list)) {
      args = [...list.elements];
      taints = args.map((a) => this.evalExpr(a, env, ctx));
    }
    if (c) this.checkSinks(call, c, taints, env, ctx, args);
    return fn ? { result: this.applySummaries(call, fn, taints, ctx) } : undefined;
  }

  /** `list.push(untrusted)` on a local array. */
  private addToArray(receiver: ts.Expression, argTs: Array<Taint | undefined>, env: Env): void {
    const added = argTs.reduce<Taint | undefined>(
      (acc, t) => union(acc, t && !t.shape ? derived(t) : undefined),
      undefined,
    );
    const e = skipOuter(receiver);
    if (!added || !ts.isIdentifier(e)) return;
    const sym = this.symbolOf(e);
    const decl = sym?.valueDeclaration;
    if (!sym || !decl || !(ts.isVariableDeclaration(decl) || ts.isParameter(decl))) return;
    const init = decl.initializer && skipOuter(decl.initializer);
    const isArray =
      (init && ts.isArrayLiteralExpression(init)) ||
      /\[\]$|^(Readonly)?Array</.test(decl.type?.getText() ?? '');
    if (isArray) env.set(sym, { ...added, collection: true }, false);
  }

  /** Values returned by a database read: only relevant once they are placed in HTML. */
  private databaseValue(call: ts.CallExpression, c: ResolvedCallee, ctx: RunCtx): Taint {
    return this.sourceTaint(call, ctx.fctx, `${c.chain.join('.')}() result`, 'stored', {
      sanitized: new Set(this.allKinds),
      stored: true,
    });
  }

  /** `z.string().uuid().parse(x)`, or the same through a `const` schema. */
  private isRestrictiveParse(call: ts.CallExpression, c: ResolvedCallee): boolean {
    if (isRestrictiveSchema(c.chain)) return true;
    const callee = skipOuter(call.expression);
    const base = ts.isPropertyAccessExpression(callee) ? skipOuter(callee.expression) : undefined;
    const init = base && ts.isIdentifier(base) ? this.constInitializer(base) : undefined;
    const chain = init && memberChain(init);
    return !!chain && isRestrictiveSchema(chain);
  }

  /** Sinks that `x.replace(/pattern/g, '…')` makes the result safe for. */
  private replacementSanitizes(call: ts.CallExpression): readonly SinkKind[] {
    const re = call.arguments[0] && this.regexLiteral(call.arguments[0]);
    const replacement = stringValue(call.arguments[1]);
    if (!re?.flags.includes('g') || replacement === undefined || !/^[\w-]*$/.test(replacement)) return [];
    // Keeps only letters, digits, `_` and `-`.
    if (/^\[\^(\\[wd]|a-z|A-Z|0-9|_|\\?-)+\][+*]?$/.test(re.source)) return this.allKinds;
    return /\\[nrs]/.test(re.source) ? ['log'] : [];
  }

  /** A regular expression with exponential backtracking matched against untrusted input. */
  private checkRedos(
    call: ts.CallExpression,
    callee: ts.Expression,
    method: string | undefined,
    recvT: Taint | undefined,
    argTs: Array<Taint | undefined>,
    ctx: RunCtx,
  ): void {
    if (!method || !ts.isPropertyAccessExpression(callee)) return;
    const onRegex = method === 'test' || method === 'exec';
    const onString = ['match', 'matchAll', 'replace', 'replaceAll', 'search', 'split'].includes(method);
    const t = onRegex ? argTs[0] : onString ? recvT : undefined;
    if (!t || t.shape || t.sanitized.has('redos')) return;
    const pattern = onRegex ? callee.expression : call.arguments[0];
    const re = pattern && this.regexLiteral(pattern);
    if (!re || !hasExponentialBacktracking(re.source, re.flags)) return;
    const label = `the regular expression /${re.source.slice(0, 60)}/`;
    this.recordHit(
      {
        rule: TAINT_RULES.redos,
        kind: 'redos',
        node: call,
        file: ctx.fctx.file,
        sf: ctx.fctx.sf,
        taint: this.withSink(t, call, ctx, label),
        sinkLabel: label,
        interprocedural: false,
      },
      ctx,
    );
  }

  /** `emitter.emit(event, untrusted)` and named listeners `emitter.on(event, listener)`. */
  private trackEvents(
    call: ts.CallExpression,
    callee: ts.Expression,
    method: string | undefined,
    argTs: Array<Taint | undefined>,
    ctx: RunCtx,
  ): void {
    const event = stringValue(call.arguments[0]);
    if (!method || event === undefined || !ts.isPropertyAccessExpression(callee)) return;
    if (method === 'emit') {
      const emitter = this.emitterSymbol(callee);
      if (!emitter) return;
      argTs.slice(1).forEach((t, i) => {
        if (!t || t.shape || isStoredOrigin(t)) return;
        const step = this.step(call, ctx.fctx, 'propagation', `emitted with event \`${event}\``);
        this.recordEvent({ emitter, key: `${event}:${i}`, taint: this.withStep(derived(t), step) }, ctx);
      });
      return;
    }
    if (!EMITTER_LISTEN.has(method) || !call.arguments[1]) return;
    const args = this.eventArguments(callee, event);
    if (!args.size) return;
    const listener = skipOuter(call.arguments[1]);
    if (ts.isArrowFunction(listener) || ts.isFunctionExpression(listener)) return; // seeded in entrySeeds
    const fn = this.resolveFunction(listener);
    if (!fn) return;
    const taints = fn.parameters.map((_, i) => args.get(i));
    this.applySummaries(call, fn, taints, ctx);
  }

  private recordEvent(flow: EventFlow, ctx: RunCtx): void {
    const { emitter, key, taint } = flow;
    if (taint.origin.type === 'param') {
      if (!ctx.eventWrites?.some((w) => w.emitter === emitter && w.key === key)) ctx.eventWrites?.push(flow);
      return;
    }
    if (this.opts.heap?.events.get(emitter)?.has(key)) return;
    const args = this.discoveredEvents.get(emitter) ?? new Map<string, Taint>();
    this.discoveredEvents.set(emitter, args);
    if (!args.has(key)) args.set(key, taint);
  }

  /** The variable or field holding an in-process emitter. Sockets are excluded: `emit` sends to the peer. */
  private emitterSymbol(callee: ts.Expression): ts.Symbol | undefined {
    const e = skipOuter(callee);
    if (!ts.isPropertyAccessExpression(e)) return undefined;
    const receiver = skipOuter(e.expression);
    if (receiver.kind === ts.SyntaxKind.ThisKeyword) {
      const cls = enclosingClass(e);
      return cls?.name && this.symbolOf(cls.name);
    }
    const name = ts.isPropertyAccessExpression(receiver) ? receiver.name : receiver;
    if (!ts.isIdentifier(name) || /ws|socket|^io$|client|conn|peer|channel/i.test(name.text))
      return undefined;
    return this.resolvedSymbol(name);
  }

  private eventArguments(callee: ts.Expression, event: string): Map<number, Taint> {
    const out = new Map<number, Taint>();
    if (!this.opts.heap?.events.size) return out;
    const emitter = this.emitterSymbol(callee);
    const args = emitter && this.opts.heap.events.get(emitter);
    for (const [key, t] of args ?? []) {
      const split = key.lastIndexOf(':');
      if (key.slice(0, split) === event) out.set(Number(key.slice(split + 1)), t);
    }
    return out;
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
      for (const ev of summary.eventWrites ?? [])
        this.recordEvent({ ...ev, taint: this.combine(argT, callStep, ev.taint) }, ctx);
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
    if (t.origin.type !== 'source' || isStoredOrigin(t) || this.opts.heap?.classFields.get(cls)?.has(field))
      return;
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
    if (inner.normalized) t.normalized = true;
    if (inner.built) t.built = true;
    const assumed = outer.assumed ?? inner.assumed;
    if (assumed) t.assumed = assumed;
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
    args: readonly ts.Expression[] = call.arguments ?? [],
  ): void {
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
          if (spec.kind === 'log' && !t.built) continue; // objects are printed escaped
          if (spec.kind === 'xss-server' && t.collection) continue; // serialized as JSON
          this.recordHit(
            {
              ...(spec.confidence ? { confidence: spec.confidence } : {}),
              ...(spec.note ? { note: spec.note } : {}),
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
        // Values stored by an update operator are data, not query conditions.
        if (key && /^\$(set|setOnInsert|push|addToSet|unset|inc)$/.test(key)) continue;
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
          if (t && !t.shape && (t.stored || !t.sanitized.has('xss-react'))) {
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
    // HTML assembled from a database value: the same sink, but a different risk.
    if (isStoredOrigin(hit.taint)) {
      if (hit.kind === 'xss-server' || hit.kind === 'xss-react')
        hit = { ...hit, rule: TAINT_RULES.storedXss };
      else if (hit.kind === 'sql')
        hit = {
          ...hit,
          confidence: 'low',
          note: 'the value was read from the database (second-order injection)',
        };
    }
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

const EMITTER_LISTEN = new Set(['on', 'once', 'addListener', 'prependListener']);
const PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

interface GuardTarget {
  sym: ts.Symbol;
  /** Property path below a request object (`body.email`); absent for plain variables. */
  path?: string;
}

interface GuardFact extends GuardTarget {
  kinds: SinkKind[];
  needsNoDoubleSlash?: boolean;
  noDoubleSlash?: boolean;
}

const HOST_PROPS = new Set(['host', 'hostname', 'origin']);

/** A pattern matched against the host of a URL only makes the URL safe to contact. */
function urlKinds(g: Guard | undefined, isHost: boolean): Guard | undefined {
  if (!g || !isHost) return g;
  const url = (k: SinkKind) => k === 'ssrf' || k === 'redirect';
  return { ...g, facts: g.facts.map((f) => ({ ...f, kinds: f.kinds.filter(url) })) };
}

interface Guard {
  facts: GuardFact[];
  /** The facts hold when the condition is true (`positive`) or when it is false. */
  positive: boolean;
  /** The facts hold in that outcome only. Otherwise the polarity is a guess from a function name. */
  strict: boolean;
  description: string;
}

function guard(
  targets: readonly GuardTarget[],
  kinds: readonly SinkKind[],
  positive: boolean,
  description: string,
): Guard | undefined {
  if (!targets.length) return undefined;
  return { facts: targets.map((t) => ({ ...t, kinds: [...kinds] })), positive, strict: true, description };
}

/**
 * Combines the operands of `&&` / `||`. With `conjunction`, the condition being true means both
 * operands are true; otherwise the condition being false means both are false.
 */
function joinGuards(l: Guard, r: Guard, conjunction: boolean): Guard {
  const both = {
    strict: l.strict && r.strict,
    description: `${l.description}, ${r.description}`,
  };
  // Both facts hold at once: `isUrl(x) && x.startsWith('/')`, `!a(x) || !b(x)` when false.
  const agrees = (g: Guard) => g.positive === conjunction || !g.strict;
  if (agrees(l) && agrees(r)) return { ...both, facts: [...l.facts, ...r.facts], positive: conjunction };
  // Only one of the two holds (`x === 'a' || x === 'b'`): keep what both prove about the same value.
  if (l.positive === r.positive)
    return {
      ...both,
      positive: l.positive,
      facts: l.facts.flatMap((f) => {
        const other = r.facts.find((o) => o.sym === f.sym && o.path === f.path);
        return other ? [{ ...f, kinds: f.kinds.filter((k) => other.kinds.includes(k)) }] : [];
      }),
    };
  return agrees(l) ? l : r;
}

/** Whether every top-level alternative of a pattern is tied to the start / end of the input. */
function regexAnchors(source: string, flags: string): { start: boolean; end: boolean } {
  if (flags.includes('m')) return { start: false, end: false };
  const alternatives: string[] = [''];
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]!;
    if (ch === '\\') {
      alternatives[alternatives.length - 1] += ch + (source[++i] ?? '');
      continue;
    }
    if (ch === '[') inClass = true;
    else if (ch === ']') inClass = false;
    else if (!inClass && ch === '(') depth++;
    else if (!inClass && ch === ')') depth--;
    if (ch === '|' && depth === 0 && !inClass) alternatives.push('');
    else alternatives[alternatives.length - 1] += ch;
  }
  return {
    start: alternatives.every((a) => a.startsWith('^')),
    end: alternatives.every((a) => /(^|[^\\])(\\\\)*\$$/.test(a)),
  };
}

/** `^https:\/\/example\.com\/`: scheme and host are fixed and the host is delimited. */
const REGEX_FIXED_HOST = /^\^https\??:(\\?\/){2}([\w\-()|?:]|\\?\.(?![*+]))+(\\?\/|\$|\((\?:)?(\\?\/|\$))/;
/** `^\/[^/]` or `^\/(?!\/)`: a path on the current site. */
const REGEX_SAME_SITE = /^\^\\?\/(\[\^[^\]]*\/|\(\?!\\?\/|\w)/;

/**
 * `scheme://authority` followed by a path, query or fragment delimiter. The
 * authority may not contain `@` (userinfo tricks) or `\\` (treated as `/` by URL
 * parsers, so it is accepted as a delimiter, not as part of the host).
 */
/** `/x…`: a path on the current origin. A second `/` or `\\` would make it protocol-relative. */
const SAME_SITE_PATH = /^\/[^/\\\s]/;

const FIXED_ORIGIN = /^[a-z][a-z0-9+.-]*:\/\/[^/?#\\@\s]+[/?#\\]/i;

const SQL_TEXT = /\b(select|insert|update|delete|from|where|values|set)\b/i;
/** `'${x}'`, `'%${x}`, or `"… '" + x`. */
const SQL_QUOTED_VALUE = /'%?(\$\{|["`]\s*\+)/;

const isStoredOrigin = (t: Taint) => t.origin.type === 'source' && t.origin.kind === 'stored';

/** `res.locals.x` (Express) and `ctx.state.x` (Koa): per-request state shared between middleware. */
function responseStateKey(chain: readonly string[]): string | undefined {
  if (chain.length !== 3) return undefined;
  if (/^(res|response|resp)$/.test(chain[0]!) && chain[1] === 'locals') return `locals.${chain[2]}`;
  if (/^(ctx|context|c)$/.test(chain[0]!) && chain[1] === 'state') return `state.${chain[2]}`;
  return undefined;
}

/** The class whose `this` is in scope at `node` (arrow functions inherit `this`; other functions do not). */
function enclosingClass(node: ts.Node): ts.ClassLikeDeclaration | undefined {
  for (let n = node.parent; n; n = n.parent) {
    if (ts.isClassLike(n)) return n;
    if (isFunctionLike(n) && !ts.isArrowFunction(n) && !ts.isClassLike(n.parent)) return undefined;
  }
  return undefined;
}

/** `x`, `x !== undefined`, `x != null`, `x !== ''` or `typeof x === …` for one of `syms`. */
function isPresenceTest(
  expr: ts.Expression,
  syms: ReadonlySet<ts.Symbol>,
  symbolOf: (n: ts.Node) => ts.Symbol | undefined,
): boolean {
  let e = skipOuter(expr);
  while (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
    e = skipOuter(e.operand);
  if (ts.isBinaryExpression(e)) {
    if (!/^(undefined|null|''|""|'\w+'|"\w+")$/.test(e.right.getText())) return false;
    const typeOf = ts.isTypeOfExpression(skipOuter(e.left));
    if (!typeOf && /^['"]\w/.test(e.right.getText())) return false;
    e = skipOuter(e.left);
    if (ts.isTypeOfExpression(e)) e = skipOuter(e.expression);
  }
  const root = rootIdentifier(e);
  const sym = root && symbolOf(root);
  return !!sym && syms.has(sym);
}

/** `throw`, `process.exit()`, or a block that ends in one and cannot return before it. */
function alwaysThrows(st: ts.Statement): boolean {
  if (ts.isThrowStatement(st)) return true;
  if (ts.isExpressionStatement(st)) return blockTerminates(st);
  const last = ts.isBlock(st) ? st.statements[st.statements.length - 1] : undefined;
  return !!last && alwaysThrows(last) && !containsReturn(st);
}

function containsReturn(node: ts.Node): boolean {
  if (ts.isReturnStatement(node)) return true;
  if (isFunctionLike(node) || ts.isClassLike(node)) return false;
  return ts.forEachChild(node, (n) => containsReturn(n) || undefined) ?? false;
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

/** `exports.handler = fn` / `module.exports.handler = fn` → `handler`. */
function exportsName(fn: ts.FunctionLikeDeclaration): string | undefined {
  const p = fn.parent;
  if (!p || !ts.isBinaryExpression(p) || p.right !== fn) return undefined;
  const chain = memberChain(p.left);
  return chain && /^(module\.)?exports\.\w+$/.test(chain.join('.')) ? chain[chain.length - 1] : undefined;
}

function isGraphqlResolver(fn: ts.FunctionLikeDeclaration): boolean {
  const prop = ts.isMethodDeclaration(fn) ? fn : fn.parent;
  const type = prop?.parent?.parent;
  return (
    !!type &&
    ts.isObjectLiteralExpression(prop.parent) &&
    ts.isPropertyAssignment(type) &&
    /^(Query|Mutation|Subscription)$/.test(propName(type.name) ?? '')
  );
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
