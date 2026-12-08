/**
 * Runtime for user-defined rules (`rules.custom`): converts declarative rule
 * definitions into rule metadata, taint sinks/sanitizers and call checks.
 */
import ts from 'typescript';
import type { CustomRule } from '../../config/custom-rules.js';
import type { RuleMeta } from '../../core/types.js';
import {
  numberValue,
  objectProp,
  resolveCallee,
  skipOuter,
  stringValue,
  type ImportMap,
  type ResolvedCallee,
} from './ast.js';
import type { PatternReport } from './patterns.js';
import type { SanitizerSpec, SinkKind, SinkSpec } from './taint/specs.js';

export const CUSTOM_ANALYZER_ID = 'custom';

export function customRuleMeta(rule: CustomRule): RuleMeta {
  return {
    id: rule.id,
    title: rule.title,
    description: rule.description,
    category: rule.category ?? (rule.match.type === 'taint' ? 'injection' : 'api'),
    severity: rule.severity,
    confidence: rule.confidence,
    cwe: rule.cwe,
    owasp: rule.owasp,
    remediation: rule.remediation,
    references: rule.references,
    analyzer: CUSTOM_ANALYZER_ID,
  };
}

const normalizeModule = (m: string) => (m.startsWith('node:') ? m.slice(5) : m);

function globMatch(pattern: string[], actual: string[]): boolean {
  return pattern.length === actual.length && pattern.every((p, i) => p === '*' || p === actual[i]);
}

/**
 * `module:export.path` matches calls of that export (however it was imported);
 * a dotted path matches the member chain as written, with `*` for any segment.
 */
export function calleeMatcher(spec: string): (c: ResolvedCallee) => boolean {
  const sep = spec.lastIndexOf(':');
  if (sep > 0) {
    const mod = normalizeModule(spec.slice(0, sep));
    const exp = spec.slice(sep + 1);
    const path = exp === '' || exp === 'default' ? [] : exp.split('.');
    return (c) =>
      !!c.module &&
      normalizeModule(c.module) === mod &&
      globMatch(
        path,
        c.path.filter((p) => p !== 'default'),
      );
  }
  const chain = spec.split('.');
  return (c) => globMatch(chain, c.chain);
}

const label = (c: ResolvedCallee) => `${c.chain.join('.')}()`;

export function customTaintSpecs(rules: readonly CustomRule[]): {
  sinks: SinkSpec[];
  sanitizers: SanitizerSpec[];
} {
  const sinks: SinkSpec[] = [];
  const sanitizers: SanitizerSpec[] = [];
  for (const rule of rules) {
    if (rule.match.type !== 'taint') continue;
    const kind: SinkKind = `custom:${rule.id}`;
    const { sink } = rule.match;
    const matches = calleeMatcher(sink.callee);
    const property = sink.property;
    const spec: SinkSpec = {
      kind,
      rule: customRuleMeta(rule),
      args: sink.arguments,
      label,
      match: (c) => matches(c),
    };
    if (property) {
      spec.focus = (arg) => {
        const e = skipOuter(arg);
        if (!ts.isObjectLiteralExpression(e)) return [];
        const v = objectProp(e, property);
        if (v) return [v];
        const sh = e.properties.find((p) => ts.isShorthandPropertyAssignment(p) && p.name.text === property);
        return sh && ts.isShorthandPropertyAssignment(sh) ? [sh.name] : [];
      };
    }
    sinks.push(spec);
    for (const s of rule.match.sanitizers) {
      const m = calleeMatcher(s);
      // A bare function name also matches when the function is imported or defined in the project.
      const bare =
        !s.includes(':') && !s.includes('.')
          ? (c: ResolvedCallee) => c.chain[c.chain.length - 1] === s
          : undefined;
      sanitizers.push({
        label: `${s}() (custom sanitizer)`,
        kinds: [kind],
        match: (c) => m(c) || !!bare?.(c),
      });
    }
  }
  return { sinks, sanitizers };
}

type Literal = string | number | boolean | null;

function literalValue(e: ts.Expression): { value: Literal } | undefined {
  const x = skipOuter(e);
  const str = stringValue(x);
  if (str !== undefined) return { value: str };
  const num = numberValue(x);
  if (num !== undefined) return { value: num };
  if (x.kind === ts.SyntaxKind.TrueKeyword) return { value: true };
  if (x.kind === ts.SyntaxKind.FalseKeyword) return { value: false };
  if (x.kind === ts.SyntaxKind.NullKeyword) return { value: null };
  return undefined;
}

/** Runs `call` rules on one file. */
export function runCustomCallRules(
  sf: ts.SourceFile,
  imports: ImportMap,
  rules: readonly CustomRule[],
): PatternReport[] {
  const callRules = rules
    .filter((r) => r.match.type === 'call')
    .map((r) => ({
      rule: r,
      meta: customRuleMeta(r),
      matches: calleeMatcher((r.match as { callee: string }).callee),
    }));
  if (!callRules.length) return [];
  const out: PatternReport[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const c = resolveCallee(node.expression, imports);
      if (c) {
        for (const { rule, meta, matches } of callRules) {
          if (matches(c) && callConditionsHold(rule, node.arguments ?? ts.factory.createNodeArray()))
            out.push({
              rule: meta,
              node,
              message: rule.message ?? `${label(c)} matches custom rule ${rule.id}: ${rule.title}.`,
            });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function callConditionsHold(rule: CustomRule, args: ts.NodeArray<ts.Expression>): boolean {
  const m = rule.match;
  if (m.type !== 'call') return false;
  for (const [index, cond] of Object.entries(m.arguments ?? {})) {
    const arg = args[Number(index)];
    if (cond.missing) {
      if (arg) return false;
    } else if (cond.nonLiteral) {
      if (!arg || literalValue(arg) || ts.isNoSubstitutionTemplateLiteral(skipOuter(arg))) return false;
    } else if (cond.equals) {
      const lit = arg && literalValue(arg);
      if (!lit || !cond.equals.includes(lit.value)) return false;
    }
  }
  if (m.missingOption) {
    const arg = args[m.missingOption.argument];
    if (arg) {
      const e = skipOuter(arg);
      // Only an object literal can be shown to lack the option; anything else is unknown.
      if (!ts.isObjectLiteralExpression(e) || e.properties.some((p) => ts.isSpreadAssignment(p)))
        return false;
      if (objectProp(e, m.missingOption.property) || hasShorthand(e, m.missingOption.property)) return false;
    }
  }
  if (m.option) {
    const arg = args[m.option.argument];
    const e = arg && skipOuter(arg);
    if (!e || !ts.isObjectLiteralExpression(e)) return false;
    const v = objectProp(e, m.option.property);
    const lit = v && literalValue(v);
    if (!lit || !m.option.equals.includes(lit.value)) return false;
  }
  return true;
}

function hasShorthand(e: ts.ObjectLiteralExpression, name: string): boolean {
  return e.properties.some((p) => ts.isShorthandPropertyAssignment(p) && p.name.text === name);
}
