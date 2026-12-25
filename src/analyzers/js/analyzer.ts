import { readFileSync } from 'node:fs';
import path from 'node:path';
import picomatch from 'picomatch';
import ts from 'typescript';
import type { Analyzer, AnalyzerContext } from '../../core/analyzer.js';
import { errorMessage } from '../../core/errors.js';
import { createFinding } from '../../core/finding.js';
import { sha256 } from '../../core/hash.js';
import { throwIfAborted } from '../../core/pool.js';
import type { AnalyzerOutcome } from '../../coverage/tracker.js';
import type { Confidence, DiscoveredFile, Finding, Severity } from '../../core/types.js';
import { atLeast } from '../../core/types.js';
import { collectImports, lineSnippet, location, snippet } from './ast.js';
import { collectFacts, emptyFacts, patternEvidence, runPatternChecks } from './patterns.js';
import { buildProgram } from './program.js';
import { CUSTOM_ANALYZER_ID, customTaintSpecs, runCustomCallRules } from './custom.js';
import { JS_RULES, PATTERN_RULES, TAINT_RULES } from './rules-meta.js';
import {
  AnalysisTimeoutError,
  EMPTY_HEAP,
  TaintEngine,
  heapFactCount,
  type HeapFacts,
  type SinkHit,
} from './taint/engine.js';

const MONGO_COMPATIBLE = ['mongodb', 'marsdb', 'nedb', '@seald-io/nedb', 'mongojs', 'monk'];

const FRAMEWORK_IMPORT = /(?:from|require\()\s*['"](express|react|mongoose|mongodb)['"]/g;

/** Upper bound on whole-program taint passes (see request attribute discovery). */
const MAX_TAINT_PASSES = 3;

const ANALYZER_ID = 'javascript';
const TAINT_RULE_IDS = new Set<string>([
  ...Object.values(TAINT_RULES).map((r) => r.id),
  PATTERN_RULES.idor.id,
]);
const OWNERSHIP_CHECK =
  /req\.user|req\.auth|request\.user|session\.user|currentUser|getServerSession|auth\(\)|userId|ownerId|owner\b|authorId|tenantId|accountId|organizationId|orgId|\bcan\(|authorize|ability|permission|policy|isAdmin|role|@UseGuards|ForbiddenException|403/i;

const JS_KINDS = new Set(['javascript', 'typescript', 'component']);

export const javascriptAnalyzer: Analyzer = {
  id: ANALYZER_ID,
  title: 'JavaScript/TypeScript static analysis',
  rules: JS_RULES,
  isEnabled: (config) => (config.analysis.staticAnalysis ? true : 'analysis.staticAnalysis is disabled'),

  async run(ctx: AnalyzerContext): Promise<Finding[]> {
    const jsFiles = ctx.files.filter((f) => JS_KINDS.has(f.kind));
    const frameworks = new Set(ctx.project.frameworks);
    // Clients with the MongoDB query API (operators like $ne/$gt/$where are interpreted).
    if (MONGO_COMPATIBLE.some((d) => d in ctx.project.dependencies)) frameworks.add('mongodb');
    if ('ldapjs' in ctx.project.dependencies || 'ldapts' in ctx.project.dependencies) frameworks.add('ldap');
    const taintEnabled = ctx.config.analysis.taintAnalysis;

    // Whole-program cache: results depend on every JS/TS file, so the cache key is the hash of all of them.
    const hashes = new Map<string, string>();
    for (const f of jsFiles) {
      try {
        const content = readFileSync(f.absPath);
        hashes.set(f.relPath, sha256(content));
        // Dependencies may be declared elsewhere (hoisted, global, no package.json): imports count too.
        for (const m of content.toString('utf8').matchAll(FRAMEWORK_IMPORT)) frameworks.add(m[1]!);
      } catch {
        hashes.set(f.relPath, 'unreadable');
      }
    }

    for (const rule of JS_RULES) {
      if (!ctx.isRuleEnabled(rule.id))
        ctx.coverage.ruleSkipped(rule.id, ANALYZER_ID, 'disabled by configuration');
      else if (TAINT_RULE_IDS.has(rule.id) && !taintEnabled)
        ctx.coverage.ruleSkipped(rule.id, ANALYZER_ID, 'analysis.taintAnalysis is disabled');
      else if (rule.frameworks?.length && !rule.frameworks.some((f) => frameworks.has(f))) {
        ctx.coverage.ruleSkipped(
          rule.id,
          ANALYZER_ID,
          `framework not detected (${rule.frameworks.join(', ')})`,
        );
      } else if (jsFiles.length === 0)
        ctx.coverage.ruleSkipped(rule.id, ANALYZER_ID, 'no JavaScript/TypeScript files in scope');
      else ctx.coverage.ruleExecuted(rule.id, ANALYZER_ID);
    }
    const customRules = ctx.config.rules.custom;
    for (const rule of customRules) {
      if (!ctx.isRuleEnabled(rule.id))
        ctx.coverage.ruleSkipped(rule.id, CUSTOM_ANALYZER_ID, 'disabled by configuration');
      else if (rule.match.type === 'taint' && !taintEnabled)
        ctx.coverage.ruleSkipped(rule.id, CUSTOM_ANALYZER_ID, 'analysis.taintAnalysis is disabled');
      else if (jsFiles.length === 0)
        ctx.coverage.ruleSkipped(rule.id, CUSTOM_ANALYZER_ID, 'no JavaScript/TypeScript files in scope');
      else ctx.coverage.ruleExecuted(rule.id, CUSTOM_ANALYZER_ID);
    }
    if (jsFiles.length === 0) return [];
    const ruleActive = (id: string) => ctx.isRuleEnabled(id) && (taintEnabled || !TAINT_RULE_IDS.has(id));
    const activeCustom = customRules.filter((r) => ctx.isRuleEnabled(r.id));
    const customTaint = customTaintSpecs(activeCustom);

    const programHash = sha256(
      [...hashes.entries()].map(([k, v]) => `${k}:${v}`).join('\n') + [...frameworks].sort().join(','),
    );
    if (ctx.cache.enabled) {
      const cached = jsFiles.map((f) => ctx.cache.get(`${ANALYZER_ID}:${f.relPath}`, programHash));
      if (cached.every((c) => c !== undefined)) {
        ctx.logger.verbose(
          `javascript: reusing cached results for ${jsFiles.length} files (no JS/TS changes)`,
        );
        jsFiles.forEach((f, i) => ctx.coverage.record(f.relPath, ANALYZER_ID, cached[i]!.outcome));
        return cached.flatMap((c) => c!.findings);
      }
    }

    const started = Date.now();
    const build = buildProgram({
      root: ctx.project.root,
      files: new Map(jsFiles.map((f) => [programPath(f), f.relPath])),
      components: new Map(
        jsFiles.filter((f) => f.kind === 'component').map((f) => [programPath(f), f.absPath]),
      ),
      maxFileSize: ctx.config.scan.maxFileSize,
    });
    const byAbs = new Map(jsFiles.map((f) => [programPath(f), f]));
    const relOf = (sf: ts.SourceFile) => byAbs.get(normalizeAbs(sf.fileName))?.relPath;
    ctx.logger.verbose(`javascript: built program for ${jsFiles.length} files in ${Date.now() - started} ms`);

    const engineOptions = {
      program: build.program,
      relPath: relOf,
      frameworks,
      dependencies: ctx.project.dependencies,
      customSinks: customTaint.sinks,
      customSanitizers: customTaint.sanitizers,
    };
    const isTest = picomatch(ctx.config.scan.testPaths, { dot: true });

    const facts = emptyFacts();
    const sources = new Map<DiscoveredFile, ts.SourceFile>();
    for (const f of jsFiles) {
      const sf = build.program.getSourceFile(programPath(f));
      if (!sf) continue;
      sources.set(f, sf);
      try {
        collectFacts(sf, collectImports(sf), facts);
      } catch {
        // Facts are best-effort; per-file analysis records failures below.
      }
    }

    // Taint analysis runs over the whole program first. A pass can discover untrusted
    // data stored in the heap — request attributes set by middleware
    // (`req.tenant = req.headers[…]`) or class fields (`this.v = input`). Reads of those
    // elsewhere are only tainted in a later pass, so the analysis repeats (bounded)
    // until no new facts appear.
    const taintResults = new Map<DiscoveredFile, SinkHit[] | Error>();
    if (taintEnabled) {
      let heap: HeapFacts = EMPTY_HEAP;
      for (let pass = 1; pass <= MAX_TAINT_PASSES; pass++) {
        const engine = new TaintEngine({ ...engineOptions, heap });
        taintResults.clear();
        let n = 0;
        for (const file of jsFiles) {
          throwIfAborted(ctx.signal);
          if (++n % 20 === 0) await new Promise((r) => setImmediate(r));
          const sf = sources.get(file);
          if (!sf) continue;
          try {
            taintResults.set(file, engine.analyzeFile(sf, ctx.config.analysis.fileTimeoutMs));
          } catch (err) {
            taintResults.set(file, err instanceof Error ? err : new Error(String(err)));
          }
        }
        const found = engine.heapFacts();
        if (heapFactCount(found) === heapFactCount(heap)) break;
        ctx.logger.verbose(
          `javascript: taint pass ${pass} found untrusted data stored in ${heapFactCount(found) - heapFactCount(heap)} request attribute(s)/class field(s)/event(s); re-analyzing`,
        );
        heap = found;
        if (pass === MAX_TAINT_PASSES)
          ctx.logger.verbose('javascript: stopped after the maximum number of taint passes');
      }
    }

    const all: Finding[] = [];
    let i = 0;
    for (const file of jsFiles) {
      throwIfAborted(ctx.signal);
      // Yield periodically so cancellation (SIGINT) is handled promptly.
      if (++i % 20 === 0) await new Promise((r) => setImmediate(r));
      const sf = sources.get(file);
      let outcome: AnalyzerOutcome = { status: 'analyzed' };
      const findings: Finding[] = [];
      if (!sf) {
        outcome = {
          status: 'parse-failed',
          reason: build.readFailures.get(programPath(file)) ?? 'file could not be loaded',
        };
        ctx.coverage.record(file.relPath, ANALYZER_ID, outcome);
        ctx.coverage.failure({ analyzer: ANALYZER_ID, file: file.relPath, message: outcome.reason });
        continue;
      }
      const testFile = isTest(file.relPath);
      try {
        const syntax = build.program.getSyntacticDiagnostics(sf);
        if (syntax.length > 0) {
          const first = syntax[0]!;
          const pos = first.start !== undefined ? sf.getLineAndCharacterOfPosition(first.start) : undefined;
          const msg = ts.flattenDiagnosticMessageText(first.messageText, ' ');
          const reason = `${syntax.length} syntax error(s), first at line ${pos ? pos.line + 1 : '?'}: ${msg}; analyzed the error-recovered syntax tree`;
          outcome =
            sf.statements.length === 0
              ? { status: 'parse-failed', reason }
              : { status: 'partially-analyzed', reason };
        }
        if (taintEnabled) {
          let hits: SinkHit[] = [];
          const result = taintResults.get(file) ?? [];
          if (Array.isArray(result)) hits = result;
          else {
            if (!(result instanceof AnalysisTimeoutError)) throw result;
            outcome = {
              status: 'timed-out',
              reason: `taint analysis exceeded ${ctx.config.analysis.fileTimeoutMs} ms; pattern checks still ran`,
            };
          }
          for (const hit of hits) {
            if (!ruleActive(hit.rule.id)) continue;
            if (isCliNonExecution(hit) || isLocalNuisance(hit)) continue;
            if (hit.kind === 'idor' && !idorPlausible(hit)) continue;
            findings.push(hitToFinding(hit, testFile));
          }
        }
        const imports = collectImports(sf);
        const reports = [
          ...runPatternChecks({ sf, imports, facts, isTestFile: testFile, frameworks }),
          ...runCustomCallRules(sf, imports, activeCustom),
        ];
        for (const r of reports) {
          if (!ruleActive(r.rule.id)) continue;
          const loc = location(r.node, sf, file.relPath);
          // A dynamic-eval pattern at the same spot as a proven code injection is redundant.
          if (
            r.rule.id === PATTERN_RULES.dynamicEval.id &&
            findings.some((f) => f.ruleId === TAINT_RULES.codeInjection.id && f.location.line === loc.line)
          )
            continue;
          const confidence: Confidence | undefined = testFile ? 'low' : r.confidence;
          const input: Parameters<typeof createFinding>[0] = {
            rule: r.rule,
            location: loc,
            evidence: { message: r.message, snippet: patternEvidence(r, sf) },
            key: r.node.getText(sf).slice(0, 120),
          };
          if (r.severity) input.severity = r.severity;
          if (confidence) input.confidence = confidence;
          findings.push(createFinding(input));
        }
      } catch (err) {
        outcome = { status: 'analysis-failed', reason: errorMessage(err) };
        ctx.coverage.failure({ analyzer: ANALYZER_ID, file: file.relPath, message: errorMessage(err) });
      }
      ctx.coverage.record(file.relPath, ANALYZER_ID, outcome);
      ctx.cache.set(`${ANALYZER_ID}:${file.relPath}`, { hash: programHash, findings, outcome });
      all.push(...findings);
    }
    ctx.logger.verbose(`javascript: analyzed ${jsFiles.length} files in ${Date.now() - started} ms`);
    return all;
  },
};

/** Component scripts are compiled under a TypeScript name, so `import './A.vue'` resolves to them. */
const programPath = (f: DiscoveredFile) => (f.kind === 'component' ? `${f.absPath}.ts` : f.absPath);

function normalizeAbs(fileName: string): string {
  return path.resolve(fileName);
}

function idorPlausible(hit: SinkHit): boolean {
  if (!hit.handler) return false;
  const text = hit.handler.getText(hit.handler.getSourceFile());
  return !OWNERSHIP_CHECK.test(text);
}

function cap(s: Severity, max: Severity): Severity {
  return atLeast(s, max) ? max : s;
}

/** Sinks where a command-line argument can still cross a trust boundary (the script is run by other programs). */
const CLI_EXECUTION_KINDS = new Set(['command', 'code', 'sql', 'template', 'deserialization']);

/**
 * Whoever passes command-line arguments already controls the process: paths, URLs and output
 * built from argv are how CLIs and build scripts normally work, so those flows are not reported.
 */
function isCliNonExecution(hit: SinkHit): boolean {
  const o = hit.taint.origin;
  return (
    o.type === 'source' &&
    o.kind === 'cli' &&
    !CLI_EXECUTION_KINDS.has(hit.kind) &&
    !hit.kind.startsWith('custom:')
  );
}

/** Slow patterns and log lines only matter when a remote party supplies the input to a server. */
function isLocalNuisance(hit: SinkHit): boolean {
  const o = hit.taint.origin;
  return (hit.kind === 'redos' || hit.kind === 'log') && o.type === 'source' && o.kind === 'browser';
}

function hitToFinding(hit: SinkHit, testFile: boolean): Finding {
  const origin = hit.taint.origin;
  const sourceLabel = origin.label;
  let severity = hit.rule.severity;
  let confidence: Confidence = hit.confidence ?? hit.rule.confidence;
  const notes: string[] = [];

  if (origin.type === 'source' && origin.kind === 'cli') {
    // Only execution sinks reach this point (see isCliNonExecution); they matter when the script is
    // invoked by another program with data it does not control.
    severity = cap(severity, 'medium');
    notes.push(
      'The source is a command-line argument, which is usually controlled by the person running the program.',
    );
  }
  if (origin.type === 'source' && origin.kind === 'browser' && hit.kind === 'ssrf') {
    severity = cap(severity, 'medium');
    notes.push('The request is made from the browser (client-side request forgery).');
  }
  if (hit.taint.assumed) {
    confidence = 'low';
    notes.push(
      `taintscan cannot see the code of ${hit.taint.assumed} and assumes that it returns its input.`,
    );
  }
  if (hit.taint.validated) {
    confidence = 'low';
    notes.push(
      `The value passes ${hit.taint.validated}; verify that the schema restricts it to a safe format for this sink.`,
    );
  }
  const callSteps = hit.taint.steps.filter((s) => s.kind === 'call').length;
  if (callSteps > 2 && confidence === 'high') confidence = 'medium';
  if (testFile) confidence = 'low';

  const message = `Untrusted data from \`${sourceLabel}\` reaches ${hit.sinkLabel}${hit.interprocedural ? ' across function boundaries' : ''}${hit.note ? ` — ${hit.note}` : ''}.`;
  return createFinding({
    rule: hit.rule,
    location: location(hit.node, hit.sf, hit.file),
    evidence: { message, snippet: lineSnippet(hit.node, hit.sf) },
    severity,
    confidence,
    trace: hit.taint.steps,
    ...(notes.length ? { detail: notes.join(' ') } : {}),
    // The sink expression distinguishes several findings that share one source line.
    key: `${sourceLabel}|${hit.sinkLabel}|${snippet(hit.node, hit.sf, 120)}`,
  });
}
