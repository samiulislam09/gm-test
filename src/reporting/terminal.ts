import type { Finding, Severity } from '../core/types.js';
import type { ReportModel } from './model.js';
import { sanitizeForTerminal as clean, truncate } from './sanitize.js';

export interface TerminalOptions {
  color: boolean;
  verbose: boolean;
  /** Max findings printed in full before switching to a compact list. */
  maxDetailed?: number;
}

type Paint = (s: string) => string;

function palette(enabled: boolean) {
  const wrap =
    (open: number, close: number): Paint =>
    (s) =>
      enabled ? `\u001b[${open}m${s}\u001b[${close}m` : s;
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
    blue: wrap(34, 39),
    magenta: wrap(35, 39),
    cyan: wrap(36, 39),
    gray: wrap(90, 39),
    bgRed: wrap(41, 49),
  };
}

export function shouldUseColor(stream: NodeJS.WriteStream): boolean {
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return !!stream.isTTY && process.env.TERM !== 'dumb';
}

export function renderTerminal(model: ReportModel, opts: TerminalOptions): string {
  const c = palette(opts.color);
  const sevColor: Record<Severity, Paint> = {
    critical: (s) => c.bold(c.magenta(s)),
    high: (s) => c.bold(c.red(s)),
    medium: c.yellow,
    low: c.blue,
    info: c.gray,
  };
  const { result, summary, findings } = model;
  const cov = result.coverage.summary;
  const out: string[] = [];
  const line = (s = '') => out.push(s);

  line(
    c.bold(`taintscan Security Test`) +
      c.dim(
        `  v${result.meta.version} · ${clean(result.meta.projectName)} · ${result.meta.mode} scan · ${(result.meta.durationMs / 1000).toFixed(1)}s`,
      ),
  );
  const fw = result.project.frameworks.length ? result.project.frameworks.join(', ') : 'none detected';
  line(c.dim(`Frameworks: ${fw}`));
  line();

  // Findings
  const maxDetailed = opts.maxDetailed ?? 50;
  if (findings.length === 0) {
    line(c.green('No findings at or above the reporting threshold.'));
  } else {
    findings.forEach((f, i) => {
      if (i < maxDetailed) out.push(...renderFinding(f, i + 1, c, sevColor, opts.verbose));
    });
    if (findings.length > maxDetailed) {
      line(
        c.dim(
          `… ${findings.length - maxDetailed} more finding(s). Use --format json/html/sarif for the full list:`,
        ),
      );
      for (const f of findings.slice(maxDetailed)) {
        line(
          `  ${sevColor[f.severity](f.severity.padEnd(8))} ${clean(f.location.file)}:${f.location.line}  ${f.ruleId}`,
        );
      }
      line();
    }
  }

  // Coverage summary
  line(c.bold('Coverage'));
  const row = (label: string, value: number | string) =>
    line(`  ${label.padEnd(22)}${String(value).padStart(6)}`);
  row('Files discovered:', cov.filesDiscovered);
  row('Files analyzed:', cov.filesAnalyzed);
  row('Partially analyzed:', cov.filesPartiallyAnalyzed);
  row('Unsupported:', cov.filesUnsupported);
  row('Excluded:', cov.filesExcluded);
  if (cov.directoriesExcluded) row('Directories excluded:', cov.directoriesExcluded);
  if (cov.filesParseFailed) row('Parse failed:', cov.filesParseFailed);
  if (cov.filesAnalysisFailed) row('Analysis failed:', cov.filesAnalysisFailed);
  if (cov.filesTimedOut) row('Timed out:', cov.filesTimedOut);
  line();
  row('Rules executed:', cov.rulesExecuted);
  row('Rules skipped:', cov.rulesSkipped);
  line();

  line(c.bold('Security findings'));
  for (const s of ['critical', 'high', 'medium', 'low', 'info'] as const) {
    line(
      `  ${sevColor[s]((s[0]!.toUpperCase() + s.slice(1) + ':').padEnd(11))}${String(summary.bySeverity[s]).padStart(4)}`,
    );
  }
  if (summary.hiddenBelowThreshold)
    line(c.dim(`  (${summary.hiddenBelowThreshold} below the "${summary.threshold}" threshold not shown)`));
  if (summary.suppressed) line(c.dim(`  (${summary.suppressed} suppressed by ignore rules/comments)`));
  line();
  const pct = cov.coveragePercent === null ? 'n/a' : `${cov.coveragePercent}%`;
  line(`${c.bold('Coverage:')} ${pct} ${c.dim(`= ${cov.formula}`)}`);

  // Transparency: what was not analyzed and why.
  const notes = coverageNotes(model, opts.verbose);
  if (notes.length) {
    line();
    line(c.bold('Not fully analyzed'));
    for (const n of notes) line(`  ${c.dim('•')} ${clean(n)}`);
  }
  const skipped = result.coverage.rules.filter((r) => r.status === 'skipped');
  if (skipped.length) {
    line();
    line(c.bold('Skipped rules'));
    const byReason = new Map<string, string[]>();
    for (const r of skipped)
      byReason.set(r.reason ?? 'unknown', [...(byReason.get(r.reason ?? 'unknown') ?? []), r.ruleId]);
    for (const [reason, ids] of byReason) {
      line(
        `  ${c.dim('•')} ${clean(reason)}: ${opts.verbose || ids.length <= 4 ? ids.join(', ') : `${ids.slice(0, 4).join(', ')} and ${ids.length - 4} more`}`,
      );
    }
  }
  if (result.coverage.failures.length) {
    line();
    line(c.bold(c.red('Analyzer failures')));
    for (const f of result.coverage.failures.slice(0, opts.verbose ? undefined : 10)) {
      line(
        `  ${c.dim('•')} ${f.analyzer}${f.file ? ` ${clean(f.file)}` : ''}: ${clean(truncate(f.message, 200))}`,
      );
    }
  }
  for (const w of result.warnings) line(c.yellow(`warning: ${clean(w)}`));

  line();
  const failsOn = c.dim(` (fails on: ${summary.failOn}${summary.strict ? ', strict' : ''})`);
  if (summary.notCountedLowConfidence > 0)
    line(
      c.dim(
        `${summary.notCountedLowConfidence} low-confidence finding(s) at or above "${summary.failOn}" not counted toward failure (below "${summary.failOnConfidence}" confidence; --strict or --fail-on-confidence low to include them).`,
      ),
    );
  if (!summary.passed) {
    line(c.red(`✖ Failed: ${summary.failureReasons.join('; ')}`));
    if (!summary.analysisComplete)
      line(c.yellow(`⚠ Analysis incomplete: ${clean(summary.incompleteReasons.join('; '))}`));
  } else if (!summary.analysisComplete) {
    line(c.yellow(`⚠ Passed with incomplete analysis`) + failsOn);
    line(c.yellow(`  Not analyzed: ${clean(summary.incompleteReasons.join('; '))}`));
    line(
      c.dim('  Findings may exist in what was not analyzed. Use --strict to fail CI on incomplete analysis.'),
    );
  } else {
    line(c.green(`✔ Passed`) + failsOn);
  }
  line(c.dim('A clean result means taintscan found no issues it can detect — not that the code is secure.'));
  return `${out.join('\n')}\n`;
}

function renderFinding(
  f: Finding,
  n: number,
  c: ReturnType<typeof palette>,
  sev: Record<Severity, Paint>,
  verbose: boolean,
): string[] {
  const lines: string[] = [];
  const tag = sev[f.severity](`[${f.severity.toUpperCase()}]`);
  lines.push(
    `${c.dim(`${n}.`)} ${tag} ${c.bold(clean(f.title))} ${c.dim(`(${f.ruleId}, confidence: ${f.confidence})`)}`,
  );
  lines.push(`   ${c.cyan(`${clean(f.location.file)}:${f.location.line}:${f.location.column}`)}`);
  lines.push(`   ${clean(f.evidence.message)}`);
  if (f.evidence.snippet) lines.push(`   ${c.gray('│')} ${c.dim(clean(truncate(f.evidence.snippet, 160)))}`);
  if (f.trace?.length) {
    const steps = verbose ? f.trace : condenseTrace(f.trace);
    lines.push(`   ${c.dim('Trace:')}`);
    for (const s of steps) {
      if (!s) {
        lines.push(`     ${c.dim('⋮')}`);
        continue;
      }
      lines.push(`     ${c.dim('→')} ${c.dim(`${clean(s.file)}:${s.line}`)} ${clean(s.description)}`);
    }
  }
  const cwe = f.cwe.length ? ` ${c.dim(f.cwe.join(', '))}` : '';
  lines.push(`   ${c.green('Fix:')} ${clean(verbose ? f.remediation : truncate(f.remediation, 200))}${cwe}`);
  if (verbose && f.references.length) for (const r of f.references) lines.push(`   ${c.dim(r)}`);
  lines.push('');
  return lines;
}

function condenseTrace<T>(steps: T[]): Array<T | undefined> {
  if (steps.length <= 5) return steps;
  return [steps[0], steps[1], undefined, steps[steps.length - 2], steps[steps.length - 1]];
}

function coverageNotes(model: ReportModel, verbose: boolean): string[] {
  const files = model.result.coverage.files.filter((f) => f.status !== 'analyzed' && f.status !== 'excluded');
  const notes: string[] = [];
  const limit = verbose ? Infinity : 8;
  for (const f of files.slice(0, limit))
    notes.push(`${f.path} — ${f.status}${f.reason ? `: ${f.reason}` : ''}`);
  if (files.length > limit)
    notes.push(`… and ${files.length - limit} more (use --verbose or --format json for the full list)`);
  return notes;
}
