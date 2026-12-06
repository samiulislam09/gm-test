import type { ScanResult } from '../core/scanner.js';
import { SEVERITIES, atLeast, type Finding, type Severity } from '../core/types.js';

export interface ReportOptions {
  /** Findings below this severity are hidden. */
  threshold: Severity;
  /** Findings at/above this severity fail the run. */
  failOn: Severity;
  /** --strict: partial analysis, analysis failures and timeouts also fail the run. */
  strict: boolean;
}

export interface ReportSummary {
  total: number;
  shown: number;
  hiddenBelowThreshold: number;
  suppressed: number;
  bySeverity: Record<Severity, number>;
  threshold: Severity;
  failOn: Severity;
  strict: boolean;
  passed: boolean;
  /** Human readable reasons why the run failed. */
  failureReasons: string[];
}

export interface ReportModel {
  result: ScanResult;
  findings: Finding[];
  summary: ReportSummary;
}

export function buildReportModel(result: ScanResult, opts: ReportOptions): ReportModel {
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of result.findings) bySeverity[f.severity]++;
  const shown = result.findings.filter((f) => atLeast(f.severity, opts.threshold));
  const failing = result.findings.filter((f) => atLeast(f.severity, opts.failOn));
  const reasons: string[] = [];
  if (failing.length) reasons.push(`${failing.length} finding(s) at or above "${opts.failOn}" severity`);
  if (opts.strict) {
    const s = result.coverage.summary;
    const broken = s.filesParseFailed + s.filesAnalysisFailed + s.filesTimedOut;
    if (broken > 0) reasons.push(`${broken} file(s) failed analysis or timed out (--strict)`);
    if (s.filesPartiallyAnalyzed > 0)
      reasons.push(`${s.filesPartiallyAnalyzed} file(s) only partially analyzed (--strict)`);
    const failedAnalyzers = result.meta.analyzers.filter((a) => a.status === 'failed');
    if (failedAnalyzers.length)
      reasons.push(`analyzer failure: ${failedAnalyzers.map((a) => a.id).join(', ')} (--strict)`);
  }
  return {
    result,
    findings: shown,
    summary: {
      total: result.findings.length,
      shown: shown.length,
      hiddenBelowThreshold: result.findings.length - shown.length,
      suppressed: result.suppressed.length,
      bySeverity,
      threshold: opts.threshold,
      failOn: opts.failOn,
      strict: opts.strict,
      passed: reasons.length === 0,
      failureReasons: reasons,
    },
  };
}
