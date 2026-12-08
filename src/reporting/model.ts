import type { ScanResult } from '../core/scanner.js';
import {
  SEVERITIES,
  atLeast,
  confidenceRank,
  type Confidence,
  type Finding,
  type Severity,
} from '../core/types.js';

export interface ReportOptions {
  /** Findings below this severity are hidden. */
  threshold: Severity;
  /** Findings at/above this severity fail the run. */
  failOn: Severity;
  /** --strict: partial analysis, analysis failures and timeouts also fail the run. */
  strict: boolean;
  /**
   * Findings below this confidence are reported but do not fail the run
   * (default `medium`; `--strict` uses `low`).
   */
  failOnConfidence?: Confidence;
}

export interface ReportSummary {
  total: number;
  shown: number;
  hiddenBelowThreshold: number;
  suppressed: number;
  bySeverity: Record<Severity, number>;
  threshold: Severity;
  failOn: Severity;
  failOnConfidence: Confidence;
  strict: boolean;
  /** Findings at/above `failOn` that did not fail the run because of their low confidence. */
  notCountedLowConfidence: number;
  passed: boolean;
  /** Human readable reasons why the run failed. */
  failureReasons: string[];
  /**
   * False when any in-scope file or analysis stage was not fully analyzed. A
   * run can pass (no blocking findings) and still be incomplete: zero findings
   * then means "nothing found in what was analyzed", not "nothing to find".
   */
  analysisComplete: boolean;
  /** Human readable reasons why the analysis is incomplete. Empty when complete. */
  incompleteReasons: string[];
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
  const failOnConfidence: Confidence = opts.strict ? 'low' : (opts.failOnConfidence ?? 'medium');
  const severe = result.findings.filter((f) => atLeast(f.severity, opts.failOn));
  const failing = severe.filter((f) => confidenceRank(f.confidence) >= confidenceRank(failOnConfidence));
  const reasons: string[] = [];
  if (failing.length) reasons.push(`${failing.length} finding(s) at or above "${opts.failOn}" severity`);
  const gaps = analysisGaps(result);
  if (opts.strict) for (const g of gaps) if (g.strict) reasons.push(`${g.reason} (--strict)`);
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
      failOnConfidence,
      notCountedLowConfidence: severe.length - failing.length,
      strict: opts.strict,
      passed: reasons.length === 0,
      failureReasons: reasons,
      analysisComplete: gaps.length === 0,
      incompleteReasons: gaps.map((g) => g.reason),
    },
  };
}

interface AnalysisGap {
  reason: string;
  /** Whether --strict fails the run on this gap. */
  strict: boolean;
}

/** Everything that keeps a scan from being a complete analysis of the in-scope files. */
function analysisGaps(result: ScanResult): AnalysisGap[] {
  const s = result.coverage.summary;
  const gaps: AnalysisGap[] = [];
  const broken = s.filesParseFailed + s.filesAnalysisFailed + s.filesTimedOut;
  if (broken > 0) gaps.push({ reason: `${broken} file(s) failed analysis or timed out`, strict: true });
  if (s.filesPartiallyAnalyzed > 0)
    gaps.push({ reason: `${s.filesPartiallyAnalyzed} file(s) only partially analyzed`, strict: true });
  // Unsupported languages are a documented product limitation rather than a scan
  // failure, so --strict does not fail on them (it would fail every polyglot repo).
  if (s.filesUnsupported > 0)
    gaps.push({
      reason: `${s.filesUnsupported} file(s) in unsupported languages or formats (not analyzed for vulnerabilities)`,
      strict: false,
    });
  const failedAnalyzers = result.meta.analyzers.filter((a) => a.status === 'failed');
  if (failedAnalyzers.length)
    gaps.push({ reason: `analyzer failure: ${failedAnalyzers.map((a) => a.id).join(', ')}`, strict: true });
  // Project-level failures not tied to a file, e.g. a vulnerability database lookup.
  // Per-file failures are already counted above; whole-analyzer crashes are listed by id.
  const crashed = new Set(failedAnalyzers.map((a) => a.id));
  for (const f of result.coverage.failures)
    if (!f.file && !crashed.has(f.analyzer))
      gaps.push({ reason: `${f.analyzer}: ${f.message}`, strict: true });
  return gaps;
}
