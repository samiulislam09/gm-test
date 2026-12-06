import type { DiscoveredFile, ExcludedDirectory, FileStatus } from '../core/types.js';

/** Outcome of one analyzer on one file. */
export type AnalyzerOutcome =
  | { status: 'analyzed' }
  | { status: 'partially-analyzed'; reason: string }
  | { status: 'parse-failed'; reason: string }
  | { status: 'analysis-failed'; reason: string }
  | { status: 'timed-out'; reason: string };

export interface FileCoverage {
  path: string;
  kind: string;
  status: FileStatus;
  /** Why the file is not fully analyzed. Absent when status is `analyzed`. */
  reason?: string;
  analyzers: Record<string, AnalyzerOutcome['status']>;
}

export interface RuleExecution {
  ruleId: string;
  analyzer: string;
  status: 'executed' | 'skipped';
  reason?: string;
}

export interface AnalyzerFailure {
  analyzer: string;
  file?: string;
  message: string;
}

export interface CoverageSummary {
  filesDiscovered: number;
  filesAnalyzed: number;
  filesPartiallyAnalyzed: number;
  filesExcluded: number;
  filesUnsupported: number;
  filesParseFailed: number;
  filesAnalysisFailed: number;
  filesTimedOut: number;
  directoriesExcluded: number;
  rulesExecuted: number;
  rulesSkipped: number;
  /**
   * Coverage percentage: (analyzed + 0.5 × partially analyzed) ÷ (discovered − excluded) × 100.
   * Excluded files are removed from the denominator because the user (or a default)
   * chose to exclude them; unsupported and failed files stay in it and lower the score.
   * `null` when there is nothing in scope.
   */
  coveragePercent: number | null;
  formula: string;
}

export interface CoverageReport {
  summary: CoverageSummary;
  files: FileCoverage[];
  excludedDirectories: ExcludedDirectory[];
  rules: RuleExecution[];
  failures: AnalyzerFailure[];
}

export const COVERAGE_FORMULA = '(analyzed + 0.5 × partially analyzed) ÷ (discovered − excluded) × 100';

/** Worst outcome wins when combining analyzers; this order defines "worse". */
const OUTCOME_ORDER: Array<AnalyzerOutcome['status']> = [
  'analyzed',
  'partially-analyzed',
  'timed-out',
  'analysis-failed',
  'parse-failed',
];

export class CoverageTracker {
  private readonly files = new Map<string, DiscoveredFile>();
  private readonly outcomes = new Map<string, Map<string, AnalyzerOutcome>>();
  private readonly rules = new Map<string, RuleExecution>();
  private readonly failures: AnalyzerFailure[] = [];
  private excludedDirectories: ExcludedDirectory[] = [];

  registerFiles(files: readonly DiscoveredFile[], excludedDirectories: readonly ExcludedDirectory[]): void {
    for (const f of files) this.files.set(f.relPath, f);
    this.excludedDirectories = [...excludedDirectories];
  }

  /** Files that are in scope (not excluded). */
  inScope(): DiscoveredFile[] {
    return [...this.files.values()].filter((f) => !f.excludedReason);
  }

  record(file: string, analyzer: string, outcome: AnalyzerOutcome): void {
    let m = this.outcomes.get(file);
    if (!m) {
      m = new Map();
      this.outcomes.set(file, m);
    }
    const prev = m.get(analyzer);
    if (!prev || OUTCOME_ORDER.indexOf(outcome.status) > OUTCOME_ORDER.indexOf(prev.status)) m.set(analyzer, outcome);
  }

  ruleExecuted(ruleId: string, analyzer: string): void {
    this.rules.set(ruleId, { ruleId, analyzer, status: 'executed' });
  }

  ruleSkipped(ruleId: string, analyzer: string, reason: string): void {
    const prev = this.rules.get(ruleId);
    if (prev?.status === 'executed') return;
    this.rules.set(ruleId, { ruleId, analyzer, status: 'skipped', reason });
  }

  /** A rule that started but could not complete (e.g. a network lookup failed). Overrides `executed`. */
  ruleAborted(ruleId: string, analyzer: string, reason: string): void {
    this.rules.set(ruleId, { ruleId, analyzer, status: 'skipped', reason });
  }

  failure(f: AnalyzerFailure): void {
    this.failures.push(f);
  }

  build(): CoverageReport {
    const files: FileCoverage[] = [];
    for (const f of this.files.values()) files.push(this.fileCoverage(f));
    files.sort((a, b) => (a.path < b.path ? -1 : 1));

    const count = (s: FileStatus) => files.filter((f) => f.status === s).length;
    const analyzed = count('analyzed');
    const partial = count('partially-analyzed');
    const excluded = count('excluded');
    const rules = [...this.rules.values()].sort((a, b) => (a.ruleId < b.ruleId ? -1 : 1));
    const denom = files.length - excluded;
    const summary: CoverageSummary = {
      filesDiscovered: files.length,
      filesAnalyzed: analyzed,
      filesPartiallyAnalyzed: partial,
      filesExcluded: excluded,
      filesUnsupported: count('unsupported'),
      filesParseFailed: count('parse-failed'),
      filesAnalysisFailed: count('analysis-failed'),
      filesTimedOut: count('timed-out'),
      directoriesExcluded: this.excludedDirectories.length,
      rulesExecuted: rules.filter((r) => r.status === 'executed').length,
      rulesSkipped: rules.filter((r) => r.status === 'skipped').length,
      coveragePercent: denom > 0 ? Math.round(((analyzed + 0.5 * partial) / denom) * 1000) / 10 : null,
      formula: COVERAGE_FORMULA,
    };
    return {
      summary,
      files,
      excludedDirectories: [...this.excludedDirectories].sort((a, b) => (a.relPath < b.relPath ? -1 : 1)),
      rules,
      failures: [...this.failures],
    };
  }

  private fileCoverage(f: DiscoveredFile): FileCoverage {
    const outcomes = this.outcomes.get(f.relPath);
    const analyzers: Record<string, AnalyzerOutcome['status']> = {};
    if (outcomes) for (const [a, o] of [...outcomes.entries()].sort()) analyzers[a] = o.status;
    const base = { path: f.relPath, kind: f.kind, analyzers };

    if (f.excludedReason) return { ...base, status: 'excluded', reason: f.excludedReason };
    if (f.kind === 'binary') return { ...base, status: 'excluded', reason: 'binary file' };
    if (f.kind === 'unsupported-code') {
      return {
        ...base,
        status: 'unsupported',
        reason: `${f.language ?? 'This language'} is not supported for code analysis yet (secret detection only)`,
      };
    }
    if (!outcomes || outcomes.size === 0) {
      return { ...base, status: 'unsupported', reason: 'no enabled analyzer applies to this file type' };
    }
    let worst: AnalyzerOutcome = { status: 'analyzed' };
    let worstAnalyzer = '';
    for (const [a, o] of outcomes) {
      if (OUTCOME_ORDER.indexOf(o.status) > OUTCOME_ORDER.indexOf(worst.status)) {
        worst = o;
        worstAnalyzer = a;
      }
    }
    if (worst.status === 'analyzed') return { ...base, status: 'analyzed' };
    return { ...base, status: worst.status, reason: `${worstAnalyzer}: ${worst.reason}` };
  }
}
