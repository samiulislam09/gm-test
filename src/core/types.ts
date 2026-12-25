/**
 * Core domain types shared by every taintscan module.
 *
 * These types form the stable contract between discovery, analyzers,
 * coverage accounting and reporting. Reporters must only depend on these.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ['high', 'medium', 'low'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export type RuleCategory =
  | 'injection'
  | 'xss'
  | 'auth'
  | 'network'
  | 'secrets'
  | 'filesystem'
  | 'api'
  | 'crypto'
  | 'dependencies'
  | 'infrastructure'
  | 'frontend';

/** A location inside the scanned project. `file` is always project-relative, POSIX separators. */
export interface SourceLocation {
  file: string;
  /** 1-based line. */
  line: number;
  /** 1-based column. */
  column: number;
  endLine?: number;
  endColumn?: number;
}

export type TraceStepKind =
  'source' | 'propagation' | 'sanitizer' | 'validation' | 'call' | 'return' | 'sink';

/** One hop of a source-to-sink trace. Only ever produced from real analysis results. */
export interface TraceStep extends SourceLocation {
  kind: TraceStepKind;
  description: string;
  snippet?: string;
}

export interface Evidence {
  /** Human readable explanation of why this was reported. */
  message: string;
  /** The offending code/config excerpt. Secrets are redacted before they reach this field. */
  snippet: string;
}

/** Where a finding came from: taintscan's own analyzers, or an external tool adapter. */
export type FindingOrigin = 'taintscan' | `external:${string}`;

export interface Finding {
  /** Stable fingerprint used for deduplication and baselines. */
  fingerprint: string;
  ruleId: string;
  title: string;
  description: string;
  category: RuleCategory;
  severity: Severity;
  confidence: Confidence;
  location: SourceLocation;
  evidence: Evidence;
  trace?: TraceStep[];
  cwe: string[];
  owasp: string[];
  remediation: string;
  references: string[];
  analyzer: string;
  origin: FindingOrigin;
  /** Other locations that were merged into this finding during correlation. */
  relatedLocations?: SourceLocation[];
}

/** Static metadata describing a rule. Every finding references exactly one rule. */
export interface RuleMeta {
  id: string;
  title: string;
  description: string;
  category: RuleCategory;
  severity: Severity;
  /** Default confidence; an individual finding may lower or raise it with justification. */
  confidence: Confidence;
  cwe: string[];
  owasp: string[];
  remediation: string;
  references: string[];
  analyzer: string;
  /** Frameworks this rule is specific to. Empty = generic. */
  frameworks?: string[];
  /** Whether the rule needs network access (e.g. vulnerability databases). */
  requiresNetwork?: boolean;
  /** Known situations where this rule may produce false positives. */
  falsePositiveNotes?: string;
}

/** Coverage status of one discovered file. Ordered from best to worst for aggregation. */
export const FILE_STATUSES = [
  'analyzed',
  'partially-analyzed',
  'excluded',
  'unsupported',
  'parse-failed',
  'analysis-failed',
  'timed-out',
] as const;
export type FileStatus = (typeof FILE_STATUSES)[number];

export type FileKind =
  | 'javascript'
  | 'typescript'
  | 'component'
  | 'dockerfile'
  | 'compose'
  | 'github-workflow'
  | 'env'
  | 'package-manifest'
  | 'lockfile'
  | 'text'
  | 'unsupported-code'
  | 'binary';

export interface DiscoveredFile {
  /** Absolute, real path. */
  absPath: string;
  /** Project-relative POSIX path. */
  relPath: string;
  size: number;
  kind: FileKind;
  /** Set when discovery decided the file must not be analyzed. */
  excludedReason?: string;
  /** Language name for unsupported code, used in coverage explanations. */
  language?: string;
}

export interface ExcludedDirectory {
  relPath: string;
  reason: string;
}

export const DEFAULT_FAIL_ON: Severity = 'high';

export function severityRank(s: Severity): number {
  return SEVERITIES.length - SEVERITIES.indexOf(s);
}

export function confidenceRank(c: Confidence): number {
  return CONFIDENCES.length - CONFIDENCES.indexOf(c);
}

/** True when `s` is at least as severe as `threshold`. */
export function atLeast(s: Severity, threshold: Severity): boolean {
  return severityRank(s) >= severityRank(threshold);
}
