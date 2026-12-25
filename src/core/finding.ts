import { shortHash } from './hash.js';
import type {
  Confidence,
  Evidence,
  Finding,
  FindingOrigin,
  RuleMeta,
  Severity,
  SourceLocation,
  TraceStep,
} from './types.js';
import { confidenceRank, severityRank } from './types.js';
import { truncate } from '../reporting/sanitize.js';

export interface FindingInput {
  rule: RuleMeta;
  location: SourceLocation;
  evidence: Evidence;
  /** Override the rule's default severity (e.g. weak hash used for passwords). */
  severity?: Severity;
  confidence?: Confidence;
  /** Extra sentence appended to the rule description for this specific instance. */
  detail?: string;
  trace?: TraceStep[];
  origin?: FindingOrigin;
  /** Extra discriminator for fingerprints when one location can carry several distinct findings. */
  key?: string;
}

/**
 * Builds a finding from rule metadata. The fingerprint deliberately excludes
 * line numbers so findings stay stable when unrelated code moves; it uses the
 * rule, file, normalized evidence snippet and optional key.
 */
export function createFinding(input: FindingInput): Finding {
  const { rule, location } = input;
  const snippet = truncate(input.evidence.snippet.trim().replace(/\s+/g, ' '));
  const fingerprint = shortHash(rule.id, location.file, snippet, input.key ?? '');
  const finding: Finding = {
    fingerprint,
    ruleId: rule.id,
    title: rule.title,
    description: input.detail ? `${rule.description} ${input.detail}` : rule.description,
    category: rule.category,
    severity: input.severity ?? rule.severity,
    confidence: input.confidence ?? rule.confidence,
    location,
    evidence: { message: input.evidence.message, snippet },
    cwe: [...rule.cwe],
    owasp: [...rule.owasp],
    remediation: rule.remediation,
    references: [...rule.references],
    analyzer: rule.analyzer,
    origin: input.origin ?? 'taintscan',
  };
  if (input.trace && input.trace.length > 0) finding.trace = input.trace;
  return finding;
}

/**
 * Deduplicates and correlates findings:
 *  - identical fingerprints are merged (keeping the highest severity/confidence);
 *  - findings for the same rule at the same location are merged, keeping the
 *    variant with the most evidence (longest trace), and recording the others
 *    as related locations.
 * Output order is deterministic: severity, then file, line, column, rule.
 */
export function dedupeFindings(findings: readonly Finding[]): Finding[] {
  const byKey = new Map<string, Finding>();
  const keyByFingerprint = new Map<string, string>();
  for (const f of findings) {
    const locKey = `${f.ruleId}|${f.location.file}|${f.location.line}|${f.location.column}`;
    const key = byKey.has(locKey) ? locKey : (keyByFingerprint.get(f.fingerprint) ?? locKey);
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { ...f });
      keyByFingerprint.set(f.fingerprint, key);
      continue;
    }
    const better =
      severityRank(f.severity) > severityRank(existing.severity) ||
      (severityRank(f.severity) === severityRank(existing.severity) &&
        (confidenceRank(f.confidence) > confidenceRank(existing.confidence) ||
          (f.trace?.length ?? 0) > (existing.trace?.length ?? 0)));
    const merged: Finding = better ? { ...f, relatedLocations: existing.relatedLocations } : existing;
    const other = better ? existing : f;
    const sameSpot =
      other.location.line === merged.location.line && other.location.file === merged.location.file;
    if (!sameSpot) merged.relatedLocations = [...(merged.relatedLocations ?? []), other.location];
    if (!merged.relatedLocations?.length) delete merged.relatedLocations;
    byKey.set(key, merged);
    keyByFingerprint.set(merged.fingerprint, key);
  }
  return sortFindings(correlateBySource([...byKey.values()]));
}

/**
 * Correlation: several sinks of the same rule fed by the same source location
 * (e.g. one CLI argument used in six fs calls) describe one root cause. They are
 * reported once, at the first sink, with the other sinks as related locations.
 */
export function correlateBySource(findings: Finding[]): Finding[] {
  const groups = new Map<string, Finding[]>();
  const out: Finding[] = [];
  for (const f of findings) {
    const src = f.trace?.[0];
    if (!src || src.kind !== 'source') {
      out.push(f);
      continue;
    }
    const key = `${f.ruleId}|${src.file}|${src.line}|${src.column}|${f.location.file}`;
    const g = groups.get(key);
    if (g) g.push(f);
    else groups.set(key, [f]);
  }
  for (const g of groups.values()) {
    sortFindings(g);
    g.sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
    const [first, ...rest] = g as [Finding, ...Finding[]];
    if (rest.length) {
      first.relatedLocations = [...(first.relatedLocations ?? []), ...rest.map((r) => r.location)];
      first.evidence = {
        ...first.evidence,
        message: `${first.evidence.message} The same input also reaches ${rest.length} other sink(s) in this file (see related locations).`,
      };
    }
    out.push(first);
  }
  return out;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return findings.sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      cmp(a.location.file, b.location.file) ||
      a.location.line - b.location.line ||
      a.location.column - b.location.column ||
      cmp(a.ruleId, b.ruleId),
  );
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
