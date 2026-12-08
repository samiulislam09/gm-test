import { allRules } from '../analyzers/index.js';
import type { Finding, RuleMeta, Severity } from '../core/types.js';
import type { ReportModel } from './model.js';

const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
  info: '1.0',
};
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};
const PRECISION = { high: 'high', medium: 'medium', low: 'low' } as const;

/** SARIF 2.1.0 output compatible with GitHub Code Scanning. */
export function renderSarif(model: ReportModel): string {
  const { result, findings } = model;
  const known = new Map(allRules().map((r) => [r.id, r]));
  const usedIds = [...new Set(findings.map((f) => f.ruleId))].sort();
  const rules = usedIds.map((id) =>
    sarifRule(
      known.get(id),
      findings.find((f) => f.ruleId === id)!,
    ),
  );
  const index = new Map(usedIds.map((id, i) => [id, i]));

  const notifications = [
    ...result.coverage.failures.map((f) => ({
      level: 'error',
      message: { text: `${f.analyzer}: ${f.message}` },
      ...(f.file
        ? { locations: [{ physicalLocation: { artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' } } }] }
        : {}),
    })),
    ...result.coverage.files
      .filter((f) => f.status === 'parse-failed' || f.status === 'timed-out')
      .map((f) => ({
        level: 'warning',
        message: { text: `${f.status}: ${f.reason ?? ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.path, uriBaseId: '%SRCROOT%' } } }],
      })),
  ];

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'gmtest',
            semanticVersion: result.meta.version,
            version: result.meta.version,
            informationUri: 'https://www.npmjs.com/package/@sawon19/gmtest',
            rules,
          },
        },
        originalUriBaseIds: { '%SRCROOT%': { uri: toFileUri(result.meta.root) } },
        invocations: [
          {
            executionSuccessful: result.meta.analyzers.every((a) => a.status !== 'failed'),
            startTimeUtc: result.meta.startedAt,
            toolExecutionNotifications: notifications,
          },
        ],
        results: findings.map((f) => sarifResult(f, index.get(f.ruleId)!)),
        properties: {
          coverage: result.coverage.summary,
          analysisComplete: model.summary.analysisComplete,
          incompleteReasons: model.summary.incompleteReasons,
        },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

function sarifRule(meta: RuleMeta | undefined, sample: Finding) {
  const title = meta?.title ?? sample.title;
  const description = meta?.description ?? sample.description;
  const remediation = meta?.remediation ?? sample.remediation;
  const refs = meta?.references ?? sample.references;
  const severity = meta?.severity ?? sample.severity;
  return {
    id: sample.ruleId,
    name: sample.ruleId.replace(/[^A-Za-z0-9]+(.)?/g, (_m, c: string | undefined) =>
      c ? c.toUpperCase() : '',
    ),
    shortDescription: { text: title },
    fullDescription: { text: description },
    help: {
      text: `${remediation}\n\nReferences:\n${refs.map((r) => `- ${r}`).join('\n')}`,
      markdown: `${remediation}\n\n**References**\n${refs.map((r) => `- <${r}>`).join('\n')}`,
    },
    ...(refs[0] ? { helpUri: refs[0] } : {}),
    defaultConfiguration: { level: LEVEL[severity] },
    properties: {
      tags: ['security', sample.category, ...sample.cwe.map((c) => `external/cwe/${c.toLowerCase()}`)],
      precision: PRECISION[meta?.confidence ?? sample.confidence],
      'security-severity': SECURITY_SEVERITY[severity],
    },
  };
}

function sarifResult(f: Finding, ruleIndex: number) {
  const region = {
    startLine: f.location.line,
    startColumn: f.location.column,
    ...(f.location.endLine ? { endLine: f.location.endLine } : {}),
    ...(f.location.endColumn ? { endColumn: f.location.endColumn } : {}),
  };
  const res: Record<string, unknown> = {
    ruleId: f.ruleId,
    ruleIndex,
    level: LEVEL[f.severity],
    message: { text: `${f.title}: ${f.evidence.message}` },
    locations: [
      { physicalLocation: { artifactLocation: { uri: f.location.file, uriBaseId: '%SRCROOT%' }, region } },
    ],
    partialFingerprints: { 'gmtest/v1': f.fingerprint },
    properties: {
      severity: f.severity,
      confidence: f.confidence,
      origin: f.origin,
      'security-severity': SECURITY_SEVERITY[f.severity],
    },
  };
  if (f.trace?.length) {
    res.codeFlows = [
      {
        threadFlows: [
          {
            locations: f.trace.map((s) => ({
              location: {
                physicalLocation: {
                  artifactLocation: { uri: s.file, uriBaseId: '%SRCROOT%' },
                  region: { startLine: s.line, startColumn: s.column },
                },
                message: { text: s.description },
              },
              kinds: [s.kind],
            })),
          },
        ],
      },
    ];
  }
  if (f.relatedLocations?.length) {
    res.relatedLocations = f.relatedLocations.map((l, i) => ({
      id: i,
      physicalLocation: {
        artifactLocation: { uri: l.file, uriBaseId: '%SRCROOT%' },
        region: { startLine: l.line, startColumn: l.column },
      },
    }));
  }
  return res;
}

function toFileUri(p: string): string {
  const posix = p.split('\\').join('/');
  const withSlash = posix.endsWith('/') ? posix : `${posix}/`;
  return `file://${withSlash.startsWith('/') ? '' : '/'}${encodeURI(withSlash)}`;
}
