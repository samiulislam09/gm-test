import type { ReportModel } from './model.js';

export const JSON_SCHEMA_VERSION = '1.2.0';

/**
 * Stable machine-readable report. The shape is versioned by `schemaVersion`;
 * fields are only added in minor versions, never renamed or removed.
 */
export function renderJson(model: ReportModel): string {
  const { result, summary, findings } = model;
  const report = {
    schemaVersion: JSON_SCHEMA_VERSION,
    meta: result.meta,
    project: {
      name: result.project.name,
      packageManager: result.project.packageManager,
      frameworks: result.project.frameworks,
      isMonorepo: result.project.isMonorepo,
      workspaces: result.project.workspaces,
    },
    summary,
    findings,
    suppressed: result.suppressed.map((s) => ({ reason: s.reason, finding: s.finding })),
    coverage: result.coverage,
    warnings: result.warnings,
    disclaimer:
      'taintscan reports issues its analyzers can detect. A clean report is not proof that the application is secure; ' +
      'see coverage for what was and was not analyzed.',
  };
  return `${JSON.stringify(report, null, 2)}\n`;
}
