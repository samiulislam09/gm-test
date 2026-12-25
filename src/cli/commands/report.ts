import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import type { ReportFormat } from '../../config/schema.js';
import { EXIT_CODES, UsageError } from '../../core/errors.js';
import type { ScanResult } from '../../core/scanner.js';
import type { Confidence, Severity } from '../../core/types.js';
import { findProjectRoot } from '../../discovery/project.js';
import { buildReportModel, render, resolveOutputPath, writeReportFile } from '../../reporting/index.js';
import { shouldUseColor } from '../../reporting/terminal.js';
import { LAST_SCAN_FILE } from './test.js';

export interface ReportOptions {
  format: ReportFormat;
  input?: string;
  output?: string;
  severity?: Severity;
  failOn?: Severity;
  failOnConfidence?: Confidence;
  strict?: boolean;
  color?: boolean;
  verbose?: boolean;
}

export async function reportCommand(
  opts: ReportOptions,
  io: { cwd: string; stdout: NodeJS.WriteStream },
): Promise<number> {
  const file = opts.input
    ? path.resolve(io.cwd, opts.input)
    : path.join(findProjectRoot(io.cwd), LAST_SCAN_FILE);
  if (!existsSync(file)) {
    throw new UsageError(
      `No saved scan found at ${file}. Run \`taintscan test\` first (the scan is saved unless --no-cache is used).`,
    );
  }
  let result: ScanResult;
  try {
    result = JSON.parse(readFileSync(file, 'utf8')) as ScanResult;
    // 'gmtest': scans saved before the package was renamed.
    if (!['taintscan', 'gmtest'].includes(result?.meta?.tool) || !Array.isArray(result.findings))
      throw new Error('not a taintscan scan');
  } catch (err) {
    throw new UsageError(`${file} is not a valid saved taintscan scan: ${(err as Error).message}`);
  }
  const model = buildReportModel(result, {
    threshold: opts.severity ?? result.config.report.severityThreshold,
    failOn: opts.strict ? 'low' : (opts.failOn ?? result.config.report.failOn),
    failOnConfidence: opts.failOnConfidence ?? result.config.report.failOnConfidence ?? 'medium',
    strict: !!opts.strict,
  });
  if (opts.output) {
    const out = resolveOutputPath({ output: opts.output, source: 'cli', root: io.cwd, format: opts.format });
    writeReportFile(out, render(model, opts.format, { color: false, verbose: !!opts.verbose }));
    io.stdout.write(`Report written to ${out}\n`);
  } else {
    const color = opts.format === 'terminal' && opts.color !== false && shouldUseColor(io.stdout);
    io.stdout.write(render(model, opts.format, { color, verbose: !!opts.verbose }));
  }
  return model.summary.passed ? EXIT_CODES.ok : EXIT_CODES.findings;
}
