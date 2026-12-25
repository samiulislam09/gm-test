import path from 'node:path';
import { writeFileSync } from 'node:fs';
import { ensureDir } from '../../cache/file-cache.js';
import type { ReportFormat } from '../../config/schema.js';
import { EXIT_CODES, errorMessage } from '../../core/errors.js';
import { createLogger } from '../../core/logger.js';
import { scan, type ScanResult } from '../../core/scanner.js';
import type { Confidence, Severity } from '../../core/types.js';
import { buildReportModel, render, resolveOutputPath, writeReportFile } from '../../reporting/index.js';
import { shouldUseColor } from '../../reporting/terminal.js';
import { VERSION } from '../../version.js';
import type { LauncherInfo } from '../main.js';

export interface TestOptions {
  path?: string;
  full?: boolean;
  changed?: boolean | string;
  strict?: boolean;
  severity?: Severity;
  failOn?: Severity;
  failOnConfidence?: Confidence;
  format?: ReportFormat;
  output?: string;
  config?: string;
  allowConfigExec?: boolean;
  online?: boolean;
  offline?: boolean;
  cache?: boolean;
  color?: boolean;
  verbose?: boolean;
  quiet?: boolean;
}

export interface CommandIO {
  cwd: string;
  stdout: NodeJS.WriteStream;
  stderr: NodeJS.WriteStream;
  launcher?: LauncherInfo;
}

export const LAST_SCAN_FILE = path.join('.taintscan', 'last-scan.json');

export async function testCommand(opts: TestOptions, io: CommandIO): Promise<number> {
  const logger = createLogger({ verbose: !!opts.verbose, quiet: !!opts.quiet, stream: io.stderr });
  logger.verbose(`taintscan ${VERSION} (node ${process.version}, ${process.platform}-${process.arch})`);
  if (io.launcher) {
    const l = io.launcher;
    if (l.delegated)
      logger.verbose(
        `using the project's local taintscan installation at ${l.runningFrom} (invoked from ${l.invokedFrom})`,
      );
    else
      logger.verbose(
        `using taintscan installed at ${l.runningFrom}${l.localDisabled ? ' (local resolution disabled)' : ''}`,
      );
  }

  const controller = new AbortController();
  let interrupts = 0;
  const onSigint = () => {
    interrupts++;
    if (interrupts > 1) process.exit(EXIT_CODES.cancelled);
    io.stderr.write('\nCancelling… (press Ctrl+C again to force quit)\n');
    controller.abort();
  };
  process.on('SIGINT', onSigint);

  const target = path.resolve(io.cwd, opts.path ?? '.');
  if (!opts.quiet && io.stderr.isTTY) io.stderr.write(`Scanning ${target} …\n`);

  let result: ScanResult;
  try {
    result = await scan({
      cwd: target,
      ...(opts.config ? { configPath: path.resolve(io.cwd, opts.config) } : {}),
      allowConfigExec: !!opts.allowConfigExec,
      changed: opts.changed !== undefined && opts.changed !== false,
      ...(typeof opts.changed === 'string' ? { changedBase: opts.changed } : {}),
      useCache: opts.cache !== false && !opts.full,
      signal: controller.signal,
      logger,
      overrideConfig: (c) => ({
        ...c,
        analysis: { ...c.analysis, online: opts.offline ? false : opts.online ? true : c.analysis.online },
      }),
    });
  } finally {
    process.off('SIGINT', onSigint);
  }

  const format: ReportFormat = opts.format ?? result.config.report.format;
  const threshold: Severity = opts.severity ?? result.config.report.severityThreshold;
  const failOn: Severity = opts.strict ? 'low' : (opts.failOn ?? result.config.report.failOn);
  const model = buildReportModel(result, {
    threshold,
    failOn,
    strict: !!opts.strict,
    failOnConfidence: opts.failOnConfidence ?? result.config.report.failOnConfidence,
  });

  if (opts.cache !== false) saveLastScan(result, logger);

  const outputSpec = opts.output
    ? { output: opts.output, source: 'cli' as const }
    : result.config.report.output
      ? { output: result.config.report.output, source: 'config' as const }
      : undefined;
  if (outputSpec) {
    const file = resolveOutputPath({
      ...outputSpec,
      root: outputSpec.source === 'cli' ? io.cwd : result.meta.root,
      format,
    });
    writeReportFile(file, render(model, format, { color: false, verbose: !!opts.verbose }));
    if (format !== 'terminal') {
      // Keep the human summary visible when the full report goes to a file.
      io.stdout.write(
        render(model, 'terminal', {
          color: opts.color !== false && shouldUseColor(io.stdout),
          verbose: false,
          maxDetailed: opts.quiet ? 0 : 20,
        }),
      );
    }
    logger.info(`Report written to ${file}`);
  } else {
    const color = format === 'terminal' && opts.color !== false && shouldUseColor(io.stdout);
    io.stdout.write(render(model, format, { color, verbose: !!opts.verbose }));
  }
  return model.summary.passed ? EXIT_CODES.ok : EXIT_CODES.findings;
}

function saveLastScan(result: ScanResult, logger: ReturnType<typeof createLogger>): void {
  try {
    const dir = path.join(result.meta.root, '.taintscan');
    if (!ensureDir(dir)) return;
    writeFileSync(path.join(result.meta.root, LAST_SCAN_FILE), JSON.stringify(result), { mode: 0o600 });
  } catch (err) {
    logger.verbose(`could not save last scan: ${errorMessage(err)}`);
  }
}
