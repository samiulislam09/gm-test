import { existsSync, lstatSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { ReportFormat } from '../config/schema.js';
import { UsageError } from '../core/errors.js';
import { isInside } from '../discovery/files.js';
import { renderHtml } from './html.js';
import { renderJson } from './json.js';
import type { ReportModel } from './model.js';
import { renderSarif } from './sarif.js';
import { renderTerminal, type TerminalOptions } from './terminal.js';

export { buildReportModel, type ReportModel, type ReportOptions } from './model.js';

export const REPORT_EXTENSIONS: Record<ReportFormat, string> = {
  terminal: 'txt',
  json: 'json',
  html: 'html',
  sarif: 'sarif',
};

export function render(model: ReportModel, format: ReportFormat, terminal: TerminalOptions): string {
  switch (format) {
    case 'json':
      return renderJson(model);
    case 'sarif':
      return renderSarif(model);
    case 'html':
      return renderHtml(model);
    case 'terminal':
      return renderTerminal(model, terminal);
  }
}

export interface OutputTarget {
  /** Path given by the user. */
  output: string;
  /** Where the path came from. Paths from a (possibly untrusted) project config must stay inside the project. */
  source: 'cli' | 'config';
  root: string;
  format: ReportFormat;
}

/**
 * Resolves the report file path. A directory (existing, or a path without an
 * extension) receives `taintscan-report.<ext>`. Refuses to write through symlinks
 * and refuses config-provided paths that escape the project root.
 */
export function resolveOutputPath(t: OutputTarget): string {
  const base = path.resolve(t.root, t.output);
  if (t.source === 'config' && !isInside(t.root, base)) {
    throw new UsageError(
      `report.output in the config file must stay inside the project root (got ${t.output}).`,
    );
  }
  const isDir = (existsSync(base) && statSync(base).isDirectory()) || path.extname(base) === '';
  const file = isDir ? path.join(base, `taintscan-report.${REPORT_EXTENSIONS[t.format]}`) : base;
  if (existsSync(file) && lstatSync(file).isSymbolicLink()) {
    throw new UsageError(`Refusing to overwrite symbolic link ${file}.`);
  }
  return file;
}

export function writeReportFile(file: string, content: string): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content, { encoding: 'utf8' });
}
