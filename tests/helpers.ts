import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach } from 'vitest';
import { scan, type ScanOptions, type ScanResult } from '../src/core/scanner.js';
import type { Finding } from '../src/core/types.js';

const dirs: string[] = [];

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

export interface ProjectSpec {
  files: Record<string, string>;
  dependencies?: Record<string, string>;
  /** Written as taintscan.config.json when provided. */
  config?: unknown;
  /** Skip creating package.json. */
  noManifest?: boolean;
}

/** Creates a throwaway project directory with the given files and returns its path. */
export function makeProject(spec: ProjectSpec): string {
  const dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'taintscan-test-')));
  dirs.push(dir);
  if (!spec.noManifest) {
    writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: spec.dependencies ?? {} }, null, 2),
    );
  }
  if (spec.config !== undefined)
    writeFileSync(path.join(dir, 'taintscan.config.json'), JSON.stringify(spec.config));
  for (const [rel, content] of Object.entries(spec.files)) {
    const abs = path.join(dir, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return dir;
}

export async function scanProject(spec: ProjectSpec, opts: Partial<ScanOptions> = {}): Promise<ScanResult> {
  const dir = makeProject(spec);
  return scan({ cwd: dir, useCache: false, ...opts });
}

/** Scans a single JS/TS file (default `src/index.ts`) and returns findings for one rule. */
export async function findingsFor(
  ruleId: string,
  code: string,
  opts: { file?: string; dependencies?: Record<string, string>; extraFiles?: Record<string, string> } = {},
): Promise<Finding[]> {
  const result = await scanProject({
    files: { [opts.file ?? 'src/index.ts']: code, ...(opts.extraFiles ?? {}) },
    dependencies: opts.dependencies ?? {},
  });
  return result.findings.filter((f) => f.ruleId === ruleId);
}

export const EXPRESS = { express: '^4.19.2' };
