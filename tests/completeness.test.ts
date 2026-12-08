import { describe, expect, it } from 'vitest';
import { run } from '../src/cli/main.js';
import { buildReportModel, render } from '../src/reporting/index.js';
import { makeProject, scanProject } from './helpers.js';

class Capture {
  chunks: string[] = [];
  isTTY = false;
  write(s: string | Uint8Array) {
    this.chunks.push(typeof s === 'string' ? s : Buffer.from(s).toString());
    return true;
  }
  get text() {
    return this.chunks.join('');
  }
}

async function cli(args: string[], cwd: string) {
  const stdout = new Capture();
  const stderr = new Capture();
  const code = await run(args, {
    cwd,
    stdout: stdout as unknown as NodeJS.WriteStream,
    stderr: stderr as unknown as NodeJS.WriteStream,
  });
  return { code, out: stdout.text, err: stderr.text };
}

const opts = { threshold: 'low' as const, failOn: 'high' as const, strict: false };

/**
 * A scan with zero findings must never look the same as a scan that could not
 * analyze everything. These tests pin the distinction across every reporter.
 */
describe('incomplete analysis is never reported as a clean pass', () => {
  it('a fully analyzed clean project is complete', async () => {
    const r = await scanProject({ files: { 'src/a.ts': 'export const x = 1;' } });
    const m = buildReportModel(r, opts);
    expect(m.summary.passed).toBe(true);
    expect(m.summary.analysisComplete).toBe(true);
    expect(m.summary.incompleteReasons).toEqual([]);
    const text = render(m, 'terminal', { color: false, verbose: false });
    expect(text).toContain('✔ Passed');
    expect(text).not.toMatch(/incomplete/i);
  });

  it('a file with syntax errors makes the result incomplete, without failing the run', async () => {
    const r = await scanProject({
      files: { 'src/a.ts': 'export const = ;', 'src/b.ts': 'export const y = 2;' },
    });
    const m = buildReportModel(r, opts);
    expect(m.summary.passed).toBe(true);
    expect(m.summary.analysisComplete).toBe(false);
    expect(m.summary.incompleteReasons.join(' ')).toMatch(/1 file\(s\) only partially analyzed/);
    const text = render(m, 'terminal', { color: false, verbose: false });
    expect(text).not.toContain('✔ Passed');
    expect(text).toMatch(/⚠ Passed with incomplete analysis/);
    expect(text).toMatch(/--strict/);
  });

  it('unsupported-language files make the result incomplete', async () => {
    const r = await scanProject({ files: { 'src/a.ts': 'export const x = 1;', 'tools/x.py': 'print(1)\n' } });
    const m = buildReportModel(r, opts);
    expect(m.summary.analysisComplete).toBe(false);
    expect(m.summary.incompleteReasons.join(' ')).toMatch(/1 file\(s\) in unsupported languages/);
    // Unsupported languages are a known product limitation, not a scan failure: --strict does not fail on them.
    expect(buildReportModel(r, { ...opts, strict: true }).summary.passed).toBe(true);
  });

  it('project-level analyzer failures (e.g. an OSV lookup) make the result incomplete and fail --strict', async () => {
    const r = await scanProject({ files: { 'src/a.ts': 'export const x = 1;' } });
    r.coverage.failures.push({ analyzer: 'dependencies', message: 'OSV lookup failed: timeout' });
    const m = buildReportModel(r, opts);
    expect(m.summary.passed).toBe(true);
    expect(m.summary.analysisComplete).toBe(false);
    expect(m.summary.incompleteReasons.join(' ')).toMatch(/OSV lookup failed: timeout/);
    const strict = buildReportModel(r, { ...opts, strict: true });
    expect(strict.summary.passed).toBe(false);
    expect(strict.summary.failureReasons.join(' ')).toMatch(/OSV lookup failed/);
  });

  it('JSON, SARIF and HTML all carry the completeness verdict', async () => {
    const r = await scanProject({ files: { 'src/a.ts': 'export const = ;' } });
    const m = buildReportModel(r, opts);
    const json = JSON.parse(render(m, 'json', { color: false, verbose: false }));
    expect(json.schemaVersion).toBe('1.1.0');
    expect(json.summary.analysisComplete).toBe(false);
    expect(json.summary.incompleteReasons.length).toBeGreaterThan(0);
    const sarif = JSON.parse(render(m, 'sarif', { color: false, verbose: false }));
    expect(sarif.runs[0].properties.analysisComplete).toBe(false);
    const html = render(m, 'html', { color: false, verbose: false });
    expect(html).toContain('Passed with incomplete analysis');
  });

  it('the CLI keeps exit code 0 for an incomplete pass (backward compatible), 1 with --strict', async () => {
    const dir = makeProject({ files: { 'src/a.ts': 'export const = ;' } });
    const plain = await cli(['test', '--no-cache'], dir);
    expect(plain.code).toBe(0);
    expect(plain.out).toMatch(/⚠ Passed with incomplete analysis/);
    expect((await cli(['test', '--no-cache', '--strict'], dir)).code).toBe(1);
  });
});
