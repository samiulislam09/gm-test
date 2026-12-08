import { describe, expect, it } from 'vitest';
import { run } from '../src/cli/main.js';
import { buildReportModel, render } from '../src/reporting/index.js';
import { EXPRESS, makeProject, scanProject } from './helpers.js';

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

// A high-severity finding in a test file: reported, but at low confidence.
const TEST_ONLY = {
  'src/app.test.ts': `import express from 'express';\nconst app = express();\napp.get('/x', (req, res) => res.send('<p>' + req.query.q + '</p>'));`,
};
// The same flow in application code: medium/high confidence.
const APP = {
  'src/app.ts': `import express from 'express';\nconst app = express();\napp.get('/x', (req, res) => res.send('<p>' + req.query.q + '</p>'));`,
};
const opts = { threshold: 'low' as const, failOn: 'high' as const, strict: false };

describe('failing on confidence', () => {
  it('low-confidence findings are reported but do not fail the run by default', async () => {
    const r = await scanProject({ files: TEST_ONLY, dependencies: EXPRESS });
    const xss = r.findings.find((f) => f.ruleId === 'js/reflected-xss');
    expect(xss).toMatchObject({ severity: 'high', confidence: 'low' });
    const m = buildReportModel(r, opts);
    expect(m.summary.passed).toBe(true);
    expect(m.summary.failOnConfidence).toBe('medium');
    expect(m.summary.notCountedLowConfidence).toBeGreaterThanOrEqual(1);
    expect(m.findings.some((f) => f.ruleId === 'js/reflected-xss')).toBe(true);
    const text = render(m, 'terminal', { color: false, verbose: false });
    expect(text).toMatch(/low-confidence finding\(s\) at or above "high" not counted/);
  });

  it('--strict and failOnConfidence: low make them fail', async () => {
    const r = await scanProject({ files: TEST_ONLY, dependencies: EXPRESS });
    expect(buildReportModel(r, { ...opts, strict: true }).summary.passed).toBe(false);
    expect(buildReportModel(r, { ...opts, failOnConfidence: 'low' }).summary.passed).toBe(false);
  });

  it('findings with medium or high confidence still fail', async () => {
    const r = await scanProject({ files: APP, dependencies: EXPRESS });
    const m = buildReportModel(r, opts);
    expect(m.summary.passed).toBe(false);
    expect(m.summary.failureReasons.join(' ')).toMatch(/at or above "high" severity/);
  });

  it('CLI: default exit 0, --fail-on-confidence low and --strict exit 1, config is honored', async () => {
    const dir = makeProject({ files: TEST_ONLY, dependencies: EXPRESS });
    const plain = await cli(['test', '--no-cache'], dir);
    expect(plain.code).toBe(0);
    expect((await cli(['test', '--no-cache', '--fail-on-confidence', 'low'], dir)).code).toBe(1);
    expect((await cli(['test', '--no-cache', '--strict'], dir)).code).toBe(1);
    expect((await cli(['test', '--no-cache', '--fail-on-confidence', 'maybe'], dir)).code).toBe(2);
    const configured = makeProject({
      files: TEST_ONLY,
      dependencies: EXPRESS,
      config: { report: { failOnConfidence: 'low' } },
    });
    expect((await cli(['test', '--no-cache'], configured)).code).toBe(1);
    const json = JSON.parse((await cli(['test', '--no-cache', '--json'], dir)).out);
    expect(json.schemaVersion).toBe('1.2.0');
    expect(json.summary.failOnConfidence).toBe('medium');
  });
});
