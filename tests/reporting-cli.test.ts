import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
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

const VULN = {
  'src/app.js': `const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\napp.get('/x', (req, res) => { exec('ls ' + req.query.dir); });\n`,
};

describe('reporters', () => {
  const opts = { threshold: 'low' as const, failOn: 'high' as const, strict: false };

  it('JSON report is versioned and complete', async () => {
    const r = await scanProject({ files: VULN, dependencies: { express: '^4.0.0' } });
    const json = JSON.parse(render(buildReportModel(r, opts), 'json', { color: false, verbose: false }));
    expect(json.schemaVersion).toBe('1.2.0');
    expect(json.summary.passed).toBe(false);
    expect(json.findings[0]).toMatchObject({
      ruleId: 'js/command-injection',
      severity: 'critical',
      location: { file: 'src/app.js', line: 4 },
    });
    expect(json.coverage.summary.formula).toContain('analyzed');
    expect(json.disclaimer).toMatch(/not proof/);
  });

  it('SARIF report is valid 2.1.0 with code flows and stable fingerprints', async () => {
    const r = await scanProject({ files: VULN, dependencies: { express: '^4.0.0' } });
    const sarif = JSON.parse(render(buildReportModel(r, opts), 'sarif', { color: false, verbose: false }));
    expect(sarif.version).toBe('2.1.0');
    const run0 = sarif.runs[0];
    const res = run0.results.find((x: { ruleId: string }) => x.ruleId === 'js/command-injection');
    expect(run0.tool.driver.rules[res.ruleIndex].id).toBe('js/command-injection');
    expect(res.level).toBe('error');
    expect(res.partialFingerprints['taintscan/v1']).toMatch(/^[0-9a-f]{16}$/);
    expect(res.codeFlows[0].threadFlows[0].locations.length).toBeGreaterThanOrEqual(2);
    expect(run0.tool.driver.rules[res.ruleIndex].properties['security-severity']).toBe('9.5');
  });

  it('HTML report escapes project content and pins its script with a CSP hash', async () => {
    // Windows forbids < > in file names; still exercise attribute/entity escaping there.
    const evilName =
      process.platform === 'win32'
        ? `src/x' onerror=alert(1) &amp;.js`
        : 'src/<img src=x onerror=alert(1)>.js';
    const r = await scanProject({
      files: {
        [evilName]: `const { exec } = require('child_process');\nexec('ls ' + process.argv[2] + '</script><script>alert(1)</script>');`,
      },
    });
    const html = render(buildReportModel(r, opts), 'html', { color: false, verbose: false });
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain("x' onerror");
    expect(html).not.toContain('<script>alert(1)</script>');
    const script = /<script>([\s\S]*?)<\/script>/.exec(html)![1]!;
    const hash = createHash('sha256').update(script).digest('base64');
    expect(html).toContain(`script-src 'sha256-${hash}'`);
  });

  it('terminal output neutralizes escape sequences from scanned files', async () => {
    const r = await scanProject({
      files: {
        'src/a.js': `const { exec } = require('child_process');\nexec('ls \u001b[2J\u001b]0;pwned\u0007' + process.argv[2]);`,
      },
    });
    const text = render(buildReportModel(r, opts), 'terminal', { color: false, verbose: true });
    expect(text).not.toContain('\u001b');
    expect(text).not.toContain('\u0007');
    expect(text).toContain('\\u001b');
  });
});

describe('CLI', () => {
  it('taintscan test: exit 1 with findings at/above fail-on, 0 when below', async () => {
    const dir = makeProject({ files: VULN, dependencies: { express: '^4.0.0' } });
    expect((await cli(['test', '--no-cache', '--format', 'json'], dir)).code).toBe(1);
    const lowFail = await cli(['test', '--no-cache', '--format', 'json', '--fail-on', 'critical'], dir);
    expect(lowFail.code).toBe(1);
    const clean = makeProject({ files: { 'src/a.ts': 'export const x = 1;' } });
    const ok = await cli(['test', '--no-cache'], clean);
    expect(ok.code).toBe(0);
    expect(ok.out).toContain('Passed');
  });

  it('taintscan test --severity hides findings without changing the failure decision', async () => {
    const dir = makeProject({ files: { 'src/a.ts': `localStorage.setItem('token', t);` } });
    const shown = await cli(['test', '--no-cache', '--format', 'json'], dir);
    const hidden = await cli(['test', '--no-cache', '--format', 'json', '--severity', 'high'], dir);
    expect(JSON.parse(shown.out).findings.length).toBeGreaterThan(0);
    expect(JSON.parse(hidden.out).findings).toHaveLength(0);
    expect(hidden.code).toBe(0);
  });

  it('taintscan test --strict fails on low findings and on files that failed to parse', async () => {
    const dir = makeProject({ files: { 'src/a.ts': 'export const = ;' } });
    const res = await cli(['test', '--no-cache', '--strict', '--format', 'json'], dir);
    expect(res.code).toBe(1);
    expect(JSON.parse(res.out).summary.failureReasons.join(' ')).toMatch(/strict/);
  });

  it('--json/--sarif/--html are shorthands for --format; conflicting flags are usage errors', async () => {
    const dir = makeProject({ files: { 'src/a.ts': 'export const x = 1;' } });
    expect(JSON.parse((await cli(['test', '--no-cache', '--json'], dir)).out).schemaVersion).toBe('1.2.0');
    expect(JSON.parse((await cli(['test', '--no-cache', '--sarif'], dir)).out).version).toBe('2.1.0');
    expect((await cli(['test', '--no-cache', '--html'], dir)).out).toMatch(/^<!doctype html>/i);
    const both = await cli(['test', '--no-cache', '--json', '--format', 'sarif'], dir);
    expect(both.code).toBe(2);
    const net = await cli(['test', '--no-cache', '--online', '--offline'], dir);
    expect(net.code).toBe(2);
  });

  it('--offline overrides analysis.online from the config', async () => {
    const dir = makeProject({ files: {}, config: { analysis: { online: true } } });
    const res = await cli(['test', '--no-cache', '--offline', '--json'], dir);
    const rule = JSON.parse(res.out).coverage.rules.find(
      (r: { ruleId: string }) => r.ruleId === 'deps/known-vulnerability',
    );
    expect(rule.status).toBe('skipped');
    expect(rule.reason).toMatch(/offline/);
  });

  it('invalid config and unknown flags exit with 2', async () => {
    const dir = makeProject({ files: {}, config: { report: { format: 'pdf' } } });
    const bad = await cli(['test', '--no-cache'], dir);
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/report\.format/);
    expect((await cli(['test', '--bogus'], dir)).code).toBe(2);
    expect((await cli(['test', '--format', 'pdf'], dir)).code).toBe(2);
  });

  it('writes reports to --output and re-renders them with taintscan report', async () => {
    const dir = makeProject({ files: VULN, dependencies: { express: '^4.0.0' } });
    const res = await cli(['test', '--format', 'sarif', '--output', 'reports'], dir);
    expect(res.code).toBe(1);
    expect(existsSync(path.join(dir, 'reports', 'taintscan-report.sarif'))).toBe(true);
    const rep = await cli(['report', '--format', 'json'], dir);
    expect(rep.code).toBe(1);
    expect(
      JSON.parse(rep.out).findings.some((f: { ruleId: string }) => f.ruleId === 'js/command-injection'),
    ).toBe(true);
  });

  it('refuses report.output from config that escapes the project', async () => {
    const dir = makeProject({ files: {}, config: { report: { format: 'json', output: '../../outside' } } });
    const res = await cli(['test', '--no-cache'], dir);
    expect(res.code).toBe(2);
    expect(res.err).toMatch(/inside the project root/);
  });

  it('taintscan init creates config, updates .gitignore and adds the npm script', async () => {
    const dir = makeProject({ files: { '.gitignore': 'node_modules\n' } });
    const res = await cli(['init', '--script'], dir);
    expect(res.code).toBe(0);
    expect(JSON.parse(readFileSync(path.join(dir, 'taintscan.config.json'), 'utf8')).report.failOn).toBe(
      'high',
    );
    expect(readFileSync(path.join(dir, '.gitignore'), 'utf8')).toContain('.taintscan/');
    expect(JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).scripts.security).toBe(
      'taintscan test',
    );
    expect((await cli(['init'], dir)).code).toBe(2);
    expect((await cli(['config'], dir)).out).toContain('valid');
  });

  it('taintscan rules lists and describes rules; taintscan version reports the installation', async () => {
    const dir = makeProject({ files: {} });
    const list = await cli(['rules'], dir);
    expect(list.out).toContain('js/sql-injection');
    const one = await cli(['rules', 'js/sql-injection'], dir);
    expect(one.out).toContain('CWE-89');
    expect((await cli(['rules', 'nope/nope'], dir)).code).toBe(2);
    const v = JSON.parse((await cli(['version', '--json'], dir)).out);
    expect(v.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('uses the cache on the second run and produces identical findings', async () => {
    const dir = makeProject({ files: VULN, dependencies: { express: '^4.0.0' } });
    const a = JSON.parse((await cli(['test', '--format', 'json'], dir)).out);
    const b = JSON.parse((await cli(['test', '--format', 'json'], dir)).out);
    expect(b.meta.cache.hits).toBeGreaterThan(0);
    expect(b.findings.map((f: { fingerprint: string }) => f.fingerprint)).toEqual(
      a.findings.map((f: { fingerprint: string }) => f.fingerprint),
    );
  });
});
