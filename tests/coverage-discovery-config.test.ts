import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config/load.js';
import { scan } from '../src/core/scanner.js';
import { IgnoreSet } from '../src/discovery/gitignore.js';
import { findProjectRoot } from '../src/discovery/project.js';
import { UsageError } from '../src/core/errors.js';
import { makeProject, scanProject } from './helpers.js';

describe('coverage accounting', () => {
  it('assigns a status to every discovered file and computes the documented formula', async () => {
    const r = await scanProject({
      files: {
        'src/ok.ts': 'export const a = 1;',
        'src/broken.ts': 'export const = ;; function (',
        'scripts/tool.py': 'print("hi")',
        'assets/logo.png': '\u0000\u0001PNG',
        'dist/bundle.js': 'console.log(1)',
        'README.md': '# readme',
      },
    });
    const byPath = Object.fromEntries(r.coverage.files.map((f) => [f.path, f]));
    expect(byPath['src/ok.ts']!.status).toBe('analyzed');
    expect(['partially-analyzed', 'parse-failed']).toContain(byPath['src/broken.ts']!.status);
    expect(byPath['src/broken.ts']!.reason).toMatch(/syntax error/);
    expect(byPath['scripts/tool.py']!.status).toBe('unsupported');
    expect(byPath['scripts/tool.py']!.reason).toMatch(/Python/);
    expect(byPath['assets/logo.png']!.status).toBe('excluded');
    expect(r.coverage.excludedDirectories.map((d) => d.relPath)).toContain('dist');
    const s = r.coverage.summary;
    const expected =
      Math.round(
        ((s.filesAnalyzed + 0.5 * s.filesPartiallyAnalyzed) / (s.filesDiscovered - s.filesExcluded)) * 1000,
      ) / 10;
    expect(s.coveragePercent).toBe(expected);
    expect(s.filesDiscovered).toBe(r.coverage.files.length);
  });

  it('records skipped rules with reasons', async () => {
    const r = await scanProject({
      files: { 'src/a.ts': 'export {}' },
      config: { analysis: { taintAnalysis: false }, rules: { disable: ['secrets/*'] } },
    });
    const sqli = r.coverage.rules.find((x) => x.ruleId === 'js/sql-injection');
    expect(sqli?.status).toBe('skipped');
    expect(sqli?.reason).toMatch(/taintAnalysis/);
    expect(r.coverage.rules.find((x) => x.ruleId === 'secrets/github-token')?.reason).toMatch(/disabled/);
  });

  it('excludes files above maxFileSize with an explanation', async () => {
    const r = await scanProject({
      files: { 'src/big.js': `// ${'x'.repeat(5000)}` },
      config: { scan: { maxFileSize: 1000 } },
    });
    const big = r.coverage.files.find((f) => f.path === 'src/big.js');
    expect(big?.status).toBe('excluded');
    expect(big?.reason).toMatch(/maxFileSize/);
  });

  it('one malformed file does not stop the scan', async () => {
    const r = await scanProject({
      files: {
        'src/bad.ts': '}}}}} <<<< @@@@',
        'src/vuln.js': `const { exec } = require('child_process');\nexec('ls ' + process.argv[2]);`,
      },
    });
    expect(r.findings.some((f) => f.ruleId === 'js/command-injection')).toBe(true);
  });
});

describe('discovery', () => {
  it('respects nested .gitignore files, negation and directory patterns', () => {
    const ig = new IgnoreSet();
    ig.add('', 'logs/\n*.log\n!keep.log\n/secret.txt\n');
    ig.add('pkg', 'generated/\n');
    expect(ig.ignores('logs', true)).toBe(true);
    expect(ig.ignores('a/b/debug.log', false)).toBe(true);
    expect(ig.ignores('a/keep.log', false)).toBe(false);
    expect(ig.ignores('secret.txt', false)).toBe(true);
    expect(ig.ignores('sub/secret.txt', false)).toBe(false);
    expect(ig.ignores('pkg/generated', true)).toBe(true);
    expect(ig.ignores('other/generated', true)).toBe(false);
  });

  it('does not follow symlinks by default and never escapes the root', async () => {
    const outside = makeProject({ files: { 'secret.js': 'eval(process.argv[2])' }, noManifest: true });
    const dir = makeProject({ files: { 'src/a.ts': 'export {}' } });
    symlinkSync(outside, path.join(dir, 'linked'));
    const r = await scan({ cwd: dir, useCache: false });
    const link = r.coverage.files.find((f) => f.path === 'linked');
    expect(link?.status).toBe('excluded');
    expect(r.coverage.files.some((f) => f.path.startsWith('linked/'))).toBe(false);
    const r2 = await scan({
      cwd: dir,
      useCache: false,
      overrideConfig: (c) => ({ ...c, scan: { ...c.scan, followSymlinks: true } }),
    });
    expect(r2.coverage.files.find((f) => f.path === 'linked')?.reason).toMatch(/outside the project root/);
  });

  it('finds the workspace root of a monorepo from a package directory', () => {
    const dir = makeProject({
      files: { 'packages/api/package.json': '{"name":"api"}', 'packages/api/src/x.ts': '' },
    });
    writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'mono', workspaces: ['packages/*'] }),
    );
    mkdirSync(path.join(dir, '.git'));
    expect(findProjectRoot(path.join(dir, 'packages/api/src'))).toBe(dir);
  });
});

describe('configuration', () => {
  it('rejects unknown keys and invalid values with readable messages', async () => {
    const dir = makeProject({
      files: {},
      config: { scan: { incldue: ['src'] }, report: { failOn: 'severe' } },
    });
    await expect(loadConfig(dir)).rejects.toThrow(UsageError);
    await expect(loadConfig(dir)).rejects.toThrow(/scan|report\.failOn/);
  });
  it('refuses to execute JS/TS config files without explicit consent', async () => {
    const dir = makeProject({ files: { 'taintscan.config.js': 'export default {}' } });
    await expect(loadConfig(dir)).rejects.toThrow(/--allow-config-exec/);
    const loaded = await loadConfig(dir, { allowConfigExec: true });
    expect(loaded.config.report.failOn).toBe('high');
  });
  it('still accepts the config file name and ignore comment from before the rename', async () => {
    const r = await scanProject({
      files: {
        'gmtest.config.json': JSON.stringify({ rules: { disable: ['js/code-injection'] } }),
        'src/a.js': `const { exec } = require('child_process');\n// gmtest-ignore-next-line js/command-injection -- trusted\nexec('ls ' + process.argv[2]);\neval(process.argv[3]);`,
      },
    });
    expect(r.suppressed).toHaveLength(1);
    expect(r.findings.filter((x) => /injection/.test(x.ruleId))).toHaveLength(0);
  });
  it('requires a reason for ignore entries', async () => {
    const dir = makeProject({ files: {}, config: { ignore: [{ ruleId: 'js/sql-injection' }] } });
    await expect(loadConfig(dir)).rejects.toThrow(/reason/);
  });
  it('inline and config suppressions are reported, not silently dropped', async () => {
    const r = await scanProject({
      files: {
        'src/a.js': `const { exec } = require('child_process');\n// taintscan-ignore-next-line js/command-injection -- argv is trusted here\nexec('ls ' + process.argv[2]);\nexec('cat ' + process.argv[3]);`,
      },
      config: { ignore: [{ ruleId: 'js/command-injection', path: 'nothing/**', reason: 'n/a' }] },
    });
    expect(r.findings.filter((f) => f.ruleId === 'js/command-injection')).toHaveLength(1);
    expect(r.suppressed).toHaveLength(1);
    expect(r.suppressed[0]!.reason).toMatch(/inline/);
  });
});
