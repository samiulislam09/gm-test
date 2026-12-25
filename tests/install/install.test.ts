/**
 * End-to-end installation tests against the packed npm tarball.
 * Run with `npm run test:install` (requires registry access for dependencies).
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repo = path.resolve(import.meta.dirname, '../..');
const isWin = process.platform === 'win32';
let work: string;
let tarball: string;
let project: string;
let bare: string;
let globalPrefix: string;

function sh(cmd: string, args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = spawnSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    shell: isWin,
    env: { ...process.env, NO_COLOR: '1', ...env },
    timeout: 300_000,
  });
  return { code: r.status ?? -1, out: r.stdout ?? '', err: r.stderr ?? '' };
}

function makeProject(dir: string) {
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify(
      {
        name: path.basename(dir),
        version: '1.0.0',
        private: true,
        scripts: { security: 'taintscan test --no-cache' },
      },
      null,
      2,
    ),
  );
  writeFileSync(
    path.join(dir, 'src', 'app.js'),
    "const { exec } = require('child_process');\nmodule.exports = (req, res) => exec('ls ' + req.query.dir);\n",
  );
}

const globalBin = () =>
  isWin ? path.join(globalPrefix, 'taintscan.cmd') : path.join(globalPrefix, 'bin', 'taintscan');

beforeAll(() => {
  work = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'taintscan-install-')));
  const pack = sh('npm', ['pack', '--pack-destination', work, '--silent'], repo);
  expect(pack.code, pack.err).toBe(0);
  tarball = path.join(
    work,
    readdirSync(work).find((f) => f.endsWith('.tgz'))!,
  );
  project = path.join(work, 'project');
  bare = path.join(work, 'bare');
  globalPrefix = path.join(work, 'global');
  makeProject(project);
  makeProject(bare);
  const local = sh('npm', ['install', '-D', tarball, '--no-audit', '--no-fund', '--ignore-scripts'], project);
  expect(local.code, local.err).toBe(0);
  const global = sh(
    'npm',
    ['install', '-g', tarball, '--prefix', globalPrefix, '--no-audit', '--no-fund', '--ignore-scripts'],
    work,
  );
  expect(global.code, global.err).toBe(0);
}, 600_000);

afterAll(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

describe('installation', () => {
  it('local install: npx taintscan test finds the vulnerability and exits 1', () => {
    const r = sh('npx', ['--no-install', 'taintscan', 'test', '--no-cache', '--format', 'json'], project);
    expect(r.code).toBe(1);
    expect(JSON.parse(r.out).findings.map((f: { ruleId: string }) => f.ruleId)).toContain(
      'js/command-injection',
    );
  });

  it('npm run security uses the local installation', () => {
    const r = sh('npm', ['run', 'security', '--silent'], project);
    expect(r.code).toBe(1);
    expect(r.out).toContain('OS command injection');
  });

  it('global install works in a project without a local installation', () => {
    const r = sh(globalBin(), ['version', '--json'], bare);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out).delegatedToLocal).toBe(false);
    expect(sh(globalBin(), ['test', '--no-cache'], bare).code).toBe(1);
  });

  it('global taintscan delegates to the project-local installation, unless --no-local', () => {
    const delegated = JSON.parse(sh(globalBin(), ['version', '--json'], project).out);
    expect(delegated.delegatedToLocal).toBe(true);
    expect(realpathSync(delegated.installation)).toBe(
      realpathSync(path.join(project, 'node_modules', 'taintscan')),
    );
    const forced = JSON.parse(sh(globalBin(), ['version', '--json', '--no-local'], project).out);
    expect(forced.delegatedToLocal).toBe(false);
  });

  it('global and local runs produce identical findings', () => {
    const fp = (out: string) => JSON.parse(out).findings.map((f: { fingerprint: string }) => f.fingerprint);
    const local = sh('npx', ['--no-install', 'taintscan', 'test', '--no-cache', '--format', 'json'], project);
    const global = sh(globalBin(), ['test', '--no-cache', '--format', 'json', '--no-local'], project);
    expect(fp(global.out)).toEqual(fp(local.out));
  });

  it.each(['gm', 'gmtest'])('the former executable name %s still works', (name) => {
    const alias = isWin ? path.join(globalPrefix, `${name}.cmd`) : path.join(globalPrefix, 'bin', name);
    expect(sh(alias, ['version'], bare).code).toBe(0);
  });

  it('a project that still pins @sawon19/gmtest keeps running that version', () => {
    const legacy = path.join(work, 'legacy');
    const pkg = path.join(legacy, 'node_modules', '@sawon19', 'gmtest');
    makeProject(legacy);
    mkdirSync(path.join(pkg, 'dist', 'cli'), { recursive: true });
    writeFileSync(
      path.join(pkg, 'package.json'),
      JSON.stringify({ name: '@sawon19/gmtest', type: 'module' }),
    );
    writeFileSync(
      path.join(pkg, 'dist', 'cli', 'main.js'),
      "export const run = async () => { console.log('legacy ran'); return 0; };\n",
    );
    expect(sh(globalBin(), ['test'], legacy).out).toContain('legacy ran');
  });
});
