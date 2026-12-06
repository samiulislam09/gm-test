import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { UsageError } from '../core/errors.js';
import { toPosix } from './files.js';

/**
 * Hardened git invocation. The scanned repository is untrusted, and its
 * `.git/config` can configure programs that git runs implicitly
 * (core.fsmonitor, hooks, external diff, textconv). These options neutralize
 * the ones relevant to the read-only commands used here.
 */
const SAFE_GIT_ARGS = [
  '-c',
  'core.fsmonitor=false',
  '-c',
  `core.hooksPath=${process.platform === 'win32' ? 'NUL' : '/dev/null'}`,
  '-c',
  'core.untrackedCache=false',
  '-c',
  'diff.external=',
  '--no-pager',
];

function git(cwd: string, args: string[]): string {
  return execFileSync('git', [...SAFE_GIT_ARGS, ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0', GIT_EXTERNAL_DIFF: '' },
    maxBuffer: 64 * 1024 * 1024,
    timeout: 30_000,
  });
}

/**
 * Project-relative paths of files changed against `base` (default HEAD),
 * including staged, unstaged and untracked files.
 */
export function changedFiles(root: string, base = 'HEAD'): Set<string> {
  let top: string;
  try {
    top = git(root, ['rev-parse', '--show-toplevel']).trim();
  } catch {
    throw new UsageError('--changed requires a git repository (git rev-parse failed).');
  }
  if (!/^[\w./~^@{}-]+$/.test(base) || base.startsWith('-'))
    throw new UsageError(`Invalid git base reference: ${base}`);
  const out = new Set<string>();
  const add = (list: string) => {
    for (const rel of list.split('\0')) {
      if (!rel) continue;
      const abs = path.resolve(top, rel);
      const projectRel = toPosix(path.relative(root, abs));
      if (!projectRel.startsWith('..')) out.add(projectRel);
    }
  };
  try {
    add(
      git(root, [
        'diff',
        '--name-only',
        '-z',
        '--no-ext-diff',
        '--no-textconv',
        '--diff-filter=ACMRT',
        base,
        '--',
      ]),
    );
  } catch {
    // A repository without commits has no HEAD; every tracked file counts as changed.
    add(git(root, ['ls-files', '-z']));
  }
  add(git(root, ['ls-files', '-z', '--others', '--exclude-standard']));
  return out;
}
