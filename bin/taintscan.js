#!/usr/bin/env node
/**
 * taintscan launcher (executables: `taintscan`, and the former names `gm` and `gmtest`).
 *
 * Version resolution (documented in docs/installation.md):
 *   1. If the current working directory is inside a project that has taintscan
 *      installed locally (node_modules/taintscan), that installation runs —
 *      even when the user invoked a global `taintscan`. The project's pinned version
 *      always wins, like eslint/jest/prettier.
 *   2. Otherwise the installation that owns this file runs.
 *   3. `--no-local` or TAINTSCAN_NO_LOCAL=1 disables step 1.
 * The launcher never falls back silently: if the local installation is broken
 * it reports an error instead of running a different version.
 */
import { existsSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const MIN_NODE = [22, 12];
const [major, minor] = process.versions.node.split('.').map(Number);
if (major < MIN_NODE[0] || (major === MIN_NODE[0] && minor < MIN_NODE[1])) {
  console.error(`taintscan: requires Node.js >= ${MIN_NODE.join('.')} (found ${process.versions.node}).`);
  process.exit(2);
}

const selfRoot = realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
let argv = process.argv.slice(2);
const localDisabled =
  argv.includes('--no-local') ||
  process.env.TAINTSCAN_NO_LOCAL === '1' ||
  process.env.GMTEST_NO_LOCAL === '1';
argv = argv.filter((a) => a !== '--no-local');

/** Current package name first, then the name used before the 2.0 rename (a pinned version still wins). */
const PACKAGE_NAMES = ['taintscan', '@sawon19/gmtest'];

function findLocalInstall(start) {
  let dir = path.resolve(start);
  for (;;) {
    for (const name of PACKAGE_NAMES) {
      const candidate = path.join(dir, 'node_modules', ...name.split('/'));
      if (!existsSync(path.join(candidate, 'package.json'))) continue;
      try {
        return realpathSync(candidate);
      } catch {
        return candidate;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

let runningFrom = selfRoot;
let delegated = false;
if (!localDisabled && process.env.TAINTSCAN_LAUNCHED !== '1' && process.env.GMTEST_LAUNCHED !== '1') {
  const local = findLocalInstall(process.cwd());
  if (local && local !== selfRoot) {
    runningFrom = local;
    delegated = true;
  }
}

const entry = path.join(runningFrom, 'dist', 'cli', 'main.js');
if (!existsSync(entry)) {
  console.error(
    delegated
      ? `taintscan: the project-local taintscan at ${runningFrom} is incomplete (missing dist/cli/main.js).\n` +
          `    Reinstall it (npm install -D taintscan) or run with --no-local to use ${selfRoot}.`
      : `taintscan: taintscan installation at ${runningFrom} is incomplete (missing dist/cli/main.js). Reinstall taintscan.`,
  );
  process.exit(2);
}

process.env.TAINTSCAN_LAUNCHED = '1';
const { run } = await import(pathToFileURL(entry).href);
const code = await run(argv, {
  launcher: { invokedFrom: selfRoot, runningFrom, delegated, localDisabled },
});
process.exitCode = code;
