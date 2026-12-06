import { lstatSync, readFileSync, readdirSync, realpathSync, statSync, type Stats } from 'node:fs';
import path from 'node:path';
import picomatch from 'picomatch';
import type { GmConfig } from '../config/schema.js';
import { DEFAULT_EXCLUDES } from '../config/schema.js';
import type { DiscoveredFile, ExcludedDirectory } from '../core/types.js';
import { throwIfAborted } from '../core/pool.js';
import { classifyFile } from './classify.js';
import { IgnoreSet } from './gitignore.js';

export interface DiscoveryOptions {
  root: string;
  config: GmConfig;
  /** When set, only these project-relative paths are analyzed; the rest are excluded as "not changed". */
  onlyPaths?: Set<string>;
  signal?: AbortSignal;
  /** Hard ceiling to protect memory on pathological trees. */
  maxFiles?: number;
}

export interface DiscoveryResult {
  files: DiscoveredFile[];
  excludedDirectories: ExcludedDirectory[];
  warnings: string[];
}

export function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

/** True when `child` is `parent` or inside it. Both must be absolute, normalized. */
export function isInside(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function discoverFiles(opts: DiscoveryOptions): DiscoveryResult {
  const { config, signal } = opts;
  const root = realpathSync(opts.root);
  const maxFiles = opts.maxFiles ?? 200_000;
  const excludeGlobs = [...(config.scan.useDefaultExcludes ? DEFAULT_EXCLUDES : []), ...config.scan.exclude];
  const isExcluded = picomatch(excludeGlobs, { dot: true });
  const isIncluded = picomatch(config.scan.include, { dot: true });
  const ignores = new IgnoreSet();

  const files: DiscoveredFile[] = [];
  const excludedDirectories: ExcludedDirectory[] = [];
  const warnings: string[] = [];
  const visitedRealDirs = new Set<string>();

  const walk = (absDir: string, relDir: string) => {
    throwIfAborted(signal);
    const real = safeRealpath(absDir);
    if (!real || visitedRealDirs.has(real)) return;
    visitedRealDirs.add(real);

    if (config.scan.respectGitignore) {
      const gi = readSmallText(path.join(absDir, '.gitignore'));
      if (gi !== undefined) ignores.add(relDir, gi);
    }

    let entries: string[];
    try {
      entries = readdirSync(absDir).sort();
    } catch (err) {
      warnings.push(`Could not read directory ${relDir || '.'}: ${(err as Error).message}`);
      return;
    }

    for (const name of entries) {
      if (files.length >= maxFiles) {
        warnings.push(`File limit of ${maxFiles} reached; remaining files were not discovered.`);
        return;
      }
      const abs = path.join(absDir, name);
      const rel = relDir ? `${relDir}/${name}` : name;
      let st: Stats;
      try {
        st = lstatSync(abs);
      } catch {
        continue;
      }

      let isDir = st.isDirectory();
      let isFile = st.isFile();
      let target = abs;
      if (st.isSymbolicLink()) {
        if (!config.scan.followSymlinks) {
          files.push(entry(abs, rel, 0, 'symbolic link not followed (scan.followSymlinks is false)'));
          continue;
        }
        const resolved = safeRealpath(abs);
        if (!resolved || !isInside(root, resolved)) {
          files.push(entry(abs, rel, 0, 'symbolic link points outside the project root'));
          continue;
        }
        try {
          const tst = statSync(resolved);
          isDir = tst.isDirectory();
          isFile = tst.isFile();
          target = resolved;
        } catch {
          continue;
        }
      }

      if (isDir) {
        if (name === '.git') {
          excludedDirectories.push({ relPath: rel, reason: 'version control metadata' });
          continue;
        }
        if (isExcluded(rel) || isExcluded(`${rel}/`) || isExcluded(`${rel}/__gm_probe__`)) {
          excludedDirectories.push({ relPath: rel, reason: 'matched exclude pattern' });
          continue;
        }
        if (config.scan.respectGitignore && ignores.ignores(rel, true)) {
          excludedDirectories.push({ relPath: rel, reason: 'ignored by .gitignore' });
          continue;
        }
        walk(target, rel);
        continue;
      }
      if (!isFile) continue;

      const size = st.isSymbolicLink() ? safeSize(target) : st.size;
      let reason: string | undefined;
      if (isExcluded(rel)) reason = 'matched exclude pattern';
      else if (!isIncluded(rel)) reason = 'not matched by scan.include';
      else if (config.scan.respectGitignore && ignores.ignores(rel, false)) {
        reason = 'ignored by .gitignore';
      } else if (opts.onlyPaths && !opts.onlyPaths.has(rel)) reason = 'not changed (--changed)';
      else if (size > config.scan.maxFileSize) {
        reason = `larger than scan.maxFileSize (${size} > ${config.scan.maxFileSize} bytes)`;
      }
      files.push(entry(target, rel, size, reason));
    }
  };

  walk(root, '');
  files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return { files, excludedDirectories, warnings };
}

function entry(absPath: string, relPath: string, size: number, excludedReason?: string): DiscoveredFile {
  const c = classifyFile(relPath);
  const file: DiscoveredFile = { absPath, relPath, size, kind: c.kind };
  if (c.language) file.language = c.language;
  if (excludedReason) file.excludedReason = excludedReason;
  return file;
}

function safeRealpath(p: string): string | undefined {
  try {
    return realpathSync(p);
  } catch {
    return undefined;
  }
}

function safeSize(p: string): number {
  try {
    return statSync(p).size;
  } catch {
    return 0;
  }
}

function readSmallText(p: string): string | undefined {
  try {
    const st = statSync(p);
    if (!st.isFile() || st.size > 256 * 1024) return undefined;
    return readFileSync(p, 'utf8');
  } catch {
    return undefined;
  }
}

