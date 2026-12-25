import picomatch from 'picomatch';

/**
 * Minimal, dependency-light implementation of .gitignore semantics.
 *
 * taintscan deliberately does not shell out to `git` for ignore resolution:
 * repository-local git config (core.fsmonitor, filter drivers) can execute
 * arbitrary commands, and the scanned repository is untrusted.
 *
 * Supported: comments, blank lines, negation (`!`), anchored patterns
 * (leading `/` or a slash in the middle), directory-only patterns (trailing `/`),
 * `*`, `?`, `**`, character classes. Last matching rule wins.
 */
interface IgnoreRule {
  negate: boolean;
  dirOnly: boolean;
  match: (relPath: string) => boolean;
}

export class IgnoreSet {
  private readonly rules: Array<{ base: string; rule: IgnoreRule }> = [];

  /** Adds patterns from a .gitignore located in `baseDir` (project-relative POSIX, '' for root). */
  add(baseDir: string, content: string): void {
    for (const raw of content.split(/\r?\n/)) {
      const rule = parseLine(raw);
      if (rule) this.rules.push({ base: baseDir, rule });
    }
  }

  /** `relPath` is project-relative POSIX. */
  ignores(relPath: string, isDir: boolean): boolean {
    let ignored = false;
    for (const { base, rule } of this.rules) {
      if (base && !(relPath === base || relPath.startsWith(`${base}/`))) continue;
      const local = base ? relPath.slice(base.length + 1) : relPath;
      if (!local) continue;
      if (rule.dirOnly && !isDir) continue;
      if (rule.match(local)) ignored = !rule.negate;
    }
    return ignored;
  }

  get size(): number {
    return this.rules.length;
  }
}

function parseLine(raw: string): IgnoreRule | undefined {
  let line = raw.replace(/(?<!\\)\s+$/, '');
  if (!line || line.startsWith('#')) return undefined;
  let negate = false;
  if (line.startsWith('!')) {
    negate = true;
    line = line.slice(1);
  }
  line = line.replace(/^\\([#!])/, '$1');
  let dirOnly = false;
  if (line.endsWith('/')) {
    dirOnly = true;
    line = line.slice(0, -1);
  }
  if (!line) return undefined;
  const anchored = line.startsWith('/') || line.slice(0, -1).includes('/');
  if (line.startsWith('/')) line = line.slice(1);
  const glob = anchored ? line : `**/${line}`;
  const matcher = picomatch(glob, { dot: true });
  return { negate, dirOnly, match: (p) => matcher(p) };
}
