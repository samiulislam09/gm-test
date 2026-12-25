import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

export type PackageManager = 'npm' | 'yarn' | 'pnpm' | 'bun' | 'unknown';

export interface ProjectInfo {
  root: string;
  name: string;
  packageManager: PackageManager;
  lockfiles: string[];
  isMonorepo: boolean;
  /** Workspace globs declared in package.json / pnpm-workspace.yaml. */
  workspaces: string[];
  frameworks: string[];
  /** Union of dependencies + devDependencies across the root manifest. */
  dependencies: Record<string, string>;
  hasTypeScript: boolean;
}

interface Manifest {
  name?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  workspaces?: string[] | { packages?: string[] };
}

const PROJECT_MARKERS = [
  'package.json',
  '.git',
  'taintscan.config.json',
  'taintscan.config.ts',
  'taintscan.config.js',
  'gmtest.config.json',
  'gmtest.config.ts',
  'gmtest.config.js',
];

/**
 * Finds the project root by walking up from `start` until a directory with a
 * project marker is found. Stops at the filesystem root. When a package.json is
 * found inside a workspace, the workspace root (the outermost package.json that
 * declares workspaces) wins so monorepos are scanned as a whole.
 */
export function findProjectRoot(start: string): string {
  let dir = path.resolve(start);
  let found: string | undefined;
  for (;;) {
    if (PROJECT_MARKERS.some((m) => existsSync(path.join(dir, m)))) {
      if (!found) found = dir;
      if (existsSync(path.join(dir, '.git'))) break;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (!found) return path.resolve(start);
  // Prefer an enclosing workspace root, but never go above the git root.
  let candidate = found;
  let cursor = path.dirname(found);
  while (cursor !== path.dirname(cursor)) {
    const manifest = readManifest(cursor);
    if (manifest && workspaceGlobs(cursor, manifest).length > 0) {
      candidate = cursor;
      break;
    }
    if (existsSync(path.join(cursor, '.git'))) break;
    cursor = path.dirname(cursor);
  }
  return candidate;
}

export function readManifest(dir: string): Manifest | undefined {
  const file = path.join(dir, 'package.json');
  try {
    if (!statSync(file).isFile()) return undefined;
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as Manifest) : undefined;
  } catch {
    return undefined;
  }
}

function workspaceGlobs(dir: string, manifest: Manifest): string[] {
  const globs: string[] = [];
  if (Array.isArray(manifest.workspaces)) globs.push(...manifest.workspaces);
  else if (manifest.workspaces?.packages) globs.push(...manifest.workspaces.packages);
  const pnpmWs = path.join(dir, 'pnpm-workspace.yaml');
  if (existsSync(pnpmWs)) {
    const text = readFileSync(pnpmWs, 'utf8');
    for (const m of text.matchAll(/^\s*-\s*['"]?([^'"\n#]+)['"]?/gm)) globs.push(m[1]!.trim());
  }
  return globs.filter((g) => typeof g === 'string');
}

const FRAMEWORK_SIGNALS: Array<[framework: string, packages: string[]]> = [
  ['express', ['express']],
  ['nextjs', ['next']],
  ['nestjs', ['@nestjs/core']],
  ['react', ['react']],
  ['fastify', ['fastify']],
  ['koa', ['koa']],
  ['hono', ['hono']],
  ['vue', ['vue']],
  ['angular', ['@angular/core']],
  ['mongoose', ['mongoose']],
  ['prisma', ['@prisma/client', 'prisma']],
  ['sequelize', ['sequelize']],
];

export function detectProject(root: string): ProjectInfo {
  const manifest = readManifest(root) ?? {};
  const dependencies: Record<string, string> = {
    ...manifest.peerDependencies,
    ...manifest.devDependencies,
    ...manifest.dependencies,
  };
  const workspaces = workspaceGlobs(root, manifest);

  const lockfiles = [
    'package-lock.json',
    'npm-shrinkwrap.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'bun.lockb',
    'bun.lock',
  ].filter((f) => existsSync(path.join(root, f)));
  let packageManager: PackageManager = 'unknown';
  if (lockfiles.some((f) => f === 'package-lock.json' || f === 'npm-shrinkwrap.json')) packageManager = 'npm';
  else if (lockfiles.includes('yarn.lock')) packageManager = 'yarn';
  else if (lockfiles.includes('pnpm-lock.yaml')) packageManager = 'pnpm';
  else if (lockfiles.some((f) => f.startsWith('bun.'))) packageManager = 'bun';
  else if (existsSync(path.join(root, 'package.json'))) packageManager = 'npm';

  // Collect dependencies from workspace packages too so framework detection works in monorepos.
  const allDeps = { ...dependencies };
  for (const ws of workspaces) {
    const base = ws.replace(/\/\*+$/, '');
    const wsDir = path.join(root, base);
    if (!existsSync(wsDir)) continue;
    const candidates = ws.endsWith('*') ? safeReaddir(wsDir).map((d) => path.join(wsDir, d)) : [wsDir];
    for (const dir of candidates) {
      const m = readManifest(dir);
      if (m) Object.assign(allDeps, m.peerDependencies, m.devDependencies, m.dependencies);
    }
  }

  const frameworks = FRAMEWORK_SIGNALS.filter(([, pkgs]) => pkgs.some((p) => p in allDeps)).map(([f]) => f);
  return {
    root,
    name: manifest.name ?? path.basename(root),
    packageManager,
    lockfiles,
    isMonorepo: workspaces.length > 0,
    workspaces,
    frameworks,
    dependencies: allDeps,
    hasTypeScript: 'typescript' in allDeps || existsSync(path.join(root, 'tsconfig.json')),
  };
}

function safeReaddir(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}
