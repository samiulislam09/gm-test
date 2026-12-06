import { parse as parseYaml } from 'yaml';

export interface LockedPackage {
  name: string;
  version: string;
  /** Lockfile key used to locate the entry (for line numbers). */
  key: string;
  dev?: boolean;
  resolved?: string;
  integrity?: string;
  hasInstallScript?: boolean;
}

export interface ParsedLockfile {
  format: 'npm' | 'pnpm' | 'yarn-v1' | 'yarn-berry';
  packages: LockedPackage[];
  /** Root project's declared dependency ranges as recorded in the lockfile (npm v2+ only). */
  rootDeclared?: Record<string, string>;
}

/** npm package-lock.json / npm-shrinkwrap.json, lockfileVersion 1, 2 and 3. */
export function parseNpmLock(text: string): ParsedLockfile {
  const data = JSON.parse(text) as {
    lockfileVersion?: number;
    packages?: Record<
      string,
      {
        name?: string;
        version?: string;
        dev?: boolean;
        devOptional?: boolean;
        resolved?: string;
        integrity?: string;
        hasInstallScript?: boolean;
        link?: boolean;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        optionalDependencies?: Record<string, string>;
      }
    >;
    dependencies?: Record<string, NpmV1Dep>;
  };
  const packages: LockedPackage[] = [];
  if (data.packages) {
    for (const [key, p] of Object.entries(data.packages)) {
      if (key === '' || p.link || !p.version) continue;
      const idx = key.lastIndexOf('node_modules/');
      if (idx === -1) continue; // workspace package source folder
      const name = p.name ?? key.slice(idx + 'node_modules/'.length);
      const pkg: LockedPackage = { name, version: p.version, key };
      if (p.dev || p.devOptional) pkg.dev = true;
      if (p.resolved) pkg.resolved = p.resolved;
      if (p.integrity) pkg.integrity = p.integrity;
      if (p.hasInstallScript) pkg.hasInstallScript = true;
      packages.push(pkg);
    }
    const root = data.packages[''];
    const rootDeclared = root
      ? { ...root.optionalDependencies, ...root.devDependencies, ...root.dependencies }
      : undefined;
    return { format: 'npm', packages, ...(rootDeclared ? { rootDeclared } : {}) };
  }
  const walk = (deps: Record<string, NpmV1Dep> | undefined) => {
    for (const [name, d] of Object.entries(deps ?? {})) {
      if (d.version && !d.version.startsWith('file:')) {
        const pkg: LockedPackage = { name, version: d.version, key: name };
        if (d.dev) pkg.dev = true;
        if (d.resolved) pkg.resolved = d.resolved;
        if (d.integrity) pkg.integrity = d.integrity;
        packages.push(pkg);
      }
      walk(d.dependencies);
    }
  };
  walk(data.dependencies);
  return { format: 'npm', packages };
}

interface NpmV1Dep {
  version?: string;
  dev?: boolean;
  resolved?: string;
  integrity?: string;
  dependencies?: Record<string, NpmV1Dep>;
}

/** pnpm-lock.yaml v5–v9 package keys: `/name/1.2.3`, `/name@1.2.3`, `name@1.2.3(peer@x)`. */
export function parsePnpmLock(text: string): ParsedLockfile {
  const data = parseYaml(text) as {
    packages?: Record<
      string,
      { dev?: boolean; resolution?: { integrity?: string; tarball?: string }; requiresBuild?: boolean }
    >;
  } | null;
  const packages: LockedPackage[] = [];
  for (const [key, p] of Object.entries(data?.packages ?? {})) {
    const clean = key.replace(/^\//, '').replace(/\(.*$/, '');
    const m = /^(@?[^@/]+(?:\/[^@/]+)?)[@/](\d[^/@]*)$/.exec(clean);
    if (!m) continue;
    const pkg: LockedPackage = { name: m[1]!, version: m[2]!, key };
    if (p?.dev) pkg.dev = true;
    if (p?.resolution?.integrity) pkg.integrity = p.resolution.integrity;
    if (p?.resolution?.tarball) pkg.resolved = p.resolution.tarball;
    if (p?.requiresBuild) pkg.hasInstallScript = true;
    packages.push(pkg);
  }
  return { format: 'pnpm', packages };
}

/** yarn.lock: classic v1 format, or Berry (YAML-like with `__metadata`). */
export function parseYarnLock(text: string): ParsedLockfile {
  const packages: LockedPackage[] = [];
  if (/^__metadata:/m.test(text)) {
    const data = parseYaml(text) as Record<
      string,
      { version?: string; resolution?: string; checksum?: string }
    > | null;
    for (const [key, entry] of Object.entries(data ?? {})) {
      if (key === '__metadata' || !entry?.version) continue;
      const first = key.split(',')[0]!.trim();
      const name = /^(@?[^@]+)@/.exec(first)?.[1];
      if (!name || /@(workspace|link|portal|patch):/.test(first)) continue;
      const pkg: LockedPackage = { name, version: entry.version, key };
      if (entry.checksum) pkg.integrity = entry.checksum;
      packages.push(pkg);
    }
    return { format: 'yarn-berry', packages };
  }
  const blocks = text.split(/\n(?=\S)/);
  for (const block of blocks) {
    const header = block.split('\n')[0]!;
    if (header.startsWith('#') || !header.trim()) continue;
    const first = header.replace(/:$/, '').split(',')[0]!.trim().replace(/^"|"$/g, '');
    const name = /^(@?[^@]+)@/.exec(first)?.[1];
    const version = /^\s+version\s+"([^"]+)"/m.exec(block)?.[1];
    if (!name || !version) continue;
    const pkg: LockedPackage = { name, version, key: header.replace(/:$/, '') };
    const resolved = /^\s+resolved\s+"([^"]+)"/m.exec(block)?.[1];
    const integrity = /^\s+integrity\s+(\S+)/m.exec(block)?.[1];
    if (resolved) pkg.resolved = resolved;
    if (integrity) pkg.integrity = integrity;
    packages.push(pkg);
  }
  return { format: 'yarn-v1', packages };
}

export function parseLockfile(fileName: string, text: string): ParsedLockfile {
  if (fileName.endsWith('.json')) return parseNpmLock(text);
  if (fileName.endsWith('pnpm-lock.yaml')) return parsePnpmLock(text);
  if (fileName.endsWith('yarn.lock')) return parseYarnLock(text);
  throw new Error(`unsupported lockfile format: ${fileName}`);
}

/** Line (1-based) of the first occurrence of `needle`, or 1. */
export function lineOfText(text: string, needle: string): number {
  const i = text.indexOf(needle);
  if (i < 0) return 1;
  return text.slice(0, i).split('\n').length;
}
