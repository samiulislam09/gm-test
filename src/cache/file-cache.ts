import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { AnalyzerOutcome } from '../coverage/tracker.js';
import type { Finding } from '../core/types.js';
import { ENGINE_REVISION } from '../version.js';

export interface CacheEntry {
  hash: string;
  findings: Finding[];
  outcome: AnalyzerOutcome;
}

interface CacheFile {
  engine: string;
  configHash: string;
  entries: Record<string, CacheEntry>;
}

/**
 * Content-hash keyed result cache stored in `<root>/.taintscan/cache.json`.
 *
 * Entries are only valid for the same engine revision and the same
 * analysis-relevant configuration; otherwise the whole cache is discarded.
 * Only analyzers whose results depend solely on a single file's content (or
 * on an explicitly hashed set of files) may use it.
 */
export interface FileCache {
  get(key: string, hash: string): CacheEntry | undefined;
  set(key: string, entry: CacheEntry): void;
  readonly enabled: boolean;
  stats(): { hits: number; misses: number };
}

export class DiskFileCache implements FileCache {
  readonly enabled = true;
  private entries: Record<string, CacheEntry> = {};
  private readonly used = new Set<string>();
  private hits = 0;
  private misses = 0;
  private readonly file: string;

  constructor(
    private readonly dir: string,
    private readonly configHash: string,
  ) {
    this.file = path.join(dir, 'cache.json');
    this.load();
  }

  private load(): void {
    try {
      if (!safeDir(this.dir) || !existsSync(this.file) || lstatSync(this.file).isSymbolicLink()) return;
      const data = JSON.parse(readFileSync(this.file, 'utf8')) as CacheFile;
      if (data.engine === ENGINE_REVISION && data.configHash === this.configHash && data.entries) {
        this.entries = data.entries;
      }
    } catch {
      this.entries = {};
    }
  }

  get(key: string, hash: string): CacheEntry | undefined {
    const e = this.entries[key];
    if (e && e.hash === hash) {
      this.hits++;
      this.used.add(key);
      return e;
    }
    this.misses++;
    return undefined;
  }

  set(key: string, entry: CacheEntry): void {
    this.entries[key] = entry;
    this.used.add(key);
  }

  stats() {
    return { hits: this.hits, misses: this.misses };
  }

  /** Persists only entries used in this run so the cache never grows unbounded. */
  save(): void {
    if (!ensureDir(this.dir)) return;
    const entries: Record<string, CacheEntry> = {};
    for (const k of [...this.used].sort()) entries[k] = this.entries[k]!;
    const data: CacheFile = { engine: ENGINE_REVISION, configHash: this.configHash, entries };
    const tmp = path.join(this.dir, `cache.${process.pid}.tmp`);
    writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    renameSync(tmp, this.file);
  }
}

export class NoopCache implements FileCache {
  readonly enabled = false;
  get(): undefined {
    return undefined;
  }
  set(): void {}
  stats() {
    return { hits: 0, misses: 0 };
  }
}

/** The state directory must be a real directory, never a symlink planted by the scanned repo. */
function safeDir(dir: string): boolean {
  try {
    const st = lstatSync(dir);
    return st.isDirectory() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

export function ensureDir(dir: string): boolean {
  if (existsSync(dir) || isDanglingLink(dir)) return safeDir(dir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return safeDir(dir);
}

function isDanglingLink(p: string): boolean {
  try {
    return lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
}
