/**
 * OSV.dev adapter (https://osv.dev). Only package names, versions and the
 * ecosystem ("npm") are sent — never source code, paths or project names.
 *
 * Reliability rules:
 * - Paginated batch results (`next_page_token`) are followed to the end, so a
 *   package with many advisories is never silently truncated.
 * - Transient failures (network errors, HTTP 429 and 5xx) are retried with
 *   exponential backoff; other HTTP errors fail immediately.
 * - Advisory detail lookups fail per advisory: one failure never discards the
 *   other results. Callers receive the failed IDs and must report them.
 * - A failed lookup is never treated as "no vulnerabilities".
 */
import { existsSync, lstatSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { CancelledError, errorMessage } from '../../core/errors.js';
import { mapLimit } from '../../core/pool.js';
import type { Severity } from '../../core/types.js';

export type FetchFn = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface OsvVulnerability {
  id: string;
  summary: string;
  aliases: string[];
  severity: Severity;
  fixedVersions: string[];
  references: string[];
}

interface OsvVulnRaw {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
  }>;
  references?: Array<{ url: string }>;
}

interface BatchResponse {
  results?: Array<{ vulns?: Array<{ id: string }>; next_page_token?: string }>;
}

/** Key/value store for OSV responses. Entries carry the time they were stored. */
export interface OsvCache {
  get(key: string): { at: number; value: unknown } | undefined;
  set(key: string, value: unknown, at: number): void;
}

export class MemoryOsvCache implements OsvCache {
  protected entries: Record<string, { at: number; value: unknown }> = {};
  get(key: string) {
    return this.entries[key];
  }
  set(key: string, value: unknown, at: number) {
    this.entries[key] = { at, value };
  }
}

/** Persists the OSV cache in `<state dir>/osv-cache.json`. Refuses symlinked files. */
export class DiskOsvCache extends MemoryOsvCache {
  private readonly file: string;
  private dirty = false;
  constructor(dir: string) {
    super();
    this.file = path.join(dir, 'osv-cache.json');
    try {
      if (existsSync(this.file) && !lstatSync(this.file).isSymbolicLink()) {
        const data = JSON.parse(readFileSync(this.file, 'utf8')) as { version?: number; entries?: unknown };
        if (data.version === CACHE_FORMAT && data.entries && typeof data.entries === 'object')
          this.entries = data.entries as Record<string, { at: number; value: unknown }>;
      }
    } catch {
      this.entries = {};
    }
  }
  override set(key: string, value: unknown, at: number) {
    super.set(key, value, at);
    this.dirty = true;
  }
  /** Writes the cache, dropping entries older than the longest TTL. */
  save(now = Date.now()): void {
    if (!this.dirty) return;
    const kept: Record<string, { at: number; value: unknown }> = {};
    for (const [k, v] of Object.entries(this.entries)) if (now - v.at < VULN_TTL_MS) kept[k] = v;
    const tmp = `${this.file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify({ version: CACHE_FORMAT, entries: kept }), { mode: 0o600 });
    renameSync(tmp, this.file);
    this.dirty = false;
  }
}

export interface OsvClientOptions {
  fetch: FetchFn;
  /** Retries after the first attempt for transient failures (default 3). */
  retries?: number;
  /** Base backoff delay; doubles per attempt (default 500 ms). */
  retryDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
  cache?: OsvCache;
  now?: () => number;
}

export interface OsvClientStats {
  requests: number;
  retries: number;
  queryCacheHits: number;
  vulnCacheHits: number;
}

const API = 'https://api.osv.dev/v1';
const BATCH = 500;
const TIMEOUT_MS = 20_000;
const MAX_PAGES_PER_PACKAGE = 100;
const CACHE_FORMAT = 1;
/** New advisories are published continuously, so "which advisories affect name@version" is cached briefly. */
export const QUERY_TTL_MS = 12 * 3600_000;
/** Advisory content rarely changes once published. */
export const VULN_TTL_MS = 7 * 24 * 3600_000;

class HttpError extends Error {
  constructor(
    readonly status: number,
    what: string,
  ) {
    super(`${what} returned HTTP ${status}`);
  }
}

export class OsvClient {
  private readonly fetchFn: FetchFn;
  private readonly retries: number;
  private readonly retryDelayMs: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly cache: OsvCache | undefined;
  private readonly now: () => number;
  private readonly counters: OsvClientStats = {
    requests: 0,
    retries: 0,
    queryCacheHits: 0,
    vulnCacheHits: 0,
  };

  constructor(opts: OsvClientOptions) {
    this.fetchFn = opts.fetch;
    this.retries = opts.retries ?? 3;
    this.retryDelayMs = opts.retryDelayMs ?? 500;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.cache = opts.cache;
    this.now = opts.now ?? Date.now;
  }

  stats(): OsvClientStats {
    return { ...this.counters };
  }

  /** Returns advisory IDs per `name@version` (only packages with at least one advisory). Throws on failure. */
  async queryBatch(
    pkgs: Array<{ name: string; version: string }>,
    signal?: AbortSignal,
  ): Promise<Map<string, string[]>> {
    const out = new Map<string, string[]>();
    const ids = new Map<string, string[]>();
    const todo: Array<{ name: string; version: string; token?: string; pages: number }> = [];
    for (const p of pkgs) {
      const key = `${p.name}@${p.version}`;
      const cached = this.fresh(`q|${key}`, QUERY_TTL_MS);
      if (cached) {
        this.counters.queryCacheHits++;
        if ((cached as string[]).length) out.set(key, cached as string[]);
      } else {
        ids.set(key, []);
        todo.push({ ...p, pages: 0 });
      }
    }

    while (todo.length) {
      const chunk = todo.splice(0, BATCH);
      const body = (await this.request(
        `${API}/querybatch`,
        'OSV querybatch',
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            queries: chunk.map((p) => ({
              package: { name: p.name, ecosystem: 'npm' },
              version: p.version,
              ...(p.token ? { page_token: p.token } : {}),
            })),
          }),
        },
        signal,
      )) as BatchResponse;
      chunk.forEach((p, j) => {
        const r = body.results?.[j];
        const key = `${p.name}@${p.version}`;
        ids.get(key)!.push(...(r?.vulns?.map((v) => v.id) ?? []));
        if (r?.next_page_token) {
          if (p.pages + 1 >= MAX_PAGES_PER_PACKAGE)
            throw new Error(`OSV returned more than ${MAX_PAGES_PER_PACKAGE} result pages for ${key}`);
          todo.push({ name: p.name, version: p.version, token: r.next_page_token, pages: p.pages + 1 });
        }
      });
    }

    for (const [key, list] of ids) {
      const unique = [...new Set(list)];
      this.cache?.set(`q|${key}`, unique, this.now());
      if (unique.length) out.set(key, unique);
    }
    return out;
  }

  /**
   * Fetches advisory details. Never throws for individual advisories (only on
   * cancellation): failures are returned in `failed` so the caller can report them.
   */
  async getVulns(
    ids: string[],
    packageName: (id: string) => string | undefined,
    signal?: AbortSignal,
  ): Promise<{ vulns: Map<string, OsvVulnerability>; failed: Array<{ id: string; error: string }> }> {
    const vulns = new Map<string, OsvVulnerability>();
    const failed: Array<{ id: string; error: string }> = [];
    await mapLimit(
      ids,
      6,
      async (id) => {
        const pkg = packageName(id);
        const key = `v|${id}|${pkg ?? ''}`;
        const cached = this.fresh(key, VULN_TTL_MS);
        if (cached) {
          this.counters.vulnCacheHits++;
          vulns.set(id, cached as OsvVulnerability);
          return;
        }
        try {
          const raw = (await this.request(
            `${API}/vulns/${encodeURIComponent(id)}`,
            `OSV vulns/${id}`,
            {},
            signal,
          )) as OsvVulnRaw;
          const v = normalize(raw, pkg);
          this.cache?.set(key, v, this.now());
          vulns.set(id, v);
        } catch (err) {
          if (err instanceof CancelledError) throw err;
          failed.push({ id, error: errorMessage(err) });
        }
      },
      signal,
    );
    // Deterministic order regardless of completion order.
    failed.sort((a, b) => (a.id < b.id ? -1 : 1));
    return { vulns, failed };
  }

  private fresh(key: string, ttl: number): unknown {
    const e = this.cache?.get(key);
    return e && this.now() - e.at < ttl ? e.value : undefined;
  }

  private async request(
    url: string,
    what: string,
    init: { method?: string; headers?: Record<string, string>; body?: string },
    signal?: AbortSignal,
  ): Promise<unknown> {
    for (let attempt = 0; ; attempt++) {
      if (signal?.aborted) throw new CancelledError();
      let error: Error;
      try {
        this.counters.requests++;
        const res = await this.fetchFn(url, {
          ...init,
          signal: signal
            ? AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT_MS)])
            : AbortSignal.timeout(TIMEOUT_MS),
        });
        if (res.ok) return await res.json();
        error = new HttpError(res.status, what);
      } catch (err) {
        if (signal?.aborted) throw new CancelledError();
        error = err instanceof Error ? err : new Error(String(err));
      }
      const transient = !(error instanceof HttpError) || error.status === 429 || error.status >= 500;
      if (!transient || attempt >= this.retries) throw error;
      this.counters.retries++;
      await this.sleep(this.retryDelayMs * 2 ** attempt);
    }
  }
}

function normalize(raw: OsvVulnRaw, pkg: string | undefined): OsvVulnerability {
  const fixed = new Set<string>();
  for (const a of raw.affected ?? []) {
    if (pkg && a.package?.name && a.package.name !== pkg) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
  }
  return {
    id: raw.id,
    summary: (raw.summary ?? raw.details ?? '').split('\n')[0]!.slice(0, 300) || raw.id,
    aliases: raw.aliases ?? [],
    severity: severityOf(raw),
    fixedVersions: [...fixed],
    references: (raw.references ?? []).map((r) => r.url).slice(0, 5),
  };
}

function severityOf(raw: OsvVulnRaw): Severity {
  const db = raw.database_specific?.severity?.toUpperCase();
  if (db === 'CRITICAL') return 'critical';
  if (db === 'HIGH') return 'high';
  if (db === 'MODERATE' || db === 'MEDIUM') return 'medium';
  if (db === 'LOW') return 'low';
  // Fall back to a CVSS base score if present ("CVSS:3.1/AV:N/..." vectors carry no score, so use a rough mapping).
  const cvss = raw.severity?.find((s) => s.type.startsWith('CVSS'))?.score ?? '';
  const num = Number(cvss);
  if (!Number.isNaN(num) && num > 0)
    return num >= 9 ? 'critical' : num >= 7 ? 'high' : num >= 4 ? 'medium' : 'low';
  return 'medium';
}
