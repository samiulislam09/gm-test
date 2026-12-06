/**
 * OSV.dev adapter (https://osv.dev). Only package names, versions and the
 * ecosystem ("npm") are sent — never source code, paths or project names.
 */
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

const API = 'https://api.osv.dev/v1';
const BATCH = 500;
const TIMEOUT_MS = 20_000;

export class OsvClient {
  constructor(private readonly fetchFn: FetchFn) {}

  /** Returns vulnerability IDs per `name@version`. */
  async queryBatch(
    pkgs: Array<{ name: string; version: string }>,
    signal?: AbortSignal,
  ): Promise<Map<string, string[]>> {
    const out = new Map<string, string[]>();
    for (let i = 0; i < pkgs.length; i += BATCH) {
      const chunk = pkgs.slice(i, i + BATCH);
      const res = await this.fetchFn(`${API}/querybatch`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })),
        }),
        signal: signal
          ? AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT_MS)])
          : AbortSignal.timeout(TIMEOUT_MS),
      });
      if (!res.ok) throw new Error(`OSV querybatch returned HTTP ${res.status}`);
      const body = (await res.json()) as { results?: Array<{ vulns?: Array<{ id: string }> }> };
      chunk.forEach((p, j) => {
        const ids = body.results?.[j]?.vulns?.map((v) => v.id) ?? [];
        if (ids.length) out.set(`${p.name}@${p.version}`, ids);
      });
    }
    return out;
  }

  async getVulns(
    ids: string[],
    packageName: (id: string) => string | undefined,
    signal?: AbortSignal,
  ): Promise<Map<string, OsvVulnerability>> {
    const out = new Map<string, OsvVulnerability>();
    await mapLimit(
      ids,
      6,
      async (id) => {
        const res = await this.fetchFn(`${API}/vulns/${encodeURIComponent(id)}`, {
          signal: signal
            ? AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT_MS)])
            : AbortSignal.timeout(TIMEOUT_MS),
        });
        if (!res.ok) throw new Error(`OSV vulns/${id} returned HTTP ${res.status}`);
        const raw = (await res.json()) as OsvVulnRaw;
        out.set(id, normalize(raw, packageName(id)));
      },
      signal,
    );
    return out;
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
