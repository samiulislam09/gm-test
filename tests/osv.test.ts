import { describe, expect, it } from 'vitest';
import { createDependencyAnalyzer } from '../src/analyzers/dependencies/analyzer.js';
import { MemoryOsvCache, OsvClient, type FetchFn } from '../src/analyzers/dependencies/osv.js';
import { buildReportModel } from '../src/reporting/index.js';
import { scanProject } from './helpers.js';

type Handler = (url: string, body: unknown) => { status: number; json?: unknown } | Error;

/** Fake OSV server: records every request and answers through `handler`. */
function fakeOsv(handler: Handler) {
  const calls: Array<{ url: string; body: unknown }> = [];
  const fetch: FetchFn = async (url, init) => {
    const body = init?.body ? JSON.parse(init.body) : undefined;
    calls.push({ url, body });
    const r = handler(url, body);
    if (r instanceof Error) throw r;
    return { ok: r.status >= 200 && r.status < 300, status: r.status, json: async () => r.json };
  };
  return { fetch, calls };
}

const advisory = (id: string, severity = 'HIGH') => ({
  id,
  summary: `summary of ${id}`,
  aliases: [],
  database_specific: { severity },
  affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ fixed: '4.17.21' }] }] }],
});

const noSleep = async () => {};

describe('OSV client', () => {
  it('follows next_page_token so packages with many advisories are not truncated', async () => {
    const { fetch, calls } = fakeOsv((url, body) => {
      const q = (body as { queries: Array<{ page_token?: string }> }).queries[0]!;
      if (!q.page_token)
        return { status: 200, json: { results: [{ vulns: [{ id: 'A' }], next_page_token: 't1' }] } };
      if (q.page_token === 't1') return { status: 200, json: { results: [{ vulns: [{ id: 'B' }] }] } };
      return { status: 500 };
    });
    const client = new OsvClient({ fetch, sleep: noSleep });
    const hits = await client.queryBatch([{ name: 'lodash', version: '4.17.20' }]);
    expect(hits.get('lodash@4.17.20')).toEqual(['A', 'B']);
    expect(calls).toHaveLength(2);
    expect((calls[1]!.body as { queries: unknown[] }).queries[0]).toEqual({
      package: { name: 'lodash', ecosystem: 'npm' },
      version: '4.17.20',
      page_token: 't1',
    });
  });

  it('retries transient failures (network errors, 429, 5xx) with backoff', async () => {
    let n = 0;
    const delays: number[] = [];
    const { fetch } = fakeOsv(() => {
      n++;
      if (n === 1) return new Error('ECONNRESET');
      if (n === 2) return { status: 503 };
      return { status: 200, json: { results: [{}] } };
    });
    const client = new OsvClient({ fetch, sleep: async (ms) => void delays.push(ms) });
    await client.queryBatch([{ name: 'x', version: '1.0.0' }]);
    expect(n).toBe(3);
    expect(delays).toHaveLength(2);
    expect(delays[1]!).toBeGreaterThan(delays[0]!);
  });

  it('does not retry client errors (4xx other than 429) and gives up after the retry budget', async () => {
    let n = 0;
    const bad = fakeOsv(() => (n++, { status: 400 }));
    await expect(
      new OsvClient({ fetch: bad.fetch, sleep: noSleep }).queryBatch([{ name: 'x', version: '1.0.0' }]),
    ).rejects.toThrow(/HTTP 400/);
    expect(n).toBe(1);
    let m = 0;
    const down = fakeOsv(() => (m++, { status: 502 }));
    await expect(
      new OsvClient({ fetch: down.fetch, sleep: noSleep, retries: 2 }).queryBatch([
        { name: 'x', version: '1.0.0' },
      ]),
    ).rejects.toThrow(/HTTP 502/);
    expect(m).toBe(3);
  });

  it('collects per-advisory failures instead of discarding every result', async () => {
    const { fetch } = fakeOsv((url) =>
      url.endsWith('/vulns/BAD') ? { status: 500 } : { status: 200, json: advisory('GOOD') },
    );
    const client = new OsvClient({ fetch, sleep: noSleep });
    const { vulns, failed } = await client.getVulns(['GOOD', 'BAD'], () => 'lodash');
    expect([...vulns.keys()]).toEqual(['GOOD']);
    expect(failed).toEqual([{ id: 'BAD', error: expect.stringMatching(/HTTP 500/) }]);
  });

  it('fetches details for more than 1000 advisories (no silent cap)', async () => {
    const { fetch } = fakeOsv((url) => ({
      status: 200,
      json: advisory(decodeURIComponent(url.split('/').pop()!)),
    }));
    const ids = Array.from({ length: 1200 }, (_, i) => `GHSA-${i}`);
    const { vulns, failed } = await new OsvClient({ fetch, sleep: noSleep }).getVulns(ids, () => 'lodash');
    expect(vulns.size).toBe(1200);
    expect(failed).toEqual([]);
  });

  it('serves repeated lookups from the cache and expires entries by TTL', async () => {
    let now = 1_000_000;
    const cache = new MemoryOsvCache();
    const { fetch, calls } = fakeOsv((url) =>
      url.endsWith('/querybatch')
        ? { status: 200, json: { results: [{ vulns: [{ id: 'A' }] }] } }
        : { status: 200, json: advisory('A') },
    );
    const client = new OsvClient({ fetch, sleep: noSleep, cache, now: () => now });
    const pkgs = [{ name: 'lodash', version: '4.17.20' }];
    await client.queryBatch(pkgs);
    await client.getVulns(['A'], () => 'lodash');
    expect(calls).toHaveLength(2);
    await client.queryBatch(pkgs);
    await client.getVulns(['A'], () => 'lodash');
    expect(calls).toHaveLength(2); // both served from cache
    expect(client.stats()).toMatchObject({ queryCacheHits: 1, vulnCacheHits: 1 });
    now += 13 * 3600_000; // query results expire after 12h; advisories are kept for 7 days
    await client.queryBatch(pkgs);
    await client.getVulns(['A'], () => 'lodash');
    expect(calls).toHaveLength(3);
  });
});

describe('dependency analyzer with OSV', () => {
  const lock = JSON.stringify({
    name: 'fixture',
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', dependencies: { lodash: '^4.17.0' } },
      'node_modules/lodash': {
        version: '4.17.20',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
        integrity: 'sha512-x',
      },
    },
  });

  it('keeps the finding when advisory details cannot be fetched, and marks the analysis incomplete', async () => {
    const { fetch } = fakeOsv((url) =>
      url.endsWith('/querybatch')
        ? { status: 200, json: { results: [{ vulns: [{ id: 'GHSA-aaaa' }] }] } }
        : { status: 503 },
    );
    const r = await scanProject(
      { dependencies: { lodash: '^4.17.0' }, files: { 'package-lock.json': lock } },
      {
        analyzers: [createDependencyAnalyzer({ fetch, sleep: noSleep })],
        overrideConfig: (c) => ({ ...c, analysis: { ...c.analysis, online: true } }),
      },
    );
    const vuln = r.findings.find((f) => f.ruleId === 'deps/known-vulnerability');
    expect(vuln?.evidence.message).toMatch(/lodash@4\.17\.20: GHSA-aaaa/);
    expect(vuln?.evidence.message).toMatch(/details could not be fetched/);
    const m = buildReportModel(r, { threshold: 'low', failOn: 'high', strict: false });
    expect(m.summary.analysisComplete).toBe(false);
    expect(m.summary.incompleteReasons.join(' ')).toMatch(/1 OSV advisory/);
  });
});
