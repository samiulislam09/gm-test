import { describe, expect, it } from 'vitest';
import { scanProject } from './helpers.js';

/**
 * Performance smoke test: a generated project of ~600 files with routes,
 * services and cross-module calls must scan well within the time budget and
 * every file must be accounted for. Larger benchmarks: `node scripts/bench.mjs`.
 */
describe('performance', () => {
  it('scans a 600-file project with cross-module flows', async () => {
    const files: Record<string, string> = {};
    const N = 200;
    for (let i = 0; i < N; i++) {
      files[`src/services/svc${i}.ts`] =
        `import { db } from '../db';\nexport function find${i}(id: string) { return db.query('SELECT * FROM t${i} WHERE id = ' + id); }\nexport function safe${i}(id: string) { return db.query('SELECT * FROM t${i} WHERE id = ?', [id]); }\n`;
      files[`src/routes/r${i}.ts`] =
        `import { Router } from 'express';\nimport { find${i}, safe${i} } from '../services/svc${i}';\nexport const r${i} = Router();\nr${i}.get('/a/:id', async (req, res) => res.json(await safe${i}(req.params.id)));\n${i % 50 === 0 ? `r${i}.get('/b/:id', async (req, res) => res.json(await find${i}(req.params.id)));` : ''}\n`;
      files[`src/util/u${i}.js`] =
        `export const u${i} = (s) => s.trim().toLowerCase() + '${'x'.repeat(200)}';\n`;
    }
    files['src/db.ts'] = 'export const db = { query: (s: string, p?: unknown[]) => [s, p] };';
    const t0 = Date.now();
    const r = await scanProject({ files, dependencies: { express: '^4.0.0' } });
    const ms = Date.now() - t0;
    expect(r.coverage.summary.filesDiscovered).toBe(3 * N + 2);
    expect(r.findings.filter((f) => f.ruleId === 'js/sql-injection')).toHaveLength(N / 50);
    expect(ms).toBeLessThan(60_000);
    console.log(`perf: ${r.coverage.summary.filesDiscovered} files in ${ms} ms`);
  }, 120_000);
});
