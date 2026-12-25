// Benchmark: generates a synthetic project and scans it with the built engine.
// Usage: node scripts/bench.mjs [routeFiles=2000] [outDir]
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan } from '../dist/index.js';

const n = Number(process.argv[2] ?? 2000);
const dir = process.argv[3] ?? mkdtempSync(path.join(os.tmpdir(), 'taintscan-bench-'));
mkdirSync(path.join(dir, 'src', 'routes'), { recursive: true });
mkdirSync(path.join(dir, 'src', 'services'), { recursive: true });
writeFileSync(
  path.join(dir, 'package.json'),
  JSON.stringify({ name: 'bench', dependencies: { express: '^4.0.0' } }),
);
writeFileSync(
  path.join(dir, 'src', 'db.ts'),
  'export const db = { query: (s: string, p?: unknown[]) => [s, p] };',
);
for (let i = 0; i < n; i++) {
  writeFileSync(
    path.join(dir, 'src', 'services', `s${i}.ts`),
    `import { db } from '../db';\nexport const f${i} = (id: string) => db.query('SELECT ' + id);\n`,
  );
  writeFileSync(
    path.join(dir, 'src', 'routes', `r${i}.ts`),
    `import { Router } from 'express';\nimport { f${i} } from '../services/s${i}';\nexport const r = Router();\nr.get('/x/:id', (req, res) => res.json(f${i}(req.params.id)));\n`,
  );
}
const t0 = performance.now();
const mem0 = process.memoryUsage().rss;
const result = await scan({ cwd: dir, useCache: false });
const ms = performance.now() - t0;
console.log(
  JSON.stringify(
    {
      files: result.coverage.summary.filesDiscovered,
      findings: result.findings.length,
      ms: Math.round(ms),
      filesPerSecond: Math.round(result.coverage.summary.filesDiscovered / (ms / 1000)),
      rssMB: Math.round(process.memoryUsage().rss / 1024 / 1024),
      rssDeltaMB: Math.round((process.memoryUsage().rss - mem0) / 1024 / 1024),
      dir,
    },
    null,
    2,
  ),
);
