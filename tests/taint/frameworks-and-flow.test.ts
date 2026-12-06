import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

const SQLI = 'js/sql-injection';
const CMDI = 'js/command-injection';

describe('framework entry points', () => {
  it('NestJS @Query/@Param/@Body parameters are sources, through injected services', async () => {
    const f = await findingsFor(
      SQLI,
      `
      import { Controller, Get, Query } from '@nestjs/common';
      import { UsersService } from './users.service';
      @Controller('users')
      export class UsersController {
        constructor(private readonly users: UsersService) {}
        @Get() search(@Query('q') q: string) { return this.users.search(q); }
      }`,
      {
        dependencies: { '@nestjs/core': '^10.0.0', '@nestjs/common': '^10.0.0' },
        extraFiles: {
          'src/users.service.ts': `export class UsersService {\n  constructor(private readonly ds: any) {}\n  search(term: string) { return this.ds.query(\`SELECT * FROM users WHERE name LIKE '%\${term}%'\`); }\n}`,
        },
      },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.location.file).toBe('src/users.service.ts');
  });

  it('Koa ctx.query and ctx.request.body', async () => {
    const f = await findingsFor(
      CMDI,
      `import Router from '@koa/router';\nimport { exec } from 'child_process';\nconst router = new Router();\nrouter.get('/a', (ctx) => { exec('ls ' + ctx.query.dir); });\nrouter.post('/b', (ctx) => { exec('ls ' + ctx.request.body.dir); });`,
      { dependencies: { koa: '^2.15.0' } },
    );
    expect(f).toHaveLength(2);
  });

  it('Fastify request.params', async () => {
    const f = await findingsFor(
      CMDI,
      `import Fastify from 'fastify';\nimport { execSync } from 'child_process';\nconst fastify = Fastify();\nfastify.get('/x/:name', async (request, reply) => execSync('echo ' + request.params.name));`,
      { dependencies: { fastify: '^4.0.0' } },
    );
    expect(f).toHaveLength(1);
  });

  it('Next.js App Router route handler: await request.json()', async () => {
    const f = await findingsFor(
      CMDI,
      `import { execSync } from 'child_process';\nexport async function POST(request: Request) {\n  const { host } = await request.json();\n  return Response.json({ out: execSync('nslookup ' + host).toString() });\n}`,
      { file: 'app/api/dns/route.ts', dependencies: { next: '^15.0.0' } },
    );
    expect(f).toHaveLength(1);
  });

  it('Next.js server actions: arguments are untrusted', async () => {
    const f = await findingsFor(
      SQLI,
      `'use server';\nimport { db } from './db';\nexport async function deleteItem(id: string) { await db.query('DELETE FROM items WHERE id = ' + id); }`,
      {
        file: 'app/actions.ts',
        dependencies: { next: '^15.0.0' },
        extraFiles: { 'app/db.ts': 'export const db = { query: async (s: string) => s };' },
      },
    );
    expect(f).toHaveLength(1);
  });

  it('controllers with (req, res) signatures defined apart from routes', async () => {
    const f = await findingsFor(
      CMDI,
      `import { exec } from 'child_process';\nexport function ping(req, res) { exec('ping ' + req.query.host); }`,
      { file: 'src/controllers/ping.js', dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });

  it('error-handling middleware (err, req, res, next)', async () => {
    const f = await findingsFor(
      'js/reflected-xss',
      `import express from 'express';\nconst app = express();\napp.use((err, req, res, next) => { res.send('Not found: ' + req.originalUrl); });`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });

  it('WebSocket messages are sources', async () => {
    const f = await findingsFor(
      CMDI,
      `import { WebSocketServer } from 'ws';\nimport { exec } from 'child_process';\nconst wss = new WebSocketServer({ port: 8080 });\nwss.on('connection', (ws) => { ws.on('message', (data) => exec(data.toString())); });`,
      { dependencies: { ws: '^8.0.0' } },
    );
    expect(f).toHaveLength(1);
  });
});

describe('propagation semantics', () => {
  const route = (body: string) =>
    `import express from 'express';\nimport { exec } from 'child_process';\nconst app = express();\napp.get('/x', (req, res) => {\n${body}\n});`;

  it('propagates through string methods, arrays and template literals', async () => {
    const f = await findingsFor(
      CMDI,
      route(`const parts = [req.query.a.trim().toLowerCase(), 'x'];\nexec(\`run \${parts.join(' ')}\`);`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('propagates into closures and array callbacks', async () => {
    const f = await findingsFor(
      CMDI,
      route(
        `const names = req.query.names.split(',');\nnames.forEach((n) => exec('touch ' + n));\nsetImmediate(() => exec('rm ' + req.query.f));`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(2);
  });
  it('strong update: reassignment with a constant clears taint', async () => {
    const f = await findingsFor(CMDI, route(`let cmd = 'ls ' + req.query.d;\ncmd = 'ls /tmp';\nexec(cmd);`), {
      dependencies: EXPRESS,
    });
    expect(f).toHaveLength(0);
  });
  it('weak update inside branches keeps taint', async () => {
    const f = await findingsFor(
      CMDI,
      route(`let cmd = 'ls';\nif (req.query.v) { cmd = 'ls ' + req.query.d; }\nexec(cmd);`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('validation inside positive guard branches', async () => {
    const f = await findingsFor(
      CMDI,
      route(`const d = req.query.d;\nif (['a', 'b'].includes(d)) { exec('ls ' + d); }`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('equality guard with early return', async () => {
    const f = await findingsFor(
      CMDI,
      route(
        `const mode = req.query.mode;\nif (mode !== 'fast' && mode !== 'slow') return res.sendStatus(400);\nexec('run --' + mode);`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('schema validation lowers confidence for injection sinks', async () => {
    const f = await findingsFor(
      CMDI,
      route(`const { host } = HostSchema.parse(req.query);\nexec('ping ' + host);`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('low');
  });
  it('typed numbers cannot carry injection payloads', async () => {
    const f = await findingsFor(
      SQLI,
      `import express from 'express';\nconst app = express();\napp.get('/x', (req, res) => { const n: number = Number(req.query.n); const limit: number = req.query.l as unknown as number; db.query('SELECT * FROM t LIMIT ' + limit); });`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('returns through helper functions are tracked', async () => {
    const f = await findingsFor(
      CMDI,
      `import express from 'express';\nimport { exec } from 'child_process';\nconst app = express();\nfunction getDir(req) { return req.query.dir; }\nfunction sh(cmd: string) { exec(cmd); }\napp.get('/x', (req, res) => { sh('ls ' + getDir(req)); });`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.trace!.filter((s) => s.kind === 'call').length).toBeGreaterThanOrEqual(2);
  });
  it('recursive functions terminate', async () => {
    const f = await findingsFor(
      CMDI,
      `import express from 'express';\nimport { exec } from 'child_process';\nconst app = express();\nfunction walk(p: string, n: number): string { return n > 0 ? walk(p + '/x', n - 1) : p; }\napp.get('/x', (req, res) => { exec('ls ' + walk(req.query.p, 3)); });`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
});
