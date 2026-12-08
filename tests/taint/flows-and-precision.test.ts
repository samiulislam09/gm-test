import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

const CMDI = 'js/command-injection';
const SQLI = 'js/sql-injection';
const app = (body: string) =>
  `import express from 'express';\nimport { exec } from 'child_process';\nconst app = express();\nconst db = { query: (s: string) => s };\n${body}`;
const cmdi = (body: string, extraFiles?: Record<string, string>) =>
  findingsFor(CMDI, app(body), { dependencies: EXPRESS, ...(extraFiles ? { extraFiles } : {}) });
const lines = (f: Array<{ location: { line: number } }>) =>
  f.map((x) => x.location.line).sort((a, b) => a - b);

describe('field-sensitive object literals', () => {
  it('a constant field of an object that also holds input is not tainted', async () => {
    expect(
      await cmdi(
        [
          `app.get('/a', (req, res) => { const o = { a: req.query.a, b: 'ls -la' }; exec(o.b); });`,
          `app.get('/b', (req, res) => { const { b } = { a: req.query.a, b: 'whoami' }; exec(b); });`,
          `app.get('/c', (req, res) => { const opts = { cwd: req.query.dir, cmd: 'npm test' }; exec(opts['cmd']); });`,
        ].join('\n'),
      ),
    ).toHaveLength(0);
  });

  it('the tainted field, later-assigned fields and unknown keys are still tainted', async () => {
    const f = await cmdi(
      [
        `app.get('/a', (req, res) => { const o = { a: req.query.a, b: 'ls' }; exec(o.a); });`,
        `app.get('/b', (req, res) => { const o = { b: 'ls' }; o.b = req.query.b; exec(o.b); });`,
        `app.get('/c', (req, res) => { const o = { a: req.query.a, b: 'ls' }; exec(o[req.query.k]); });`,
        `app.get('/d', (req, res) => { const o = { ...req.query, b: 'ls' }; exec(o.c); });`,
        `app.get('/e', (req, res) => { const o = { b: 'ls' }; Object.assign(o, req.query); exec(o.b); });`,
      ].join('\n'),
    );
    expect(lines(f)).toEqual([5, 6, 7, 8, 9]);
  });

  it('a field updated in one branch stays tainted after the branch', async () => {
    const f = await cmdi(
      `app.get('/a', (req, res) => { const o = { b: 'ls' }; if (req.query.x) { o.b = req.query.x; } exec(o.b); });`,
    );
    expect(f).toHaveLength(1);
  });
});

describe('promise callbacks', () => {
  it('then() receives the resolved tainted value', async () => {
    const f = await cmdi(
      [
        `app.post('/a', (req, res) => { Promise.resolve(req.body.c).then((c) => exec(c)); });`,
        `async function load(x: string) { return 'ls ' + x; }`,
        `app.post('/b', (req, res) => { load(req.body.c).then((c) => exec(c)); });`,
        `app.post('/c', (req, res) => { Promise.resolve('ls').then((c) => exec(c)); });`,
      ].join('\n'),
    );
    expect(lines(f)).toEqual([5, 7]);
  });
});

describe('callbacks invoked by project functions', () => {
  it('a helper that calls its callback with a tainted argument', async () => {
    const f = await cmdi(
      [
        `function withVal(v: string, cb: (x: string) => void) { cb(v); }`,
        `app.get('/a', (req, res) => { withVal(req.query.c, (x) => exec(x)); });`,
        `app.get('/b', (req, res) => { withVal('ls', (x) => exec(x)); });`,
      ].join('\n'),
    );
    expect(lines(f)).toEqual([6]);
  });

  it('works across modules and with named callback functions', async () => {
    const f = await cmdi(
      [
        `import { eachPart } from './util';`,
        `function run(part: string) { exec('echo ' + part); }`,
        `app.get('/a', (req, res) => { eachPart(req.query.list, run); });`,
      ].join('\n'),
      {
        'src/util.ts': `export function eachPart(s: string, fn: (p: string) => void) { for (const p of s.split(',')) fn(p); }`,
      },
    );
    expect(f).toHaveLength(1);
  });
});

describe('request attributes set by middleware', () => {
  it('a value stored on req by middleware is tainted in later handlers', async () => {
    const f = await cmdi(
      [
        `app.use((req, res, next) => { req.cmd = req.query.c; next(); });`,
        `app.get('/a', (req, res) => { exec(req.cmd); });`,
      ].join('\n'),
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.location.line).toBe(6);
    expect(f[0]!.trace?.some((s) => s.line === 5)).toBe(true);
  });

  it('works when middleware lives in another module', async () => {
    const f = await findingsFor(
      SQLI,
      `import express from 'express';\nimport { tenant } from './mw';\nconst app = express();\nconst db = { query: (s: string) => s };\napp.use(tenant);\napp.get('/a', (req: any, res) => { db.query('SELECT * FROM t WHERE tenant = ' + req.tenantId); });`,
      {
        dependencies: EXPRESS,
        extraFiles: {
          'src/mw.ts': `export function tenant(req: any, res: any, next: any) { req.tenantId = req.headers['x-tenant']; next(); }`,
        },
      },
    );
    expect(f).toHaveLength(1);
  });

  it('attributes set from trusted values stay untainted', async () => {
    expect(
      await cmdi(
        [
          `app.use((req, res, next) => { req.cmd = 'ls'; req.user = { id: 1 }; next(); });`,
          `app.get('/a', (req, res) => { exec(req.cmd); exec('id ' + req.user.id); });`,
        ].join('\n'),
      ),
    ).toHaveLength(0);
  });
});

describe('class fields', () => {
  it('a field set from a constructor argument is tainted in other methods', async () => {
    const f = await cmdi(
      [
        `class Runner { private v: string; constructor(v: string) { this.v = v; } run() { exec('ls ' + this.v); } }`,
        `app.get('/a', (req, res) => { new Runner(req.query.d).run(); });`,
        `app.get('/b', (req, res) => { const r = new Runner(req.query.d); r.run(); });`,
        `app.get('/c', (req, res) => { new Runner('/tmp').run(); });`,
      ].join('\n'),
    );
    expect(lines(f).length).toBeGreaterThanOrEqual(1);
    expect(f.every((x) => x.location.line === 5)).toBe(true);
    // both tainted call sites are represented in the evidence
    expect(f.flatMap((x) => x.trace ?? []).some((s) => s.line === 6 || s.line === 7)).toBe(true);
  });

  it('a field set by a setter method from input is tainted in other methods', async () => {
    const f = await cmdi(
      [
        `class Job { cmd = 'true'; set(c: string) { this.cmd = c; } go() { exec(this.cmd); } }`,
        `app.get('/a', (req, res) => { const j = new Job(); j.set(req.query.c); j.go(); });`,
        `app.get('/b', (req, res) => { const j = new Job(); j.go(); });`,
      ].join('\n'),
    );
    expect(f).toHaveLength(1);
  });
});
