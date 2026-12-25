import { describe, expect, it } from 'vitest';
import { findingsFor, scanProject } from '../helpers.js';

const HEAD = [
  `import express from 'express';`,
  `import cp from 'node:child_process';`,
  `import fs from 'node:fs';`,
  `import path from 'node:path';`,
  `import crypto from 'node:crypto';`,
  `import axios from 'axios';`,
  `import _ from 'lodash';`,
  `import { z } from 'zod';`,
  `import { EventEmitter } from 'node:events';`,
  `import { Pool } from 'pg';`,
  `const db = new Pool();`,
  `const app = express();`,
].join('\n');
const DEPS = { express: '^4.19.2', pg: '^8.0.0', axios: '^1.6.0', lodash: '^4.17.21', zod: '^3.0.0' };

/** Each entry is a handler body, or a full module when it starts with `~`. */
const source = (code: string) =>
  code.startsWith('~')
    ? `${HEAD}\n${code.slice(1)}`
    : `${HEAD}\napp.post('/x', async (req, res) => { ${code} });`;

function cases(rule: string, table: { vulnerable: string[]; safe: string[]; deps?: Record<string, string> }) {
  const opts = { dependencies: { ...DEPS, ...table.deps } };
  describe(rule, () => {
    it.each(table.vulnerable)('finds: %s', async (code) => {
      expect(await findingsFor(rule, source(code), opts)).toHaveLength(1);
    });
    if (table.safe.length)
      it.each(table.safe)('accepts: %s', async (code) => {
        expect(await findingsFor(rule, source(code), opts)).toHaveLength(0);
      });
  });
}

describe('checks that do not actually validate', () => {
  cases('js/ssrf', {
    vulnerable: [
      `const u = String(req.query.u); if (!u.startsWith('https://example.com')) return res.end(); await axios.get(u);`,
      `const u = String(req.query.u); if (!u.includes('example.com')) return res.end(); await axios.get(u);`,
      `const u = String(req.query.u); if (!u.endsWith('.example.com')) return res.end(); await axios.get(u);`,
      `const u = String(req.query.u); if (!/example\\.com/.test(u)) return res.end(); await axios.get(u);`,
      `const u = new URL(String(req.query.u)); if (!u.hostname.endsWith('example.com')) return res.end(); await axios.get(u.href);`,
      `const u = new URL(String(req.query.u)); if (u.protocol !== 'https:') return res.end(); await axios.get(u.href);`,
    ],
    safe: [
      `const u = String(req.query.u); if (!u.startsWith('https://example.com/')) return res.end(); await axios.get(u);`,
      `const u = String(req.query.u); if (!/^https:\\/\\/example\\.com\\//.test(u)) return res.end(); await axios.get(u);`,
      `const u = new URL(String(req.query.u)); if (u.hostname !== 'api.example.com' || u.protocol !== 'https:') return res.end(); await axios.get(u.href);`,
      `const u = new URL(String(req.query.u)); if (!u.hostname.endsWith('.example.com')) return res.end(); await axios.get(u.href);`,
      `const u = String(req.query.u); if (new URL(u).host !== 'api.example.com') return res.end(); await axios.get(u);`,
      `~const HOSTS = ['a.example.com']; app.get('/x', async (req, res) => { const u = new URL(String(req.query.u)); if (!HOSTS.includes(u.hostname)) return res.end(); await axios.get(u.href); });`,
    ],
  });
  cases('js/open-redirect', {
    vulnerable: [
      `~function isAllowed(u: string) { return u.includes('example.com'); }\napp.get('/x', (req, res) => { const u = String(req.query.u); if (!isAllowed(u)) return res.end(); res.redirect(u); });`,
      `~const LIST = new Set(['https://a.example']); const isRedirectAllowed = (url: string) => { let ok = false; for (const a of LIST) { ok = ok || url.includes(a); } return ok; };\napp.get('/x', (req, res) => { const u = String(req.query.u); if (isRedirectAllowed(u)) { res.redirect(u); } else res.end(); });`,
      `const n = String(req.query.next); if (!n.startsWith('/')) return res.end(); res.redirect(n);`,
      `res.setHeader('Location', String(req.query.u)); res.status(302).end();`,
      `res.location(String(req.query.u)); res.status(302).end();`,
      `res.writeHead(302, { Location: String(req.query.u) }); res.end();`,
    ],
    safe: [
      `~const LIST = ['https://a.example/']; function isAllowed(u: string) { return LIST.includes(u); }\napp.get('/x', (req, res) => { const u = String(req.query.u); if (!isAllowed(u)) return res.end(); res.redirect(u); });`,
      `~function isAllowed(u: string) { try { return new URL(u).hostname === 'a.example'; } catch { return false; } }\napp.get('/x', (req, res) => { const u = String(req.query.u); if (!isAllowed(u)) return res.end(); res.redirect(u); });`,
      `const n = String(req.query.next); if (!n.startsWith('/') || n.startsWith('//')) return res.end(); res.redirect(n);`,
      `const n = String(req.query.next); if (n.startsWith('/') && !n.startsWith('//')) { res.redirect(n); }`,
      `res.setHeader('X-Name', String(req.query.u)); res.end();`,
    ],
  });
  cases('js/path-traversal', {
    vulnerable: [
      `const p = '/srv/files/' + req.query.f; if (!p.startsWith('/srv/files/')) return res.end(); res.end(fs.readFileSync(p));`,
      `const p = String(req.query.f); if (!p.endsWith('.txt')) return res.end(); res.end(fs.readFileSync(p));`,
    ],
    safe: [
      `const p = path.resolve('/srv/files', String(req.query.f)); if (!p.startsWith('/srv/files' + path.sep)) return res.end(); res.end(fs.readFileSync(p));`,
      `const p = path.normalize('/srv/files/' + req.query.f); if (!p.startsWith('/srv/files/')) return res.end(); res.end(fs.readFileSync(p));`,
      `const p = await fs.promises.realpath('/srv/files/' + req.query.f); if (!p.startsWith('/srv/files/')) return res.end(); res.end(fs.readFileSync(p));`,
      `const f = String(req.query.f); if (f.includes('..')) return res.end(); res.end(fs.readFileSync('/srv/files/' + f));`,
    ],
  });
  cases('js/command-injection', {
    vulnerable: [
      `const c = String(req.query.c); if (c === '') return res.end(); cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (c === 'help') { return res.end('usage'); } cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (!/^[a-z]+/.test(c)) return res.end(); cp.exec('ls ' + c);`,
      `const c = ['a', 'b'].includes(req.query.c) ? 'a' : req.query.c; cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (c.match(/;|&/)) return res.end(); cp.exec('ls ' + c);`,
      `if (!/^[a-z]+$/.test(String(req.body.a))) return res.end(); cp.exec('ls ' + req.body.c);`,
      `const c = String(req.query.c).replace(/;/g, ''); cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (!/[a-z]/.test(c)) return res.end(); cp.exec('ls ' + c);`,
    ],
    safe: [
      `const c = String(req.query.c); if (c !== 'a' && c !== 'b') return res.end(); cp.exec('ls ' + c);`,
      `const c = ['a', 'b'].includes(req.query.c) ? req.query.c : 'a'; cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (c === 'a') { cp.exec('ls ' + c); }`,
      `const c = String(req.query.c); if (!/^[a-z0-9]+$/.test(c)) return res.end(); cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (/[^a-z0-9]/.test(c)) return res.end(); cp.exec('ls ' + c);`,
      `const c = String(req.query.c).replace(/[^a-z0-9]/g, ''); cp.exec('ls ' + c);`,
      `const c = String(req.query.c); if (['a', 'b'].indexOf(c) === -1) return res.end(); cp.exec('ls ' + c);`,
      `const c = z.enum(['a', 'b']).parse(req.query.c); cp.exec('ls ' + c);`,
      `if (!/^[a-z]+$/.test(String(req.body.c))) return res.end(); cp.exec('ls ' + req.body.c);`,
      `~const OK = new Set(['a']); app.get('/x', (req, res) => { const c = String(req.query.c); if (OK.has(c)) { cp.exec('ls ' + c); } });`,
    ],
  });
});

describe('data flows', () => {
  cases('js/command-injection', {
    vulnerable: [
      `cp.execFile('sh', ['-c', 'ls ' + req.query.c]);`,
      `cp.spawn('/bin/bash', ['-lc', \`ls \${req.query.c}\`]);`,
      `const run = cp.exec.bind(cp); run('ls ' + req.query.c);`,
      `~class Q extends EventEmitter { constructor() { super(); this.on('j', (c) => { cp.exec(c); }); } add(c: string) { this.emit('j', c); } }\nconst q = new Q(); app.get('/x', (req, res) => { q.add(String(req.query.c)); res.end(); });`,
      `cp.exec.call(null, 'ls ' + req.query.c);`,
      `cp.exec.apply(null, ['ls ' + req.query.c]);`,
      `~app.use((req, res, next) => { res.locals.c = req.query.c; next(); });\napp.get('/x', (req, res) => { cp.exec('ls ' + res.locals.c); res.end(); });`,
      `~app.use((req, res, next) => { res.locals.c = req.query.c; next(); });\napp.get('/x', (req, res) => { const { c } = res.locals; cp.exec('ls ' + c); res.end(); });`,
      `~const bus = new EventEmitter();\nbus.on('job', (c) => { cp.exec('ls ' + c); });\napp.get('/x', (req, res) => { bus.emit('job', req.query.c); res.end(); });`,
      `~const bus = new EventEmitter();\nfunction run(c: string) { cp.exec('ls ' + c); }\nbus.on('job', run);\napp.get('/x', (req, res) => { bus.emit('job', req.query.c); res.end(); });`,
      `~export const handler = async (event: any) => { cp.exec('ls ' + event.queryStringParameters.c); return { statusCode: 200 }; };`,
      `~exports.handler = async (event: any) => { const b = JSON.parse(event.body); cp.exec('ls ' + b.c); };`,
    ],
    safe: [
      `cp.execFile('sh', ['-c', 'ls "$1"', 'sh', String(req.query.c)]);`,
      `cp.execFile('git', ['log', '--', String(req.query.c)]);`,
      `~app.use((req, res, next) => { res.locals.c = req.query.c; res.locals.d = 'x'; next(); });\napp.get('/x', (req, res) => { const { d } = res.locals; cp.exec('ls ' + d); cp.exec('ls ' + res.locals.d); res.end(); });`,
      `~const bus = new EventEmitter();\nconst other = new EventEmitter();\nbus.on('job', (c) => { cp.exec('ls ' + c); });\nbus.emit('done', 'x');\napp.get('/x', (req, res) => { other.emit('job', req.query.c); bus.emit('done', req.query.c); res.end(); });`,
      `~export const handler = async (event: any) => { cp.exec('ls ' + event.version); return { statusCode: 200 }; };`,
    ],
  });
  cases('js/sql-injection', {
    vulnerable: [
      `const p = ['select * from t where n=']; p.push(String(req.query.n)); await db.query(p.join(''));`,
      `~export const resolvers = { Query: { user: (_p: unknown, args: any) => db.query("select * from u where id='" + args.id + "'") } };`,
      `~export const resolvers = { Mutation: { del(_p: unknown, { id }: any) { return db.query(\`delete from u where id='\${id}'\`); } } };`,
    ],
    safe: [
      `const params = []; params.push(String(req.query.n)); await db.query('select * from t where n=$1', params);`,
      `~export const resolvers = { Query: { user: (_p: unknown, args: any) => db.query('select * from u where id=$1', [args.id]) } };`,
      `const id = z.string().uuid().parse(req.query.id); await db.query("select * from t where id='" + id + "'");`,
      `~const Id = z.string().uuid();\napp.get('/x', async (req, res) => { const id = Id.parse(req.query.id); await db.query("select * from t where id='" + id + "'"); });`,
    ],
  });
  cases('js/stored-xss', {
    vulnerable: [
      `const q = await db.query('select bio from u where id=$1', [1]); res.send('<p>' + q.rows[0].bio + '</p>');`,
      `const { rows } = await db.query('select bio from u'); res.send(\`<p>\${rows[0].bio}</p>\`);`,
      `db.query('select bio from u', (err, r) => { res.send('<p>' + r.rows[0].bio + '</p>'); });`,
    ],
    safe: [
      `const q = await db.query('select bio from u'); res.send(q.rows);`,
      `const q = await db.query('select bio from u'); res.json({ html: '<p>' + q.rows[0].bio + '</p>' });`,
      `const q = await db.query('select bio from u'); res.send('<p>' + _.escape(q.rows[0].bio) + '</p>');`,
      `const q = await db.query('select n from u'); res.send('<p>' + Number(q.rows[0].n) + '</p>');`,
      `const q = await db.query('select n from u'); await db.query('select * from t where n=' + q.rows[0].n); res.end();`,
    ],
  });
  it('a database value does not hide a request value in the same string', async () => {
    const code = `const q = await db.query('select a from u'); await db.query("select '" + q.rows[0].a + "' where n='" + req.query.n + "'");`;
    const f = await findingsFor('js/sql-injection', source(code), { dependencies: DEPS });
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence.message).toContain('req.query');
  });
});

describe('new rules', () => {
  cases('js/redos', {
    vulnerable: [
      `if (/^(a+)+$/.test(String(req.query.s))) res.end();`,
      `const m = String(req.query.s).match(/^([a-z0-9]+)*@/); res.json(m);`,
      `~const EMAIL = /^(\\w|\\d)*!$/; app.get('/x', (req, res) => { EMAIL.exec(String(req.query.s)); res.end(); });`,
      `String(req.query.s).replace(/(.*,)+x/, ''); res.end();`,
    ],
    safe: [
      `if (/^(?:\\w+\\.)+\\w+$/.test(String(req.query.s))) res.end();`,
      `if (/^[a-z]+(?:-[a-z]+)*$/.test(String(req.query.s))) res.end();`,
      `if (/^(a|b)+$/.test(String(req.query.s))) res.end();`,
      `if (/(a+)+/.test(String(req.query.s))) res.end();`,
      `if (/^(a+)+$/.test('constant')) res.end();`,
      `const s = String(req.query.s); if (s.length > 50) return res.end(); if (/^(a+)+$/.test(s)) res.end();`,
    ],
  });
  cases('js/log-injection', {
    vulnerable: [
      `console.log('login failed for ' + req.query.user); res.end();`,
      `console.warn(\`bad user \${req.body.user}\`); res.end();`,
    ],
    safe: [
      `console.log('query', { q: req.query.user }); res.end();`,
      `console.log('user ' + JSON.stringify(req.query.user)); res.end();`,
      `console.log('user ' + String(req.query.user).replace(/[\\r\\n]/g, '')); res.end();`,
    ],
  });
  cases('js/timing-unsafe-comparison', {
    vulnerable: [
      `const sig = crypto.createHmac('sha256', process.env.K!).update('x').digest('hex'); if (sig === req.headers['x-sig']) res.end();`,
      `if (req.headers['x-sig'] !== 'sha256=' + crypto.createHmac('sha256', process.env.K!).update('x').digest('hex')) return res.end();`,
      `~function sign(b: string) { return crypto.createHmac('sha256', process.env.K!).update(b).digest('hex'); }\napp.post('/x', (req, res) => { if (req.headers['x-sig'] === sign(req.body)) res.end(); });`,
      `if (req.headers['x-api-key'] !== process.env.API_KEY) return res.end();`,
    ],
    safe: [
      `const sig = crypto.createHmac('sha256', process.env.K!).update('x').digest(); if (crypto.timingSafeEqual(sig, Buffer.from(String(req.headers['x-sig'])))) res.end();`,
      `const etag = crypto.createHash('sha256').update('x').digest('hex'); if (etag === req.headers['if-none-match']) res.end();`,
      `if (process.env.API_KEY === undefined || process.env.API_KEY === '') throw new Error('x'); res.end();`,
      `if (process.env.NODE_ENV === req.query.env) res.end();`,
    ],
  });
  cases('js/static-iv', {
    vulnerable: [
      `const c = crypto.createCipheriv('aes-256-cbc', process.env.K!, Buffer.alloc(16, 0)); res.end(c.final());`,
      `const c = crypto.createCipheriv('aes-256-gcm', process.env.K!, '1234567890123456'); res.end(c.final());`,
      `~const IV = Buffer.from('1234567890123456'); export const enc = (k: string) => crypto.createCipheriv('aes-256-cbc', k, IV);`,
    ],
    safe: [
      `const iv = crypto.randomBytes(16); const c = crypto.createCipheriv('aes-256-cbc', process.env.K!, iv); res.end(c.final());`,
      `const iv = Buffer.alloc(16); crypto.randomFillSync(iv); const c = crypto.createCipheriv('aes-256-cbc', process.env.K!, iv); res.end(c.final());`,
      `const c = crypto.createDecipheriv('aes-256-cbc', process.env.K!, Buffer.alloc(16, 0)); res.end(c.final());`,
    ],
  });
  cases('js/prototype-pollution', {
    deps: { lodash: '4.17.4', 'set-value': '2.0.0' },
    vulnerable: [
      `const cfg = {}; _.merge(cfg, req.body); res.json(cfg);`,
      `~import set from 'set-value'; app.post('/x', (req, res) => { set({}, String(req.body.path), 1); res.end(); });`,
      `~function merge(t: any, s: any) { for (const [k, v] of Object.entries(s)) { if (v && typeof v === 'object') { merge(t[k], v); } else t[k] = v; } return t; }\napp.post('/x', (req, res) => { merge({}, req.body); res.end(); });`,
      `~function merge(t: any, s: any) { for (const [k, v] of Object.entries(s)) { t[k] = typeof v === 'object' ? merge(t[k] || {}, v) : v; } return t; }\napp.post('/x', (req, res) => { merge({}, req.body); res.end(); });`,
    ],
    safe: [
      `const o: any = Object.create(null); o[req.body.k] = {}; o[req.body.k][req.body.j] = 1; res.end();`,
      `const cfg = {}; _.merge(cfg, { a: 1 }); res.json(cfg);`,
    ],
  });
  it('patched lodash versions are not reported', async () => {
    const code = source(`const cfg = {}; _.merge(cfg, req.body); res.json(cfg);`);
    expect(await findingsFor('js/prototype-pollution', code, { dependencies: DEPS })).toHaveLength(0);
  });
});

describe('templates of Vue, Svelte and Astro components', () => {
  const rule = 'js/unescaped-template-html';
  const scan = async (file: string, code: string) =>
    (await scanProject({ files: { [file]: code } })).findings.filter((f) => f.ruleId === rule);
  it('reports raw HTML bindings with their location', async () => {
    const f = await scan('src/A.vue', `<template>\n  <div v-html="$route.query.m"></div>\n</template>`);
    expect(f).toHaveLength(1);
    expect(f[0]!.location.line).toBe(2);
    expect(await scan('src/A.svelte', `<p>{@html post.body}</p>`)).toHaveLength(1);
    expect(await scan('src/A.astro', `<p set:html={post.body} />`)).toHaveLength(1);
  });
  it('accepts sanitized values, constants, comments and other files', async () => {
    const ok = `<template><div v-html="DOMPurify.sanitize(m)"/><div v-html="'<b>x</b>'"/><!-- <p v-html="m"/> --></template>`;
    expect(await scan('src/A.vue', ok)).toHaveLength(0);
    expect(await scan('README.md', '<div v-html="m">')).toHaveLength(0);
  });
  it('the files are reported as analyzed', async () => {
    const r = await scanProject({ files: { 'src/A.vue': '<template><p v-html="m"/></template>' } });
    expect(r.coverage.files.find((f) => f.path === 'src/A.vue')!.status).toBe('analyzed');
  });
});

it('detects Express from imports when package.json does not declare it', async () => {
  const r = await scanProject({
    files: { 'a.js': `const app = require('express')();\napp.get('/', (q, s) => s.end());` },
  });
  expect(r.findings.some((f) => f.ruleId === 'js/express-missing-security-headers')).toBe(true);
  const run = r.coverage.rules.find((x) => x.ruleId === 'js/express-missing-security-headers');
  expect(run!.status).toBe('executed');
});

it('values written by $set are not query conditions, but filters are', async () => {
  const code = (filter: string) =>
    `import express from 'express';\nimport { Users } from './m';\nconst app = express();\napp.post('/x', (req, res) => { Users.updateOne({ _id: ${filter} }, { $set: { bio: req.body.bio } }); });`;
  const opts = { dependencies: { express: '^4.0.0', mongoose: '^8.0.0' } };
  expect(await findingsFor('js/nosql-injection', code(`'1'`), opts)).toHaveLength(0);
  expect(await findingsFor('js/nosql-injection', code('req.body.id'), opts)).toHaveLength(1);
});
