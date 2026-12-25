/** Vulnerable/safe pairs for gaps that were documented as limitations before 2.0. */
import { describe, expect, it } from 'vitest';
import { scanProject } from '../helpers.js';

const HEAD = `import express from 'express';
import cp from 'node:child_process';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
`;
const route = (body: string) => `app.get('/x', async (req, res) => { ${body} });\n`;
const dependencies = { express: '^4.0.0', axios: '^1.0.0', pg: '^8.0.0', react: '^18.0.0', vue: '^3.0.0' };

async function rulesIn(files: Record<string, string>): Promise<string[]> {
  const r = await scanProject({ files, dependencies });
  return r.findings.map((f) => `${f.ruleId} ${f.location.file}:${f.location.line}`);
}
const has = (found: string[], rule: string) => found.some((f) => f.startsWith(`${rule} `));

describe('validators that throw', () => {
  const helper = `function assertHost(u: string) { const h = new URL(u).hostname; if (h !== 'api.example.com') throw new Error('x'); }\n`;
  const weak = `function assertHost(u: string) { if (!u.includes('example.com')) throw new Error('x'); }\n`;
  const noThrow = `function assertHost(u: string) { const h = new URL(u).hostname; if (h !== 'api.example.com') console.warn('x'); }\n`;
  const caught = `function assertHost(u: string) { try { if (new URL(u).hostname !== 'api.example.com') throw new Error('x'); } catch { /* ignored */ } }\n`;
  const conditional = `function assertHost(u: string, on?: boolean) { if (on) { if (new URL(u).hostname !== 'api.example.com') throw new Error('x'); } }\n`;
  const use = route(
    `const u = String(req.query.u); assertHost(u); const r = await axios.get(u); res.json(r.data);`,
  );
  it('a sound throwing helper protects', async () => {
    expect(has(await rulesIn({ 'src/a.ts': HEAD + helper + use }), 'js/ssrf')).toBe(false);
  });
  it.each([
    ['weak', weak],
    ['does not throw', noThrow],
    ['catches its own error', caught],
    ['only checks sometimes', conditional],
  ])('%s: still reported', async (_n, h) => {
    expect(has(await rulesIn({ 'src/a.ts': HEAD + h + use }), 'js/ssrf')).toBe(true);
  });
  it('a host check does not protect a shell command', async () => {
    const code =
      HEAD + helper + route(`const u = String(req.query.u); assertHost(u); cp.exec('curl ' + u); res.end();`);
    expect(has(await rulesIn({ 'src/a.ts': code }), 'js/command-injection')).toBe(true);
  });
  it('an un-awaited async helper does not protect', async () => {
    const code = HEAD + 'async ' + helper + use;
    expect(has(await rulesIn({ 'src/a.ts': code }), 'js/ssrf')).toBe(true);
    const awaited = HEAD + 'async ' + helper + use.replace('assertHost(u);', 'await assertHost(u);');
    expect(has(await rulesIn({ 'src/a.ts': awaited }), 'js/ssrf')).toBe(false);
  });
});

describe('checks that do not always run', () => {
  const vulnerable = async (body: string) =>
    has(await rulesIn({ 'src/a.ts': HEAD + route(body) }), 'js/command-injection');
  const check = `if (!/^[a-z]+$/.test(c)) `;
  it.each([
    [
      'in one branch',
      `const c = String(req.query.c); if (req.query.strict) { ${check} return res.end(); } cp.exec('x ' + c); res.end();`,
    ],
    [
      'only when a flag is set',
      `const c = String(req.query.c); if (req.query.strict && !/^[a-z]+$/.test(c)) return res.end(); cp.exec('x ' + c); res.end();`,
    ],
    [
      'swallowed by catch',
      `const c = String(req.query.c); try { ${check} throw new Error('x'); } catch (e) { console.warn(e); } cp.exec('x ' + c); res.end();`,
    ],
  ])('%s', async (_n, body) => {
    expect(await vulnerable(body)).toBe(true);
  });
  it.each([
    [
      'other branch returns',
      `const c = String(req.query.c); if (req.query.a) { ${check} return res.end(); } else { return res.end(); } cp.exec('x ' + c); res.end();`,
    ],
    [
      'when present',
      `const c = String(req.query.c); if (c && !/^[a-z]+$/.test(c)) return res.end(); cp.exec('x ' + c); res.end();`,
    ],
    [
      'catch returns',
      `const c = String(req.query.c); try { ${check} throw new Error('x'); } catch { return res.end(); } cp.exec('x ' + c); res.end();`,
    ],
  ])('safe: %s', async (_n, body) => {
    expect(await vulnerable(body)).toBe(false);
  });
  it('a value assigned in a branch is still followed', async () => {
    expect(
      await vulnerable(`let c; if (req.query.a) { c = req.query.c; } cp.exec('x ' + c); res.end();`),
    ).toBe(true);
  });
});

describe('checks on a copied hostname', () => {
  const check = (init: string, test: string) =>
    HEAD +
    route(
      `const u = String(req.query.u); ${init} if (${test}) return res.end(); const r = await axios.get(u); res.json(r.data);`,
    );
  it.each([
    [`const host = new URL(u).hostname;`, `host !== 'api.example.com'`],
    [`const { hostname } = new URL(u);`, `!['api.example.com'].includes(hostname)`],
    [`const p = new URL(u); const h = p.hostname;`, `h !== 'api.example.com'`],
  ])('safe: %s', async (init, test) => {
    expect(has(await rulesIn({ 'src/a.ts': check(init, test) }), 'js/ssrf')).toBe(false);
  });
  it.each([
    [`const host = new URL(u).hostname;`, `!host.endsWith('example.com')`],
    [`let host = new URL(u).hostname; host = 'api.example.com';`, `host !== 'api.example.com'`],
    [`const host = new URL(String(req.query.other)).hostname;`, `host !== 'api.example.com'`],
    [`const p = new URL(u).protocol;`, `p !== 'https:'`],
    [``, `!['http:', 'https:'].includes(new URL(u).protocol)`],
    [``, `!/^https:$/.test(new URL(u).protocol)`],
    [
      `let v = u; const host = new URL(v).hostname; v = String(req.query.b); const u2 = v;`,
      `host !== 'a.com'`,
    ],
  ])('vulnerable: %s %s', async (init, test) => {
    expect(has(await rulesIn({ 'src/a.ts': check(init, test) }), 'js/ssrf')).toBe(true);
  });
});

describe('stored database values', () => {
  it('second-order SQL injection', async () => {
    const code = (q: string) =>
      HEAD + route(`const { rows } = await db.query('select name from u where id = 1'); ${q} res.end();`);
    expect(
      has(
        await rulesIn({
          'src/a.ts': code('await db.query("select * from t where n = \'" + rows[0].name + "\'");'),
        }),
        'js/sql-injection',
      ),
    ).toBe(true);
    expect(
      has(
        await rulesIn({
          'src/a.ts': code("await db.query('select * from t where n = $1', [rows[0].name]);"),
        }),
        'js/sql-injection',
      ),
    ).toBe(false);
    expect(
      has(
        await rulesIn({
          'src/a.ts': code("await db.query('select * from t where n = ' + Number(rows[0].name));"),
        }),
        'js/sql-injection',
      ),
    ).toBe(false);
  });
  it('raw HTML in React', async () => {
    const page = (jsx: string) =>
      `import { Pool } from 'pg';\nimport DOMPurify from 'dompurify';\nconst db = new Pool();\nexport default async function Page() { const { rows } = await db.query('select body from posts'); return ${jsx}; }\n`;
    const bad = await rulesIn({
      'app/page.tsx': page(`<div dangerouslySetInnerHTML={{ __html: rows[0].body }} />`),
    });
    expect(bad.some((f) => /^js\/(stored-xss|react-dangerous-html\S*) /.test(f))).toBe(true);
    for (const ok of [
      `<div>{rows[0].body}</div>`,
      `<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(rows[0].body) }} />`,
    ]) {
      const r = await rulesIn({ 'app/page.tsx': page(ok) });
      expect(r.filter((f) => /xss|dangerous/.test(f))).toEqual([]);
    }
  });
});

describe('component scripts', () => {
  it('Vue: reports the line in the .vue file', async () => {
    const f = await rulesIn({
      'src/A.vue': `<template>\n  <div ref="el" />\n</template>\n<script setup lang="ts">\nconst q: string = location.hash;\ndocument.body.innerHTML = q;\n</script>\n`,
    });
    expect(f).toContain('js/dom-xss src/A.vue:6');
  });
  it('Svelte', async () => {
    const f = await rulesIn({
      'src/A.svelte': `<script>\n  document.body.innerHTML = location.hash;\n</script>\n<p>it's {name}</p>\n`,
    });
    expect(f).toContain('js/dom-xss src/A.svelte:2');
  });
  it('Astro frontmatter', async () => {
    const f = await rulesIn({
      'src/pages/a.astro': `---\nconst u = Astro.url.searchParams.get('u');\nconst r = await fetch(u);\n---\n<p>hi</p>\n`,
    });
    expect(f).toContain('js/ssrf src/pages/a.astro:3');
  });
  it('Vue Router query', async () => {
    const f = await rulesIn({
      'src/A.vue': `<script setup>\nimport { useRoute } from 'vue-router';\nconst route = useRoute();\ndocument.body.innerHTML = route.query.q;\ndocument.title = route.name;\n</script>\n`,
      'src/B.vue': `<script>\nexport default { mounted() {\n  document.body.innerHTML = this.$route.query.q;\n} };\n</script>\n`,
    });
    expect(f).toContain('js/dom-xss src/A.vue:4');
    expect(f).toContain('js/dom-xss src/B.vue:3');
  });
  it('ignores commented-out and non-JavaScript scripts', async () => {
    const f = await rulesIn({
      'src/A.vue': `<!-- <script>document.body.innerHTML = location.hash</script> -->\n<script type="application/ld+json">{"a": 1}</script>\n`,
    });
    expect(f.filter((x) => x.startsWith('js/'))).toEqual([]);
  });
  it('follows imports in both directions', async () => {
    const f = await rulesIn({
      'src/html.ts': `export function put(h: string) { document.body.innerHTML = h; }\n`,
      'src/A.vue': `<script>\nimport { put } from './html';\nput(location.hash);\n</script>\n`,
    });
    expect(has(f, 'js/dom-xss')).toBe(true);
  });
  it('safe scripts and templates are quiet, and the file counts as analyzed', async () => {
    const r = await scanProject({
      files: {
        'src/A.vue': `<template><p>{{ a < b ? "it's" : '' }}</p></template>\n<script setup lang="ts">\nconst t = location.hash;\ndocument.body.textContent = t;\n</script>\n<style>a{}</style>\n`,
      },
      dependencies,
    });
    expect(r.findings.filter((f) => f.ruleId.startsWith('js/'))).toEqual([]);
    expect(r.coverage.files.find((f) => f.path === 'src/A.vue')?.status).toBe('analyzed');
  });
});

describe('data passed through unknown packages', () => {
  const code = (imp: string, expr: string) =>
    `${imp}\n${HEAD}` + route(`const c = ${expr}; cp.exec('ls ' + c); res.end();`);
  it.each([
    [`import trim from 'some-trim';`, `trim(req.query.c)`],
    [`import { trimEnds } from 'some-strings';`, `trimEnds(String(req.query.c))`],
    [`import * as s from 'some-strings';`, `s.pad(req.query.c, 3)`],
  ])('reported with low confidence: %s', async (imp, expr) => {
    const r = await scanProject({ files: { 'src/a.ts': code(imp, expr) }, dependencies });
    const f = r.findings.find((x) => x.ruleId === 'js/command-injection');
    expect(f?.confidence).toBe('low');
  });
  it.each([
    [`import { escape } from 'some-shell';`, `escape(req.query.c)`],
    [`import isOk from 'is-ok';`, `isOk(req.query.c)`],
    [`import hash from 'some-hash';`, `hash(req.query.c)`],
    [`import { verifyToken } from 'some-auth';`, `verifyToken(req.query.c)`],
    [`import { findUser } from 'some-sdk';`, `await findUser(req.query.c)`],
  ])('quiet: %s', async (imp, expr) => {
    expect(has(await rulesIn({ 'src/a.ts': code(imp, expr) }), 'js/command-injection')).toBe(false);
  });
});

it('router.push: external URLs matter in Next.js, not in Vue Router', async () => {
  const code = `declare const router: any;\nrouter.push(new URLSearchParams(location.search).get('next'));\n`;
  const scan = async (dep: string) =>
    (await scanProject({ files: { 'src/a.ts': code }, dependencies: { [dep]: '^4.0.0' } })).findings.filter(
      (f) => f.ruleId === 'js/open-redirect',
    );
  expect(await scan('next')).toHaveLength(1);
  expect(await scan('vue-router')).toHaveLength(0);
});
