import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor, scanProject } from '../helpers.js';

const app = (body: string, imports = '') =>
  `import express from 'express';\n${imports}\nconst app = express();\n${body}`;

describe('js/ldap-injection', () => {
  const rule = 'js/ldap-injection';
  const deps = { ...EXPRESS, ldapjs: '^3.0.0' };

  it('detects input in a search filter and in a bind/search DN', async () => {
    const f = await findingsFor(
      rule,
      app(
        [
          `const client = ldap.createClient({ url: 'ldap://dir' });`,
          `app.get('/u', (req, res) => { client.search('ou=people,dc=x', { filter: \`(uid=\${req.query.user})\`, scope: 'sub' }, () => {}); });`,
          `app.post('/login', (req, res) => { client.bind('uid=' + req.body.user + ',ou=people,dc=x', req.body.pass, () => {}); });`,
          `app.get('/g', (req, res) => { const filter = '(&(objectClass=group)(cn=' + req.query.g + '))'; client.search('dc=x', { filter }, () => {}); });`,
        ].join('\n'),
        `import ldap from 'ldapjs';`,
      ),
      { dependencies: deps },
    );
    expect(f.map((x) => x.location.line).sort()).toEqual([5, 6, 7]);
    expect(f[0]!.cwe).toContain('CWE-90');
  });

  it('works with ldapts', async () => {
    const f = await findingsFor(
      rule,
      app(
        `const client = new Client({ url: 'ldap://dir' });\napp.get('/u', async (req, res) => { await client.search('dc=x', { filter: '(mail=' + req.query.mail + ')' }); });`,
        `import { Client } from 'ldapts';`,
      ),
      { dependencies: { ...EXPRESS, ldapts: '^7.0.0' } },
    );
    expect(f).toHaveLength(1);
  });

  it('accepts escaped values, filter objects, constant filters and non-LDAP search()', async () => {
    const f = await findingsFor(
      rule,
      app(
        [
          `const client = ldap.createClient({ url: 'ldap://dir' });`,
          `function escapeFilterValue(s: string) { return s.replace(/[*()\\\\\\0]/g, (c) => '\\\\' + c.charCodeAt(0).toString(16)); }`,
          `app.get('/a', (req, res) => { client.search('dc=x', { filter: '(uid=' + escapeFilterValue(req.query.u) + ')' }, () => {}); });`,
          `app.get('/b', (req, res) => { client.search('dc=x', { filter: new ldap.EqualityFilter({ attribute: 'uid', value: req.query.u }) }, () => {}); });`,
          `app.get('/c', (req, res) => { client.search('dc=x', { filter: '(objectClass=person)', attributes: [req.query.attr] }, () => {}); });`,
          `const index = { search: (q: string) => q };`,
          `app.get('/d', (req, res) => { res.json(index.search(req.query.q)); });`,
        ].join('\n'),
        `import ldap from 'ldapjs';`,
      ),
      { dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });

  it('is not reported in projects without an LDAP client', async () => {
    const f = await findingsFor(
      rule,
      app(
        `const client: any = {};\napp.get('/u', (req, res) => { client.search('x', { filter: '(uid=' + req.query.u + ')' }); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
});

describe('js/unsafe-deserialization', () => {
  const rule = 'js/unsafe-deserialization';

  it('detects node-serialize with request data (moved from js/code-injection)', async () => {
    const code = app(
      `app.get('/p', (req, res) => { const prefs = serialize.unserialize(Buffer.from(req.cookies.prefs, 'base64').toString()); res.json(prefs); });`,
      `import serialize from 'node-serialize';`,
    );
    const deps = { ...EXPRESS, 'node-serialize': '0.0.4' };
    expect(await findingsFor(rule, code, { dependencies: deps })).toHaveLength(1);
    expect(await findingsFor('js/code-injection', code, { dependencies: deps })).toHaveLength(0);
  });

  it('detects js-yaml 3.x load() and unsafeLoad() in any version', async () => {
    const v3 = await findingsFor(
      rule,
      app(
        `app.post('/c', (req, res) => { res.json(yaml.load(req.body.config)); });`,
        `import yaml from 'js-yaml';`,
      ),
      { dependencies: { ...EXPRESS, 'js-yaml': '^3.14.1' } },
    );
    expect(v3).toHaveLength(1);
    const v4 = await findingsFor(
      rule,
      app(
        `app.post('/c', (req, res) => { res.json(yaml.unsafeLoad(req.body.config)); });`,
        `import yaml from 'js-yaml';`,
      ),
      { dependencies: { ...EXPRESS, 'js-yaml': '^4.1.0' } },
    );
    expect(v4).toHaveLength(1);
  });

  it('accepts js-yaml 4 load(), 3.x safeLoad() and 3.x load() with a safe schema', async () => {
    const v4 = await findingsFor(
      rule,
      app(
        `app.post('/c', (req, res) => { res.json(yaml.load(req.body.config)); });`,
        `import yaml from 'js-yaml';`,
      ),
      { dependencies: { ...EXPRESS, 'js-yaml': '^4.1.0' } },
    );
    expect(v4).toHaveLength(0);
    const v3 = await findingsFor(
      rule,
      app(
        [
          `app.post('/a', (req, res) => { res.json(yaml.safeLoad(req.body.config)); });`,
          `app.post('/b', (req, res) => { res.json(yaml.load(req.body.config, { schema: yaml.JSON_SCHEMA })); });`,
        ].join('\n'),
        `import yaml from 'js-yaml';`,
      ),
      { dependencies: { ...EXPRESS, 'js-yaml': '~3.13.0' } },
    );
    expect(v3).toHaveLength(0);
  });
});

describe('Next.js configuration', () => {
  const scanNext = (config: string, file = 'next.config.mjs') =>
    scanProject({ files: { [file]: config }, dependencies: { next: '^15.0.0', react: '^19.0.0' } });
  const ids = (r: Awaited<ReturnType<typeof scanNext>>) =>
    r.findings
      .filter((f) => f.ruleId.startsWith('next/'))
      .map((f) => f.ruleId)
      .sort();

  it('flags risky settings', async () => {
    const r = await scanNext(
      `/** @type {import('next').NextConfig} */\nconst nextConfig = {\n  productionBrowserSourceMaps: true,\n  images: {\n    dangerouslyAllowSVG: true,\n    remotePatterns: [{ protocol: 'https', hostname: '**' }],\n  },\n  experimental: { serverActions: { allowedOrigins: ['*'] } },\n};\nexport default nextConfig;`,
    );
    expect(ids(r)).toEqual([
      'next/image-svg-without-csp',
      'next/image-wildcard-remote-host',
      'next/production-browser-source-maps',
      'next/server-actions-any-origin',
    ]);
  });

  it('works for CommonJS and TypeScript configs and wrapped exports', async () => {
    const cjs = await scanNext(
      `module.exports = withBundleAnalyzer({ images: { remotePatterns: [{ hostname: '*' }] } });\nfunction withBundleAnalyzer(c) { return c; }`,
      'next.config.js',
    );
    expect(ids(cjs)).toEqual(['next/image-wildcard-remote-host']);
    const tsConfig = await scanNext(
      `import type { NextConfig } from 'next';\nconst config: NextConfig = { productionBrowserSourceMaps: true };\nexport default config;`,
      'next.config.ts',
    );
    expect(ids(tsConfig)).toEqual(['next/production-browser-source-maps']);
  });

  it('accepts hardened settings and ignores the same keys outside next.config', async () => {
    const r = await scanNext(
      `export default {\n  productionBrowserSourceMaps: false,\n  images: {\n    dangerouslyAllowSVG: true,\n    contentDispositionType: 'attachment',\n    contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;",\n    remotePatterns: [{ protocol: 'https', hostname: '**.example.com' }, { hostname: 'cdn.example.com' }],\n  },\n  experimental: { serverActions: { allowedOrigins: ['app.example.com', '*.example.com'] } },\n};`,
    );
    expect(ids(r)).toEqual([]);
    const other = await scanProject({
      files: {
        'src/settings.js': `export const s = { productionBrowserSourceMaps: true, images: { dangerouslyAllowSVG: true } };`,
      },
      dependencies: { next: '^15.0.0' },
    });
    expect(ids(other)).toEqual([]);
  });
});
