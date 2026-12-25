import { describe, expect, it } from 'vitest';
import { run } from '../src/cli/main.js';
import { configSchema } from '../src/config/schema.js';
import { buildReportModel, render } from '../src/reporting/index.js';
import { EXPRESS, makeProject, scanProject } from './helpers.js';

class Capture {
  chunks: string[] = [];
  isTTY = false;
  write(s: string | Uint8Array) {
    this.chunks.push(typeof s === 'string' ? s : Buffer.from(s).toString());
    return true;
  }
  get text() {
    return this.chunks.join('');
  }
}

async function cli(args: string[], cwd: string) {
  const stdout = new Capture();
  const stderr = new Capture();
  const code = await run(args, {
    cwd,
    stdout: stdout as unknown as NodeJS.WriteStream,
    stderr: stderr as unknown as NodeJS.WriteStream,
  });
  return { code, out: stdout.text, err: stderr.text };
}

const meta = {
  title: 'Raw billing query',
  description: 'Untrusted input reaches the billing service raw query API.',
  severity: 'high',
  cwe: ['CWE-89'],
  remediation: 'Use billing.query() with bound parameters instead of billing.rawQuery().',
};

const rawQueryRule = {
  id: 'acme/billing-raw-query',
  ...meta,
  match: { type: 'taint', sink: { callee: '*.rawQuery', arguments: [0] }, sanitizers: ['escapeBilling'] },
};

const app = (body: string, imports = '') =>
  `import express from 'express';\n${imports}\nconst app = express();\nconst billing = { rawQuery: (s: string) => s };\n${body}`;

const ruleFindings = async (rules: unknown[], code: string, id: string) =>
  (
    await scanProject({
      files: { 'src/index.ts': code },
      dependencies: EXPRESS,
      config: { rules: { custom: rules } },
    })
  ).findings.filter((f) => f.ruleId === id);

describe('custom taint rules', () => {
  it('report untrusted data reaching the declared sink, with a trace', async () => {
    const f = await ruleFindings(
      [rawQueryRule],
      app(
        `app.get('/i', (req, res) => { billing.rawQuery('SELECT * FROM invoices WHERE id = ' + req.query.id); });`,
      ),
      'acme/billing-raw-query',
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'high', cwe: ['CWE-89'], title: 'Raw billing query' });
    expect(f[0]!.trace?.length).toBeGreaterThanOrEqual(2);
    expect(f[0]!.evidence.message).toMatch(/req\.query/);
  });

  it('follow flows across modules like built-in rules', async () => {
    const r = await scanProject({
      files: {
        'src/index.ts': `import express from 'express';\nimport { invoice } from './svc';\nconst app = express();\napp.get('/i', (req, res) => { invoice(req.params.id); });`,
        'src/svc.ts': `const billing = { rawQuery: (s: string) => s };\nexport function invoice(id: string) { return billing.rawQuery(\`SELECT * FROM invoices WHERE id = \${id}\`); }`,
      },
      dependencies: EXPRESS,
      config: { rules: { custom: [rawQueryRule] } },
    });
    const f = r.findings.filter((x) => x.ruleId === 'acme/billing-raw-query');
    expect(f).toHaveLength(1);
    expect(f[0]!.location.file).toBe('src/svc.ts');
  });

  it('honor declared sanitizers, built-in sanitizers, guards and constants', async () => {
    const f = await ruleFindings(
      [rawQueryRule],
      app(
        [
          `function escapeBilling(s: string) { return s.replace(/'/g, "''"); }`,
          `app.get('/a', (req, res) => { billing.rawQuery("SELECT 1 WHERE n = '" + escapeBilling(req.query.n) + "'"); });`,
          `app.get('/b', (req, res) => { billing.rawQuery('SELECT 1 WHERE id = ' + Number(req.query.id)); });`,
          `const OK = new Set(['a', 'b']);`,
          `app.get('/c', (req, res) => { const t = req.query.t; if (!OK.has(t)) return res.end(); billing.rawQuery('SELECT * FROM ' + t); });`,
          `app.get('/d', (req, res) => { billing.rawQuery('SELECT 1'); });`,
          `const TABLES: Record<string, string> = { a: 'invoices' };`,
          `app.get('/e', (req, res) => { const t = TABLES[req.query.t]; if (!t) return res.end(); billing.rawQuery('SELECT * FROM ' + t); });`,
        ].join('\n'),
      ),
      'acme/billing-raw-query',
    );
    expect(f).toHaveLength(0);
  });

  it('can focus on one property of an options argument, and match by module export', async () => {
    const rule = {
      id: 'acme/report-template',
      ...meta,
      match: {
        type: 'taint',
        sink: { callee: '@acme/reports:render', arguments: [0], property: 'template' },
      },
    };
    const f = await ruleFindings(
      [rule],
      app(
        [
          `app.get('/a', (req, res) => { render({ template: req.query.t, title: 'x' }); });`,
          `app.get('/b', (req, res) => { render({ template: 'invoice', title: req.query.title }); });`,
        ].join('\n'),
        `import { render } from '@acme/reports';`,
      ),
      'acme/report-template',
    );
    expect(f.map((x) => x.location.line)).toEqual([5]);
  });
});

describe('custom call rules', () => {
  const signRule = {
    id: 'acme/sign-without-algorithm',
    ...meta,
    title: 'Token signed without an explicit algorithm',
    severity: 'medium',
    match: {
      type: 'call',
      callee: '@acme/tokens:sign',
      missingOption: { argument: 1, property: 'algorithm' },
    },
  };

  it('missingOption: flags absent options and literals without the property only', async () => {
    const f = await ruleFindings(
      [signRule],
      app(
        [
          `export const a = sign(payload);`,
          `export const b = sign(payload, { expiresIn: 60 });`,
          `export const c = sign(payload, { algorithm: 'ES256' });`,
          `export const d = sign(payload, opts);`,
        ].join('\n'),
        `import { sign } from '@acme/tokens';\ndeclare const payload: object, opts: object;`,
      ),
      'acme/sign-without-algorithm',
    );
    expect(f.map((x) => x.location.line).sort()).toEqual([6, 7]);
  });

  it('argument and option value conditions', async () => {
    const rules = [
      {
        id: 'acme/legacy-cipher',
        ...meta,
        match: {
          type: 'call',
          callee: 'crypto:createCipheriv',
          arguments: { '0': { equals: ['des-cbc', 'rc4'] } },
        },
      },
      {
        id: 'acme/dynamic-flag',
        ...meta,
        match: { type: 'call', callee: 'flags.isOn', arguments: { '0': { nonLiteral: true } } },
      },
      {
        id: 'acme/public-bucket',
        ...meta,
        match: {
          type: 'call',
          callee: '*.createBucket',
          option: { argument: 0, property: 'acl', equals: ['public-read'] },
        },
      },
    ];
    const r = await scanProject({
      files: {
        'src/index.ts': [
          `import crypto from 'crypto';`,
          `declare const k: Buffer, iv: Buffer, name: string, s3: any;`,
          `const flags = { isOn: (n: string) => !!n };`,
          `crypto.createCipheriv('des-cbc', k, iv);`,
          `crypto.createCipheriv('aes-256-gcm', k, iv);`,
          `flags.isOn(name);`,
          `flags.isOn('beta');`,
          `s3.createBucket({ Bucket: 'x', acl: 'public-read' });`,
          `s3.createBucket({ Bucket: 'y', acl: 'private' });`,
        ].join('\n'),
      },
      config: { rules: { custom: rules } },
    });
    const by = (id: string) => r.findings.filter((f) => f.ruleId === id).map((f) => f.location.line);
    expect(by('acme/legacy-cipher')).toEqual([4]);
    expect(by('acme/dynamic-flag')).toEqual([6]);
    expect(by('acme/public-bucket')).toEqual([8]);
  });
});

describe('custom rule configuration', () => {
  it('is validated strictly', () => {
    const bad = (rule: unknown) => configSchema.safeParse({ rules: { custom: [rule] } }).success;
    expect(bad(rawQueryRule)).toBe(true);
    expect(bad({ ...rawQueryRule, id: 'js/my-rule' })).toBe(false); // built-in namespace
    expect(bad({ ...rawQueryRule, id: 'no-namespace' })).toBe(false);
    expect(bad({ ...rawQueryRule, severity: 'urgent' })).toBe(false);
    expect(bad({ ...rawQueryRule, match: { type: 'taint', sink: { callee: '' } } })).toBe(false);
    expect(bad({ ...rawQueryRule, match: { type: 'regex', pattern: '.*' } })).toBe(false);
    expect(bad({ ...rawQueryRule, extra: true })).toBe(false);
    expect(configSchema.safeParse({ rules: { custom: [rawQueryRule, rawQueryRule] } }).success).toBe(false); // duplicate IDs
  });

  it('supports severity overrides, disabling, coverage and SARIF metadata', async () => {
    const code = app(`app.get('/i', (req, res) => { billing.rawQuery('x' + req.query.id); });`);
    const overridden = await scanProject({
      files: { 'src/index.ts': code },
      dependencies: EXPRESS,
      config: { rules: { custom: [rawQueryRule], severity: { 'acme/billing-raw-query': 'critical' } } },
    });
    const f = overridden.findings.find((x) => x.ruleId === 'acme/billing-raw-query');
    expect(f?.severity).toBe('critical');
    expect(overridden.coverage.rules.find((x) => x.ruleId === 'acme/billing-raw-query')?.status).toBe(
      'executed',
    );
    const sarif = JSON.parse(
      render(buildReportModel(overridden, { threshold: 'low', failOn: 'high', strict: false }), 'sarif', {
        color: false,
        verbose: false,
      }),
    );
    const driverRule = sarif.runs[0].tool.driver.rules.find(
      (x: { id: string }) => x.id === 'acme/billing-raw-query',
    );
    expect(driverRule.shortDescription.text).toBe('Raw billing query');

    const disabled = await scanProject({
      files: { 'src/index.ts': code },
      dependencies: EXPRESS,
      config: { rules: { custom: [rawQueryRule], disable: ['acme/*'] } },
    });
    expect(disabled.findings.filter((x) => x.ruleId.startsWith('acme/'))).toHaveLength(0);
    expect(disabled.coverage.rules.find((x) => x.ruleId === 'acme/billing-raw-query')?.status).toBe(
      'skipped',
    );
  });
});

describe('taintscan rules with custom rules', () => {
  const tested = {
    ...rawQueryRule,
    tests: {
      vulnerable: [app(`app.get('/i', (req, res) => { billing.rawQuery('x' + req.query.id); });`)],
      safe: [app(`app.get('/i', (req, res) => { billing.rawQuery('x' + Number(req.query.id)); });`)],
    },
  };

  it('lists and describes custom rules', async () => {
    const dir = makeProject({ files: {}, config: { rules: { custom: [tested] } } });
    const list = await cli(['rules'], dir);
    expect(list.out).toContain('acme/billing-raw-query');
    const one = await cli(['rules', 'acme/billing-raw-query'], dir);
    expect(one.out).toMatch(/Analyzer:\s+custom/);
  });

  it('taintscan rules --test runs the embedded examples', async () => {
    const ok = makeProject({ files: {}, dependencies: EXPRESS, config: { rules: { custom: [tested] } } });
    const pass = await cli(['rules', '--test'], ok);
    expect(pass.code).toBe(0);
    expect(pass.out).toMatch(/acme\/billing-raw-query: 2 passed/);

    const broken = {
      ...tested,
      tests: {
        vulnerable: [app(`app.get('/i', (req, res) => { billing.rawQuery('constant'); });`)],
        safe: [],
      },
    };
    const bad = makeProject({ files: {}, dependencies: EXPRESS, config: { rules: { custom: [broken] } } });
    const fail = await cli(['rules', '--test'], bad);
    expect(fail.code).toBe(1);
    expect(fail.out).toMatch(/vulnerable example 1: expected a finding, got none/);
  });
});
