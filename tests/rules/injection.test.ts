import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

const express = (body: string) => `
import express from 'express';
import { exec, execFile, spawn } from 'child_process';
import * as cp from 'node:child_process';
import { promisify } from 'util';
const app = express();
${body}
`;

describe('js/sql-injection', () => {
  const rule = 'js/sql-injection';
  it('detects template-literal SQL built from req.query', async () => {
    const f = await findingsFor(
      rule,
      express(`app.get('/u', (req, res) => { db.query(\`SELECT * FROM u WHERE id = \${req.query.id}\`); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.trace?.[0]?.kind).toBe('source');
    expect(f[0]!.trace?.at(-1)?.kind).toBe('sink');
  });
  it('detects concatenation through intermediate variables', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.post('/u', async (req, res) => { const { name } = req.body; const q = "SELECT * FROM u WHERE n='" + name + "'"; await pool.query(q); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('ignores parameterized queries', async () => {
    const f = await findingsFor(
      rule,
      express(`app.get('/u', (req, res) => { db.query('SELECT * FROM u WHERE id = ?', [req.query.id]); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('ignores tagged-template queries (Prisma $queryRaw / sql``)', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.get('/u', async (req, res) => { await prisma.$queryRaw\`SELECT * FROM u WHERE id = \${req.query.id}\`; });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('ignores numeric conversion', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.get('/u', (req, res) => { const id = parseInt(req.query.id, 10); db.query('SELECT * FROM u WHERE id = ' + id); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('flags $queryRawUnsafe', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.get('/u', async (req, res) => { await prisma.$queryRawUnsafe('SELECT * FROM u WHERE id = ' + req.params.id); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('does not treat req.user (set by auth middleware) as untrusted', async () => {
    const f = await findingsFor(
      rule,
      express(`app.get('/me', (req, res) => { db.query('SELECT * FROM u WHERE id = ' + req.user.id); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('follows taint across modules through helper functions', async () => {
    const f = await findingsFor(
      rule,
      `
      import express from 'express';
      import { findUser } from './repo';
      const app = express();
      app.get('/u/:id', async (req, res) => res.json(await findUser(req.params.id)));
    `,
      {
        dependencies: EXPRESS,
        extraFiles: {
          'src/repo.ts': `import { db } from './db';\nexport async function findUser(id: string) { const sql = 'SELECT * FROM users WHERE id = ' + id; return db.query(sql); }`,
          'src/db.ts': 'export const db = { query: (s: string) => s };',
        },
      },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.location.file).toBe('src/repo.ts');
    expect(f[0]!.trace?.some((s) => s.kind === 'call' && s.file === 'src/index.ts')).toBe(true);
  });
  it('does not report helper functions that are never called with untrusted data', async () => {
    const f = await findingsFor(
      rule,
      `export async function findUser(id: string) { return db.query('SELECT * FROM users WHERE id = ' + id); }\nfindUser('42');`,
    );
    expect(f).toHaveLength(0);
  });
});

describe('js/command-injection', () => {
  const rule = 'js/command-injection';
  it('detects exec with concatenated input', async () => {
    const f = await findingsFor(
      rule,
      express(`app.post('/p', (req, res) => { exec('ping ' + req.body.host); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('detects namespace and promisified exec', async () => {
    const f = await findingsFor(
      rule,
      express(
        `const run = promisify(cp.exec);\napp.post('/a', (req, res) => { cp.execSync(\`ls \${req.query.dir}\`); });\napp.post('/b', async (req, res) => { await run('git ' + req.body.args); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(2);
  });
  it('ignores execFile with argument arrays', async () => {
    const f = await findingsFor(
      rule,
      express(`app.post('/p', (req, res) => { execFile('ping', ['-c', '1', req.body.host]); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('flags spawn argument arrays when shell: true', async () => {
    const f = await findingsFor(
      rule,
      express(`app.post('/p', (req, res) => { spawn('ping', [req.body.host], { shell: true }); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('caps severity for CLI arguments', async () => {
    const f = await findingsFor(
      rule,
      `import { execSync } from 'child_process';\nexecSync('git checkout ' + process.argv[2]);`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
  });
  it('ignores constant commands', async () => {
    const f = await findingsFor(rule, `import { execSync } from 'child_process';\nexecSync('git status');`);
    expect(f).toHaveLength(0);
  });
});

describe('js/code-injection', () => {
  const rule = 'js/code-injection';
  it('detects eval of request data', async () => {
    const f = await findingsFor(
      rule,
      express(`app.post('/calc', (req, res) => { res.json({ r: eval(req.body.expr) }); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('detects new Function and vm', async () => {
    const f = await findingsFor(
      rule,
      `import vm from 'vm';\nimport express from 'express';\nconst app = express();\napp.post('/x', (req, res) => { new Function(req.body.code)(); vm.runInNewContext(req.body.code); });`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(2);
  });
  it('detects DOM-sourced eval in the browser', async () => {
    const f = await findingsFor(
      rule,
      `const code = decodeURIComponent(location.hash.slice(1));\neval(code);`,
      { file: 'src/client.js' },
    );
    expect(f).toHaveLength(1);
  });
  it('does not report eval of constant strings', async () => {
    const f = await findingsFor(rule, `eval('1 + 1');`);
    expect(f).toHaveLength(0);
  });
});

describe('js/nosql-injection', () => {
  const rule = 'js/nosql-injection';
  const deps = { ...EXPRESS, mongoose: '^8.0.0' };
  it('detects request values used directly as query filters', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.post('/login', async (req, res) => { const u = await User.findOne({ username: req.body.username, password: req.body.password }); });`,
      ),
      { dependencies: deps },
    );
    expect(f.length).toBeGreaterThanOrEqual(1);
  });
  it('detects $where built from input, including string concatenation', async () => {
    const direct = await findingsFor(
      rule,
      express(`app.get('/s', async (req, res) => { await User.find({ $where: req.query.n }); });`),
      { dependencies: deps },
    );
    const concat = await findingsFor(
      rule,
      express(
        `app.get('/s', async (req, res) => { await User.find({ $where: 'this.name == "' + req.query.n + '"' }); });`,
      ),
      { dependencies: deps },
    );
    expect(direct).toHaveLength(1);
    expect(concat).toHaveLength(1);
  });
  it('ignores values coerced to strings', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.post('/login', async (req, res) => { await User.findOne({ username: String(req.body.username) }); });`,
      ),
      { dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });
  it('honors typeof guards', async () => {
    const f = await findingsFor(
      rule,
      express(
        `app.post('/login', async (req, res) => { const u = req.body.username; if (typeof u !== 'string') return res.status(400).end(); await User.findOne({ username: u }); });`,
      ),
      { dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });
  it('does not fire without a MongoDB library', async () => {
    const f = await findingsFor(
      rule,
      express(`app.post('/x', (req, res) => { items.find({ name: req.body.name }); });`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
});

describe('js/template-injection and js/regex-injection', () => {
  it('detects ejs.render with request template', async () => {
    const f = await findingsFor(
      'js/template-injection',
      `import ejs from 'ejs';\nimport express from 'express';\nconst app = express();\napp.post('/t', (req, res) => res.send(ejs.render(req.body.tpl, {})));`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('ignores input passed as template data', async () => {
    const f = await findingsFor(
      'js/template-injection',
      `import ejs from 'ejs';\nimport express from 'express';\nconst app = express();\napp.post('/t', (req, res) => res.send(ejs.render('<p><%= name %></p>', { name: req.body.name })));`,
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('detects RegExp built from input and accepts escaping', async () => {
    const pos = await findingsFor(
      'js/regex-injection',
      express(`app.get('/s', (req, res) => { new RegExp(req.query.q); });`),
      { dependencies: EXPRESS },
    );
    const neg = await findingsFor(
      'js/regex-injection',
      `import escapeRegExp from 'escape-string-regexp';\n${express(`app.get('/s', (req, res) => { new RegExp(escapeRegExp(req.query.q)); });`)}`,
      { dependencies: EXPRESS },
    );
    expect(pos).toHaveLength(1);
    expect(neg).toHaveLength(0);
  });
});

describe('js/nosql-injection with Mongo-compatible clients', () => {
  it('marsdb collections are NoSQL sinks', async () => {
    const f = await findingsFor(
      'js/nosql-injection',
      `import express from 'express';\nimport * as MarsDB from 'marsdb';\nconst app = express();\nconst reviews = new MarsDB.Collection('posts');\napp.patch('/r', (req, res) => { reviews.update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true }); res.end(); });`,
      { dependencies: { express: '^4.19.2', marsdb: '^0.6.11' } },
    );
    expect(f).toHaveLength(1);
  });
});
