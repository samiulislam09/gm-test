import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor, scanProject } from '../helpers.js';

const SQLI = 'js/sql-injection';
const app = (body: string, imports = '') =>
  `import express from 'express';\n${imports}\nconst app = express();\nconst db = { query: (s: string, p?: unknown) => s };\n${body}`;
const lines = (f: Array<{ location: { line: number } }>) =>
  f.map((x) => x.location.line).sort((a, b) => a - b);

describe('pg-format', () => {
  const deps = { ...EXPRESS, 'pg-format': '^1.0.4' };
  it('%s inserts input raw; %L and %I escape it', async () => {
    const f = await findingsFor(
      SQLI,
      app(
        [
          `app.get('/a', (req, res) => { db.query(format('SELECT * FROM t WHERE a = %s', req.query.a)); });`,
          `app.get('/b', (req, res) => { db.query(format('SELECT * FROM t WHERE a = %L', req.query.a)); });`,
          `app.get('/c', (req, res) => { db.query(format('SELECT * FROM %I WHERE a = 1', req.query.t)); });`,
          `app.get('/d', (req, res) => { db.query(format('SELECT %I FROM t WHERE a = %s', 'col', req.query.a)); });`,
          `app.get('/e', (req, res) => { db.query(format('SELECT %s FROM t WHERE a = %L', 'col', req.query.a)); });`,
          `app.get('/f', (req, res) => { db.query(format('SELECT * FROM t WHERE a = %2$L AND b = %1$s', req.query.b, req.query.a)); });`,
          `app.get('/g', (req, res) => { db.query(format.withArray('SELECT * FROM t WHERE a IN (%L)', [req.query.a])); });`,
          `app.get('/h', (req, res) => { db.query(format(req.query.sql, 1)); });`,
        ].join('\n'),
        `import format from 'pg-format';`,
      ),
      { dependencies: deps },
    );
    // a (%s), d (%s gets the input), f (%1$s gets req.query.b), h (format string itself)
    expect(lines(f)).toEqual([5, 8, 10, 12]);
  });

  it('works with require() and a format string held in a constant', async () => {
    const f = await findingsFor(
      SQLI,
      `const express = require('express');\nconst format = require('pg-format');\nconst app = express();\nconst db = { query: (s) => s };\nconst Q = 'SELECT * FROM t WHERE a = %s';\napp.get('/a', (req, res) => { db.query(format(Q, req.query.a)); });`,
      { file: 'src/index.js', dependencies: deps },
    );
    expect(f).toHaveLength(1);
  });
});

describe('sqlstring / mysql format()', () => {
  it('escapes values but not the SQL string itself', async () => {
    const f = await findingsFor(
      SQLI,
      app(
        [
          `app.get('/a', (req, res) => { db.query(SqlString.format('SELECT * FROM t WHERE a = ?', [req.query.a])); });`,
          `app.get('/b', (req, res) => { db.query(SqlString.format('SELECT * FROM ?? WHERE a = 1', [req.query.t])); });`,
          `app.get('/c', (req, res) => { db.query(SqlString.format('SELECT * FROM t ORDER BY ' + req.query.o, [])); });`,
        ].join('\n'),
        `import SqlString from 'sqlstring';`,
      ),
      { dependencies: { ...EXPRESS, sqlstring: '^2.3.3' } },
    );
    expect(lines(f)).toEqual([7]);
  });
});

describe('printf-style and string helper libraries propagate taint', () => {
  it('util.format, sprintf-js, lodash string helpers', async () => {
    const f = await findingsFor(
      SQLI,
      app(
        [
          `app.get('/a', (req, res) => { db.query(util.format('SELECT * FROM t WHERE a = %s', req.query.a)); });`,
          `app.get('/b', (req, res) => { db.query(sprintf('SELECT * FROM t WHERE a = %s', req.query.a)); });`,
          `app.get('/c', (req, res) => { db.query(vsprintf('SELECT * FROM t WHERE a = %s', [req.query.a])); });`,
          `app.get('/d', (req, res) => { db.query('SELECT * FROM t WHERE a = ' + _.trim(req.query.a)); });`,
          `app.get('/e', (req, res) => { db.query('SELECT * FROM t WHERE a IN (' + _.join([req.query.a, 'x'], ',') + ')'); });`,
          `app.get('/f', (req, res) => { db.query('SELECT * FROM t WHERE a = ' + trim(req.query.a)); });`,
        ].join('\n'),
        `import util from 'util';\nimport { sprintf, vsprintf } from 'sprintf-js';\nimport _ from 'lodash';\nimport trim from 'lodash/trim';`,
      ),
      { dependencies: { ...EXPRESS, 'sprintf-js': '^1.1.3', lodash: '^4.17.21' } },
    );
    expect(lines(f)).toEqual([8, 9, 10, 11, 12, 13]);
  });

  it('helpers that do not return the input stay untainted', async () => {
    const f = await findingsFor(
      SQLI,
      app(
        [
          `app.get('/a', (req, res) => { db.query('SELECT * FROM t WHERE n = ' + _.size(req.query.a)); });`,
          `app.get('/b', (req, res) => { db.query('SELECT * FROM t WHERE ok = ' + _.isEmpty(req.query.a)); });`,
          `app.get('/c', (req, res) => { db.query('SELECT * FROM t WHERE a = ' + _.escape(req.query.a).length); });`,
        ].join('\n'),
        `import _ from 'lodash';`,
      ),
      { dependencies: { ...EXPRESS, lodash: '^4.17.21' } },
    );
    expect(f).toHaveLength(0);
  });
});

describe('command-line arguments', () => {
  it('non-execution sinks fed by process.argv are not reported; execution sinks are', async () => {
    const r = await scanProject({
      files: {
        'scripts/build.mjs': [
          `import fs from 'fs';`,
          `import { execSync } from 'child_process';`,
          `const out = process.argv[2] ?? 'dist';`,
          `fs.mkdirSync(out, { recursive: true });`,
          `fs.writeFileSync(out + '/index.html', '<p>ok</p>');`,
          `await fetch(process.argv[3]);`,
          `execSync('git tag ' + process.argv[4]);`,
        ].join('\n'),
      },
    });
    const ids = r.findings
      .filter((f) => f.ruleId.startsWith('js/'))
      .map((f) => `${f.ruleId}@${f.location.line}`);
    expect(ids).toEqual(['js/command-injection@7']);
  });
});

describe('object copy helpers and mass assignment', () => {
  const MASS = 'js/mass-assignment';
  const model = (body: string) =>
    `import express from 'express';\nimport mongoose from 'mongoose';\nimport _ from 'lodash';\nconst app = express();\nconst User = mongoose.model('User');\n${body}`;
  const deps = { ...EXPRESS, mongoose: '^8.0.0', lodash: '^4.17.21' };

  it('a copy of the request body is still the whole body where it is persisted', async () => {
    const f = await findingsFor(
      MASS,
      model(
        [
          `app.post('/a', (req, res) => { User.create(Object.assign({}, req.body)); });`,
          `app.post('/b', (req, res) => { const data = _.merge({}, req.body); User.create(data); });`,
          `app.post('/c', (req, res) => { User.create({ ...req.body }); });`,
        ].join('\n'),
      ),
      { dependencies: deps },
    );
    expect(lines(f)).toEqual([6, 7, 8]);
  });

  it('copying the body into a fresh object is not itself mass assignment', async () => {
    const f = await findingsFor(
      MASS,
      model(
        [
          `app.post('/a', (req, res) => { res.json(_.merge({}, req.body)); });`,
          `app.post('/b', (req, res) => { res.json(Object.assign({}, req.body)); });`,
          `app.post('/c', (req, res) => { const out = _.defaults({}, req.body, { page: 1 }); res.json(out); });`,
        ].join('\n'),
      ),
      { dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });

  it('merging the body into an existing entity is reported', async () => {
    const f = await findingsFor(
      MASS,
      model(
        `app.put('/u/:id', async (req, res) => { const u = await User.findById(req.params.id); _.merge(u, req.body); await u.save(); });`,
      ),
      { dependencies: deps },
    );
    expect(f).toHaveLength(1);
  });
});
