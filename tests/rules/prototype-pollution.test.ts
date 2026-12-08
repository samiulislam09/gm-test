import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

const rule = 'js/prototype-pollution';
const app = (body: string, imports = '') =>
  `import express from 'express';\n${imports}\nconst app = express();\napp.use(express.json());\n${body}`;
const scan = (code: string, extraFiles?: Record<string, string>) =>
  findingsFor(rule, app(code), { dependencies: EXPRESS, ...(extraFiles ? { extraFiles } : {}) });

describe('js/prototype-pollution', () => {
  it('detects nested computed assignment with attacker-chosen keys', async () => {
    const f = await scan(
      `const store = {};\napp.post('/s', (req, res) => { store[req.body.section][req.body.key] = req.body.value; res.end(); });`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.location.line).toBe(6);
    expect(f[0]!.confidence).toBe('high');
    expect(f[0]!.cwe).toContain('CWE-1321');
  });

  it('detects the two-step form through a variable', async () => {
    const f = await scan(
      `const settings = {};\napp.post('/s', (req, res) => {\n  const { section, key, value } = req.body;\n  const target = settings[section];\n  target[key] = value;\n  res.end();\n});`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.location.line).toBe(9);
  });

  it('detects a fixed property written through an attacker-chosen object', async () => {
    const f = await scan(
      `const flags = {};\napp.post('/f', (req, res) => { flags[req.query.group].enabled = req.body.on; res.end(); });`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('medium');
  });

  it('detects a recursive merge helper fed with the request body, across modules', async () => {
    const f = await scan(
      `import { merge } from './util.js';\nconst config = {};\napp.post('/c', (req, res) => { merge(config, req.body); res.end(); });`,
      {
        'src/util.js': `export function merge(target, source) {\n  for (const key in source) {\n    if (typeof source[key] === 'object' && source[key] !== null) {\n      if (!target[key]) target[key] = {};\n      merge(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n  return target;\n}`,
      },
    );
    expect(f.length).toBeGreaterThanOrEqual(1);
    expect(f.every((x) => x.location.file === 'src/util.js')).toBe(true);
    expect(f[0]!.trace?.some((s) => s.file === 'src/index.ts')).toBe(true);
  });

  it('detects a recursive merge written with Object.keys().forEach', async () => {
    const f = await scan(
      `function deepAssign(t, s) {\n  Object.keys(s).forEach((k) => {\n    if (s[k] && typeof s[k] === 'object') { t[k] = t[k] || {}; deepAssign(t[k], s[k]); }\n    else t[k] = s[k];\n  });\n}\napp.post('/c', (req, res) => { deepAssign({}, req.body); res.end(); });`,
    );
    expect(f.length).toBeGreaterThanOrEqual(1);
  });

  it('detects dotted-path setters fed with a request path', async () => {
    const f = await scan(
      `function setPath(obj, p, v) {\n  const parts = p.split('.');\n  let cur = obj;\n  for (let i = 0; i < parts.length - 1; i++) cur = cur[parts[i]] = cur[parts[i]] || {};\n  cur[parts[parts.length - 1]] = v;\n}\nconst cfg = {};\napp.post('/s', (req, res) => { setPath(cfg, req.body.path, req.body.value); res.end(); });`,
    );
    expect(f.length).toBeGreaterThanOrEqual(1);
    expect(f[0]!.confidence).toBe('high');
  });

  it('accepts __proto__/constructor guards', async () => {
    const f = await scan(
      [
        `const store = {};`,
        `app.post('/a', (req, res) => { const { s, k } = req.body; if (s === '__proto__' || s === 'constructor' || s === 'prototype') return res.sendStatus(400); store[s][k] = 1; res.end(); });`,
        `const BLOCKED = ['__proto__', 'constructor', 'prototype'];`,
        `app.post('/b', (req, res) => { const { s, k } = req.body; if (BLOCKED.includes(s)) return res.sendStatus(400); store[s][k] = 1; res.end(); });`,
        `function merge(t, src) { for (const key in src) { if (key === '__proto__' || key === 'constructor') continue; if (typeof src[key] === 'object') merge(t[key], src[key]); else t[key] = src[key]; } }`,
        `app.post('/c', (req, res) => { merge({}, req.body); res.end(); });`,
      ].join('\n'),
    );
    expect(f).toHaveLength(0);
  });

  it('accepts allowlists and non-string keys', async () => {
    const f = await scan(
      [
        `const SECTIONS = new Set(['ui', 'mail']);\nconst store = { ui: {}, mail: {} };`,
        `app.post('/a', (req, res) => { const s = req.body.s; if (!SECTIONS.has(s)) return res.sendStatus(400); store[s][req.body.k] = req.body.v; res.end(); });`,
        `const rows = [[0]];`,
        `app.post('/b', (req, res) => { const i = Number(req.body.i); rows[i][0] = req.body.v; res.end(); });`,
      ].join('\n'),
    );
    expect(f).toHaveLength(0);
  });

  it('does not flag single-level writes or non-recursive copies', async () => {
    const f = await scan(
      [
        `const counts = {};`,
        // obj[key] = v on a plain object cannot reach Object.prototype
        `app.post('/a', (req, res) => { counts[req.body.k] = req.body.v; res.end(); });`,
        `function copy(t, s) { for (const k in s) t[k] = s[k]; return t; }`,
        `app.post('/b', (req, res) => { copy({}, req.body); res.end(); });`,
        // writes keyed by trusted data
        `const cache = {};\nexport function remember(user, key, v) { cache[user.id][key] = v; }`,
      ].join('\n'),
    );
    expect(f).toHaveLength(0);
  });

  it('reading with an attacker-chosen key does not create other findings', async () => {
    const f = await findingsFor(
      'js/command-injection',
      app(
        `import { exec } from 'child_process';\nconst CMDS = { list: 'ls', who: 'whoami' };\napp.get('/x', (req, res) => { const c = CMDS[req.query.c]; if (!c) return res.end(); exec(c); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
});
