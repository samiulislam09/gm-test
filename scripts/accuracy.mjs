// Accuracy benchmark: precision and recall of taintscan (and optionally Semgrep) on
// the labelled corpus in fixtures/accuracy, plus recall on juice-shop's own
// vulnerability annotations.
//
// Usage:
//   node scripts/accuracy.mjs [--semgrep] [--semgrep-config p/javascript,p/typescript]
//                             [--juice-shop <checkout>] [--json <file>]
//
// Labels in corpus files:
//   // @vuln <category>   on a sink line: a finding of that category is expected on this line
//   // @vuln <category>#<group>  on several lines: one vulnerability that may be reported on any of them
//   // @safe <category>   anywhere in a file: no finding of that category is expected in this file
// Every case directory is scanned as its own project, so project-wide facts
// (e.g. request attributes set by middleware) cannot leak between cases.
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../dist/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const corpus = path.resolve(here, '..', 'fixtures', 'accuracy');
const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const option = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

/** taintscan rule → category */
const GM_CATEGORY = {
  'js/sql-injection': 'sqli',
  'js/command-injection': 'cmdi',
  'js/code-injection': 'code',
  'js/reflected-xss': 'xss',
  'js/dom-xss': 'xss',
  'js/react-dangerous-html': 'xss',
  'js/angular-bypass-security-trust': 'xss',
  'js/ssrf': 'ssrf',
  'js/open-redirect': 'redirect',
  'js/path-traversal': 'path',
  'js/nosql-injection': 'nosql',
  'js/prototype-pollution': 'proto',
  'js/ldap-injection': 'ldap',
  'js/unsafe-deserialization': 'deser',
  'js/template-injection': 'template',
  'js/mass-assignment': 'mass',
  'js/stored-xss': 'xss',
  'js/unescaped-template-html': 'xss',
  'js/redos': 'redos',
  'js/log-injection': 'log',
  'js/timing-unsafe-comparison': 'timing',
  'js/static-iv': 'iv',
};
/** CWE → category (for tools that report CWE IDs, e.g. Semgrep) */
const CWE_CATEGORY = {
  89: 'sqli',
  78: 'cmdi',
  94: 'code',
  95: 'code',
  79: 'xss',
  80: 'xss',
  918: 'ssrf',
  601: 'redirect',
  22: 'path',
  23: 'path',
  73: 'path',
  943: 'nosql',
  1321: 'proto',
  915: 'mass',
  90: 'ldap',
  502: 'deser',
  1336: 'template',
  1333: 'redos',
  117: 'log',
  208: 'timing',
  329: 'iv',
};
const CATEGORIES = [...new Set([...Object.values(GM_CATEGORY)])];

function walk(dir, base = dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p, base));
    else out.push(path.relative(base, p).split(path.sep).join('/'));
  }
  return out;
}

function labels(caseDir) {
  const expected = [];
  const safe = [];
  for (const rel of walk(caseDir)) {
    readFileSync(path.join(caseDir, rel), 'utf8')
      .split('\n')
      .forEach((line, i) => {
        for (const m of line.matchAll(/@vuln\s+([a-z]+)(?:#(\w+))?/g))
          expected.push({ file: rel, line: i + 1, category: m[1], group: m[2] });
        for (const m of line.matchAll(/@safe\s+([a-z]+)/g)) safe.push({ file: rel, category: m[1] });
      });
  }
  return { expected, safe };
}

async function taintscanFindings(dir) {
  const r = await scan({ cwd: dir, useCache: false });
  return r.findings
    .filter((f) => GM_CATEGORY[f.ruleId])
    .map((f) => ({
      file: f.location.file,
      line: f.location.line,
      category: GM_CATEGORY[f.ruleId],
      rule: f.ruleId,
    }));
}

function semgrepAvailable() {
  try {
    execFileSync('semgrep', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function semgrepFindings(dir, configs) {
  const cfg = configs.flatMap((c) => ['--config', c]);
  const out = execFileSync(
    'semgrep',
    ['scan', ...cfg, '--json', '--metrics=off', '--quiet', '--disable-version-check', dir],
    {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    },
  );
  const res = JSON.parse(out).results ?? [];
  const findings = [];
  for (const r of res) {
    const cwes = [r.extra?.metadata?.cwe ?? []].flat().join(' ');
    const cats = new Set(
      [...cwes.matchAll(/CWE-(\d+)/g)].map((m) => CWE_CATEGORY[Number(m[1])]).filter(Boolean),
    );
    for (const category of cats)
      findings.push({
        file: path.relative(dir, r.path).split(path.sep).join('/'),
        line: r.start.line,
        category,
        rule: r.check_id,
      });
  }
  return findings;
}

function score(cases, tool) {
  const per = Object.fromEntries(CATEGORIES.map((c) => [c, { tp: 0, fn: 0, fp: 0 }]));
  const misses = [];
  const falsePositives = [];
  for (const c of cases) {
    const found = c[tool];
    const key = (x) => `${x.file}:${x.line}:${x.category}`;
    const foundKeys = new Set(found.map(key));
    const expectedKeys = new Set(c.expected.map(key));
    // A grouped label is one vulnerability: detected when any of its lines is reported.
    const units = new Map();
    for (const e of c.expected) {
      const id = e.group ? `${e.file}#${e.category}#${e.group}` : key(e);
      units.set(id, [...(units.get(id) ?? []), e]);
    }
    for (const lines of units.values()) {
      const e = lines[0];
      if (!per[e.category]) continue;
      if (lines.some((l) => foundKeys.has(key(l)))) per[e.category].tp++;
      else {
        per[e.category].fn++;
        misses.push(`${c.name}/${e.file}:${lines.map((l) => l.line).join('|')} (${e.category})`);
      }
    }
    for (const k of new Set(found.map(key))) {
      if (expectedKeys.has(k)) continue;
      const cat = k.split(':').pop();
      if (!per[cat]) continue;
      per[cat].fp++;
      falsePositives.push(`${c.name}/${k}`);
    }
  }
  const total = Object.values(per).reduce((a, x) => ({ tp: a.tp + x.tp, fn: a.fn + x.fn, fp: a.fp + x.fp }), {
    tp: 0,
    fn: 0,
    fp: 0,
  });
  return { per, total, misses, falsePositives };
}

const pct = (n, d) => (d ? `${((100 * n) / d).toFixed(0)}%` : '—');

async function main() {
  const withSemgrep = flag('--semgrep');
  if (withSemgrep && !semgrepAvailable()) {
    console.error(
      'semgrep is not installed (pip install semgrep / brew install semgrep); run without --semgrep',
    );
    process.exit(2);
  }
  const semgrepConfigs = (option('--semgrep-config') ?? 'p/javascript,p/typescript,p/nodejsscan').split(',');
  const deps = readFileSync(path.join(corpus, 'package.json'), 'utf8');
  const cases = [];
  for (const name of readdirSync(path.join(corpus, 'cases')).sort()) {
    const src = path.join(corpus, 'cases', name);
    const dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), `taintscan-acc-${name}-`)));
    try {
      cpSync(src, dir, { recursive: true });
      writeFileSync(path.join(dir, 'package.json'), deps);
      const { expected, safe } = labels(src);
      const c = { name, expected, safe, taintscan: await taintscanFindings(dir) };
      if (withSemgrep) c.semgrep = semgrepFindings(dir, semgrepConfigs);
      cases.push(c);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const tools = ['taintscan', ...(withSemgrep ? ['semgrep'] : [])];
  const results = Object.fromEntries(tools.map((t) => [t, score(cases, t)]));
  const header = [
    'category',
    'labels',
    ...tools.flatMap((t) => [`${t} TP/FN/FP`, `${t} precision`, `${t} recall`]),
  ];
  const rows = [];
  for (const cat of [...CATEGORIES, 'TOTAL']) {
    const n = (t) => (cat === 'TOTAL' ? results[t].total : results[t].per[cat]);
    const labelCount = n('taintscan').tp + n('taintscan').fn;
    rows.push([
      cat,
      String(labelCount),
      ...tools.flatMap((t) => {
        const x = n(t);
        return [`${x.tp}/${x.fn}/${x.fp}`, pct(x.tp, x.tp + x.fp), pct(x.tp, x.tp + x.fn)];
      }),
    ]);
  }
  console.log(
    `Corpus: ${cases.length} cases, ${results.taintscan.total.tp + results.taintscan.total.fn} labelled vulnerabilities\n`,
  );
  console.log(`| ${header.join(' | ')} |\n|${header.map(() => '---').join('|')}|`);
  for (const r of rows) console.log(`| ${r.join(' | ')} |`);
  for (const t of tools) {
    console.log(`\n${t} misses:\n${results[t].misses.map((m) => `  - ${m}`).join('\n') || '  (none)'}`);
    console.log(
      `${t} false positives:\n${results[t].falsePositives.map((m) => `  - ${m}`).join('\n') || '  (none)'}`,
    );
  }

  const juice = option('--juice-shop');
  let juiceResult;
  if (juice) juiceResult = await juiceShop(path.resolve(juice), withSemgrep ? semgrepConfigs : undefined);
  const jsonOut = option('--json');
  if (jsonOut) writeFileSync(jsonOut, JSON.stringify({ cases, results, juiceShop: juiceResult }, null, 2));
}

/**
 * Recall on juice-shop's `vuln-code-snippet vuln-line` annotations that fall in
 * categories taintscan covers. Other annotated challenges (business logic, access
 * control, prompt injection, …) are out of scope for these rules and listed separately.
 */
const lineHas = (dir, f, code) =>
  (readFileSync(path.join(dir, f.file), 'utf8').split('\n')[f.line - 1] ?? '').includes(code);

async function juiceShop(dir, semgrepConfigs) {
  if (!existsSync(path.join(dir, 'routes', 'login.ts')))
    throw new Error(`${dir} is not a juice-shop checkout`);
  const CHALLENGE_CATEGORY = {
    loginAdminChallenge: 'sqli',
    unionSqlInjectionChallenge: 'sqli',
    noSqlReviewsChallenge: 'nosql',
    restfulXssChallenge: 'xss',
    localXssChallenge: 'xss',
    redirectChallenge: 'redirect',
  };
  // Data-flow tools report the sink. This challenge annotates the flawed allowlist check in
  // lib/insecurity.ts instead, so the redirect it fails to protect counts as well.
  const ALSO_AT = { redirectChallenge: { file: 'routes/redirect.ts', code: 'res.redirect(toUrl)' } };
  const expected = [];
  for (const rel of walk(dir)) {
    if (!/\.(ts|js)$/.test(rel) || /node_modules|data\/static\/codefixes|^test\//.test(rel)) continue;
    readFileSync(path.join(dir, rel), 'utf8')
      .split('\n')
      .forEach((line, i) => {
        const m = /vuln-code-snippet vuln-line ([\w ]+)/.exec(line);
        if (!m) return;
        for (const ch of m[1].trim().split(/\s+/)) {
          const category = CHALLENGE_CATEGORY[ch];
          if (!category) continue;
          // Several annotated lines of one statement are one vulnerability.
          const prev = expected.find(
            (e) => e.file === rel && e.challenge === ch && i + 1 - e.lines.at(-1) <= 3,
          );
          if (prev) prev.lines.push(i + 1);
          else expected.push({ file: rel, lines: [i + 1], category, challenge: ch });
        }
      });
  }
  const tools = { taintscan: await taintscanFindings(dir) };
  if (semgrepConfigs) tools.semgrep = semgrepFindings(dir, semgrepConfigs);
  console.log('\njuice-shop: recall on annotated vulnerable lines in covered categories');
  const out = {};
  for (const [tool, found] of Object.entries(tools)) {
    const hit = (e) =>
      found.some(
        (f) =>
          (ALSO_AT[e.challenge]?.file === f.file &&
            f.category === e.category &&
            lineHas(dir, f, ALSO_AT[e.challenge].code)) ||
          (f.file === e.file && f.category === e.category && e.lines.some((l) => Math.abs(f.line - l) <= 1)),
      );
    const detected = expected.filter(hit);
    out[tool] = { expected: expected.length, detected: detected.length };
    console.log(
      `  ${tool}: ${detected.length}/${expected.length} (${pct(detected.length, expected.length)})`,
    );
    for (const e of expected)
      console.log(`    ${hit(e) ? '✔' : '✖'} ${e.file}:${e.lines.join('|')} (${e.category}, ${e.challenge})`);
  }
  return { expected, ...out };
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
