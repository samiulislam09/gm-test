import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

const app = (body: string, imports = '') =>
  `import express from 'express';\n${imports}\nconst app = express();\n${body}`;

describe('js/reflected-xss', () => {
  const rule = 'js/reflected-xss';
  it('detects HTML built from input sent with res.send', async () => {
    expect(
      await findingsFor(rule, app(`app.get('/h', (req, res) => res.send('<p>' + req.query.q + '</p>'));`), {
        dependencies: EXPRESS,
      }),
    ).toHaveLength(1);
  });
  it('ignores res.json and object payloads', async () => {
    expect(
      await findingsFor(
        rule,
        app(`app.get('/h', (req, res) => { res.json({ q: req.query.q }); res.send({ q: req.query.q }); });`),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('accepts HTML escaping', async () => {
    expect(
      await findingsFor(
        rule,
        app(
          `app.get('/h', (req, res) => res.send('<p>' + escapeHtml(req.query.q) + '</p>'));`,
          `import escapeHtml from 'escape-html';`,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('a sanitizer for another sink kind does not hide XSS', async () => {
    expect(
      await findingsFor(
        rule,
        app(
          `app.get('/h', (req, res) => res.send('<p>' + path.basename(req.query.q) + '</p>'));`,
          `import path from 'path';`,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(1);
  });
});

describe('js/dom-xss', () => {
  const rule = 'js/dom-xss';
  it('detects location.hash written to innerHTML', async () => {
    const f = await findingsFor(
      rule,
      `const el = document.getElementById('out')!;\nel.innerHTML = decodeURIComponent(location.hash.slice(1));`,
      { file: 'src/client.ts' },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.trace?.[0]?.description).toContain('location.hash');
  });
  it('detects URLSearchParams values in document.write and insertAdjacentHTML', async () => {
    const f = await findingsFor(
      rule,
      `const p = new URLSearchParams(window.location.search);\nconst name = p.get('name');\ndocument.write('<b>' + name + '</b>');\ndocument.body.insertAdjacentHTML('beforeend', name);`,
      { file: 'src/client.ts' },
    );
    // One source feeding two sinks is correlated into one finding with a related location.
    expect(f).toHaveLength(1);
    expect(f[0]!.location.line).toBe(3);
    expect(f[0]!.relatedLocations?.map((l) => l.line)).toEqual([4]);
  });
  it('ignores textContent and DOMPurify-sanitized HTML', async () => {
    const f = await findingsFor(
      rule,
      `import DOMPurify from 'dompurify';\nconst v = location.hash;\ndocument.body.textContent = v;\ndocument.body.innerHTML = DOMPurify.sanitize(v);`,
      { file: 'src/client.ts' },
    );
    expect(f).toHaveLength(0);
  });
  it('a local variable named location is not the browser global', async () => {
    const f = await findingsFor(
      rule,
      `function render(location: { hash: string }) { document.body.innerHTML = location.hash; }\nrender({ hash: 'x' });`,
      { file: 'src/client.ts' },
    );
    expect(f).toHaveLength(0);
  });
  it('detects postMessage data written to the DOM', async () => {
    const f = await findingsFor(
      rule,
      `window.addEventListener('message', (e) => { if (e.origin !== 'https://a.example') return; document.body.innerHTML = e.data.html; });`,
      { file: 'src/client.ts' },
    );
    expect(f).toHaveLength(1);
  });
});

describe('js/react-dangerous-html', () => {
  const rule = 'js/react-dangerous-html';
  const deps = { react: '^18.3.1', next: '^15.0.0' };
  it('detects searchParams rendered as HTML in a Next.js page', async () => {
    const f = await findingsFor(
      rule,
      `export default async function Page({ searchParams }: { searchParams: Promise<{ q: string }> }) {\n  const { q } = await searchParams;\n  return <div dangerouslySetInnerHTML={{ __html: q }} />;\n}`,
      { file: 'app/search/page.tsx', dependencies: deps },
    );
    expect(f).toHaveLength(1);
  });
  it('ignores sanitized HTML', async () => {
    const f = await findingsFor(
      rule,
      `import DOMPurify from 'isomorphic-dompurify';\nexport default async function Page({ searchParams }: any) {\n  const { q } = await searchParams;\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(q) }} />;\n}`,
      { file: 'app/search/page.tsx', dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });
  it('does not report constant HTML', async () => {
    const f = await findingsFor(
      rule,
      `export default function Page() { return <div dangerouslySetInnerHTML={{ __html: '<b>hi</b>' }} />; }`,
      { file: 'app/page.tsx', dependencies: deps },
    );
    expect(f).toHaveLength(0);
  });
});

describe('js/ssrf', () => {
  const rule = 'js/ssrf';
  it('detects fetch and axios with user-controlled URLs', async () => {
    const f = await findingsFor(
      rule,
      app(
        `app.get('/p', async (req, res) => { await fetch(req.query.url); await axios.get(req.query.url2); await axios({ url: req.body.target, method: 'get' }); });`,
        `import axios from 'axios';`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(3);
  });
  it('only considers URL fields of request config objects', async () => {
    const f = await findingsFor(
      rule,
      app(
        `app.post('/p', async (req, res) => { await axios({ url: 'https://api.example.com/x', data: req.body }); });`,
        `import axios from 'axios';`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('accepts allowlist guards', async () => {
    const f = await findingsFor(
      rule,
      app(
        `const ALLOWED = new Set(['https://a.example']);\napp.get('/p', async (req, res) => { const u = req.query.url; if (!ALLOWED.has(u)) return res.status(400).end(); await fetch(u); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('accepts URLs whose scheme and host are fixed by a constant prefix', async () => {
    const f = await findingsFor(
      rule,
      app(
        [
          `const API = 'https://api.example.com/v1/';`,
          `app.get('/a', async (req, res) => { await fetch(\`https://api.example.com/users/\${encodeURIComponent(req.query.id)}\`); });`,
          `app.get('/b', async (req, res) => { await axios.get('https://api.example.com/u/' + req.query.id); });`,
          `app.get('/c', async (req, res) => { await fetch(API + req.query.id); });`,
          `app.get('/d', async (req, res) => { const u = \`https://api.example.com/s?q=\${req.query.q}\`; await fetch(u + '&x=1'); });`,
        ].join('\n'),
        `import axios from 'axios';`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('still flags prefixes that leave the host open', async () => {
    const f = await findingsFor(
      rule,
      app(
        [
          // host chosen by the user
          `app.get('/a', async (req, res) => { await fetch('https://' + req.query.host + '/x'); });`,
          // no path delimiter: "api.example.com" + ".evil.net" changes the host
          `app.get('/b', async (req, res) => { await fetch('https://api.example.com' + req.query.p); });`,
          // a fixed-origin string appended to user input does not fix the origin
          `app.get('/c', async (req, res) => { const p = 'https://api.example.com/x'; await fetch(req.query.base + p); });`,
          // userinfo trick: "https://api.example.com@" + "evil.net/" — no delimiter after the host
          `app.get('/d', async (req, res) => { await fetch(\`https://api.example.com@\${req.query.h}\`); });`,
        ].join('\n'),
      ),
      { dependencies: EXPRESS },
    );
    expect(f.map((x) => x.location.line).sort()).toEqual([4, 5, 6, 7]);
  });
});

describe('js/open-redirect', () => {
  const rule = 'js/open-redirect';
  it('accepts same-site paths with a fixed first segment, not a bare leading slash', async () => {
    const f = await findingsFor(
      rule,
      app(
        [
          `app.get('/a', (req, res) => res.redirect('/pet/' + req.params.id));`,
          `app.get('/b', (req, res) => res.redirect(\`/users/\${req.query.id}/edit\`));`,
          `app.get('/c', (req, res) => res.redirect('/' + req.query.p));`,
          `app.get('/d', (req, res) => res.redirect('//' + req.query.host + '/x'));`,
        ].join('\n'),
      ),
      { dependencies: EXPRESS },
    );
    expect(f.map((x) => x.location.line).sort()).toEqual([6, 7]);
  });
  it('accepts redirects to a fixed absolute origin', async () => {
    expect(
      await findingsFor(
        rule,
        app(`app.get('/r', (req, res) => res.redirect('https://shop.example.com/orders/' + req.query.id));`),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('detects res.redirect with query input', async () => {
    expect(
      await findingsFor(rule, app(`app.get('/r', (req, res) => res.redirect(302, req.query.next));`), {
        dependencies: EXPRESS,
      }),
    ).toHaveLength(1);
  });
  it('accepts a relative-path guard', async () => {
    expect(
      await findingsFor(
        rule,
        app(
          `app.get('/r', (req, res) => { const n = req.query.next; if (!n.startsWith('/') || n.startsWith('//')) return res.redirect('/'); res.redirect(n); });`,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('detects DOM redirects from the URL', async () => {
    expect(
      await findingsFor(
        rule,
        `const next = new URLSearchParams(location.search).get('next');\nwindow.location.href = next;`,
        { file: 'src/client.ts' },
      ),
    ).toHaveLength(1);
  });
});

describe('js/path-traversal', () => {
  const rule = 'js/path-traversal';
  const imports = `import fs from 'fs';\nimport path from 'path';`;
  it('detects path.join with request input', async () => {
    expect(
      await findingsFor(
        rule,
        app(
          `app.get('/f', (req, res) => fs.createReadStream(path.join('/srv/files', req.params.name)).pipe(res));`,
          imports,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(1);
  });
  it('detects res.sendFile without root', async () => {
    expect(
      await findingsFor(rule, app(`app.get('/f', (req, res) => res.sendFile(req.query.file));`), {
        dependencies: EXPRESS,
      }),
    ).toHaveLength(1);
  });
  it('accepts res.sendFile with a root option', async () => {
    expect(
      await findingsFor(
        rule,
        app(`app.get('/f', (req, res) => res.sendFile(req.query.file, { root: '/srv/public' }));`),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('accepts path.basename and resolved-prefix guards', async () => {
    const f = await findingsFor(
      rule,
      app(
        `const BASE = '/srv/files';\napp.get('/a', (req, res) => fs.readFile(path.join(BASE, path.basename(req.query.f)), () => {}));\napp.get('/b', (req, res) => { const p = path.resolve(BASE, req.query.f); if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403); fs.readFile(p, () => {}); });`,
        imports,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('detects fs/promises usage in Next.js route handlers', async () => {
    const f = await findingsFor(
      rule,
      `import { readFile } from 'fs/promises';\nexport async function GET(request: Request) {\n  const name = new URL(request.url).searchParams.get('f');\n  return new Response(await readFile('/data/' + name));\n}`,
      { file: 'app/api/file/route.ts', dependencies: { next: '^15.0.0' } },
    );
    expect(f).toHaveLength(1);
  });
});

describe('js/angular-bypass-security-trust', () => {
  const rule = 'js/angular-bypass-security-trust';
  it('flags bypassSecurityTrust* with non-literal values, in any project layout', async () => {
    const f = await findingsFor(
      rule,
      [
        `import { DomSanitizer } from '@angular/platform-browser';`,
        `export class SearchResult {`,
        `  constructor(private sanitizer: DomSanitizer) {}`,
        `  show(q: string, rows: Array<{ description: string }>) {`,
        `    const html = this.sanitizer.bypassSecurityTrustHtml(q);`,
        `    for (const r of rows) (r as any).safe = this.sanitizer.bypassSecurityTrustHtml(r.description);`,
        `    const url = this.sanitizer.bypassSecurityTrustResourceUrl('https://www.youtube.com/embed/x');`,
        `    return [html, url];`,
        `  }`,
        `}`,
      ].join('\n'),
      { file: 'frontend/src/app/search.component.ts' },
    );
    expect(f.map((x) => x.location.line)).toEqual([5, 6]);
    expect(f[0]).toMatchObject({ severity: 'medium', confidence: 'medium' });
  });
});
