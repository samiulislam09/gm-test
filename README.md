# taintscan

**Zero-AI, local-first application security testing for JavaScript and TypeScript.**

```bash
npm install -D taintscan
npx taintscan test
```

taintscan finds vulnerabilities in your code, configuration and dependencies with
deterministic static analysis — taint tracking through the TypeScript compiler,
framework-aware entry points, secret detection, infrastructure checks and
lockfile analysis. No AI model, no API key, no account, and your source code
never leaves your machine.

```text
taintscan Security Test  v1.1.0 · shop-api · full scan · 0.4s

1. [CRITICAL] SQL injection (js/sql-injection, confidence: high)
   src/service.js:8:10
   Untrusted data from `req.params` reaches db.query() across function boundaries.
   │ return db.query(buildQuery(id));
   Trace:
     → src/app.js:43 untrusted input: req.params
     → src/app.js:43 passed to lookupUser() as argument 1
     ⋮
     → src/service.js:8 returned from buildQuery()
     → src/service.js:8 reaches db.query()
   Fix: Use parameterized queries or prepared statements … CWE-89

Coverage
  Files discovered:         42
  Files analyzed:           40
  Partially analyzed:        1
  Unsupported:               1
  Excluded:                  0
  Rules executed:           71
  Rules skipped:            16

Coverage: 96.4% = (analyzed + 0.5 × partially analyzed) ÷ (discovered − excluded) × 100
✖ Failed: 3 finding(s) at or above "high" severity
```

## What it checks

| Area           | Examples                                                                                                                                                                                                                                                                                 |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Injection      | SQL, NoSQL (operator injection, `$where`), prototype pollution (incl. recursive merge and path-setter helpers), LDAP, OS command, code (`eval`, `Function`, `vm`), unsafe deserialization (node-serialize, js-yaml 3.x), template injection, RegExp injection, ReDoS, log injection      |
| XSS            | reflected (`res.send`), stored (database values in HTML responses), Vue/Svelte/Astro raw HTML, DOM (`innerHTML`, `document.write`, jQuery), React `dangerouslySetInnerHTML`, `javascript:` URLs in JSX                                                                                   |
| Network        | SSRF, open redirects, disabled TLS verification, obsolete TLS, cleartext HTTP                                                                                                                                                                                                            |
| Auth & API     | weak password hashing, plaintext password comparison, JWT `none`/decode-without-verify, insecure cookies/sessions, CORS, mass assignment, potential IDOR, sensitive routes without auth, auth routes without rate limiting, missing security headers, error disclosure, oversized bodies |
| Files          | path traversal, unrestricted uploads, predictable temp files, Zip Slip                                                                                                                                                                                                                   |
| Crypto         | MD5/SHA-1, DES/RC4/ECB, `Math.random()` for secrets, hardcoded keys, constant IVs, timing-unsafe comparison of signatures                                                                                                                                                                |
| Secrets        | 16 provider patterns + entropy-filtered generic credentials, always redacted                                                                                                                                                                                                             |
| Infrastructure | Dockerfile, docker-compose, GitHub Actions (script injection, pwn requests, pinning), committed `.env`                                                                                                                                                                                   |
| Dependencies   | lockfile integrity, drift, git/http sources, install scripts; known CVEs via OSV with `--online`                                                                                                                                                                                         |

See the full [rule catalog](docs/rules.md) (101 rules) and the honest
[feature matrix](docs/feature-matrix.md) of what is implemented, partial and unsupported.

## How it works

- **Taint analysis, not grep.** Untrusted sources (Express/Koa/Fastify/Hono
  requests, Next.js route handlers, pages and server actions, NestJS
  decorators, browser URL state, postMessage, WebSockets, CLI args) are tracked
  through assignments, destructuring, string building, closures, callbacks and
  **across functions and modules** via the TypeScript checker. Sanitizers are
  sink-specific, and allowlist guards (`if (!ALLOWED.has(x)) return`) are understood.
- **Evidence for every finding**: rule, CWE/OWASP, location, code excerpt,
  source-to-sink trace (never fabricated), remediation and references.
- **Coverage you can audit**: every discovered file gets a status (analyzed,
  partially analyzed, excluded, unsupported, parse failed, analysis failed,
  timed out) with a reason, and every skipped rule says why.
- **Safe on untrusted repositories**: never executes project code or scripts,
  never follows symlinks out of the project, hardens git, sanitizes terminal
  output and escapes HTML reports.

## Install

```bash
npm install -D taintscan     # per project (recommended — version pinned in package.json)
npx taintscan test

npm install -g taintscan     # global
taintscan test
```

A global `taintscan` automatically runs the project's local taintscan when one is
installed, so every developer and CI job uses the version pinned in
`package.json`. See [installation](docs/installation.md) for resolution
rules.

Upgrading from `@sawon19/gmtest`? The `gm` command and `gmtest.config.json` still
work; see [migrating](docs/installation.md#migrating-from-sawon19gmtest).

Requires Node.js ≥ 22.12 on Linux, macOS or Windows.

## Usage

```bash
taintscan test                        # scan the current project
taintscan test --changed              # only files changed vs HEAD (plus untracked)
taintscan test --strict               # fail on any finding or incomplete analysis
taintscan test --format sarif -o reports/   # GitHub Code Scanning
taintscan test --format html -o reports/    # searchable HTML report
taintscan test --online               # also query OSV for known vulnerable dependencies (cached locally)
taintscan test --json                 # shorthand for --format json (also --sarif, --html)
taintscan init --script               # create taintscan.config.json and "npm run security"
taintscan rules js/sql-injection      # explain a rule
taintscan rules --test                # run the examples of your custom rules
taintscan report --format json        # re-render the last scan
```

A scan that could not analyze everything in scope ends with **⚠ Passed with
incomplete analysis** and lists what was missed; zero findings never looks like
a complete clean scan. Use `--strict` to fail CI in that case.

Exit codes: `0` passed · `1` findings at/above `failOn` (default `high`, counting
medium/high confidence; `--strict` counts all) or
`--strict` failures · `2` usage/config error · `3` internal error · `130` cancelled.

Full reference: [CLI](docs/cli.md) · [configuration](docs/configuration.md) ·
[reports](docs/reporting.md) · [coverage](docs/coverage.md) ·
[architecture](docs/architecture.md) · [limitations](docs/limitations.md) ·
[troubleshooting](docs/troubleshooting.md) · [custom rules](docs/custom-rules.md) · [benchmarks](docs/benchmarks.md) · [accuracy](docs/accuracy.md) · [engineering audit & roadmap](docs/audit-2026-12.md).

## Custom rules

Add project-specific rules to `taintscan.config.json` — data-flow rules
("untrusted input must not reach `billing.rawQuery()`") and call rules ("`sign()`
without an `algorithm` option"). They are declarative, never executed as code,
and testable with `taintscan rules --test`. See [custom rules](docs/custom-rules.md).

## Runtime protection (optional)

Static analysis and runtime protection are different things. `taintscan/runtime`
offers small, dependency-free, opt-in middleware — security headers, rate
limiting, request size limits, secure cookie defaults and security event
logging — that only takes effect where you mount it:

```js
import { securityHeaders, rateLimit } from 'taintscan/runtime';
app.use(securityHeaders());
app.post('/login', rateLimit({ windowMs: 60_000, max: 5 }), login);
```

## What taintscan is not

No scanner finds every vulnerability. taintscan reports what its analyzers can
detect and tells you exactly what it did not analyze. A passing run is not a
security guarantee — combine it with code review, dependency monitoring,
dynamic testing and threat modeling. See [limitations](docs/limitations.md).

## License

MIT
