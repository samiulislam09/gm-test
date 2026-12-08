# gmtest

**Zero-AI, local-first application security testing for JavaScript and TypeScript.**

```bash
npm install -D @sawon19/gmtest
npx gm test
```

gmtest finds vulnerabilities in your code, configuration and dependencies with
deterministic static analysis — taint tracking through the TypeScript compiler,
framework-aware entry points, secret detection, infrastructure checks and
lockfile analysis. No AI model, no API key, no account, and your source code
never leaves your machine.

```text
gmtest Security Test  v1.1.0 · shop-api · full scan · 0.4s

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
| Injection      | SQL, NoSQL (operator injection, `$where`), prototype pollution (incl. recursive merge and path-setter helpers), LDAP, OS command, code (`eval`, `Function`, `vm`), unsafe deserialization (node-serialize, js-yaml 3.x), template injection, RegExp injection                            |
| XSS            | reflected (`res.send`), DOM (`innerHTML`, `document.write`, jQuery), React `dangerouslySetInnerHTML`, `javascript:` URLs in JSX                                                                                                                                                          |
| Network        | SSRF, open redirects, disabled TLS verification, obsolete TLS, cleartext HTTP                                                                                                                                                                                                            |
| Auth & API     | weak password hashing, plaintext password comparison, JWT `none`/decode-without-verify, insecure cookies/sessions, CORS, mass assignment, potential IDOR, sensitive routes without auth, auth routes without rate limiting, missing security headers, error disclosure, oversized bodies |
| Files          | path traversal, unrestricted uploads, predictable temp files, Zip Slip                                                                                                                                                                                                                   |
| Crypto         | MD5/SHA-1, DES/RC4/ECB, `Math.random()` for secrets, hardcoded keys                                                                                                                                                                                                                      |
| Secrets        | 16 provider patterns + entropy-filtered generic credentials, always redacted                                                                                                                                                                                                             |
| Infrastructure | Dockerfile, docker-compose, GitHub Actions (script injection, pwn requests, pinning), committed `.env`                                                                                                                                                                                   |
| Dependencies   | lockfile integrity, drift, git/http sources, install scripts; known CVEs via OSV with `--online`                                                                                                                                                                                         |

See the full [rule catalog](docs/rules.md) (94 rules) and the honest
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
npm install -D @sawon19/gmtest     # per project (recommended — version pinned in package.json)
npx gm test

npm install -g @sawon19/gmtest     # global
gm test
```

A global `gm` automatically runs the project's local gmtest when one is
installed, so every developer and CI job uses the version pinned in
`package.json`. See [installation](docs/installation.md) for resolution
rules — and a note on the `gm` alias defined by oh-my-zsh's git plugin
(use the `gmtest` executable or `unalias gm`).

Requires Node.js ≥ 22.12 on Linux, macOS or Windows.

## Usage

```bash
gm test                        # scan the current project
gm test --changed              # only files changed vs HEAD (plus untracked)
gm test --strict               # fail on any finding or incomplete analysis
gm test --format sarif -o reports/   # GitHub Code Scanning
gm test --format html -o reports/    # searchable HTML report
gm test --online               # also query OSV for known vulnerable dependencies (cached locally)
gm test --json                 # shorthand for --format json (also --sarif, --html)
gm init --script               # create gmtest.config.json and "npm run security"
gm rules js/sql-injection      # explain a rule
gm rules --test                # run the examples of your custom rules
gm report --format json        # re-render the last scan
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

Add project-specific rules to `gmtest.config.json` — data-flow rules
("untrusted input must not reach `billing.rawQuery()`") and call rules ("`sign()`
without an `algorithm` option"). They are declarative, never executed as code,
and testable with `gm rules --test`. See [custom rules](docs/custom-rules.md).

## Runtime protection (optional)

Static analysis and runtime protection are different things. `@sawon19/gmtest/runtime`
offers small, dependency-free, opt-in middleware — security headers, rate
limiting, request size limits, secure cookie defaults and security event
logging — that only takes effect where you mount it:

```js
import { securityHeaders, rateLimit } from '@sawon19/gmtest/runtime';
app.use(securityHeaders());
app.post('/login', rateLimit({ windowMs: 60_000, max: 5 }), login);
```

## What gmtest is not

No scanner finds every vulnerability. gmtest reports what its analyzers can
detect and tells you exactly what it did not analyze. A passing run is not a
security guarantee — combine it with code review, dependency monitoring,
dynamic testing and threat modeling. See [limitations](docs/limitations.md).

## License

MIT
