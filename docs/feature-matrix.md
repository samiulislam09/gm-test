# Feature matrix

Status legend: **Implemented** (built and covered by tests) · **Partial**
(works with stated limits) · **Planned** (designed for, not built) ·
**Unsupported** (out of scope for now).

## Platform

| Capability                                                     | Status      | Notes                                                                                                                   |
| -------------------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------- |
| `gm test` / `init` / `rules` / `config` / `report` / `version` | Implemented | `tests/reporting-cli.test.ts`                                                                                           |
| Local install (`npx gm test`, `npm run security`)              | Implemented | `tests/install/` against the packed tarball                                                                             |
| Global install + delegation to project-local version           | Implemented | `--no-local` / `GMTEST_NO_LOCAL=1` to opt out                                                                           |
| macOS                                                          | Implemented | Full suite and install tests run locally                                                                                |
| Linux, Windows                                                 | Implemented | CI matrix (`.github/workflows/ci.yml`): ubuntu/macos/windows × Node 22/24, unit and installation tests — observed green |
| Configuration (`gmtest.config.json`)                           | Implemented | Strict zod validation, unknown keys rejected                                                                            |
| `gmtest.config.js/.ts`                                         | Implemented | Requires `--allow-config-exec` (executes project code)                                                                  |
| Incremental scanning (content-hash cache)                      | Implemented | Per-file for secrets/config; whole-program key for JS/TS                                                                |
| `--changed` (git)                                              | Implemented | Hardened git invocation                                                                                                 |
| Controlled parallelism                                         | Partial     | Bounded async concurrency for file analyzers; JS/TS analysis is single-threaded                                         |
| Worker Threads                                                 | Planned     | Requires sharding the whole-program analysis                                                                            |
| SQLite cache                                                   | Unsupported | A JSON cache was sufficient; revisit for very large monorepos                                                           |
| Per-file time budget                                           | Implemented | Taint analysis is cooperative-timeout per file → `timed-out` status                                                     |
| Cancellation (Ctrl+C)                                          | Implemented | Exit code 130                                                                                                           |
| Monorepo root detection                                        | Implemented | npm/yarn workspaces, pnpm-workspace.yaml                                                                                |
| Tree-sitter / non-JS languages                                 | Planned     | Other languages are reported as **unsupported** (secrets only)                                                          |

## Analysis

| Capability                                                                                                                  | Status      | Notes                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| AST analysis (TypeScript Compiler API)                                                                                      | Implemented | JS, JSX, TS, TSX, MJS, CJS                                                                                                                                                                                |
| Intra-procedural taint                                                                                                      | Implemented | Strong/weak updates, branches, loops, closures, callbacks                                                                                                                                                 |
| Inter-procedural / cross-module taint                                                                                       | Implemented | Function summaries resolved through the type checker, incl. class methods and injected services                                                                                                           |
| Sink-specific sanitizers, allowlist guards, schema validation                                                               | Implemented | Validation lowers confidence instead of hiding injection findings                                                                                                                                         |
| Unknown third-party functions                                                                                               | Partial     | Do not propagate taint (precision over recall)                                                                                                                                                            |
| Framework sources: Express, Koa, Fastify, Hono, Next.js (route handlers, pages, server actions), NestJS, browser, WebSocket | Implemented |                                                                                                                                                                                                           |
| Vue, Angular, Svelte, Astro                                                                                                 | Unsupported | `.vue`/`.svelte`/`.astro` files reported as unsupported                                                                                                                                                   |
| Stored XSS (database as a source)                                                                                           | Unsupported | No modeling of persisted data as tainted                                                                                                                                                                  |
| LDAP injection                                                                                                              | Unsupported |                                                                                                                                                                                                           |
| Missing input validation (generic)                                                                                          | Partial     | Covered indirectly by mass assignment and NoSQL rules                                                                                                                                                     |
| Missing authentication / IDOR / privilege escalation                                                                        | Partial     | Heuristic, low confidence; Express route registration and handler inspection                                                                                                                              |
| Insecure password reset flows                                                                                               | Partial     | Via weak randomness and auth-route rate limiting                                                                                                                                                          |
| Unsafe proxy configuration                                                                                                  | Unsupported |                                                                                                                                                                                                           |
| Secrets                                                                                                                     | Implemented | 16 provider patterns, entropy-filtered generic assignments, redaction everywhere                                                                                                                          |
| Dockerfile, docker-compose, GitHub Actions, `.env`                                                                          | Implemented |                                                                                                                                                                                                           |
| Kubernetes manifests, Terraform, other CI systems                                                                           | Unsupported | Terraform reported as unsupported (secrets only)                                                                                                                                                          |
| Lockfiles: npm (v1–v3), pnpm, yarn v1/berry                                                                                 | Implemented | Integrity/drift/source checks are npm-lockfile specific                                                                                                                                                   |
| Known vulnerabilities (OSV)                                                                                                 | Implemented | Opt-in `--online`; only names+versions are sent. Paginated results followed, transient failures retried with backoff, per-advisory failures reported (never treated as "not vulnerable"), local TTL cache |
| Deprecated packages                                                                                                         | Unsupported | Needs registry metadata                                                                                                                                                                                   |
| External tools (npm audit, Semgrep, Gitleaks, Trivy)                                                                        | Planned     | Adapter interface exists (`origin: external:*`); only OSV implemented                                                                                                                                     |

## Reporting

| Capability                     | Status      | Notes                                                                    |
| ------------------------------ | ----------- | ------------------------------------------------------------------------ |
| Terminal                       | Implemented | Colors honor `NO_COLOR`/`FORCE_COLOR`, control characters neutralized    |
| JSON (versioned schema)        | Implemented | `schemaVersion: 1.1.0`; `summary.analysisComplete` / `incompleteReasons` |
| SARIF 2.1.0                    | Implemented | Code flows, partial fingerprints, `security-severity`                    |
| HTML                           | Implemented | Self-contained, searchable, CSP with pinned script hash                  |
| Deduplication & correlation    | Implemented | Same-source sinks merged with related locations                          |
| Inline and config suppressions | Implemented | Suppressed findings remain in reports                                    |
| Coverage report                | Implemented | Per-file, per-analyzer, per-rule, documented formula                     |

## Runtime (`@sawon19/gmtest/runtime`)

| Capability                                                                                                      | Status                                                    |
| --------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| Security headers, rate limiting (in-memory), request size limit, secure cookie defaults, security event logging | Implemented (opt-in, Express/Connect/node:http)           |
| NestJS / Fastify native integrations                                                                            | Planned (Express-style middleware works through adapters) |
