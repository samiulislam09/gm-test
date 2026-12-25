# Architecture

```text
bin/taintscan.js                 launcher: Node version check, local/global resolution
src/
  cli/                    commander CLI; commands return exit codes (testable)
  core/                   types, scan pipeline, findings (fingerprint/dedupe/correlation), errors, pool
  config/                 zod schema + loader (JSON; JS/TS only with consent)
  discovery/              project root, frameworks, file walker, .gitignore, classification, hardened git
  coverage/               per-file/per-analyzer/per-rule accounting and the coverage formula
  cache/                  content-hash cache in .taintscan/ (refuses symlinked state dirs)
  analyzers/
    js/                   TS program builder, AST helpers, pattern rules, taint engine (specs + engine)
    templates/            raw HTML bindings in Vue, Svelte and Astro components
    secrets/              provider patterns, generic credentials, entropy, redaction
    config/               Dockerfile, docker-compose, GitHub Actions, .env
    dependencies/         lockfile parsers, offline checks, OSV adapter
  reporting/              terminal, JSON, SARIF, HTML, output sanitization
  runtime/                opt-in middleware (separate entry point: taintscan/runtime)
  docs/                   rule catalog generator
```

## Pipeline (`core/scanner.ts`)

1. Find the project root (workspace root in monorepos) and load/validate config.
2. Detect package manager, workspaces and frameworks from manifests.
3. Discover files (walk with pruning, `.gitignore`, include/exclude, size and
   symlink policy) and classify each file; register everything with coverage.
4. Run analyzers in sequence. Each receives only in-scope files and records
   per-file outcomes and per-rule execution. An analyzer crash is recorded as a
   failure and its rules as skipped; the scan continues.
5. Apply severity overrides, deduplicate and correlate, apply suppressions.
6. Save the cache and the last scan; render the report; compute the exit code.

## Analyzer contract

```ts
interface Analyzer {
  id: string;
  title: string;
  rules: readonly RuleMeta[];
  isEnabled(config): true | string; // string = reason for skipping
  run(ctx: AnalyzerContext): Promise<Finding[]>;
}
```

Adding a language or tool means adding an analyzer: findings are built from
`RuleMeta` via `createFinding`, so every finding carries CWE/OWASP, remediation
and references. External tools use `origin: 'external:<tool>'`.

## Taint engine (`analyzers/js/taint/`)

- `specs.ts` is data: sources, propagators, sanitizers (per sink kind),
  validators and sinks. Most new framework support is a table change.
- `engine.ts` walks statements in order with an environment of tainted
  symbols (TypeScript symbols, so shadowing and imports are exact). Branches
  and loops use weak updates; top-level assignments are strong updates.
- **Shapes** model request-like objects: `req` itself is not tainted, but
  `req.query`, `req.body`, `request.json()`… are — so `req.user` (set by
  auth middleware) is not treated as attacker input.
- **Summaries**: for a call to a project function, the engine analyzes the
  callee once per (parameter, shape), recording sink hits and return flow.
  Callee resolution uses the type checker, so imports, re-exports, class
  methods and injected services resolve across modules. Recursion is bounded.
- The program is built with a custom compiler host that only reads files under
  the project root, never `node_modules`, and loads no lib typings.

## Architectural decisions

| #     | Decision                                                                                            | Reason                                                                                                                                                       |
| ----- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| ADR-1 | Single npm package with internal modules instead of a multi-package monorepo                        | Guarantees global and local installs run one identical engine; avoids cross-package version skew. Module boundaries are directories with explicit interfaces |
| ADR-2 | TypeScript 5.x Compiler API pinned as a runtime dependency                                          | TypeScript 7 (native) does not expose the same in-process checker API                                                                                        |
| ADR-3 | Never execute project code: JS/TS configs need `--allow-config-exec`; no npm scripts; git hardened  | Scanning untrusted branches (fork PRs) must be safe                                                                                                          |
| ADR-4 | Unknown functions do not propagate taint, except string helpers recognized by name (low confidence) | Precision over recall; documented as a false-negative source                                                                                                 |
| ADR-5 | Schema validation lowers confidence instead of suppressing injection findings                       | Validated strings can still carry metacharacters                                                                                                             |
| ADR-6 | JSON file cache instead of SQLite                                                                   | No native dependency; sufficient for per-file entries                                                                                                        |
| ADR-7 | Single-threaded TS analysis                                                                         | Whole-program type checking does not shard trivially; I/O-bound analyzers use bounded concurrency. Worker threads are planned                                |
| ADR-8 | Network access only with `--online`, sending package names/versions only                            | Local-first privacy guarantee                                                                                                                                |
| ADR-9 | Native `.gitignore` matcher instead of `git check-ignore`                                           | Avoids repository-controlled git config (fsmonitor, filters)                                                                                                 |
