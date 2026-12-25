# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-26

### Changed

- **Renamed: `@sawon19/gmtest` is now `taintscan`**, with a `taintscan` command. The `gm` and
  `gmtest` commands, `gmtest.config.*` files, `gmtest-ignore` comments and `GMTEST_*` variables
  still work. See docs/installation.md for how to migrate.
- **Breaking:** runtime middleware is imported from `taintscan/runtime`; the cache directory is
  `.taintscan/`; default report files are `taintscan-report.*`; the tool name in JSON, SARIF
  and runtime security events is `taintscan`.
- Checks that do not protect no longer count as validation, so **expect new findings**:
  - `startsWith('https://example.com')` without a trailing `/`, `includes()` and unanchored patterns on URLs;
  - a path prefix check without `path.resolve`/`normalize`/`realpath`;
  - project validators such as `isAllowed()` that only search for a substring;
  - blocklists for SQL, shell, code and HTML sinks;
  - `if (x === '') return`, which used to mark `x` as validated for the rest of the function;
  - validating one request field, which used to clear the whole request object;
  - checking only a part of a value, such as `new URL(u).protocol` or `path.extname(f)`;
  - checks that do not always run: in one branch, behind a flag (`if (strict && !valid(x))`), or
    in a `try` whose `catch` carries on.

### Added

- Rules: `js/redos`, `js/stored-xss`, `js/timing-unsafe-comparison`, `js/static-iv`,
  `js/log-injection` (info) and `js/unescaped-template-html` (Vue, Svelte, Astro).
- The scripts of Vue, Svelte and Astro components are analyzed, including Vue Router, `$page` and
  `Astro` request data. The files now count as analyzed in the coverage report.
- Database values reaching `dangerouslySetInnerHTML` and quoted SQL values (low confidence).
- Unmodeled packages whose function name says that it reshapes a string (low confidence).
- Data flows: `sh -c` scripts, `fn.call`/`apply`/`bind`, `array.push` + `join`, `res.locals`,
  Koa `ctx.state` and event emitters.
- Sources: GraphQL resolver arguments and AWS Lambda HTTP events. Sinks: the `Location` header.
- `js/prototype-pollution` reports deep-merge and path-setter libraries pinned to vulnerable versions.

### Fixed

- False positives: helpers that throw (`assertAllowed(x)`), `router.push()` in Vue apps, host checks
  (`new URL(u).hostname !== …`, also through a `const` copy), `Object.create(null)` targets,
  `z.string().uuid()`/`z.enum()`, `list.indexOf(x) === -1`, `ok ? x : 'default'`,
  `replace(/[^a-z0-9]/g, '')`, and values stored by MongoDB `$set`.
- Express and other frameworks are detected from imports when package.json does not declare
  them; their rules were listed as skipped while still reporting findings.

## [1.1.0] - 2026-12-08

### Added

- `js/prototype-pollution` (CWE-1321): taint-based detection of writes through
  objects selected by untrusted property names, recursive merge helpers and
  dotted-path setters, including across modules; `__proto__`/`constructor` key
  checks and blocklists are recognized as sanitizers.
- Custom rules (`rules.custom` in gmtest.config.json): declarative data-flow rules
  that run on the taint engine (sink, argument/property focus, sanitizers) and
  call rules with argument and option conditions; `gm rules` lists them and
  `gm rules --test` runs their embedded vulnerable/safe examples. See docs/custom-rules.md.
- Library models: pg-format (specifier-aware), sqlstring/mysql `format()`, sprintf-js,
  format-util and lodash/underscore string/array helpers propagate taint precisely.
- `js/angular-bypass-security-trust`: Angular `DomSanitizer.bypassSecurityTrust*()` with a
  non-constant value (medium; pattern rule).
- NoSQL injection sinks for Mongo-compatible clients (MarsDB, NeDB, mongojs, monk) and
  the legacy `update()`/`remove()`/`count()`/`findAndModify()` collection API.
- Accuracy benchmark (`npm run accuracy`, docs/accuracy.md): labelled corpus in
  fixtures/accuracy and recall on OWASP Juice Shop's vulnerability annotations.
- `js/ldap-injection` (CWE-90): untrusted input in ldapjs/ldapts search filters and DNs.
- `js/unsafe-deserialization` (CWE-502): node-serialize/serialize-to-js/funcster, js-yaml 3.x
  `load()`/`loadAll()` without a safe schema, and `unsafeLoad()`.
- Next.js configuration rules: `next/production-browser-source-maps`, `next/image-svg-without-csp`,
  `next/image-wildcard-remote-host`, `next/server-actions-any-origin`. 94 rules in total.
- `Object.keys()` now propagates taint (keys of an attacker-supplied object are attacker-controlled).
- Taint now follows: promise `then()` callbacks and `Promise.resolve()`; callbacks
  invoked by project helpers (`withVal(input, (x) => exec(x))`), inline or named,
  across modules; request attributes set by middleware (`req.tenant = req.headers[…]`),
  across modules; class fields assigned in constructors, setters or methods
  (`this.v = input`); constructors called with `new`; `Object.assign(target, input)`.

- Completeness verdict: every report states whether the analysis was complete.
  Scans with unanalyzed in-scope files, analyzer crashes or failed stages (e.g. OSV)
  end with "⚠ Passed with incomplete analysis" instead of "✔ Passed". JSON
  (`summary.analysisComplete`, `summary.incompleteReasons`; schema `1.1.0`), SARIF
  (`runs[0].properties`) and HTML carry the same verdict. Exit codes are unchanged.
- `--json`, `--sarif`, `--html` shorthands for `--format`; `--offline` to force
  network lookups off regardless of configuration.
- Local OSV cache (`.gmtest/osv-cache.json`; 12 h for version lookups, 7 days for advisories).

### Changed

- **Exit codes:** findings with `low` confidence (for example in test files) no longer
  fail the run by default. They are still reported, and the verdict states how many
  were not counted. Set `report.failOnConfidence: "low"`, pass `--fail-on-confidence low`,
  or use `--strict` for the previous behavior. JSON schema `1.2.0` adds
  `summary.failOnConfidence` and `summary.notCountedLowConfidence`.

- node-serialize, serialize-to-js and funcster deserialization is now reported as
  `js/unsafe-deserialization` (CWE-502) instead of `js/code-injection`. Update
  suppressions that referenced `js/code-injection` for these calls.

### Fixed

- `secrets/hardcoded-credential` false positives on identifiers and UI text
  (`createToken: 'didAddTokenFromList'`, translated "Password" labels) and in
  locale/translation JSON files; provider-specific secret patterns still run there.

- `js/open-redirect` false positive on same-site paths with a fixed first segment
  (`res.redirect('/pet/' + id)`); `'/' + input` is still reported.

- pg-format `format()` was treated as a SQL sanitizer, but `%s` inserts input raw;
  only `%L`/`%I` escape. sqlstring/mysql `format()` also hid taint in the SQL string itself.
- `User.create(Object.assign({}, req.body))` was not reported as mass assignment
  (copies into a fresh object now keep the whole request body), and
  `res.json(_.merge({}, req.body))` was wrongly reported as mass assignment.
- Build scripts and CLIs: flows from `process.argv` into paths, URLs or output are no
  longer reported (they were low/low noise); execution sinks still are.

- Object literals are tracked per property: `const o = { a: input, b: 'ls' }; exec(o.b)`
  was reported as command injection.

- OSV: paginated `querybatch` results (`next_page_token`) were ignored, so packages
  with many advisories could be under-reported.
- OSV: advisory details were capped at 1000 IDs without notice.
- OSV: a single failed advisory lookup discarded every dependency finding; failures
  are now per advisory, reported, and the package is still flagged.
- OSV: transient network errors, HTTP 429 and 5xx are retried with exponential backoff.
- `js/ssrf` / `js/open-redirect` false positive when a constant prefix fixes the
  URL's scheme and host (`'https://api.example.com/u/' + id`), including through
  variables and `const` identifiers.
- `--strict` now also fails when a project-level stage (the OSV lookup) fails.
- SARIF `informationUri` pointed at the wrong npm package.

## [1.0.5] - 2026-12-07

### Added

- `gm` CLI: `test`, `init`, `rules`, `config`, `report`, `version`; `gmtest` alias executable.
- Global installs delegate to a project-local installation (`--no-local` to opt out).
- JavaScript/TypeScript analysis on the TypeScript Compiler API with framework-aware,
  inter-procedural taint tracking (Express, Koa, Fastify, Hono, Next.js, NestJS, React, browser, WebSocket).
- 87 rules across injection, XSS, auth, network, crypto, files, API, frontend,
  secrets, Docker, docker-compose, GitHub Actions, `.env` and dependencies.
- Optional OSV vulnerability lookups (`--online`).
- Coverage engine with per-file statuses and a documented coverage formula.
- Terminal, JSON, SARIF 2.1.0 and HTML reports; deduplication, correlation, suppressions.
- Content-hash cache, `--changed`, per-file time budgets and cancellation.
- Opt-in runtime middleware (`@sawon19/gmtest/runtime`).
