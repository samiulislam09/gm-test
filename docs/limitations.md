# Supported technologies and limitations

## Supported

- **Languages**: JavaScript and TypeScript (`.js .jsx .mjs .cjs .ts .tsx .mts .cts`).
- **Frameworks with dedicated source modeling**: Express, Koa (incl. `@koa/router`),
  Fastify, Hono, Next.js (App Router route handlers, pages, server actions, Pages
  API routes), NestJS (parameter decorators, injected services), React (JSX),
  browser DOM, `ws`/socket.io handlers.
- **Data access**: mysql/mysql2, pg, knex, sequelize, Prisma (`$queryRawUnsafe`),
  TypeORM (`query`), better-sqlite3/sqlite, Mongoose/MongoDB.
- **Infrastructure**: Dockerfile, docker-compose, GitHub Actions, `.env` files.
- **Lockfiles**: package-lock.json / npm-shrinkwrap.json (v1–v3), pnpm-lock.yaml, yarn.lock (v1 and berry).

## Not supported (reported as unsupported)

Python, Go, Java, Kotlin, PHP, C#, Ruby, Rust, Swift, Scala, C/C++, shell,
Terraform/HCL, SQL files, Vue/Svelte/Astro single-file components. Their files
are scanned for secrets only and lower the coverage percentage.

## Known limitations (false negatives)

- **Unknown library functions do not propagate taint.** `const x = lib.transform(req.query.q)`
  is not tainted unless `transform` is a known propagator or a project function.
  This keeps false positives low at the cost of missing some flows. Modeled
  libraries: `util.format`, sprintf-js, format-util, pg-format (per specifier:
  `%s` raw, `%L`/`%I` escaped), sqlstring/mysql `format()` (values escaped, SQL
  string raw), lodash/underscore string and array helpers, `path`, `url`,
  `querystring`/`qs`.
- **Command-line arguments** (`process.argv`) are only reported when they reach
  an execution sink (command, code, SQL, template, deserialization, custom
  rules). Paths, URLs and output built from arguments are how CLIs and build
  scripts work: whoever passes the arguments already controls the process.
- **No modeling of persisted data**: stored XSS / second-order injection
  (data written to a database, read back later) is not detected.
- **Dynamic dispatch**: calls through computed properties, `call`/`apply`,
  dependency-injection containers other than NestJS constructor injection, and
  event emitters are not resolved.
- **Object properties** are tracked per property only for object literals with
  static keys (`{ a: input, b: 'ls' }` → `o.b` is clean). Objects with spreads or
  computed keys, nested properties (`o.a.b = …`) and arrays are tracked as a whole.
- **Class fields** are tracked per class, not per instance: once any instance's
  `this.f` receives untrusted data, `this.f` is treated as untrusted in every
  method of that class. Fields read from outside the class (`obj.f`) and static
  fields are not tracked.
- **Request attributes** set by middleware (`req.x = untrusted`) are tracked by
  property name across all request objects, regardless of route order or path.
  Attributes stored under other names (Koa `ctx.state`, `res.locals`) are not tracked.
- **Callbacks** are followed one level: a helper that calls its own callback
  parameter is understood; a helper that forwards the callback to another helper is not.
- Heap facts (request attributes, class fields) are discovered by repeating the
  whole-program taint pass, at most 3 passes. Projects that store untrusted data
  this way take up to 3× the taint-analysis time; others are unaffected.
- **Authorization rules** (`js/sensitive-route-without-auth`, `js/potential-idor`)
  are heuristics: they look for middleware and ownership checks in the handler
  and cannot see authorization done in gateways, policies or the data layer.
- **Security headers / rate limiting** configured in a reverse proxy, CDN or
  API gateway are invisible to static analysis.
- **js-yaml version** is read from the root `package.json` range. If js-yaml is
  only a transitive dependency (not declared), `load()` is assumed to be the safe 4.x behavior.
- **LDAP calls** are recognized by method name on receivers named like a client
  (`ldap…`, `…client`, `…conn`, `directory`, `ad`); a client stored under another
  name (`const users = ldap.createClient()`) is not recognized.
- **Next.js security headers / CSP** are not checked (headers set in
  `next.config.*` `headers()`, middleware or a proxy are hard to tell apart statically).
- **Prototype pollution through libraries** (`lodash.merge`, `set-value`,
  `dot-prop`, …) is not reported by the code rule; vulnerable library versions are
  found by the dependency analysis with `--online`. Pollution through
  `Object.defineProperty`, `Reflect.set` or loops over `Object.entries()` pairs
  is not modeled.
- **Fixed-origin URLs are not SSRF / open-redirect findings.** When a constant
  prefix pins the scheme and host (`'https://api.example.com/users/' + id`), the
  input can only change the path, query or fragment, so no `js/ssrf` or
  `js/open-redirect` finding is reported. Redirects to a path with a constant first
  segment (`'/pet/' + id`) stay on the current site and are not reported either. Path manipulation on that fixed host
  (e.g. `../admin` reaching a different endpoint of the same API) is not reported.
- Taint analysis has a per-file time budget; very large generated files may time out (reported).

## Known false-positive scenarios

- Custom sanitizers or validators gmtest does not know. Validation functions
  named `isX`/`validateX`/`checkX` used as guards are recognized; others can be
  handled with an inline `gmtest-ignore-next-line <rule> -- reason`.
- Schema validation (zod/joi/yup) reduces confidence to `low` for injection
  sinks rather than suppressing them, because a validated string can still
  contain metacharacters — review and suppress when the schema is restrictive
  (e.g. `z.string().uuid()`).
- `js/prototype-pollution` on targets that have no prototype
  (`Object.create(null)`, objects built with `{ __proto__: null }`), which are
  safe: the engine does not track how the target object was created.
- `js/permissive-cors` on intentionally public APIs.
- `secrets/google-api-key` for Firebase web keys, which are public by design.
- `secrets/hardcoded-credential` on high-entropy non-secret values (hashes, IDs).
- `docker/runs-as-root` when the orchestrator enforces a non-root user.

Every rule's specific notes are in the [rule catalog](rules.md).
