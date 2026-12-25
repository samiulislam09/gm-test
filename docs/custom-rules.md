# Custom rules

Add project-specific rules to `taintscan.config.json` under `rules.custom`. They
run inside the same engine as the built-in rules, so custom findings get the
same reports (terminal, JSON, SARIF, HTML), suppressions, severity overrides,
coverage entries and — for data-flow rules — cross-module source-to-sink traces.

```json
{
  "rules": {
    "custom": [
      {
        "id": "acme/billing-raw-query",
        "title": "Raw billing query",
        "description": "Untrusted input reaches billing.rawQuery(), which runs SQL without parameters.",
        "severity": "high",
        "cwe": ["CWE-89"],
        "remediation": "Use billing.query(sql, params) with bound parameters.",
        "match": {
          "type": "taint",
          "sink": { "callee": "*.rawQuery", "arguments": [0] },
          "sanitizers": ["escapeBilling"]
        },
        "tests": {
          "vulnerable": [
            "import express from 'express';\nconst app = express();\ndeclare const billing: any;\napp.get('/i', (req, res) => billing.rawQuery('x' + req.query.id));"
          ],
          "safe": [
            "import express from 'express';\nconst app = express();\ndeclare const billing: any;\napp.get('/i', (req, res) => billing.rawQuery('x' + Number(req.query.id)));"
          ]
        }
      }
    ]
  }
}
```

## Why declarative

Custom rules are data, not code. taintscan is designed to be safe to run on
untrusted branches (for example pull requests from forks), and a rule format
that executed JavaScript would let a pull request run code in your CI just by
editing the config. For the same reason rules contain **no regular
expressions**: a hostile pattern could stall the scanner (ReDoS). Callees are
matched by name with `*` wildcards and values by exact lists.

## Rule fields

| Field                                 | Required | Description                                                                                                                                                          |
| ------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                                  | yes      | `namespace/rule-name`, lowercase. Built-in namespaces (`js`, `next`, `secrets`, `deps`, `docker`, `compose`, `gha`, `env`, `taintscan`) are reserved. Must be unique |
| `title`, `description`, `remediation` | yes      | Shown in every report                                                                                                                                                |
| `severity`                            | yes      | `critical`, `high`, `medium`, `low`, `info`                                                                                                                          |
| `confidence`                          | no       | `high`, `medium` (default), `low`                                                                                                                                    |
| `category`                            | no       | e.g. `injection`, `auth`, `crypto`, `api` (default: `injection` for taint rules, `api` for call rules)                                                               |
| `cwe`, `owasp`, `references`          | no       | `["CWE-89"]`, free-text OWASP IDs, URLs                                                                                                                              |
| `message`                             | no       | Finding message for `call` rules                                                                                                                                     |
| `match`                               | yes      | A `taint` or `call` matcher (below)                                                                                                                                  |
| `tests`                               | no       | `{ "vulnerable": [code…], "safe": [code…] }` for `taintscan rules --test`                                                                                            |

## Callee patterns

Both matcher types identify calls (and `new` expressions) with a callee pattern:

| Pattern                | Matches                                                                                                                                             |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `"js-yaml:load"`       | The `load` export of module `js-yaml`, however it is imported (`import yaml from`, `import { load } from`, `require`). `node:` prefixes are ignored |
| `"@acme/db:raw.query"` | A nested export path                                                                                                                                |
| `"*.rawQuery"`         | Any call of a method named `rawQuery` on a single receiver (`billing.rawQuery`, `db.rawQuery`)                                                      |
| `"billing.client.*"`   | Any method of `billing.client`, as written in the code                                                                                              |
| `"escapeBilling"`      | A function called by that name                                                                                                                      |

`*` matches exactly one segment; the number of segments must match.

## `taint` rules — data flow

Report when untrusted data reaches the sink.

```json
"match": {
  "type": "taint",
  "sink": { "callee": "@acme/reports:render", "arguments": [0], "property": "template" },
  "sanitizers": ["@acme/reports:escapeTemplate", "sanitizeTemplateName"]
}
```

| Field            | Description                                                                           |
| ---------------- | ------------------------------------------------------------------------------------- |
| `sink.callee`    | Callee pattern of the dangerous call                                                  |
| `sink.arguments` | Argument indexes that must not receive untrusted data (default `[0]`), or `"all"`     |
| `sink.property`  | Only this property of an object-literal argument is the sink (e.g. `{ template: … }`) |
| `sanitizers`     | Callee patterns whose return value is safe for this rule                              |

Sources are taintscan's built-in sources: HTTP request data for Express, Koa,
Fastify, Hono, Next.js and NestJS, browser URL state, `postMessage`, WebSocket
messages and CLI arguments. Taint is followed through variables, string
building, function calls across modules, callbacks, promises, middleware
request attributes and class fields. Built-in sanitizers that apply to every
sink (numeric conversion such as `Number()` and `parseInt()`), allowlist guards
(`if (!ALLOWED.has(x)) return`) and comparisons with constants also apply to
custom rules.

Custom sources are not supported yet.

## `call` rules — AST matching

Report calls that match the callee and **all** given conditions. A rule with
only `callee` reports every call of that API (useful to ban one).

```json
"match": {
  "type": "call",
  "callee": "@acme/tokens:sign",
  "missingOption": { "argument": 1, "property": "algorithm" }
}
```

| Condition                                                                   | Reports when                                                                                                       |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `"arguments": { "0": { "equals": ["des-cbc", "rc4"] } }`                    | Argument 0 is a literal in the list (strings, numbers, booleans, `null`)                                           |
| `"arguments": { "0": { "nonLiteral": true } }`                              | Argument 0 is present and not a literal                                                                            |
| `"arguments": { "2": { "missing": true } }`                                 | Argument 2 is absent                                                                                               |
| `"missingOption": { "argument": 1, "property": "algorithm" }`               | Argument 1 is absent, or an object literal without `algorithm`. Variables and spreads are unknown and not reported |
| `"option": { "argument": 0, "property": "acl", "equals": ["public-read"] }` | Argument 0 is an object literal whose `acl` is a literal in the list                                               |

## Testing rules

```bash
taintscan rules --test                          # every custom rule with tests
taintscan rules --test acme/billing-raw-query   # one rule
```

Each example is scanned as `src/index.ts` of a temporary project that declares
your project's dependencies, so framework detection (and therefore sources)
matches. Every `vulnerable` example must produce at least one finding of the
rule and every `safe` example none. The command exits with `1` when a rule
fails, so it can run in CI next to `taintscan test`:

```yaml
- run: npx taintscan rules --test
- run: npx taintscan test --sarif --output taintscan.sarif
```

## Managing custom rules

- `taintscan rules` lists custom rules after the built-in ones; `taintscan rules <id>` shows
  one (its analyzer is `custom`).
- `rules.disable` and `rules.severity` work with custom IDs (`"disable": ["acme/*"]`).
- Inline suppressions work as usual: `// taintscan-ignore-next-line acme/billing-raw-query -- reason`.
- Changing a custom rule invalidates the cache.

## Limitations

- No custom sources or custom propagators (a function your rule should treat as
  passing taint through). Unknown library functions do not propagate taint, as
  for built-in rules.
- No conditions on the surrounding code (e.g. "inside a route handler") or on
  types.
- `call` rules match single calls; multi-statement patterns are not expressible.
- Rules apply to JavaScript and TypeScript files only.
