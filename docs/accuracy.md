# Accuracy

How often taintscan is right, measured — not estimated. Reproduce with:

```bash
npm run accuracy                                   # labelled corpus
npm run accuracy -- --juice-shop ../juice-shop     # + recall on OWASP Juice Shop's own annotations
npm run accuracy -- --semgrep                      # + the same corpus scanned by Semgrep (if installed)
```

## Labelled corpus

`fixtures/accuracy/cases/` holds 156 small applications (Express, Koa, Fastify, Hono,
Next.js, GraphQL, AWS Lambda, React, Vue, Svelte, Astro, browser code, cross-module services) with 89
labelled vulnerabilities; the others are labelled safe. Each case is scanned as
its own project. A finding counts as a true positive when its category, file and
line match a `// @vuln <category>` label; every other finding of a tracked
category is a false positive.

Results at commit of this document:

| Category                      | Labels | TP / FN / FP | Precision | Recall |
| ----------------------------- | ------ | ------------ | --------- | ------ |
| SQL injection                 | 18     | 18 / 0 / 0   | 100%      | 100%   |
| Command injection             | 20     | 20 / 0 / 0   | 100%      | 100%   |
| Code injection                | 3      | 3 / 0 / 0    | 100%      | 100%   |
| XSS (incl. stored, templates) | 11     | 11 / 0 / 0   | 100%      | 100%   |
| SSRF                          | 8      | 8 / 0 / 0    | 100%      | 100%   |
| Open redirect                 | 5      | 5 / 0 / 0    | 100%      | 100%   |
| Path traversal                | 7      | 7 / 0 / 0    | 100%      | 100%   |
| NoSQL injection               | 2      | 2 / 0 / 0    | 100%      | 100%   |
| Prototype pollution           | 3      | 3 / 0 / 0    | 100%      | 100%   |
| LDAP injection                | 1      | 1 / 0 / 0    | 100%      | 100%   |
| Unsafe deserialization        | 2      | 2 / 0 / 0    | 100%      | 100%   |
| Template injection            | 1      | 1 / 0 / 0    | 100%      | 100%   |
| Mass assignment               | 2      | 2 / 0 / 0    | 100%      | 100%   |
| ReDoS                         | 2      | 2 / 0 / 0    | 100%      | 100%   |
| Log injection                 | 1      | 1 / 0 / 0    | 100%      | 100%   |
| Timing-unsafe comparison      | 2      | 2 / 0 / 0    | 100%      | 100%   |
| Constant IV                   | 1      | 1 / 0 / 0    | 100%      | 100%   |
| **Total**                     | 89     | 89 / 0 / 0   | 100%      | 100%   |

A perfect score here means that every known miss was fixed, not that there are none left.

### Read these numbers with care

The corpus was written by the same people who wrote the engine, and misses found with it
were then fixed. It is a regression test: it shows that the rules work as designed on
realistic code shapes, **not** how often taintscan is right on code it has never seen.

Results on cases written _before_ the engine was run on them are more informative. For
2.0, four batches were written, and each was scanned once before anything was changed:

| Batch                              | Vulnerabilities found | Safe cases flagged |
| ---------------------------------- | --------------------- | ------------------ |
| 1 — hard cases, scanned with 1.1.0 | 7 / 26                | 3 / 11             |
| 2 — after the fixes for batch 1    | 13 / 16               | 2 / 14             |
| 3 — after the fixes for batch 2    | 12 / 12               | 2 / 10             |
| 4 — after the fixes for batch 3    | 9 / 10                | 0 / 10             |

The batches are small and differ in difficulty, so they show a direction, not a rate. All
usable cases are now part of the corpus.

## OWASP Juice Shop (real code, third-party ground truth)

Juice Shop annotates its intentionally vulnerable lines with
`vuln-code-snippet vuln-line <challenge>`. Of the 30 annotated lines, 6
vulnerabilities fall in categories taintscan's rules cover (SQL/NoSQL injection,
XSS, open redirect); the rest are business-logic, access-control,
authentication and prompt-injection flaws outside static taint analysis.

| Challenge                         | Location                                    | Detected                             |
| --------------------------------- | ------------------------------------------- | ------------------------------------ |
| loginAdminChallenge (SQLi)        | `routes/login.ts:34`                        | ✔ `js/sql-injection`                 |
| unionSqlInjectionChallenge (SQLi) | `routes/search.ts:23`                       | ✔ `js/sql-injection`                 |
| noSqlReviewsChallenge (NoSQL)     | `routes/updateProductReviews.ts:18–20`      | ✔ `js/nosql-injection`               |
| localXssChallenge (XSS)           | `frontend/…/search-result.component.ts:146` | ✔ `js/angular-bypass-security-trust` |
| restfulXssChallenge (XSS)         | `frontend/…/search-result.component.ts:113` | ✔ `js/angular-bypass-security-trust` |
| redirectChallenge (open redirect) | `lib/insecurity.ts:136`                     | ✔ `js/open-redirect`                 |

**Recall: 6 / 6** at Juice Shop commit `bbcf269`. The redirect challenge annotates the flawed
allowlist (`url.includes(allowedUrl)` in `isRedirectAllowed()`); taintscan reports the
redirect it fails to protect, `routes/redirect.ts:18`, and the script accepts that line.
Six annotations are too few to generalize from.

Juice Shop has no complete list of what is _not_ vulnerable, so precision is
not measured there; the [benchmarks](benchmarks.md) page lists what was
reviewed by hand.

Measuring this found three gaps that are now fixed: NoSQL sinks for
Mongo-compatible clients such as MarsDB and the legacy `update()`/`remove()`/
`count()` API, and the `js/angular-bypass-security-trust` rule.

## Comparison with other tools

`npm run accuracy -- --semgrep` scans the same corpus with Semgrep's public
JavaScript/TypeScript rulesets (`p/javascript`, `p/typescript`, `p/nodejsscan`)
and scores it the same way (findings are mapped to categories by CWE). No
comparison numbers are published here yet: Semgrep was not installed on the
benchmark machine.
