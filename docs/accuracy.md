# Accuracy

How often gmtest is right, measured — not estimated. Reproduce with:

```bash
npm run accuracy                                   # labelled corpus
npm run accuracy -- --juice-shop ../juice-shop     # + recall on OWASP Juice Shop's own annotations
npm run accuracy -- --semgrep                      # + the same corpus scanned by Semgrep (if installed)
```

## Labelled corpus

`fixtures/accuracy/cases/` holds 54 small applications (Express, Next.js route
handlers and server actions, React, browser code, cross-module services) with
31 labelled vulnerabilities and 23 files labelled safe. Each case is scanned as
its own project. A finding counts as a true positive when its category, file and
line match a `// @vuln <category>` label; every other finding of a tracked
category is a false positive.

Results at commit of this document:

| Category               | Labels | TP / FN / FP   | Precision | Recall  |
| ---------------------- | ------ | -------------- | --------- | ------- |
| SQL injection          | 5      | 5 / 0 / 0      | 100%      | 100%    |
| Command injection      | 4      | 4 / 0 / 0      | 100%      | 100%    |
| Code injection         | 2      | 2 / 0 / 0      | 100%      | 100%    |
| XSS                    | 4      | 3 / 1 / 0      | 100%      | 75%     |
| SSRF                   | 2      | 2 / 0 / 0      | 100%      | 100%    |
| Open redirect          | 2      | 2 / 0 / 0      | 100%      | 100%    |
| Path traversal         | 2      | 2 / 0 / 0      | 100%      | 100%    |
| NoSQL injection        | 2      | 2 / 0 / 0      | 100%      | 100%    |
| Prototype pollution    | 2      | 2 / 0 / 1      | 67%       | 100%    |
| LDAP injection         | 1      | 1 / 0 / 0      | 100%      | 100%    |
| Unsafe deserialization | 2      | 2 / 0 / 0      | 100%      | 100%    |
| Template injection     | 1      | 1 / 0 / 0      | 100%      | 100%    |
| Mass assignment        | 2      | 2 / 0 / 0      | 100%      | 100%    |
| **Total**              | **31** | **30 / 1 / 1** | **97%**   | **97%** |

The miss and the false positive are known limitations, kept in the corpus on
purpose so they stay visible:

- **Miss — stored XSS** (`xss-stored-from-db`): data read back from a database
  is not treated as untrusted.
- **False positive — `Object.create(null)`** (`proto-safe-null-prototype`):
  objects without a prototype cannot be polluted, but the engine does not track
  how the target was created.

### Read these numbers with care

The corpus was written by the same people who wrote the engine, and several
cases were used while developing the rules. It shows that the rules work as
designed on common, realistic code shapes — it is **not** an unbiased estimate
of real-world precision or recall. Small per-category counts make individual
percentages coarse. The Juice Shop measurement below and the
[real-world scans](benchmarks.md) are the less biased checks.

## OWASP Juice Shop (real code, third-party ground truth)

Juice Shop annotates its intentionally vulnerable lines with
`vuln-code-snippet vuln-line <challenge>`. Of the 30 annotated lines, 6
vulnerabilities fall in categories gmtest's rules cover (SQL/NoSQL injection,
XSS, open redirect); the rest are business-logic, access-control,
authentication and prompt-injection flaws outside static taint analysis.

| Challenge                         | Location                                    | Detected                             |
| --------------------------------- | ------------------------------------------- | ------------------------------------ |
| loginAdminChallenge (SQLi)        | `routes/login.ts:34`                        | ✔ `js/sql-injection`                 |
| unionSqlInjectionChallenge (SQLi) | `routes/search.ts:23`                       | ✔ `js/sql-injection`                 |
| noSqlReviewsChallenge (NoSQL)     | `routes/updateProductReviews.ts:18–20`      | ✔ `js/nosql-injection`               |
| localXssChallenge (XSS)           | `frontend/…/search-result.component.ts:146` | ✔ `js/angular-bypass-security-trust` |
| restfulXssChallenge (XSS)         | `frontend/…/search-result.component.ts:113` | ✔ `js/angular-bypass-security-trust` |
| redirectChallenge (open redirect) | `lib/insecurity.ts:136`                     | ✖                                    |

**Recall: 5 / 6 (83%)** at Juice Shop commit `bbcf269`. The miss is a flawed
allowlist (`url.includes(allowedUrl)`) inside a function named
`isRedirectAllowed()`; gmtest trusts validator-named functions and does not
evaluate whether their check is sufficient.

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
