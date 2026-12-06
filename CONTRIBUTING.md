# Contributing

```bash
npm ci
npm run check          # typecheck + lint + tests + build
npm run test:install   # packs the tarball and tests local/global installs
npm run docs:rules     # regenerate docs/rules.md after changing rule metadata
```

## Adding or changing a rule

1. Add metadata (`RuleMeta`) next to the analyzer: ID, title, description,
   severity, confidence, CWE, OWASP, remediation (actionable), references, and
   `falsePositiveNotes` where relevant.
2. Implement detection. For taint rules prefer adding sources, sinks or
   sanitizers to `src/analyzers/js/taint/specs.ts` over engine changes.
3. Add tests: at least one **positive**, one **negative** (representative safe
   code), and edge cases (aliases, cross-module, sanitized, guarded). A rule is
   not production-ready until its safe-code tests pass.
4. Run `npm run docs:rules`; `tests/docs.test.ts` fails if the catalog is stale.

Never add a rule that fires merely because an API is used, and never fabricate
traces: trace steps must come from the analysis itself.

## Engineering rules

Strict TypeScript, no `any`, small modules with explicit interfaces, no AI or
network features in the default path, and every skipped analysis must be
visible in coverage.
