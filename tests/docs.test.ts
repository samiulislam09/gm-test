import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { allRules } from '../src/analyzers/index.js';
import { renderRuleCatalog } from '../src/docs/rule-catalog.js';

describe('documentation', () => {
  it('docs/rules.md matches the rule metadata (run `npm run docs:rules`)', () => {
    expect(readFileSync(new URL('../docs/rules.md', import.meta.url), 'utf8')).toBe(
      renderRuleCatalog(allRules()),
    );
  });
  it('every rule has remediation, references and unique IDs', () => {
    const rules = allRules();
    expect(new Set(rules.map((r) => r.id)).size).toBe(rules.length);
    for (const r of rules) {
      expect(r.remediation.length, r.id).toBeGreaterThan(20);
      expect(r.references.length, r.id).toBeGreaterThan(0);
      expect(r.cwe.length, r.id).toBeGreaterThan(0);
    }
  });
});
