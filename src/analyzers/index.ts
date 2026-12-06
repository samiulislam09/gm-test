import type { Analyzer } from '../core/analyzer.js';
import type { RuleMeta } from '../core/types.js';
import { javascriptAnalyzer } from './js/analyzer.js';
import { secretsAnalyzer } from './secrets/analyzer.js';

/** The built-in analyzers, in execution order. */
export function defaultAnalyzers(): Analyzer[] {
  return [javascriptAnalyzer, secretsAnalyzer];
}

/** Every rule gmtest knows about, sorted by ID. */
export function allRules(): RuleMeta[] {
  return defaultAnalyzers()
    .flatMap((a) => a.rules)
    .sort((a, b) => (a.id < b.id ? -1 : 1));
}
