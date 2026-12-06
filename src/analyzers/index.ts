import type { Analyzer } from '../core/analyzer.js';
import type { RuleMeta } from '../core/types.js';
import { configAnalyzer } from './config/analyzer.js';
import { createDependencyAnalyzer, type DependencyAnalyzerOptions } from './dependencies/analyzer.js';
import { javascriptAnalyzer } from './js/analyzer.js';
import { secretsAnalyzer } from './secrets/analyzer.js';

export interface AnalyzerOptions {
  dependencies?: DependencyAnalyzerOptions;
}

/** The built-in analyzers, in execution order. */
export function defaultAnalyzers(opts: AnalyzerOptions = {}): Analyzer[] {
  return [javascriptAnalyzer, secretsAnalyzer, configAnalyzer, createDependencyAnalyzer(opts.dependencies)];
}

/** Every rule gmtest knows about, sorted by ID. */
export function allRules(): RuleMeta[] {
  return defaultAnalyzers()
    .flatMap((a) => a.rules)
    .sort((a, b) => (a.id < b.id ? -1 : 1));
}
