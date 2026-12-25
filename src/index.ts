/**
 * Programmatic API. The CLI (`taintscan test`) is a thin layer over `scan()`.
 */
export { scan, type ScanOptions, type ScanResult, type ScanMeta } from './core/scanner.js';
export { buildReportModel, render, type ReportModel, type ReportOptions } from './reporting/index.js';
export { allRules, defaultAnalyzers } from './analyzers/index.js';
export { defineConfig } from './config/load.js';
export { configSchema, type GmConfig, type GmConfigInput } from './config/schema.js';
export type { CustomRule, CustomRuleInput } from './config/custom-rules.js';
export type { Analyzer, AnalyzerContext } from './core/analyzer.js';
export type * from './core/types.js';
export { VERSION } from './version.js';
