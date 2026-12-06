import type { GmConfig } from '../config/schema.js';
import type { CoverageTracker } from '../coverage/tracker.js';
import type { ProjectInfo } from '../discovery/project.js';
import type { FileCache } from '../cache/file-cache.js';
import type { Logger } from './logger.js';
import type { DiscoveredFile, Finding, RuleMeta } from './types.js';

export interface AnalyzerContext {
  project: ProjectInfo;
  config: GmConfig;
  /** In-scope files (not excluded). Analyzers pick the kinds they support. */
  files: readonly DiscoveredFile[];
  coverage: CoverageTracker;
  logger: Logger;
  signal: AbortSignal;
  cache: FileCache;
  /** Returns false for rules disabled by configuration. */
  isRuleEnabled(ruleId: string): boolean;
  concurrency: number;
}

export interface Analyzer {
  id: string;
  title: string;
  rules: readonly RuleMeta[];
  /**
   * Whether this analyzer runs for the given config. When it returns a string,
   * the analyzer is skipped and the string is reported as the reason for every rule it owns.
   */
  isEnabled(config: GmConfig): true | string;
  run(ctx: AnalyzerContext): Promise<Finding[]>;
}
