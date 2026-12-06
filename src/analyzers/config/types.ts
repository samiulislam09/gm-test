import type { Confidence, RuleMeta, Severity } from '../../core/types.js';

/** An issue found in a configuration file, before it is turned into a finding. */
export interface ConfigIssue {
  rule: RuleMeta;
  line: number;
  column?: number;
  snippet: string;
  message: string;
  severity?: Severity;
  confidence?: Confidence;
}
