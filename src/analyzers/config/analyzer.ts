import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Analyzer, AnalyzerContext } from '../../core/analyzer.js';
import { errorMessage } from '../../core/errors.js';
import { createFinding } from '../../core/finding.js';
import { sha256 } from '../../core/hash.js';
import { mapLimit } from '../../core/pool.js';
import type { DiscoveredFile, Finding } from '../../core/types.js';
import { isPublicSecretName } from '../js/patterns.js';
import { redactLine } from '../secrets/redact.js';
import { checkDockerfile } from './dockerfile.js';
import { CONFIG_RULES as R, CONFIG_RULE_LIST } from './rules.js';
import type { ConfigIssue } from './types.js';
import { checkCompose, checkWorkflow } from './yaml-checks.js';

const ANALYZER_ID = 'config';
const KINDS = new Set(['dockerfile', 'compose', 'github-workflow', 'env']);

/** `.env.example`-style files document variables; they are expected to be committed. */
const ENV_TEMPLATE = /\.(example|sample|template|dist|defaults?)$/i;

export function checkEnvFile(text: string, relPath: string): ConfigIssue[] {
  const issues: ConfigIssue[] = [];
  const lines = text.split(/\r?\n/);
  let firstValueLine = 0;
  lines.forEach((line, i) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)$/.exec(line);
    if (!m) return;
    const value = m[2]!.replace(/^["']|["']$/g, '').trim();
    if (value && !firstValueLine) firstValueLine = i + 1;
    if (value && isPublicSecretName(m[1]!)) {
      issues.push({
        rule: R.envPublicSecret,
        line: i + 1,
        snippet: redactLine(line.trim(), value),
        message: `${m[1]} will be embedded into the client bundle.`,
      });
    }
  });
  if (firstValueLine && !ENV_TEMPLATE.test(path.posix.basename(relPath))) {
    issues.push({
      rule: R.envCommitted,
      line: firstValueLine,
      snippet: '(values redacted)',
      message: `${relPath} contains values and is not ignored by .gitignore.`,
    });
  }
  return issues;
}

export const configAnalyzer: Analyzer = {
  id: ANALYZER_ID,
  title: 'Infrastructure & configuration analysis',
  rules: CONFIG_RULE_LIST,
  isEnabled: (config) => (config.analysis.configAnalysis ? true : 'analysis.configAnalysis is disabled'),

  async run(ctx: AnalyzerContext): Promise<Finding[]> {
    const files = ctx.files.filter((f) => KINDS.has(f.kind));
    const kindsPresent = new Set(files.map((f) => f.kind));
    const ruleKind = (id: string) =>
      id.startsWith('docker/')
        ? 'dockerfile'
        : id.startsWith('compose/')
          ? 'compose'
          : id.startsWith('gha/')
            ? 'github-workflow'
            : 'env';
    for (const rule of CONFIG_RULE_LIST) {
      if (!ctx.isRuleEnabled(rule.id))
        ctx.coverage.ruleSkipped(rule.id, ANALYZER_ID, 'disabled by configuration');
      else if (!kindsPresent.has(ruleKind(rule.id) as DiscoveredFile['kind']))
        ctx.coverage.ruleSkipped(rule.id, ANALYZER_ID, `no ${ruleKind(rule.id)} files in scope`);
      else ctx.coverage.ruleExecuted(rule.id, ANALYZER_ID);
    }
    // .gitignore-d env files are excluded at discovery, so an env file in scope is not ignored.
    const hasDockerignore = existsSync(path.join(ctx.project.root, '.dockerignore'));

    const results = await mapLimit(
      files,
      ctx.concurrency,
      async (file) => {
        try {
          const buf = await readFile(file.absPath);
          const hash = sha256(
            Buffer.concat([buf, Buffer.from(file.kind === 'dockerfile' ? `\0${hasDockerignore}` : '')]),
          );
          const key = `${ANALYZER_ID}:${file.relPath}`;
          const cached = ctx.cache.get(key, hash);
          if (cached) {
            ctx.coverage.record(file.relPath, ANALYZER_ID, cached.outcome);
            return cached.findings;
          }
          const text = buf.toString('utf8');
          let issues: ConfigIssue[];
          switch (file.kind) {
            case 'dockerfile':
              issues = checkDockerfile(text, hasDockerignore);
              break;
            case 'compose':
              issues = checkCompose(text);
              break;
            case 'github-workflow':
              issues = checkWorkflow(text);
              break;
            default:
              issues = checkEnvFile(text, file.relPath);
          }
          const findings = issues
            .filter((i) => ctx.isRuleEnabled(i.rule.id))
            .map((i) => {
              const input: Parameters<typeof createFinding>[0] = {
                rule: i.rule,
                location: { file: file.relPath, line: i.line, column: i.column ?? 1 },
                evidence: { message: i.message, snippet: i.snippet },
                key: i.message,
              };
              if (i.severity) input.severity = i.severity;
              if (i.confidence) input.confidence = i.confidence;
              return createFinding(input);
            });
          ctx.coverage.record(file.relPath, ANALYZER_ID, { status: 'analyzed' });
          ctx.cache.set(key, { hash, findings, outcome: { status: 'analyzed' } });
          return findings;
        } catch (err) {
          const reason = errorMessage(err);
          const status = /parse error/i.test(reason) ? 'parse-failed' : 'analysis-failed';
          ctx.coverage.record(file.relPath, ANALYZER_ID, { status, reason });
          ctx.coverage.failure({ analyzer: ANALYZER_ID, file: file.relPath, message: reason });
          return [];
        }
      },
      ctx.signal,
    );
    return results.flat();
  },
};
