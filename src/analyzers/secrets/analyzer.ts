import { readFile } from 'node:fs/promises';
import picomatch from 'picomatch';
import type { Analyzer, AnalyzerContext } from '../../core/analyzer.js';
import { createFinding } from '../../core/finding.js';
import { sha256 } from '../../core/hash.js';
import { mapLimit } from '../../core/pool.js';
import type { Confidence, DiscoveredFile, Finding } from '../../core/types.js';
import { errorMessage } from '../../core/errors.js';
import { looksBinary } from '../../discovery/classify.js';
import { GENERIC_ASSIGNMENT, GENERIC_SECRET_RULE, SECRET_KEY_DENYLIST, SECRET_PATTERNS } from './patterns.js';
import { isPlaceholder, redactLine, shannonEntropy } from './redact.js';

const ANALYZER_ID = 'secrets';
const RULES = [...SECRET_PATTERNS.map((p) => p.rule), GENERIC_SECRET_RULE];

/** Lockfiles contain integrity hashes that look like secrets but are not. */
const SKIP_KINDS = new Set(['binary', 'lockfile']);
const CODE_KINDS = new Set(['javascript', 'typescript', 'component', 'unsupported-code']);
const MAX_LINE = 20_000;

export interface ScanTextOptions {
  relPath: string;
  kind: DiscoveredFile['kind'];
  isTestPath: boolean;
  isRuleEnabled: (id: string) => boolean;
}

/** Scans text content for secrets. Pure function: exported for tests and reuse. */
export function scanTextForSecrets(text: string, opts: ScanTextOptions): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split(/\r?\n/);
  const exampleFile = /\.(example|sample|template|dist)$|example/i.test(opts.relPath);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const line = raw.length > MAX_LINE ? raw.slice(0, MAX_LINE) : raw;
    if (line.length < 8) continue;
    const reported = new Set<string>();

    for (const pattern of SECRET_PATTERNS) {
      if (!opts.isRuleEnabled(pattern.rule.id)) continue;
      pattern.regex.lastIndex = 0;
      for (const m of line.matchAll(pattern.regex)) {
        const value = m[pattern.group] ?? m[0];
        if (pattern.validate && !pattern.validate(value, line)) continue;
        if (pattern.rule.id === 'secrets/database-url-credentials' && isPlaceholder(value)) continue;
        if (pattern.rule.id === 'secrets/npmrc-auth-token' && isPlaceholder(value)) continue;
        reported.add(value);
        const confidence: Confidence = opts.isTestPath || exampleFile ? 'low' : pattern.rule.confidence;
        findings.push(
          createFinding({
            rule: pattern.rule,
            location: { file: opts.relPath, line: i + 1, column: (m.index ?? 0) + 1 },
            evidence: {
              message: `Matched ${pattern.rule.title.toLowerCase()} pattern${opts.isTestPath ? ' (in a test/fixture path)' : ''}.`,
              snippet:
                pattern.rule.id === 'secrets/private-key'
                  ? `${m[0]} [key material redacted]`
                  : redactLine(line.trim(), value),
            },
            confidence,
            key: `${i}:${m.index ?? 0}`,
          }),
        );
      }
    }

    if (!opts.isRuleEnabled(GENERIC_SECRET_RULE.id) || LOCALE_FILE.test(opts.relPath)) continue;
    GENERIC_ASSIGNMENT.lastIndex = 0;
    for (const m of line.matchAll(GENERIC_ASSIGNMENT)) {
      const key = m[1]!;
      const quoted = m[2];
      const unquoted = m[3];
      // Unquoted values only count in config-style files; in code they are expressions.
      if (unquoted !== undefined && CODE_KINDS.has(opts.kind)) continue;
      const value = quoted ?? unquoted;
      if (!value || reported.has(value)) continue;
      if (SECRET_KEY_DENYLIST.test(key)) continue;
      if (!looksLikeCredential(value)) continue;
      const confidence: Confidence = opts.isTestPath || exampleFile ? 'low' : 'medium';
      findings.push(
        createFinding({
          rule: GENERIC_SECRET_RULE,
          location: { file: opts.relPath, line: i + 1, column: (m.index ?? 0) + 1 },
          evidence: {
            message: `"${key}" is assigned a literal value that looks like a real credential (entropy ${shannonEntropy(value).toFixed(1)} bits/char).`,
            snippet: redactLine(line.trim(), value),
          },
          confidence,
          severity: opts.isTestPath ? 'low' : GENERIC_SECRET_RULE.severity,
          key: `${i}:${m.index ?? 0}`,
        }),
      );
    }
  }
  return findings;
}

function looksLikeCredential(value: string): boolean {
  if (isPlaceholder(value)) return false;
  if (/^(https?|file|s3|gs):\/\//i.test(value) && !/:[^/@]+@/.test(value)) return false; // plain URL
  if (/^[\w./-]+\.(js|ts|json|pem|key|crt|txt|env|ya?ml)$/i.test(value)) return false; // file path
  if (/^(true|false|null|undefined)$/i.test(value)) return false;
  if (/^[A-Z][A-Z0-9_]+$/.test(value)) return false; // env var name / constant name
  if (/^\w+\(.*\)$/.test(value) || /^[\w$]+(\.[\w$]+)+$/.test(value)) return false; // call / member expression
  if (/\s/.test(value)) return false;
  if (isWordLike(value)) return false;
  if (value.includes('${')) return false; // template interpolation: built at runtime, not a literal
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
  return shannonEntropy(value) >= 3 && classes >= 2;
}

/**
 * Identifiers and natural-language text: letters only, split into parts by
 * separators and case changes, every part a plausible word (2+ letters with a
 * vowel, or a non-Latin script). `didAddTokenFromList`, `admin::transfer-token`,
 * `Salasana` are words; `xQvTzRmLpWnK` breaks into vowel-less fragments.
 */
function isWordLike(value: string): boolean {
  if (!/^[\p{L}]+(?:(?:[-_.]|::?)[\p{L}]+)*$/u.test(value)) return false;
  const parts = value
    .split(/[-_.:]+/)
    .flatMap((p) => p.split(/(?<=\p{Ll})(?=\p{Lu})/u))
    .filter(Boolean);
  const word = (p: string) => /\P{ASCII}/u.test(p) || (p.length >= 2 && /[aeiouy]/i.test(p));
  // Short vowel-less parts are abbreviations (jwt, api, url, db) when the value also contains a real word.
  const abbreviation = (p: string) => p.length >= 2 && p.length <= 3;
  return parts.some((p) => word(p) && p.length >= 4) && parts.every((p) => word(p) || abbreviation(p));
}

/** Locale/translation catalogs: keys mention "password"/"token", values are UI text. */
const LOCALE_FILE = /(^|\/)(locales?|translations?|i18n|lang|languages)\/.*\.json$/i;

export const secretsAnalyzer: Analyzer = {
  id: ANALYZER_ID,
  title: 'Secret detection',
  rules: RULES,
  isEnabled: (config) => (config.analysis.secretDetection ? true : 'analysis.secretDetection is disabled'),

  async run(ctx: AnalyzerContext): Promise<Finding[]> {
    const isTest = picomatch(ctx.config.scan.testPaths, { dot: true });
    for (const r of RULES) {
      if (ctx.isRuleEnabled(r.id)) ctx.coverage.ruleExecuted(r.id, ANALYZER_ID);
      else ctx.coverage.ruleSkipped(r.id, ANALYZER_ID, 'disabled by configuration');
    }
    const targets = ctx.files.filter((f) => !SKIP_KINDS.has(f.kind));
    const results = await mapLimit(
      targets,
      ctx.concurrency,
      async (file) => {
        try {
          const buf = await readFile(file.absPath);
          if (looksBinary(buf)) {
            ctx.coverage.record(file.relPath, ANALYZER_ID, {
              status: 'partially-analyzed',
              reason: 'binary content; not scanned for secrets',
            });
            return [];
          }
          const hash = sha256(buf);
          const cacheKey = `${ANALYZER_ID}:${file.relPath}`;
          const cached = ctx.cache.get(cacheKey, hash);
          if (cached) {
            ctx.coverage.record(file.relPath, ANALYZER_ID, cached.outcome);
            return cached.findings;
          }
          const findings = scanTextForSecrets(buf.toString('utf8'), {
            relPath: file.relPath,
            kind: file.kind,
            isTestPath: isTest(file.relPath),
            isRuleEnabled: ctx.isRuleEnabled,
          });
          ctx.coverage.record(file.relPath, ANALYZER_ID, { status: 'analyzed' });
          ctx.cache.set(cacheKey, { hash, findings, outcome: { status: 'analyzed' } });
          return findings;
        } catch (err) {
          const message = errorMessage(err);
          ctx.coverage.record(file.relPath, ANALYZER_ID, { status: 'analysis-failed', reason: message });
          ctx.coverage.failure({ analyzer: ANALYZER_ID, file: file.relPath, message });
          return [];
        }
      },
      ctx.signal,
    );
    return results.flat();
  },
};
