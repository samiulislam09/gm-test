import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Analyzer, AnalyzerContext } from '../../core/analyzer.js';
import { errorMessage } from '../../core/errors.js';
import { createFinding } from '../../core/finding.js';
import { mapLimit } from '../../core/pool.js';
import type { Finding, RuleMeta } from '../../core/types.js';

const ANALYZER_ID = 'templates';

const RULE: RuleMeta = {
  id: 'js/unescaped-template-html',
  category: 'xss',
  severity: 'medium',
  confidence: 'medium',
  title: 'Unescaped HTML in a component template',
  description:
    'A Vue (`v-html`), Svelte (`{@html}`) or Astro (`set:html`) template renders a dynamic value as raw HTML. If users can influence the value, their markup and scripts run in the page.',
  cwe: ['CWE-79'],
  owasp: ['A03:2021-Injection'],
  remediation:
    'Render the value as text (`{{ value }}` / `{value}`). When HTML is required, sanitize it with DOMPurify in the binding.',
  references: [
    'https://vuejs.org/guide/best-practices/security.html',
    'https://cwe.mitre.org/data/definitions/79.html',
  ],
  analyzer: ANALYZER_ID,
  falsePositiveNotes:
    'The origin of the value is not tracked from the script into the template. Values sanitized before the binding are still reported.',
};

/** Raw HTML bindings per file extension; the last group is the bound expression. */
const BINDINGS: Record<string, { name: string; pattern: RegExp }> = {
  '.vue': { name: 'v-html', pattern: /\sv-html\s*=\s*(["'])([\s\S]*?)\1/g },
  '.svelte': { name: '{@html}', pattern: /\{@html\s+([^}]*)\}/g },
  '.astro': { name: 'set:html', pattern: /\sset:html\s*=\s*\{([^}]*)\}/g },
};

/** Constants, translations by fixed key, and values sanitized in the binding. */
const SAFE = /^(['"`])(?:(?!\1|\$\{)[\s\S])*\1$|^\$?t\(\s*['"][^'"]*['"]\s*\)$|purify|sanitize|escapeHtml/i;

const extension = (file: string) => path.posix.extname(file).toLowerCase();

export function checkTemplate(text: string, ext: string): Array<{ line: number; expression: string }> {
  const binding = BINDINGS[ext];
  if (!binding) return [];
  // Blank out comments but keep line numbers.
  const source = text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, ' '));
  return [...source.matchAll(binding.pattern)].flatMap((m) => {
    const expression = m[m.length - 1]!.trim();
    if (!expression || SAFE.test(expression)) return [];
    const at = m.index + (m[0].length - m[0].trimStart().length);
    return [{ line: source.slice(0, at).split('\n').length, expression }];
  });
}

/**
 * Checks raw HTML bindings in the markup of single-file components. The JavaScript analyzer
 * covers their scripts.
 */
export const templateAnalyzer: Analyzer = {
  id: ANALYZER_ID,
  title: 'Component template checks',
  rules: [RULE],
  isEnabled: (config) => (config.analysis.staticAnalysis ? true : 'analysis.staticAnalysis is disabled'),

  async run(ctx: AnalyzerContext): Promise<Finding[]> {
    const files = ctx.files.filter((f) => extension(f.relPath) in BINDINGS);
    if (!ctx.isRuleEnabled(RULE.id)) {
      ctx.coverage.ruleSkipped(RULE.id, ANALYZER_ID, 'disabled by configuration');
      return [];
    }
    if (files.length === 0) {
      ctx.coverage.ruleSkipped(RULE.id, ANALYZER_ID, 'no Vue, Svelte or Astro files in scope');
      return [];
    }
    ctx.coverage.ruleExecuted(RULE.id, ANALYZER_ID);
    const results = await mapLimit(
      files,
      ctx.concurrency,
      async (file) => {
        try {
          const text = await readFile(file.absPath, 'utf8');
          const ext = extension(file.relPath);
          return checkTemplate(text, ext).map(({ line, expression }) =>
            createFinding({
              rule: RULE,
              location: { file: file.relPath, line, column: 1 },
              evidence: {
                message: `${BINDINGS[ext]!.name} renders \`${expression.slice(0, 80)}\` without escaping.`,
                snippet: (text.split('\n')[line - 1] ?? '').trim().slice(0, 240),
              },
              key: expression,
            }),
          );
        } catch (err) {
          ctx.coverage.failure({ analyzer: ANALYZER_ID, file: file.relPath, message: errorMessage(err) });
          return [];
        }
      },
      ctx.signal,
    );
    return results.flat();
  },
};
