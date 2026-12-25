import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { allRules } from '../../analyzers/index.js';
import { customRuleMeta } from '../../analyzers/js/custom.js';
import type { CustomRule } from '../../config/custom-rules.js';
import { loadConfig } from '../../config/load.js';
import { EXIT_CODES, UsageError, errorMessage } from '../../core/errors.js';
import { scan } from '../../core/scanner.js';
import type { RuleMeta } from '../../core/types.js';
import { findProjectRoot, readManifest } from '../../discovery/project.js';
import { sanitizeForTerminal } from '../../reporting/sanitize.js';

export interface RulesOptions {
  json?: boolean;
  test?: boolean;
  config?: string;
  allowConfigExec?: boolean;
}

export interface RulesIO {
  stdout: NodeJS.WriteStream;
  stderr?: NodeJS.WriteStream;
  cwd?: string;
}

export async function rulesCommand(
  ruleId: string | undefined,
  opts: RulesOptions,
  io: RulesIO,
): Promise<number> {
  const custom = await projectCustomRules(opts, io);
  if (opts.test) return testCustomRules(custom ?? [], ruleId, io);

  const rules: RuleMeta[] = [...allRules(), ...(custom ?? []).map(customRuleMeta)];
  if (ruleId) {
    const rule = rules.find((r) => r.id === ruleId);
    if (!rule)
      throw new UsageError(
        `Unknown rule "${sanitizeForTerminal(ruleId)}". Run \`taintscan rules\` to list rules.`,
      );
    if (opts.json) {
      io.stdout.write(`${JSON.stringify(rule, null, 2)}\n`);
      return EXIT_CODES.ok;
    }
    const lines = [
      `${rule.id} — ${rule.title}`,
      '',
      rule.description,
      '',
      `Severity:    ${rule.severity}`,
      `Confidence:  ${rule.confidence}`,
      `Category:    ${rule.category}`,
      `Analyzer:    ${rule.analyzer}`,
      `CWE:         ${rule.cwe.join(', ') || '—'}`,
      `OWASP:       ${rule.owasp.join(', ') || '—'}`,
      ...(rule.frameworks?.length ? [`Frameworks:  ${rule.frameworks.join(', ')}`] : []),
      ...(rule.requiresNetwork ? ['Network:     requires --online'] : []),
      '',
      `Remediation: ${rule.remediation}`,
      ...(rule.falsePositiveNotes ? ['', `Known false positives: ${rule.falsePositiveNotes}`] : []),
      '',
      'References:',
      ...rule.references.map((r) => `  ${r}`),
    ];
    io.stdout.write(`${sanitizeForTerminal(lines.join('\n'))}\n`);
    return EXIT_CODES.ok;
  }
  if (opts.json) {
    io.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
    return EXIT_CODES.ok;
  }
  const width = Math.max(...rules.map((r) => r.id.length)) + 2;
  const lines = [`${'RULE'.padEnd(width)}${'SEVERITY'.padEnd(10)}TITLE`];
  for (const r of rules) lines.push(`${r.id.padEnd(width)}${r.severity.padEnd(10)}${r.title}`);
  const n = custom?.length ?? 0;
  lines.push(
    '',
    `${rules.length} rules${n ? ` (${n} custom)` : ''}. Run \`taintscan rules <id>\` for details.`,
  );
  io.stdout.write(`${sanitizeForTerminal(lines.join('\n'))}\n`);
  return EXIT_CODES.ok;
}

/**
 * Custom rules from the project's config. When listing, a config that cannot be
 * loaded is reported and built-in rules are still shown; `--test` requires it.
 */
async function projectCustomRules(opts: RulesOptions, io: RulesIO): Promise<CustomRule[] | undefined> {
  const cwd = io.cwd ?? process.cwd();
  try {
    const root = findProjectRoot(cwd);
    const { config } = await loadConfig(root, {
      ...(opts.config ? { configPath: path.resolve(cwd, opts.config) } : {}),
      allowConfigExec: !!opts.allowConfigExec,
    });
    return config.rules.custom;
  } catch (err) {
    if (opts.test) throw err;
    io.stderr?.write(`taintscan: custom rules not loaded: ${errorMessage(err)}\n`);
    return undefined;
  }
}

/**
 * Runs each custom rule's embedded examples: every `vulnerable` example must
 * produce at least one finding of that rule, every `safe` example none. Each
 * example is scanned as `src/index.ts` of a throwaway project that declares the
 * real project's dependencies (so framework detection matches).
 */
async function testCustomRules(rules: CustomRule[], only: string | undefined, io: RulesIO): Promise<number> {
  const selected = only ? rules.filter((r) => r.id === only) : rules;
  if (only && !selected.length)
    throw new UsageError(`No custom rule "${sanitizeForTerminal(only)}" in the project configuration.`);
  if (!selected.length) {
    io.stdout.write('No custom rules are configured (rules.custom in taintscan.config.json).\n');
    return EXIT_CODES.ok;
  }
  const root = findProjectRoot(io.cwd ?? process.cwd());
  const manifest = readManifest(root);
  const dependencies = { ...manifest?.devDependencies, ...manifest?.dependencies };
  let failed = 0;
  const lines: string[] = [];
  for (const rule of selected) {
    const cases = [
      ...(rule.tests?.vulnerable ?? []).map((code, i) => ({
        code,
        expect: 'finding' as const,
        name: `vulnerable example ${i + 1}`,
      })),
      ...(rule.tests?.safe ?? []).map((code, i) => ({
        code,
        expect: 'none' as const,
        name: `safe example ${i + 1}`,
      })),
    ];
    if (!cases.length) {
      lines.push(`- ${rule.id}: no tests (add tests.vulnerable / tests.safe)`);
      continue;
    }
    const problems: string[] = [];
    for (const c of cases) {
      const n = await countFindings(rule, c.code, dependencies);
      if (c.expect === 'finding' && n === 0) problems.push(`${c.name}: expected a finding, got none`);
      if (c.expect === 'none' && n > 0) problems.push(`${c.name}: expected no findings, got ${n}`);
    }
    if (problems.length) {
      failed++;
      lines.push(`✖ ${rule.id}: ${problems.length} of ${cases.length} failed`);
      for (const p of problems) lines.push(`    ${p}`);
    } else lines.push(`✔ ${rule.id}: ${cases.length} passed`);
  }
  lines.push('', failed ? `${failed} rule(s) failed their tests.` : 'All custom rule tests passed.');
  io.stdout.write(`${sanitizeForTerminal(lines.join('\n'))}\n`);
  return failed ? EXIT_CODES.findings : EXIT_CODES.ok;
}

async function countFindings(
  rule: CustomRule,
  code: string,
  dependencies: Record<string, string>,
): Promise<number> {
  const dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'taintscan-rule-')));
  try {
    const definition: Partial<CustomRule> = { ...rule };
    delete definition.tests;
    writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'taintscan-rule-test', private: true, dependencies }),
    );
    writeFileSync(
      path.join(dir, 'taintscan.config.json'),
      JSON.stringify({ rules: { custom: [definition] } }),
    );
    mkdirSync(path.join(dir, 'src'));
    writeFileSync(path.join(dir, 'src', 'index.ts'), code);
    const result = await scan({ cwd: dir, useCache: false });
    return result.findings.filter((f) => f.ruleId === rule.id).length;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
