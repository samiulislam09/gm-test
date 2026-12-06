import { allRules } from '../../analyzers/index.js';
import { EXIT_CODES, UsageError } from '../../core/errors.js';
import { sanitizeForTerminal } from '../../reporting/sanitize.js';

export async function rulesCommand(
  ruleId: string | undefined,
  opts: { json?: boolean },
  io: { stdout: NodeJS.WriteStream },
): Promise<number> {
  const rules = allRules();
  if (ruleId) {
    const rule = rules.find((r) => r.id === ruleId);
    if (!rule)
      throw new UsageError(`Unknown rule "${sanitizeForTerminal(ruleId)}". Run \`gm rules\` to list rules.`);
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
    io.stdout.write(`${lines.join('\n')}\n`);
    return EXIT_CODES.ok;
  }
  if (opts.json) {
    io.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
    return EXIT_CODES.ok;
  }
  const width = Math.max(...rules.map((r) => r.id.length)) + 2;
  const lines = [`${'RULE'.padEnd(width)}${'SEVERITY'.padEnd(10)}TITLE`];
  for (const r of rules) lines.push(`${r.id.padEnd(width)}${r.severity.padEnd(10)}${r.title}`);
  lines.push('', `${rules.length} rules. Run \`gm rules <id>\` for details.`);
  io.stdout.write(`${lines.join('\n')}\n`);
  return EXIT_CODES.ok;
}
