import { isPlaceholder } from '../secrets/redact.js';
import { CONFIG_RULES as R } from './rules.js';
import type { ConfigIssue } from './types.js';

interface Instruction {
  keyword: string;
  args: string;
  line: number;
  raw: string;
}

/** Parses Dockerfile instructions, joining `\` continuations and skipping comments. */
export function parseDockerfile(text: string): Instruction[] {
  const lines = text.split(/\r?\n/);
  const out: Instruction[] = [];
  let buf = '';
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (!buf && /^\s*#/.test(line)) continue;
    if (!buf) start = i + 1;
    const trimmed = line.replace(/\s+$/, '');
    if (trimmed.endsWith('\\')) {
      buf += `${trimmed.slice(0, -1)} `;
      continue;
    }
    buf += trimmed;
    const m = /^\s*([A-Za-z]+)\s*(.*)$/.exec(buf);
    if (m) out.push({ keyword: m[1]!.toUpperCase(), args: m[2]!.trim(), line: start, raw: buf.trim() });
    buf = '';
  }
  return out;
}

const SECRET_NAME = /(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)/i;

export function checkDockerfile(text: string, hasDockerignore: boolean): ConfigIssue[] {
  const issues: ConfigIssue[] = [];
  const instrs = parseDockerfile(text);
  const stageNames = new Set<string>();
  let finalStageStart = 0;
  instrs.forEach((ins, i) => {
    if (ins.keyword === 'FROM') {
      finalStageStart = i;
      const parts = ins.args.split(/\s+/).filter((p) => !p.startsWith('--'));
      const image = parts[0] ?? '';
      const alias = /\bAS\s+(\S+)/i.exec(ins.args)?.[1];
      if (image && image !== 'scratch' && !stageNames.has(image) && !image.includes('$')) {
        const hasDigest = image.includes('@sha256:');
        const tag = image.includes(':') ? image.slice(image.lastIndexOf(':') + 1) : undefined;
        if (!hasDigest && (!tag || tag === 'latest' || tag.includes('/'))) {
          issues.push({
            rule: R.dockerUnpinned,
            line: ins.line,
            snippet: ins.raw,
            message: `Base image "${image}" is not pinned to a version.`,
          });
        }
      }
      if (alias) stageNames.add(alias);
    }
  });

  const finalStage = instrs.slice(finalStageStart);
  const fromFinal = finalStage[0];
  const users = finalStage.filter((i) => i.keyword === 'USER');
  const lastUser = users[users.length - 1];
  const nonrootBase = fromFinal ? /nonroot|distroless.*:nonroot|chainguard/i.test(fromFinal.args) : false;
  if (
    fromFinal &&
    !/^scratch\b/i.test(fromFinal.args.split(/\s+/).filter((p) => !p.startsWith('--'))[0] ?? '')
  ) {
    if (!lastUser && !nonrootBase) {
      issues.push({
        rule: R.dockerRoot,
        line: fromFinal.line,
        snippet: fromFinal.raw,
        message: 'The final stage never sets a non-root USER.',
      });
    } else if (lastUser && /^(root|0)(:|$)/.test(lastUser.args.trim())) {
      issues.push({
        rule: R.dockerRoot,
        line: lastUser.line,
        snippet: lastUser.raw,
        message: 'The final stage switches to the root user.',
      });
    }
  }

  for (const ins of instrs) {
    if (ins.keyword === 'ADD' && /\bhttps?:\/\//i.test(ins.args) && !/--checksum=/.test(ins.args)) {
      issues.push({
        rule: R.dockerAddUrl,
        line: ins.line,
        snippet: ins.raw,
        message: 'ADD fetches a remote URL without a checksum.',
      });
    }
    if (ins.keyword === 'RUN' && /\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/.test(ins.args)) {
      issues.push({
        rule: R.dockerCurlPipe,
        line: ins.line,
        snippet: ins.raw,
        message: 'A downloaded script is piped straight into a shell.',
      });
    }
    if (ins.keyword === 'ENV' || ins.keyword === 'ARG') {
      // `ENV KEY=value KEY2=value2`, legacy `ENV KEY value`, and `ARG KEY[=default]`.
      const pairs: Array<[string, string | undefined]> =
        !ins.args.includes('=') && ins.keyword === 'ENV'
          ? [[ins.args.split(/\s+/)[0]!, ins.args.split(/\s+/).slice(1).join(' ')]]
          : [...ins.args.matchAll(/([A-Za-z_]\w*)(?:=("[^"]*"|'[^']*'|\S*))?/g)].map(
              (m) => [m[1]!, m[2]] as [string, string | undefined],
            );
      for (const [key, value] of pairs) {
        if (!key || !SECRET_NAME.test(key) || /_(FILE|PATH|NAME|URL|ID)$/i.test(key)) continue;
        const v = (value ?? '').replace(/^["']|["']$/g, '');
        if (ins.keyword === 'ENV' && v && !v.startsWith('$') && !isPlaceholder(v)) {
          issues.push({
            rule: R.dockerSecret,
            line: ins.line,
            snippet: ins.raw.replace(v, '[REDACTED]'),
            message: `ENV ${key} contains a literal credential.`,
          });
        } else if (ins.keyword === 'ARG') {
          issues.push({
            rule: R.dockerSecret,
            line: ins.line,
            snippet: ins.raw.replace(v || '\u0000', '[REDACTED]'),
            message: `Build argument ${key} looks like a secret; build args are recorded in image history.`,
            severity: 'medium',
          });
        }
      }
    }
    if (ins.keyword === 'EXPOSE' && /(^|\s)22(\/tcp)?(\s|$)/.test(ins.args)) {
      issues.push({ rule: R.dockerSsh, line: ins.line, snippet: ins.raw, message: 'Port 22 is exposed.' });
    }
    if (
      ins.keyword === 'COPY' &&
      !hasDockerignore &&
      /(^|\s)\.\s+\S+\s*$/.test(ins.args.replace(/--\S+/g, ''))
    ) {
      issues.push({
        rule: R.dockerCopyAll,
        line: ins.line,
        snippet: ins.raw,
        message: 'COPY . copies the entire build context and there is no .dockerignore.',
      });
    }
  }
  return issues;
}
