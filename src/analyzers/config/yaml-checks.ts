import {
  LineCounter,
  isMap,
  isScalar,
  isSeq,
  parseDocument,
  type Document,
  type Node,
  type Pair,
  type YAMLMap,
} from 'yaml';
import { CONFIG_RULES as R } from './rules.js';
import type { ConfigIssue } from './types.js';

interface Yaml {
  doc: Document.Parsed;
  lines: LineCounter;
  text: string;
}

export function parseYaml(text: string): Yaml {
  const lines = new LineCounter();
  const doc = parseDocument(text, {
    lineCounter: lines,
    keepSourceTokens: false,
    uniqueKeys: false,
    prettyErrors: false,
  });
  if (doc.errors.length) throw new Error(`YAML parse error: ${doc.errors[0]!.message.split('\n')[0]}`);
  return { doc, lines, text };
}

function lineOf(y: Yaml, node: Node | Pair | null | undefined): number {
  const range =
    (node as Node | undefined)?.range ?? ((node as Pair | undefined)?.key as Node | undefined)?.range;
  if (!range) return 1;
  return y.lines.linePos(range[0]).line;
}

function lineText(y: Yaml, line: number): string {
  return (y.text.split(/\r?\n/)[line - 1] ?? '').trim();
}

function get(map: unknown, key: string): Node | undefined {
  if (!isMap(map)) return undefined;
  const pair = map.items.find((p) => isScalar(p.key) && String(p.key.value) === key);
  return pair?.value as Node | undefined;
}

function pairOf(map: unknown, key: string): Pair | undefined {
  if (!isMap(map)) return undefined;
  return (map as YAMLMap).items.find((p) => isScalar(p.key) && String(p.key.value) === key) as
    Pair | undefined;
}

function str(n: unknown): string | undefined {
  return isScalar(n) &&
    (typeof n.value === 'string' || typeof n.value === 'number' || typeof n.value === 'boolean')
    ? String(n.value)
    : undefined;
}

// ---------------------------------------------------------------------------
// docker-compose
// ---------------------------------------------------------------------------

const DB_PORTS = new Set([
  '5432',
  '3306',
  '27017',
  '27018',
  '6379',
  '9200',
  '9300',
  '5984',
  '11211',
  '1433',
  '1521',
  '8086',
  '7687',
  '5672',
  '15672',
]);

export function checkCompose(text: string): ConfigIssue[] {
  const y = parseYaml(text);
  const issues: ConfigIssue[] = [];
  const services = get(y.doc.contents, 'services');
  if (!isMap(services)) return issues;
  for (const svc of services.items) {
    const name = str(svc.key) ?? '?';
    const s = svc.value;
    const issue = (rule: ConfigIssue['rule'], node: Node | Pair | undefined, message: string) => {
      const line = lineOf(y, node ?? svc);
      issues.push({ rule, line, snippet: lineText(y, line), message: `Service "${name}": ${message}` });
    };
    const priv = pairOf(s, 'privileged');
    if (priv && str(priv.value) === 'true') issue(R.composePrivileged, priv, 'runs privileged.');
    for (const key of ['network_mode', 'pid', 'ipc']) {
      const p = pairOf(s, key);
      if (p && str(p.value) === 'host')
        issue(R.composeHostNs, p, `uses the host ${key === 'network_mode' ? 'network' : key} namespace.`);
    }
    const volumes = get(s, 'volumes');
    if (isSeq(volumes)) {
      for (const v of volumes.items) {
        const text = str(v) ?? str(get(v, 'source')) ?? '';
        if (text.includes('docker.sock')) issue(R.composeSocket, v as Node, 'mounts the Docker socket.');
      }
    }
    const caps = get(s, 'cap_add');
    if (isSeq(caps)) {
      for (const c of caps.items) {
        const cap = (str(c) ?? '').toUpperCase().replace(/^CAP_/, '');
        if (['SYS_ADMIN', 'NET_ADMIN', 'ALL', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_READ_SEARCH'].includes(cap))
          issue(R.composeCaps, c as Node, `adds capability ${cap}.`);
      }
    }
    const secOpt = get(s, 'security_opt');
    if (isSeq(secOpt)) {
      for (const o of secOpt.items) {
        if (/(seccomp|apparmor)[:=]unconfined/i.test(str(o) ?? ''))
          issue(R.composeCaps, o as Node, `disables confinement (${str(o)}).`);
      }
    }
    const ports = get(s, 'ports');
    if (isSeq(ports)) {
      for (const p of ports.items) {
        const spec = str(p);
        let host: string | undefined;
        let ip: string | undefined;
        let target: string | undefined;
        if (spec) {
          const parts = spec.split(':');
          if (parts.length === 3) [ip, host, target] = parts;
          else if (parts.length === 2) [host, target] = parts;
          else target = parts[0];
        } else if (isMap(p)) {
          target = str(get(p, 'target'));
          host = str(get(p, 'published'));
          ip = str(get(p, 'host_ip'));
        }
        const containerPort = target?.split('/')[0];
        if (
          host &&
          containerPort &&
          DB_PORTS.has(containerPort) &&
          (!ip || ip === '0.0.0.0' || ip === '::')
        ) {
          issue(R.composeDbPort, p as Node, `publishes port ${containerPort} on all interfaces.`);
        }
      }
    }
  }
  return issues;
}

// ---------------------------------------------------------------------------
// GitHub Actions
// ---------------------------------------------------------------------------

/** Contexts an external contributor can control. */
const UNTRUSTED_CONTEXT =
  /\$\{\{\s*[^}]*\b(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|pages\.[^}]*\.page_name|head_commit\.(message|author\.(email|name))|commits\.[^}]*\.(message|author\.(email|name))|discussion\.(title|body)|workflow_run\.(head_branch|head_commit\.message|display_title))|github\.head_ref|inputs\.[\w-]+)[^}]*\}\}/;

export function checkWorkflow(text: string): ConfigIssue[] {
  const y = parseYaml(text);
  const issues: ConfigIssue[] = [];
  const root = y.doc.contents;
  const on = get(root, 'on') ?? get(root, 'true'); // YAML 1.1 parsers may read `on` as boolean true
  const onText = on ? JSON.stringify(on.toJSON()) : '';
  const privileged = /pull_request_target|workflow_run/.test(onText);

  const topPerms = pairOf(root, 'permissions');
  if (topPerms && str(topPerms.value) === 'write-all') {
    issues.push({
      rule: R.ghaPermissions,
      line: lineOf(y, topPerms),
      snippet: lineText(y, lineOf(y, topPerms)),
      message: 'Top-level permissions are write-all.',
    });
  }

  const jobs = get(root, 'jobs');
  let anyJobPerms = false;
  if (isMap(jobs)) {
    for (const job of jobs.items) {
      const jobName = str(job.key) ?? '?';
      const perms = pairOf(job.value, 'permissions');
      if (perms) {
        anyJobPerms = true;
        if (str(perms.value) === 'write-all') {
          issues.push({
            rule: R.ghaPermissions,
            line: lineOf(y, perms),
            snippet: lineText(y, lineOf(y, perms)),
            message: `Job "${jobName}" has write-all permissions.`,
          });
        }
      }
      const steps = get(job.value, 'steps');
      if (!isSeq(steps)) continue;
      for (const step of steps.items) {
        const run = pairOf(step, 'run');
        const runText = run ? str(run.value) : undefined;
        if (run && runText) {
          const m = UNTRUSTED_CONTEXT.exec(runText);
          if (m) {
            // `inputs.*` of workflow_dispatch come from users with write access: lower confidence.
            const fromInputs = m[1]?.startsWith('inputs.');
            const line = lineOf(y, run) + lineOffset(runText, m.index) + (isMultiline(y, run) ? 1 : 0);
            issues.push({
              rule: R.ghaInjection,
              line,
              snippet: lineText(y, line),
              message: `\`${m[0]}\` is interpolated into a shell script in job "${jobName}".`,
              ...(fromInputs ? { confidence: 'low' as const, severity: 'medium' as const } : {}),
            });
          }
        }
        const uses = str(get(step, 'uses'));
        if (uses) {
          const usesPair = pairOf(step, 'uses')!;
          if (uses.startsWith('actions/github-script')) {
            const script = str(get(get(step, 'with'), 'script'));
            const m = script ? UNTRUSTED_CONTEXT.exec(script) : null;
            if (m)
              issues.push({
                rule: R.ghaInjection,
                line: lineOf(y, usesPair),
                snippet: lineText(y, lineOf(y, usesPair)),
                message: `\`${m[0]}\` is interpolated into github-script code in job "${jobName}".`,
              });
          }
          if (privileged && uses.startsWith('actions/checkout')) {
            const ref = str(get(get(step, 'with'), 'ref')) ?? '';
            if (
              /github\.event\.pull_request\.head|github\.head_ref|github\.event\.workflow_run\.head/.test(ref)
            ) {
              issues.push({
                rule: R.ghaPwnRequest,
                line: lineOf(y, usesPair),
                snippet: lineText(y, lineOf(y, usesPair)),
                message: `Job "${jobName}" checks out \`${ref}\` in a privileged (pull_request_target/workflow_run) workflow.`,
              });
            }
          }
          const am = /^([^/@\s]+)\/[^@\s]+@(\S+)$/.exec(uses);
          if (am && !['actions', 'github'].includes(am[1]!) && !/^[0-9a-f]{40}$/.test(am[2]!)) {
            issues.push({
              rule: R.ghaUnpinned,
              line: lineOf(y, usesPair),
              snippet: lineText(y, lineOf(y, usesPair)),
              message: `\`${uses}\` is referenced by a mutable ref.`,
            });
          }
        }
      }
    }
  }
  if (!topPerms && !anyJobPerms) {
    issues.push({
      rule: R.ghaNoPermissions,
      line: 1,
      snippet: lineText(y, 1),
      message: 'No `permissions` block is declared.',
    });
  }
  return issues;
}

function lineOffset(text: string, index: number): number {
  return text.slice(0, index).split('\n').length - 1;
}

function isMultiline(y: Yaml, pair: Pair): boolean {
  const v = pair.value as Node | undefined;
  return !!v && isScalar(v) && (v.type === 'BLOCK_LITERAL' || v.type === 'BLOCK_FOLDED');
}
