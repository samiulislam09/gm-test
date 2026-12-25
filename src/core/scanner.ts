import { readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import picomatch from 'picomatch';
import { DiskFileCache, NoopCache, type FileCache } from '../cache/file-cache.js';
import { loadConfig } from '../config/load.js';
import type { GmConfig } from '../config/schema.js';
import { CoverageTracker, type CoverageReport } from '../coverage/tracker.js';
import { discoverFiles } from '../discovery/files.js';
import { changedFiles } from '../discovery/git.js';
import { detectProject, findProjectRoot, type ProjectInfo } from '../discovery/project.js';
import { ENGINE_REVISION, VERSION } from '../version.js';
import type { Analyzer } from './analyzer.js';
import { CancelledError, errorMessage } from './errors.js';
import { dedupeFindings } from './finding.js';
import { sha256 } from './hash.js';
import { silentLogger, type Logger } from './logger.js';
import type { Finding } from './types.js';
import { defaultAnalyzers } from '../analyzers/index.js';

export interface ScanOptions {
  cwd: string;
  configPath?: string;
  allowConfigExec?: boolean;
  /** Only analyze files changed relative to git `changedBase` (default HEAD). */
  changed?: boolean;
  changedBase?: string;
  useCache?: boolean;
  signal?: AbortSignal;
  logger?: Logger;
  analyzers?: Analyzer[];
  /** Applied to the loaded config (CLI flags override file settings). */
  overrideConfig?: (config: GmConfig) => GmConfig;
}

export interface SuppressedFinding {
  finding: Finding;
  reason: string;
}

export interface ScanMeta {
  tool: 'taintscan';
  version: string;
  engine: string;
  startedAt: string;
  durationMs: number;
  root: string;
  projectName: string;
  configFile?: string;
  mode: 'full' | 'changed';
  online: boolean;
  node: string;
  platform: string;
  cache: { enabled: boolean; hits: number; misses: number };
  analyzers: Array<{
    id: string;
    title: string;
    status: 'ran' | 'skipped' | 'failed';
    reason?: string;
    durationMs?: number;
  }>;
}

export interface ScanResult {
  meta: ScanMeta;
  project: ProjectInfo;
  config: GmConfig;
  findings: Finding[];
  suppressed: SuppressedFinding[];
  coverage: CoverageReport;
  warnings: string[];
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const logger = opts.logger ?? silentLogger;
  const signal = opts.signal ?? new AbortController().signal;
  const root = findProjectRoot(opts.cwd);
  logger.verbose(`project root: ${root}`);

  const loaded = await loadConfig(root, {
    ...(opts.configPath ? { configPath: opts.configPath } : {}),
    allowConfigExec: !!opts.allowConfigExec,
  });
  const config = opts.overrideConfig ? opts.overrideConfig(loaded.config) : loaded.config;
  if (loaded.source) logger.verbose(`config: ${loaded.source}`);

  const project = detectProject(root);
  logger.verbose(
    `frameworks: ${project.frameworks.join(', ') || 'none detected'}; package manager: ${project.packageManager}`,
  );

  const onlyPaths = opts.changed ? changedFiles(root, opts.changedBase) : undefined;
  if (onlyPaths) logger.verbose(`--changed: ${onlyPaths.size} changed file(s)`);

  const discovery = discoverFiles({ root, config, ...(onlyPaths ? { onlyPaths } : {}), signal });
  const coverage = new CoverageTracker();
  coverage.registerFiles(discovery.files, discovery.excludedDirectories);
  const inScope = coverage.inScope();
  logger.verbose(`discovered ${discovery.files.length} files (${inScope.length} in scope)`);

  const configHash = sha256(
    JSON.stringify({
      scan: config.scan,
      analysis: config.analysis,
      rules: config.rules,
      frameworks: project.frameworks,
    }),
  );
  const cacheDir = path.join(root, '.taintscan');
  let cache: FileCache = new NoopCache();
  if (opts.useCache !== false) {
    try {
      cache = new DiskFileCache(cacheDir, configHash);
    } catch (err) {
      logger.warn(`cache disabled: ${errorMessage(err)}`);
    }
  }

  const disabled = config.rules.disable;
  const isRuleEnabled = (ruleId: string) =>
    !disabled.some((d) => d === ruleId || (d.endsWith('/*') && ruleId.startsWith(d.slice(0, -1))));

  const concurrency =
    config.analysis.concurrency ?? Math.max(2, Math.min(8, os.availableParallelism?.() ?? os.cpus().length));
  const analyzers = opts.analyzers ?? defaultAnalyzers();
  const metaAnalyzers: ScanMeta['analyzers'] = [];
  const rawFindings: Finding[] = [];

  for (const analyzer of analyzers) {
    if (signal.aborted) throw new CancelledError();
    const enabled = analyzer.isEnabled(config);
    if (enabled !== true) {
      for (const r of analyzer.rules) coverage.ruleSkipped(r.id, analyzer.id, enabled);
      metaAnalyzers.push({ id: analyzer.id, title: analyzer.title, status: 'skipped', reason: enabled });
      continue;
    }
    const t0 = Date.now();
    try {
      const found = await analyzer.run({
        project,
        config,
        files: inScope,
        coverage,
        logger,
        signal,
        cache,
        isRuleEnabled,
        concurrency,
      });
      rawFindings.push(...found);
      metaAnalyzers.push({
        id: analyzer.id,
        title: analyzer.title,
        status: 'ran',
        durationMs: Date.now() - t0,
      });
    } catch (err) {
      if (err instanceof CancelledError) throw err;
      const message = errorMessage(err);
      logger.warn(`analyzer ${analyzer.id} failed: ${message}`);
      coverage.failure({ analyzer: analyzer.id, message });
      for (const r of analyzer.rules) coverage.ruleSkipped(r.id, analyzer.id, `analyzer failed: ${message}`);
      metaAnalyzers.push({
        id: analyzer.id,
        title: analyzer.title,
        status: 'failed',
        reason: message,
        durationMs: Date.now() - t0,
      });
    }
  }

  // Apply severity overrides from config.
  for (const f of rawFindings) {
    const override = config.rules.severity[f.ruleId];
    if (override) f.severity = override;
  }

  const deduped = dedupeFindings(rawFindings);
  const { kept, suppressed } = applySuppressions(deduped, config, root);

  if (cache instanceof DiskFileCache) {
    try {
      cache.save();
    } catch (err) {
      logger.verbose(`could not save cache: ${errorMessage(err)}`);
    }
  }

  const meta: ScanMeta = {
    tool: 'taintscan',
    version: VERSION,
    engine: ENGINE_REVISION,
    startedAt: new Date(started).toISOString(),
    durationMs: Date.now() - started,
    root,
    projectName: project.name,
    mode: opts.changed ? 'changed' : 'full',
    online: config.analysis.online,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    cache: { enabled: cache.enabled, ...cache.stats() },
    analyzers: metaAnalyzers,
  };
  if (loaded.source) meta.configFile = path.relative(root, loaded.source) || loaded.source;

  return {
    meta,
    project,
    config,
    findings: kept,
    suppressed,
    coverage: coverage.build(),
    warnings: discovery.warnings,
  };
}

const INLINE_IGNORE = /(?:taintscan|gmtest)-ignore(-next-line|-line)?(?:\s+([\w/*.,-]+))?/;

/**
 * Suppressions come from two places, both of which must give a reason or rule:
 *  - config `ignore` entries (by fingerprint, rule and/or path glob);
 *  - inline comments: `// taintscan-ignore-next-line js/sql-injection -- reason`.
 * Suppressed findings are kept in the report for auditability.
 */
function applySuppressions(
  findings: Finding[],
  config: GmConfig,
  root: string,
): { kept: Finding[]; suppressed: SuppressedFinding[] } {
  const kept: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];
  const lineCache = new Map<string, string[] | null>();
  const linesOf = (file: string) => {
    if (!lineCache.has(file)) {
      try {
        lineCache.set(file, readFileSync(path.join(root, file), 'utf8').split(/\r?\n/));
      } catch {
        lineCache.set(file, null);
      }
    }
    return lineCache.get(file);
  };
  const ignoreMatchers = config.ignore.map((e) => ({
    ...e,
    pathMatch: e.path ? picomatch(e.path, { dot: true }) : undefined,
  }));

  for (const f of findings) {
    const entry = ignoreMatchers.find(
      (e) =>
        (!e.fingerprint || e.fingerprint === f.fingerprint) &&
        (!e.ruleId || e.ruleId === f.ruleId) &&
        (!e.pathMatch || e.pathMatch(f.location.file)) &&
        (e.fingerprint || e.ruleId || e.path),
    );
    if (entry) {
      suppressed.push({ finding: f, reason: `config ignore: ${entry.reason}` });
      continue;
    }
    const lines = linesOf(f.location.file);
    const same = lines?.[f.location.line - 1] ?? '';
    const prev = lines?.[f.location.line - 2] ?? '';
    const check = (text: string, nextLine: boolean) => {
      const m = INLINE_IGNORE.exec(text);
      if (!m) return false;
      if (nextLine !== (m[1] === '-next-line')) return false;
      return (
        !m[2] ||
        m[2]
          .split(',')
          .some((r) => r === f.ruleId || (r.endsWith('*') && f.ruleId.startsWith(r.slice(0, -1))))
      );
    };
    if (check(same, false) || check(prev, true)) {
      suppressed.push({ finding: f, reason: 'inline taintscan-ignore comment' });
      continue;
    }
    kept.push(f);
  }
  return { kept, suppressed };
}
