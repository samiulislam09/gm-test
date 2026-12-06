import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ZodError } from 'zod';
import { UsageError, errorMessage } from '../core/errors.js';
import { configSchema, type GmConfig } from './schema.js';

export const CONFIG_FILENAMES = [
  'gmtest.config.json',
  'gmtest.config.ts',
  'gmtest.config.mts',
  'gmtest.config.js',
  'gmtest.config.mjs',
  'gmtest.config.cjs',
] as const;

export interface LoadedConfig {
  config: GmConfig;
  /** Absolute path of the config file, or undefined when defaults are used. */
  source?: string;
}

export interface LoadConfigOptions {
  /** Explicit config file path (from `--config`). */
  configPath?: string;
  /**
   * JS/TS config files are code. Loading them executes code from the scanned
   * project, so it requires explicit consent (`--allow-config-exec`).
   */
  allowConfigExec?: boolean;
}

export function findConfigFile(root: string): string | undefined {
  for (const name of CONFIG_FILENAMES) {
    const p = path.join(root, name);
    if (existsSync(p)) return p;
  }
  return undefined;
}

export function formatZodError(err: ZodError, file: string): string {
  const lines = err.issues.map((issue) => {
    const where = issue.path.length ? issue.path.join('.') : '(root)';
    return `  - ${where}: ${issue.message}`;
  });
  return `Invalid gmtest configuration in ${file}:\n${lines.join('\n')}`;
}

export function validateConfig(raw: unknown, file: string): GmConfig {
  const parsed = configSchema.safeParse(raw);
  if (!parsed.success) throw new UsageError(formatZodError(parsed.error, file));
  return parsed.data;
}

export async function loadConfig(root: string, opts: LoadConfigOptions = {}): Promise<LoadedConfig> {
  const file = opts.configPath ? path.resolve(root, opts.configPath) : findConfigFile(root);
  if (!file) return { config: validateConfig({}, '(defaults)') };
  if (!existsSync(file)) throw new UsageError(`Config file not found: ${file}`);

  const display = path.relative(root, file) || file;
  if (file.endsWith('.json')) {
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(file, 'utf8'));
    } catch (err) {
      throw new UsageError(`Could not parse ${display}: ${errorMessage(err)}`);
    }
    return { config: validateConfig(raw, display), source: file };
  }

  if (!opts.allowConfigExec) {
    throw new UsageError(
      `${display} is a JavaScript/TypeScript config file. Loading it would execute code from the scanned ` +
        `project, which gmtest never does implicitly.\n` +
        `  - Re-run with --allow-config-exec if you trust this project, or\n` +
        `  - convert it to gmtest.config.json (run \`gm init\` to generate one).`,
    );
  }
  if (/\.m?ts$/.test(file) && !supportsTypeStripping()) {
    throw new UsageError(
      `${display} requires Node.js >= 22.18 (native TypeScript type stripping). ` +
        `Use gmtest.config.json or gmtest.config.js on this Node.js version.`,
    );
  }
  let mod: { default?: unknown };
  try {
    mod = (await import(pathToFileURL(file).href)) as { default?: unknown };
  } catch (err) {
    throw new UsageError(`Could not load ${display}: ${errorMessage(err)}`);
  }
  const raw = mod.default ?? mod;
  return { config: validateConfig(raw, display), source: file };
}

function supportsTypeStripping(): boolean {
  const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
  return major > 22 || (major === 22 && minor >= 18);
}

/** Helper for `gmtest.config.ts` authors: gives type checking with no runtime effect. */
export function defineConfig<T extends Record<string, unknown>>(config: T): T {
  return config;
}
