import path from 'node:path';
import { loadConfig } from '../../config/load.js';
import { EXIT_CODES } from '../../core/errors.js';
import { findProjectRoot } from '../../discovery/project.js';

export async function configCommand(
  opts: { config?: string; allowConfigExec?: boolean },
  io: { cwd: string; stdout: NodeJS.WriteStream },
): Promise<number> {
  const root = findProjectRoot(io.cwd);
  const loaded = await loadConfig(root, {
    ...(opts.config ? { configPath: path.resolve(io.cwd, opts.config) } : {}),
    allowConfigExec: !!opts.allowConfigExec,
  });
  io.stdout.write(`# Project root: ${root}\n`);
  io.stdout.write(
    `# Config file:  ${loaded.source ? path.relative(root, loaded.source) : '(none — using defaults)'}\n`,
  );
  io.stdout.write(`# Status:       valid\n`);
  io.stdout.write(`${JSON.stringify(loaded.config, null, 2)}\n`);
  return EXIT_CODES.ok;
}
