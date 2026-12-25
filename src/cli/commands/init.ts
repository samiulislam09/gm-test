import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { CONFIG_FILENAMES, findConfigFile } from '../../config/load.js';
import { EXIT_CODES, UsageError } from '../../core/errors.js';
import { detectProject, findProjectRoot } from '../../discovery/project.js';

export interface InitOptions {
  force?: boolean;
  script?: boolean;
}

export function initialConfig(): Record<string, unknown> {
  return {
    scan: {
      include: ['**/*'],
      exclude: [],
      maxFileSize: 1048576,
    },
    analysis: {
      staticAnalysis: true,
      taintAnalysis: true,
      dependencyAnalysis: true,
      secretDetection: true,
      configAnalysis: true,
      online: false,
    },
    rules: {
      disable: [],
      severity: {},
    },
    report: {
      format: 'terminal',
      severityThreshold: 'low',
      failOn: 'high',
    },
    ignore: [],
  };
}

export async function initCommand(
  opts: InitOptions,
  io: { cwd: string; stdout: NodeJS.WriteStream },
): Promise<number> {
  const root = findProjectRoot(io.cwd);
  const existing = findConfigFile(root);
  const target = path.join(root, CONFIG_FILENAMES[0]);
  if (existing && !opts.force) {
    throw new UsageError(`${path.relative(root, existing)} already exists. Use --force to overwrite it.`);
  }
  const project = detectProject(root);
  writeFileSync(target, `${JSON.stringify(initialConfig(), null, 2)}\n`);
  io.stdout.write(`Created ${path.relative(io.cwd, target) || target}\n`);

  const gitignore = path.join(root, '.gitignore');
  if (existsSync(gitignore)) {
    const text = readFileSync(gitignore, 'utf8');
    if (!/^\/?\.taintscan\/?\s*$/m.test(text)) {
      writeFileSync(gitignore, `${text.endsWith('\n') || text === '' ? text : `${text}\n`}.taintscan/\n`);
      io.stdout.write('Added .taintscan/ (local cache) to .gitignore\n');
    }
  }

  if (opts.script) {
    const pkgFile = path.join(root, 'package.json');
    if (!existsSync(pkgFile)) throw new UsageError('--script requires a package.json in the project root.');
    const raw = readFileSync(pkgFile, 'utf8');
    const pkg = JSON.parse(raw) as { scripts?: Record<string, string> };
    pkg.scripts ??= {};
    if (pkg.scripts.security && pkg.scripts.security !== 'taintscan test') {
      io.stdout.write(
        `package.json already has a "security" script (${pkg.scripts.security}); left unchanged.\n`,
      );
    } else {
      pkg.scripts.security = 'taintscan test';
      const indent = /^(\s+)"/m.exec(raw)?.[1] ?? '  ';
      writeFileSync(pkgFile, `${JSON.stringify(pkg, null, indent)}\n`);
      io.stdout.write(
        'Added "security": "taintscan test" to package.json scripts (run with `npm run security`)\n',
      );
    }
  }
  if (project.frameworks.length) io.stdout.write(`Detected frameworks: ${project.frameworks.join(', ')}\n`);
  io.stdout.write('Next: run `taintscan test`\n');
  return EXIT_CODES.ok;
}
