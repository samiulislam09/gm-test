import { Command, CommanderError, Option } from 'commander';
import { REPORT_FORMATS } from '../config/schema.js';
import { CancelledError, EXIT_CODES, UsageError, errorMessage } from '../core/errors.js';
import { CONFIDENCES, SEVERITIES } from '../core/types.js';
import { VERSION } from '../version.js';
import { configCommand } from './commands/config.js';
import { initCommand } from './commands/init.js';
import { reportCommand } from './commands/report.js';
import { rulesCommand } from './commands/rules.js';
import { testCommand } from './commands/test.js';
import { versionCommand } from './commands/version.js';

/** Information passed from the `bin/taintscan.js` launcher about which installation is running. */
export interface LauncherInfo {
  /** Package root of the executable the user invoked (global or local). */
  invokedFrom: string;
  /** Package root actually running. */
  runningFrom: string;
  /** True when a global `taintscan` delegated to the project's local installation. */
  delegated: boolean;
  /** True when local resolution was disabled with --no-local / TAINTSCAN_NO_LOCAL=1. */
  localDisabled: boolean;
}

export interface RunContext {
  launcher?: LauncherInfo;
  cwd?: string;
  stdout?: NodeJS.WriteStream;
  stderr?: NodeJS.WriteStream;
}

/** CLI entry. Returns the process exit code instead of exiting, so it is testable. */
export async function run(argv: string[], rc: RunContext = {}): Promise<number> {
  const stdout = rc.stdout ?? process.stdout;
  const stderr = rc.stderr ?? process.stderr;
  const cwd = rc.cwd ?? process.cwd();
  let exitCode: number = EXIT_CODES.ok;

  const program = new Command()
    .name('taintscan')
    .description(
      'taintscan — zero-AI, local-first application security testing for JavaScript and TypeScript.',
    )
    .version(VERSION, '-V, --version', 'print the taintscan version')
    .showHelpAfterError('(run `taintscan help` for usage)')
    .configureOutput({ writeOut: (s) => stdout.write(s), writeErr: (s) => stderr.write(s) })
    .exitOverride();

  const severity = (flag: string, desc: string) =>
    new Option(flag, desc).choices(SEVERITIES as unknown as string[]);

  program
    .command('test')
    .description('scan the current project and report security findings')
    .argument('[path]', 'directory inside the project to scan (defaults to the current directory)')
    .option('--full', 'ignore the cache and analyze everything from scratch')
    .option(
      '--changed [base]',
      'only analyze files changed relative to a git ref (default: HEAD) plus untracked files',
    )
    .option(
      '--strict',
      'fail on any finding (low and above, any confidence) and on analysis failures/timeouts',
    )
    .addOption(
      new Option(
        '--fail-on-confidence <level>',
        'findings below this confidence do not fail the run (default: medium)',
      ).choices(CONFIDENCES as unknown as string[]),
    )
    .addOption(severity('--severity <level>', 'hide findings below this severity'))
    .addOption(
      severity(
        '--fail-on <level>',
        'exit with code 1 when findings at/above this severity exist (default: high)',
      ),
    )
    .addOption(
      new Option('--format <format>', 'report format').choices(REPORT_FORMATS as unknown as string[]),
    )
    .addOption(new Option('--json', 'shorthand for --format json').conflicts(['format', 'sarif', 'html']))
    .addOption(new Option('--sarif', 'shorthand for --format sarif').conflicts(['format', 'html']))
    .addOption(new Option('--html', 'shorthand for --format html').conflicts(['format']))
    .option('-o, --output <path>', 'write the report to this file or directory')
    .option('-c, --config <path>', 'path to a taintscan config file')
    .option('--allow-config-exec', 'allow loading taintscan.config.js/.ts (executes code from the project)')
    .option('--online', 'enable network lookups (OSV vulnerability database) for dependency analysis')
    .addOption(
      new Option('--offline', 'disable all network lookups, even if the config enables them').conflicts(
        'online',
      ),
    )
    .option('--no-cache', 'do not read or write the local cache (.taintscan/)')
    .option('--no-color', 'disable colored output')
    .option('-v, --verbose', 'verbose output: full traces, all coverage notes, version resolution')
    .option('-q, --quiet', 'only print the report')
    .action(async (pathArg: string | undefined, opts) => {
      const { json, sarif, html, ...rest } = opts as { json?: boolean; sarif?: boolean; html?: boolean };
      const shorthand = json ? 'json' : sarif ? 'sarif' : html ? 'html' : undefined;
      exitCode = await testCommand(
        { ...rest, ...(shorthand ? { format: shorthand } : {}), path: pathArg },
        { cwd, stdout, stderr, ...(rc.launcher ? { launcher: rc.launcher } : {}) },
      );
    });

  program
    .command('init')
    .description('create a taintscan.config.json in the project root')
    .option('--force', 'overwrite an existing config file')
    .option('--script', 'add a "security": "taintscan test" script to package.json')
    .action(async (opts) => {
      exitCode = await initCommand(opts, { cwd, stdout });
    });

  program
    .command('rules')
    .description('list available security rules, or show one rule in detail')
    .argument('[ruleId]', 'rule to describe')
    .option('--json', 'output as JSON')
    .option('--test', "run custom rules' embedded examples (tests.vulnerable / tests.safe)")
    .option('-c, --config <path>', 'path to a taintscan config file (for custom rules)')
    .option('--allow-config-exec', 'allow loading taintscan.config.js/.ts (executes code from the project)')
    .action(async (ruleId: string | undefined, opts) => {
      exitCode = await rulesCommand(ruleId, opts, { stdout, stderr, cwd });
    });

  program
    .command('config')
    .description('validate and print the resolved configuration')
    .option('-c, --config <path>', 'path to a taintscan config file')
    .option('--allow-config-exec', 'allow loading taintscan.config.js/.ts (executes code from the project)')
    .action(async (opts) => {
      exitCode = await configCommand(opts, { cwd, stdout });
    });

  program
    .command('report')
    .description('re-render the last scan (saved in .taintscan/last-scan.json) in another format')
    .addOption(
      new Option('--format <format>', 'report format')
        .choices(REPORT_FORMATS as unknown as string[])
        .default('terminal'),
    )
    .option('-i, --input <file>', 'saved scan to render')
    .option('-o, --output <path>', 'write the report to this file or directory')
    .addOption(severity('--severity <level>', 'hide findings below this severity'))
    .addOption(severity('--fail-on <level>', 'severity that marks the report as failed'))
    .addOption(
      new Option('--fail-on-confidence <level>', 'findings below this confidence do not fail').choices(
        CONFIDENCES as unknown as string[],
      ),
    )
    .option('--strict', 'treat analysis failures as failures')
    .option('--no-color', 'disable colored output')
    .option('-v, --verbose', 'show full traces and coverage notes')
    .action(async (opts) => {
      exitCode = await reportCommand(opts, { cwd, stdout });
    });

  program
    .command('version')
    .description('print version and installation details')
    .option('--json', 'output as JSON')
    .action(async (opts) => {
      exitCode = await versionCommand(opts, { stdout, ...(rc.launcher ? { launcher: rc.launcher } : {}) });
    });

  try {
    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (
        err.code === 'commander.helpDisplayed' ||
        err.code === 'commander.version' ||
        err.code === 'commander.help'
      )
        return EXIT_CODES.ok;
      return EXIT_CODES.usage;
    }
    if (err instanceof CancelledError) {
      stderr.write('taintscan: scan cancelled\n');
      return EXIT_CODES.cancelled;
    }
    if (err instanceof UsageError) {
      stderr.write(`taintscan: ${err.message}\n`);
      return EXIT_CODES.usage;
    }
    stderr.write(`taintscan: internal error: ${errorMessage(err)}\n`);
    if ((process.env.TAINTSCAN_DEBUG || process.env.GMTEST_DEBUG) && err instanceof Error && err.stack)
      stderr.write(`${err.stack}\n`);
    else
      stderr.write(
        'Set TAINTSCAN_DEBUG=1 for a stack trace, and please report this at the project issue tracker.\n',
      );
    return EXIT_CODES.internal;
  }
}
