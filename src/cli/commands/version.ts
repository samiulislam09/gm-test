import { EXIT_CODES } from '../../core/errors.js';
import { ENGINE_REVISION, PACKAGE_ROOT, VERSION } from '../../version.js';
import type { LauncherInfo } from '../main.js';

export async function versionCommand(
  opts: { json?: boolean },
  io: { stdout: NodeJS.WriteStream; launcher?: LauncherInfo },
): Promise<number> {
  const info = {
    version: VERSION,
    engine: ENGINE_REVISION,
    installation: PACKAGE_ROOT,
    invokedFrom: io.launcher?.invokedFrom ?? PACKAGE_ROOT,
    delegatedToLocal: io.launcher?.delegated ?? false,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
  };
  if (opts.json) {
    io.stdout.write(`${JSON.stringify(info, null, 2)}\n`);
  } else {
    io.stdout.write(
      [
        `taintscan ${info.version}`,
        `  installation: ${info.installation}${info.delegatedToLocal ? ' (project-local; delegated from global)' : ''}`,
        ...(info.delegatedToLocal ? [`  invoked via:  ${info.invokedFrom}`] : []),
        `  node:         ${info.node} (${info.platform})`,
      ].join('\n') + '\n',
    );
  }
  return EXIT_CODES.ok;
}
