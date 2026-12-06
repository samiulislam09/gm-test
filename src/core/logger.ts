import { sanitizeForTerminal } from '../reporting/sanitize.js';

export interface Logger {
  info(msg: string): void;
  verbose(msg: string): void;
  warn(msg: string): void;
  error(msg: string): void;
}

export interface LoggerOptions {
  verbose: boolean;
  quiet: boolean;
  /** Diagnostics go to stderr so stdout stays clean for machine-readable reports. */
  stream?: NodeJS.WritableStream;
}

export function createLogger(opts: LoggerOptions): Logger {
  const out = opts.stream ?? process.stderr;
  const write = (prefix: string, msg: string) => out.write(`${prefix}${sanitizeForTerminal(msg)}\n`);
  return {
    info: (m) => !opts.quiet && write('', m),
    verbose: (m) => opts.verbose && write('[verbose] ', m),
    warn: (m) => write('warning: ', m),
    error: (m) => write('error: ', m),
  };
}

export const silentLogger: Logger = {
  info: () => undefined,
  verbose: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};
