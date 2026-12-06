/** Error raised for invalid user input (bad flags, invalid config). Maps to exit code 2. */
export class UsageError extends Error {
  override readonly name = 'UsageError';
}

/** Raised when the scan is cancelled (SIGINT / AbortSignal). Maps to exit code 130. */
export class CancelledError extends Error {
  override readonly name = 'CancelledError';
  constructor() {
    super('Scan cancelled');
  }
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export const EXIT_CODES = {
  ok: 0,
  findings: 1,
  usage: 2,
  internal: 3,
  cancelled: 130,
} as const;
