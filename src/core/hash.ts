import { createHash } from 'node:crypto';

export function sha256(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Short stable hash for fingerprints. */
export function shortHash(...parts: string[]): string {
  return sha256(parts.join('\u0000')).slice(0, 16);
}
