/**
 * Secret redaction. Secret values must never appear in terminal output,
 * reports, logs, caches or diagnostics. Only a short prefix (useful to
 * identify which credential to rotate) and the length are kept.
 */
export function redactValue(value: string): string {
  if (value.length <= 8) return `${'*'.repeat(4)} (${value.length} chars)`;
  const keep = Math.min(4, Math.floor(value.length / 6));
  return `${value.slice(0, keep)}${'*'.repeat(8)} (${value.length} chars)`;
}

/** Replaces every occurrence of `secret` in `line` with its redacted form. */
export function redactLine(line: string, secret: string): string {
  if (!secret) return line;
  return line.split(secret).join(`[REDACTED ${redactValue(secret)}]`);
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER =
  /^(?:x+|\*+|\.+|-+|_+|0+|1234.*|changeme|change[-_]?me|password|passw(or)?d|secret|token|apikey|api[-_]key|example.*|sample.*|dummy.*|test.*|fake.*|mock.*|placeholder.*|your[-_].*|my[-_].*|todo|tbd|none|null|undefined|redacted|<.*>|\{\{.*\}\}|\$\{.*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|process\.env.*|env\(.*\)|insert.*|enter.*|replace.*|xxx.*|aaa+|abc.*|foo.*|bar|baz|qwerty.*|letmein|admin|root|pass|secret[-_]?key)$/i;

/** True when a value is obviously a placeholder, template or reference rather than a real secret. */
export function isPlaceholder(value: string): boolean {
  const v = value.trim();
  if (v.length < 6) return true;
  if (PLACEHOLDER.test(v)) return true;
  if (/^\$\{?[A-Za-z_][\w.]*\}?$/.test(v)) return true;
  if (/^[a-z]+(?:[-_ ][a-z]+){1,}$/.test(v) && !/\d/.test(v)) return true; // plain words, e.g. "super-secret-value"
  if (/(.)\1{5,}/.test(v)) return true;
  return false;
}
