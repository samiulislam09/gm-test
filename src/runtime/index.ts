/**
 * taintscan/runtime — optional, opt-in runtime protections.
 *
 * This is NOT part of `taintscan test`. Static analysis never installs or enables
 * anything at runtime; these helpers only take effect where you explicitly
 * mount them. They have no dependencies and work with Express, Connect and
 * plain `node:http` (anything with `(req, res, next)` and `res.setHeader`).
 *
 * Limitations are deliberate and documented: the rate limiter is in-memory and
 * per-process (use a shared store such as Redis behind a gateway for clusters).
 */
import type { IncomingMessage, ServerResponse } from 'node:http';

type Req = IncomingMessage & { ip?: string; path?: string; originalUrl?: string };
type Res = ServerResponse;
type Next = (err?: unknown) => void;
export type Middleware = (req: Req, res: Res, next: Next) => void;

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------

export interface SecurityHeadersOptions {
  /** `DENY` (default), `SAMEORIGIN`, or false to omit X-Frame-Options. */
  frameOptions?: 'DENY' | 'SAMEORIGIN' | false;
  /** Strict-Transport-Security max-age in seconds; false to omit. Only sent on HTTPS requests. Default: 180 days. */
  hstsMaxAge?: number | false;
  /** Content-Security-Policy value. Omitted unless provided, because a wrong CSP breaks applications. */
  contentSecurityPolicy?: string;
  /** Referrer-Policy. Default: `no-referrer`. */
  referrerPolicy?: string | false;
  /** Cross-Origin-Opener-Policy. Default: `same-origin`. */
  crossOriginOpenerPolicy?: string | false;
}

export function securityHeaders(opts: SecurityHeadersOptions = {}): Middleware {
  const frame = opts.frameOptions ?? 'DENY';
  const hsts = opts.hstsMaxAge ?? 15_552_000;
  const referrer = opts.referrerPolicy ?? 'no-referrer';
  const coop = opts.crossOriginOpenerPolicy ?? 'same-origin';
  return (req, res, next) => {
    res.removeHeader('X-Powered-By');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (frame) res.setHeader('X-Frame-Options', frame);
    if (referrer) res.setHeader('Referrer-Policy', referrer);
    if (coop) res.setHeader('Cross-Origin-Opener-Policy', coop);
    if (opts.contentSecurityPolicy) res.setHeader('Content-Security-Policy', opts.contentSecurityPolicy);
    const secure = (req.socket as { encrypted?: boolean } | undefined)?.encrypted === true;
    if (hsts !== false && secure)
      res.setHeader('Strict-Transport-Security', `max-age=${hsts}; includeSubDomains`);
    next();
  };
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

export interface RateLimitOptions {
  /** Window length in milliseconds. */
  windowMs: number;
  /** Maximum requests per key per window. */
  max: number;
  /** Derives the client key. Default: the socket's remote address (does NOT trust X-Forwarded-For). */
  key?: (req: Req) => string;
  /** Called when a request is rejected (e.g. for logging). */
  onLimit?: (req: Req, key: string) => void;
  /** Injectable clock for tests. */
  now?: () => number;
}

/** Fixed-window, in-memory, per-process rate limiter that responds 429 with standard RateLimit headers. */
export function rateLimit(opts: RateLimitOptions): Middleware {
  if (!(opts.windowMs > 0) || !(opts.max > 0))
    throw new RangeError('rateLimit: windowMs and max must be positive');
  const now = opts.now ?? Date.now;
  const keyOf = opts.key ?? ((req: Req) => req.socket?.remoteAddress ?? 'unknown');
  const hits = new Map<string, { count: number; resetAt: number }>();
  let lastSweep = now();
  return (req, res, next) => {
    const t = now();
    if (t - lastSweep > opts.windowMs) {
      for (const [k, v] of hits) if (v.resetAt <= t) hits.delete(k);
      lastSweep = t;
    }
    const key = keyOf(req);
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= t) {
      entry = { count: 0, resetAt: t + opts.windowMs };
      hits.set(key, entry);
    }
    entry.count++;
    const remaining = Math.max(0, opts.max - entry.count);
    const resetSeconds = Math.ceil((entry.resetAt - t) / 1000);
    res.setHeader('RateLimit-Limit', String(opts.max));
    res.setHeader('RateLimit-Remaining', String(remaining));
    res.setHeader('RateLimit-Reset', String(resetSeconds));
    if (entry.count > opts.max) {
      opts.onLimit?.(req, key);
      res.statusCode = 429;
      res.setHeader('Retry-After', String(resetSeconds));
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end('Too Many Requests');
      return;
    }
    next();
  };
}

// ---------------------------------------------------------------------------
// Request size limit
// ---------------------------------------------------------------------------

/**
 * Rejects requests whose declared Content-Length exceeds `maxBytes` (413), and
 * aborts streaming bodies that grow beyond it. Mount before body parsers.
 */
export function requestSizeLimit(maxBytes: number): Middleware {
  if (!(maxBytes > 0)) throw new RangeError('requestSizeLimit: maxBytes must be positive');
  return (req, res, next) => {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > maxBytes) {
      res.statusCode = 413;
      res.setHeader('Connection', 'close');
      res.end('Payload Too Large');
      return;
    }
    let seen = 0;
    req.on('data', (chunk: Buffer) => {
      seen += chunk.length;
      if (seen > maxBytes && !res.headersSent) {
        res.statusCode = 413;
        res.setHeader('Connection', 'close');
        res.end('Payload Too Large');
        req.destroy();
      }
    });
    next();
  };
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------

export interface CookieOptions {
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'lax' | 'strict' | 'none';
  path: string;
  maxAge?: number;
  domain?: string;
}

/** Secure defaults for session/auth cookies: `HttpOnly; Secure; SameSite=Lax; Path=/`. */
export function secureCookieOptions(overrides: Partial<CookieOptions> = {}): CookieOptions {
  const merged: CookieOptions = { httpOnly: true, secure: true, sameSite: 'lax', path: '/', ...overrides };
  if (merged.sameSite === 'none' && !merged.secure) {
    throw new Error('secureCookieOptions: sameSite "none" requires secure: true');
  }
  return merged;
}

// ---------------------------------------------------------------------------
// Security event logging
// ---------------------------------------------------------------------------

export interface SecurityEvent {
  type: 'unauthorized' | 'forbidden' | 'rate-limited' | 'payload-too-large' | 'server-error';
  status: number;
  method: string;
  /** Path without the query string (queries may contain tokens). */
  path: string;
  remoteAddress?: string;
  timestamp: string;
}

const EVENT_TYPES: Record<number, SecurityEvent['type']> = {
  401: 'unauthorized',
  403: 'forbidden',
  413: 'payload-too-large',
  429: 'rate-limited',
};

/** Emits a structured event for 401/403/413/429/5xx responses. Never logs bodies, headers or query strings. */
export function securityEventLogger(
  sink: (e: SecurityEvent) => void = (e) =>
    console.warn(JSON.stringify({ taintscan: 'security-event', ...e })),
): Middleware {
  return (req, res, next) => {
    res.on('finish', () => {
      const type = EVENT_TYPES[res.statusCode] ?? (res.statusCode >= 500 ? 'server-error' : undefined);
      if (!type) return;
      const rawPath = req.originalUrl ?? req.url ?? '/';
      const event: SecurityEvent = {
        type,
        status: res.statusCode,
        method: req.method ?? 'GET',
        path: rawPath.split('?')[0]!,
        timestamp: new Date().toISOString(),
      };
      if (req.socket?.remoteAddress) event.remoteAddress = req.socket.remoteAddress;
      sink(event);
    });
    next();
  };
}
