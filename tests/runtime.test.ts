import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  rateLimit,
  requestSizeLimit,
  secureCookieOptions,
  securityEventLogger,
  securityHeaders,
  type Middleware,
  type SecurityEvent,
} from '../src/runtime/index.js';

const servers: http.Server[] = [];
afterEach(() => {
  while (servers.length) servers.pop()!.close();
});

/** Starts a plain node:http server running the middleware chain, then a 200 handler. */
async function serve(chain: Middleware[]): Promise<string> {
  const server = http.createServer((req, res) => {
    let i = 0;
    const next = () => {
      const mw = chain[i++];
      if (mw) mw(req, res, next);
      else {
        res.statusCode = 200;
        res.end('ok');
      }
    };
    next();
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe('runtime protections (opt-in)', () => {
  it('securityHeaders sets safe defaults and omits CSP unless configured', async () => {
    const url = await serve([securityHeaders()]);
    const res = await fetch(url);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('content-security-policy')).toBeNull();
    expect(res.headers.get('strict-transport-security')).toBeNull(); // plain HTTP
  });

  it('rateLimit returns 429 after max requests within the window', async () => {
    let t = 0;
    const url = await serve([rateLimit({ windowMs: 1000, max: 2, now: () => t })]);
    expect((await fetch(url)).status).toBe(200);
    expect((await fetch(url)).status).toBe(200);
    const limited = await fetch(url);
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBe('1');
    t = 1500;
    expect((await fetch(url)).status).toBe(200);
  });

  it('requestSizeLimit rejects oversized declared bodies', async () => {
    const url = await serve([requestSizeLimit(10)]);
    expect((await fetch(url, { method: 'POST', body: 'x'.repeat(100) })).status).toBe(413);
    expect((await fetch(url, { method: 'POST', body: 'small' })).status).toBe(200);
  });

  it('securityEventLogger records security-relevant statuses without query strings', async () => {
    const events: SecurityEvent[] = [];
    const deny: Middleware = (req, res, next) => {
      if (req.url?.startsWith('/admin')) {
        res.statusCode = 403;
        res.end();
        return;
      }
      next();
    };
    const url = await serve([securityEventLogger((e) => events.push(e)), deny]);
    await fetch(`${url}/admin?token=secret123`);
    await fetch(`${url}/public`);
    await new Promise((r) => setTimeout(r, 20));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: 'forbidden', status: 403, path: '/admin' });
    expect(JSON.stringify(events)).not.toContain('secret123');
  });

  it('secureCookieOptions enforces Secure with SameSite=None', () => {
    expect(secureCookieOptions()).toEqual({ httpOnly: true, secure: true, sameSite: 'lax', path: '/' });
    expect(() => secureCookieOptions({ sameSite: 'none', secure: false })).toThrow(/requires secure/);
  });
});
