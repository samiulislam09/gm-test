import { describe, expect, it } from 'vitest';
import { EXPRESS, findingsFor } from '../helpers.js';

describe('crypto rules', () => {
  it('js/weak-password-hash: MD5 for passwords is high severity', async () => {
    const f = await findingsFor(
      'js/weak-password-hash',
      `import crypto from 'crypto';\nexport function hashPassword(pw: string) { return crypto.createHash('md5').update(pw).digest('hex'); }`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
  });
  it('js/weak-hash: MD5 for cache keys is informational', async () => {
    const f = await findingsFor(
      'js/weak-hash',
      `import { createHash } from 'node:crypto';\nconst etag = createHash('md5').update('body').digest('hex');`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('info');
  });
  it('js/weak-hash: SHA-256 is not reported', async () => {
    expect(
      await findingsFor(
        'js/weak-hash',
        `import crypto from 'crypto';\nconst h = crypto.createHash('sha256').update('x').digest('hex');`,
      ),
    ).toHaveLength(0);
  });
  it('js/weak-password-hash: low bcrypt cost', async () => {
    expect(
      await findingsFor('js/weak-password-hash', `import bcrypt from 'bcrypt';\nawait bcrypt.hash(pw, 4);`),
    ).toHaveLength(1);
    expect(
      await findingsFor('js/weak-password-hash', `import bcrypt from 'bcrypt';\nawait bcrypt.hash(pw, 12);`),
    ).toHaveLength(0);
  });
  it('js/weak-cipher: ECB, DES and createCipher', async () => {
    const f = await findingsFor(
      'js/weak-cipher',
      `import crypto from 'crypto';\ncrypto.createCipheriv('aes-128-ecb', key, null);\ncrypto.createCipheriv('des-cbc', key, iv);\ncrypto.createCipher('aes192', pw);\ncrypto.createCipheriv('aes-256-gcm', key, iv);`,
    );
    expect(f).toHaveLength(3);
  });
  it('js/insecure-randomness: Math.random for tokens only', async () => {
    const f = await findingsFor(
      'js/insecure-randomness',
      `const resetToken = Math.random().toString(36).slice(2);\nconst jitter = Math.random() * 100;\nfunction generateSessionId() { return Math.random().toString(16); }`,
    );
    expect(f).toHaveLength(2);
  });
  it('js/hardcoded-crypto-key: literal JWT secret and session secret, redacted in evidence', async () => {
    const f = await findingsFor(
      'js/hardcoded-crypto-key',
      `import jwt from 'jsonwebtoken';\nimport session from 'express-session';\nconst t = jwt.sign({ sub: 1 }, 'sup3r-s3cret-value-123');\napp.use(session({ secret: process.env.SESSION_SECRET || 'fallback-k3y-9a8b7c' }));\nconst ok = jwt.sign({ sub: 1 }, process.env.JWT_SECRET!);`,
    );
    expect(f).toHaveLength(2);
    for (const x of f) expect(x.evidence.snippet).not.toMatch(/sup3r-s3cret-value-123|fallback-k3y-9a8b7c/);
  });
  it('js/jwt-none-algorithm and js/jwt-verify-missing-algorithms', async () => {
    const none = await findingsFor(
      'js/jwt-none-algorithm',
      `import jwt from 'jsonwebtoken';\njwt.verify(token, key, { algorithms: ['HS256', 'none'] });`,
    );
    const missing = await findingsFor(
      'js/jwt-verify-missing-algorithms',
      `import jwt from 'jsonwebtoken';\njwt.verify(token, key);\njwt.verify(token, key, { algorithms: ['RS256'] });`,
    );
    expect(none).toHaveLength(1);
    expect(missing).toHaveLength(1);
  });
  it('js/jwt-decode-without-verify only when no verification exists', async () => {
    const bad = await findingsFor(
      'js/jwt-decode-without-verify',
      `import jwt from 'jsonwebtoken';\nexport function auth(req: any) { const payload: any = jwt.decode(req.headers.authorization); req.user = payload; }`,
    );
    const ok = await findingsFor(
      'js/jwt-decode-without-verify',
      `import jwt from 'jsonwebtoken';\nexport function auth(req: any) { jwt.verify(t, k, { algorithms: ['RS256'] }); const p: any = jwt.decode(t); req.user = p; }`,
    );
    expect(bad).toHaveLength(1);
    expect(ok).toHaveLength(0);
  });
  it('js/tls-verification-disabled', async () => {
    const f = await findingsFor(
      'js/tls-verification-disabled',
      `import https from 'https';\nconst agent = new https.Agent({ rejectUnauthorized: false });\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst ok = new https.Agent({ rejectUnauthorized: true });`,
    );
    expect(f).toHaveLength(2);
  });
});

describe('API & auth rules', () => {
  const base = (body: string, imports = '') =>
    `import express from 'express';\n${imports}\nconst app = express();\n${body}`;
  it('js/insecure-cors: reflected origin with credentials', async () => {
    const f = await findingsFor(
      'js/insecure-cors',
      base(`app.use(cors({ origin: true, credentials: true }));`, `import cors from 'cors';`),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
  });
  it('js/permissive-cors: default cors() is low, allowlists are fine', async () => {
    expect(
      await findingsFor('js/permissive-cors', base(`app.use(cors());`, `import cors from 'cors';`), {
        dependencies: EXPRESS,
      }),
    ).toHaveLength(1);
    expect(
      await findingsFor(
        'js/permissive-cors',
        base(
          `app.use(cors({ origin: ['https://a.example'], credentials: true }));`,
          `import cors from 'cors';`,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('js/insecure-cookie: explicit insecure flags and default auth cookies', async () => {
    const f = await findingsFor(
      'js/insecure-cookie',
      base(
        `app.get('/l', (req, res) => { res.cookie('session', s, { httpOnly: false }); res.cookie('token', t); res.cookie('theme', 'dark'); res.cookie('sid', s, { httpOnly: true, secure: true }); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(2);
  });
  it('js/insecure-session-config', async () => {
    expect(
      await findingsFor(
        'js/insecure-session-config',
        base(
          `app.use(session({ secret: process.env.S!, cookie: { secure: false } }));`,
          `import session from 'express-session';`,
        ),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(1);
  });
  it('js/mass-assignment: whole body into create/update', async () => {
    const f = await findingsFor(
      'js/mass-assignment',
      base(
        `app.post('/u', async (req, res) => { await User.create(req.body); await prisma.user.update({ where: { id: 1 }, data: req.body }); await User.create({ ...req.body }); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(3);
  });
  it('js/mass-assignment: picked fields and strict schemas are fine', async () => {
    const f = await findingsFor(
      'js/mass-assignment',
      base(
        `app.post('/u', async (req, res) => { const { name, email } = req.body; await User.create({ name, email }); const data = UserSchema.parse(req.body); await User.create(data); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(0);
  });
  it('js/potential-idor: lookup by path id without ownership check', async () => {
    const bad = await findingsFor(
      'js/potential-idor',
      base(
        `app.get('/invoices/:id', async (req, res) => { res.json(await Invoice.findById(req.params.id)); });`,
      ),
      { dependencies: EXPRESS },
    );
    const ok = await findingsFor(
      'js/potential-idor',
      base(
        `app.get('/invoices/:id', async (req, res) => { res.json(await Invoice.findOne({ _id: req.params.id, owner: req.user.id })); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(bad).toHaveLength(1);
    expect(bad[0]!.confidence).toBe('low');
    expect(ok).toHaveLength(0);
  });
  it('js/sensitive-route-without-auth', async () => {
    const bad = await findingsFor(
      'js/sensitive-route-without-auth',
      base(`app.delete('/admin/users/:id', (req, res) => res.end());`),
      { dependencies: EXPRESS },
    );
    const withMw = await findingsFor(
      'js/sensitive-route-without-auth',
      base(`app.delete('/admin/users/:id', requireAdmin, (req, res) => res.end());`),
      { dependencies: EXPRESS },
    );
    const global = await findingsFor(
      'js/sensitive-route-without-auth',
      base(
        `app.use(passport.authenticate('jwt'));\napp.delete('/admin/users/:id', (req, res) => res.end());`,
      ),
      { dependencies: EXPRESS },
    );
    expect(bad).toHaveLength(1);
    expect(withMw).toHaveLength(0);
    expect(global).toHaveLength(0);
  });
  it('js/auth-route-without-rate-limit', async () => {
    const bad = await findingsFor(
      'js/auth-route-without-rate-limit',
      base(`app.post('/login', (req, res) => res.end());`),
      { dependencies: EXPRESS },
    );
    const ok = await findingsFor(
      'js/auth-route-without-rate-limit',
      base(
        `const limiter = rateLimit({ windowMs: 60000, max: 5 });\napp.post('/login', limiter, (req, res) => res.end());`,
        `import rateLimit from 'express-rate-limit';`,
      ),
      { dependencies: EXPRESS },
    );
    expect(bad).toHaveLength(1);
    expect(ok).toHaveLength(0);
  });
  it('js/express-missing-security-headers respects helmet', async () => {
    expect(
      await findingsFor('js/express-missing-security-headers', base(``), { dependencies: EXPRESS }),
    ).toHaveLength(1);
    expect(
      await findingsFor(
        'js/express-missing-security-headers',
        base(`app.use(helmet());`, `import helmet from 'helmet';`),
        { dependencies: EXPRESS },
      ),
    ).toHaveLength(0);
  });
  it('js/error-information-disclosure: stack traces only', async () => {
    const f = await findingsFor(
      'js/error-information-disclosure',
      base(
        `app.use((err, req, res, next) => { res.status(500).json({ message: err.message, stack: err.stack }); });\napp.use((err, req, res, next) => { res.status(500).json({ message: 'Internal error' }); });`,
      ),
      { dependencies: EXPRESS },
    );
    expect(f).toHaveLength(1);
  });
  it('js/unrestricted-file-upload', async () => {
    expect(
      await findingsFor(
        'js/unrestricted-file-upload',
        `import multer from 'multer';\nconst upload = multer({ dest: 'uploads/' });`,
      ),
    ).toHaveLength(1);
    expect(
      await findingsFor(
        'js/unrestricted-file-upload',
        `import multer from 'multer';\nconst upload = multer({ dest: 'uploads/', limits: { fileSize: 5e6 } });`,
      ),
    ).toHaveLength(0);
  });
  it('js/plaintext-password-comparison', async () => {
    expect(
      await findingsFor(
        'js/plaintext-password-comparison',
        `export function login(req: any, user: any) { return user.password === req.body.password; }`,
      ),
    ).toHaveLength(1);
    expect(
      await findingsFor(
        'js/plaintext-password-comparison',
        `export function signup(req: any) { return req.body.password === req.body.confirmPassword; }`,
      ),
    ).toHaveLength(0);
  });
});

describe('frontend rules', () => {
  it('js/token-in-web-storage', async () => {
    const f = await findingsFor(
      'js/token-in-web-storage',
      `localStorage.setItem('accessToken', t);\nlocalStorage.setItem('theme', 'dark');\nsessionStorage.setItem('jwt', t);`,
      { file: 'src/client.ts' },
    );
    expect(f).toHaveLength(2);
  });
  it('js/next-public-secret', async () => {
    const f = await findingsFor(
      'js/next-public-secret',
      `const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\nconst b = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;\nconst c = process.env.NEXT_PUBLIC_API_URL;\nconst d = import.meta.env.VITE_ADMIN_TOKEN;`,
    );
    expect(f).toHaveLength(2);
  });
  it('js/postmessage-missing-origin-check and wildcard target', async () => {
    expect(
      await findingsFor(
        'js/postmessage-missing-origin-check',
        `window.addEventListener('message', (e) => { run(e.data); });`,
        { file: 'src/c.ts' },
      ),
    ).toHaveLength(1);
    expect(
      await findingsFor(
        'js/postmessage-missing-origin-check',
        `window.addEventListener('message', (e) => { if (e.origin !== 'https://a.example') return; run(e.data); });`,
        { file: 'src/c.ts' },
      ),
    ).toHaveLength(0);
    expect(
      await findingsFor('js/postmessage-wildcard-target', `window.parent.postMessage({ token }, '*');`, {
        file: 'src/c.ts',
      }),
    ).toHaveLength(1);
  });
  it('js/cleartext-http-request ignores localhost', async () => {
    const f = await findingsFor(
      'js/cleartext-http-request',
      `await fetch('http://api.partner.com/v1');\nawait fetch('http://localhost:3000/x');\nawait fetch('https://api.partner.com/v1');`,
    );
    expect(f).toHaveLength(1);
  });
});
