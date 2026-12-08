import { describe, expect, it } from 'vitest';
import { scanTextForSecrets } from '../src/analyzers/secrets/analyzer.js';
import { isPlaceholder, redactValue } from '../src/analyzers/secrets/redact.js';
import { scanProject } from './helpers.js';

const scanText = (
  text: string,
  relPath = 'src/config.ts',
  kind: 'typescript' | 'env' | 'text' = 'typescript',
) => scanTextForSecrets(text, { relPath, kind, isTestPath: /test/.test(relPath), isRuleEnabled: () => true });

// Fake credentials assembled at runtime so this file never contains a literal secret.
const AWS_ID = ['AKIA', 'Q3WJ7ZK2', 'M5XN4TPB'].join('');
const GH = `ghp_${'a1B2c3D4e5F6g7H8i9J0'}${'k1L2m3N4o5P6'}abcd`;
const STRIPE = `sk_live_${'51Hxq2KLm9'}${'Rz8YvTn3Wp4Qa'}`;

describe('secret patterns', () => {
  it('detects provider-specific credentials', () => {
    const f = scanText(`const a = "${AWS_ID}";\nconst gh = '${GH}';\nconst s = "${STRIPE}";`);
    expect(f.map((x) => x.ruleId).sort()).toEqual([
      'secrets/aws-access-key-id',
      'secrets/github-token',
      'secrets/stripe-secret-key',
    ]);
  });
  it('detects private keys', () => {
    const f = scanText(
      ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' ') + '\nMIIEow...\n',
      'keys/id_rsa',
      'text',
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });
  it('detects database URLs with passwords but not placeholders', () => {
    const scheme = ['post', 'gres://'].join('');
    const f = scanText(
      `DATABASE_URL=${scheme}app:${'Xk29' + 'fLm2Qp'}@db.internal:5432/app\nOTHER=${scheme}user:password@localhost/db\nTPL=${scheme}user:\${DB_PASS}@host/db`,
      '.env',
      'env',
    );
    expect(f.filter((x) => x.ruleId === 'secrets/database-url-credentials')).toHaveLength(1);
  });
  it('generic credential assignments require entropy and skip placeholders', () => {
    const f = scanText(
      `const password = "Tr0ub4dor&3xK9";\nconst apiKey = "your-api-key";\nconst secret = process.env.SECRET;\nconst tokenUrl = "https://auth.example.com/token";\nconst pw = "changeme";`,
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.ruleId).toBe('secrets/hardcoded-credential');
  });
  it('never includes the secret value in evidence', () => {
    const f = scanText(`const s = "${STRIPE}";`);
    expect(JSON.stringify(f)).not.toContain(STRIPE);
    expect(f[0]!.evidence.snippet).toContain('REDACTED');
  });
  it('lowers confidence in test paths', () => {
    const f = scanText(`const a = "${AWS_ID}";`, 'test/fixtures/aws.test.ts');
    expect(f[0]!.confidence).toBe('low');
  });
  it('ignores AWS documentation example keys', () => {
    expect(scanText(`const a = "AKIAIOSFODNN7EXAMPLE";`)).toHaveLength(0);
  });
  it('placeholder and redaction helpers', () => {
    expect(isPlaceholder('changeme')).toBe(true);
    expect(isPlaceholder('${SECRET}')).toBe(true);
    expect(isPlaceholder('xK9#mQ2$vL')).toBe(false);
    expect(redactValue('abcdefghijklmnop')).not.toContain('efgh');
  });
});

describe('secrets analyzer integration', () => {
  it('skips gitignored .env files but scans committed ones', async () => {
    const r = await scanProject({
      files: {
        '.gitignore': '.env\n',
        '.env': `STRIPE_KEY=${STRIPE}\n`,
        'config/.env.production': `STRIPE_KEY=${STRIPE}\n`,
      },
    });
    const files = r.findings
      .filter((f) => f.ruleId === 'secrets/stripe-secret-key')
      .map((f) => f.location.file);
    expect(files).toEqual(['config/.env.production']);
    expect(r.coverage.files.find((f) => f.path === '.env')?.status).toBe('excluded');
  });
  it('does not scan lockfiles for secrets', async () => {
    const r = await scanProject({
      files: { 'package-lock.json': JSON.stringify({ integrity: `sha512-${GH}` }) },
    });
    expect(r.findings.filter((f) => f.analyzer === 'secrets')).toHaveLength(0);
  });
});

describe('generic credentials: identifiers and translations are not secrets', () => {
  const generic = (text: string, relPath = 'src/config.ts', kind: 'typescript' | 'text' = 'typescript') =>
    scanText(text, relPath, kind).filter((f) => f.ruleId === 'secrets/hardcoded-credential');

  it('ignores identifier-like and word-like values', () => {
    expect(
      generic(
        [
          `const EVENTS = { createToken: 'didAddTokenFromList', apiToken: 'apiTokenCreated' };`,
          `const TRANSFER_TOKEN_UID = 'admin::transfer-token';`,
          `const labels = { password: 'Salasana', resetPassword: 'Wachtwoord' };`,
          `const i18n = { password: 'Lösenordet', token: '密码令牌密码令牌' };`,
          `const STORAGE_KEYS = { TOKEN: 'jwtToken', apiToken: 'apiKeyHeader' };`,
          'const r = { tokenKey: `//${url.host}/:_authToken` };',
        ].join('\n'),
      ),
    ).toEqual([]);
  });

  it('still reports values with digits, symbols or random letter sequences', () => {
    const f = generic(
      [
        `const a = { password: 'Summer2024!' };`,
        `const b = { apiKey: 'xQvTzRmLpWnKsJhYbG' };`,
        `const c = { clientSecret: 'k9Xq2LmPz7Rt' };`,
        `const d = { apiKey: 'QvTzRmLpWnKsJh' };`,
      ].join('\n'),
    );
    expect(f.map((x) => x.location.line)).toEqual([1, 2, 3, 4]);
  });

  it('skips locale/translation JSON for the generic rule only', () => {
    const json = `{\n  "Auth.form.password": "Hasło1234!",\n  "token": "${GH}"\n}`;
    const f = scanText(json, 'packages/admin/src/translations/pl.json', 'text');
    expect(f.map((x) => x.ruleId)).toEqual(['secrets/github-token']);
    expect(generic(json, 'src/config/settings.json', 'text')).toHaveLength(1);
  });
});
