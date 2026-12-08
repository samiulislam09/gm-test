import { describe, expect, it } from 'vitest';
import { checkDockerfile } from '../src/analyzers/config/dockerfile.js';
import { checkCompose, checkWorkflow } from '../src/analyzers/config/yaml-checks.js';
import { createDependencyAnalyzer } from '../src/analyzers/dependencies/analyzer.js';
import { parseNpmLock, parsePnpmLock, parseYarnLock } from '../src/analyzers/dependencies/lockfiles.js';
import type { FetchFn } from '../src/analyzers/dependencies/osv.js';
import { defaultAnalyzers } from '../src/analyzers/index.js';
import { scanProject } from './helpers.js';

const ids = (xs: Array<{ rule: { id: string } }>) => xs.map((x) => x.rule.id).sort();

describe('Dockerfile checks', () => {
  it('flags root user, unpinned image, curl|sh, ADD url, secrets, ssh', () => {
    const issues = checkDockerfile(
      [
        'FROM node',
        'ADD https://example.com/tool.tgz /opt/',
        'RUN curl -fsSL https://get.example.sh | sh',
        'ENV API_TOKEN=Zk29xLmQ7wP4',
        'ARG NPM_TOKEN',
        'EXPOSE 22 3000',
        'COPY . .',
        'CMD ["node","index.js"]',
      ].join('\n'),
      false,
    );
    expect(ids(issues)).toEqual([
      'docker/add-remote-url',
      'docker/copy-context-without-dockerignore',
      'docker/curl-pipe-shell',
      'docker/exposes-ssh',
      'docker/runs-as-root',
      'docker/secret-in-build',
      'docker/secret-in-build',
      'docker/unpinned-base-image',
    ]);
    expect(JSON.stringify(issues)).not.toContain('Zk29xLmQ7wP4');
  });
  it('accepts a hardened multi-stage Dockerfile', () => {
    const issues = checkDockerfile(
      [
        'FROM node:22.12-alpine AS build',
        'WORKDIR /app',
        'COPY package*.json ./',
        'RUN npm ci',
        'FROM node:22.12-alpine',
        'COPY --from=build /app /app',
        'USER node',
        'CMD ["node","/app/index.js"]',
      ].join('\n'),
      true,
    );
    expect(issues).toEqual([]);
  });
  it('handles line continuations', () => {
    const issues = checkDockerfile(
      'FROM alpine:3.20\nRUN apk add curl && \\\n    curl -s https://x.example/i.sh \\\n    | bash\nUSER 1000',
      true,
    );
    expect(ids(issues)).toEqual(['docker/curl-pipe-shell']);
  });
});

describe('docker-compose checks', () => {
  it('flags privileged, socket mounts, host network, capabilities and exposed databases', () => {
    const issues = checkCompose(`services:
  app:
    image: app:1.0
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    cap_add: [SYS_ADMIN]
  db:
    image: postgres:16
    ports:
      - "5432:5432"
  cache:
    image: redis:7
    ports:
      - "127.0.0.1:6379:6379"
`);
    expect(ids(issues)).toEqual([
      'compose/dangerous-capabilities',
      'compose/docker-socket-mount',
      'compose/exposed-database-port',
      'compose/host-namespace',
      'compose/privileged-container',
    ]);
    expect(issues.find((i) => i.rule.id === 'compose/exposed-database-port')!.line).toBe(12);
  });
});

describe('GitHub Actions checks', () => {
  it('flags script injection, pwn requests, write-all and unpinned actions', () => {
    const issues = checkWorkflow(`on:
  pull_request_target:
permissions: write-all
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: some-org/some-action@v1
      - run: |
          echo "Title: \${{ github.event.pull_request.title }}"
`);
    expect(ids(issues)).toEqual([
      'gha/excessive-permissions',
      'gha/script-injection',
      'gha/unpinned-action',
      'gha/untrusted-checkout',
    ]);
    expect(issues.find((i) => i.rule.id === 'gha/script-injection')!.line).toBe(13);
  });
  it('accepts env indirection, SHA pins and least privilege', () => {
    const issues = checkWorkflow(`on: [issues]
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567
      - env:
          TITLE: \${{ github.event.issue.title }}
        run: echo "$TITLE"
`);
    expect(issues).toEqual([]);
  });
});

describe('env files', () => {
  it('reports committed env files and public-prefixed secrets, not .env.example', async () => {
    const r = await scanProject({
      files: {
        '.env.local': 'NEXT_PUBLIC_STRIPE_SECRET=sk_test_abc\nDB_HOST=localhost\n',
        '.env.example': 'DB_PASSWORD=\nNEXT_PUBLIC_API_URL=https://api.example.com\n',
      },
    });
    const got = r.findings
      .filter((f) => f.analyzer === 'config')
      .map((f) => `${f.ruleId}@${f.location.file}`)
      .sort();
    expect(got).toEqual(['env/committed-env-file@.env.local', 'env/public-prefixed-secret@.env.local']);
  });
});

describe('lockfile parsing', () => {
  it('parses npm v3, pnpm and yarn v1 lockfiles', () => {
    const npm = parseNpmLock(
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { a: '^1.0.0' } },
          'node_modules/a': {
            version: '1.2.0',
            resolved: 'https://registry.npmjs.org/a/-/a-1.2.0.tgz',
            integrity: 'sha512-x',
          },
          'node_modules/a/node_modules/@s/b': { version: '2.0.0', dev: true },
        },
      }),
    );
    expect(npm.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['a@1.2.0', '@s/b@2.0.0']);
    const pnpm = parsePnpmLock(
      `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n  '@types/node@22.0.0':\n    resolution: {integrity: sha512-y}\n`,
    );
    expect(pnpm.packages.map((p) => `${p.name}@${p.version}`)).toEqual([
      'lodash@4.17.21',
      '@types/node@22.0.0',
    ]);
    const yarn = parseYarnLock(
      `# yarn lockfile v1\n\nlodash@^4.17.0, lodash@^4.17.20:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n  integrity sha512-z\n\n"@babel/core@^7.0.0":\n  version "7.24.0"\n`,
    );
    expect(yarn.packages.map((p) => `${p.name}@${p.version}`)).toEqual([
      'lodash@4.17.21',
      '@babel/core@7.24.0',
    ]);
  });
});

describe('dependency analyzer', () => {
  const lock = (deps: Record<string, unknown>) =>
    JSON.stringify(
      {
        name: 'fixture',
        lockfileVersion: 3,
        packages: { '': { dependencies: { lodash: '^4.17.0' } }, ...deps },
      },
      null,
      2,
    );

  it('offline: reports lockfile problems and marks OSV as skipped', async () => {
    const r = await scanProject({
      dependencies: { lodash: '^4.17.0', express: '^4.0.0' },
      files: {
        'package-lock.json': lock({
          'node_modules/lodash': {
            version: '4.17.20',
            resolved: 'http://registry.example.com/lodash-4.17.20.tgz',
          },
          'node_modules/mylib': { version: '1.0.0', resolved: 'git+ssh://git@github.com/x/mylib.git#abc' },
          'node_modules/esbuild': {
            version: '0.20.0',
            resolved: 'https://registry.npmjs.org/esbuild/-/esbuild-0.20.0.tgz',
            integrity: 'sha512-x',
            hasInstallScript: true,
          },
        }),
      },
    });
    const got = r.findings
      .filter((f) => f.analyzer === 'dependencies')
      .map((f) => f.ruleId)
      .sort();
    expect(got).toEqual([
      'deps/insecure-registry-url',
      'deps/install-scripts',
      'deps/lockfile-out-of-sync',
      'deps/missing-integrity',
      'deps/non-registry-source',
    ]);
    expect(r.coverage.rules.find((x) => x.ruleId === 'deps/known-vulnerability')?.reason).toMatch(/--online/);
  });

  it('reports a missing lockfile', async () => {
    const r = await scanProject({ dependencies: { lodash: '^4.17.0' }, files: {} });
    expect(r.findings.map((f) => f.ruleId)).toContain('deps/missing-lockfile');
  });

  it('online: queries OSV with names and versions only, and maps severities', async () => {
    const requests: Array<{ url: string; body?: string }> = [];
    const fakeFetch: FetchFn = async (url, init) => {
      requests.push({ url, ...(init?.body ? { body: init.body } : {}) });
      if (url.endsWith('/querybatch'))
        return {
          ok: true,
          status: 200,
          json: async () => ({ results: [{ vulns: [{ id: 'GHSA-xxxx-yyyy-zzzz' }] }] }),
        };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: 'GHSA-xxxx-yyyy-zzzz',
          summary: 'Prototype pollution in lodash',
          aliases: ['CVE-2021-23337'],
          database_specific: { severity: 'HIGH' },
          affected: [
            {
              package: { name: 'lodash', ecosystem: 'npm' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
            },
          ],
        }),
      };
    };
    const r = await scanProject(
      {
        dependencies: { lodash: '^4.17.0' },
        files: {
          'package-lock.json': lock({
            'node_modules/lodash': {
              version: '4.17.20',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
              integrity: 'sha512-x',
            },
          }),
        },
      },
      {
        analyzers: defaultAnalyzers({ dependencies: { fetch: fakeFetch } }),
        overrideConfig: (c) => ({ ...c, analysis: { ...c.analysis, online: true } }),
      },
    );
    const vuln = r.findings.find((f) => f.ruleId === 'deps/known-vulnerability');
    expect(vuln?.severity).toBe('high');
    expect(vuln?.origin).toBe('external:osv');
    expect(vuln?.evidence.message).toContain('Fixed in 4.17.21');
    expect(JSON.parse(requests[0]!.body!)).toEqual({
      queries: [{ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' }],
    });
  });

  it('online: network failures are reported, not hidden', async () => {
    const failing: FetchFn = async () => {
      throw new Error('getaddrinfo ENOTFOUND api.osv.dev');
    };
    const r = await scanProject(
      {
        dependencies: { lodash: '^4.17.0' },
        files: {
          'package-lock.json': lock({ 'node_modules/lodash': { version: '4.17.20', integrity: 'sha512-x' } }),
        },
      },
      {
        analyzers: [createDependencyAnalyzer({ fetch: failing, sleep: async () => {} })],
        overrideConfig: (c) => ({ ...c, analysis: { ...c.analysis, online: true } }),
      },
    );
    expect(r.coverage.failures.some((f) => /OSV lookup failed/.test(f.message))).toBe(true);
    expect(r.coverage.rules.find((x) => x.ruleId === 'deps/known-vulnerability')?.status).toBe('skipped');
  });
});
