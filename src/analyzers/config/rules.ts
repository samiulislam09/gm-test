import type { Confidence, RuleMeta, Severity } from '../../core/types.js';

const A05 = 'A05:2021-Security Misconfiguration';
const A08 = 'A08:2021-Software and Data Integrity Failures';
const A01 = 'A01:2021-Broken Access Control';
const A02 = 'A02:2021-Cryptographic Failures';
const A03 = 'A03:2021-Injection';

function r(id: string, severity: Severity, confidence: Confidence, title: string, description: string, cwe: string[], owasp: string[], remediation: string, references: string[], extra: Partial<RuleMeta> = {}): RuleMeta {
  return { id, severity, confidence, title, description, cwe, owasp, remediation, references, category: 'infrastructure', analyzer: 'config', ...extra };
}

const DOCKER_REF = 'https://docs.docker.com/build/building/best-practices/';
const GHA_HARDENING = 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions';

export const CONFIG_RULES = {
  dockerRoot: r('docker/runs-as-root', 'medium', 'high', 'Container runs as root',
    'The final image stage has no USER instruction (or switches back to root), so the application runs as root inside the container.',
    ['CWE-250'], [A05], 'Create an unprivileged user and add `USER <name>` to the final stage (or use a `nonroot` base image).', [DOCKER_REF]),
  dockerUnpinned: r('docker/unpinned-base-image', 'low', 'high', 'Base image not pinned',
    'A base image uses the implicit or explicit `latest` tag, so builds are not reproducible and may silently pick up a compromised or breaking image.',
    ['CWE-1357'], [A08], 'Pin base images to a specific version tag, ideally with a digest (`node:22.12-alpine@sha256:…`).', [DOCKER_REF]),
  dockerAddUrl: r('docker/add-remote-url', 'medium', 'high', 'ADD downloads a remote URL',
    '`ADD <url>` downloads content at build time without integrity verification.',
    ['CWE-494'], [A08], 'Download with `curl` and verify a checksum, or use `ADD --checksum=sha256:…` (Dockerfile 1.6+).', [DOCKER_REF]),
  dockerCurlPipe: r('docker/curl-pipe-shell', 'medium', 'high', 'Remote script piped to a shell',
    'A RUN instruction pipes a downloaded script directly into a shell, executing unverified remote code at build time.',
    ['CWE-494'], [A08], 'Download the script, verify its checksum or signature, then execute it.', [DOCKER_REF]),
  dockerSecret: r('docker/secret-in-build', 'high', 'medium', 'Secret passed via ENV or ARG',
    'A credential is set with ENV/ARG. Both are persisted in image metadata and history and can be read by anyone with the image.',
    ['CWE-522', 'CWE-798'], [A02], 'Use BuildKit secrets (`RUN --mount=type=secret,id=…`) at build time and inject runtime secrets via the orchestrator.',
    ['https://docs.docker.com/build/building/secrets/']),
  dockerSsh: r('docker/exposes-ssh', 'low', 'high', 'Container exposes SSH',
    'Port 22 is exposed. Running SSH inside containers widens the attack surface.',
    ['CWE-1327'], [A05], 'Remove the SSH daemon and use `docker exec` / orchestrator tooling for access.', [DOCKER_REF]),
  dockerCopyAll: r('docker/copy-context-without-dockerignore', 'low', 'medium', 'Entire build context copied without .dockerignore',
    '`COPY . .` copies the whole build context and there is no .dockerignore, so files like .env, .git and local credentials can end up in the image.',
    ['CWE-538'], [A05], 'Add a .dockerignore excluding .git, .env*, node_modules and other local files, or copy only what the image needs.', ['https://docs.docker.com/build/concepts/context/#dockerignore-files']),
  composePrivileged: r('compose/privileged-container', 'high', 'high', 'Privileged container',
    'A service runs with `privileged: true`, giving it almost full access to the host.',
    ['CWE-250'], [A05], 'Remove `privileged: true`; grant only the specific capabilities required with `cap_add`.', ['https://docs.docker.com/reference/compose-file/services/#privileged']),
  composeSocket: r('compose/docker-socket-mount', 'high', 'high', 'Docker socket mounted into a container',
    'Mounting /var/run/docker.sock gives the container root-equivalent control over the host.',
    ['CWE-250'], [A05], 'Avoid mounting the Docker socket; use a restricted socket proxy if access is unavoidable.', ['https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html']),
  composeHostNs: r('compose/host-namespace', 'medium', 'high', 'Container shares host namespaces',
    'The service uses the host network or PID namespace, removing container isolation.',
    ['CWE-668'], [A05], 'Remove `network_mode: host` / `pid: host` and publish only the needed ports.', ['https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html']),
  composeDbPort: r('compose/exposed-database-port', 'medium', 'medium', 'Database port published on all interfaces',
    'A database/cache port is published without binding to localhost, exposing it to the network.',
    ['CWE-668'], [A05], 'Bind to localhost (`"127.0.0.1:5432:5432"`) or remove the port mapping and use the internal network.', ['https://docs.docker.com/reference/compose-file/services/#ports']),
  composeCaps: r('compose/dangerous-capabilities', 'medium', 'high', 'Dangerous capabilities or disabled confinement',
    'The service adds powerful Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL) or disables seccomp/AppArmor.',
    ['CWE-250'], [A05], 'Drop all capabilities and add back only what is required; keep the default seccomp/AppArmor profiles.', ['https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html']),
  ghaInjection: r('gha/script-injection', 'high', 'high', 'GitHub Actions script injection',
    'Attacker-controlled event data (issue/PR titles and bodies, branch names, commit messages) is interpolated with `${{ }}` directly into a shell script or github-script.',
    ['CWE-78', 'CWE-94'], [A03], 'Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and reference it as `"$TITLE"` in the script.',
    [GHA_HARDENING, 'https://securitylab.github.com/resources/github-actions-untrusted-input/']),
  ghaPwnRequest: r('gha/untrusted-checkout', 'critical', 'medium', 'Privileged workflow checks out untrusted pull request code',
    'A `pull_request_target`/`workflow_run` workflow (which has secrets and a write token) checks out the pull request head, so code from forks can run with those privileges.',
    ['CWE-829'], [A08], 'Use the `pull_request` trigger for untrusted code, or never build/run the checked-out PR code in privileged workflows.',
    ['https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/']),
  ghaPermissions: r('gha/excessive-permissions', 'medium', 'high', 'Workflow grants write-all permissions',
    '`permissions: write-all` gives the GITHUB_TOKEN write access to every scope.',
    ['CWE-250'], [A01], 'Declare least-privilege permissions per job, e.g. `permissions: { contents: read }`.', [GHA_HARDENING]),
  ghaNoPermissions: r('gha/missing-permissions', 'info', 'low', 'Workflow does not declare token permissions',
    'Without a `permissions` block the GITHUB_TOKEN gets the repository/org default, which may be read-write.',
    ['CWE-250'], [A01], 'Add a top-level `permissions: { contents: read }` and widen per job only where needed.', [GHA_HARDENING]),
  ghaUnpinned: r('gha/unpinned-action', 'low', 'high', 'Third-party action not pinned to a commit SHA',
    'A third-party action is referenced by a mutable tag or branch. If the tag is moved (e.g. after a compromise), the workflow runs the new code with its secrets.',
    ['CWE-829'], [A08], 'Pin third-party actions to a full 40-character commit SHA (keep the version in a comment) and update with Dependabot/Renovate.', [GHA_HARDENING]),
  envCommitted: r('env/committed-env-file', 'medium', 'high', 'Environment file is not gitignored',
    'A `.env` file with values is inside the scan scope and not ignored by git, so it is likely committed or about to be.',
    ['CWE-538'], [A05], 'Add `.env*` (except `.env.example`) to .gitignore, remove the file from git history, and rotate any credentials it contained.', ['https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html']),
  envPublicSecret: r('env/public-prefixed-secret', 'high', 'medium', 'Secret defined with a client-exposed prefix',
    'An environment variable with a browser-exposed prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`…) has a name that suggests a secret. Its value will be embedded in client bundles.',
    ['CWE-200'], [A02], 'Rename the variable without the public prefix and read it only in server-side code.', ['https://nextjs.org/docs/app/building-your-application/configuring/environment-variables']),
} as const;

export const CONFIG_RULE_LIST: RuleMeta[] = Object.values(CONFIG_RULES);
