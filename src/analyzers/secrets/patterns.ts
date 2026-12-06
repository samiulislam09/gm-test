import type { Confidence, RuleMeta, Severity } from '../../core/types.js';

const OWASP_SECRETS = ['A07:2021-Identification and Authentication Failures'];
const CWE_HARDCODED = ['CWE-798'];
const ROTATE =
  'Revoke and rotate this credential immediately — assume it is compromised once committed. ' +
  'Remove it from the code and from git history (e.g. git filter-repo), and load it at runtime from ' +
  'environment variables or a secrets manager.';
const REF_SECRETS = [
  'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
  'https://cwe.mitre.org/data/definitions/798.html',
];

export interface SecretPattern {
  rule: RuleMeta;
  regex: RegExp;
  /** Index of the capture group holding the secret value (0 = whole match). */
  group: number;
  /** Optional post-filter on the captured secret. */
  validate?: (value: string, line: string) => boolean;
}

function rule(
  id: string,
  title: string,
  description: string,
  severity: Severity,
  confidence: Confidence,
  extra: Partial<RuleMeta> = {},
): RuleMeta {
  return {
    id,
    title,
    description,
    category: 'secrets',
    severity,
    confidence,
    cwe: CWE_HARDCODED,
    owasp: OWASP_SECRETS,
    remediation: ROTATE,
    references: REF_SECRETS,
    analyzer: 'secrets',
    ...extra,
  };
}

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    rule: rule(
      'secrets/private-key',
      'Private key committed to source',
      'A PEM/OpenSSH private key block was found. Anyone with repository access can impersonate the key owner.',
      'critical',
      'high',
      { cwe: ['CWE-321', 'CWE-798'] },
    ),
    regex: /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----/g,
    group: 0,
  },
  {
    rule: rule(
      'secrets/aws-access-key-id',
      'AWS access key ID',
      'An AWS access key ID was found. Combined with its secret key it grants access to the AWS account.',
      'high',
      'high',
    ),
    regex: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b/g,
    group: 1,
    validate: (v) => !/EXAMPLE$/.test(v),
  },
  {
    rule: rule(
      'secrets/aws-secret-access-key',
      'AWS secret access key',
      'An AWS secret access key assignment was found.',
      'critical',
      'high',
    ),
    regex: /aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    group: 1,
    validate: (v) => !/EXAMPLEKEY$/.test(v),
  },
  {
    rule: rule(
      'secrets/github-token',
      'GitHub token',
      'A GitHub personal access, OAuth, app or refresh token was found.',
      'high',
      'high',
    ),
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/gitlab-token',
      'GitLab token',
      'A GitLab personal/project access token was found.',
      'high',
      'high',
    ),
    regex: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g,
    group: 1,
  },
  {
    rule: rule('secrets/slack-token', 'Slack token', 'A Slack bot/user/app token was found.', 'high', 'high'),
    regex: /\b(xox[abposr]-[A-Za-z0-9-]{10,})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/slack-webhook',
      'Slack incoming webhook URL',
      'A Slack webhook URL allows anyone to post into the channel.',
      'medium',
      'high',
    ),
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,})/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/stripe-secret-key',
      'Stripe live secret key',
      'A live Stripe secret or restricted key was found; it can move money.',
      'critical',
      'high',
    ),
    regex: /\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/google-api-key',
      'Google API key',
      'A Google API key was found.',
      'medium',
      'medium',
      {
        falsePositiveNotes:
          'Firebase web API keys are designed to be public; they are safe only when Firebase security rules and API restrictions are configured.',
      },
    ),
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/npm-token',
      'npm access token',
      'An npm access token allows publishing packages as its owner.',
      'critical',
      'high',
    ),
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/sendgrid-api-key',
      'SendGrid API key',
      'A SendGrid API key was found.',
      'high',
      'high',
    ),
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    group: 1,
  },
  {
    rule: rule('secrets/openai-api-key', 'OpenAI API key', 'An OpenAI API key was found.', 'high', 'high'),
    regex: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/anthropic-api-key',
      'Anthropic API key',
      'An Anthropic API key was found.',
      'high',
      'high',
    ),
    regex: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/database-url-credentials',
      'Database connection string with embedded password',
      'A database/broker connection URL contains an inline password.',
      'high',
      'medium',
    ),
    regex:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^:\s/"'@]+:([^@\s"'/]{4,})@/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/npmrc-auth-token',
      'Registry auth token in .npmrc',
      'An .npmrc contains a literal registry auth token instead of an environment variable reference.',
      'high',
      'high',
    ),
    regex: /_auth(?:Token)?\s*=\s*([^\s$"'][^\s"']{15,})/g,
    group: 1,
  },
  {
    rule: rule(
      'secrets/jwt-literal',
      'Hardcoded JSON Web Token',
      'A literal signed JWT was found. If it is a long-lived token it can be replayed.',
      'medium',
      'low',
      { falsePositiveNotes: 'Test fixtures often contain expired example tokens.' },
    ),
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})\b/g,
    group: 1,
  },
];

export const GENERIC_SECRET_RULE = rule(
  'secrets/hardcoded-credential',
  'Hardcoded credential',
  'A password, secret, token or API key appears to be assigned a literal value.',
  'high',
  'medium',
  {
    falsePositiveNotes:
      'Values that look random but are not credentials (hashes, IDs) can match. Obvious placeholders are filtered out.',
  },
);

/**
 * `key = "value"` / `key: 'value'` / `KEY=value` where the key name suggests a
 * credential. Group 1: key name, group 2: value.
 */
export const GENERIC_ASSIGNMENT =
  /(?<![\w.])([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|credentials?)[\w-]*)["']?\s*(?:[:=]|:=|=>)\s*(?:["'`]([^"'`\s]{8,200})["'`]|([^\s"'`#;,]{12,200})$)/gi;

export const SECRET_KEY_DENYLIST =
  /(?:token[_-]?(?:type|url|endpoint|name|length|expir|ttl)|(?:secret|password|token)[_-]?(?:name|field|label|placeholder|length|min|max|policy|regex|pattern|header|path|key[_-]?name|env|var)|public|csrf[_-]?token[_-]?name|passwordless|_url$|url$|_path$|filename)/i;
