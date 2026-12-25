/**
 * AST pattern checks that do not need taint tracking. Each check inspects a
 * specific API with its arguments and context; none fires merely because an
 * API is used.
 */
import ts from 'typescript';
import type { Confidence, RuleMeta, Severity } from '../../core/types.js';
import { redactLine } from '../secrets/redact.js';
import {
  assignedName,
  enclosingFunction,
  isBooleanLiteral,
  lineSnippet,
  memberChain,
  numberValue,
  objectProp,
  resolveCallee,
  skipOuter,
  stringValue,
  type ImportMap,
  type ResolvedCallee,
} from './ast.js';
import { PATTERN_RULES as R, TAINT_RULES } from './rules-meta.js';

export interface PatternReport {
  rule: RuleMeta;
  node: ts.Node;
  message: string;
  severity?: Severity;
  confidence?: Confidence;
  /** Literal secret to redact from the evidence snippet. */
  redact?: string;
}

/** Facts collected across the whole project before per-file checks run. */
export interface ProjectFacts {
  usesHelmet: boolean;
  disablesPoweredBy: boolean;
  usesRateLimiter: boolean;
  /** `app.use(authMiddleware)` style registrations (any path). */
  globalAuthPrefixes: string[];
}

export function emptyFacts(): ProjectFacts {
  return { usesHelmet: false, disablesPoweredBy: false, usesRateLimiter: false, globalAuthPrefixes: [] };
}

const RATE_LIMIT_MODULES =
  /^(express-rate-limit|rate-limiter-flexible|express-slow-down|@nestjs\/throttler|express-brute|@upstash\/ratelimit|@fastify\/rate-limit|fastify-rate-limit|koa-ratelimit|hono-rate-limiter|limiter)$/;
const AUTH_MIDDLEWARE =
  /auth|jwt|passport|session|requireUser|requireLogin|protect|guard|verifyToken|ensureLogged|isAuthenticated|isLoggedIn|clerk|requireAdmin|isAdmin|checkRole|authorize|acl|permission/i;

/** Pre-pass over a file to collect project-wide facts. */
export function collectFacts(sf: ts.SourceFile, imports: ImportMap, facts: ProjectFacts): void {
  for (const b of imports.values()) {
    if (b.module === 'helmet') facts.usesHelmet = true;
    if (RATE_LIMIT_MODULES.test(b.module)) facts.usesRateLimiter = true;
  }
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const chain = memberChain(node.expression);
      const last = chain?.[chain.length - 1];
      if (last === 'disable' && stringValue(node.arguments[0]) === 'x-powered-by')
        facts.disablesPoweredBy = true;
      if (last === 'use' || last === 'all') {
        const prefix = stringValue(node.arguments[0]);
        const mws = node.arguments.filter((a) => !ts.isStringLiteralLike(a));
        if (mws.some((a) => AUTH_MIDDLEWARE.test(a.getText(sf).slice(0, 200))))
          facts.globalAuthPrefixes.push(prefix ?? '/');
      }
      if (/^(useGlobalGuards|APP_GUARD)$/.test(last ?? '')) facts.globalAuthPrefixes.push('/');
    }
    if (ts.isIdentifier(node) && node.text === 'APP_GUARD') facts.globalAuthPrefixes.push('/');
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

const SECURITY_WORDS =
  /^(token|secret|password|passwd|pwd|nonce|salt|otp|key|session|csrf|xsrf|apikey|auth|verification|reset|invite|code|pin|credential|seed|iv|challenge|state|signature|hmac|jwt)$/;
const NON_SECURITY_WORDS =
  /^(etag|cache|checksum|fingerprint|filename|file|hash|color|colour|id|key|keys|anim|animation|frame|keyframe|delay|jitter|sample|shuffle|index|position|offset|random|width|height|x|y|z|opacity|duration|chart|style|class|classname|avatar|placeholder|mock|fake|test|demo|example)$/;

function words(name: string | undefined): string[] {
  if (!name) return [];
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

function securityContext(node: ts.Node): 'security' | 'password' | 'benign' | 'unknown' {
  const names = [assignedName(node), functionNameOf(enclosingFunction(node))];
  const ws = names.flatMap(words);
  if (ws.some((w) => /^(password|passwd|pwd|passphrase)$/.test(w))) return 'password';
  const security = ws.filter((w) => SECURITY_WORDS.test(w) && w !== 'key' && w !== 'code' && w !== 'state');
  if (security.length) return 'security';
  if (
    ws.includes('key') &&
    ws.some((w) => ['api', 'secret', 'private', 'encryption', 'signing', 'access'].includes(w))
  )
    return 'security';
  if (ws.length && ws.every((w) => NON_SECURITY_WORDS.test(w) || !SECURITY_WORDS.test(w)))
    return ws.some((w) => NON_SECURITY_WORDS.test(w)) ? 'benign' : 'unknown';
  return 'unknown';
}

function functionNameOf(fn: ts.FunctionLikeDeclaration | undefined): string | undefined {
  if (!fn) return undefined;
  if (fn.name && ts.isIdentifier(fn.name)) return fn.name.text;
  const p = fn.parent;
  if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text;
  if (p && ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) return p.name.text;
  return undefined;
}

function literalSecret(expr: ts.Expression | undefined): string | undefined {
  if (!expr) return undefined;
  const e = skipOuter(expr);
  const direct = stringValue(e);
  if (direct !== undefined) return direct.length > 0 ? direct : undefined;
  if (ts.isNoSubstitutionTemplateLiteral(e)) return e.text || undefined;
  // Buffer.from('literal') / Buffer.from('hex', 'hex')
  if (ts.isCallExpression(e)) {
    const chain = memberChain(e.expression)?.join('.');
    if (chain === 'Buffer.from' || chain === 'TextEncoder().encode') return stringValue(e.arguments[0]);
  }
  // `process.env.X || 'fallback'` — a hardcoded fallback secret is still hardcoded.
  if (
    ts.isBinaryExpression(e) &&
    (e.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
  ) {
    return literalSecret(e.right);
  }
  return undefined;
}

function sizeToBytes(v: ts.Expression | undefined): number | undefined {
  const n = numberValue(v);
  if (n !== undefined) return n;
  const s = stringValue(v);
  if (!s) return undefined;
  const m = /^\s*(\d+(?:\.\d+)?)\s*(b|kb|mb|gb)?\s*$/i.exec(s);
  if (!m) return undefined;
  const mult = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3 }[(m[2] ?? 'b').toLowerCase() as 'b'];
  return Number(m[1]) * mult;
}

function isLocalUrl(url: string): boolean {
  return (
    /^http:\/\/(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[^/:]+\.(local|localhost|internal|test|example)|example\.(com|org|net)|host\.docker\.internal)([:/]|$)/i.test(
      url,
    ) ||
    /^http:\/\/(www\.)?w3\.org\//i.test(url) ||
    /^http:\/\/schemas\./i.test(url) ||
    /^http:\/\/[^/]*\$\{/.test(url)
  );
}

const SENSITIVE_ROUTE =
  /(^|\/)(admin|internal|debug|private|manage(ment)?|superuser|sudo|impersonat\w*|backdoor|_?ops|system|maintenance|config(uration)?|metrics|actuator|graphql-admin)(\/|$|:)|\/users?\/:\w+\/(role|roles|permissions|admin)/i;
const AUTH_ROUTE =
  /(^|\/)(login|log-in|signin|sign-in|auth\/(token|login|callback)|token|password\/(reset|forgot)|reset[-_]?password|forgot[-_]?password|otp|mfa|2fa|verify[-_]?(otp|code|email)?|register|signup|sign-up)(\/|$)/i;

export interface PatternContext {
  sf: ts.SourceFile;
  imports: ImportMap;
  facts: ProjectFacts;
  isTestFile: boolean;
  frameworks: ReadonlySet<string>;
}

export function runPatternChecks(ctx: PatternContext): PatternReport[] {
  const out: PatternReport[] = [];
  const { sf, imports } = ctx;
  const report = (r: PatternReport) => out.push(r);
  let expressAppReported = false;
  const jwtDecodes: ts.CallExpression[] = [];
  let jwtVerifyInFile = false;

  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const c = resolveCallee(node.expression, imports);
      if (c) checkCall(node, c);
    } else if (ts.isPropertyAssignment(node)) {
      checkProperty(node);
    } else if (ts.isBinaryExpression(node)) {
      checkBinary(node);
    } else if (ts.isMethodDeclaration(node)) {
      checkNestRoute(node);
    } else if (ts.isPropertyAccessExpression(node)) {
      checkPublicEnv(node);
    }
    ts.forEachChild(node, visit);
  };

  const checkCall = (call: ts.CallExpression | ts.NewExpression, c: ResolvedCallee) => {
    const args = call.arguments ?? ts.factory.createNodeArray<ts.Expression>();
    const path = c.path.join('.');
    const last = c.chain[c.chain.length - 1] ?? '';

    // --- Angular DomSanitizer bypass with a dynamic value ---
    if (ANGULAR_BYPASS.has(last) && c.chain.length >= 2 && args[0]) {
      const a = skipOuter(args[0]);
      if (stringValue(a) === undefined && !ts.isNoSubstitutionTemplateLiteral(a))
        report({
          rule: R.angularBypassSecurityTrust,
          node: call,
          message: `${last}() disables Angular's sanitization for a value that is not a constant.`,
        });
    }
    const isCrypto = c.module === 'crypto';

    // --- hashing ---
    if ((isCrypto && path === 'createHash') || (!c.module && c.chain.join('.') === 'crypto.createHash')) {
      const alg = stringValue(args[0])?.toLowerCase();
      if (alg && /^(md5|md4|md2|sha1|sha-1|ripemd|rmd160)$/.test(alg)) weakHash(call, alg);
    }
    if (
      (c.module === 'crypto-js' && /^(MD5|SHA1)$/.test(c.path[c.path.length - 1] ?? '')) ||
      (c.module === 'md5' && c.path.length <= 1) ||
      (c.module === 'sha1' && c.path.length <= 1)
    ) {
      weakHash(call, c.module === 'crypto-js' ? c.path[c.path.length - 1]!.toLowerCase() : c.module!);
    }
    if (
      (c.module === 'bcrypt' || c.module === 'bcryptjs') &&
      ['hash', 'hashSync', 'genSalt', 'genSaltSync'].includes(path)
    ) {
      const rounds = numberValue(path.startsWith('genSalt') ? args[0] : args[1]);
      if (rounds !== undefined && rounds < 10) {
        report({
          rule: R.weakPasswordHash,
          node: call,
          message: `bcrypt cost factor ${rounds} is below the recommended minimum of 10.`,
        });
      }
    }
    // --- ciphers ---
    if (isCrypto && (path === 'createCipher' || path === 'createDecipher')) {
      report({
        rule: R.weakCipher,
        node: call,
        message: `crypto.${path}() is deprecated: it derives the key with a single MD5 pass and uses no IV.`,
      });
    }
    if (isCrypto && (path === 'createCipheriv' || path === 'createDecipheriv')) {
      const alg = stringValue(args[0])?.toLowerCase();
      if (
        alg &&
        /(^|-)(des|des3|des-ede3?|rc4|rc2|bf|blowfish|idea|cast5?|seed)(-|$)|-ecb$|^aes-\d+-ecb$/.test(alg)
      ) {
        report({ rule: R.weakCipher, node: call, message: `Cipher "${alg}" is broken or uses ECB mode.` });
      }
      // Decryption has to reuse whatever IV the data was encrypted with, so only encryption is reported.
      if (path === 'createCipheriv' && !/ecb/.test(alg ?? '') && args[2] && isConstantIv(args[2], sf))
        report({ rule: R.staticIv, node: call, message: 'The IV passed to createCipheriv() is a constant.' });
      const key = literalSecret(args[1]);
      if (key)
        report({
          rule: R.hardcodedKey,
          node: call,
          message: 'Encryption key is a hardcoded literal.',
          redact: key,
        });
    }
    if (
      isCrypto &&
      (path === 'createHmac' ||
        path === 'createSecretKey' ||
        path === 'pbkdf2' ||
        path === 'pbkdf2Sync' ||
        path === 'scrypt' ||
        path === 'scryptSync')
    ) {
      const keyArg = path.startsWith('createHmac')
        ? args[1]
        : path === 'createSecretKey'
          ? args[0]
          : undefined;
      const key = literalSecret(keyArg);
      if (key)
        report({
          rule: R.hardcodedKey,
          node: call,
          message: 'HMAC/secret key is a hardcoded literal.',
          redact: key,
        });
      if (path === 'pbkdf2' || path === 'pbkdf2Sync') {
        const iter = numberValue(args[2]);
        const digest = stringValue(args[4])?.toLowerCase();
        if ((iter !== undefined && iter < 100_000) || (digest && /^(md5|sha1)$/.test(digest))) {
          report({
            rule: R.weakPasswordHash,
            node: call,
            message: `PBKDF2 configured with ${iter !== undefined ? `${iter} iterations` : ''}${digest ? ` digest ${digest}` : ''}; OWASP recommends ≥ 600,000 iterations with SHA-256.`,
          });
        }
      }
    }
    // --- randomness ---
    if (!c.module && c.chain.join('.') === 'Math.random') {
      const ctxKind = securityContext(call);
      if (ctxKind === 'security' || ctxKind === 'password') {
        report({
          rule: R.insecureRandom,
          node: call,
          message: `Math.random() generates "${assignedName(call) ?? functionNameOf(enclosingFunction(call))}", which looks security-sensitive.`,
        });
      }
    }
    // --- JWT ---
    if (c.module === 'jsonwebtoken' || c.module === 'jose' || (!c.module && c.chain[0] === 'jwt')) {
      const fn = c.module ? path : c.chain.slice(1).join('.');
      if (fn === 'sign' || fn === 'verify') {
        const key = literalSecret(args[1]);
        if (key && !/^-----BEGIN (PUBLIC KEY|CERTIFICATE)/.test(key)) {
          report({
            rule: R.hardcodedKey,
            node: call,
            message: `JWT ${fn === 'sign' ? 'signing' : 'verification'} secret is a hardcoded literal.`,
            redact: key,
          });
        }
        const opts = args[2];
        const algs = objectProp(opts, fn === 'sign' ? 'algorithm' : 'algorithms');
        const algText = algs?.getText(sf) ?? '';
        if (/['"`]none['"`]/i.test(algText)) {
          report({ rule: R.jwtNone, node: call, message: `jwt.${fn}() allows the "none" algorithm.` });
        } else if (fn === 'verify' && c.module === 'jsonwebtoken' && !algs) {
          report({
            rule: R.jwtNoAlgorithms,
            node: call,
            message: 'jwt.verify() is called without an `algorithms` allowlist.',
          });
        }
        if (fn === 'verify') jwtVerifyInFile = true;
      }
      if (fn === 'decode' && c.module === 'jsonwebtoken' && ts.isCallExpression(call)) jwtDecodes.push(call);
    }
    // --- sessions & cookies ---
    if (c.module === 'express-session' || c.module === 'cookie-session') {
      const opts = args[0];
      const secret = objectProp(opts, 'secret');
      const lit = literalSecret(secret);
      if (lit)
        report({
          rule: R.hardcodedKey,
          node: call,
          message: 'Session secret is a hardcoded literal.',
          redact: lit,
        });
      const keys = objectProp(opts, 'keys');
      if (keys && ts.isArrayLiteralExpression(skipOuter(keys))) {
        for (const k of (skipOuter(keys) as ts.ArrayLiteralExpression).elements) {
          const kl = literalSecret(k);
          if (kl)
            report({
              rule: R.hardcodedKey,
              node: call,
              message: 'cookie-session key is a hardcoded literal.',
              redact: kl,
            });
        }
      }
      const cookie = objectProp(opts, 'cookie') ?? opts;
      if (
        isBooleanLiteral(objectProp(cookie, 'secure'), false) ||
        isBooleanLiteral(objectProp(cookie, 'httpOnly'), false)
      ) {
        report({
          rule: R.sessionConfig,
          node: call,
          message: 'Session cookie is configured with `secure: false` or `httpOnly: false`.',
        });
      }
    }
    if (c.module === 'cookie-parser') {
      const lit = literalSecret(args[0]);
      if (lit)
        report({
          rule: R.hardcodedKey,
          node: call,
          message: 'Cookie signing secret is a hardcoded literal.',
          redact: lit,
        });
    }
    if (
      last === 'cookie' &&
      /^(res|response|reply|ctx\.cookies)$/.test(c.chain.slice(0, -1).join('.')) &&
      args.length >= 2
    ) {
      checkCookie(call, args);
    }
    if (last === 'set' && c.chain.join('.') === 'ctx.cookies.set' && args.length >= 2)
      checkCookie(call, args);
    // --- CORS ---
    if (c.module === 'cors' || last === 'enableCors' || c.module === '@fastify/cors') {
      checkCors(call, args[last === 'enableCors' ? 0 : c.module === '@fastify/cors' ? 1 : 0]);
    }
    if (
      ['setHeader', 'header', 'set', 'append'].includes(last) &&
      /^(res|response|reply|ctx|headers)$/.test(c.chain[0] ?? '')
    ) {
      const name = stringValue(args[0])?.toLowerCase();
      if (name === 'access-control-allow-origin') {
        const v = args[1] && skipOuter(args[1]);
        const vText = v?.getText(sf) ?? '';
        if (v && /headers\.origin|header\(['"]origin|get\(['"]origin/i.test(vText)) {
          report({
            rule: R.insecureCors,
            node: call,
            message: 'Access-Control-Allow-Origin reflects the request Origin header without validation.',
            confidence: /credentials/i.test(sf.text) ? 'high' : 'medium',
          });
        } else if (stringValue(v) === '*') {
          report({
            rule: R.permissiveCors,
            node: call,
            message: 'Access-Control-Allow-Origin is set to "*".',
          });
        }
      }
    }
    // --- TLS ---
    if (
      c.module === 'tls' &&
      (path === 'createSecureContext' || path === 'connect' || path === 'createServer')
    ) {
      checkTlsOptions(call, args[0]);
    }
    // --- Express ---
    if (
      c.module === 'express' &&
      (c.path.length === 0 || path === 'default') &&
      !ctx.isTestFile &&
      !expressAppReported
    ) {
      expressAppReported = true;
      if (!ctx.facts.usesHelmet && !ctx.facts.disablesPoweredBy) {
        report({
          rule: R.missingHelmet,
          node: call,
          message: 'No helmet() middleware or equivalent security headers were found in the project.',
        });
      }
    }
    if (
      (c.module === 'express' && ['json', 'urlencoded', 'raw', 'text'].includes(path)) ||
      (c.module === 'body-parser' && ['json', 'urlencoded', 'raw', 'text'].includes(path))
    ) {
      const bytes = sizeToBytes(objectProp(args[0], 'limit'));
      if (bytes !== undefined && bytes > 10 * 1024 * 1024) {
        report({
          rule: R.excessiveBodyLimit,
          node: call,
          message: `Body parser limit is ${Math.round(bytes / 1024 / 1024)} MB.`,
        });
      }
    }
    if (c.module === 'multer' && (c.path.length === 0 || path === 'default')) {
      const opts = args[0];
      const hasLimit = !!objectProp(objectProp(opts, 'limits'), 'fileSize');
      const hasFilter = !!objectProp(opts, 'fileFilter');
      if (!hasLimit && !hasFilter) {
        report({
          rule: R.unsafeUpload,
          node: call,
          message: 'multer is configured without `limits.fileSize` and without `fileFilter`.',
        });
      }
    }
    // --- Routes: authentication / rate limiting ---
    if (
      ts.isCallExpression(call) &&
      ['get', 'post', 'put', 'patch', 'delete', 'all'].includes(last) &&
      c.chain.length >= 2
    ) {
      const routePath = stringValue(args[0]);
      if (routePath?.startsWith('/')) checkRoute(call, last, routePath, args.length - 1);
    }
    // --- Error disclosure ---
    if (['send', 'json', 'end', 'write'].includes(last) && /^(res|response|reply)$/.test(c.chain[0] ?? '')) {
      for (const a of args) {
        if (/\b(err|error|e|ex|exception)\.stack\b/.test(a.getText(sf))) {
          report({
            rule: R.errorDisclosure,
            node: call,
            message: 'A stack trace is included in the response body.',
          });
          break;
        }
      }
    }
    // --- Dynamic code ---
    if (!c.module && c.chain.length === 1 && (c.chain[0] === 'eval' || c.chain[0] === 'Function')) {
      const a = args[0];
      if (a && !ts.isStringLiteralLike(skipOuter(a))) {
        report({
          rule: R.dynamicEval,
          node: call,
          message: `${c.chain[0]}() is called with a dynamic argument.`,
        });
      }
    }
    // --- Web storage ---
    if (!c.module && /^(window\.)?(localStorage|sessionStorage)\.setItem$/.test(c.chain.join('.'))) {
      const key = stringValue(args[0]);
      if (
        key &&
        /token|jwt|auth|session|access|refresh|secret|password|api[-_]?key|bearer|credential/i.test(key)
      ) {
        report({
          rule: R.clientTokenStorage,
          node: call,
          message: `"${key}" is stored in ${c.chain.includes('sessionStorage') ? 'sessionStorage' : 'localStorage'}.`,
        });
      }
    }
    // --- Cleartext HTTP ---
    if (args[0]) {
      const url =
        stringValue(args[0]) ??
        (ts.isTemplateExpression(skipOuter(args[0]))
          ? (skipOuter(args[0]) as ts.TemplateExpression).head.text
          : undefined);
      const isClient =
        (!c.module && ['fetch', 'window.fetch'].includes(c.chain.join('.'))) ||
        ['axios', 'got', 'node-fetch', 'superagent', 'request', 'ky', 'undici'].includes(c.module ?? '') ||
        (c.module === 'http' && ['get', 'request'].includes(path));
      if (isClient && url && /^http:\/\//i.test(url) && !isLocalUrl(url)) {
        report({
          rule: R.insecureHttp,
          node: call,
          message: `Request to cleartext URL ${url.slice(0, 80)}.`,
        });
      }
    }
    // --- Temp files ---
    if (
      (c.module === 'fs' || c.module === 'fs-extra') &&
      /^(writeFile|writeFileSync|createWriteStream|open|openSync|appendFile|appendFileSync)$/.test(
        c.path[c.path.length - 1] ?? '',
      )
    ) {
      const target = args[0] && skipOuter(args[0]);
      const literal = stringValue(target);
      const tmpJoin =
        target &&
        ts.isCallExpression(target) &&
        /tmpdir\(\)/.test(target.getText(sf)) &&
        target.arguments.slice(1).every((x) => stringValue(x) !== undefined);
      if ((literal && /^\/(tmp|var\/tmp)\//.test(literal)) || tmpJoin) {
        report({
          rule: R.insecureTempFile,
          node: call,
          message: 'File is written to a fixed, predictable path in the shared temp directory.',
        });
      }
    }
    // --- Archives ---
    if (last === 'extractAllTo' && [...imports.values()].some((b) => b.module === 'adm-zip')) {
      report({
        rule: R.unsafeArchive,
        node: call,
        message: 'adm-zip extractAllTo() extracts every entry without validating paths.',
      });
    }
    if (c.module === 'decompress' && (c.path.length === 0 || path === 'default')) {
      report({
        rule: R.unsafeArchive,
        node: call,
        message: 'decompress() extracts archives without path validation in older versions (CVE-2020-12265).',
        confidence: 'low',
      });
    }
    // --- postMessage ---
    if (last === 'addEventListener' && stringValue(args[0]) === 'message') {
      const handler = args[1] && skipOuter(args[1]);
      if (handler && (ts.isArrowFunction(handler) || ts.isFunctionExpression(handler))) {
        const text = handler.body.getText(sf);
        if (/\.data\b/.test(text) && !/\.origin\b|\.source\b/.test(text)) {
          report({
            rule: R.postMessageOrigin,
            node: call,
            message: 'The message handler reads event.data but never checks event.origin.',
          });
        }
      }
    }
    if (
      last === 'postMessage' &&
      stringValue(args[1]) === '*' &&
      c.chain.length >= 2 &&
      !/^(self|worker|port\d*|parentPort|channel)$/i.test(c.chain[0] ?? '')
    ) {
      report({ rule: R.postMessageWildcard, node: call, message: 'postMessage() targets "*".' });
    }
    // --- XXE ---
    if (
      (c.module === 'libxmljs' || c.module === 'libxmljs2') &&
      /parseXml(String)?|parseXmlAsync/.test(path)
    ) {
      if (isBooleanLiteral(objectProp(args[1], 'noent'), true)) {
        report({
          rule: TAINT_RULES.xxe,
          node: call,
          message: 'libxmljs is called with `noent: true`, enabling external entity expansion.',
        });
      }
    }
  };

  const weakHash = (call: ts.Node, alg: string) => {
    const ctxKind = securityContext(call);
    if (ctxKind === 'password') {
      report({
        rule: R.weakPasswordHash,
        node: call,
        message: `Password hashed with ${alg.toUpperCase()}, a fast general-purpose hash.`,
      });
    } else if (ctxKind === 'benign') {
      report({
        rule: R.weakHash,
        node: call,
        message: `${alg.toUpperCase()} used in an apparently non-security context.`,
        severity: 'info',
        confidence: 'medium',
      });
    } else {
      report({
        rule: R.weakHash,
        node: call,
        message: `${alg.toUpperCase()} hash used${ctxKind === 'security' ? ' for a security-sensitive value' : ''}.`,
        severity: ctxKind === 'security' ? 'medium' : 'low',
      });
    }
  };

  const checkCookie = (call: ts.CallExpression | ts.NewExpression, args: ts.NodeArray<ts.Expression>) => {
    const name = stringValue(args[0]) ?? '';
    const opts = args[2];
    const problems: string[] = [];
    if (isBooleanLiteral(objectProp(opts, 'httpOnly'), false)) problems.push('`httpOnly: false`');
    if (isBooleanLiteral(objectProp(opts, 'secure'), false)) problems.push('`secure: false`');
    if (
      /^none$/i.test(stringValue(objectProp(opts, 'sameSite')) ?? '') &&
      !isBooleanLiteral(objectProp(opts, 'secure'), true)
    ) {
      problems.push('`sameSite: "none"` without `secure: true`');
    }
    const sensitive = /token|session|sid|auth|jwt|refresh|access|remember/i.test(name);
    if (problems.length) {
      report({
        rule: R.insecureCookie,
        node: call,
        message: `Cookie "${name || '(dynamic)'}" is set with ${problems.join(', ')}.`,
      });
    } else if (
      sensitive &&
      !isBooleanLiteral(objectProp(opts, 'httpOnly'), true) &&
      !(opts && ts.isIdentifier(skipOuter(opts)))
    ) {
      report({
        rule: R.insecureCookie,
        node: call,
        message: `Sensitive cookie "${name}" is set without \`httpOnly: true\` (Express defaults to httpOnly false).`,
        confidence: 'medium',
      });
    }
  };

  const checkCors = (call: ts.Node, opts: ts.Expression | undefined) => {
    if (!opts) {
      report({
        rule: R.permissiveCors,
        node: call,
        message: 'cors() is used with default options, which allow every origin.',
      });
      return;
    }
    const origin = objectProp(opts, 'origin');
    const credentials = isBooleanLiteral(objectProp(opts, 'credentials'), true);
    const wildcard = stringValue(origin) === '*' || isBooleanLiteral(origin, true);
    const reflectAll =
      origin &&
      (ts.isArrowFunction(skipOuter(origin)) || ts.isFunctionExpression(skipOuter(origin))) &&
      /callback\(\s*null\s*,\s*true\s*\)|cb\(\s*null\s*,\s*true\s*\)/.test(origin.getText(sf)) &&
      !/includes|indexOf|test\(|===|has\(/.test(origin.getText(sf));
    if ((wildcard || reflectAll) && credentials) {
      report({
        rule: R.insecureCors,
        node: call,
        message: `CORS allows ${reflectAll || isBooleanLiteral(origin, true) ? 'any reflected origin' : '"*"'} together with credentials.`,
      });
    } else if (wildcard || reflectAll || (!origin && ts.isObjectLiteralExpression(skipOuter(opts)))) {
      report({ rule: R.permissiveCors, node: call, message: 'CORS allows any origin.' });
    }
  };

  const checkTlsOptions = (call: ts.Node, opts: ts.Expression | undefined) => {
    const min = stringValue(objectProp(opts, 'minVersion'));
    const proto = stringValue(objectProp(opts, 'secureProtocol'));
    if (
      (min && /^(TLSv1|TLSv1\.1|SSLv3)$/.test(min)) ||
      (proto && /SSLv2|SSLv3|TLSv1_method|TLSv1_1_method/.test(proto))
    ) {
      report({
        rule: R.insecureTlsVersion,
        node: call,
        message: `Obsolete protocol allowed (${min ?? proto}).`,
      });
    }
  };

  const checkProperty = (p: ts.PropertyAssignment) => {
    const name = p.name.getText(sf).replace(/['"]/g, '');
    if ((name === 'rejectUnauthorized' || name === 'strictSSL') && isBooleanLiteral(p.initializer, false)) {
      report({
        rule: R.tlsDisabled,
        node: p,
        message: `\`${name}: false\` disables certificate validation.`,
      });
    }
    if (name === 'minVersion' || name === 'secureProtocol') {
      const v = stringValue(p.initializer);
      if (v && /^(TLSv1|TLSv1\.1|SSLv3)$|SSLv2|SSLv3_method|TLSv1_method|TLSv1_1_method/.test(v)) {
        report({ rule: R.insecureTlsVersion, node: p, message: `Obsolete protocol allowed (${v}).` });
      }
    }
  };

  const checkBinary = (b: ts.BinaryExpression) => {
    const op = b.operatorToken.kind;
    if (op === ts.SyntaxKind.EqualsToken) {
      const chain = memberChain(b.left)?.join('.');
      if (
        chain === 'process.env.NODE_TLS_REJECT_UNAUTHORIZED' &&
        ['0', 'false'].includes(stringValue(b.right) ?? String(numberValue(b.right)))
      ) {
        report({
          rule: R.tlsDisabled,
          node: b,
          message: 'NODE_TLS_REJECT_UNAUTHORIZED is set to 0, disabling TLS verification process-wide.',
        });
      }
      const left = memberChain(b.left);
      if (
        left &&
        /^(window\.)?(localStorage|sessionStorage)$/.test(left.slice(0, -1).join('.')) &&
        /token|jwt|auth|session|secret|password/i.test(left[left.length - 1]!)
      ) {
        report({
          rule: R.clientTokenStorage,
          node: b,
          message: `"${left[left.length - 1]}" is stored in Web Storage.`,
        });
      }
      return;
    }
    const eq = [
      ts.SyntaxKind.EqualsEqualsEqualsToken,
      ts.SyntaxKind.EqualsEqualsToken,
      ts.SyntaxKind.ExclamationEqualsEqualsToken,
      ts.SyntaxKind.ExclamationEqualsToken,
    ].includes(op);
    if (!eq) return;
    checkTiming(b);
    const l = memberChain(b.left);
    const r = memberChain(b.right);
    if (!l || !r) return;
    const isPwd = (ch: string[]) => /^(password|passwd|pwd|pass)$/i.test(ch[ch.length - 1]!);
    const stored = (ch: string[]) =>
      isPwd(ch) &&
      ch.length >= 2 &&
      /^(user|account|admin|row|record|result|found|existing|dbUser|member|customer|u|this)$/i.test(ch[0]!);
    const input = (ch: string[]) =>
      /password|passwd|pwd/i.test(ch.join('.')) &&
      (/^(req|request|body|input|credentials|data|args|params|payload|dto|form|values)$/i.test(ch[0]!) ||
        ch.length === 1);
    if ((stored(l) && input(r)) || (stored(r) && input(l))) {
      report({
        rule: R.plaintextPassword,
        node: b,
        message: 'A submitted password is compared with a stored password using a plain equality operator.',
      });
    }
  };

  const checkTiming = (b: ts.BinaryExpression) => {
    for (const [secret, other] of [
      [b.left, b.right],
      [b.right, b.left],
    ] as const) {
      const o = skipOuter(other);
      if (stringValue(o) !== undefined || isNullish(o) || ts.isTypeOfExpression(o)) continue;
      if (computesHmac(constInitializer(secret, sf), sf)) {
        report({ rule: R.timingUnsafe, node: b, message: 'An HMAC is compared with an equality operator.' });
        return;
      }
      const chain = memberChain(secret);
      if (
        chain?.length === 3 &&
        chain[0] === 'process' &&
        chain[1] === 'env' &&
        /SECRET|TOKEN|API_?KEY|PASSWORD|SIGNATURE/.test(chain[2]!) &&
        !/^process\.env\b/.test(o.getText(sf))
      ) {
        report({
          rule: R.timingUnsafe,
          node: b,
          message: `${chain[2]} is compared with an equality operator.`,
          severity: 'low',
        });
        return;
      }
    }
  };

  const checkRoute = (call: ts.CallExpression, method: string, routePath: string, handlerCount: number) => {
    const chain = memberChain(call.expression) ?? [];
    const receiver = chain.slice(0, -1).join('.');
    if (!/^(app|router|server|api|routes?|r|v\d|admin|fastify|instance)$|router$|Router$/i.test(receiver))
      return;
    const middlewares = call.arguments.slice(1, -1);
    const hasAuthMw = middlewares.some((m) => AUTH_MIDDLEWARE.test(m.getText(sf).slice(0, 200)));
    const globallyProtected = ctx.facts.globalAuthPrefixes.some((p) => routePath.startsWith(p));
    if (SENSITIVE_ROUTE.test(routePath) && handlerCount <= 1 && !hasAuthMw && !globallyProtected) {
      report({
        rule: R.missingAuth,
        node: call,
        message: `${method.toUpperCase()} ${routePath} has no route-level middleware and no global authentication middleware was found.`,
      });
    }
    if (
      AUTH_ROUTE.test(routePath) &&
      method !== 'get' &&
      !ctx.facts.usesRateLimiter &&
      !middlewares.some((m) => /limit|throttl|brute|slowDown/i.test(m.getText(sf)))
    ) {
      report({
        rule: R.missingRateLimit,
        node: call,
        message: `${method.toUpperCase()} ${routePath} is an authentication endpoint and no rate limiter is used in the project.`,
      });
    }
  };

  const checkNestRoute = (m: ts.MethodDeclaration) => {
    if (!ctx.frameworks.has('nestjs') || ctx.facts.usesRateLimiter) return;
    for (const d of ts.getDecorators(m) ?? []) {
      if (!ts.isCallExpression(d.expression) || !ts.isIdentifier(d.expression.expression)) continue;
      const verb = d.expression.expression.text;
      if (!['Post', 'Put', 'Patch'].includes(verb)) continue;
      const routePath = `/${stringValue(d.expression.arguments[0]) ?? ''}`;
      const cls = m.parent;
      const prefix = ts.isClassDeclaration(cls)
        ? (ts.getDecorators(cls) ?? [])
            .map((x) =>
              ts.isCallExpression(x.expression) ? stringValue(x.expression.arguments[0]) : undefined,
            )
            .find(Boolean)
        : undefined;
      const full = `/${prefix ?? ''}${routePath}`.replace(/\/+/g, '/');
      if (AUTH_ROUTE.test(full)) {
        report({
          rule: R.missingRateLimit,
          node: m.name,
          message: `@${verb}('${full}') is an authentication endpoint and no rate limiter (e.g. @nestjs/throttler) is used in the project.`,
        });
      }
    }
  };

  const checkPublicEnv = (p: ts.PropertyAccessExpression) => {
    const obj = p.expression;
    // process.env.X
    const chain = memberChain(p);
    const viaProcess = chain?.length === 3 && chain[0] === 'process' && chain[1] === 'env';
    // import.meta.env.X (`import.meta` is a MetaProperty, not an identifier chain)
    const viaImportMeta =
      ts.isPropertyAccessExpression(obj) && obj.name.text === 'env' && ts.isMetaProperty(obj.expression);
    if (!viaProcess && !viaImportMeta) return;
    const name = p.name.text;
    if (isPublicSecretName(name)) {
      report({
        rule: R.publicEnvSecret,
        node: p,
        message: `${name} is a client-exposed variable whose name suggests a secret.`,
      });
    }
  };

  visit(sf);

  // jwt.decode() used for authentication in a file that never verifies tokens.
  if (!jwtVerifyInFile) {
    for (const call of jwtDecodes) {
      const fnText = enclosingFunction(call)?.getText(sf) ?? sf.text;
      if (/req\.user|user\s*=|role|isAdmin|permission|auth|userId/i.test(fnText)) {
        report({
          rule: R.jwtNoVerify,
          node: call,
          message:
            'jwt.decode() is used in an authentication context and jwt.verify() is not called in this file.',
        });
      }
    }
  }
  if (NEXT_CONFIG_FILE.test(sf.fileName.replace(/\\/g, '/'))) out.push(...checkNextConfig(sf));
  return out;
}

const isNullish = (e: ts.Expression) =>
  e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === 'undefined');

/** The initializer of a `const` in the same file when `expr` names one, otherwise `expr` itself. */
function constInitializer(expr: ts.Expression, sf: ts.SourceFile): ts.Expression {
  const e = skipOuter(expr);
  if (!ts.isIdentifier(e)) return e;
  // The nearest enclosing scope that declares the name.
  for (let scope: ts.Node | undefined = e.parent; scope; scope = scope.parent) {
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
    for (const st of scope.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.name.text === e.text && d.initializer)
          return skipOuter(d.initializer);
    }
    if (scope === sf) break;
  }
  return e;
}

const HMAC_DIGEST = /\bcreateHmac\b[\s\S]*\.digest\(/;

/** An HMAC digest expression, or a call to a function in this file that returns one. */
function computesHmac(e: ts.Expression, sf: ts.SourceFile): boolean {
  if (HMAC_DIGEST.test(e.getText(sf))) return true;
  if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression)) return false;
  const name = e.expression.text;
  const fn = sf.statements.find((s) => ts.isFunctionDeclaration(s) && s.name?.text === name);
  const body = fn ?? constInitializer(e.expression, sf);
  // A verifying helper returns a boolean, not the digest.
  return HMAC_DIGEST.test(body.getText(sf)) && !/timingSafeEqual/.test(body.getText(sf));
}

function isConstantIv(arg: ts.Expression, sf: ts.SourceFile): boolean {
  const e = constInitializer(arg, sf);
  if (literalSecret(e)) return true;
  const allocated =
    (ts.isCallExpression(e) && memberChain(e.expression)?.join('.') === 'Buffer.alloc') ||
    (ts.isNewExpression(e) &&
      e.expression.getText(sf) === 'Uint8Array' &&
      e.arguments?.length === 1 &&
      numberValue(e.arguments[0]) !== undefined);
  if (!allocated) return false;
  const name = skipOuter(arg);
  // `const iv = Buffer.alloc(16); randomFillSync(iv)`: filled in later.
  return (
    !ts.isIdentifier(name) ||
    !new RegExp(
      `(randomFill|randomFillSync|getRandomValues)\\(\\s*${name.text}\\b|\\b${name.text}\\.(write\\w*|set|fill|copy)\\(|\\.copy\\(\\s*${name.text}\\b`,
    ).test(sf.text)
  );
}

const ANGULAR_BYPASS = new Set([
  'bypassSecurityTrustHtml',
  'bypassSecurityTrustScript',
  'bypassSecurityTrustStyle',
  'bypassSecurityTrustUrl',
  'bypassSecurityTrustResourceUrl',
]);

const NEXT_CONFIG_FILE = /(^|\/)next\.config\.(js|mjs|cjs|ts|mts)$/;

/** Property names from the config root to `p`, through nested objects and arrays. */
function configPath(p: ts.PropertyAssignment): string[] {
  const path: string[] = [];
  let n: ts.Node = p;
  while (n) {
    if (ts.isPropertyAssignment(n)) {
      const name = ts.isIdentifier(n.name) || ts.isStringLiteral(n.name) ? n.name.text : undefined;
      if (name === undefined) return [];
      path.unshift(name);
      n = n.parent;
    } else if (ts.isObjectLiteralExpression(n) || ts.isArrayLiteralExpression(n)) {
      n = n.parent;
    } else break;
  }
  return path;
}

/** Security-relevant settings in next.config.*. Keys are matched by full path from the config object. */
function checkNextConfig(sf: ts.SourceFile): PatternReport[] {
  const out: PatternReport[] = [];
  const isTrue = (e: ts.Expression) => skipOuter(e).kind === ts.SyntaxKind.TrueKeyword;
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAssignment(node)) {
      const path = configPath(node).join('.');
      const v = node.initializer;
      if (path === 'productionBrowserSourceMaps' && isTrue(v)) {
        out.push({
          rule: R.nextSourceMaps,
          node,
          message:
            'productionBrowserSourceMaps is enabled: the original client source is published with the build.',
        });
      } else if (path === 'images.dangerouslyAllowSVG' && isTrue(v)) {
        const siblings = ts.isObjectLiteralExpression(node.parent) ? node.parent : undefined;
        if (!siblings || !objectProp(siblings, 'contentSecurityPolicy'))
          out.push({
            rule: R.nextSvgWithoutCsp,
            node,
            message: 'images.dangerouslyAllowSVG is enabled without images.contentSecurityPolicy.',
          });
      } else if (path === 'images.remotePatterns.hostname') {
        const host = stringValue(v);
        if (host !== undefined && /^\*{1,2}$/.test(host))
          out.push({
            rule: R.nextWildcardImageHost,
            node,
            message: `images.remotePatterns allows any host (hostname: '${host}'): the image optimizer fetches from arbitrary servers.`,
          });
      } else if (/(^|\.)serverActions\.allowedOrigins$/.test(path)) {
        const arr = skipOuter(v);
        const star = ts.isArrayLiteralExpression(arr)
          ? arr.elements.find((el) => /^\*{1,2}$/.test(stringValue(el) ?? ''))
          : undefined;
        if (star)
          out.push({
            rule: R.nextServerActionsAnyOrigin,
            node: star,
            message:
              'serverActions.allowedOrigins contains a wildcard: server actions accept requests from any origin.',
          });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

export function isPublicSecretName(name: string): boolean {
  if (!/^(NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_|GATSBY_|PUBLIC_)/.test(name)) return false;
  if (
    /PUBLISHABLE|ANON|SITE_KEY|PUBLIC_KEY|_URL$|_ID$|_DSN$|MEASUREMENT/.test(
      name.replace(/^[A-Z]+_PUBLIC_|^(VITE|REACT_APP|GATSBY|PUBLIC)_/, ''),
    )
  )
    return false;
  return /SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|CREDENTIAL|SERVICE_ROLE|ACCESS_KEY/.test(name);
}

export function patternEvidence(r: PatternReport, sf: ts.SourceFile): string {
  const line = lineSnippet(r.node, sf);
  return r.redact ? redactLine(line, r.redact) : line;
}
