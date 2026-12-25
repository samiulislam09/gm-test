import semver from 'semver';
import { builtinModules } from 'node:module';
import ts from 'typescript';
import type { Confidence, RuleMeta } from '../../../core/types.js';
import { TAINT_RULES } from '../rules-meta.js';
import { objectProp, skipOuter, isBooleanLiteral, stringValue, type ResolvedCallee } from '../ast.js';

/** Sink kinds of built-in rules; custom rules use `custom:<rule id>`. */
export type SinkKind = BuiltinSinkKind | `custom:${string}`;

export type BuiltinSinkKind =
  | 'sql'
  | 'nosql'
  | 'command'
  | 'code'
  | 'template'
  | 'path'
  | 'ssrf'
  | 'redirect'
  | 'xss-server'
  | 'xss-dom'
  | 'xss-react'
  | 'regex'
  | 'mass-assignment'
  | 'idor'
  | 'prototype-pollution'
  | 'ldap'
  | 'deserialization'
  | 'redos'
  | 'log';

export const ALL_SINK_KINDS: readonly BuiltinSinkKind[] = [
  'sql',
  'nosql',
  'command',
  'code',
  'template',
  'path',
  'ssrf',
  'redirect',
  'xss-server',
  'xss-dom',
  'xss-react',
  'regex',
  'mass-assignment',
  'idor',
  'prototype-pollution',
  'ldap',
  'deserialization',
  'redos',
  'log',
];

/** Category of an untrusted source; affects severity calibration. */
export type SourceKind = 'http' | 'browser' | 'message' | 'cli' | 'server-action' | 'stored';

/** Properties of a request-like object that carry attacker-controlled data. */
export const REQUEST_TAINTED_PROPS = new Set([
  'query',
  'body',
  'params',
  'headers',
  'cookies',
  'url',
  'originalUrl',
  'path',
  'hostname',
  'files',
  'file',
  'rawBody',
  'searchParams',
  'search',
  'hash',
  'href',
  'pathname',
  'host',
  // AWS Lambda HTTP events
  'queryStringParameters',
  'multiValueQueryStringParameters',
  'pathParameters',
  'multiValueHeaders',
  'rawPath',
  'rawQueryString',
]);
/** Properties of a request-like object that are themselves request-like (nested access). */
export const REQUEST_NESTED_PROPS = new Set(['request', 'req', 'nextUrl', 'raw']);
/** Methods on a request-like object that return attacker-controlled data. */
export const REQUEST_TAINTED_METHODS = new Set([
  'json',
  'text',
  'formData',
  'arrayBuffer',
  'blob',
  'get',
  'header',
  'param',
  'query',
  'valid',
  'parseBody',
  'cookie',
]);

/** Message-event-like objects (postMessage / WebSocket events): only `.data` is tainted. */
export const MESSAGE_TAINTED_PROPS = new Set(['data']);

/** Browser globals that are attacker-controllable via the URL / window name / referrer. */
export const BROWSER_SOURCES: Array<{ chain: string[]; label: string }> = [
  ...['search', 'hash', 'href', 'pathname'].flatMap((p) => [
    { chain: ['location', p], label: `location.${p}` },
    { chain: ['window', 'location', p], label: `window.location.${p}` },
    { chain: ['document', 'location', p], label: `document.location.${p}` },
  ]),
  { chain: ['document', 'URL'], label: 'document.URL' },
  { chain: ['document', 'documentURI'], label: 'document.documentURI' },
  { chain: ['document', 'referrer'], label: 'document.referrer' },
  { chain: ['window', 'name'], label: 'window.name' },
  ...['query', 'params', 'hash', 'fullPath'].map((p) => ({
    chain: ['this', '$route', p],
    label: `$route.${p}`,
  })),
  { chain: ['$page', 'url'], label: '$page.url' },
  { chain: ['$page', 'params'], label: '$page.params' },
];

export const HTTP_METHODS = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'del',
  'all',
  'options',
  'head',
  'use',
]);
export const NEXT_ROUTE_EXPORTS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

/** Methods on a tainted receiver whose result remains tainted. */
export const PROPAGATING_METHODS = new Set([
  'toString',
  'valueOf',
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'toLocaleLowerCase',
  'toLocaleUpperCase',
  'slice',
  'substring',
  'substr',
  'concat',
  'replace',
  'replaceAll',
  'padStart',
  'padEnd',
  'repeat',
  'normalize',
  'split',
  'join',
  'at',
  'charAt',
  'get',
  'getAll',
  'values',
  'entries',
  'keys',
  'map',
  'filter',
  'flat',
  'flatMap',
  'reverse',
  'sort',
  'find',
  'pop',
  'shift',
  'toJSON',
  'format',
  'toSorted',
  'with',
]);

/** Array methods whose callback's first parameter receives elements of the (tainted) receiver. */
export const CALLBACK_ELEMENT_METHODS = new Set([
  'forEach',
  'map',
  'filter',
  'find',
  'some',
  'every',
  'flatMap',
  'findIndex',
  'reduce',
]);

const STRING_HELPER_WORDS = new Set(
  (
    'trim pad case camel camelcase kebab snake pascal title capitalize lower upper format concat join replace ' +
    'truncate indent dedent wrap clone copy merge defaults flatten pick omit uniq compact unescape unquote ' +
    'decode stringify interpolate template prefix suffix append prepend expand reverse repeat normalize ' +
    'markdown marked snarkdown'
  ).split(' '),
);
/** Encoders, checks, dates and query builders: their result is not the raw input. */
const NOT_A_STRING_HELPER =
  /sanit|(?<!un)escap|encod|slug|hash|valid|verif|purif|(?<!un)quote|date|time|moment|dayjs|luxon|number|numeral|currency|bytes|intl|prisma|drizzle|kysely|knex|sequelize|typeorm|sql/i;

/**
 * A function of a package that is not modeled, whose name says that it returns a reshaped copy of its
 * input (`trim`, `camelCase`, `marked.parse`). Other unknown functions do not carry taint.
 */
export function looksLikeStringHelper(c: ResolvedCallee): boolean {
  if (!c.module || /^(\.|node:)/.test(c.module) || builtinModules.includes(c.module)) return false;
  const name = c.path[c.path.length - 1];
  const named = name && name !== 'default';
  if (NOT_A_STRING_HELPER.test(c.module) || (named && NOT_A_STRING_HELPER.test(name))) return false;
  const words = (s: string) =>
    s
      .replace(/([a-z\d])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .split(/[^a-z\d]+/);
  if (named && !/^(marked|snarkdown|showdown)$/.test(c.module))
    return words(name).some((w) => STRING_HELPER_WORDS.has(w));
  return words(c.module.replace(/^@[^/]+\//, '')).some((w) => STRING_HELPER_WORDS.has(w));
}

/** Global/module functions whose result carries the taint of any argument. */
export function isPropagatorCall(c: ResolvedCallee): boolean {
  const last = c.path[c.path.length - 1];
  if (!c.module) {
    const head = c.chain.join('.');
    return [
      'String',
      'decodeURIComponent',
      'decodeURI',
      'unescape',
      'JSON.parse',
      'JSON.stringify',
      'Buffer.from',
      'Object.assign',
      'Object.keys',
      'Promise.resolve',
      'Object.values',
      'Object.entries',
      'Array.from',
      'Array.of',
      'atob',
      'btoa',
      'structuredClone',
      'Object.fromEntries',
    ].includes(head);
  }
  if (c.module === 'path')
    return [
      'join',
      'resolve',
      'normalize',
      'relative',
      'dirname',
      'extname',
      'format',
      'posix',
      'win32',
    ].some((n) => c.path.includes(n));
  if (lodashFunction(c) && LODASH_PROPAGATING.has(lodashFunction(c)!)) return true;
  if (c.module === 'fs' && /^realpath(Sync)?$/.test(last ?? '')) return true;
  if (c.module === 'url') return last === 'parse' || last === 'resolve' || last === 'format';
  if (c.module === 'querystring' || c.module === 'qs') return last === 'parse' || last === 'stringify';
  return false;
}

/**
 * String formatting functions whose result is built from their arguments:
 * - `pg`: pg-format `format(fmt, ...args)` — `%s` raw, `%L`/`%I` escaped for SQL (`withArray`: args in an array)
 * - `sql-values`: sqlstring/mysql `format(sql, values)` — values escaped for SQL, `sql` itself raw
 * - `printf`: util.format, sprintf-js, format-util — every argument inserted raw (`vsprintf`: args in an array)
 */
export type FormatModel = 'pg' | 'pg-array' | 'sql-values' | 'printf' | 'printf-array';

export function formatModel(c: ResolvedCallee): FormatModel | undefined {
  const p = c.path.join('.');
  if (c.module === 'pg-format')
    return p === '' || p === 'default' ? 'pg' : p === 'withArray' ? 'pg-array' : undefined;
  if ((c.module === 'sqlstring' || c.module === 'mysql' || c.module === 'mysql2') && p === 'format')
    return 'sql-values';
  if (
    !c.module &&
    c.chain.length === 2 &&
    c.chain[1] === 'format' &&
    /conn|connection|pool|mysql|sqlstring/i.test(c.chain[0] ?? '')
  )
    return 'sql-values';
  if (c.module === 'util' && p === 'format') return 'printf';
  if (c.module === 'sprintf-js')
    return p === 'sprintf' ? 'printf' : p === 'vsprintf' ? 'printf-array' : undefined;
  if (c.module === 'format-util' && (p === '' || p === 'default')) return 'printf';
  return undefined;
}

/** lodash/underscore function name for `_.trim(…)`, `import { trim } from 'lodash'` or `import trim from 'lodash/trim'`. */
function lodashFunction(c: ResolvedCallee): string | undefined {
  if (!c.module) return undefined;
  if (['lodash', 'lodash-es', 'underscore'].includes(c.module))
    return c.path.length === 1 ? c.path[0] : undefined;
  const m = /^lodash(?:-es)?[/.]([a-zA-Z]+)$/.exec(c.module);
  return m && (c.path.length === 0 || c.path[0] === 'default') ? m[1] : undefined;
}

/** lodash/underscore functions that copy properties from sources into the first argument. */
const LODASH_COPY = new Set([
  'merge',
  'mergeWith',
  'assign',
  'assignIn',
  'extend',
  'defaults',
  'defaultsDeep',
]);

/** `Object.assign(target, …sources)` or a lodash/underscore property copy into `target`. */
export function isCopyMergeCall(c: ResolvedCallee): boolean {
  if (!c.module && c.chain.join('.') === 'Object.assign') return true;
  const fn = lodashFunction(c);
  return !!fn && LODASH_COPY.has(fn);
}

/** lodash functions whose result contains (parts of) their input. */
const LODASH_PROPAGATING = new Set([
  'trim',
  'trimStart',
  'trimEnd',
  'toLower',
  'toUpper',
  'lowerFirst',
  'upperFirst',
  'capitalize',
  'pad',
  'padStart',
  'padEnd',
  'repeat',
  'replace',
  'split',
  'join',
  'concat',
  'toString',
  'truncate',
  'flatten',
  'flattenDeep',
  'compact',
  'uniq',
  'castArray',
  'defaultTo',
  'head',
  'first',
  'last',
  'nth',
  'values',
  'toArray',
]);

// ---------------------------------------------------------------------------
// Sanitizers & validators
// ---------------------------------------------------------------------------

export interface SanitizerSpec {
  label: string;
  kinds: readonly SinkKind[] | 'all';
  match: (c: ResolvedCallee) => boolean;
}

const fnIs =
  (module: string, ...names: string[]) =>
  (c: ResolvedCallee) =>
    c.module === module &&
    (names.length === 0 ? c.path.length === 0 || c.path[0] === 'default' : names.includes(c.path.join('.')));
const globalIs =
  (...names: string[]) =>
  (c: ResolvedCallee) =>
    !c.module && names.includes(c.chain.join('.'));
const lastIs =
  (...names: string[]) =>
  (c: ResolvedCallee) =>
    names.includes(c.path[c.path.length - 1] ?? '');

const HTML_KINDS: SinkKind[] = ['xss-server', 'xss-dom', 'xss-react'];

export const SANITIZERS: SanitizerSpec[] = [
  {
    label: 'LDAP escaping',
    kinds: ['ldap'],
    match: (c) =>
      /^(escape(Filter(Value)?|Ldap\w*|DN|Dn)|ldapEscape\w*|sanitizeLdap\w*)$/.test(
        c.chain[c.chain.length - 1] ?? '',
      ),
  },
  {
    label: 'numeric conversion',
    kinds: 'all',
    match: globalIs(
      'Number',
      'parseInt',
      'parseFloat',
      'Boolean',
      'Number.parseInt',
      'Number.parseFloat',
      'Math.floor',
      'Math.round',
      'Math.abs',
      'Math.min',
      'Math.max',
      'BigInt',
    ),
  },
  {
    label: 'UUID/ObjectId construction',
    kinds: ['nosql', 'sql', 'command', 'path', 'idor'],
    match: (c) => /^(ObjectId|Types\.ObjectId|mongoose\.Types\.ObjectId)$/.test(c.chain.join('.')),
  },
  {
    label: 'HTML escaping',
    kinds: HTML_KINDS,
    match: (c) =>
      fnIs('escape-html')(c) ||
      fnIs('he', 'encode', 'escape')(c) ||
      fnIs('validator', 'escape')(c) ||
      fnIs('lodash', 'escape')(c) ||
      fnIs('lodash.escape')(c) ||
      fnIs('html-entities', 'encode')(c) ||
      globalIs(
        '_.escape',
        'escapeHtml',
        'escapeHTML',
        'he.encode',
        'validator.escape',
        'encodeHTML',
        'htmlEscape',
      )(c),
  },
  {
    label: 'HTML sanitization',
    kinds: HTML_KINDS,
    match: (c) =>
      fnIs('dompurify')(c) ||
      fnIs('isomorphic-dompurify')(c) ||
      fnIs('sanitize-html')(c) ||
      fnIs('xss')(c) ||
      (lastIs('sanitize')(c) && /purify/i.test(c.chain.join('.'))) ||
      globalIs('DOMPurify.sanitize', 'sanitizeHtml', 'filterXSS')(c),
  },
  {
    label: 'URL component encoding',
    kinds: [...HTML_KINDS, 'command', 'path', 'sql', 'log'],
    match: globalIs('encodeURIComponent'),
  },
  {
    label: 'path.basename',
    kinds: ['path'],
    match: (c) => c.module === 'path' && c.path[c.path.length - 1] === 'basename',
  },
  { label: 'filename sanitization', kinds: ['path'], match: fnIs('sanitize-filename') },
  {
    label: 'SQL escaping',
    kinds: ['sql'],
    match: (c) =>
      // format() is not a sanitizer: see formatModel() (pg-format's %s inserts input raw).
      (c.module === 'pg-format' && ['literal', 'ident'].includes(c.path.join('.'))) ||
      (lastIs('escape', 'escapeId', 'escapeLiteral', 'escapeIdentifier')(c) &&
        (c.module === 'mysql' ||
          c.module === 'mysql2' ||
          c.module === 'sqlstring' ||
          c.module === 'pg-format' ||
          /conn|connection|pool|client|db|mysql|sqlstring/i.test(c.chain[0] ?? ''))),
  },
  {
    label: 'shell quoting',
    kinds: ['command'],
    match: (c) =>
      fnIs('shell-quote', 'quote')(c) || fnIs('shell-escape')(c) || fnIs('shescape', 'quote', 'escape')(c),
  },
  {
    label: 'RegExp escaping',
    kinds: ['regex'],
    match: (c) =>
      fnIs('escape-string-regexp')(c) ||
      fnIs('lodash', 'escapeRegExp')(c) ||
      globalIs('_.escapeRegExp', 'escapeRegExp', 'escapeRegex', 'RegExp.escape')(c),
  },
  { label: 'string coercion', kinds: ['nosql', 'mass-assignment'], match: globalIs('String') },
  {
    label: 'Mongo operator sanitization',
    kinds: ['nosql'],
    match: (c) => fnIs('mongo-sanitize')(c) || fnIs('express-mongo-sanitize', 'sanitize')(c),
  },
];

/**
 * Schema validation calls. Validation narrows shape and type, so it mitigates
 * operator injection and mass assignment, but a validated string can still
 * carry SQL/shell metacharacters: for other sinks confidence is lowered instead.
 */
export function isValidationCall(c: ResolvedCallee): boolean {
  const last = c.path[c.path.length - 1] ?? '';
  if (
    ![
      'parse',
      'safeParse',
      'parseAsync',
      'safeParseAsync',
      'validate',
      'validateSync',
      'validateAsync',
      'assert',
      'cast',
      'decode',
    ].includes(last)
  ) {
    return false;
  }
  const head = c.chain[0] ?? '';
  if (['JSON', 'url', 'qs', 'querystring', 'path', 'Date', 'URL', 'cookie', 'yaml', 'YAML'].includes(head))
    return false;
  if (c.module && ['url', 'querystring', 'qs', 'path', 'yaml', 'js-yaml', 'cookie'].includes(c.module))
    return false;
  return (
    /schema|validator|dto|^z$|joi|yup|valibot|^v$|^t$|type|model|body|input|payload|params|query/i.test(
      c.chain.slice(0, -1).join('.'),
    ) || c.chain.includes('()')
  );
}

/** Schema types whose values cannot carry an injection payload (`z.string().uuid()`, `z.number()`). */
const RESTRICTIVE_SCHEMA =
  /^(uuid|uuidv[467]|guid|cuid2?|ulid|nanoid|number|int|bigint|boolean|date|datetime|enum|nativeEnum|literal)$/;
const COMPOSITE_SCHEMA = /^(object|array|record|tuple|union|or|any|unknown|map|set|transform|intersection)$/;

/** True for the member chain of a scalar schema that only accepts safe formats. */
export function isRestrictiveSchema(chain: readonly string[]): boolean {
  return chain.some((p) => RESTRICTIVE_SCHEMA.test(p)) && !chain.some((p) => COMPOSITE_SCHEMA.test(p));
}

/** Calls that read rows or documents from a database. */
export function isDatabaseRead(c: ResolvedCallee): boolean {
  if (c.chain.length < 2) return false;
  const last = c.chain[c.chain.length - 1]!;
  const receiver = c.chain.slice(0, -1).join('.');
  if (['query', 'execute', '$queryRawUnsafe', '$queryRaw'].includes(last)) return SQL_RECEIVER.test(receiver);
  return (
    /^find(One|ById|ByPk|First|Unique|Many|All)?(OrThrow|OrFail)?$/.test(last) &&
    (/^[A-Z]/.test(c.chain[0]!) || /prisma|repo|model|db\b|collection|entityManager/i.test(receiver))
  );
}

export const VALIDATION_SANITIZES: readonly SinkKind[] = ['nosql', 'mass-assignment'];

/** Function names whose boolean result validates their argument (`isValidUrl(x)`, `validator.isUUID(x)`). */
export const VALIDATOR_FN =
  /^(is[A-Z]\w*|isValid\w*|validate\w*|check\w*|verify\w*|assert\w*|has\w*|includes|test|match|matches|isSafe\w*|allowed\w*|isAllowed\w*)$/;

// ---------------------------------------------------------------------------
// Sinks
// ---------------------------------------------------------------------------

export interface SinkSpec {
  kind: SinkKind;
  rule: RuleMeta;
  /** Human readable sink name for traces, e.g. `child_process.exec()`. */
  label: (c: ResolvedCallee) => string;
  match: (c: ResolvedCallee, call: ts.CallExpression | ts.NewExpression, ctx: SinkMatchContext) => boolean;
  /** Argument indexes to check, or 'all'. */
  args: readonly number[] | 'all' | 'last';
  /** Optional narrowing: which sub-expressions of an argument actually reach the sink. */
  focus?: (arg: ts.Expression) => ts.Expression[];
  /** Overrides the rule's default confidence. */
  confidence?: Confidence;
  note?: string;
}

export interface SinkMatchContext {
  frameworks: ReadonlySet<string>;
  /** Declared dependency ranges from the root manifest. */
  dependencies: Readonly<Record<string, string>>;
}

const LDAP_CLIENTS = ['ldapjs', 'ldapts'];
const usesLdap = (m: SinkMatchContext) => LDAP_CLIENTS.some((d) => d in m.dependencies);
/** `search`/`bind` are common method names; only receivers named like an LDAP client count. */
const LDAP_RECEIVER = /(^|\.)(\w*ldap\w*|\w*client|\w*conn(ection)?|directory|ad|dir)$/i;
const isLdapCall = (c: ResolvedCallee, m: SinkMatchContext, methods: ReadonlySet<string>) =>
  usesLdap(m) &&
  c.chain.length >= 2 &&
  methods.has(c.chain[c.chain.length - 1] ?? '') &&
  LDAP_RECEIVER.test(c.chain.slice(0, -1).join('.'));
const SEARCH_ONLY = new Set(['search']);
const LDAP_DN_METHODS = new Set(['search', 'bind', 'add', 'del', 'modify', 'modifyDN', 'compare']);

/** Major version of a declared dependency, or undefined when not declared / not a semver range. */
function declaredMajor(m: SinkMatchContext, dep: string): number | undefined {
  const range = m.dependencies[dep];
  if (!range) return undefined;
  try {
    return semver.minVersion(range)?.major;
  } catch {
    return undefined;
  }
}

/** The declared range of `dep` only allows versions older than `fixed`. */
function onlyBefore(m: SinkMatchContext, dep: string, fixed: string): boolean {
  const range = m.dependencies[dep];
  if (!range || !semver.validRange(range)) return false;
  return !semver.intersects(range, `>=${fixed}`);
}

/** Library functions that wrote through `__proto__` before the given version. `args`: where the payload goes. */
const POLLUTING: Array<{ module: string; fn: RegExp; fixed: string; args: readonly number[] }> = [
  { module: 'lodash', fn: /^(merge|mergeWith|defaultsDeep)$/, fixed: '4.17.12', args: [1, 2, 3] },
  { module: 'lodash', fn: /^(set|setWith)$/, fixed: '4.17.19', args: [1] },
  { module: 'merge', fn: /^(|default|recursive)$/, fixed: '2.1.1', args: [0, 1, 2, 3] },
  { module: 'deep-extend', fn: /^(|default)$/, fixed: '0.5.1', args: [1, 2, 3] },
  { module: 'set-value', fn: /^(|default)$/, fixed: '2.0.1', args: [1] },
  { module: 'dot-prop', fn: /^set$/, fixed: '4.2.1', args: [1] },
  { module: 'object-path', fn: /^set$/, fixed: '0.11.5', args: [1] },
];

const SHELLS = /^(.*[\\/])?(sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i;

/** The script of `sh -c <script>`: later elements are positional parameters, not shell code. */
const shellScriptFocus = (arg: ts.Expression): ts.Expression[] => {
  const e = skipOuter(arg);
  if (!ts.isArrayLiteralExpression(e)) return [arg];
  const flag = e.elements.findIndex((el) => /^(-\w*c|\/[ck]|-command)$/i.test(stringValue(el) ?? ''));
  if (flag < 0) return [];
  // cmd and PowerShell join everything after the flag into the command line.
  return /^-\w*c$/.test(stringValue(e.elements[flag])!)
    ? e.elements.slice(flag + 1, flag + 2)
    : [...e.elements.slice(flag + 1)];
};

const locationHeaderFocus = (arg: ts.Expression): ts.Expression[] => {
  const v = objectProp(arg, 'Location') ?? objectProp(arg, 'location');
  return v ? [v] : [];
};

/** `yaml.load(s, { schema: yaml.JSON_SCHEMA })` — a schema without JS types. */
function safeYamlSchema(call: ts.CallExpression | ts.NewExpression): boolean {
  const schema = objectProp(call.arguments?.[1], 'schema');
  return !!schema && /\b(FAILSAFE|JSON|CORE|SAFE)_SCHEMA\b/.test(schema.getText());
}

/** An LDAP search's filter: the `filter` option, or a string filter argument. */
const ldapFilterFocus = (arg: ts.Expression): ts.Expression[] => {
  const e = skipOuter(arg);
  if (ts.isObjectLiteralExpression(e)) {
    const f = objectProp(e, 'filter');
    if (f) return [f];
    // { filter } shorthand
    const sh = e.properties.find((p) => ts.isShorthandPropertyAssignment(p) && p.name.text === 'filter');
    return sh && ts.isShorthandPropertyAssignment(sh) ? [sh.name] : [];
  }
  return [arg];
};

const label = (text: string) => () => text;
const chainLabel = (c: ResolvedCallee) => {
  // Project-local modules (`./db`) read better as written in code: `db.query()`.
  if (!c.module || c.module.startsWith('.') || c.module.startsWith('/') || c.path.length === 0)
    return `${c.chain.join('.')}()`;
  return `${c.module}.${c.path.join('.')}()`;
};

const FS_PATH_FUNCS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createReadStream',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rmdir',
  'rmdirSync',
  'readdir',
  'readdirSync',
  'open',
  'openSync',
  'copyFile',
  'copyFileSync',
  'rename',
  'renameSync',
  'mkdir',
  'mkdirSync',
  'truncate',
  'truncateSync',
  'symlink',
  'symlinkSync',
  'chmod',
  'chmodSync',
  'cp',
  'cpSync',
  'outputFile',
  'outputFileSync',
  'readJson',
  'readJsonSync',
  'writeJson',
  'writeJsonSync',
  'remove',
  'removeSync',
  'move',
  'moveSync',
  'copy',
  'copySync',
  'ensureFile',
  'emptyDir',
  'readlink',
]);

const SQL_METHODS = new Set([
  'query',
  'execute',
  'raw',
  'unsafe',
  '$queryRawUnsafe',
  '$executeRawUnsafe',
  'whereRaw',
  'orderByRaw',
  'havingRaw',
  'joinRaw',
  'fromRaw',
  'selectRaw',
  'exec',
  'prepare',
  'run',
  'all',
]);
const SQL_RECEIVER =
  /db|database|conn|connection|pool|client|knex|sequelize|prisma|sql|pg|mysql|tx|trx|transaction|query|manager|repository|entityManager|dataSource|sqlite|statement|stmt|builder|qb|(^|\.)(ds|em|orm|repo)$/i;

const NOSQL_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'countDocuments',
  'where',
  'replaceOne',
  'exists',
  'distinct',
  'aggregate',
  // Legacy collection API (MongoDB driver < 4, MarsDB, NeDB, mongojs, monk)
  'update',
  'remove',
  'count',
  'findAndModify',
]);

const HTTP_CLIENT_METHODS = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'request',
  'options',
  'fetch',
]);

const urlFocus = (arg: ts.Expression): ts.Expression[] => {
  const e = skipOuter(arg);
  if (ts.isObjectLiteralExpression(e)) {
    return ['url', 'baseURL', 'baseUrl', 'host', 'hostname', 'uri', 'href', 'origin']
      .map((k) => objectProp(e, k))
      .filter((x): x is ts.Expression => !!x);
  }
  return [arg];
};

const isResponseReceiver = (c: ResolvedCallee) =>
  /^(res|response|resp|reply|ctx|c)$/.test(c.chain[0] ?? '') && c.chain.length >= 2;

export const SINKS: SinkSpec[] = [
  // --- command execution ---
  {
    kind: 'command',
    rule: TAINT_RULES.commandInjection,
    args: [0],
    label: chainLabel,
    match: (c) => c.module === 'child_process' && ['exec', 'execSync'].includes(c.path.join('.')),
  },
  {
    kind: 'command',
    rule: TAINT_RULES.commandInjection,
    args: [0],
    label: chainLabel,
    match: (c) =>
      c.module === 'child_process' &&
      ['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork'].includes(c.path.join('.')),
  },
  {
    kind: 'command',
    rule: TAINT_RULES.commandInjection,
    args: [1],
    label: (c) => `${chainLabel(c)} with shell: true`,
    match: (c, call) =>
      c.module === 'child_process' &&
      ['spawn', 'spawnSync', 'execFile', 'execFileSync'].includes(c.path.join('.')) &&
      isBooleanLiteral(objectProp(call.arguments?.[2], 'shell'), true),
  },
  {
    kind: 'command',
    rule: TAINT_RULES.commandInjection,
    args: [0],
    label: chainLabel,
    match: (c) =>
      (c.module === 'execa' &&
        ['execaCommand', 'execaCommandSync', 'default', 'execa'].includes(c.path.join('.'))) ||
      (c.module === 'shelljs' && c.path.join('.') === 'exec'),
  },
  {
    kind: 'command',
    rule: TAINT_RULES.commandInjection,
    args: [1],
    focus: shellScriptFocus,
    label: (c) => `${chainLabel(c)} running a shell`,
    match: (c, call) =>
      c.module === 'child_process' &&
      ['spawn', 'spawnSync', 'execFile', 'execFileSync'].includes(c.path.join('.')) &&
      SHELLS.test(stringValue(call.arguments?.[0]) ?? '') &&
      !isBooleanLiteral(objectProp(call.arguments?.[2], 'shell'), true),
  },
  // --- prototype pollution in outdated libraries ---
  ...POLLUTING.map(({ module, fn, fixed, args }): SinkSpec => ({
    kind: 'prototype-pollution',
    rule: TAINT_RULES.prototypePollution,
    args,
    label: chainLabel,
    note: `${module} before ${fixed} writes through \`__proto__\` keys; upgrade it`,
    match: (c, _call, m) =>
      (module === 'lodash'
        ? fn.test(lodashFunction(c) ?? '')
        : c.module === module && fn.test(c.path.join('.'))) && onlyBefore(m, module, fixed),
  })),
  // --- log injection ---
  {
    kind: 'log',
    rule: TAINT_RULES.logInjection,
    args: 'all',
    label: chainLabel,
    match: (c) =>
      !c.module &&
      c.chain.length === 2 &&
      /^(console|logger|log)$/.test(c.chain[0]!) &&
      /^(log|info|warn|error|debug|trace)$/.test(c.chain[1]!),
  },
  // --- code evaluation ---
  {
    kind: 'code',
    rule: TAINT_RULES.codeInjection,
    args: [0],
    label: label('eval()'),
    match: (c) => !c.module && c.chain.length === 1 && c.chain[0] === 'eval',
  },
  {
    kind: 'code',
    rule: TAINT_RULES.codeInjection,
    args: 'all',
    label: label('Function constructor'),
    match: (c) => !c.module && c.chain.length === 1 && c.chain[0] === 'Function',
  },
  {
    kind: 'code',
    rule: TAINT_RULES.codeInjection,
    args: [0],
    label: chainLabel,
    match: (c) =>
      !c.module &&
      ['setTimeout', 'setInterval', 'setImmediate', 'window.setTimeout', 'window.setInterval'].includes(
        c.chain.join('.'),
      ),
  },
  {
    kind: 'code',
    rule: TAINT_RULES.codeInjection,
    args: [0],
    label: chainLabel,
    match: (c) =>
      c.module === 'vm' &&
      [
        'runInNewContext',
        'runInThisContext',
        'runInContext',
        'compileFunction',
        'Script',
        'SourceTextModule',
      ].includes(c.path.join('.')),
  },
  // --- unsafe deserialization ---
  {
    kind: 'deserialization',
    rule: TAINT_RULES.unsafeDeserialization,
    args: [0],
    label: chainLabel,
    match: (c) =>
      (c.module === 'node-serialize' || c.module === 'serialize-to-js' || c.module === 'funcster') &&
      /unserialize|deserialize/.test(c.path.join('.')),
  },
  {
    // js-yaml < 4: load()/loadAll() use DEFAULT_FULL_SCHEMA, whose !!js/function tag runs code.
    // js-yaml 4 removed JS types from load(); unsafeLoad() still needs an explicit unsafe schema to run code,
    // but it is named for the risk and accepts any schema.
    kind: 'deserialization',
    rule: TAINT_RULES.unsafeDeserialization,
    args: [0],
    label: chainLabel,
    match: (c, call, m) => {
      if (c.module !== 'js-yaml') return false;
      const fn = c.path.join('.');
      if (fn === 'unsafeLoad' || fn === 'unsafeLoadAll') return true;
      if (fn !== 'load' && fn !== 'loadAll') return false;
      const major = declaredMajor(m, 'js-yaml');
      return major !== undefined && major < 4 && !safeYamlSchema(call);
    },
  },
  {
    kind: 'code',
    rule: TAINT_RULES.codeInjection,
    args: [0],
    label: label('require() with a dynamic path'),
    match: (c) => !c.module && c.chain.length === 1 && c.chain[0] === 'require',
  },
  // --- template injection ---
  {
    kind: 'template',
    rule: TAINT_RULES.templateInjection,
    args: [0],
    label: chainLabel,
    match: (c) =>
      ([
        'ejs',
        'pug',
        'jade',
        'handlebars',
        'nunjucks',
        'doT',
        'dot',
        'hogan.js',
        'eta',
        'squirrelly',
        'lodash.template',
      ].includes(c.module ?? '') &&
        /^(render|compile|renderString|compileFile|template|precompile|default)$/.test(
          c.path[c.path.length - 1] ?? 'default',
        )) ||
      (c.module === 'lodash' && c.path.join('.') === 'template') ||
      [
        'Handlebars.compile',
        '_.template',
        'ejs.render',
        'pug.render',
        'pug.compile',
        'nunjucks.renderString',
      ].includes(c.chain.join('.')),
  },
  // --- SQL ---
  {
    kind: 'sql',
    rule: TAINT_RULES.sqlInjection,
    args: [0],
    label: chainLabel,
    match: (c) => {
      const last = c.chain[c.chain.length - 1] ?? '';
      if (!SQL_METHODS.has(last) || c.chain.length < 2) return false;
      if (last === 'exec' && c.chain.length === 2 && /regex|re$|pattern/i.test(c.chain[0]!)) return false;
      if (
        (last === 'run' || last === 'all' || last === 'get') &&
        !/db|sqlite|stmt|statement/i.test(c.chain.slice(0, -1).join('.'))
      )
        return false;
      if (last === 'prepare' || last === 'exec')
        return /db|sqlite|conn|database|client/i.test(c.chain.slice(0, -1).join('.'));
      if (last.startsWith('$') || last.endsWith('Raw') || last === 'raw' || last === 'unsafe') return true;
      return SQL_RECEIVER.test(c.chain.slice(0, -1).join('.'));
    },
  },
  // --- NoSQL ---
  {
    kind: 'nosql',
    rule: TAINT_RULES.nosqlInjection,
    args: 'all',
    label: chainLabel,
    match: (c, _call, ctx) =>
      (ctx.frameworks.has('mongoose') || ctx.frameworks.has('mongodb')) &&
      c.chain.length >= 2 &&
      NOSQL_METHODS.has(c.chain[c.chain.length - 1] ?? '') &&
      !/^(arr|array|list|items|this\.items|_|lodash|Object|Array)$/.test(c.chain[0] ?? ''),
  },
  // --- path traversal ---
  {
    kind: 'path',
    rule: TAINT_RULES.pathTraversal,
    args: [0],
    label: chainLabel,
    match: (c) =>
      (c.module === 'fs' || c.module === 'fs-extra' || c.module === 'graceful-fs') &&
      FS_PATH_FUNCS.has(c.path[c.path.length - 1] ?? ''),
  },
  {
    kind: 'path',
    rule: TAINT_RULES.pathTraversal,
    args: [1],
    label: chainLabel,
    match: (c) =>
      (c.module === 'fs' || c.module === 'fs-extra') &&
      [
        'copyFile',
        'copyFileSync',
        'rename',
        'renameSync',
        'cp',
        'cpSync',
        'copy',
        'copySync',
        'move',
        'moveSync',
        'symlink',
        'symlinkSync',
      ].includes(c.path[c.path.length - 1] ?? ''),
  },
  {
    kind: 'path',
    rule: TAINT_RULES.pathTraversal,
    args: [0],
    label: chainLabel,
    match: (c, call) =>
      isResponseReceiver(c) &&
      ['sendFile', 'download', 'sendfile'].includes(c.chain[c.chain.length - 1] ?? '') &&
      !objectProp(call.arguments?.[1], 'root'),
  },
  // --- LDAP ---
  {
    kind: 'ldap',
    rule: TAINT_RULES.ldapInjection,
    args: [1],
    focus: ldapFilterFocus,
    label: chainLabel,
    match: (c, _call, m) => isLdapCall(c, m, SEARCH_ONLY),
  },
  {
    kind: 'ldap',
    rule: TAINT_RULES.ldapInjection,
    args: [0],
    label: (c) => `${chainLabel(c)} distinguished name`,
    match: (c, _call, m) => isLdapCall(c, m, LDAP_DN_METHODS),
  },
  // --- SSRF ---
  {
    kind: 'ssrf',
    rule: TAINT_RULES.ssrf,
    args: [0],
    focus: urlFocus,
    label: label('fetch()'),
    match: (c) =>
      (!c.module && ['fetch', 'window.fetch', 'globalThis.fetch'].includes(c.chain.join('.'))) ||
      ((c.module === 'node-fetch' || c.module === 'cross-fetch' || c.module === 'undici') &&
        ['default', '', 'fetch', 'request'].includes(c.path.join('.'))),
  },
  {
    kind: 'ssrf',
    rule: TAINT_RULES.ssrf,
    args: [0],
    focus: urlFocus,
    label: chainLabel,
    match: (c) =>
      (['axios', 'got', 'superagent', 'request', 'needle', 'ky', 'phin', 'bent'].includes(c.module ?? '') &&
        (c.path.length === 0 ||
          c.path.join('.') === 'default' ||
          HTTP_CLIENT_METHODS.has(c.path[c.path.length - 1] ?? ''))) ||
      ((c.module === 'http' || c.module === 'https') && ['get', 'request'].includes(c.path.join('.'))) ||
      (!c.module &&
        /^(axios|got|http|https|httpClient|api|client)$/.test(c.chain[0] ?? '') &&
        c.chain.length === 2 &&
        HTTP_CLIENT_METHODS.has(c.chain[1]!) &&
        /^(axios|got)$/.test(c.chain[0]!)),
  },
  // --- open redirect ---
  {
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: 'last',
    label: chainLabel,
    match: (c) =>
      (isResponseReceiver(c) && c.chain[c.chain.length - 1] === 'redirect') ||
      c.chain.join('.') === 'Astro.redirect' ||
      c.chain.join('.') === 'NextResponse.redirect' ||
      (c.module === 'next/navigation' && ['redirect', 'permanentRedirect'].includes(c.path.join('.'))),
  },
  {
    // Next.js follows external URLs passed to the router. Vue Router only navigates inside the app.
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: [0],
    label: chainLabel,
    match: (c, call, ctx) =>
      !c.module &&
      ['router.push', 'router.replace'].includes(c.chain.join('.')) &&
      !('vue-router' in ctx.dependencies || 'nuxt' in ctx.dependencies) &&
      !(call.arguments?.[0] && ts.isObjectLiteralExpression(call.arguments[0])),
  },
  {
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: [0],
    label: chainLabel,
    match: (c) =>
      !c.module &&
      [
        'location.assign',
        'location.replace',
        'window.location.assign',
        'window.location.replace',
        'window.open',
        'document.location.assign',
        'document.location.replace',
      ].includes(c.chain.join('.')),
  },
  {
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: [0],
    label: chainLabel,
    match: (c) =>
      /^(res|response|reply)$/.test(c.chain[0] ?? '') && c.chain[c.chain.length - 1] === 'location',
  },
  {
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: [1],
    label: label('the Location header'),
    match: (c, call) =>
      isResponseReceiver(c) &&
      /^(setHeader|header|set)$/.test(c.chain[c.chain.length - 1]!) &&
      stringValue(call.arguments?.[0])?.toLowerCase() === 'location',
  },
  {
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    args: [1, 2],
    focus: locationHeaderFocus,
    label: label('the Location header'),
    match: (c) => isResponseReceiver(c) && c.chain[c.chain.length - 1] === 'writeHead',
  },
  // --- server-side XSS ---
  {
    kind: 'xss-server',
    rule: TAINT_RULES.reflectedXss,
    args: [0],
    label: chainLabel,
    match: (c) =>
      /^(res|response|resp)$/.test(c.chain[0] ?? '') &&
      ['send', 'write', 'end'].includes(c.chain[c.chain.length - 1] ?? ''),
  },
  // --- DOM XSS (calls) ---
  {
    kind: 'xss-dom',
    rule: TAINT_RULES.domXss,
    args: [0],
    label: chainLabel,
    match: (c) =>
      !c.module &&
      ['document.write', 'document.writeln', 'window.document.write'].includes(c.chain.join('.')),
  },
  {
    kind: 'xss-dom',
    rule: TAINT_RULES.domXss,
    args: [1],
    label: label('insertAdjacentHTML()'),
    match: (c) => c.chain[c.chain.length - 1] === 'insertAdjacentHTML',
  },
  {
    kind: 'xss-dom',
    rule: TAINT_RULES.domXss,
    args: [0],
    label: label('createContextualFragment()'),
    match: (c) => c.chain[c.chain.length - 1] === 'createContextualFragment',
  },
  {
    kind: 'xss-dom',
    rule: TAINT_RULES.domXss,
    args: [0],
    label: label('jQuery HTML insertion'),
    match: (c) =>
      (c.chain[0] === '$' || c.chain[0] === 'jQuery') &&
      (c.chain.length === 1 ||
        ['html', 'append', 'prepend', 'after', 'before', 'replaceWith', 'wrap'].includes(
          c.chain[c.chain.length - 1] ?? '',
        )),
  },
  // --- regex ---
  {
    kind: 'regex',
    rule: TAINT_RULES.regexInjection,
    args: [0],
    label: label('RegExp constructor'),
    match: (c) => !c.module && c.chain.length === 1 && c.chain[0] === 'RegExp',
  },
];

/** Property assignments that are sinks: `el.innerHTML = tainted`. */
export const ASSIGNMENT_SINKS: Array<{
  prop: string;
  kind: SinkKind;
  rule: RuleMeta;
  receiver?: RegExp;
  label: string;
}> = [
  { prop: 'innerHTML', kind: 'xss-dom', rule: TAINT_RULES.domXss, label: 'Element.innerHTML' },
  { prop: 'outerHTML', kind: 'xss-dom', rule: TAINT_RULES.domXss, label: 'Element.outerHTML' },
  { prop: 'srcdoc', kind: 'xss-dom', rule: TAINT_RULES.domXss, label: 'iframe.srcdoc' },
  {
    prop: 'href',
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    receiver: /(^|\.)location$/,
    label: 'location.href',
  },
  {
    prop: 'location',
    kind: 'redirect',
    rule: TAINT_RULES.openRedirect,
    receiver: /^(window|document|self|top)$/,
    label: 'window.location',
  },
  {
    prop: 'body',
    kind: 'xss-server',
    rule: TAINT_RULES.reflectedXss,
    receiver: /^ctx$/,
    label: 'Koa ctx.body',
  },
];

/** ORM lookups by identifier, used for the IDOR heuristic. */
export const IDOR_METHODS = new Set([
  'findById',
  'findByPk',
  'findUnique',
  'findUniqueOrThrow',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'findByIdAndRemove',
  'findOneBy',
  'findOneByOrFail',
]);

/** Model write operations used for the mass-assignment check. */
export const MASS_ASSIGNMENT_METHODS = new Set([
  'create',
  'insert',
  'insertOne',
  'insertMany',
  'update',
  'updateOne',
  'updateMany',
  'upsert',
  'build',
  'findByIdAndUpdate',
  'findOneAndUpdate',
  'createMany',
  'save',
  'merge',
]);

export const RESPONSE_SEVERITY_NOTE = 'Value is returned to the client.';
