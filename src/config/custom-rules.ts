/**
 * Schema for user-defined rules (`rules.custom` in taintscan.config.json).
 *
 * Custom rules are declarative data, never code: they can be loaded from an
 * untrusted repository (e.g. a fork pull request) without executing anything.
 * For the same reason they accept no regular expressions — a hostile pattern
 * could stall the scanner (ReDoS). Callees are matched with dotted paths and
 * `*` wildcards, values with exact lists.
 */
import { z } from 'zod';
import { CONFIDENCES, SEVERITIES } from '../core/types.js';

/** Rule ID prefixes owned by built-in analyzers. */
export const RESERVED_RULE_PREFIXES = [
  'js',
  'next',
  'secrets',
  'deps',
  'docker',
  'compose',
  'gha',
  'env',
  'taintscan',
  'gmtest',
];

const RULE_CATEGORIES = [
  'injection',
  'xss',
  'auth',
  'network',
  'secrets',
  'filesystem',
  'api',
  'crypto',
  'dependencies',
  'infrastructure',
  'frontend',
] as const;

/**
 * `module:export.path` (e.g. `js-yaml:load`, `@acme/db:raw.query`) or a member
 * chain with `*` segments (e.g. `*.rawQuery`, `billing.client.*`).
 */
const calleeSpec = z
  .string()
  .min(1)
  .max(200)
  .refine((s) => /^[\w@$./:*-]+$/.test(s) && !/(^|\.)\*\*/.test(s), {
    message: 'callee must be "module:export" or a dotted path with "*" segments',
  });

const literal = z.union([z.string(), z.number(), z.boolean(), z.null()]);

const argumentCondition = z
  .object({
    /** The argument is a literal whose value is in this list. */
    equals: z.array(literal).min(1).optional(),
    /** The argument is present and is not a literal (a variable, call, template with substitutions…). */
    nonLiteral: z.literal(true).optional(),
    /** The argument is absent. */
    missing: z.literal(true).optional(),
  })
  .strict()
  .refine((c) => Object.keys(c).length === 1, { message: 'use exactly one of equals, nonLiteral, missing' });

const taintMatch = z
  .object({
    type: z.literal('taint'),
    sink: z
      .object({
        callee: calleeSpec,
        /** Argument indexes that must not receive untrusted data (default: [0]). */
        arguments: z.union([z.array(z.number().int().min(0).max(20)).min(1), z.literal('all')]).default([0]),
        /** Only this property of an object-literal argument is the sink (e.g. `filter`). */
        property: z.string().min(1).max(100).optional(),
      })
      .strict(),
    /** Calls whose result is safe for this sink (e.g. an escaping function). */
    sanitizers: z.array(calleeSpec).default([]),
  })
  .strict();

const callMatch = z
  .object({
    type: z.literal('call'),
    callee: calleeSpec,
    /** Conditions on positional arguments, keyed by index ("0", "1", …). */
    arguments: z.record(z.string().regex(/^\d{1,2}$/), argumentCondition).optional(),
    /** The options argument is absent, or an object literal without this property. */
    missingOption: z
      .object({ argument: z.number().int().min(0).max(20), property: z.string().min(1) })
      .strict()
      .optional(),
    /** The options argument is an object literal whose property is a literal in `equals`. */
    option: z
      .object({
        argument: z.number().int().min(0).max(20),
        property: z.string().min(1),
        equals: z.array(literal).min(1),
      })
      .strict()
      .optional(),
  })
  .strict();

const example = z.string().max(20_000);

export const customRuleSchema = z
  .object({
    id: z
      .string()
      .regex(
        /^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/,
        'rule IDs look like "namespace/rule-name" (lowercase)',
      )
      .refine((id) => !RESERVED_RULE_PREFIXES.includes(id.split('/')[0]!), {
        message: `custom rule IDs may not use a built-in namespace (${RESERVED_RULE_PREFIXES.join(', ')})`,
      }),
    title: z.string().min(1).max(120),
    description: z.string().min(1).max(2000),
    severity: z.enum(SEVERITIES),
    confidence: z.enum(CONFIDENCES).default('medium'),
    category: z.enum(RULE_CATEGORIES).optional(),
    cwe: z.array(z.string().regex(/^CWE-\d+$/)).default([]),
    owasp: z.array(z.string().min(1)).default([]),
    remediation: z.string().min(1).max(2000),
    references: z.array(z.string().url()).default([]),
    /** Shown as the finding message for `call` rules. */
    message: z.string().min(1).max(500).optional(),
    match: z.discriminatedUnion('type', [taintMatch, callMatch]),
    /** Examples checked by `taintscan rules --test`: each is the content of a TypeScript file. */
    tests: z
      .object({ vulnerable: z.array(example).default([]), safe: z.array(example).default([]) })
      .strict()
      .optional(),
  })
  .strict();

export type CustomRule = z.infer<typeof customRuleSchema>;
export type CustomRuleInput = z.input<typeof customRuleSchema>;

export const customRulesSchema = z
  .array(customRuleSchema)
  .max(500)
  .default([])
  .superRefine((rules, ctx) => {
    const seen = new Set<string>();
    rules.forEach((r, i) => {
      if (seen.has(r.id))
        ctx.addIssue({ code: 'custom', path: [i, 'id'], message: `duplicate custom rule ID "${r.id}"` });
      seen.add(r.id);
    });
  });
