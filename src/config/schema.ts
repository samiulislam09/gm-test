import { z } from 'zod';
import { CONFIDENCES, SEVERITIES } from '../core/types.js';
import { customRulesSchema } from './custom-rules.js';

const severity = z.enum(SEVERITIES);

export const REPORT_FORMATS = ['terminal', 'json', 'html', 'sarif'] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export const DEFAULT_EXCLUDES = [
  '**/node_modules/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/out/**',
  '**/coverage/**',
  '**/.next/**',
  '**/.nuxt/**',
  '**/.turbo/**',
  '**/.cache/**',
  '**/.taintscan/**',
  '**/.gmtest/**', // state directory of @sawon19/gmtest
  '**/vendor/**',
  '**/*.min.js',
  '**/*.min.mjs',
  '**/*.map',
] as const;

/**
 * taintscan configuration schema. `.strict()` everywhere: unknown keys are
 * rejected so typos never silently disable a setting.
 */
export const configSchema = z
  .object({
    $schema: z.string().optional(),
    scan: z
      .object({
        include: z.array(z.string().min(1)).default(['**/*']),
        exclude: z.array(z.string().min(1)).default([]),
        /** When false, taintscan's built-in exclusions (node_modules, dist, ...) are not applied. */
        useDefaultExcludes: z.boolean().default(true),
        respectGitignore: z.boolean().default(true),
        maxFileSize: z
          .number()
          .int()
          .positive()
          .default(1024 * 1024),
        followSymlinks: z.boolean().default(false),
        /** Treat files under test/fixture directories as lower confidence for secrets. */
        testPaths: z
          .array(z.string())
          .default([
            '**/test/**',
            '**/tests/**',
            '**/__tests__/**',
            '**/__mocks__/**',
            '**/fixtures/**',
            '**/*.test.*',
            '**/*.spec.*',
          ]),
      })
      .strict()
      .prefault({}),
    analysis: z
      .object({
        staticAnalysis: z.boolean().default(true),
        taintAnalysis: z.boolean().default(true),
        dependencyAnalysis: z.boolean().default(true),
        secretDetection: z.boolean().default(true),
        configAnalysis: z.boolean().default(true),
        /** Network lookups (OSV vulnerability database). Off by default: local-first. */
        online: z.boolean().default(false),
        /** Per-file analysis time budget in milliseconds. */
        fileTimeoutMs: z.number().int().positive().default(15_000),
        concurrency: z.number().int().positive().max(64).optional(),
      })
      .strict()
      .prefault({}),
    rules: z
      .object({
        /** Rule IDs (or prefixes ending in `/*`) to disable. */
        disable: z.array(z.string()).default([]),
        /** Per-rule severity overrides. */
        severity: z.record(z.string(), severity).default({}),
        /** User-defined rules (declarative; see docs/custom-rules.md). */
        custom: customRulesSchema,
      })
      .strict()
      .prefault({}),
    report: z
      .object({
        format: z.enum(REPORT_FORMATS).default('terminal'),
        /** Findings below this severity are hidden from reports. */
        severityThreshold: severity.default('low'),
        /** Exit with code 1 when any finding is at or above this severity. */
        failOn: severity.default('high'),
        /** Findings below this confidence do not fail the run (they are still reported). */
        failOnConfidence: z.enum(CONFIDENCES).default('medium'),
        output: z.string().optional(),
      })
      .strict()
      .prefault({}),
    /** Paths (relative to project root) of findings to suppress, by fingerprint. */
    ignore: z
      .array(
        z
          .object({
            fingerprint: z.string().optional(),
            ruleId: z.string().optional(),
            path: z.string().optional(),
            reason: z.string().min(1, 'An ignore entry must explain why the finding is accepted'),
          })
          .strict(),
      )
      .default([]),
  })
  .strict();

export type GmConfig = z.infer<typeof configSchema>;
export type GmConfigInput = z.input<typeof configSchema>;

export function defaultConfig(): GmConfig {
  return configSchema.parse({});
}
