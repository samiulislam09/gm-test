# Configuration

taintscan works without configuration. To customize, run `taintscan init` or create
`taintscan.config.json` in the project root:

```json
{
  "scan": {
    "include": ["**/*"],
    "exclude": ["fixtures/**"],
    "useDefaultExcludes": true,
    "respectGitignore": true,
    "maxFileSize": 1048576,
    "followSymlinks": false,
    "testPaths": [
      "**/test/**",
      "**/tests/**",
      "**/__tests__/**",
      "**/fixtures/**",
      "**/*.test.*",
      "**/*.spec.*"
    ]
  },
  "analysis": {
    "staticAnalysis": true,
    "taintAnalysis": true,
    "dependencyAnalysis": true,
    "secretDetection": true,
    "configAnalysis": true,
    "online": false,
    "fileTimeoutMs": 15000,
    "concurrency": 8
  },
  "rules": {
    "disable": ["js/permissive-cors", "gha/*"],
    "severity": { "js/insecure-randomness": "high" }
  },
  "report": {
    "format": "terminal",
    "severityThreshold": "low",
    "failOn": "high",
    "failOnConfidence": "medium",
    "output": "reports/"
  },
  "ignore": [
    { "fingerprint": "3f2a9c0d1e4b5a67", "reason": "Accepted risk, see SEC-142" },
    {
      "ruleId": "secrets/hardcoded-credential",
      "path": "docs/examples/**",
      "reason": "Documentation samples"
    }
  ]
}
```

Validation is strict: unknown keys and invalid values stop the scan with exit
code 2 and a message naming the field — settings are never silently ignored.

| Key                             | Default       | Meaning                                                                                                                              |
| ------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `scan.include` / `scan.exclude` | `**/*` / `[]` | Globs (picomatch). Excluded files are still listed in coverage                                                                       |
| `scan.useDefaultExcludes`       | `true`        | Skip `node_modules`, `.git`, `dist`, `build`, `out`, `coverage`, `.next`, `.nuxt`, `.turbo`, `.cache`, `vendor`, `*.min.js`, `*.map` |
| `scan.respectGitignore`         | `true`        | Nested `.gitignore` files are honored (implemented natively, no `git` process)                                                       |
| `scan.maxFileSize`              | 1 MiB         | Larger files are excluded with a reason                                                                                              |
| `scan.followSymlinks`           | `false`       | Even when `true`, links resolving outside the project are never followed                                                             |
| `scan.testPaths`                | see above     | Findings in these paths get `low` confidence                                                                                         |
| `analysis.online`               | `false`       | Same as `--online`                                                                                                                   |
| `analysis.fileTimeoutMs`        | 15000         | Per-file taint-analysis budget                                                                                                       |
| `rules.disable`                 | `[]`          | Rule IDs or prefixes like `gha/*`; reported as skipped                                                                               |
| `rules.severity`                | `{}`          | Per-rule severity override                                                                                                           |
| `rules.custom`                  | `[]`          | User-defined rules — see [custom rules](custom-rules.md)                                                                             |
| `report.failOn`                 | `high`        | Severity that fails the run                                                                                                          |
| `report.failOnConfidence`       | `medium`      | Findings below this confidence (`high`, `medium`, `low`) are reported but do not fail the run                                        |
| `report.output`                 | —             | Must stay inside the project root (paths from the CLI may go anywhere)                                                               |
| `ignore[]`                      | `[]`          | Match by `fingerprint`, `ruleId` and/or `path`; `reason` is required                                                                 |

## JavaScript / TypeScript config files

`taintscan.config.js`, `.mjs`, `.cjs`, `.ts` and `.mts` are supported, but loading
them executes code from the scanned repository, so taintscan requires
`--allow-config-exec`. A scanner that runs repository code would be a liability
when scanning untrusted branches (e.g. pull requests from forks). TypeScript
configs need Node.js ≥ 22.18 (native type stripping).

```ts
// taintscan.config.ts — run with: taintscan test --allow-config-exec
import { defineConfig } from 'taintscan';
export default defineConfig({ report: { failOn: 'medium' } });
```
