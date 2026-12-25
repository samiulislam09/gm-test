# CLI reference

## `taintscan test [path]`

Scans the project containing `path` (default: current directory). The project
root is the nearest directory with `package.json`, `.git` or a taintscan config;
inside a monorepo the workspace root is used.

| Option                         | Description                                                                                                                                                                                                                                                                         |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--full`                       | Ignore the cache and analyze everything                                                                                                                                                                                                                                             |
| `--changed [base]`             | Analyze only files changed relative to a git ref (default `HEAD`), plus untracked files. Other files are reported as excluded                                                                                                                                                       |
| `--strict`                     | Fail on any finding (low and above) and on incomplete analysis: any file partially analyzed, failed to parse, failed analysis or timed out, an analyzer crash, or a failed project-level stage such as the OSV lookup (see [coverage](coverage.md#complete-vs-incomplete-analysis)) |
| `--severity <level>`           | Hide findings below `critical`/`high`/`medium`/`low`/`info` (does not change pass/fail)                                                                                                                                                                                             |
| `--fail-on <level>`            | Exit 1 when findings at/above this severity exist (default `high`)                                                                                                                                                                                                                  |
| `--fail-on-confidence <level>` | Only findings with at least this confidence fail the run (default `medium`); lower-confidence findings are still reported                                                                                                                                                           |
| `--format <fmt>`               | `terminal` (default), `json`, `html`, `sarif`                                                                                                                                                                                                                                       |
| `--json`, `--sarif`, `--html`  | Shorthands for `--format json` / `sarif` / `html` (mutually exclusive with each other and with `--format`)                                                                                                                                                                          |
| `-o, --output <path>`          | Write the report to a file, or `taintscan-report.<ext>` inside a directory. The terminal summary is still printed                                                                                                                                                                   |
| `-c, --config <path>`          | Use a specific config file                                                                                                                                                                                                                                                          |
| `--allow-config-exec`          | Allow `taintscan.config.js/.ts` (runs project code)                                                                                                                                                                                                                                 |
| `--online`                     | Query OSV for known vulnerable dependencies (sends package names and versions only). Results are cached in `.taintscan/osv-cache.json` (12 h for which advisories affect a version, 7 days for advisory details); `--full` or `--no-cache` bypasses the cache                       |
| `--offline`                    | Disable all network lookups, even when `analysis.online` is `true` in the config. Cannot be combined with `--online`                                                                                                                                                                |
| `--no-cache`                   | Neither read nor write `.taintscan/`                                                                                                                                                                                                                                                |
| `--no-color`                   | Plain output (also honors `NO_COLOR`)                                                                                                                                                                                                                                               |
| `-v, --verbose`                | Full traces, every coverage note, version resolution                                                                                                                                                                                                                                |
| `-q, --quiet`                  | Only the report                                                                                                                                                                                                                                                                     |
| `--no-local`                   | Do not delegate to a project-local installation                                                                                                                                                                                                                                     |

### Exit codes

| Code | Meaning                                                                                                                                                                 |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | Passed — including **⚠ Passed with incomplete analysis** (see [coverage](coverage.md#complete-vs-incomplete-analysis)); use `--strict` to make incomplete analysis fail |
| 1    | Findings at/above `failOn` with at least `failOnConfidence` confidence, or `--strict` conditions                                                                        |
| 2    | Usage or configuration error                                                                                                                                            |
| 3    | Internal error (set `TAINTSCAN_DEBUG=1` for a stack trace)                                                                                                              |
| 130  | Cancelled (Ctrl+C)                                                                                                                                                      |

## `taintscan init [--force] [--script]`

Creates `taintscan.config.json`, adds `.taintscan/` to an existing `.gitignore`, and
with `--script` adds `"security": "taintscan test"` to `package.json`.

## `taintscan rules [ruleId] [--json] [--test] [-c <config>]`

Lists all rules, including the project's [custom rules](custom-rules.md), or
prints one rule's description, severity, confidence, CWE/OWASP mapping,
remediation, known false positives and references.

`--test` runs the embedded examples of custom rules (all, or only `ruleId`) and
exits with `1` when a vulnerable example produces no finding or a safe example
produces one.

## `taintscan config [-c path] [--allow-config-exec]`

Validates the configuration and prints the resolved result (defaults applied).

## `taintscan report [--format f] [-i file] [-o path] [--severity] [--fail-on] [--strict]`

Re-renders the last scan saved in `.taintscan/last-scan.json` (written by `taintscan test`
unless `--no-cache`), e.g. to produce HTML after a terminal run.

## `taintscan version [--json]`

Prints the version, the installation path, whether a global `taintscan` delegated to a
project-local install, and the Node.js version.

## Inline suppressions

```js
// taintscan-ignore-next-line js/command-injection -- argv comes from our own wrapper script
exec(`git ${process.argv[2]}`);
exec(cmd); // taintscan-ignore-line js/command-injection
```

Suppressed findings are listed in JSON/HTML reports with their reason.
