# Troubleshooting

**`gm test` runs `git merge`.** oh-my-zsh's git plugin aliases `gm`. Use `taintscan test`.

**`taintscan: requires Node.js >= 22.12`.** Upgrade Node.js (22 or 24 LTS).

**`the project-local taintscan … is incomplete`.** The global `taintscan` found
`node_modules/taintscan` but it is broken. Run `npm install -D taintscan` again, or
`taintscan --no-local test` to use the global installation.

**Unexpected version.** `taintscan version` shows the running installation and whether
it delegated to a project-local install.

**`Invalid taintscan configuration`.** The message lists each invalid field. Unknown
keys are rejected on purpose (typos would otherwise disable settings).

**`taintscan.config.ts is a JavaScript/TypeScript config file`.** Loading it runs
project code. Use `--allow-config-exec` if you trust the project, or switch to
`taintscan.config.json`.

**A file shows `partially analyzed` with syntax errors.** taintscan analyzed the
recoverable syntax tree. Files using non-standard syntax (Flow annotations,
experimental proposals) parse with errors; strip or exclude them.

**A file `timed out`.** Raise `analysis.fileTimeoutMs`, or exclude generated files.

**Too many findings in tests/fixtures.** Findings under `scan.testPaths` already
get low confidence. Exclude fixture directories with `scan.exclude`, or raise
`--severity`.

**False positive.** Suppress with a reasoned inline comment
(`// taintscan-ignore-next-line <rule> -- why`) or an `ignore` entry, and please
report it with a minimal reproduction.

**`OSV lookup failed`.** `--online` needs HTTPS access to `api.osv.dev`.
Transient errors (network failures, HTTP 429/5xx) are retried three times with
backoff before giving up. A failure is reported in coverage and the verdict
becomes _Passed with incomplete analysis_ (or fails with `--strict`); it is
never treated as "no known vulnerabilities". If only some advisory details could
not be fetched, the affected packages are still reported with an unknown
severity. Use `--full` to bypass `.taintscan/osv-cache.json`.

**Stack trace for a bug report.** `TAINTSCAN_DEBUG=1 taintscan test`.

**Clearing state.** `rm -rf .taintscan` removes the cache and saved last scan.
