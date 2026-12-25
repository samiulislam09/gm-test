# Coverage

taintscan never silently skips code. Every file discovered during a scan is
recorded with exactly one status and, unless fully analyzed, a reason.

| Status             | Meaning                                                                                                                                                                              |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| analyzed           | Every applicable analyzer completed                                                                                                                                                  |
| partially analyzed | An analyzer completed on part of the input — e.g. a JS/TS file with syntax errors was analyzed via the error-recovered syntax tree, or a lockfile format is only partially supported |
| excluded           | Removed from scope by configuration, a default exclusion, `.gitignore`, size limit, `--changed`, symlink policy, or binary content                                                   |
| unsupported        | No analyzer understands the language (e.g. Python, Go). Such files still get secret detection, but their code is **not** analyzed                                                    |
| parse failed       | The file could not be read or parsed at all                                                                                                                                          |
| analysis failed    | An analyzer crashed on this file (the scan continues)                                                                                                                                |
| timed out          | Taint analysis exceeded `analysis.fileTimeoutMs`; pattern checks still ran                                                                                                           |

When several analyzers handle one file, the worst outcome wins.
Directories pruned during discovery (e.g. `node_modules`) are listed separately
with their reason instead of enumerating their files.

## The percentage

```
coverage = (analyzed + 0.5 × partially analyzed) ÷ (discovered − excluded) × 100
```

- Excluded files leave the denominator: someone decided they are out of scope.
- Unsupported, failed and timed-out files stay in the denominator and lower the
  score — they are in scope but were not analyzed.
- Partially analyzed files count half.

**Coverage measures how much of the in-scope project taintscan could analyze. It
is not a measure of security.** 100% coverage with zero findings means taintscan
found nothing _it can detect_.

## Complete vs. incomplete analysis

A scan with zero findings is only meaningful if everything in scope was
analyzed. Every report therefore carries a completeness verdict
(`summary.analysisComplete` and `summary.incompleteReasons` in JSON,
`runs[0].properties.analysisComplete` in SARIF):

| Verdict                           | When                                                                                        |
| --------------------------------- | ------------------------------------------------------------------------------------------- |
| ✔ Passed                          | No findings at/above `failOn`, and the analysis is complete                                 |
| ⚠ Passed with incomplete analysis | No findings at/above `failOn`, but something in scope was not fully analyzed                |
| ✖ Failed                          | Findings at/above `failOn` (or a `--strict` condition); incompleteness is listed underneath |

The analysis is incomplete when any of these hold:

| Gap                                                                 | Fails `--strict`                     |
| ------------------------------------------------------------------- | ------------------------------------ |
| Files that failed to parse, failed analysis or timed out            | yes                                  |
| Partially analyzed files (e.g. syntax errors, error-recovered tree) | yes                                  |
| An analyzer crashed                                                 | yes                                  |
| A project-level stage failed, e.g. the OSV lookup with `--online`   | yes                                  |
| Files in unsupported languages or formats                           | no — a documented product limitation |

Incomplete analysis keeps exit code `0` without `--strict`, so existing CI
pipelines are not broken by it; the verdict line makes the difference visible.
Rules skipped by design (offline mode, framework not detected, no Dockerfiles)
are listed under _Skipped rules_ but do not make the analysis incomplete.

## Rules

Every rule is reported as executed or skipped. Skips always carry a reason:
disabled by configuration, framework not detected (e.g. React rules in a
backend-only project), no applicable files, analysis option disabled, offline
mode (OSV), or an analyzer failure.

## Where to see it

- Terminal: summary block, "Not fully analyzed" and "Skipped rules" sections (`--verbose` lists everything)
- JSON: `coverage.summary`, `coverage.files[]`, `coverage.rules[]`, `coverage.failures[]`, `coverage.excludedDirectories[]`
- HTML: Coverage section with expandable tables
- SARIF: `runs[0].properties.coverage` and tool execution notifications for failures
