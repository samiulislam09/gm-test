# Reports

Every finding contains: rule ID, title, description, severity
(critical/high/medium/low/info), confidence (high/medium/low), file, line and
column, evidence message and code excerpt, source-to-sink trace (taint rules
only — traces are recorded during analysis, never reconstructed), CWE and OWASP
Top 10 mappings, remediation, references, a stable fingerprint, the analyzer,
and the origin (`taintscan` or `external:<tool>`, e.g. `external:osv`).

Secret values are redacted before they enter a finding, so they never appear in
any report, cache or log.

## Formats

| Format     | Use                                        | Notes                                                                                        |
| ---------- | ------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `terminal` | Humans                                     | Default. `--verbose` for full traces and references                                          |
| `json`     | Automation                                 | Versioned by `schemaVersion` (currently `1.2.0`); fields are only added in minor versions    |
| `sarif`    | GitHub Code Scanning and other SARIF tools | SARIF 2.1.0 with code flows, `partialFingerprints`, `security-severity`                      |
| `html`     | Sharing                                    | Single self-contained file; searchable and filterable by severity; strict CSP; works offline |

```bash
taintscan test --format sarif --output taintscan.sarif
taintscan test --format html --output reports/      # reports/taintscan-report.html
taintscan report --format html --output reports/    # re-render the last scan
```

### GitHub Code Scanning

```yaml
- run: npx taintscan test --format sarif --output taintscan.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: taintscan.sarif
    category: taintscan
```

The job needs `permissions: security-events: write`.

## Thresholds

- `--severity` / `report.severityThreshold` hides lower-severity findings from the report.
- `--fail-on` / `report.failOn` decides the exit code (default `high`), counting only findings with at least
  `--fail-on-confidence` / `report.failOnConfidence` confidence (default `medium`). Low-confidence findings — e.g. in
  test files — are still reported, and the verdict says how many were not counted. `--strict` counts every finding.
- `--strict` fails on any finding and on incomplete analysis.

## Deduplication and correlation

Identical findings are merged. Several sinks of the same rule fed by the same
source in one file are reported once, with the other sinks as related locations.

## Fingerprints

`fingerprint` hashes the rule, file, normalized evidence and sink expression —
not line numbers — so it survives unrelated edits. Use it in `ignore` entries.
