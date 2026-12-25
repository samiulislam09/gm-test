# Security policy

## Reporting a vulnerability in taintscan

Please report vulnerabilities privately via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). Do not open public
issues for security problems. We aim to acknowledge reports within 3 business
days and to ship fixes for confirmed issues as quickly as severity requires.

## Threat model

taintscan treats every scanned project as untrusted input:

- It never executes project code, npm scripts or config files (JS/TS configs
  require `--allow-config-exec`).
- It reads only files inside the project root and never follows symlinks out of it.
- It invokes `git` only for `--changed`, with fsmonitor, hooks and external diff disabled.
- It neutralizes terminal control characters, HTML-escapes report content, and
  ships HTML reports with a restrictive Content-Security-Policy.
- It refuses to write its cache through a symlinked `.taintscan/` and refuses
  config-provided report paths outside the project.
- Secret values are redacted before they reach findings, caches, reports or logs.
- The network is only used with `--online` (OSV), sending package names and versions only.

Bypasses of any of these properties are in scope. False negatives (a
vulnerability taintscan does not detect) are not security vulnerabilities in
taintscan; please open a regular issue with a minimal reproduction.
