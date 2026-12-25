# Benchmarks

Measured numbers only. Each scan is a full cold analysis (`taintscan test --no-cache`),
run twice on the same checkout; the second (warm file-system cache) run is
reported. Wall time and peak resident memory come from `/usr/bin/time -l`.

**Machine:** Intel Core i9-9980HK (8 cores / 16 threads), 32 GB RAM, macOS,
Node.js 24.19.0. taintscan at commit `d9f24da`.

## Real-world repositories

| Repository (commit)               | JS/TS files analyzed | Files discovered | Wall time | Peak memory | Coverage | Timeouts / failures |
| --------------------------------- | -------------------- | ---------------- | --------- | ----------- | -------- | ------------------- |
| expressjs/express (`43fca52`)     | 142                  | 216              | 3.5 s     | 310 MB      | 100%     | 0 / 0               |
| juice-shop/juice-shop (`bbcf269`) | 673                  | 1,500            | 8.3 s     | 428 MB      | 96.9%    | 0 / 0               |
| strapi/strapi (`3a4e409`)         | ~6,300               | 7,946            | 57 s      | 1.7 GB      | 99.9%    | 0 / 0               |

- The first scan of a freshly cloned repository was up to 2× slower (cold disk
  cache): juice-shop 17.8 s, strapi 83 s.
- JavaScript/TypeScript analysis dominates (strapi: 44 s of 57 s); secret
  detection is the next largest (8 s). Memory is dominated by the TypeScript
  program for the whole project, which grows with the number of files.
- juice-shop is incomplete by design of its contents: 42 intentionally broken
  code-fix snippets are analyzed partially, and Terraform/Python/shell files are
  reported as unsupported.
- TryGhost/Ghost and microsoft/vscode were not measured: a local security
  policy on the benchmark machine blocked running tools on those checkouts.

## Synthetic project

`node scripts/bench.mjs 2000` generates 4,002 files (2,000 routes, 2,000
services, cross-module flows): 3.5–3.9 s, ~355 MB peak, identical to the
pre-upgrade engine on the same machine.

## What the real-world scans found

Spot-checked by hand; used to fix false positives before release.

- **juice-shop** (an intentionally vulnerable app): its SQL injection
  (`routes/login.ts`, `routes/search.ts`), SSRF (`routes/profileImageUrlUpload.ts`)
  and path traversal (file server routes) challenges are reported with full traces.
- **express**: all findings are in `examples/` and `test/` (test files at low
  confidence). Benchmarking revealed an open-redirect false positive on
  `res.redirect('/pet/' + id)`, fixed in `c5f44d4`.
- **strapi**: every critical/high finding outside the generic credential rule is
  in test files (low confidence). Benchmarking revealed 61 high-severity
  generic-credential false positives on identifiers and translation catalogs,
  fixed in `d9f24da` (high-severity findings 73 → 18).

## Limits of these numbers

- One machine, one run per configuration; expect ±10% variance.
- JS/TS analysis is single-threaded. Memory above ~2 GB may require
  `NODE_OPTIONS=--max-old-space-size=4096` on very large monorepos (not observed here).
- Precision/recall are not measured here; see the accuracy benchmark.
