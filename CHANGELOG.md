# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.5] - 2026-12-07

### Added
- `gm` CLI: `test`, `init`, `rules`, `config`, `report`, `version`; `gmtest` alias executable.
- Global installs delegate to a project-local installation (`--no-local` to opt out).
- JavaScript/TypeScript analysis on the TypeScript Compiler API with framework-aware,
  inter-procedural taint tracking (Express, Koa, Fastify, Hono, Next.js, NestJS, React, browser, WebSocket).
- 87 rules across injection, XSS, auth, network, crypto, files, API, frontend,
  secrets, Docker, docker-compose, GitHub Actions, `.env` and dependencies.
- Optional OSV vulnerability lookups (`--online`).
- Coverage engine with per-file statuses and a documented coverage formula.
- Terminal, JSON, SARIF 2.1.0 and HTML reports; deduplication, correlation, suppressions.
- Content-hash cache, `--changed`, per-file time budgets and cancellation.
- Opt-in runtime middleware (`@sawon19/gmtest/runtime`).
