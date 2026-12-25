# Installation

taintscan is published to npm as **`taintscan`** and installs the `taintscan`
executable. The former names `gm` and `gmtest` still work as aliases. Node.js ≥ 22.12 is required.

## Per project (recommended)

```bash
npm install -D taintscan
npx taintscan test
```

Add a script so everyone runs the same command:

```bash
npx taintscan init --script        # adds "security": "taintscan test" to package.json
npm run security
```

## Global

```bash
npm install -g taintscan
taintscan test
```

## Which version runs? (resolution rules)

The `taintscan` launcher (`bin/taintscan.js`) decides which installation to run, in this order:

1. **Project-local wins.** Starting from the current working directory and
   walking up, the first `node_modules/taintscan` found is used — even when you
   typed a global `taintscan`. This mirrors eslint/jest/prettier: the version pinned in
   the project's `package.json` is what CI and every developer run.
2. Otherwise, the installation that owns the invoked executable runs.
3. `taintscan --no-local …` or `TAINTSCAN_NO_LOCAL=1` disables step 1.

The launcher never silently falls back: if the project-local installation is
incomplete, `taintscan` exits with code 2 and explains how to fix it. Global and local
installs run the exact same engine (one package, one code path); the install
tests in `tests/install/` assert that both produce identical findings.

Check what is running:

```bash
taintscan version            # version, installation path, whether it delegated to local
taintscan test --verbose     # prints the same at the start of a scan
```

## Migrating from `@sawon19/gmtest`

The package was called `@sawon19/gmtest` up to 1.1.0. Uninstall the old package
first: both install the `gm` and `gmtest` commands, so npm refuses to install
them side by side globally.

```bash
npm uninstall -D @sawon19/gmtest && npm install -D taintscan
# global: npm uninstall -g @sawon19/gmtest && npm install -g taintscan
```

Keeps working without changes: the `gm` and `gmtest` commands, `gmtest.config.*`
files, `gmtest-ignore` comments and the `GMTEST_NO_LOCAL` / `GMTEST_DEBUG` variables.
A project that still pins `@sawon19/gmtest` keeps running that version.

You need to change:

- imports: `@sawon19/gmtest/runtime` → `taintscan/runtime`;
- `.gitignore`: the cache moved from `.gmtest/` to `.taintscan/`;
- anything that reads reports: the default file name is `taintscan-report.*`, and the
  tool name in JSON and SARIF is `taintscan`. GitHub Code Scanning treats it as a new
  tool, so alerts from the old name are closed and reopened under the new one.

The `gm` alias can clash with oh-my-zsh's git plugin (`alias gm='git merge'`) and with
GraphicsMagick's `gm` binary. Use `taintscan`, which has neither problem.

## Uninstall

```bash
npm uninstall -D taintscan     # or: npm uninstall -g taintscan
rm -rf .taintscan              # local cache and last-scan file
```
