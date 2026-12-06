# Installation

gmtest is published to npm as **`gmtest`** and installs two executables:
**`gm`** (primary) and **`gmtest`** (identical alias). Node.js ≥ 22.12 is required.

## Per project (recommended)

```bash
npm install -D @sawon19/gmtest
npx gm test
```

Add a script so everyone runs the same command:

```bash
npx gm init --script        # adds "security": "gm test" to package.json
npm run security
```

## Global

```bash
npm install -g @sawon19/gmtest
gm test
```

## Which version runs? (resolution rules)

The `gm` launcher (`bin/gm.js`) decides which installation to run, in this order:

1. **Project-local wins.** Starting from the current working directory and
   walking up, the first `node_modules/@sawon19/gmtest` found is used — even when you
   typed a global `gm`. This mirrors eslint/jest/prettier: the version pinned in
   the project's `package.json` is what CI and every developer run.
2. Otherwise, the installation that owns the invoked executable runs.
3. `gm --no-local …` or `GMTEST_NO_LOCAL=1` disables step 1.

The launcher never silently falls back: if the project-local installation is
incomplete, `gm` exits with code 2 and explains how to fix it. Global and local
installs run the exact same engine (one package, one code path); the install
tests in `tests/install/` assert that both produce identical findings.

Check what is running:

```bash
gm version            # version, installation path, whether it delegated to local
gm test --verbose     # prints the same at the start of a scan
```

## The `gm` name and other tools

`gm` is also used by:

- **oh-my-zsh's git plugin**, which defines `alias gm='git merge'`. A shell alias
  takes precedence over executables, so typing `gm test` would run `git merge test`.
  Use `gmtest test`, `npx gm test`, `npm run security`, or add `unalias gm` to
  your `~/.zshrc` after oh-my-zsh is loaded.
- **GraphicsMagick**, whose binary is also named `gm`. Whichever comes first in
  `PATH` wins; use `gmtest` or `npx gm` if you need both.

The npm package `gm` (a GraphicsMagick wrapper library) does not install an
executable and does not conflict.

## Uninstall

```bash
npm uninstall -D @sawon19/gmtest     # or: npm uninstall -g @sawon19/gmtest
rm -rf .gmtest              # local cache and last-scan file
```
