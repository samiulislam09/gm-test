import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { componentScript } from './component.js';
import { isInside } from '../../discovery/files.js';

export interface ProgramBuild {
  program: ts.Program;
  /** Absolute path → project-relative POSIX path, for every file taintscan owns. */
  relPaths: Map<string, string>;
  /** Absolute paths that could not be read. */
  readFailures: Map<string, string>;
}

export interface BuildProgramOptions {
  root: string;
  /** Absolute path → project-relative path of in-scope JS/TS files. */
  files: Map<string, string>;
  maxFileSize: number;
  /** Virtual `.ts` path of each Vue/Svelte/Astro component → its real path. */
  components?: ReadonlyMap<string, string>;
}

const NODE_MODULES = `${path.sep}node_modules${path.sep}`;

/**
 * Builds a TypeScript program over the project's JS/TS files.
 *
 * Isolation guarantees:
 *  - only files inside the project root are ever read;
 *  - `node_modules` and lib typings are never loaded (noLib, types: []);
 *  - project tsconfig is read only for `baseUrl`/`paths` (module aliases),
 *    never for plugins or anything executable.
 */
export function buildProgram(opts: BuildProgramOptions): ProgramBuild {
  const root = path.resolve(opts.root);
  const aliasOptions = readPathAliases(root);
  const options: ts.CompilerOptions = {
    allowJs: true,
    checkJs: false,
    noEmit: true,
    noLib: true,
    types: [],
    jsx: ts.JsxEmit.Preserve,
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    resolveJsonModule: false,
    skipLibCheck: true,
    skipDefaultLibCheck: true,
    noResolve: false,
    experimentalDecorators: true,
    allowArbitraryExtensions: false,
    ...aliasOptions,
  };

  const components = opts.components ?? new Map<string, string>();
  const readFailures = new Map<string, string>();
  const relPaths = new Map(opts.files);
  const allowed = (fileName: string) => {
    const abs = path.resolve(fileName);
    return isInside(root, abs) && !abs.includes(NODE_MODULES);
  };

  const host = ts.createCompilerHost(options, true);
  host.fileExists = (f) => {
    if (!allowed(f)) return false;
    if (components.has(path.resolve(f))) return true;
    try {
      return statSync(f).isFile();
    } catch {
      return false;
    }
  };
  host.directoryExists = (d) => {
    if (!allowed(d) && !isInside(path.resolve(d), root)) return false;
    try {
      return statSync(d).isDirectory();
    } catch {
      return false;
    }
  };
  host.readFile = (f) => {
    if (!allowed(f)) return undefined;
    const component = components.get(path.resolve(f));
    const file = component ?? f;
    try {
      const st = statSync(file);
      if (st.size > opts.maxFileSize) return undefined;
      const text = readFileSync(file, 'utf8');
      return component ? componentScript(text, path.extname(component).toLowerCase()) : text;
    } catch {
      return undefined;
    }
  };
  host.getSourceFile = (fileName, languageVersion) => {
    if (!allowed(fileName)) return undefined;
    const text = host.readFile(fileName);
    if (text === undefined) {
      readFailures.set(path.resolve(fileName), 'could not be read or exceeds scan.maxFileSize');
      return undefined;
    }
    return ts.createSourceFile(fileName, text, languageVersion, true, scriptKindFor(fileName));
  };
  host.getDefaultLibFileName = () => path.join(root, '__taintscan_no_lib__.d.ts');
  host.realpath = (p) => p;

  const program = ts.createProgram({ rootNames: [...opts.files.keys()], options, host });

  // Files pulled in through imports that are inside the project but were not
  // in the discovered set (e.g. excluded by config) are not "owned" — no findings are reported there.
  return { program, relPaths, readFailures };
}

function scriptKindFor(fileName: string): ts.ScriptKind {
  const ext = path.extname(fileName).toLowerCase();
  switch (ext) {
    case '.ts':
    case '.mts':
    case '.cts':
      return ts.ScriptKind.TS;
    case '.tsx':
      return ts.ScriptKind.TSX;
    case '.jsx':
      return ts.ScriptKind.JSX;
    default:
      // .js files commonly contain JSX in React projects.
      return ts.ScriptKind.JSX;
  }
}

function readPathAliases(root: string): Pick<ts.CompilerOptions, 'baseUrl' | 'paths'> {
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    const file = path.join(root, name);
    let text: string;
    try {
      if (statSync(file).size > 512 * 1024) continue;
      text = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    const parsed = ts.parseConfigFileTextToJson(file, text);
    const co = (parsed.config as { compilerOptions?: { baseUrl?: unknown; paths?: unknown } } | undefined)
      ?.compilerOptions;
    if (!co) return {};
    const out: Pick<ts.CompilerOptions, 'baseUrl' | 'paths'> = {};
    if (typeof co.baseUrl === 'string') {
      const base = path.resolve(root, co.baseUrl);
      if (isInside(root, base)) out.baseUrl = base;
    }
    if (co.paths && typeof co.paths === 'object') {
      const paths: Record<string, string[]> = {};
      for (const [k, v] of Object.entries(co.paths as Record<string, unknown>)) {
        if (Array.isArray(v)) paths[k] = v.filter((x): x is string => typeof x === 'string');
      }
      out.paths = paths;
      if (!out.baseUrl) out.baseUrl = root;
    }
    return out;
  }
  return {};
}
