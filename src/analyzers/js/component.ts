/**
 * The scripts of a Vue, Svelte or Astro component, with everything else replaced by spaces so that
 * line and column numbers match the original file.
 */
export function componentScript(text: string, ext: string): string {
  const keep: Array<[start: number, end: number]> = [];
  let from = 0;
  if (ext === '.astro') {
    const fence = /^\s*---[^\n]*\n([\s\S]*?)^---/m.exec(text);
    if (fence && text.slice(0, fence.index).trim() === '') {
      const end = fence.index + fence[0].length - 3;
      keep.push([end - fence[1]!.length, end]);
      from = end + 3;
    }
  }
  const pattern = /<!--[\s\S]*?-->|<script\b((?:"[^"]*"|'[^']*'|[^>"'])*)>([\s\S]*?)<\/script\s*>/gi;
  pattern.lastIndex = from;
  for (let m = pattern.exec(text); m; m = pattern.exec(text)) {
    if (m[2] === undefined) continue; // comment
    const type = /\btype\s*=\s*["']?([^"'\s>]+)/i.exec(m[1]!)?.[1];
    // JSON-LD, import maps, shader sources, …
    if (type && !/^(module|(text|application)\/(javascript|typescript|babel))$/i.test(type)) continue;
    const start = m.index + m[0].indexOf('>', '<script'.length + m[1]!.length) + 1;
    keep.push([start, start + m[2].length]);
  }
  let out = '';
  let at = 0;
  for (const [start, end] of keep) {
    // The `;` replaces the first character of the closing tag and separates two scripts.
    out += `${blank(text.slice(at, start))}${text.slice(start, end)};`;
    at = end + 1;
  }
  // Always a module, so top-level names of different components do not share one scope.
  return `${out}${blank(text.slice(at))}\nexport {};\n`;
}

const blank = (s: string) => s.replace(/[^\r\n]/g, ' ');
