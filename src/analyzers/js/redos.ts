/**
 * Detects regular expressions with exponential backtracking.
 *
 * Reported shapes, where the ambiguous repetition is followed by something that can fail:
 *  - nested unbounded repetition without an unambiguous separator: `(a+)+$`, `(\w*)*!`, `(.*,)+x`;
 *  - repeated alternation of overlapping single characters: `(\w|\d)*!`.
 * `(?:\w+\.)+` and `[a-z]+(?:-[a-z]+)*` are linear (the separator is disjoint from the
 * repeated characters) and are not reported. Polynomial backtracking is not covered.
 */

/** Characters 0–127 a node can match, plus `other` for the rest of Unicode. */
interface CharSet {
  ascii: boolean[];
  other: boolean;
}

type Node =
  | { type: 'char'; set: CharSet }
  | { type: 'group'; alternatives: Item[][] }
  | { type: 'assertion'; canFail: boolean }
  | { type: 'unknown' };

interface Item {
  node: Node;
  min: number;
  max: number;
}

const setOf = (match: (code: number) => boolean, other = false): CharSet => ({
  ascii: Array.from({ length: 128 }, (_, i) => match(i)),
  other,
});
const digit = (c: number) => c >= 48 && c <= 57;
const word = (c: number) => digit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const space = (c: number) => (c >= 9 && c <= 13) || c === 32;
const overlaps = (a: CharSet, b: CharSet) => (a.other && b.other) || a.ascii.some((x, i) => x && b.ascii[i]);

function escapeClass(ch: string): CharSet | undefined {
  switch (ch) {
    case 'd':
      return setOf(digit);
    case 'D':
      return setOf((c) => !digit(c), true);
    case 'w':
      return setOf(word);
    case 'W':
      return setOf((c) => !word(c), true);
    case 's':
      return setOf(space, true);
    case 'S':
      return setOf((c) => !space(c), true);
    default:
      return undefined;
  }
}

const CONTROL: Record<string, number> = { n: 10, r: 13, t: 9, v: 11, f: 12, '0': 0 };

class Unsupported extends Error {}

class Parser {
  private pos = 0;
  constructor(
    private readonly src: string,
    private readonly ignoreCase: boolean,
  ) {}

  parse(): Item[][] {
    const out = this.alternatives();
    if (this.pos < this.src.length) throw new Unsupported();
    return out;
  }

  private single(ch: string): CharSet {
    const code = ch.charCodeAt(0);
    if (code > 127) return setOf(() => false, true);
    const variants = this.ignoreCase ? [ch.toLowerCase(), ch.toUpperCase()] : [ch];
    return setOf((c) => variants.some((v) => v.charCodeAt(0) === c));
  }

  private alternatives(): Item[][] {
    const out: Item[][] = [[]];
    while (this.pos < this.src.length && this.src[this.pos] !== ')') {
      if (this.src[this.pos] === '|') {
        this.pos++;
        out.push([]);
        continue;
      }
      out[out.length - 1]!.push(this.item());
    }
    return out;
  }

  private item(): Item {
    const node = this.atom();
    let min = 1;
    let max = 1;
    const q = /^(?:([*+?])|\{(\d+)(,(\d*))?\})\??/.exec(this.src.slice(this.pos));
    if (q) {
      this.pos += q[0].length;
      if (q[1]) {
        min = q[1] === '+' ? 1 : 0;
        max = q[1] === '?' ? 1 : Infinity;
      } else {
        min = Number(q[2]);
        max = q[3] === undefined ? min : q[4] ? Number(q[4]) : Infinity;
      }
    }
    return { node, min, max };
  }

  private atom(): Node {
    const ch = this.src[this.pos++]!;
    if (ch === '^') return { type: 'assertion', canFail: false };
    if (ch === '$') return { type: 'assertion', canFail: true };
    if (ch === '.') return { type: 'char', set: setOf((c) => c !== 10 && c !== 13, true) };
    if (ch === '[') return { type: 'char', set: this.characterClass() };
    if (ch === '(') {
      const prefix = /^\?(?::|=|!|<=|<!|<[^>]+>)/.exec(this.src.slice(this.pos))?.[0] ?? '';
      if (!prefix && this.src[this.pos] === '?') throw new Unsupported();
      this.pos += prefix.length;
      const alternatives = this.alternatives();
      if (this.src[this.pos++] !== ')') throw new Unsupported();
      if (/^\?<?[=!]/.test(prefix)) return { type: 'assertion', canFail: true };
      return { type: 'group', alternatives };
    }
    if (ch === '\\') {
      const e = this.src[this.pos++];
      if (e === undefined) throw new Unsupported();
      if (e === 'b' || e === 'B') return { type: 'assertion', canFail: true };
      if (/[1-9kpPuxc]/.test(e)) {
        // Back-references and code point escapes: skip their operand, treat as unknown.
        const operand = /^(?:\{[^}]*\}|<[^>]*>|[0-9a-fA-F]{2,4})/.exec(this.src.slice(this.pos));
        if (operand && !/[1-9]/.test(e)) this.pos += operand[0].length;
        return { type: 'unknown' };
      }
      const cls = escapeClass(e);
      if (cls) return { type: 'char', set: cls };
      return { type: 'char', set: this.single(e in CONTROL ? String.fromCharCode(CONTROL[e]!) : e) };
    }
    return { type: 'char', set: this.single(ch) };
  }

  private characterClass(): CharSet {
    const negated = this.src[this.pos] === '^';
    if (negated) this.pos++;
    const set = setOf(() => false);
    const add = (s: CharSet) => {
      s.ascii.forEach((v, i) => (set.ascii[i] ||= v));
      set.other ||= s.other;
    };
    while (this.src[this.pos] !== ']') {
      if (this.pos >= this.src.length) throw new Unsupported();
      let from = this.src[this.pos++]!;
      if (from === '\\') {
        const e = this.src[this.pos++]!;
        const cls = escapeClass(e);
        if (cls) {
          add(cls);
          continue;
        }
        if (/[uxpPc]/.test(e)) throw new Unsupported();
        from = e in CONTROL ? String.fromCharCode(CONTROL[e]!) : e;
      }
      if (this.src[this.pos] === '-' && this.src[this.pos + 1] !== ']') {
        let to = this.src[this.pos + 1]!;
        this.pos += 2;
        if (to === '\\') to = this.src[this.pos++]!;
        const [a, b] = [from.charCodeAt(0), to.charCodeAt(0)];
        for (let c = a; c <= Math.min(b, 127); c++) add(this.single(String.fromCharCode(c)));
        if (b > 127) set.other = true;
      } else add(this.single(from));
    }
    this.pos++;
    return negated ? { ascii: set.ascii.map((v) => !v), other: !set.other } : set;
  }
}

/** Characters repeated without bound by an item, looking through single-element groups. */
function unboundedSet(item: Item): CharSet | undefined {
  const { node } = item;
  if (node.type === 'char') return item.max === Infinity ? node.set : undefined;
  if (node.type === 'group' && node.alternatives.length === 1 && node.alternatives[0]!.length === 1)
    return unboundedSet(node.alternatives[0]![0]!);
  return undefined;
}

function ambiguous(alternatives: Item[][]): boolean {
  for (const seq of alternatives) {
    if (seq.some((i) => i.node.type === 'unknown')) continue;
    for (const inner of seq) {
      const repeated = unboundedSet(inner);
      if (!repeated) continue;
      // A mandatory character outside the repeated set separates iterations unambiguously.
      const separated = seq.some(
        (o) =>
          o !== inner &&
          o.min > 0 &&
          (o.node.type === 'group' || (o.node.type === 'char' && !overlaps(o.node.set, repeated))),
      );
      if (!separated) return true;
    }
  }
  const singles = alternatives.flatMap((seq) =>
    seq.length === 1 && seq[0]!.node.type === 'char' && seq[0]!.min === 1 && seq[0]!.max === 1
      ? [seq[0]!.node.set]
      : [],
  );
  return singles.some((a, i) => singles.slice(i + 1).some((b) => overlaps(a, b)));
}

function vulnerable(alternatives: Item[][], failsAfter: boolean): boolean {
  return alternatives.some((seq) =>
    seq.some((item, i) => {
      if (item.node.type !== 'group') return false;
      const canFail =
        failsAfter ||
        seq.slice(i + 1).some((n) => (n.node.type === 'assertion' ? n.node.canFail : n.min > 0));
      if (item.max === Infinity && canFail && ambiguous(item.node.alternatives)) return true;
      return vulnerable(item.node.alternatives, canFail);
    }),
  );
}

/** True when matching can take time exponential in the input length. Unsupported syntax returns false. */
export function hasExponentialBacktracking(source: string, flags = ''): boolean {
  try {
    return vulnerable(new Parser(source, flags.includes('i')).parse(), false);
  } catch (err) {
    if (err instanceof Unsupported) return false;
    throw err;
  }
}
