import { CLASS_NAMES } from '../types.js';
import type { TagClass } from '../types.js';
import { ArrayBytes, checkValue, ContentCheck, compareBytes, stringTag } from '../tlv/primitive.js';
import { valueBytes } from '../tlv/reader.js';
import type { TlvNode } from '../tlv/reader.js';
import type { Field, Pattern } from './parser.js';
import type { MatchContext } from './internal.js';

export const enum Match {
  No = 0, Yes = 1, Open = 2, Unsorted = 4, DefaultPresent = 8, Primitive = 16,
}

function first(cls: TagClass, n: number, constructed: boolean) {
  return CLASS_NAMES.indexOf(cls) * 64 + (constructed ? 32 : 0) + Math.min(n,31);
}

/** A conservative first-octet index. High tag numbers are distinguished later. */
export function startTags(pattern: Pattern, cache: Map<Pattern,Set<number>>): Set<number> {
  const cached = cache.get(pattern);
  if (cached) return cached;
  const tags = new Set<number>();
  cache.set(pattern,tags);
  switch (pattern.kind) {
    case 'any':
      for (let i=1; i<256; ++i) tags.add(i);
      break;
    case 'ref': return startTagsOf(pattern.target!);
    case 'choice':
      for (const field of pattern.fields) startTagsOf(field.type);
      break;
    case 'tag':
      if (pattern.explicit) tags.add(first(pattern.cls,pattern.number,true));
      else for (const b of startTags(pattern.of,cache)) tags.add(first(pattern.cls,pattern.number,!!(b&32)));
      break;
    case 'seq': case 'seqOf': tags.add(48); break;
    case 'set': case 'setOf': tags.add(49); break;
    case 'base':
      tags.add(pattern.tag);
      if (stringTag(pattern.tag)) tags.add(pattern.tag + 32);
      break;
  }
  return tags;
  function startTagsOf(p: Pattern) {
    for (const b of startTags(p,cache)) tags.add(b);
    return tags;
  }
}

/** Beyond 128 octets only the sign matters for the bounded constants accepted by the parser. */
export function integer(bytes: Uint8Array): bigint {
  const negative = bytes[0] >= 128;
  if (bytes.length > 128) return (negative ? -1n : 1n) << 1024n;
  let n = negative ? -1n : 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  return n;
}
function earlierMatch(a: number | undefined, b: number) {
  return a && a < b ? a : b;
}

export const exceeded = Symbol('work limit');
export class Matcher {
  private readonly data: ArrayBytes;
  private readonly memo = new Map<Pattern,Map<number,number>>();
  constructor(private context: MatchContext) { this.data = new ArrayBytes(context.bytes); }
  spend(cost = 1) {
    if ((this.context.budget.remaining -= cost) < 0) throw exceeded;
  }
  match(t: Pattern, n: TlvNode, implicit = false, depth = 0): number {
    this.spend();
    if (depth > 160) throw exceeded;
    let cache = this.memo.get(t);
    const key = n.start * 2 + (implicit ? 1 : 0);
    const prev = cache?.get(key);
    if (prev !== undefined) return prev;
    if (!cache) this.memo.set(t, cache = new Map());
    const result = this.check(t,n,implicit,depth+1);
    cache.set(key,result);
    return result;
  }
  private check(t: Pattern, n: TlvNode, implicit: boolean, depth: number): number {
    const { bytes,mode } = this.context;
    switch (t.kind) {
      case 'any': return Match.Yes | Match.Open;
      case 'ref': return this.match(t.target!,n,implicit,depth);
      case 'choice': {
        let best = Match.No;
        for (const field of t.fields) {
          const m = this.match(field.type,n,false,depth);
          if (m === Match.Yes) return m;
          if (m) best = earlierMatch(best,m);
        }
        return best;
      }
      case 'tag':
        if (!implicit && (n.tagClass !== t.cls || n.tagNumber !== t.number)) return Match.No;
        if (!t.explicit) return this.match(t.of,n,true,depth);
        return n.constructed && n.children.length === 1 ? this.match(t.of,n.children[0],false,depth) : Match.No;
      case 'base': {
        const {tag,constraint} = t;
        if (!implicit && (n.tagClass !== 'universal' || n.tagNumber !== tag)) return Match.No;
        let result = Match.Yes;
        if (n.constructed) {
          if (mode === 'der' || !stringTag(tag)) return Match.No;
          if (implicit) {
            for (let i=0;i<n.children.length;i++) {
              this.spend();
              const part = n.children[i];
              if (part.tagClass !== 'universal' || part.tagNumber !== tag) return Match.No;
              if (tag === 3 && i < n.children.length - 1 && valueBytes(part,bytes)[0] !== 0) return Match.No;
            }
            result |= Match.Primitive;
          }
        } else if (implicit) {
          const error = checkValue(tag,this.data,n.contentStart,n.contentEnd);
          if (error) {
            if (mode !== 'ber' || !error.startsWith('DER_')) return Match.No;
            result |= Match.Primitive;
          }
          if (ContentCheck.needed(tag)) {
            this.spend(n.contentEnd - n.contentStart);
            if (new ContentCheck().check(tag,this.data,n.contentStart,n.contentEnd,true)) return Match.No;
          }
        }
        if (constraint) {
          const value = valueBytes(n,bytes,tag);
          const number = constraint.size ? BigInt(value.length) : integer(value);
          if (number < constraint.min || number > constraint.max) return Match.No;
        }
        return result;
      }
    }
    const set = t.kind === 'set' || t.kind === 'setOf';
    if (!n.constructed || (!implicit && (n.tagClass !== 'universal' || n.tagNumber !== (set ? 17 : 16)))) return Match.No;
    let result = Match.Yes;
    const children = n.children;
    if (set) {
      for (let i=1; i<children.length; ++i) {
        const a = children[i-1], b = children[i];
        this.spend();
        const cmp = t.kind === 'set'
          ? CLASS_NAMES.indexOf(a.tagClass) - CLASS_NAMES.indexOf(b.tagClass) || a.tagNumber - b.tagNumber
          : compareBytes(bytes.subarray(a.start,a.end),bytes.subarray(b.start,b.end));
        if (cmp > 0) {
          if (mode === 'der') return Match.No;
          result |= Match.Unsorted;
        }
      }
    }
    if ('of' in t) {
      for (const child of children) {
        const m = this.match(t.of,child,false,depth);
        if (!m) return Match.No;
        result |= m;
      }
      return result;
    }
    if (children.length > t.fields.length || children.length < t.fields.filter(f=>!f.optional).length) return Match.No;
    const matched = set ? this.set(t.fields,children,depth) : this.sequence(t.fields,children,depth);
    return matched ? matched | result : Match.No;
  }

  private field(field: Field, node: TlvNode, depth: number) {
    const m = this.match(field.type,node,false,depth);
    if (!m || field.fallback === undefined) return m;
    let type = field.type;
    while (type.kind === 'ref' || type.kind === 'tag') {
      if (type.kind === 'ref') type = type.target!;
      else {
        if (type.explicit) node = node.children[0];
        type = type.of;
      }
    }
    const value = this.context.bytes.subarray(node.contentStart,node.contentEnd);
    const actual = typeof field.fallback === 'boolean' ? value[0] !== 0 : integer(value);
    if (actual !== field.fallback) return m;
    return this.context.mode === 'der' ? Match.No : m | Match.DefaultPresent;
  }

  private sequence(fields: Field[], nodes: TlvNode[], depth: number) {
    let states = new Map<number,number>([[0,Match.Yes]]);
    for (const f of fields) {
      const next = new Map<number,number>();
      for (const [index,flags] of states) {
        this.spend();
        if (f.optional) next.set(index,earlierMatch(next.get(index),flags));
        if (index < nodes.length) {
          const m = this.field(f,nodes[index],depth);
          if (m) next.set(index+1,earlierMatch(next.get(index+1),flags | m));
        }
      }
      if (!next.size) return Match.No;
      states = next;
    }
    return states.get(nodes.length) ?? Match.No;
  }

  private set(fields: Field[], nodes: TlvNode[], depth: number) {
    let states = new Map<bigint,number>([[0n,Match.Yes]]);
    for (const f of fields) {
      const next = new Map<bigint,number>();
      for (const [mask,flags] of states) {
        this.spend();
        if (f.optional) next.set(mask,earlierMatch(next.get(mask),flags));
        for (let i=0; i<nodes.length; ++i) {
          this.spend();
          const bit = 1n << BigInt(i);
          if (mask & bit) continue;
          const m = this.field(f,nodes[i],depth);
          if (m) next.set(mask|bit,earlierMatch(next.get(mask|bit),flags|m));
        }
      }
      if (!next.size) return Match.No;
      states = next;
    }
    return states.get((1n << BigInt(nodes.length)) - 1n) ?? Match.No;
  }
}
