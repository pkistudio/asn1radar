import { RadarError, UNIVERSAL } from '../types.js';
import type { Source, TagClass } from '../types.js';

interface Token { value: string; offset: number }
interface Constraint { size: boolean; min: bigint; max: bigint }
export interface Field {
  name: string;
  type: Pattern;
  optional: boolean;
  fallback?: bigint | boolean;
}
export type Pattern =
  | { kind: 'base'; tag: number; constraint?: Constraint }
  | { kind: 'any' }
  | { kind: 'seq' | 'set' | 'choice'; fields: Field[] }
  | { kind: 'seqOf' | 'setOf'; of: Pattern }
  | { kind: 'tag'; cls: TagClass; number: number; explicit: boolean; of: Pattern }
  | { kind: 'ref'; id: string; token: Token; source: Source; target?: Pattern };
export interface Definition {
  id: string;
  type: Pattern;
  source: Source;
  token: Token;
}

function fail(source: Source, offset: number, message: string): never {
  const before = source.text.slice(0,offset);
  const line = before.split('\n').length;
  const column = before.length - before.lastIndexOf('\n');
  throw new RadarError('INVALID_SCHEMA', source.name + ':' + line + ':' + column + ' ' + message);
}

function tokenize(source: Source): Token[] {
  const { text } = source;
  const regex = /\s+|--[^\r\n]*?(?:--|(?=[\r\n]|$))|\/\*[\s\S]*?\*\/|::=|\.\.|[A-Za-z](?:[A-Za-z0-9]|-(?=[A-Za-z0-9]))*|-?\d+|[\[\]{}(),;.]/y;
  const tokens: Token[] = [];
  let i = 0;
  while (i < text.length) {
    regex.lastIndex = i;
    const word = regex.exec(text)?.[0];
    if (!word) {
      fail(source, i, 'Unsupported character or unterminated comment');
    }
    if (!/^\s|^--|^\/\*/.test(word)) {
      if (word.length > 256 || tokens.length >= 100_000) fail(source, i, 'Definition token limit');
      tokens.push({ value:word, offset:i });
    }
    i += word.length;
  }
  tokens.push({ value:'', offset:text.length });
  return tokens;
}

const names = new Map(Object.entries(UNIVERSAL).map(([n,name]) => [name, Number(n)]));
const classes: Record<string,TagClass> = { APPLICATION:'application', UNIVERSAL:'universal', PRIVATE:'private' };

class Parser {
  private tokens: Token[];
  private index = 0;
  private module = '';
  private explicit = true;
  private imports = new Map<string,string>();

  constructor(private source: Source, private definitions: Map<string,Definition>) {
    this.tokens = tokenize(source);
  }
  private get at() { return this.tokens[this.index]; }
  private take(value: string) {
    if (this.at.value !== value) return false;
    this.index++;
    return true;
  }
  private fail(message: string): never { fail(this.source,this.at.offset,message); }
  private expect(value: string) {
    if (!this.take(value)) this.fail('Expected ' + value);
  }
  private name() {
    if (!/^[A-Za-z]/.test(this.at.value)) this.fail('Expected an identifier');
    return this.tokens[this.index++].value;
  }
  private number(): bigint {
    if (!/^-?\d+$/.test(this.at.value)) this.fail('Expected an integer');
    return BigInt(this.tokens[this.index++].value);
  }

  parse() {
    if (!this.at.value) this.fail('Empty ASN.1 source');
    while (this.at.value) {
      this.module = this.name();
      this.expect('DEFINITIONS');
      this.explicit = true;
      this.imports.clear();
      if (this.take('IMPLICIT')) { this.explicit = false; this.expect('TAGS'); }
      else if (this.take('EXPLICIT')) this.expect('TAGS');
      else if (this.at.value === 'AUTOMATIC') this.fail('AUTOMATIC TAGS is unsupported');
      this.expect('::=');
      this.expect('BEGIN');
      if (this.take('IMPORTS')) this.parseImports();
      while (!this.take('END')) {
        const token = this.at, name = this.name(), id = this.module + '.' + name;
        if (this.definitions.has(id) || this.imports.has(name)) fail(this.source,token.offset,'Duplicate type ' + id);
        if (this.definitions.size >= 4096) this.fail('Too many type declarations');
        this.expect('::=');
        const type = this.pattern(0);
        this.definitions.set(id, { id, token, source:this.source, type });
        this.take(';');
      }
    }
  }
  private parseImports() {
    while (!this.take(';')) {
      const symbols = [this.name()];
      while (this.take(',')) symbols.push(this.name());
      this.expect('FROM');
      const module = this.name();
      for (const name of symbols) {
        if (this.imports.has(name)) this.fail('Duplicate import ' + name);
        this.imports.set(name,module);
      }
      this.take(',');
    }
  }

  private pattern(depth: number): Pattern {
    if (depth > 64) this.fail('Definition nesting exceeds 64');
    if (this.take('[')) {
      const cls = Object.hasOwn(classes,this.at.value) ? classes[this.name()] : 'context';
      const number = Number(this.number());
      if (number < 0 || !Number.isSafeInteger(number)) this.fail('Invalid tag number');
      this.expect(']');
      const explicit = this.take('EXPLICIT') || (!this.take('IMPLICIT') && this.explicit);
      const of = this.pattern(depth + 1);
      if (!explicit && (of.kind === 'choice' || of.kind === 'any')) this.fail('Cannot implicitly tag CHOICE or ANY');
      return { kind:'tag', cls, number, explicit, of };
    }
    const token = this.at;
    let type = this.name();
    if (type === 'SEQUENCE' || type === 'SET' || type === 'CHOICE') {
      if (type !== 'CHOICE' && this.take('OF'))
        return { kind:type === 'SEQUENCE' ? 'seqOf' : 'setOf', of:this.pattern(depth + 1) };
      this.expect('{');
      const fields: Field[] = [];
      const seen = new Set<string>();
      if (!this.take('}')) {
        do {
          if (fields.length >= 256) this.fail('More than 256 fields');
          const name = this.name();
          if (seen.has(name)) this.fail('Duplicate field ' + name);
          seen.add(name);
          const field: Field = { name, type:this.pattern(depth+1), optional:false };
          if (type !== 'CHOICE') {
            field.optional = this.take('OPTIONAL');
            if (!field.optional && this.take('DEFAULT')) {
              field.optional = true;
              field.fallback = this.take('TRUE') ? true : this.take('FALSE') ? false : this.number();
            }
          }
          fields.push(field);
        } while (this.take(','));
        this.expect('}');
      }
      if (!fields.length && type === 'CHOICE') this.fail('Empty CHOICE');
      return { kind:type === 'SEQUENCE' ? 'seq' : type === 'SET' ? 'set' : 'choice', fields };
    }
    if (type === 'ANY') return {kind:'any'};
    if (type === 'BIT' || type === 'OCTET') { this.expect('STRING'); type += ' STRING'; }
    if (type === 'OBJECT') { this.expect('IDENTIFIER'); type += ' IDENTIFIER'; }
    const tag = names.get(type);
    if (tag !== undefined) {
      if ([8,9,11,14,29].includes(tag)) fail(this.source,token.offset,'Unsupported type ' + type);
      const result: Pattern = {kind:'base',tag};
      if (this.take('(')) {
        const size = this.take('SIZE');
        if (size ? tag !== 4 : tag !== 2 && tag !== 10)
          this.fail('Only integer ranges and OCTET STRING SIZE are supported');
        if (size) this.expect('(');
        const min = this.number(), max = this.take('..') ? this.number() : min;
        if (min > max || (size && min < 0n)) this.fail('Invalid constraint bounds');
        if (size) this.expect(')');
        this.expect(')');
        result.constraint = { size,min,max };
      }
      return result;
    }
    const id = this.take('.') ? type + '.' + this.name() : (this.imports.get(type) ?? this.module) + '.' + type;
    return { kind:'ref', id, token, source:this.source };
  }
}

function link(pattern: Pattern, definitions: Map<string,Definition>) {
  if (pattern.kind === 'ref') {
    const def = definitions.get(pattern.id);
    if (!def) fail(pattern.source,pattern.token.offset,'Unresolved reference ' + pattern.id);
    pattern.target = def.type;
  } else if ('of' in pattern) link(pattern.of,definitions);
  else if ('fields' in pattern) for (const f of pattern.fields) link(f.type,definitions);
}

function verify(p: Pattern, def: Definition, active: Set<Pattern>, done: Set<Pattern>) {
  if (done.has(p)) return;
  const invalid = (reason: string): never => fail(def.source,def.token.offset,reason + ' in ' + def.id);
  if (active.has(p)) invalid('Recursive types are unsupported');
  if (active.size >= 128) invalid('Too many type references');
  active.add(p);
  if (p.kind === 'ref') verify(p.target!,def,active,done);
  else if ('of' in p) {
    verify(p.of,def,active,done);
    if (p.kind === 'tag' && !p.explicit) {
      let of = p.of;
      while (of.kind === 'ref') of = of.target!;
      if (of.kind === 'any' || of.kind === 'choice') invalid('Ambiguous implicit tag');
    }
  } else if ('fields' in p) {
    for (const field of p.fields) {
      verify(field.type,def,active,done);
      if (field.fallback !== undefined) {
        let t = field.type;
        while (t.kind === 'ref' || t.kind === 'tag') t = t.kind === 'ref' ? t.target! : t.of;
        if (t.kind !== 'base' || (typeof field.fallback === 'boolean' ? t.tag !== 1 : ![2,10].includes(t.tag)))
          invalid('DEFAULT type mismatch');
      }
    }
  }
  active.delete(p);
  done.add(p);
}

export function parseDefinitions(sources: readonly Source[]) {
  const definitions = new Map<string,Definition>();
  let total = 0;
  for (const source of sources) {
    total += source.text.length;
    if (total > 1_048_576) fail(source,0,'Definition sources exceed 1 Mi characters');
    new Parser(source,definitions).parse();
  }
  for (const d of definitions.values()) link(d.type,definitions);
  const done = new Set<Pattern>();
  for (const def of definitions.values()) verify(def.type,def,new Set(),done);
  return definitions;
}
