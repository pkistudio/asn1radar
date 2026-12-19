import { assessPki } from '../semantic/checks.js';
import { pkiRoots, pkiSource } from '../semantic/profile.js';
import { readElement } from '../tlv/reader.js';
import { CLASS_NAMES, configError, DEFAULT_LIMITS } from '../types.js';
import type { CompiledSchema, Evidence, Source, TypeCandidate } from '../types.js';
import { resolveChecked } from './internal.js';
import type { CheckedSchema, MatchContext, MatchResult } from './internal.js';
import { exceeded, Match, Matcher, startTags } from './matcher.js';
import { parseDefinitions } from './parser.js';
import type { Definition, Pattern } from './parser.js';

export interface SchemaOptions {
  sources?: readonly Source[];
  profile?: 'pki';
  /** For comparison tests, disable the leading-octet index. */
  useIndex?: boolean;
}

function candidate(def: Definition, flags: number, ctx: MatchContext, builtin: boolean): TypeCandidate | undefined {
  const pki = builtin ? assessPki(def.id,ctx.node,ctx.bytes) : undefined;
  if (builtin && !pki) return;
  const evidence: Evidence[] = [
    { result:'pass', code:'STRUCTURE_OK', path:'$', detail:'All required fields in order, no trailing elements' },
  ];
  const open = pki ? pki.unknown : !!(flags & Match.Open);
  const valid = !open && !pki?.failed;
  if (valid) evidence.push({ result:'pass', code:'CONSTRAINTS_OK', path:'$', detail:'Supported type and encoding constraints' });
  if (open && !pki) evidence.push({ result:'unknown', code:'OPEN_TYPE', path:'$', detail:'Open type is unresolved' });
  if (pki) evidence.push(...pki.evidence);
  if (flags & Match.Unsorted) evidence.push({result:'pass',code:'BER_SET_ORDER',path:'$',detail:'Unsorted SET permitted in BER'});
  if (flags & Match.DefaultPresent) evidence.push({result:'pass',code:'BER_DEFAULT',path:'$',detail:'Explicit default permitted in BER'});
  const points = 45 + (valid ? 25 : 0) + (pki?.identified ? 15 : 0) + (pki?.related ? 15 : 0);
  return { name:def.id, match:valid ? 'validated' : 'compatible', score:points/100,
    confidence:pki?.failed ? 'low' : points >= 85 && valid ? 'high' : points >= 60 ? 'medium':'low',
    evidence, ambiguities:[] };
}
function compare(a: TypeCandidate, b: TypeCandidate) {
  return b.score - a.score || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}

export function compileSchema(options: SchemaOptions = {}): CompiledSchema {
  if (options.profile !== undefined && options.profile !== 'pki') configError('Unknown profile');
  const sources = [...(options.profile ? [pkiSource] : []), ...options.sources ?? []];
  const definitions = parseDefinitions(sources);
  if (!definitions.size) configError('Supply profile pki or an ASN.1 type definition');
  const available = [...definitions.values()].filter(d => d.source !== pkiSource || pkiRoots.has(d.id));
  const index: Definition[][] = Array.from({length:256},()=>[]);
  const cache = new Map<Pattern,Set<number>>();
  for (const def of available) {
    for (const b of startTags(def.type,cache)) index[b].push(def);
  }
  const highTags = new Set<string>();
  const visited = new Set<Pattern>();
  let wildcard = false;
  function rootIdentifiers(p: Pattern) {
    if (visited.has(p)) return;
    visited.add(p);
    if (p.kind==='any') wildcard=true;
    else if (p.kind==='ref') rootIdentifiers(p.target!);
    else if (p.kind==='choice') p.fields.forEach(f=>rootIdentifiers(f.type));
    else if (p.kind==='tag' && p.number>=31) {
      for (const b of startTags(p,cache)) highTags.add(b+':'+p.number);
    }
  }
  for (const def of available) rootIdentifiers(def.type);
  const modules = Object.freeze([...new Set(available.map(d=>d.id.split('.')[0]))]);

  function resolve(ctx: MatchContext): MatchResult {
    const types = options.useIndex === false ? available : index[ctx.bytes[0]];
    const matcher = new Matcher(ctx);
    const candidates: TypeCandidate[] = [];
    const nonDer = new Set<string>();
    let limit: string | undefined;
    for (let i = 0; i < types.length; i++) {
      if (i === ctx.limits.maxTypes) { limit = 'LIMIT_TYPES'; break; }
      const def = types[i];
      try {
        const flags = matcher.match(def.type,ctx.node);
        if (!flags) continue;
        const c = candidate(def,flags,ctx,def.source === pkiSource);
        if (!c) continue;
        candidates.push(c);
        if (flags & Match.Unsorted) nonDer.add('DER_SET_ORDER');
        if (flags & Match.DefaultPresent) nonDer.add('DER_DEFAULT_PRESENT');
        if (flags & Match.Primitive) nonDer.add('DER_IMPLICIT_ENCODING');
      } catch (e) {
        if (e !== exceeded) throw e;
        limit = 'LIMIT_WORK';
        break;
      }
    }
    candidates.sort(compare);
    for (const c of candidates) {
      if (limit) c.ambiguities.push(limit);
      if (candidates.some(o=>o !== c && Math.abs(o.score-c.score)<0.099999))
        c.ambiguities.push('INDISTINGUISHABLE_SHAPE');
      if (c.ambiguities.length && c.confidence === 'high') c.confidence = 'medium';
    }
    return { candidates, limit, nonDer:[...nonDer] };
  }

  const schema: CheckedSchema = {
    modules,
    acceptsStart(b) { return !!index[b]?.length; },
    acceptsIdentifier(tag) {
      const b=CLASS_NAMES.indexOf(tag.tagClass)*64+(tag.constructed?32:0)+Math.min(31,tag.tagNumber);
      return !!index[b]?.length && (tag.tagNumber<31 || wildcard || highTags.has(b+':'+tag.tagNumber));
    },
    [resolveChecked]: resolve,
    resolve(bytes) {
      const result = readElement(bytes,{mode:'der'});
      if (result.status !== 'complete' || result.end !== bytes.length) return [];
      return resolve({ node:result.node, bytes, mode:'der', limits:DEFAULT_LIMITS,
        budget:{ remaining:DEFAULT_LIMITS.maxWorkPerKiB } }).candidates;
    },
  };
  return Object.freeze(schema);
}
