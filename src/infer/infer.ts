import type { Input, ScanOptions, Summary } from '../types.js';
import { settings } from '../types.js';
import { scanStream } from '../scan/scanner.js';
import { compileSchema } from '../schema/compile.js';
import { readElement } from '../tlv/reader.js';
import type { TlvNode } from '../tlv/reader.js';
import { shapeOf, variation, hypothesize } from './shapes.js';
import type { Shape, Variation } from './shapes.js';

export interface InferenceSource {
  chunks: AsyncIterable<Input>;
  /** Omit on a live stream. No byte-level validation is then claimed. */
  read?: (start: bigint, end: bigint, segment: number) => Promise<Uint8Array>;
}
export interface InferenceOptions extends ScanOptions {
  negatives?: readonly Uint8Array[];
}
interface Sample {
  input: number;
  segment: number;
  start: bigint;
  end: bigint;
  shape: Shape;
  fingerprint: string;
}
interface Group {
  shape: Shape;
  samples: Sample[];
  count: number;
}
export interface Proposal {
  id: string;
  kind: Variation['kind'];
  observations: number;
  distinct: number;
  inputCount: number;
  minLength: number;
  maxLength: number;
  training: number;
  holdout: number;
  tested: number;
  matched: number;
  negativeTests: number;
  falseMatches: number;
  counterexamples: string[];
  alternatives: string[];
  limitations: string[];
}
export interface InferenceResult {
  asn1: string;
  proposals: Proposal[];
  observations: number;
  groups: number;
  duplicates: number;
  evicted: number;
  unsupported: number;
  insufficient: number;
  coverage: Summary['coverage'];
}
const LIMITS = {groups:1024, samples:64, pending:4096, comparisons:1024};

/** Non-cryptographic, run-local duplicate filter. Never included in reports. */
function fingerprint(bytes: Uint8Array) {
  let a=0x811c9dc5, b=0x7f4a7c15;
  for (const x of bytes) {
    a = Math.imul(a ^ x,16777619);
    b = Math.imul(b + x,0x5bd1e995) ^ (b >>> 15);
  }
  return [bytes.length,a,b].join('.');
}
function memory(input: Uint8Array): InferenceSource {
  return {
    chunks:(async function*(){ yield {kind:'bytes',bytes:input} as const; })(),
    read:async (start,end) => input.subarray(Number(start),Number(end)),
  };
}
function sourceText(declarations: string[]) {
  return 'RadarInferred DEFINITIONS EXPLICIT TAGS ::= BEGIN\n' + declarations.join('\n\n') + '\nEND\n';
}
function ref(s: Sample) {
  return [s.input,s.segment,s.start,s.end].join(':');
}
function separate(samples: Sample[]) {
  const training: Sample[] = [], holdout: Sample[] = [];
  const inputs = [...new Set(samples.map(s=>s.input))];
  if (inputs.length > 1) {
    const held = new Set(inputs.slice(-Math.max(1,Math.floor(inputs.length/5))));
    for (const s of samples) (held.has(s.input) ? holdout : training).push(s);
  } else {
    const shapes = new Set(samples.map(s=>s.shape));
    for (const shape of shapes) {
      const data = samples.filter(s=>s.shape===shape);
      const n = data.length > 1 ? Math.max(1,Math.floor(data.length/5)) : 0;
      training.push(...data.slice(0,data.length-n));
      holdout.push(...data.slice(data.length-n));
    }
  }
  return {training,holdout,inputs};
}

function groupPairs(groups: Group[]) {
  const remaining = new Set(groups);
  const pairs: Group[][] = [];
  for (const a of groups) {
    if (!remaining.delete(a)) continue;
    let best: Group | undefined, score = 0;
    for (const b of remaining) {
      if (Math.min(a.samples.length,b.samples.length) < 2) continue;
      const edit = variation(a.shape,b.shape);
      if (!edit) continue;
      const priority = edit.kind === 'repeated' ? 3 : edit.kind === 'optional' ? 2 : 1;
      const s = 100*priority + b.samples.length;
      if (s>score) { score = s; best = b; }
    }
    if (best) remaining.delete(best);
    pairs.push(best ? [a,best]:[a]);
  }
  return pairs;
}

/** Infer descriptions only. Input bytes are not retained by the group index. */
export async function infer(
  input: Uint8Array | InferenceSource | readonly (Uint8Array | InferenceSource)[],
  options: InferenceOptions = {},
): Promise<InferenceResult> {
  const sources: InferenceSource[] = (Array.isArray(input) ? input : [input]).map(s=>s instanceof Uint8Array ? memory(s) : s);
  const {limits,mode} = settings(options);
  const result: InferenceResult = { asn1:'', proposals:[], observations:0, groups:0,
    duplicates:0, evicted:0, unsupported:0, insufficient:0, coverage:'normal' };
  const groups = new Map<string,Group>();
  const remember = (s: Sample) => {
    let group = groups.get(s.shape.key);
    if (!group) {
      if (groups.size >= LIMITS.groups) { result.evicted++; return; }
      group = {shape:s.shape,samples:[],count:0};
      groups.set(s.shape.key,group);
    }
    result.observations++;
    group.count++;
    if (group.samples.some(t=>t.fingerprint===s.fingerprint)) { result.duplicates++; return; }
    if (group.samples.length >= LIMITS.samples) { result.evicted++; return; }
    s.shape = group.shape;
    group.samples.push(s);
  };
  for (const [i,source] of sources.entries()) {
    // A child can finish before its parent. Keep uncommitted structural summaries
    // for one maximum element span, never a copy of the original payload.
    const pending = new Map<string,Sample>();
    const sameEnd = new Set<string>();
    let segment = -1, end = -1n;
    function flush(before?: bigint) {
      for (const [key,s] of pending) {
        if (before !== undefined && s.end > before) break;
        remember(s);
        pending.delete(key);
      }
    }
    async function* chunks() {
      for await (const event of source.chunks) {
        if (event.kind === 'gap' && event.missingBytes !== 0n) flush();
        yield event;
      }
    }
    for await (const event of scanStream(chunks(),{...options,includeBytes:true,partials:false})) {
      if (event.kind === 'summary') {
        if (event.coverage === 'limited') result.coverage = 'limited';
        continue;
      }
      if (event.kind !== 'hit') continue;
      const {finding:f,bytes} = event;
      if (!bytes || f.status !== 'complete' || !f.root.constructed || f.reasons.some(r=>r.startsWith('LIMIT_'))) continue;
      if (segment !== f.segment) { flush(); segment = f.segment; sameEnd.clear(); }
      if (end !== f.end) {
        end = f.end;
        sameEnd.clear();
        flush(end-BigInt(limits.maxElementBytes));
      }
      const key = f.start + ':' + f.end;
      if (sameEnd.has(key)) continue;
      const parsed = readElement(bytes,{mode,limits});
      if (parsed.status !== 'complete') continue;
      const {node} = parsed;
      if (f.candidates.length) {
        const exclude = (tree: TlvNode) => {
          for (const c of tree.children) {
            if (!c.constructed) continue;
            const loc = (f.start+BigInt(c.start)) + ':' + (f.start+BigInt(c.end));
            pending.delete(loc);
            if (c.end === node.end) sameEnd.add(loc);
            exclude(c);
          }
        };
        exclude(node);
        continue;
      }
      if (node.children.length < 2 && !node.children.some(c=>c.constructed)) continue;
      const shape = shapeOf(node);
      if (!shape) { result.unsupported++; continue; }
      if (pending.size >= LIMITS.pending) { result.evicted++; continue; }
      pending.set(key,{input:i,segment:f.segment,start:f.start,end:f.end,shape,fingerprint:fingerprint(bytes)});
    }
    flush();
  }
  result.groups = groups.size;
  if (result.evicted) result.coverage = 'limited';
  const declarations: string[] = [];
  let comparisons = 0;
  for (const pair of groupPairs([...groups.values()])) {
    const samples = pair.flatMap(g=>g.samples);
    if (samples.length < 10) { result.insufficient += pair.length; continue; }
    const {training,holdout,inputs} = separate(samples);
    const hypothesis = hypothesize(training.map(s=>s.shape));
    if (!hypothesis) { result.unsupported++; continue; }
    const name = 'Unknown'+String(declarations.length+1).padStart(3,'0');
    const id = 'RadarInferred.'+name, declaration = '  '+name+' ::= '+hypothesis.body;
    const schema = compileSchema({sources:[{name:'proposed.asn1',text:sourceText([declaration])}]});
    const accepts = (b: Uint8Array) => schema.resolve(b,{segment:0,start:0n,end:BigInt(b.length)}).some(c=>c.name===id);
    const sizes = samples.map(s=>Number(s.end-s.start));
    const p: Proposal = {
      id, kind:hypothesis.kind, observations:pair.reduce((sum,g)=>sum+g.count,0),
      distinct:samples.length, inputCount:inputs.length,
      minLength:Math.min(...sizes), maxLength:Math.max(...sizes), training:training.length,holdout:holdout.length,
      tested:0,matched:0,negativeTests:0,falseMatches:0,counterexamples:[],limitations:[],
      alternatives:pair.length===2 ? ['SEPARATE_TYPES'] : [],
    };
    if (inputs.length===1) p.limitations.push('SINGLE_INPUT');
    if (training.length < 8) p.limitations.push('SMALL_TRAINING_SET');
    if (result.coverage !== 'normal') p.limitations.push('LIMITED_COVERAGE');
    async function reread(s: Sample) {
      const read = sources[s.input].read;
      if (!read) return;
      const bytes = await read(s.start,s.end,s.segment);
      if (fingerprint(bytes) !== s.fingerprint) {
        if (!p.limitations.includes('SOURCE_CHANGED')) p.limitations.push('SOURCE_CHANGED');
        return;
      }
      return bytes;
    }
    for (const s of holdout) {
      const bytes = await reread(s);
      if (!bytes) continue;
      p.tested++;
      if (accepts(bytes)) p.matched++;
      else p.counterexamples.push(ref(s));
    }
    if (p.tested !== p.holdout || !p.tested) p.limitations.push('NOT_FULLY_RETESTED');
    function negative(bytes: Uint8Array, location: string) {
      p.negativeTests++;
      if (accepts(bytes)) { p.falseMatches++; p.counterexamples.push(location); }
    }
    for (const [i,bytes] of (options.negatives ?? []).entries()) negative(bytes,'negative:'+i);
    for (const other of groups.values()) {
      if (pair.includes(other) || !variation(other.shape,pair[0].shape)) continue;
      if (++comparisons>LIMITS.comparisons) { p.limitations.push('COMPARISON_LIMIT'); break; }
      const bytes = await reread(other.samples[0]);
      if (bytes) negative(bytes,ref(other.samples[0]));
    }
    declarations.push(declaration);
    result.proposals.push(p);
  }
  if (declarations.length) {
    result.asn1 = sourceText(declarations);
    compileSchema({sources:[{name:'review.asn1', text:result.asn1}]});
  }
  return result;
}
