import { configError, RadarError, settings } from '../types.js';
import type { CompiledSchema, Diagnostic, Finding, Hit, Input, Range, Relation, ScanEvent,
  Scanner, ScanOptions, Summary, TypeCandidate } from '../types.js';
import { Reader, readElement } from '../tlv/reader.js';
import type { TlvNode } from '../tlv/reader.js';
import { resolveChecked } from '../schema/internal.js';
import type { CheckedSchema } from '../schema/internal.js';
import { Window, Pending } from './window.js';

function getOptions(input: ScanOptions) {
  const roots = input.roots ?? 'containers';
  if (!['sequence', 'containers', 'schema', 'all'].includes(roots)) configError('Unknown root filter');
  if (roots === 'schema' && !input.schema) configError('roots=schema requires a schema');
  if (input.resolver && input.schema) configError('Choose a schema or a resolver');
  if (input.resolver !== undefined && typeof input.resolver !== 'function') configError('Invalid resolver');
  if (input.schema !== undefined && (typeof input.schema?.acceptsStart !== 'function' ||
      typeof input.schema?.resolve !== 'function')) configError('Invalid compiled schema');
  for (const key of ['includeBytes', 'partials'] as const) {
    if (input[key] !== undefined && typeof input[key] !== 'boolean') configError('Invalid ' + key);
  }
  return { ...input, ...settings(input), roots };
}
function accepts(roots: string, b: number, schema?: CompiledSchema): boolean {
  if (roots === 'containers') return b === 48 || b === 49;
  if (roots === 'sequence') return b === 48;
  if (roots === 'schema') return schema!.acceptsStart(b);
  return b !== 0;
}
function key(at: Range, status: Finding['status'] = 'complete') {
  return [at.segment, at.start, at.end, status].join(':');
}
function rank(a: TypeCandidate, b: TypeCandidate) {
  return b.score - a.score || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}
interface Link { parentId: string; start: number; end: number; path: string }

class StreamScanner implements Scanner {
  private readonly config;
  private readonly ring: Window;
  private readonly pending = new Pending();
  private readonly budget = { remaining: 0 };
  private readonly diagnostics = new Map<string, Diagnostic>();
  private readonly seen = new Map<number, number>();
  private readonly links: Link[] = [];
  private readonly summary: Summary = {
    kind: 'summary', bytesRead: 0n, hits: 0n, partials: 0n, unfinished: 0n,
    dropped: 0n, filteredHeaders: 0n, coverage: 'normal',
    metrics: { peakPending: 0, peakBufferBytes: 0, examined: 0n, resolutions: 0n, work: 0n },
  };
  private segment = 0;
  private base = 0n;
  private pos = 0;
  private blockUsed = 0;
  private busy = false;
  private closed = false;

  constructor(input: ScanOptions) {
    this.config = getOptions(input);
    this.ring = new Window(this.config.limits.maxElementBytes);
    this.budget.remaining = this.config.limits.maxWorkPerKiB;
  }

  private at(start: number, end = this.pos): Range {
    return { segment: this.segment, start: this.base + BigInt(start), end: this.base + BigInt(end) };
  }
  private limit(code: string) {
    this.summary.dropped++;
    this.summary.coverage = 'limited';
    const item = this.diagnostics.get(code);
    if (item) {
      item.count++;
      item.at.end = this.base + BigInt(this.pos);
    } else {
      this.diagnostics.set(code, { kind: 'diagnostic', code, at: this.at(this.pos - 1), count: 1n });
    }
  }
  private *flush() {
    yield* this.diagnostics.values();
    this.diagnostics.clear();
  }

  private rememberLinks(start: number, parentId: string, root: TlvNode) {
    // Only TLV descendants can be related. Byte containment alone is insufficient.
    const stack: [TlvNode, string][] = [[root, '$']];
    while (stack.length) {
      const [node, path] = stack.pop()!;
      for (let i = 0; i < node.children.length; i++) {
        const child = node.children[i], s = start + child.start, e = start + child.end;
        const childPath = path + '[' + i + ']';
        // At a shared end the child may still be pending. A wrapper excluded
        // by the root filter (e.g. CMS [0] EXPLICIT) cannot become a hit,
        // so continue through it to the first reportable descendants.
        const {roots,schema} = this.config;
        const pending = e === this.pos && accepts(roots, this.ring.at(s), schema) &&
          (roots !== 'schema' || schema?.acceptsIdentifier?.(child) !== false);
        if (pending || this.seen.get(s) === e) {
          this.links.push({ parentId, start: s, end: e, path: childPath });
        } else if (child.children.length) stack.push([child, childPath]);
      }
    }
  }
  private *relations(): Generator<Relation> {
    for (const link of this.links) {
      if (this.seen.get(link.start) === link.end) {
        yield { kind: 'relation', parentId: link.parentId, childId: key(this.at(link.start, link.end)), path: link.path };
      }
    }
    this.links.length = 0;
  }
  private hit(r: Reader): Hit | undefined {
    const { schema, resolver, limits, mode, includeBytes } = this.config;
    const at = this.at(r.start), id = key(at);
    const bytes = this.ring.range(r.start, this.pos);
    const checked = schema as CheckedSchema | undefined;
    const needsTree = !!checked?.[resolveChecked] || (r.children > 0 && (this.seen.size > 0 || this.pending.first?.due === this.pos));
    let node: TlvNode | undefined;
    let candidates: TypeCandidate[] = [];
    const reasons = ['TLV_BOUNDARIES_OK'];
    let limited: string | undefined;
    if (needsTree) {
      this.budget.remaining -= r.nodes;
      if (this.budget.remaining < 0) limited = 'LIMIT_WORK';
      else {
        const result = readElement(bytes, { mode, limits });
        if (result.status !== 'complete') throw new RadarError('INVALID_STATE', 'Inconsistent validated TLV');
        node = result.node;
      }
    }
    if (!limited && (schema || resolver)) {
      this.summary.metrics.resolutions++;
      if (checked?.[resolveChecked] && node) {
        const result = checked[resolveChecked]({ bytes, node, mode, limits, budget: this.budget });
        candidates = result.candidates;
        limited = result.limit;
        for (const reason of result.nonDer ?? []) r.differences.add(reason);
      } else {
        const copy = bytes.slice();
        candidates = schema ? schema.resolve(copy, { ...at }) : resolver!(copy, { ...at });
      }
      if (candidates.length > limits.maxTypes) {
        limited = 'LIMIT_TYPES';
        candidates = candidates.slice(0, limits.maxTypes);
      }
    }
    if (limited) {
      this.limit(limited);
      reasons.push(limited);
      candidates = candidates.map(c => ({ ...c, confidence: c.confidence === 'high' ? 'medium' : c.confidence,
        ambiguities: [...new Set([...c.ambiguities, limited])] }));
    }
    candidates = [...candidates].sort(rank);
    const validated = !limited && candidates.length > 0 && candidates.every(c => c.match === 'validated');
    const finding: Finding = { ...at, id, root: r.root!, mode, status: 'complete',
      der: r.differences.size ? 'nonDer' : validated ? 'validated' : 'structural',
      candidates, reasons: [...reasons, ...r.differences] };
    this.summary.hits++;
    if (node) this.rememberLinks(r.start, id, node);
    this.seen.set(r.start, this.pos);
    return { kind: 'hit', finding, ...(includeBytes ? { bytes: bytes.slice() } : {}) };
  }

  private advance(r: Reader): Hit | undefined {
    const previous = r.root;
    const result = r.advance(this.ring, this.pos, this.budget);
    if (!previous && r.root && this.config.roots === 'schema' &&
        this.config.schema?.acceptsIdentifier?.(r.root) === false) return;
    if (result === 'needMore') this.pending.add(r);
    else if (result === 'complete') return this.hit(r);
    else if (result.startsWith('LIMIT_')) {
      if (result === 'LIMIT_TAG' || result === 'LIMIT_LENGTH' || (result === 'LIMIT_SIZE' && !r.root)) {
        this.summary.filteredHeaders++;
      } else this.limit(result);
    }
  }

  private boundary() {
    const { maxElementBytes, maxWorkPerKiB } = this.config.limits;
    this.summary.metrics.work += BigInt(maxWorkPerKiB - Math.max(0, this.budget.remaining));
    this.budget.remaining = maxWorkPerKiB;
    this.blockUsed = 0;
    if (this.pos > maxElementBytes) {
      // Map insertion order is completion order; older ends expire first.
      for (const [s, e] of this.seen) {
        if (e > this.pos - maxElementBytes) break;
        this.seen.delete(s);
      }
    }
    // Rebase by whole ring rotations. Only relative positions ever use numbers.
    if (this.pos >= 2 ** 32) {
      const n = (Math.floor(this.pos / maxElementBytes) - 1) * maxElementBytes;
      this.base += BigInt(n);
      this.pos -= n;
      for (const r of this.pending.items) r.start -= n;
      const old = Array.from(this.seen);
      this.seen.clear();
      for (const [s, e] of old) this.seen.set(s - n, e - n);
    }
  }

  private *consume(bytes: Uint8Array): Generator<ScanEvent> {
    const { limits, mode, roots, schema } = this.config;
    const { pending, ring, summary, budget } = this;
    for (let i = 0; i < bytes.length; i++) {
      const byte = bytes[i];
      ring.write(this.pos++, byte);
      this.blockUsed++;
      while (pending.size && pending.first.due === this.pos) {
        const r = pending.remove();
        const hit = this.advance(r);
        if (hit) yield hit;
      }
      if (accepts(roots, byte, schema)) {
        summary.metrics.examined++;
        if (budget.remaining <= 0) this.limit('LIMIT_WORK');
        else {
          if (pending.size >= limits.maxPending) {
            budget.remaining -= pending.size;
            if (budget.remaining > 0) {
              pending.remove(pending.evictionIndex());
              this.limit('LIMIT_PENDING');
            }
          }
          if (budget.remaining <= 0) this.limit('LIMIT_WORK');
          else {
            this.advance(new Reader(this.pos - 1, mode, limits));
            summary.metrics.peakPending = Math.max(summary.metrics.peakPending, pending.size);
          }
        }
      }
      if (this.links.length) yield* this.relations();
      if (!pending.size && this.seen.size) this.seen.clear();
      if (this.blockUsed === 1024) {
        this.boundary();
        if (this.diagnostics.size) yield* this.flush();
      }
    }
    summary.bytesRead += BigInt(bytes.length);
    summary.metrics.peakBufferBytes = Math.max(summary.metrics.peakBufferBytes, Math.min(this.pos, ring.size));
  }

  private *cut(reason: 'GAP_KNOWN' | 'GAP_UNKNOWN' | 'TRUNCATED_EOF', missing?: bigint): Generator<ScanEvent> {
    if (missing === 0n) return;
    const { summary, config, pending } = this;
    summary.unfinished += BigInt(pending.size);
    if (config.partials) {
      for (const r of pending.items.sort((a, b) => a.start - b.start)) {
        if (!r.isPartial(this.ring,this.pos)) continue;
        const at = this.at(r.start);
        const finding: Finding = { ...at, id: key(at, 'partial'), mode: config.mode, status: 'partial',
          root: r.root!, der: 'unknown', candidates: [], reasons: [reason, 'COMPLETE_CHILD'] };
        if (r.expectedEnd !== undefined) finding.expectedEnd = at.start + BigInt(r.expectedEnd);
        summary.partials++;
        yield { kind: 'hit', finding, ...(config.includeBytes ? { bytes: this.ring.range(r.start, this.pos).slice() } : {}) };
      }
    }
    pending.items.length = 0;
    this.seen.clear();
    yield* this.flush();
    if (reason === 'TRUNCATED_EOF') {
      this.boundary();
      yield summary;
    } else {
      if (missing === undefined) {
        this.segment++;
        this.base = 0n;
      } else this.base += BigInt(this.pos) + missing;
      this.pos = 0;
    }
  }

  private *iterate(action: Generator<ScanEvent>, final: boolean): Generator<ScanEvent | undefined> {
    let consumed = false;
    try {
      yield undefined;
      yield* action;
      consumed = true;
    } finally {
      this.busy = false;
      if (final || !consumed) this.dispose();
    }
  }
  private guard(action: Generator<ScanEvent>, final = false): IterableIterator<ScanEvent> {
    if (this.closed || this.busy) throw new RadarError('INVALID_STATE', 'Scanner closed or iterator still active');
    this.busy = true;
    const result = this.iterate(action, final);
    result.next(); // Enter finally even if the consumer immediately calls return().
    return result as IterableIterator<ScanEvent>;
  }
  push(bytes: Uint8Array) {
    if (!(bytes instanceof Uint8Array)) configError('push expects Uint8Array');
    return this.guard(this.consume(bytes));
  }
  gap(missing?: bigint) {
    if (missing !== undefined && (typeof missing !== 'bigint' || missing < 0n)) configError('gap expects a nonnegative bigint');
    return this.guard(this.cut(missing === undefined ? 'GAP_UNKNOWN' : 'GAP_KNOWN', missing));
  }
  finish() { return this.guard(this.cut('TRUNCATED_EOF'), true); }
  dispose() {
    this.closed = true;
    this.pending.items.length = 0;
    this.seen.clear();
    this.links.length = 0;
    this.diagnostics.clear();
    this.ring.clear();
  }
}

export function createScanner(options: ScanOptions = {}): Scanner {
  return new StreamScanner(options);
}
export function* scan(bytes: Uint8Array, options: ScanOptions = {}): Generator<ScanEvent> {
  const scanner = new StreamScanner(options);
  try {
    yield* scanner.push(bytes);
    yield* scanner.finish();
  } finally {
    scanner.dispose();
  }
}
export async function* scanStream(input: AsyncIterable<Input>, options: ScanOptions = {}): AsyncGenerator<ScanEvent> {
  const scanner = new StreamScanner(options);
  try {
    for await (const chunk of input) {
      if (chunk.kind === 'bytes') yield* scanner.push(chunk.bytes);
      else if (chunk.kind === 'gap') yield* scanner.gap(chunk.missingBytes);
      else configError('Unknown stream input');
    }
    yield* scanner.finish();
  } finally {
    scanner.dispose();
  }
}
