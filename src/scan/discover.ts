import { configError, DEFAULT_LIMITS } from '../types.js';
import type { Diagnostic, DiscoveryOptions, Input, Range, ScanEvent, Summary } from '../types.js';
import { readHeader } from '../tlv/header.js';
import { createScanner, scan } from './scanner.js';
import { TextFields } from './fields.js';
import type { Field } from './fields.js';

// These limits are independent of the raw scanner. A noisy text section must
// never stop the binary pass or cause an unbounded number of new scanners.
const MAX_FIELDS = 4096;
const MAX_TOTAL = 32 * 1024 * 1024;

function leadingHeader(field: Field, options: DiscoveryOptions) {
  const prefix = field.decode(12);
  const first = prefix[0], roots = options.roots ?? 'containers';
  if (!first || (roots === 'containers' && first !== 48 && first !== 49) ||
      (roots === 'sequence' && first !== 48) ||
      (roots === 'schema' && !options.schema!.acceptsStart(first))) return false;
  const h = readHeader(prefix, 0, options);
  return h.status === 'complete' &&
    (roots !== 'schema' || options.schema!.acceptsIdentifier?.(h) !== false) &&
    (h.length.kind === 'indefinite' || h.contentStart + h.length.value <= field.size || options.partials);
}

function combine(base: Summary, extra: Summary) {
  // bytesRead counts physical input only. Work, hits and losses cover both passes.
  base.hits += extra.hits;
  base.partials += extra.partials;
  base.unfinished += extra.unfinished;
  base.dropped += extra.dropped;
  base.filteredHeaders += extra.filteredHeaders;
  if (extra.coverage === 'limited') base.coverage = 'limited';
  const a = base.metrics, b = extra.metrics;
  a.peakBufferBytes = Math.max(a.peakBufferBytes, b.peakBufferBytes);
  a.peakPending = Math.max(a.peakPending, b.peakPending);
  a.examined += b.examined;
  a.resolutions += b.resolutions;
  a.work += b.work;
}

/**
 * The browser and CLI entry point. All levels preserve raw discovery.
 * Encoded fields are independent streams, never concatenated or recursively
 * decoded. Their IDs and relationships are namespaced by source position.
 */
export async function* discoverStream(
  input: AsyncIterable<Input> | Iterable<Input>, options: DiscoveryOptions = {},
): AsyncGenerator<ScanEvent> {
  const level = options.level ?? 'standard';
  if (!['fast','standard','deep'].includes(level)) configError('Unknown scan level');
  const raw = createScanner(options);
  const containers = !options.roots || options.roots === 'sequence' || options.roots === 'containers';
  const maxBytes = Math.min(16 * 1024 * 1024, options.limits?.maxElementBytes ?? DEFAULT_LIMITS.maxElementBytes);
  const text = level === 'fast' ? undefined : new TextFields(maxBytes, !containers ? 'any' : level === 'standard' ? 'leading' : 'inside');
  const stats: NonNullable<Summary['discovery']> = {
    level, fields:{hex:0,base64:0}, decodedBytes:0, hits:0n, partials:0n, skipped:0,
  };
  let extra: Summary | undefined;
  let segment = 0;
  const skipped = new Map<string, Diagnostic>();

  function* explore(fields: Iterable<Field>): Generator<ScanEvent> {
    for (const field of fields) {
      const {encoding, start:fieldStart, end:fieldEnd} = field;
      let code = '';
      if (field.oversized) code = 'LIMIT_TEXT_SIZE';
      else if (level === 'standard' && !leadingHeader(field, options)) continue;
      else if (stats.fields.hex + stats.fields.base64 >= MAX_FIELDS) code = 'LIMIT_TEXT_FIELDS';
      else if (stats.decodedBytes + field.size > MAX_TOTAL) code = 'LIMIT_TEXT_TOTAL';
      if (code) {
        stats.skipped++;
        // Bound diagnostic output even for a file full of tiny candidate fields.
        const item = skipped.get(code);
        if (item) { item.count++; item.at.end = fieldEnd; }
        else skipped.set(code,{kind:'diagnostic', code, at:{segment, start:fieldStart, end:fieldEnd}, count:1n});
        continue;
      }
      const bytes = field.decode();
      // Most small Base64-shaped words in prose have no container tag at all.
      if (level === 'deep' && containers && !bytes.includes(48) &&
          (options.roots === 'sequence' || !bytes.includes(49))) continue;
      stats.fields[encoding]++;
      stats.decodedBytes += bytes.length;
      const prefix = [encoding,segment,fieldStart,''].join(':');
      const project = (at: Range) => ({segment, ...field.project(at.start, at.end)});
      const resolver = options.resolver;
      const local = resolver ? {...options, resolver:(b: Uint8Array, at: Range)=>resolver(b,project(at))} : options;
      for (const event of scan(bytes, local)) {
        if (event.kind === 'hit') {
          const {start,end,expectedEnd,...rest} = event.finding;
          const decoded = {encoding,fieldStart,fieldEnd,start,end,...(expectedEnd === undefined ? {} : {expectedEnd})};
          event.finding = {...rest, id:prefix + rest.id, ...project(event.finding), decoded};
          yield event;
        } else if (event.kind === 'relation') {
          yield {...event, parentId:prefix + event.parentId, childId:prefix + event.childId};
        } else if (event.kind === 'diagnostic') {
          yield {...event, at:project(event.at)};
        } else if (!extra) extra = event;
        else combine(extra, event);
      }
    }
  }

  for await (const chunk of input) {
    if (chunk.kind === 'bytes') {
      yield* raw.push(chunk.bytes);
      if (text) yield* explore(text.push(chunk.bytes));
    } else if (chunk.kind === 'gap') {
      yield* raw.gap(chunk.missingBytes);
      if (chunk.missingBytes !== 0n) {
        if (text) yield* explore(text.finish(chunk.missingBytes));
        yield* skipped.values();
        skipped.clear();
        if (chunk.missingBytes === undefined) segment++;
      }
    } else configError('Unknown stream input');
  }
  if (text) yield* explore(text.finish());
  yield* skipped.values();
  for (const event of raw.finish()) {
    if (event.kind === 'summary') {
      if (extra) {
        stats.hits = extra.hits;
        stats.partials = extra.partials;
        combine(event, extra);
      }
      if (stats.skipped) {
        event.coverage = 'limited';
        event.dropped += BigInt(stats.skipped);
      }
      event.discovery = stats;
    }
    yield event;
  }
}
