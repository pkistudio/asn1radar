import { compileSchema, discoverStream, infer } from '../src/index.js';
import type { Diagnostic, Finding, Input, Relation, ScanEvent, ScanOptions, Summary } from '../src/index.js';
import type { Job, Reply } from './protocol.js';

const port = self as unknown as { postMessage(reply: Reply): void; onmessage: (e: MessageEvent<Job>) => void };
const MAX_FINDINGS = 10_000;
const MAX_DETAILS = 60_000;
const MAX_SAMPLES = 65_536;

async function run({action,blob,options}: Job) {
  const t0 = performance.now();
  const {mode,roots,partials,sources,profile,maxElementBytes} = options;
  const settings: ScanOptions = { mode, roots, partials, limits:{maxElementBytes} };
  if (sources.length || profile) {
    settings.schema = compileSchema({ sources,profile:profile ? 'pki':undefined });
  }
  let last = t0;
  async function* chunks(): AsyncGenerator<Input> {
    const size = 65536;
    for (let start = 0; start < blob.size; start += size) {
      const bytes = new Uint8Array(await blob.slice(start,start+size).arrayBuffer());
      yield {kind:'bytes',bytes};
      if (performance.now() - last > 90) {
        port.postMessage({kind:'progress', processed:start+bytes.length});
        last = performance.now();
      }
    }
  }
  if (action === 'infer') {
    const proposal = await infer({
      chunks:chunks(),
      async read(start,end) { return new Uint8Array(await blob.slice(Number(start),Number(end)).arrayBuffer()); },
    },settings);
    port.postMessage({kind:'proposal',proposal});
    return;
  }
  const findings: Finding[] = [], relations: Relation[] = [];
  const diagnostics = new Map<string,Diagnostic>();
  const kept = new Set<string>();
  let summary: Summary | undefined;
  let omitted = 0, details = 0;
  function receive(event: ScanEvent) {
    switch (event.kind) {
      case 'hit': {
        const cost = event.finding.candidates.reduce((a,c)=>a+c.evidence.length+1,0);
        if (findings.length >= MAX_FINDINGS || details + cost > MAX_DETAILS) { omitted++; return; }
        details += cost;
        findings.push(event.finding);
        kept.add(event.finding.id);
        break;
      }
      case 'relation':
        if (kept.has(event.parentId) && kept.has(event.childId) && relations.length < MAX_FINDINGS*2) relations.push(event);
        break;
      case 'diagnostic': {
        const old = diagnostics.get(event.code);
        if (old) {
          old.count += event.count;
          if (event.at.start < old.at.start) old.at.start = event.at.start;
          if (event.at.end > old.at.end) old.at.end = event.at.end;
        }
        else diagnostics.set(event.code,event);
        break;
      }
      case 'summary': summary = event; break;
    }
  }
  const samples = new Uint8Array(Math.min(MAX_SAMPLES,blob.size));
  let offset = 0, sample = 0;
  async function* sampled(): AsyncGenerator<Input> {
    for await (const chunk of chunks()) {
      if (chunk.kind !== 'bytes') continue;
      const {bytes} = chunk;
      const end = offset + bytes.length;
      while (sample<samples.length) {
        const pos = Math.floor(sample * blob.size / samples.length);
        if (pos >= end) break;
        samples[sample++] = bytes[pos - offset];
      }
      offset = end;
      yield chunk;
    }
  }
  for await (const event of discoverStream(sampled(),{...settings,level:options.level})) receive(event);
  if (!summary) throw new Error('Missing scan summary');
  findings.sort((a,b)=>Number(a.start-b.start) || Number(b.end-a.end));
  port.postMessage({kind:'report',report:{findings,relations,summary,diagnostics:[...diagnostics.values()],
    samples,omitted,elapsed:performance.now()-t0}});
}

port.onmessage = e=>void run(e.data).catch((error: unknown)=>{
  port.postMessage({kind:'error',message:error instanceof Error ? error.message : 'Worker failed'});
});
