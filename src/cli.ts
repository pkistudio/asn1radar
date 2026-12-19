#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { mkdir, open, readFile, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { compileSchema, configError, DEFAULT_LIMITS, discoverStream, infer, jsonReplacer, RadarError, settings } from './index.js';
import type { Confidence, InferenceSource, Input, Limits, Mode, Roots, ScanLevel, ScanOptions, Source } from './index.js';

const help = `ASN.1 Radar · local DER / BER discovery

Usage
  asn1radar scan <file|-> [options]
  asn1radar infer <file|-> [more files] --out proposed.asn1 --report report.json [options]

Use - for standard input. Source offsets are zero-based, end-exclusive.
  --level fast|standard|deep    Scan raw bytes only, also check leading HEX/Base64
                                headers (default), or search within decoded fields
                                (scan only). Extraction returns decoded TLV bytes.
  --mode der|ber                DER by default
  --roots containers|sequence|schema|all
                                SEQUENCE and SET by default
  --schema path.asn1            Read local definitions (repeatable)
  --profile pki                 Enable built-in PKI identification
  --partials                    Include incomplete structures with complete children
  --min-confidence low|medium|high
                                Emit only hits with a qualifying candidate
  --extract-dir directory       Extract complete hits without overwriting
  --format ndjson               Event stream including a final summary
  --max-element-bytes N         Default 1048576
  --max-depth N                 Default 32
  --max-nodes N                 Default 8192
  --max-pending N               Default 4096
  --max-tag-octets N            Default 6
  --max-length-octets N         Default 4
  --max-work-per-kib N          Default 65536
  --max-types N                 Default 256
  -h, --help                    Show this help

Inference is opt-in. At least 10 distinct samples are needed. Generated schemas
are for review and are never enabled automatically. Live input cannot be reread.
Exit 0 complete, 1 I/O or internal error, 2 configuration error, 3 limited coverage.
Identification does not verify signatures, certificates or trust.
`;
const numeric: Record<string,keyof Limits> = {
  'max-element-bytes':'maxElementBytes','max-depth':'maxDepth','max-nodes':'maxNodes',
  'max-pending':'maxPending','max-tag-octets':'maxTagOctets','max-length-octets':'maxLengthOctets',
  'max-work-per-kib':'maxWorkPerKiB','max-types':'maxTypes',
};
const levels = {low:1, medium:2, high:3};

async function emit(value: unknown) {
  const line = JSON.stringify(value,jsonReplacer) + '\n';
  await new Promise<void>((resolve,reject)=>process.stdout.write(line, e=>e ? reject(e):resolve()));
}
async function* chunks(path: string): AsyncGenerator<Input> {
  for await (const bytes of path === '-' ? process.stdin : createReadStream(path))
    yield {kind:'bytes',bytes};
}
function source(path: string): InferenceSource {
  if (path === '-') return {chunks:chunks(path)};
  return {
    chunks:chunks(path),
    async read(start,end) {
      const f = await open(path,'r');
      try {
        const buffer = Buffer.alloc(Number(end-start));
        let pos = 0;
        while (pos < buffer.length) {
          const {bytesRead} = await f.read(buffer,pos,buffer.length-pos,start + BigInt(pos));
          if (!bytesRead) break;
          pos += bytesRead;
        }
        return buffer.subarray(0,pos);
      } finally { await f.close(); }
    },
  };
}
function args() {
  try {
    return parseArgs({
      allowPositionals:true, strict:true,
      options:{
        help:{type:'boolean',short:'h'}, mode:{type:'string'},roots:{type:'string'},format:{type:'string'},level:{type:'string'},
        profile:{type:'string'}, schema:{type:'string',multiple:true}, partials:{type:'boolean'},
        'min-confidence':{type:'string'}, 'extract-dir':{type:'string'}, out:{type:'string'}, report:{type:'string'},
        ...Object.fromEntries(Object.keys(numeric).map(k=>[k,{type:'string' as const}])),
      },
    });
  } catch (e) { configError(e instanceof Error ? e.message : 'Invalid arguments'); }
}
async function main() {
  const {values:v,positionals:[command,...files]} = args();
  if (v.help) { process.stdout.write(help); return 0; }
  if (!['scan','infer'].includes(command) || !files.length || command==='scan' && files.length!==1 ||
      files.filter(p=>p==='-').length>1) configError('Use scan <file|-> or infer <files...>. See --help.');
  if (v.format && v.format !== 'ndjson') configError('Only ndjson is supported');
  if (v.profile && v.profile !== 'pki') configError('Only the pki profile is supported');
  if (v.roots && !['containers','all','sequence','schema'].includes(v.roots)) configError('Invalid roots');
  if (v.level !== undefined && (command !== 'scan' || !['fast','standard','deep'].includes(v.level)))
    configError('--level fast|standard|deep applies only to scan');
  const min = v['min-confidence'] as Confidence | undefined;
  if (min !== undefined && !Object.hasOwn(levels,min)) configError('Invalid confidence');
  const limits: Partial<Limits> = {};
  for (const [key,name] of Object.entries(numeric)) {
    const value = (v as Record<string,unknown>)[key];
    if (value !== undefined) limits[name] = Number(value);
  }
  const options: ScanOptions = { limits,roots:v.roots as Roots,mode:v.mode as Mode,partials:v.partials };
  settings(options);
  const sources: Source[] = [];
  for (const path of v.schema ?? []) {
    if ((await stat(path)).size > 4*1024*1024) configError('Schema file too large');
    sources.push({name:path,text:await readFile(path,'utf8')});
  }
  if (sources.length || v.profile) options.schema = compileSchema({sources,profile:v.profile as 'pki'|undefined});
  if (options.roots === 'schema' && !options.schema) configError('--roots schema requires --schema or --profile pki');
  const dir = v['extract-dir'];
  if (command === 'infer') {
    if (min || dir || v.partials) configError('Extraction, confidence filtering and partials apply only to scan');
    if (!v.out || !v.report || v.report === v.out) configError('infer needs distinct --out and --report paths');
    const {asn1,...report} = await infer(files.map(source),options);
    if (asn1) await writeFile(v.out,asn1,{flag:'wx'});
    await writeFile(v.report,JSON.stringify(report,jsonReplacer,2)+'\n',{flag:'wx'});
    await emit({kind:'inference',proposals:report.proposals.length,coverage:report.coverage,definitionWritten:!!asn1});
    return report.coverage === 'limited' ? 3 : 0;
  }
  if (v.out || v.report) configError('--out and --report apply only to infer');
  if (dir) {
    await mkdir(dir,{recursive:true});
    options.includeBytes = true;
  }
  let code = 0, emitted = 0n;
  const visible = new Map<string,bigint>();
  const decoded = new Map<string,bigint>();
  let field: bigint | undefined;
  const span = BigInt(limits.maxElementBytes ?? DEFAULT_LIMITS.maxElementBytes);
  for await (const event of discoverStream(chunks(files[0]),{...options,level:v.level as ScanLevel})) {
    if (event.kind === 'hit') {
      const f = event.finding;
      if (min) {
        if (f.decoded && field !== f.decoded.fieldStart) {
          decoded.clear();
          field = f.decoded.fieldStart;
        }
        const index = f.decoded ? decoded : visible;
        const currentEnd = f.decoded?.end ?? f.end;
        for (const [id,end] of index) {
          if (end > currentEnd-span) break;
          index.delete(id);
        }
        if (!f.candidates.some(c=>levels[c.confidence] >= levels[min])) continue;
        index.set(f.id,currentEnd);
      }
      if (dir && event.bytes && f.status === 'complete') {
        const filename = [f.segment,f.start,f.end,f.decoded?.encoding].filter(x=>x!==undefined).join('-') +
          (f.der === 'nonDer' || f.mode === 'ber' && f.der !== 'validated' ? '.ber' : '.der');
        await writeFile(join(dir,filename),event.bytes,{flag:'wx'});
      }
      emitted++;
      await emit({kind:'hit',finding:f});
    } else if (event.kind === 'summary') {
      if (event.coverage === 'limited') code=3;
      await emit({...event,emitted});
    } else if (event.kind !== 'relation' || !min || visible.has(event.parentId) && visible.has(event.childId) ||
               decoded.has(event.parentId) && decoded.has(event.childId)) {
      await emit(event);
    }
  }
  return code;
}
process.stdout.on('error',()=>{ process.exitCode = 1; });
main().then(code=>{process.exitCode = code;}).catch((error: unknown) => {
  process.stderr.write((error instanceof Error ? error.message : 'Scan failed')+'\n');
  process.exitCode = error instanceof RadarError && ['INVALID_SCHEMA','INVALID_OPTIONS'].includes(error.code) ? 2 : 1;
});
