import { cpus, arch, platform } from 'node:os';
import { performance } from 'node:perf_hooks';
import { strict as assert } from 'node:assert';
import { compileSchema, createScanner, DEFAULT_LIMITS, jsonReplacer } from '../dist/index.js';
import { makeInput } from '../test/fixtures/mixed.mjs';

const MiB = 1024*1024;
const long = process.argv.includes('--long');
const schema = compileSchema({profile:'pki'});
const mixed = makeInput(), control = makeInput(false);
const expected = new Map([
  ['PKI.Certificate',['131071:131292']],
  ['PKI.CertificationRequest',['786431:786584']],
  ['PKI.SubjectPublicKeyInfo',['131174:131218','786464:786508']],
]);
const ratio=(a,b)=>b ? Math.round(a/b*1000000)/1000000:null;
const round=x=>Math.round(x*100)/100;
const print=record=>console.log(JSON.stringify(record,jsonReplacer));
print({node:process.version,os:platform(),cpu:cpus()[0].model,arch:arch(),defaults:DEFAULT_LIMITS});
function run({input,profile,step=4096,rounds=1,limits={}}) {
  const scanner=createScanner({schema:profile?schema:undefined,limits});
  const latency=[];
  const stats = new Map(Array.from(expected,([name,values])=>[name,{
    truth:input===mixed?values.length*rounds:0, predicted:0, truePositive:0, first:0, topThree:0,
  }]));
  const drops={};
  let summary,peakRss=0,peakHeap=0;
  const memory=[];
  const started=performance.now();
  for(let round=0;round<rounds;round++) {
    const base=BigInt(round)*BigInt(MiB);
    for (let i=0;i<input.length;i+=step) {
      const chunk=input.subarray(i,i+step);
      const entered=performance.now();
      for (const e of scanner.push(chunk)) {
        if(e.kind==='diagnostic') drops[e.code]=(drops[e.code]??0)+Number(e.count);
        if(e.kind!=='hit') continue;
        if (latency.length<100000) latency.push((performance.now()-entered)*1000);
        const {finding:f}=e;
        f.candidates.forEach((c,idx)=>{
          const s=stats.get(c.name);
          if (!s) return;
          s.predicted++;
          if (input===mixed && expected.get(c.name).includes((f.start-base)+':'+(f.end-base))) {
            s.truePositive++;
            if(idx===0)s.first++;
            if(idx<3)s.topThree++;
          }
        });
      }
    }
    const {rss,heapUsed}=process.memoryUsage();
    peakRss=Math.max(peakRss,rss);
    peakHeap=Math.max(peakHeap,heapUsed);
    if(rounds>=64 && (round+1)%128===0) memory.push({MiB:round+1,rss:round2(rss),heap:round2(heapUsed)});
  }
  for(const e of scanner.finish()) {
    if(e.kind==='summary')summary=e;
    if(e.kind==='diagnostic')drops[e.code]=(drops[e.code]??0)+Number(e.count);
  }
  const seconds=(performance.now()-started)/1000;
  latency.sort((a,b)=>a-b);
  const quantile=p=>latency.length ? round(latency[Math.ceil(p*latency.length)-1]) : null;
  function round2(b){return round(b/MiB);}
  const quality={};
  if(profile)for(const [name,v] of stats) {
    const fp=v.predicted-v.truePositive;
    quality[name]={...v,fp,fpPerGiB:ratio(fp,rounds/1024),precision:ratio(v.truePositive,v.predicted),
      recall:ratio(v.truePositive,v.truth),top1:ratio(v.first,v.truth),top3:ratio(v.topThree,v.truth)};
    if(!Object.keys(limits).length) {
      assert.equal(v.truePositive,v.truth);
      assert.equal(fp,0);
    }
  }
  assert.equal(summary.bytesRead,BigInt(rounds)*BigInt(MiB));
  assert.ok(summary.metrics.peakPending<=(limits.maxPending??DEFAULT_LIMITS.maxPending));
  assert.ok(summary.metrics.peakBufferBytes<=(limits.maxElementBytes??DEFAULT_LIMITS.maxElementBytes));
  print({input:input===mixed?'mixed':'control',profile,step,rounds,limits,seconds:round(seconds),
    MiBPerSecond:round(rounds/seconds),fromChunkEntryUs:{median:quantile(.5),p95:quantile(.95)},
    peakRssMiB:round2(peakRss),peakHeapMiB:round2(peakHeap),memory,drops,summary,quality});
}

if(long) {
  run({input:mixed,profile:true,rounds:1024,step:16384});
} else {
  run({input:control,profile:true});
  run({input:mixed,profile:false,rounds:4});
  for(const step of [7,64,4096,16384]) run({input:mixed,profile:true,step,rounds:4});
  run({input:mixed,profile:true,limits:{maxPending:3,maxDepth:4,maxElementBytes:256,maxWorkPerKiB:256,maxTypes:2}});
}
