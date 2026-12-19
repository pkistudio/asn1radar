import { test } from 'node:test';
import assert from 'node:assert/strict';
import { infer, compileSchema, scan } from '../dist/index.js';
import { examples } from './fixtures/unknown.mjs';
import { cert } from './fixtures/mixed.mjs';

const all = examples();
const negative = Buffer.from('3006020103020104','hex');
test('12 independent examples, two held out, one negative, explicit read-back',async()=>{
  const bytes = Buffer.concat(all);
  const r = await infer(bytes,{negatives:[negative]});
  const p = r.proposals[0];
  assert.equal(p.kind,'optional');
  assert.deepEqual([p.training,p.holdout,p.matched,p.negativeTests,p.falseMatches],[10,2,2,1,0]);
  assert.match(r.asn1,/field3 BOOLEAN OPTIONAL/);
  assert.doesNotMatch(JSON.stringify(r),/fingerprint|valueBytes|encodedBytes/);
  const opts={schema:compileSchema({sources:[{name:'inferred.asn1',text:r.asn1}]})};
  const count = (data,options)=>[...scan(data,options)].filter(e=>e.finding?.candidates[0]?.name==='RadarInferred.Unknown001').length;
  assert.equal(count(bytes,{}),0);
  assert.equal(count(bytes,opts),12);
  assert.equal(count(negative,opts),0);
  assert.equal((await infer(bytes,opts)).groups,0);
});
test('insufficient and repeated samples never inflate support',async()=>{
  assert.equal((await infer(Buffer.concat(all.slice(0,9)))).proposals.length,0);
  const r = await infer(Buffer.concat(Array.from({length:300},()=>all[0])));
  assert.equal(r.duplicates,299);
  assert.equal(r.proposals.length,0);
  assert.equal((await infer(cert,{schema:compileSchema({profile:'pki'})})).observations,0);
});
test('CHOICE, repeated elements, implicit unknowns, no incomplete samples',async()=>{
  const variants = all.map((_,i)=>Buffer.from([48,6,2,1,i, i%2?4:12,1,65]));
  const lists = all.map((_,i)=>Buffer.from([48,6+(i%2)*3,2,1,i,2,1,1,...(i%2?[2,1,2]:[])]));
  const implicit = all.map((_,i)=>Buffer.from([48,6,2,1,i,129,1,1]));
  assert.match((await infer(Buffer.concat(variants))).asn1,/CHOICE/);
  assert.match((await infer(Buffer.concat(lists))).asn1,/SEQUENCE OF INTEGER/);
  assert.equal((await infer(Buffer.concat(implicit))).unsupported,12);
  assert.equal((await infer(Buffer.from('3006020101','hex'),{partials:true})).observations,0);
});
test('splitting by source, duplicate exclusion, reporting unrepeatable input',async()=>{
  const split = await infer([Buffer.concat(all.slice(0,8)), Buffer.concat(all.slice(8))]);
  assert.equal(split.proposals[0].training,8);
  assert.equal(split.proposals[0].holdout,4);
  assert.equal(split.proposals[0].inputCount,2);
  const stream = async function*(){ for(const bytes of all) yield {kind:'bytes',bytes}; };
  const r = await infer({chunks:stream()});
  assert.equal(r.proposals[0].tested,0);
  assert.ok(r.proposals[0].limitations.includes('NOT_FULLY_RETESTED'));
  const changed = await infer({chunks:stream(),read:async()=>negative});
  assert.ok(changed.proposals[0].limitations.includes('SOURCE_CHANGED'));
});
