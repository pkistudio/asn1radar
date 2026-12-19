import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readElement, scan, createScanner, compileSchema } from '../dist/index.js';
import { cert,csr,spki } from './fixtures/mixed.mjs';

const fixtures=[
  cert,csr,spki,Buffer.from('308030800402000000000000','hex'),Buffer.from('9f8191108180','hex'),
  Buffer.from('300602010104010f','hex'),Buffer.alloc(256),Buffer.alloc(280,0x30),Buffer.alloc(17,255),
];
function randomGenerator(seed) {
  return n=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return (seed>>>0)%n;};
}
test('fixed seed mutations preserve bounds, chunk invariance and exact supplied bytes',()=>{
  const schema=compileSchema({profile:'pki'});
  const random=randomGenerator(0x77667766);
  for(let i=0;i<300;i++) {
    const original=fixtures[random(fixtures.length)];
    const input=Buffer.from(original.subarray(0,random(original.length+1)));
    for(let j=0;j<1+random(8)&&input.length;j++) input[random(input.length)]^=random(256);
    const mode=i%2?'der':'ber';
    const opts={mode,roots:i%3?'containers':'all',includeBytes:true,partials:true,schema,
      limits:{maxDepth:8,maxElementBytes:300,maxNodes:64,maxPending:40}};
    const expected=Array.from(scan(input,opts));
    const s=createScanner(opts), events=[];
    for(let offset=0;offset<input.length;) {
      const end=offset+random(17)+1;
      events.push(...s.push(input.subarray(offset,end)));
      offset=end;
    }
    events.push(...s.finish());
    assert.deepEqual(events,expected);
    for(const e of events) {
      if(e.kind!=='hit') continue;
      const {start,end,status}=e.finding;
      assert.ok(start>=0n && start<end && end<=BigInt(input.length));
      assert.deepEqual(Buffer.from(e.bytes),input.subarray(Number(start),Number(end)));
      if(status==='complete') {
        const parsed=readElement(e.bytes,opts);
        assert.equal(parsed.status,'complete');
        assert.equal(parsed.end,e.bytes.length);
      } else {
        assert.equal(end,BigInt(input.length));
        assert.equal(e.finding.der,'unknown');
      }
    }
  }
});
test('one-shot reader and every-position scan agree on small arbitrary inputs',()=>{
  const random=randomGenerator(0xaabbccdd);
  for (const mode of ['der','ber']) {
    for (let n=0;n<60;n++) {
      const input=Buffer.from(Array.from({length:80},()=>random(256)));
      const hits=new Map([...scan(input,{mode,roots:'all'})].filter(e=>e.kind==='hit').map(e=>[Number(e.finding.start),Number(e.finding.end)]));
      for(let i=0;i<input.length;i++) {
        const res=readElement(input,{mode},i);
        assert.equal(hits.get(i),res.status==='complete'?res.end:undefined,mode+' offset '+i);
      }
    }
  }
});
test('UTF-8, OID and large opaque values cross internal windows with deterministic diagnostics',()=>{
  const utf8 = Buffer.concat([Buffer.from('0c820204','hex'),Buffer.alloc(511,97),Buffer.from('f09f948230','hex')]);
  const oid = Buffer.concat([Buffer.from('06820201','hex'),Buffer.alloc(512,129),Buffer.of(1)]);
  const opaque = Buffer.concat([Buffer.from('0483100000','hex'),Buffer.alloc(1024*1024,0xff)]);
  for(const bytes of [utf8,oid]) {
    assert.equal(readElement(bytes).status,'complete');
    const events = Array.from(scan(bytes,{roots:'all'}));
    assert.ok(events.some(e=>e.finding?.start===0n&&e.finding.end===BigInt(bytes.length)));
  }
  assert.equal(readElement(opaque).status,'limit');
  assert.equal(readElement(opaque,{limits:{maxElementBytes:opaque.length}}).status,'complete');
  assert.equal([...scan(opaque.subarray(0,5),{roots:'all'})].at(-1).coverage,'normal');
});
