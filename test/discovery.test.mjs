import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compileSchema, decodeFinding, discoverStream, scan } from '../dist/index.js';
import { cert, csr } from './fixtures/mixed.mjs';
import { content, pdfLike, pdfPrefix } from './fixtures/encoded.mjs';

const schema = compileSchema({profile:'pki'});
const bytes = value => ({kind:'bytes',bytes:Buffer.from(value)});
const run = (input,opts={}) => Array.fromAsync(discoverStream(input,{schema,includeBytes:true,...opts}));
const hits = events => events.filter(e=>e.kind==='hit');
const decoded = events => hits(events).filter(e=>e.finding.decoded);
const names = events => decoded(events).map(e=>e.finding.candidates[0]?.name);
const signed = events => decoded(events).filter(e=>e.finding.candidates.some(c=>c.name==='PKI.ContentInfo' &&
    c.evidence.some(i=>i.code==='CONTENT_TYPE' && i.detail.includes('signedData'))));

function check(events,source) {
  const summary=events.at(-1), all=hits(events), ids=new Set(all.map(e=>e.finding.id));
  assert.equal(summary.bytesRead,BigInt(source.length));
  assert.equal(summary.hits+summary.partials,BigInt(all.length));
  assert.equal(summary.discovery.hits+summary.discovery.partials,BigInt(decoded(events).length));
  assert.equal(summary.coverage,'normal');
  assert.equal(ids.size,all.length);
  for (const {finding:f,bytes:b} of all) {
    assert.ok(f.start>=0n && f.start<f.end && f.end<=source.length);
    const raw=source.subarray(Number(f.start),Number(f.end));
    assert.deepEqual(Buffer.from(decodeFinding(raw,f)),Buffer.from(b));
    if (f.decoded) {
      const d=f.decoded;
      assert.ok(d.fieldStart<=f.start && d.fieldEnd>=f.end);
      assert.equal(d.end-d.start,BigInt(b.length));
    }
  }
  for (const e of events.filter(e=>e.kind==='relation')) {
    assert.ok(ids.has(e.parentId) && ids.has(e.childId));
  }
}

test('Fast preserves raw scanning; Standard defaults to finding HEX-padded CMS in PDF syntax',async()=>{
  const fast=await run([bytes(pdfLike)],{level:'fast'});
  assert.deepEqual(fast.slice(0,-1),[...scan(pdfLike,{schema,includeBytes:true})].slice(0,-1));
  assert.equal(fast.at(-1).discovery.level,'fast');
  assert.equal(decoded(fast).length,0);
  for (const opts of [{},{level:'deep'}]) {
    const events=await run([bytes(pdfLike)],opts);
    check(events,pdfLike);
    assert.equal(events.at(-1).discovery.level,opts.level??'standard');
    assert.equal(signed(events).length,1);
    const {finding:f,bytes:b}=signed(events)[0];
    assert.deepEqual([f.start,f.end],[BigInt(pdfPrefix.length),BigInt(pdfPrefix.length+content.length*2)]);
    assert.equal(f.decoded.encoding,'hex');
    assert.deepEqual(Buffer.from(b),content);
    assert.ok(events.some(e=>e.kind==='relation' && e.parentId===f.id && e.path==='$[1][0]'));
  }
});

test('compact, spaced, prefixed, mixed-case and folded HEX and Base64 survive one-byte chunks',async()=>{
  const hex=cert.toString('hex'), b64=cert.toString('base64');
  const variants=[
    hex, hex.toUpperCase(), '0x'+hex, hex.match(/../g).join(' '),hex.match(/../g).join(':'),
    hex.match(/../g).map(x=>'0x'+x).join(', '),hex.match(/.{1,4}/g).join(' '),
    '<'+hex.match(/.{1,7}/g).join(' \r\n')+'>',hex.match(/.{1,64}/g).join('\n'),
    b64, b64.slice(0,-1), b64.match(/.{1,4}/g).join('\n'), b64.match(/.{1,9}/g).join('\r\n '),
    b64.match(/.{1,16}/g).join(' '),
    '-----BEGIN CERTIFICATE-----\r\n'+b64.match(/.{1,64}/g).join('\r\n')+'\r\n-----END CERTIFICATE-----',
  ];
  for (const value of variants) {
    const source=Buffer.from('record="'+value+'";');
    for (const level of ['standard','deep']) {
      const events=await run([bytes(source)],{level});
      assert.ok(names(events).includes('PKI.Certificate'),level+' '+value.slice(0,32));
      check(events,source);
      const tiny=await run(Array.from(source,b=>bytes([b])),{level});
      assert.deepEqual(tiny.filter(e=>e.finding?.decoded),decoded(events));
      assert.deepEqual(tiny.at(-1),events.at(-1));
    }
  }
});

test('adjacent records, log headings, binary and text keep distinct ranges and IDs',async()=>{
  const hex=cert.toString('hex'), b64=csr.toString('base64');
  const source=Buffer.concat([cert,Buffer.from('\nHeader\n'+b64+'\n'+hex+'\nfooter\n"'+hex+'"\n'+b64)]);
  for (const level of ['standard','deep']) {
    const events=await run([bytes(source)],{level});
    check(events,source);
    assert.equal(names(events).filter(n=>n==='PKI.Certificate').length,2);
    assert.equal(names(events).filter(n=>n==='PKI.CertificationRequest').length,2);
    assert.ok(hits(events).some(e=>!e.finding.decoded && e.finding.candidates[0]?.name==='PKI.Certificate'));
  }
});

test('Deep projects inner hits at every Base64 bit alignment and omits surrounding data',async()=>{
  for (const encoding of ['hex','base64']) for (let prefix=1;prefix<=6;prefix++) for (let suffix=0;suffix<3;suffix++) {
    const body=Buffer.concat([Buffer.alloc(prefix,137),cert,Buffer.alloc(suffix,255)]);
    const source=Buffer.from('<'+body.toString(encoding).match(/.{1,64}/g).join('\r\n')+'>');
    const standard=await run([bytes(source)]);
    assert.equal(decoded(standard).length,0);
    const events=await run([bytes(source)],{level:'deep'});
    check(events,source);
    const match=decoded(events).find(e=>e.finding.candidates[0]?.name==='PKI.Certificate');
    assert.ok(match,encoding+' '+prefix+'/'+suffix);
    const {finding:f}=match;
    assert.equal(f.decoded.encoding,encoding);
    assert.equal(f.decoded.start,BigInt(prefix));
    assert.deepEqual(Buffer.from(match.bytes),cert);
    assert.equal(f.start,1n+BigInt(encoding==='hex'?prefix*2:Math.floor(4*prefix/3)));
    assert.throws(()=>decodeFinding(source,f),RangeError);
  }
});

test('BER, short tokens, schema tags, partials and malformed padding',async()=>{
  const sample=Buffer.from('3003020101 MAMCAQE= 30 03 02 01 01');
  const events=await run([bytes(sample)]);
  check(events,sample);
  assert.deepEqual(decoded(events).map(e=>e.finding.decoded.encoding),['hex','base64','hex']);
  const ber=await run([bytes('308030000000')],{mode:'ber'});
  assert.ok(decoded(ber).some(e=>e.finding.der==='nonDer'));
  const der=await run([bytes('308030000000')]);
  assert.equal(decoded(der).length,0);
  const partial=await run([bytes('30073000')],{partials:true});
  const unfinished=decoded(partial).find(e=>e.finding.status==='partial').finding;
  assert.equal(unfinished.expectedEnd,undefined);
  assert.equal(unfinished.decoded.expectedEnd,9n);
  const custom=compileSchema({sources:[{name:'example',text:'X DEFINITIONS ::= BEGIN N ::= INTEGER END'}]});
  assert.ok(names(await run([bytes('020105')],{schema:custom,roots:'schema'})).includes('X.N'));
  for(const b64 of ['MAMCAQE===','MAMCAQF=','MAMCAQE==','MAMCA','MAMCAQEAA','MAMCAQ!=']) {
    assert.equal(decoded(await run([bytes(b64)])).length,0,b64);
  }
  await assert.rejects(run([],{level:'unbounded'}),{code:'INVALID_OPTIONS'});
});

test('gap boundaries, huge positions and 64 KiB splits do not join unrelated fields',async()=>{
  const whole=bytes(content.toString('base64'));
  const gap=2n**60n;
  const parts=[bytes('3003'),{kind:'gap',missingBytes:gap},bytes('020101'),bytes('"'),whole,
    {kind:'gap'},bytes('30'),{kind:'gap',missingBytes:0n},bytes('03020101!'),whole];
  const events=await run(parts);
  assert.deepEqual(signed(events).map(e=>[e.finding.segment,e.finding.start]),[[0,gap+11n],[1,11n]]);
  assert.equal(decoded(events).filter(e=>e.finding.end-e.finding.start===10n).length,1);
  for(const encoding of ['hex','base64']) {
    const source=Buffer.concat([Buffer.alloc(65535),Buffer.from(cert.toString(encoding))]);
    const split=await run([bytes(source.subarray(0,65536)),bytes(source.subarray(65536))]);
    check(split,source);
    assert.equal(decoded(split).find(e=>e.finding.candidates[0]?.name==='PKI.Certificate').finding.start,65535n);
  }
});

test('text limits are visible and never stop the binary scanner',async()=>{
  for (const [record,code,opts] of [
    ['30'+'00'.repeat(80),'LIMIT_TEXT_SIZE',{limits:{maxElementBytes:16}}],
    ['3000;'.repeat(4100),'LIMIT_TEXT_FIELDS',{}],
  ]) {
    const source=Buffer.concat([Buffer.from(record+'!'),Buffer.from([48,0])]);
    const events=await run([bytes(source)],opts);
    assert.ok(events.some(e=>e.code===code));
    if (code==='LIMIT_TEXT_FIELDS') assert.deepEqual(events.filter(e=>e.code===code).map(e=>e.count),[4n]);
    assert.equal(events.at(-1).coverage,'limited');
    assert.ok(events.at(-1).discovery.skipped>0);
    assert.ok(hits(events).some(e=>!e.finding.decoded && e.finding.end===BigInt(source.length)));
  }
});
