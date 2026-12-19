import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scan, createScanner, scanStream } from '../dist/index.js';
import { cert } from './fixtures/mixed.mjs';
const hex = str => Buffer.from(str,'hex');
const sample = hex('aabb3006020101020103ff300302017f');
const hits = events => events.filter(e => e.kind === 'hit').map(e => e.finding);
function feed(parts, options) {
  const scanner = createScanner(options);
  return [...parts.flatMap(p => [...scanner.push(p)]),...scanner.finish()];
}

test('invariant order, events, bytes and metrics under arbitrary chunking', () => {
  for (const input of [sample, cert, hex('30053003020101'), hex('308030800402000000000000'),hex('308002010100')]) {
    const options = {mode:'ber', includeBytes:true, partials:true};
    const expected = [...scan(input,options)];
    for (let i = 0; i <= input.length; i++)
      assert.deepEqual(feed([input.subarray(0,i),new Uint8Array(),input.subarray(i)],options),expected);
    assert.deepEqual(feed(Array.from(input, x=>Uint8Array.of(x)),options),expected);
    let seed = 37;
    const chunks = [];
    for(let i=0; i<input.length;) {
      const next = i + 1 + (seed = (seed*31+561)%17);
      chunks.push(input.subarray(i,next));
      i = next;
    }
    assert.deepEqual(feed(chunks,options),expected);
  }
});

test('reports eagerly, even after a long header, and never aliases the input', () => {
  const s = createScanner({includeBytes:true});
  const buffer = hex('3082ffff3003020101');
  const e = [...s.push(buffer)];
  assert.equal(e[0].finding.id, '0:4:9:complete');
  buffer.fill(255);
  assert.deepEqual(e[0].bytes,Uint8Array.from(hex('3003020101')));
  assert.equal([...s.finish()].at(-1).unfinished, 1n);
  assert.equal([...scan(sample)][0].bytes, undefined);
});

test('ring wrap, huge absolute positions and termination', () => {
  const s = createScanner({limits:{maxElementBytes:8},includeBytes:true});
  const base = 2n**64n + 17n;
  assert.deepEqual([...s.gap(base)], []);
  const input = Buffer.concat([Buffer.alloc(29,255),sample]);
  const events = [...s.push(input), ...s.finish()];
  assert.deepEqual(hits(events).map(h=>h.start),[base+31n, base+40n]);
  assert.deepEqual(events[0].bytes,Uint8Array.from(input.subarray(31,39)));
  assert.equal(events.at(-1).bytesRead,45n);
  assert.equal(events.at(-1).metrics.peakBufferBytes,8);
});

test('known, unknown and zero gaps distinguish partial matches from normal splits', () => {
  for (const n of [3n,undefined]) {
    const s = createScanner({partials:true,includeBytes:true});
    const a = hex('3006020101'), b = hex('3003020109');
    const events = [...s.push(a), ...s.gap(n), ...s.push(b), ...s.finish()];
    const [first,second] = hits(events);
    assert.equal(first.id, '0:0:5:partial');
    assert.equal(first.expectedEnd,8n);
    assert.equal(first.der,'unknown');
    assert.equal(first.reasons[0],n ? 'GAP_KNOWN':'GAP_UNKNOWN');
    assert.equal(second.id, n ? '0:8:13:complete':'1:0:5:complete');
    assert.equal(events.at(-1).bytesRead,10n);
    assert.equal(events.at(-1).partials,1n);
    assert.deepEqual(events[0].bytes,Uint8Array.from(a));
  }
  const a = hex('3006020101');
  const s = createScanner();
  assert.equal(hits([...s.push(a),...s.gap(0n),...s.push(hex('020103'))])[0].end,8n);
  assert.equal(hits([...scan(a)]).length,0);
  assert.equal(hits([...scan(a,{partials:true})])[0].reasons[0],'TRUNCATED_EOF');
  for(const data of ['30','30060201','30060201010202','3005','300602010100','30070201010c02ff','30080201010203007f'])
    assert.equal(hits([...scan(hex(data),{partials:true})]).length,0);
});

test('relations require verified TLV children, including equal end offsets', () => {
  const relations = data => [...scan(hex(data))].filter(e=>e.kind==='relation');
  assert.deepEqual(relations('30053003020101'),[{kind:'relation',parentId:'0:0:7:complete',childId:'0:2:7:complete',path:'$[0]'}]);
  assert.equal(relations('300730030201010500').length,1);
  assert.equal(relations('300704053003020101').length,0);
  assert.deepEqual(relations('3007a0053003020101'),[{kind:'relation',parentId:'0:0:9:complete',childId:'0:4:9:complete',path:'$[0][0]'}]);
});

test('malformed, limited and header-filtered data remain distinguishable', () => {
  const input = hex('3084ffffffff3000');
  const summary = [...scan(input)].at(-1);
  assert.equal(summary.filteredHeaders,1n);
  assert.equal(summary.coverage,'normal');
  const cases = [
    [hex('30023000'),{maxDepth:1},'LIMIT_DEPTH'],
    [hex('30023000'),{maxNodes:1},'LIMIT_NODES'],
    [hex('3080308000000000'),{maxPending:1},'LIMIT_PENDING'],
    [hex('3080020101020101'),{maxElementBytes:7},'LIMIT_SIZE'],
    [Buffer.alloc(150,48),{maxWorkPerKiB:20},'LIMIT_WORK'],
  ];
  for (const [data,limits,code] of cases) {
    const bytes = Buffer.concat([data,Buffer.alloc(1024-data.length,255),hex('3000')]);
    const opts = {mode:'ber',limits};
    const events = [...scan(bytes,opts)];
    assert.ok(events.some(e=>e.kind==='diagnostic' && e.code===code),code);
    assert.equal(events.at(-1).coverage,'limited');
    assert.ok(hits(events).some(h=>h.start === 1024n));
    assert.deepEqual(feed([bytes.subarray(0,7),bytes.subarray(7,915),bytes.subarray(915)],opts),events);
  }
});

test('scanner enforces ownership and state and rejects invalid options', () => {
  for (const options of [{mode:'pem'},{roots:'schema'},{roots:'bad'},{schema:{},resolver:()=>[]},
    {limits:{maxTypes:1.1}},{limits:{maxDepth:0}},{limits:{maxNodes:Infinity}},{limits:{unknown:1}}])
    assert.throws(()=>createScanner(options),{code:'INVALID_OPTIONS'});
  const s = createScanner();
  assert.throws(()=>s.gap(-1n),{code:'INVALID_OPTIONS'});
  const iter = s.push(sample);
  assert.throws(()=>s.push(sample),{code:'INVALID_STATE'});
  iter.next();
  iter.return();
  assert.throws(()=>s.finish(),{code:'INVALID_STATE'});
  const t = createScanner();
  assert.equal([...t.finish()].length,1);
  assert.throws(()=>t.push(sample),{code:'INVALID_STATE'});
});

test('async input honors backpressure, gap inputs, cancellation and errors', async () => {
  let pulls = 0, closed = false;
  async function* stream() {
    try {
      for (const part of [{kind:'bytes',bytes:sample},{kind:'gap'},{kind:'bytes',bytes:sample}]) {
        pulls++;
        yield part;
      }
    } finally {closed=true;}
  }
  const events = scanStream(stream());
  assert.equal((await events.next()).value.kind,'hit');
  assert.equal(pulls,1);
  await events.return();
  assert.equal(closed,true);
  const all = await Array.fromAsync(scanStream(stream()));
  assert.deepEqual(hits(all).map(x=>x.segment),[0,0,1,1]);
  async function* broken() {yield {kind:'bytes',bytes:sample}; throw new Error('read failed');}
  await assert.rejects(()=>Array.fromAsync(scanStream(broken())),/read failed/);
});
