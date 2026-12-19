import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scan, compileSchema, createScanner, jsonReplacer } from '../dist/index.js';
import { cert, csr, dummy, spki, makeInput } from './fixtures/mixed.mjs';

const schema = compileSchema({profile:'pki'});
const hex = s => Buffer.from(s,'hex');
const find = (bytes,name) => schema.resolve(bytes).find(c=>c.name==='PKI.'+name);
const ranges = [
  [131071n,131292n,'PKI.Certificate',cert],
  [131174n,131218n,'PKI.SubjectPublicKeyInfo',spki],
  [786431n,786584n,'PKI.CertificationRequest',csr],
  [786464n,786508n,'PKI.SubjectPublicKeyInfo',spki],
];

test('1 MiB control and mixed streams, matched ranges, confidence, bytes, and false positives', () => {
  for (const mixed of [false,true]) {
    const input = makeInput(mixed);
    assert.equal(input.reduce((n,b)=>n+Number(b===48),0),mixed ? 4076 : 4039);
    let reference;
    for (const chunk of [7,64,4096,16384]) {
      const scanner = createScanner({schema,includeBytes:true});
      const results = [];
      for (let i=0;i<input.length;i+=chunk) {
        for(const e of scanner.push(input.subarray(i,i+chunk))) results.push(e);
      }
      results.push(...scanner.finish());
      assert.equal(results.at(-1).coverage,'normal');
      if (reference) assert.deepEqual(results,reference);
      reference = results;
      const selected = results.filter(e=>e.finding?.candidates.some(c=>ranges.some(r=>r[2]===c.name)));
      selected.sort((a,b)=>Number(a.finding.start - b.finding.start));
      assert.equal(selected.length,mixed?4:0);
      for (const [i,hit] of selected.entries()) {
        const [start,end,name,value] = ranges[i];
        const f = hit.finding;
        assert.deepEqual([f.start,f.end,f.candidates[0].name],[start,end,name]);
        assert.equal(f.candidates[0].confidence,'high');
        assert.deepEqual(Buffer.from(hit.bytes),value);
        assert.equal(find(hit.bytes,name.split('.')[1]).match,'validated');
      }
    }
  }
  assert.equal(find(dummy,'Certificate'),undefined);
  assert.equal(find(dummy,'CertificationRequest'),undefined);
});

test('missing certificate prefix retains stand-alone SPKI, with no subject values logged', () => {
  const events=[...scan(cert.subarray(10),{schema})];
  assert.ok(events.some(e=>e.finding?.id==='0:93:137:complete'&&e.finding.candidates[0]?.name==='PKI.SubjectPublicKeyInfo'));
  assert.ok(!events.some(e=>e.finding?.candidates.some(c=>c.name==='PKI.Certificate')));
  assert.doesNotMatch(JSON.stringify([...scan(cert,{schema})],jsonReplacer),/example\.test|"bytes"|MIHaMIG/);
});

test('algorithm parameter and key format evidence, unknown OID, CMS content', () => {
  const ed = find(hex('300506032b6570'),'AlgorithmIdentifier');
  assert.ok(ed.evidence.some(e=>e.code==='PARAMETERS_OK'));
  assert.equal(ed.confidence,'high');
  const bad = find(hex('300706032b65700500'),'AlgorithmIdentifier');
  assert.equal(bad.confidence,'low');
  assert.ok(bad.evidence.some(e=>e.code==='PARAMETERS_INVALID'));
  const unknown = find(hex('300506032b657f'),'AlgorithmIdentifier');
  assert.ok(unknown.evidence.some(e=>e.code==='OID_UNKNOWN'));
  assert.equal(unknown.match,'compatible');
  const short = find(hex('300b300506032b657003020001'),'SubjectPublicKeyInfo');
  assert.equal(short.confidence,'low');
  assert.ok(short.evidence.some(e=>e.code==='KEY_FORMAT_INVALID'));
  const cms = find(hex('301006092a864886f70d010701a003040141'),'ContentInfo');
  assert.equal(cms.confidence,'high');
  const unknownContent = find(hex('300a06032b657fa003040141'),'ContentInfo');
  assert.ok(unknownContent.evidence.some(e=>e.code==='CONTENT_TYPE_UNKNOWN'));
});

test('date order, inner/outer algorithm mismatch and field relationships matter', () => {
  const altered = Buffer.from(cert);
  altered[153] = 113;
  const c = find(altered,'Certificate');
  assert.equal(c.confidence,'low');
  assert.ok(c.evidence.some(e=>e.code==='ALGORITHM_EQUAL_INVALID'));
  const date = Buffer.from(cert);
  date.write('280101000000Z',date.indexOf('260101000000Z'));
  assert.ok(find(date,'Certificate').evidence.some(e=>e.code==='VALIDITY_INVALID'));
  const original = find(cert,'Certificate');
  assert.ok(original.evidence.some(e=>e.code==='ALGORITHM_EQUAL_OK'));
  assert.equal(original.score,1);
  assert.equal(find(csr,'CertificationRequest').score,1);
});
