import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compileSchema, DEFAULT_LIMITS, readElement } from '@pkistudio/asn1radar';
import { createResolver, toResolverNode } from '@pkistudio/asn1radar/resolver';
import { createSifter, toSifterNode } from '@pkistudio/asn1radar/sifter';
import { cert, csr, spki } from './fixtures/mixed.mjs';
import { signedPDF } from './fixtures/pdf.mjs';

const pair = Buffer.from('3006020101020103', 'hex');
const source = 'Pairs DEFINITIONS ::= BEGIN Pair ::= SEQUENCE { a INTEGER (0..255), b INTEGER } END';

test('Resolver maps neutral nodes relative to a nonzero root without re-encoding', () => {
  const bytes = Buffer.concat([Buffer.of(0xaa, 0xbb), spki, Buffer.of(0xcc)]);
  const node = toResolverNode(readElement(bytes, {}, 2).node, bytes);
  assert.deepEqual([node.start, node.end, node.tagName], [0, 44, 'SEQUENCE']);
  assert.deepEqual(node.encodedBytes, spki);
  const oid = node.children[0].children[0];
  assert.deepEqual([oid.start, oid.end, oid.oid], [4, 9, '1.3.101.112']);
  assert.deepEqual(oid.valueBytes, spki.subarray(6, 9));
  assert.deepEqual(oid.encodedBytes, spki.subarray(4, 9));
});

test('PKI comparison, legacy aliases, complete DER only', () => {
  assert.equal(createSifter, createResolver);
  assert.equal(toSifterNode, toResolverNode);
  const compare = createResolver({profile:'pki'});
  for (const [bytes, name] of [[cert,'Certificate'], [csr,'CertificationRequest'], [spki,'SubjectPublicKeyInfo']]) {
    const [candidate] = compare(bytes);
    assert.equal(candidate.typeName, name);
    assert.ok(candidate.evidence.length);
    assert.ok(candidate.matchedPaths.length);
  }
  assert.deepEqual(compare(cert.subarray(0, -1)), []);
  assert.deepEqual(compare(Buffer.concat([spki, Buffer.of(0)])), []);
  assert.deepEqual(compare(Buffer.from('30800000', 'hex')), []);
});

test('trusted sources stay local to each comparator and do not weaken Radar constraints', () => {
  const compare = createResolver({profile:'pki', sources:[source]});
  const custom = createResolver({sources:[source]});
  const baseline = createResolver({profile:'pki'});
  assert.equal(custom(pair)[0].typeName, 'Pair');
  assert.ok(compare(pair).some(c => c.moduleName === 'Pairs'));
  assert.ok(!baseline(pair).some(c => c.moduleName === 'Pairs'));
  const outOfRange = Buffer.from('300702020100020103', 'hex');
  assert.equal(custom(outOfRange)[0].typeName, 'Pair');
  const strict = compileSchema({sources:[{name:'local.asn1', text:source}]});
  assert.equal(strict.resolve(pair)[0].name, 'Pairs.Pair');
  assert.deepEqual(strict.resolve(outOfRange), []);
});

test('comparison rejects empty and oversized corpora without changing the shared profile', () => {
  const before = createResolver({profile:'pki'})(spki);
  const types = Array.from({length:DEFAULT_LIMITS.maxTypes+1}, (_,i)=>'T'+i+' ::= INTEGER').join('\n');
  assert.throws(() => createResolver({}), {code:'INVALID_OPTIONS'});
  assert.throws(() => createResolver({profile:'pki', sources:['Large DEFINITIONS ::= BEGIN '+types+' END']}),
    {code:'INVALID_OPTIONS'});
  assert.deepEqual(createResolver({profile:'pki'})(spki), before);
});

test('both signed PDF fixtures keep Radar CMS results independent of structural ranking', () => {
  const radar = compileSchema({profile:'pki'});
  const compare = createResolver({profile:'pki'});
  for (const kind of ['pkcs7','cades']) {
    const {cms} = signedPDF(kind);
    const expected = radar.resolve(cms);
    assert.deepEqual(expected.map(c=>c.name), ['PKI.ContentInfo']);
    const candidates = compare(cms);
    const content = candidates.find(c => c.typeName === 'ContentInfo');
    assert.ok(content.evidence.some(e => e.includes('1.2.840.113549.1.7.2')));
    assert.deepEqual(radar.resolve(cms), expected);
  }
});
