import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readElement, readHeader, readIdentifier, readLength, decodeOid, valueBytes, scan } from '../dist/index.js';

const hex = data => Buffer.from(data, 'hex');
const C = 'complete', I = 'invalid', W = 'needMore';
const vectors = [
  ['3006020101020103', C, C], ['02810101', I, C], ['0202007f', I, I],
  ['02020080', C, C], ['010101', I, C], ['030203a7', I, C],
  ['06032b6570', C, C], ['06022b80', I, I], ['9f1f0100', C, C],
  ['9f1e0100', I, I], ['308030800402000000000000', I, C],
  ['308002010100', I, W], ['30020000', I, I], ['04800000', I, I],
  ['3106020102020101', C, C], ['3003010100', C, C],
  ['308180', W, W], ['0603883703', C, C],
];
for (const [i, [sample, der, ber]] of vectors.entries()) {
  test('T' + String(i + 1).padStart(2, '0') + ' DER/BER reading at zero', () => {
    for (const [mode, status] of [['der', der], ['ber', ber]]) {
      const result = readElement(hex(sample), { mode });
      assert.equal(result.status, status, mode + ' ' + sample);
      if (status === C) {
        assert.equal(result.end, sample.length / 2);
        assert.equal(result.der, der === I ? 'nonDer' : 'structural');
      }
    }
  });
}

test('minimal identifier, class, offsets, long lengths and budgets', () => {
  assert.deepEqual(readIdentifier(hex('009f1f'), 1), { status: C, tagClass:'context', constructed:false, tagNumber:31, end:3 });
  assert.equal(readIdentifier(hex('ff9080808000')).tagNumber, 2 ** 32);
  assert.equal(readIdentifier(hex('9f80')).status, I);
  assert.equal(readIdentifier(hex('9f81')).status, W);
  assert.equal(readIdentifier(hex('9f81'), 0, { limits: { maxTagOctets: 2 } }).status, 'limit');
  assert.equal(readLength(hex('84ffffffff')).length.value, 4294967295);
  assert.equal(readLength(hex('ff')).status, I);
  assert.equal(readLength(hex('820080')).status, I);
  assert.equal(readLength(hex('80'), 0, { mode:'ber', constructed:true }).length.kind, 'indefinite');
  assert.equal(readHeader(hex('308501')).code, 'LIMIT_LENGTH');
  assert.equal(readElement(hex('3084ffffffff')).code, 'LIMIT_SIZE');
  assert.equal(readHeader(hex('30820080'),0,{mode:'ber'}).nonDerLength,true);
  assert.equal(readElement(hex('ff300000'), {}, 1).end, 3);
  assert.throws(() => readElement(hex('0300'), {}, -1), RangeError);
  for (const [size, len] of [[127,'7f'],[128,'8180'],[255,'81ff'],[256,'820100']]) {
    const value = Buffer.concat([hex('04'+len),Buffer.alloc(size,255)]);
    assert.equal(readElement(value).end, value.length);
  }
});

test('OID first combined arc, long subidentifiers and invalid encodings', () => {
  assert.equal(decodeOid(hex('2b6570')), '1.3.101.112');
  assert.equal(decodeOid(hex('883703')), '2.999.3');
  assert.equal(decodeOid(hex('2a8080')), undefined);
  assert.equal(decodeOid(hex('80')), undefined);
  assert.match(decodeOid(hex('2a' + 'ff'.repeat(14) + '01')), /^1[.]2[.][0-9]{25,}$/);
});

test('primitive constraints and definite ancestor bounds', () => {
  for (const data of ['3002020101','3003300200','1000','1100','0100','050101','0200','0202ff80',
    '0a020001','030108','030101','0600','06032b8000','0c01ff','0c02c080','0c03eda080','0c04f4908080',
    '160180','1e01ff','1e02d800','1c0400110000','2203020100','30053080000000','300230800000',
    '0000','3080008100','308020000000','24800201010000','238003020180030200810000']) {
    assert.equal(readElement(hex(data),{ mode:'ber' }).status, I, data);
  }
  assert.equal(readElement(hex('0404000030ff')).status,C);
  assert.equal(readElement(hex('0c04f09f9482')).status,C);
  assert.equal(readElement(hex('3000')).der, 'structural');
  assert.equal(readElement(hex('30023000'), { limits:{maxDepth:1} }).code,'LIMIT_DEPTH');
  assert.equal(readElement(hex('30023000'), { limits:{maxNodes:1} }).code,'LIMIT_NODES');
  const hits = [...scan(hex('30053003020101'))].filter(e => e.kind === 'hit');
  assert.deepEqual(hits.map(e=>e.finding.id),['0:0:7:complete','0:2:7:complete']);
});

test('BER strings, nested EOC, mixed definite lengths, non-DER evidence', () => {
  for (const [data, value] of [['24800401410401420000','4142'],['24082480040000000400',''],
    ['2380030200412304030203400000','034140']]) {
    const input = hex(data);
    const result = readElement(input, { mode:'ber' });
    assert.equal(result.end, input.length);
    assert.equal(Buffer.from(valueBytes(result.node,input)).toString('hex'), value);
    assert.ok(result.reasons.includes('DER_CONSTRUCTED_STRING'));
    assert.equal(readElement(input).status,I);
  }
  assert.equal(readElement(hex('300430800000'),{ mode:'ber' }).end,6);
  assert.equal(readElement(hex('30800201010000'),{ mode:'ber' }).end,7);
});
