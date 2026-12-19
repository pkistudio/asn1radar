import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileSchema, scan } from '../dist/index.js';

const source = readFileSync(new URL('./fixtures/radar.asn1',import.meta.url),'utf8');
const radar = compileSchema({sources:[{name:'radar.asn1',text:source}]});
const text = (body,module='T') => module + ' DEFINITIONS EXPLICIT TAGS ::= BEGIN ' + body + ' END';
const custom = body => compileSchema({sources:[{name:'custom.asn',text:text(body)}]});
const hex = s=>Buffer.from(s,'hex');
const read = (schema,data,opts={}) => [...scan(hex(data), {schema,roots:'schema',...opts})].find(e=>e.finding?.start===0n)?.finding;
const names = (schema,data,opts) => read(schema,data,opts)?.candidates.map(c=>c.name) ?? [];

test('a structural tie remains ambiguous and is ranked deterministically', () => {
  const result = read(radar,'3006020101020103');
  assert.deepEqual(result.candidates.map(c=>c.name),['RadarTest.Pair','RadarTest.Range']);
  for (const c of result.candidates) {
    assert.equal(c.score,0.7);
    assert.equal(c.confidence,'medium');
    assert.deepEqual(c.ambiguities,['INDISTINGUISHABLE_SHAPE']);
  }
  assert.deepEqual(names(radar,'300302017f'),[]);
  assert.deepEqual(radar.modules,['RadarTest']);
  assert.equal(radar.acceptsStart(48),true);
  assert.equal(radar.acceptsStart(2),false);
});

test('integer range, byte size, default omission and explicit wrapper', () => {
  assert.deepEqual(names(radar,'30060201070401aa'),['RadarTest.Sample']);
  assert.deepEqual(names(radar,'30090201070401aa0101ff'),['RadarTest.Sample']);
  assert.deepEqual(names(radar,'300b0201070401aaa0030c0141'),['RadarTest.Sample']);
  for(const s of ['30050201070400','3007020201000401aa','30060201ff0401aa',
    '30090201070401aa010100','300e0201070401aaa0060c01410c0142','30030401aa','30080201070401aa0500'])
    assert.deepEqual(names(radar,s),[],s);
});

test('SET OF ordering differs from SET ordering, a present default is BER only', () => {
  const schema = custom('Items ::= SET OF INTEGER Flag ::= SEQUENCE { b BOOLEAN DEFAULT FALSE } Required ::= SEQUENCE { b BOOLEAN }');
  const set = '3106020102020101', flag = '3003010100';
  assert.deepEqual(names(schema,set),[]);
  assert.deepEqual(names(schema,set,{mode:'ber'}),['T.Items']);
  assert.equal(read(schema,set,{mode:'ber'}).der,'nonDer');
  assert.deepEqual(names(schema,flag),['T.Required']);
  assert.deepEqual(names(schema,flag,{mode:'ber'}),['T.Flag','T.Required']);
  const fields = custom('Fields ::= SET { x OCTET STRING, y INTEGER }');
  assert.deepEqual(names(fields,'31060201010401aa'),['T.Fields']);
  assert.deepEqual(names(fields,'31060401aa020101'),[]);
  assert.deepEqual(names(fields,'31060401aa020101',{mode:'ber'}),['T.Fields']);
});

test('IMPLICIT content rules, tags beyond 30, CHOICE and recursive sequence matching', () => {
  const schema = custom('Alias ::= INTEGER Val ::= CHOICE { small [1] IMPLICIT Alias, label [31] EXPLICIT UTF8String } List ::= SEQUENCE OF Val');
  assert.deepEqual(names(schema,'810100'),['T.Val']);
  assert.deepEqual(names(schema,'81020001'),[]);
  assert.deepEqual(names(schema,'bf1f030c0141'),['T.Val']);
  assert.deepEqual(names(schema,'bf20030c0141'),[]);
  assert.equal(read(schema,'bf20030c0141'),undefined);
  assert.deepEqual(names(schema,'3009810101bf1f030c0141'),['T.List']);
  assert.deepEqual(names(schema,'3006810101020101'),[]);
  assert.deepEqual(names(custom('B ::= [1] IMPLICIT BOOLEAN'),'810101'),[]);
  assert.deepEqual(names(custom('U ::= [2] IMPLICIT UTF8String'),'8201ff'),[]);
  assert.deepEqual(names(custom('C ::= [4] IMPLICIT OCTET STRING (SIZE (2))'),'a406040141040142',{mode:'ber'}),['T.C']);
});

test('local imports, same name across modules, index vs exhaustive matching', () => {
  const sources = [
    {name:'a.asn',text:text('X ::= INTEGER','A')},
    {name:'b.asn',text:text('IMPORTS X FROM A; Y ::= SEQUENCE { a X OPTIONAL, b X }','B')},
    {name:'c.asn',text:text('X ::= INTEGER (-4..4) Top ::= CHOICE { y B.Y, z NULL }','C')},
  ];
  const a=compileSchema({sources}), b=compileSchema({sources,useIndex:false});
  assert.deepEqual(names(a,'020103'),['A.X','C.X']);
  assert.deepEqual(names(a,'3003020104'),['B.Y','C.Top']);
  for(const s of ['3003020104','3006020103020103','020103','020108','0201ff','0500','040100'])
    assert.deepEqual(a.resolve(hex(s)),b.resolve(hex(s)));
});

test('no silent acceptance of invalid constraints, imports, cycles or unsupported syntax', () => {
  for(const body of ['Missing ::= Lost','Loop ::= Loop','A ::= SEQUENCE { n B } B ::= A','T ::= INTEGER (4..2)',
    'X ::= BIT STRING (SIZE (3))', 'X ::= [0] IMPLICIT CHOICE { a INTEGER }',
    'X ::= OCTET STRING X ::= NULL','X ::= SEQUENCE { n BOOLEAN DEFAULT 1 }','X ::= SEQUENCE { n INTEGER, n INTEGER }',
    'X ::= INTEGER @','X {Y} ::= SEQUENCE {}']) {
    assert.throws(()=>custom(body),/INVALID_SCHEMA: custom.asn:1:\d+ /,body);
  }
  assert.throws(()=>compileSchema({sources:[{name:'bad.asn',text:'A DEFINITIONS AUTOMATIC TAGS ::= BEGIN A ::= NULL END'}]}),/AUTOMATIC/);
  assert.throws(()=>compileSchema({sources:[{name:'other.asn1',text:text('Certificate ::= INTEGER','PKI')}],profile:'pki'}),/Duplicate type/);
});

test('unknown types and type budgets never become high confidence', () => {
  const open = read(custom('Open ::= SEQUENCE { v ANY }'),'3003020101');
  assert.equal(open.candidates[0].match,'compatible');
  assert.equal(open.der,'structural');
  const events = [...scan(hex('3006020101020103'),{schema:radar,limits:{maxTypes:1}})];
  assert.equal(events.at(-1).coverage,'limited');
  assert.ok(events.some(e=>e.code==='LIMIT_TYPES'));
  assert.ok(events[0].finding.candidates[0].ambiguities.includes('LIMIT_TYPES'));
  assert.equal(events[0].finding.der,'structural');
});
