import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { cert } from './fixtures/mixed.mjs';
import { content, pdfLike, pdfPrefix } from './fixtures/encoded.mjs';
import { examples } from './fixtures/unknown.mjs';

const run = (args,input,cwd)=>spawnSync(process.execPath,[resolve('dist/cli.js'),...args],{input,cwd,encoding:'utf8'});
const events = r => r.stdout.trim().split(/\r?\n/).map(s=>JSON.parse(s));
const temporary = t => {
  const dir=mkdtempSync(join(tmpdir(),'radar test-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
};
const sample=Buffer.from('aabb3006020101020103ff300302017f','hex');

test('the compiled CLI and core can identify a certificate without optional packages', t=>{
  const dir=temporary(t);
  cpSync('dist',join(dir,'dist'),{recursive:true});
  cpSync('package.json',join(dir,'package.json'));
  const r=spawnSync(process.execPath,['--no-global-search-paths','dist/cli.js','scan','-','--profile','pki'],
    {cwd:dir,input:cert,encoding:'utf8'});
  assert.equal(r.status,0,r.stderr);
  const root=events(r).find(e=>e.finding?.start==='0');
  assert.equal(root.finding.candidates[0].name,'PKI.Certificate');
});

test('discovery levels report source positions and extract decoded TLVs without collisions', t=>{
  const dir=temporary(t);
  const options=['scan','-','--profile','pki','--min-confidence','medium'];
  const r=run([...options,'--extract-dir','out'],pdfLike,dir);
  assert.equal(r.status,0,r.stderr);
  const result=events(r);
  assert.equal(result.at(-1).discovery.level,'standard');
  assert.equal(result.at(-1).bytesRead,String(pdfLike.length));
  const f=result.find(e=>e.finding?.decoded?.start==='0').finding;
  assert.equal(f.start,String(pdfPrefix.length));
  assert.equal(f.decoded.encoding,'hex');
  assert.deepEqual(readFileSync(join(dir,'out','0-'+f.start+'-'+f.end+'-hex.der')),content);
  assert.doesNotMatch(r.stdout,/"bytes":|302306092a864886/i);
  const fast=events(run([...options,'--level','fast'],pdfLike,dir));
  assert.equal(fast.at(-1).discovery.hits,'0');
  const wrapped=Buffer.from(Buffer.concat([Buffer.of(0x99),cert]).toString('base64'));
  const deep=events(run([...options,'--level','deep','--extract-dir','out'],wrapped,dir));
  const certHit=deep.find(e=>e.finding?.candidates[0]?.name==='PKI.Certificate').finding;
  assert.equal(certHit.decoded.start,'1');
  assert.deepEqual(readFileSync(join(dir,'out','0-1-'+wrapped.length+'-base64.der')),cert);
  const ids=new Set(deep.filter(e=>e.kind==='hit').map(e=>e.finding.id));
  assert.ok(deep.some(e=>e.kind==='relation'));
  for (const e of deep.filter(e=>e.kind==='relation')) assert.ok(ids.has(e.parentId)&&ids.has(e.childId));
  assert.equal(run(['scan','-','--level','raw'],sample,dir).status,2);
  assert.equal(run(['scan','-','--max-element-bytes','16'],pdfLike,dir).status,3);
});

test('binary stdin, file paths with spaces, CRLF schema, summary and no accidental output files', t=>{
  const dir = temporary(t);
  writeFileSync(join(dir,'mixed file.bin'),sample);
  writeFileSync(join(dir,'custom.asn1'),'M DEFINITIONS ::= BEGIN\r\nP ::= SEQUENCE { x INTEGER, y INTEGER }\r\nEND\r\n');
  const r=run(['scan','-','--mode','der','--roots','sequence','--format','ndjson'],sample,dir);
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stderr,'');
  assert.deepEqual(events(r).map(e=>e.kind),['hit','hit','summary']);
  assert.equal(events(r).at(-1).bytesRead,'16');
  assert.equal(run(['scan','mixed file.bin'],undefined,dir).stdout, r.stdout);
  const s=run(['scan','mixed file.bin','--schema','custom.asn1','--min-confidence','medium'],undefined,dir);
  assert.equal(s.status,0,s.stderr);
  assert.equal(events(s)[0].finding.candidates[0].name,'M.P');
  assert.equal(events(s).at(-1).emitted,'1');
  assert.equal(events(s).at(-1).hits,'2');
  assert.deepEqual(readdirSync(dir).sort(),['custom.asn1','mixed file.bin']);
});

test('extraction preserves local bytes and never overwrites, including partial data', t=>{
  const dir=temporary(t);
  const args = ['scan','-','--profile','pki','--min-confidence','medium','--extract-dir','out'];
  const r = run(args,cert,dir);
  assert.equal(r.status,0,r.stderr);
  assert.deepEqual(readFileSync(join(dir,'out','0-0-221.der')),cert);
  assert.doesNotMatch(r.stdout,/"bytes"|example\.test|MIHaMI/);
  assert.equal(run(args,cert,dir).status,1);
  const partial=run(['scan','-','--partials','--extract-dir','parts'],sample.subarray(2,7),dir);
  assert.equal(events(partial)[0].finding.status,'partial');
  assert.equal(readdirSync(join(dir,'parts')).length,0);
});

test('CLI error classes and limited coverage', t=>{
  const dir=temporary(t);
  assert.equal(run(['scan','-'],Buffer.alloc(0),dir).status,0);
  assert.equal(run(['scan','not-here.bin'],undefined,dir).status,1);
  for(const opts of [['--mode','abc'],['--profile','x'],['--roots','schema'],['--max-depth','0'],['--unknown']])
    assert.equal(run(['scan','-',...opts],sample,dir).status,2);
  const r = run(['scan','-','--max-depth','1'],Buffer.from('30023000','hex'),dir);
  assert.equal(r.status,3);
  assert.equal(events(r).at(-1).coverage,'limited');
});

test('CLI infer writes reloadable definitions and reports without modifying input',t=>{
  const dir=temporary(t);
  const bytes=Buffer.concat(examples());
  writeFileSync(join(dir,'samples.bin'),bytes);
  const r = run(['infer','samples.bin','--out','proposals.asn1','--report','report.json'],undefined,dir);
  assert.equal(r.status,0,r.stderr);
  const report = JSON.parse(readFileSync(join(dir,'report.json'),'utf8'));
  assert.equal(report.proposals[0].matched,2);
  const again = run(['scan','samples.bin','--schema','proposals.asn1'],undefined,dir);
  assert.equal(events(again).at(-1).hits,'12');
  assert.deepEqual(readFileSync(join(dir,'samples.bin')),bytes);
});
