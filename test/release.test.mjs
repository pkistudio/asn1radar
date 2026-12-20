import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signedPDF } from './fixtures/pdf.mjs';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');

test('stage the tested HTML, public samples and reference inputs without publishing', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'radar-release-'));
  t.after(() => rm(tmp, {recursive:true, force:true}));
  const dest = join(tmp, 'staging');
  const output = join(tmp, 'outputs');
  const env = {...process.env, GITHUB_OUTPUT:output, RELEASE_BASE_SHA:''};
  const stage = () => execFileSync(process.execPath, ['scripts/stage-release.mjs',dest],
    {env, stdio:'pipe', encoding:'utf8'});
  stage();
  assert.throws(stage, /EEXIST/);
  const load = file => readFile(join(dest,file));
  const version = JSON.parse(await readFile('package.json','utf8')).version;
  const html = await readFile('site/index.html');
  assert.deepEqual(await readdir(join(dest,'site')), ['index.html']);
  assert.deepEqual(await load('site/index.html'),html);
  assert.deepEqual(await load('offline/LICENSE'),await readFile('LICENSE'));
  const notes = (await load('notes.md')).toString();
  assert.ok(notes.includes('/blob/'+version+'/README.md'));
  assert.ok(notes.includes('pkistudio-asn1radar-'+version+'.tgz'));
  assert.equal(await readFile(output,'utf8'), 'version='+version+'\nprevious=\nsha='+digest(html)+'\n');
  for (const file of ['offline/README-ja.txt','samples/README-ja.txt','benchmarks/README-ja.txt','notes.md']) {
    const text = (await load(file)).toString();
    assert.ok(text.includes('v'+version));
    assert.ok(!text.includes('{{version}}'));
  }
  assert.deepEqual((await readdir(join(dest,'assets'))).sort(),
    ['encoded-fields.txt','signed-cades.pdf','signed-pkcs7.pdf']);
  for (const kind of ['pkcs7','cades']) {
    const {name, bytes, cms} = signedPDF(kind);
    for (const dir of ['assets','samples','benchmarks']) assert.deepEqual(await load(dir+'/'+name),bytes);
    assert.deepEqual(await load('samples/reference/signed-'+kind+'.p7s'),cms);
  }
  assert.deepEqual(await load('samples/encoded-fields.txt'), await load('assets/encoded-fields.txt'));
  assert.equal(digest(await load('assets/encoded-fields.txt')),
    'c4ee86f0b068925173b3847b0561c557e2a7795975d981fa98f39525887ae953');
  // Historical browser measurements are meaningful only for the same input bytes.
  const reference = {
    'random-4MiB.bin':'4966e5113cdb49adc643ed3fc08ce0bb5b2b0cc72ac876ab482c4e7cbb266657',
    'sparse-4MiB.bin':'1db850632915333dc80a9753403ddcacbf8f221fbaaa832f43ca756b7633ad2a',
    'log-4MiB.txt':'cf8990849008b9f6649375f44e90006784280d2b2e4bea2cf2e0ba9ac0a9f0ce',
    'base64-heavy-4MiB.bin':'4330448ce1662ec1acc69f9ab52e6d3ae0444e6e3bd0d9882d0ab3a598d6e786',
    'hex-heavy-4MiB.bin':'5ad5bf1dff2686c2d0d0e897916732f6a1a6ce7b6d21ade6e8c97461e0200e12',
    'many-cms-128.txt':'c149c7f8e335a5a38701caa851237406ccc97c7c4c443ff8f76735a87cf2cedc',
  };
  for (const [name,hash] of Object.entries(reference)) {
    assert.equal(digest(await load('benchmarks/'+name)),hash,name);
  }
});
