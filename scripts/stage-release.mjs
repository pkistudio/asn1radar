// Stage only named public inputs. Packaging and publication run in managedrules.
import {strict as assert} from 'node:assert';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {appendFile, mkdir, readFile, readdir, writeFile} from 'node:fs/promises';
import {dirname, join} from 'node:path';
import {example} from '../web/data.ts';
import {cert, csr, makeInput} from '../test/fixtures/mixed.mjs';
import {examples} from '../test/fixtures/unknown.mjs';
import {signedPDF} from '../test/fixtures/pdf.mjs';
import {benchmarkInputs} from '../bench/release-inputs.mjs';

const target = process.argv[2] || 'release-input';
const text = path => readFile(path, 'utf8');
const versionOf = json => {
  const {version} = JSON.parse(json);
  assert.equal(typeof version, 'string');
  assert.match(version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
  return version;
};
const version = versionOf(await text('package.json'));
const lock = JSON.parse(await text('package-lock.json'));
assert.equal(lock.version, version);
assert.equal(lock.packages[''].version, version);
const base = process.env.RELEASE_BASE_SHA;
let previous = '';
if (base && !/^0{40}$/.test(base)) {
  assert.match(base, /^[a-f0-9]{40}$/);
  previous = versionOf(execFileSync('git', ['show', base + ':package.json'], {encoding:'utf8'}));
}

assert.deepEqual(await readdir('site'), ['index.html']);
const html = await readFile('site/index.html');
assert.ok(html.includes('class="version">v' + version + '</button>'), 'Rebuild the HTML before staging');
const hash = createHash('sha256').update(html).digest('hex');

// A new directory prevents an old file from leaking into a subsequent release.
await mkdir(target);
async function put(path, data) {
  const output = join(target, path);
  await mkdir(dirname(output), {recursive:true});
  await writeFile(output, data, {flag:'wx'});
}
async function render(name) {
  return (await text('docs/release/' + name)).replaceAll('{{version}}', version);
}
await put('site/index.html', html);
await put('offline/LICENSE', await readFile('LICENSE'));
await put('offline/guide.ja.md', await readFile('docs/guide.ja.md'));
await put('offline/README-ja.txt', await render('offline-ja.txt'));
await put('samples/README-ja.txt', await render('samples-ja.txt'));
await put('benchmarks/README-ja.txt', await render('benchmarks-ja.txt'));
await put('benchmarks/timing.csv', (await text('bench/timing-v0.2.0.csv')).replace(/\r?\n/g, '\r\n'));
await put('notes.md', await render('notes.md'));

const schema = await text('test/fixtures/radar.asn1');
const fixtures = {cert:cert.toString('base64'), csr:csr.toString('base64'), schema};
for (const id of ['pki', 'pairs', 'ber', 'unknown', 'encoded']) {
  const {data} = example(id, fixtures);
  const bytes = Buffer.from(await data.blob.arrayBuffer());
  if (id === 'encoded') {
    await put('samples/' + data.name, bytes);
    await put('assets/' + data.name, bytes);
  } else {
    await put('samples/more/' + (id === 'ber' ? 'truncated.ber' : data.name), bytes);
  }
}
await put('samples/more/radar.asn1', schema);
await put('samples/more/records.bin', Buffer.concat(examples()));
await put('samples/more/indefinite.ber', Buffer.from('308030800402000000000000', 'hex'));
await put('samples/more/mixed.bin', makeInput());

const pkcs7 = signedPDF('pkcs7');
for (const {name, bytes, cms} of [pkcs7, signedPDF('cades')]) {
  for (const dir of ['samples', 'benchmarks', 'assets']) await put(dir + '/' + name, bytes);
  await put('samples/reference/' + name.replace('.pdf', '.p7s'), cms);
}
for (const [name, bytes] of Object.entries(benchmarkInputs(pkcs7.cms))) {
  await put('benchmarks/' + name, bytes);
}

if (process.env.GITHUB_OUTPUT) {
  await appendFile(process.env.GITHUB_OUTPUT, 'version=' + version + '\nprevious=' + previous + '\nsha=' + hash + '\n');
}
console.log('Staged ASN.1 Radar v' + version, target, hash);
