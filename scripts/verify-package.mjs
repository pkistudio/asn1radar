// Exercise the packed release from a clean consumer, outside the source tree.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFile, copyFile, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signedPDF } from '../test/fixtures/pdf.mjs';

const npmCli = process.env.npm_execpath;
assert.ok(npmCli, 'Use npm run test:package');
const pkg = JSON.parse(await readFile('package.json', 'utf8'));
const stage = process.argv[2] === '--stage';
const temp = await mkdtemp(join(tmpdir(), 'radar-npm-'));
function npm(cwd, ...args) {
  return execFileSync(process.execPath, [npmCli, ...args], { cwd, encoding: 'utf8' });
}

try {
  const [tar] = JSON.parse(npm(process.cwd(), 'pack', '--ignore-scripts', '--json', '--pack-destination', temp));
  const filename = 'pkistudio-asn1radar-' + pkg.version + '.tgz';
  assert.equal(tar.filename, filename);
  assert.equal(tar.name, '@pkistudio/asn1radar');
  assert.equal(tar.version, pkg.version);
  const files = ['LICENSE', 'README.md', 'package.json'];
  for (const file of await readdir('src', { recursive: true })) {
    if (!file.endsWith('.ts')) continue;
    const base = 'dist/' + file.slice(0, -3).replaceAll('\\', '/');
    files.push(base + '.js', base + '.d.ts');
  }
  assert.deepEqual(tar.files.map(file => file.path).sort(), files.sort());
  const archive = join(temp, filename);
  const data = await readFile(archive);
  const integrity = 'sha512-' + createHash('sha512').update(data).digest('base64');
  assert.equal(integrity, tar.integrity);

  await writeFile(join(temp, 'package.json'), '{"name":"radar-check","private":true,"type":"module"}\n');
  await copyFile('test/fixtures/installed-consumer.mjs', join(temp, 'check.mjs'));
  const install = ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--no-save', '--package-lock=false'];
  // Install the minimal variant first so a previous install cannot mask missing dependencies.
  npm(temp, ...install, '--omit=optional', archive);
  assert.equal((await readdir(join(temp, 'node_modules', '@pkistudio'))).includes('asn1resolver'), false);
  const installed = join(temp, 'node_modules', tar.name);
  assert.deepEqual(await readFile(join(installed, 'LICENSE')), await readFile('LICENSE'));
  assert.equal(JSON.parse(await readFile(join(installed, 'package.json'), 'utf8')).version, pkg.version);
  execFileSync(process.execPath, ['check.mjs', 'minimal'], { cwd: temp });
  for (const kind of ['pkcs7', 'cades']) {
    const {bytes, start, end} = signedPDF(kind);
    const output = execFileSync(process.execPath, [join(installed, pkg.bin.asn1radar),
      'scan', '-', '--profile', 'pki', '--min-confidence', 'medium'], { cwd: temp, input: bytes, encoding: 'utf8' });
    const events = output.trim().split('\n').map(line => JSON.parse(line));
    assert.equal(events.at(-1).discovery.level, 'standard');
    assert.ok(events.some(({finding:f}) => f?.decoded?.encoding === 'hex' &&
      f.start === String(start) && f.end === String(end) &&
      f.candidates.some(c => c.name === 'PKI.ContentInfo' &&
        c.evidence.some(e => e.code === 'CONTENT_TYPE' && e.detail.includes('signedData')))));
  }
  npm(temp, ...install, '--include=optional', archive);
  execFileSync(process.execPath, ['check.mjs', 'full'], { cwd: temp });
  if (stage) {
    await writeFile(join('release-input', 'assets', filename), data, { flag: 'wx' });
  }
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT, 'integrity=' + integrity + '\n');
  }
  console.log('Verified', filename, tar.entryCount, 'files', integrity);
} finally {
  await rm(temp, { recursive: true, force: true });
}
