import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const text = file => readFile(file, 'utf8');

test('the public npm contract matches the license, repository and locked package', async () => {
  const pkg = JSON.parse(await text('package.json'));
  const lock = JSON.parse(await text('package-lock.json'));
  assert.equal(pkg.name, '@pkistudio/asn1radar');
  assert.equal(pkg.license, 'MIT');
  assert.match(await text('LICENSE'), /^MIT License\n/);
  assert.equal(pkg.repository.url, 'git+https://github.com/pkistudio/asn1radar.git');
  assert.equal(pkg.publishConfig.registry, 'https://registry.npmjs.org/');
  assert.equal(pkg.publishConfig.access, 'public');
  assert.ok(!pkg.private);
  assert.deepEqual(pkg.files, ['dist']);
  assert.equal(lock.version, pkg.version);
  for (const key of ['name','version','license','optionalDependencies']) {
    assert.deepEqual(lock.packages[''][key], pkg[key]);
  }
  assert.equal(pkg.bin.asn1radar, './dist/cli.js');
  assert.deepEqual(Object.keys(pkg.exports).sort(), ['.', './resolver', './sifter']);
});

test('npm publishing follows verified delivery and keeps OIDC out of product build steps', async () => {
  const pages = await text('.github/workflows/pages.yml');
  const npm = await text('.github/workflows/npm-publish.yml');
  assert.match(pages, /^  workflow_call:$/m);
  assert.doesNotMatch(pages, /^  (push|pull_request):/m);
  assert.match(pages, /tag-prefix: ''/);
  assert.match(pages, /test "\$TESTED" = "\$STAGED"/);
  assert.match(npm, /uses: \.\/\.github\/workflows\/pages.yml/);
  const refs = [...(pages + npm).matchAll(/uses: pkistudio\/managedrules\/[^@\s]+@([a-f0-9]{40})/g)];
  assert.equal(refs.length, 4);
  assert.equal(new Set(refs.map(match => match[1])).size, 1);
  const [prerequisites, publish] = npm.split('\n  publish:\n');
  assert.match(prerequisites, /outputs.version == '0\.2\.3'/);
  assert.match(prerequisites, /"\$CONFIRMATION" != "NPM_RELEASE"/);
  assert.match(publish, /github.repository == 'pkistudio\/asn1radar' && github.ref == 'refs\/heads\/main'/);
  assert.match(publish, /github.event_name == 'push' && needs.delivery.result == 'success'/);
  assert.match(publish, /outputs.release-url != '' && needs.delivery.outputs.commit == github.sha/);
  assert.match(publish, /outputs.previous != needs.delivery.outputs.version/);
  assert.match(publish, /outputs.version != '0\.2\.3'/);
  assert.match(publish, /github.event_name == 'workflow_dispatch' && needs.recover.result == 'success'/);
  assert.match(publish, /environment:\s+name: npm/);
  assert.match(publish, /contents: read\s+id-token: write/);
  assert.match(publish, /uses: pkistudio\/managedrules\/actions\/publish-npm@/);
  assert.doesNotMatch(publish, /run:|checkout|contents: write/);
  assert.doesNotMatch(npm + pages, /NPM_TOKEN|NODE_AUTH_TOKEN|pull_request_target:|secrets\./);
});
