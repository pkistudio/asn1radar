import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { cert,csr } from '../test/fixtures/mixed.mjs';

const require = createRequire(import.meta.url);
const file = name => readFile(name,'utf8');
const binary = async name => (await readFile(name)).toString('base64');
async function bundle(entry, constants={}) {
  const result = await build({
    entryPoints:['web/'+entry+'.ts'], bundle:true, write:false, minify:true, format:'iife',
    platform:'browser', target:['es2022'], charset:'utf8', legalComments:'none',
    define:Object.fromEntries(Object.entries(constants).map(([k,v])=>[k,JSON.stringify(v)])),
  });
  return result.outputFiles[0].text.trim();
}
const worker = await bundle('worker');
const script = await bundle('app',{
  __RADAR_WORKER__:worker,
  __CERT__:cert.toString('base64'),__CSR__:csr.toString('base64'),
  __RADAR_SCHEMA__:await file('test/fixtures/radar.asn1'),
  __VERSION__:JSON.parse(await file('package.json')).version,
});
const inter = 'node_modules/@fontsource-variable/inter';
const mono = 'node_modules/@fontsource/ibm-plex-mono';
const icon = require.resolve('@pkistudio/dereditor/pkistudio.ico');
const css = (await file('web/style.css'))
  .replace('__INTER__',await binary(inter+'/files/inter-latin-wght-normal.woff2'))
  .replace('__MONO__',await binary(mono+'/files/ibm-plex-mono-latin-500-normal.woff2'));
const notices = (await Promise.all([
  file('LICENSE'),
  ...[inter,mono,'node_modules/@pkistudio/dereditor'].map(p=>file(p+'/LICENSE')),
])).join('\n\n');
if (/<\/script/i.test(script) || /<\/style/i.test(css)) throw new Error('Unexpected HTML delimiter');
const html = (await file('web/index.html')).replace('__ICON__',await binary(icon))
  .replace('__HASH__',createHash('sha256').update(script).digest('base64'))
  .replace('__LICENSES__',()=>notices.replaceAll('&','&amp;').replaceAll('<','&lt;'))
  .replace('__STYLE__',()=>css)
  .replace('__SCRIPT__',()=>script);
await mkdir('site',{recursive:true});
await writeFile('site/index.html',html);
console.log('Self-contained site/index.html · '+Buffer.byteLength(html)+' bytes');
