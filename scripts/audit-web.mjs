import { strict as assert } from 'node:assert';
import { readFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';

assert.deepEqual(await readdir('site'),['index.html'],'Only the self-contained page can be published');
const html=await readFile('site/index.html','utf8');
const script=html.match(/<script>([\s\S]+?)<\/script>/)?.[1];
assert.ok(script,'Missing application script');
const hash=createHash('sha256').update(script).digest('base64');
for (const rule of ["default-src 'none'","script-src 'sha256-"+hash+"'","connect-src 'none'",
  "worker-src blob:","form-action 'none'","base-uri 'none'","object-src 'none'"]) {
  assert.ok(html.includes(rule),'Missing or outdated CSP directive '+rule);
}
const networkOrPersistence=/\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts|indexedDB|localStorage|sessionStorage)\b/;
assert.equal(networkOrPersistence.exec(script)?.[0],undefined,'Unexpected network or storage API in application');
assert.equal(/<(?:link|script|img|iframe)\b[^>]*\b(?:href|src)=["'](?!data:)/i.test(html),false,'Unexpected external asset');
assert.ok(!html.includes('__SCRIPT__') && !html.includes('__RADAR_WORKER__'),'Unresolved build placeholders');
console.log('Single-file distribution, CSP hash, external resources and storage audit passed');
