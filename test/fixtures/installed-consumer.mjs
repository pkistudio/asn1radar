// Copied to an isolated npm consumer by scripts/verify-package.mjs.
import assert from 'node:assert/strict';
import { discoverStream } from '@pkistudio/asn1radar';
const bytes = new TextEncoder().encode('record="MAMCAQE="');
const events = await Array.fromAsync(discoverStream([{kind:'bytes', bytes}], {includeBytes:true}));
assert(events.some(e => e.kind === 'hit' && e.finding.decoded?.encoding === 'base64'
  && Buffer.from(e.bytes).toString('hex') === '3003020101'));
if (process.argv[2] === 'full') {
  const {createResolver} = await import('@pkistudio/asn1radar/resolver');
  const {createSifter} = await import('@pkistudio/asn1radar/sifter');
  assert.equal(createResolver, createSifter);
  const compare = createResolver({sources:['Demo DEFINITIONS ::= BEGIN Counter ::= SEQUENCE { value INTEGER } END']});
  assert.equal(compare(Buffer.from('3003020101','hex'))[0].typeName, 'Counter');
}
