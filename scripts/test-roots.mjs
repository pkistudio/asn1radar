import { rootCertificates } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import assert from 'node:assert/strict';
import { compileSchema, decodeFinding, discoverStream, scan } from '../dist/index.js';

// Public CA certificates shipped with Node. No system trust store, files or network.
const schema = compileSchema({profile:'pki'});
const totals = {};
let encodedChecks = 0;
for (const pem of rootCertificates) {
  const cert = new X509Certificate(pem);
  const key = cert.publicKey.export({type:'spki',format:'der'});
  const hits = [...scan(cert.raw,{schema,includeBytes:true})].filter(e=>e.kind==='hit');
  for (const [type,bytes] of [['PKI.Certificate',cert.raw],['PKI.SubjectPublicKeyInfo',key]]) {
    const match = hits.find(hit=>bytes.equals(hit.bytes))?.finding.candidates.find(c=>c.name===type);
    assert.ok(match, 'Missing '+type+' in '+cert.fingerprint256);
    const counts = totals[type] ??= {high:0,medium:0,low:0};
    counts[match.confidence]++;
  }
  for (const level of ['standard','deep']) {
    const body = level === 'standard' ? cert.raw : Buffer.concat([Buffer.of(0x89,0xff),cert.raw,Buffer.of(0)]);
    const source = Buffer.from('<'+body.toString('hex')+'>\n"'+body.toString('base64').match(/.{1,64}/g).join('\r\n')+'"');
    const events = await Array.fromAsync(discoverStream([{kind:'bytes',bytes:source}],{schema,level}));
    assert.equal(events.at(-1).coverage,'normal');
    for (const encoding of ['hex','base64']) {
      for (const [name,bytes] of [['PKI.Certificate',cert.raw],['PKI.SubjectPublicKeyInfo',key]]) {
        const found = events.some(({finding:f})=>f?.decoded?.encoding===encoding &&
          f.candidates.some(c=>c.name===name) &&
          bytes.equals(decodeFinding(source.subarray(Number(f.start),Number(f.end)),f)));
        assert.ok(found, 'Missing '+level+' '+encoding+' '+name+' in '+cert.fingerprint256);
        encodedChecks++;
      }
    }
  }
}
assert.ok(rootCertificates.length);
console.log(JSON.stringify({node:process.version,certificates:rootCertificates.length,totals,encodedChecks}));
