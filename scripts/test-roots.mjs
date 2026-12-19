import { rootCertificates } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import assert from 'node:assert/strict';
import { compileSchema, scan } from '../dist/index.js';

// Public CA certificates shipped with Node. No system trust store, files or network.
const schema = compileSchema({profile:'pki'});
const totals = {};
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
}
assert.ok(rootCertificates.length);
console.log(JSON.stringify({node:process.version,certificates:rootCertificates.length,totals}));
