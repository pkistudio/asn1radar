// Public, self-signed test documents from the v0.2.0 browser verification.
// Only these exact files are supported by this fixture reader.
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const fixtures = {
  pkcs7: {
    subfilter: 'adbe.pkcs7.detached', start: 72238, length: 1622,
    pdfHash: '3bc2dd96ea8e8a643b265436e633f6a27a2650cdcbbc1662062a54c75f1077a7',
    cmsHash: 'aedf7c526c8bf0baa04e498ce8fffbb4583000efe896b59440bcb172eb5a9f77',
  },
  cades: {
    subfilter: 'ETSI.CAdES.detached', start: 72331, length: 1544,
    pdfHash: '9b4d38306dbd8d7e9d1faf0fadfb4844a7ab1bd8e7fbcd33c4d90fe7642879c5',
    cmsHash: 'cbcba9e1fe3e623a59af99d077a294369055d2ebb2602d15b37f40c4f177e125',
  },
};

export function signedPDF(kind) {
  const {subfilter, start, length, pdfHash, cmsHash} = fixtures[kind];
  const name = 'signed-' + kind + '.pdf';
  const bytes = readFileSync(new URL('./pdf/' + name, import.meta.url));
  assert.equal(sha256(bytes), pdfHash);
  assert.ok(bytes.includes('/SubFilter /' + subfilter));
  assert.equal(bytes.indexOf('/Contents <') + '/Contents <'.length, start);
  const end = start + length * 2;
  const cms = Buffer.from(bytes.toString('ascii', start, end), 'hex');
  assert.equal(sha256(cms), cmsHash);
  assert.match(bytes.toString('ascii', end, bytes.indexOf('>', end)), /^0+$/);
  return {name, bytes, start, end, cms};
}
