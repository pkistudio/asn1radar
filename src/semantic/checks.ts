import type { Evidence } from '../types.js';
import { integer } from '../schema/matcher.js';
import type { TlvNode } from '../tlv/reader.js';
import { valueBytes, readElement } from '../tlv/reader.js';
import { decodeOid, compareBytes } from '../tlv/primitive.js';
import { OIDS } from './profile.js';

function universal(node: TlvNode | undefined, tag: number) {
  return node?.tagClass === 'universal' && node.tagNumber === tag;
}
function instant(n: TlvNode, bytes: Uint8Array) {
  const utc = n.tagNumber === 23;
  if (n.constructed || n.contentEnd - n.contentStart !== (utc ? 13 : 15)) return;
  let time = String.fromCharCode(...valueBytes(n,bytes));
  if (!/^\d+Z$/.test(time)) return;
  if (utc) time = (Number(time.slice(0,2)) >= 50 ? '19' : '20') + time;
  const year = Number(time.slice(0,4));
  if (!utc && year < 2050) return;
  const month = Number(time.slice(4,6)), day = Number(time.slice(6,8));
  const hour = Number(time.slice(8,10)), minute = Number(time.slice(10,12)), second = Number(time.slice(12,14));
  const t = new Date(Date.UTC(year,month-1,day,hour,minute,second));
  if (t.getUTCFullYear() !== year || t.getUTCMonth() !== month-1 || t.getUTCDate() !== day ||
      hour>23 || minute>59 || second>59) return;
  return t.getTime();
}

export interface Assessment {
  evidence: Evidence[];
  identified: boolean;
  related: boolean;
  unknown: boolean;
  failed: boolean;
}

export function assessPki(name: string, root: TlvNode, bytes: Uint8Array): Assessment | undefined {
  const out: Assessment = { evidence:[], identified:false, related:false, unknown:false, failed:false };
  function note(result: Evidence['result'], code: string, path: string, detail: string) {
    out.evidence.push({ result,code,path,detail });
    if (result === 'fail') out.failed = true;
    if (result === 'unknown') out.unknown = true;
  }
  function check(ok: boolean, code: string, path: string, detail: string) {
    note(ok ? 'pass':'fail',code + (ok ? '_OK':'_INVALID'),path,detail);
  }
  const value = (n: TlvNode) => valueBytes(n,bytes);
  const oid = (n: TlvNode) => decodeOid(value(n)) ?? '';
  const encoded = (n: TlvNode) => bytes.subarray(n.start,n.end);

  function algorithm(n: TlvNode, path: string, use?: 'signature' | 'public') {
    const [id,param] = n.children;
    const code = oid(id), rule = OIDS[code];
    if (!rule) {
      note('unknown','OID_UNKNOWN',path + '.algorithm','Unregistered algorithm OID');
      return;
    }
    note('pass','OID_KNOWN',path + '.algorithm',rule.name + ' (' + code + ') · ' + rule.ref);
    if (use && rule.use !== 'both' && rule.use !== use)
      note('fail','ALGORITHM_CONTEXT',path,'Unexpected algorithm for ' + use);
    if (rule.params === 'pss') {
      if (param && !universal(param,16) || !param && use === 'signature')
        note('fail','PARAMETERS_INVALID',path,'Expected RSASSA-PSS-params');
      else note('unknown','PSS_UNCHECKED',path,'PSS parameter constraints not inspected');
    } else {
      const ok = rule.params === 'absent' ? !param :
        rule.params === 'null' ? universal(param,5) :
        rule.params === 'either' ? !param || universal(param,5) :
        rule.params === 'curve' && universal(param,6);
      check(ok,'PARAMETERS',path + '.parameters','Parameter rule · ' + rule.params);
      out.identified ||= ok;
    }
    return rule;
  }
  function publicKey(n: TlvNode, path: string) {
    const [alg,bits] = n.children;
    const rule = algorithm(alg,path + '.algorithm','public');
    const key = value(bits);
    const p = path + '.subjectPublicKey';
    if (!rule) return;
    let valid: boolean | undefined;
    if (rule.keyBytes !== undefined) valid = key.length === rule.keyBytes + 1;
    else if (rule.params === 'curve') {
      const curve = alg.children[1];
      const c = universal(curve,6) ? OIDS[oid(curve)] : undefined;
      if (c?.use === 'curve' && c.keyBytes) {
        note('pass','NAMED_CURVE',path,c.name);
        valid = key[1] === 4 ? key.length === 2*c.keyBytes + 2 :
          (key[1] === 2 || key[1] === 3) && key.length === c.keyBytes + 2;
      } else note('unknown','CURVE_UNKNOWN',p,'Unresolved named curve');
    } else if (rule.name === 'rsaEncryption' || rule.name === 'RSASSA-PSS') {
      const parsed = readElement(key.subarray(1), { limits:{maxDepth:3,maxNodes:4} });
      valid = parsed.status === 'complete' && parsed.end === key.length - 1 && universal(parsed.node,16) &&
        parsed.node.children.length === 2 && parsed.node.children.every(child =>
          universal(child,2) && integer(valueBytes(child,key.subarray(1))) > 0n);
    }
    if (valid !== undefined) {
      check(valid && key[0] === 0,'KEY_FORMAT',p,rule.name + ' · ' + (key.length-1) + ' octets');
      out.related ||= valid && key[0] === 0;
    } else if (!out.failed) note('unknown','KEY_UNCHECKED',p,'Unresolved key format');
  }
  function signature(alg: TlvNode, bits: TlvNode) {
    const rule = algorithm(alg,'$.signatureAlgorithm','signature');
    const data = value(bits);
    check(data.length > 1 && data[0] === 0 && (!rule?.signatureBytes || data.length === rule.signatureBytes+1),
      'SIGNATURE_FORMAT','$.signature','Encoded signature BIT STRING');
  }
  function directory(n: TlvNode, path: string) {
    if (n.children.some(group=>group.children.length === 0))
      note('fail','EMPTY_RDN',path,'RelativeDistinguishedName must be nonempty');
    for (const set of n.children) for (const pair of set.children) {
      const [attribute,text] = pair.children;
      if (!oid(attribute).startsWith('2.5.4.') || text.tagClass !== 'universal' ||
          ![12,18,19,20,22,28,30].includes(text.tagNumber)) {
        note('unknown','NAME_OPEN_TYPE',path,'Attribute value type not resolved');
        return;
      }
    }
  }

  const [first,second,third] = root.children;
  switch (name) {
    case 'PKI.AlgorithmIdentifier': {
      const id = oid(first), rule = OIDS[id];
      if (id.startsWith('2.5.4.') || id.startsWith('2.5.29.') || rule?.use === 'content' ||
          rule?.use === 'curve' || second?.tagClass === 'context' && second.tagNumber === 0) return;
      algorithm(root,'$');
      break;
    }
    case 'PKI.SubjectPublicKeyInfo':
      publicKey(root,'$');
      break;
    case 'PKI.Certificate': {
      const tbs = first.children;
      const v = tbs[0].tagClass === 'context' ? 1 : 0;
      const version = v ? integer(value(tbs[0].children[0])) : 0n;
      const [serial,inner,issuer,validity,subject,spki,...extra] = tbs.slice(v);
      const versionOK = version >= 0n && version <= 2n &&
        extra.every(e=>version >= (e.tagNumber === 3 ? 2n : 1n));
      check(versionOK,'VERSION','$.tbsCertificate.version','X.509 version and optional fields');
      check(integer(value(serial)) > 0n && value(serial).length <= 20,'SERIAL','$.tbsCertificate.serialNumber','Positive INTEGER, up to 20 octets');
      const same = compareBytes(encoded(inner),encoded(second)) === 0;
      check(same,'ALGORITHM_EQUAL','$.tbsCertificate.signature','Inner and outer AlgorithmIdentifier');
      const before = instant(validity.children[0],bytes), after = instant(validity.children[1],bytes);
      const ordered = before !== undefined && after !== undefined && before <= after;
      check(ordered,'VALIDITY','$.tbsCertificate.validity','Calendar format and interval order');
      if (!issuer.children.length) note('fail','EMPTY_ISSUER','$.tbsCertificate.issuer','Missing issuer name');
      directory(issuer,'$.tbsCertificate.issuer');
      directory(subject,'$.tbsCertificate.subject');
      publicKey(spki,'$.tbsCertificate.subjectPublicKeyInfo');
      signature(second,third);
      out.related = same && ordered;
      break;
    }
    case 'PKI.CertificationRequest': {
      const [version,subject,spki,attrs] = first.children;
      check(integer(value(version)) === 0n,'CSR_VERSION','$.certificationRequestInfo.version','PKCS#10 version 0');
      directory(subject,'$.certificationRequestInfo.subject');
      publicKey(spki,'$.certificationRequestInfo.subjectPKInfo');
      signature(second,third);
      if (attrs.children.length) note('unknown','ATTRIBUTES_OPEN_TYPE','$.certificationRequestInfo.attributes','Attribute values not resolved');
      else note('pass','ATTRIBUTES_OK','$.certificationRequestInfo.attributes','Tagged attribute set');
      break;
    }
    case 'PKI.ContentInfo': {
      const id = oid(first), rule = OIDS[id];
      if (rule && rule.use !== 'content' || id.startsWith('2.5.4.') || id.startsWith('2.5.29.')) return;
      if (!rule) note('unknown','CONTENT_TYPE_UNKNOWN','$.contentType','Unresolved content type');
      else {
        note('pass','CONTENT_TYPE','$.contentType',rule.name + ' (' + id + ') · ' + rule.ref);
        out.identified = true;
        if (!second) note('fail','CONTENT_MISSING','$.content','Missing explicit content');
        else {
          const data = rule.name === 'data';
          check(universal(second.children[0],data ? 4:16),'CONTENT_TAG','$.content','Explicit content tag');
          if (!data) note('unknown','CONTENT_UNCHECKED','$.content','Nested CMS fields not resolved');
        }
      }
      break;
    }
  }
  return out;
}
