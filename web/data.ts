import type { Preferences } from './protocol.js';

declare const __CERT__: string;
declare const __CSR__: string;
declare const __RADAR_SCHEMA__: string;
export function defaults(): Preferences {
  return { level:'standard', mode:'der', roots:'containers', profile:true, partials:false, sources:[], maxElementBytes:1048576 };
}
export interface DocumentData {
  blob: Blob;
  name: string;
  sample?: string;
  format?: string;
}
export const sampleSchema = (text = __RADAR_SCHEMA__) => ({name:'radar.asn1',text});
export function base64(text: string) {
  const s = text.replace(/\s/g,'');
  if (!s || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length%4 === 1) throw new Error('INVALID_BASE64');
  let raw: string;
  try { raw = atob(s); } catch { throw new Error('INVALID_BASE64'); }
  const out = new Uint8Array(raw.length);
  for (let i=0;i<raw.length;i++) out[i]=raw.charCodeAt(i);
  return out;
}
export function hexBytes(text: string) {
  const clean = text.trim().replace(/0x/gi,'').replace(/[\s,:-]/g,'');
  if (!clean || clean.length%2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error('INVALID_HEX');
  const out = new Uint8Array(clean.length/2);
  for (let i=0;i<out.length;i++) out[i] = parseInt(clean.slice(i*2,i*2+2),16);
  return out;
}
export function decodeText(text: string, format: string) {
  if (!text.trim()) throw new Error('EMPTY_TEXT');
  if (text.length > 16 * 1024 * 1024) throw new Error('TEXT_TOO_LARGE');
  if (format === 'UTF-8') return {blob:new Blob([text]),format};
  if (format === 'auto') {
    if (text.includes('-----BEGIN ')) format='PEM';
    else if (/^(?:0x|[a-f0-9\s,:-])+$/i.test(text)) format='HEX';
    else format='Base64';
  }
  const parts: BlobPart[] = [];
  if (format === 'HEX') parts.push(hexBytes(text));
  else if (format === 'PEM') {
    // Walk boundaries once, even if a block contains a long run of whitespace
    // and its closing line is missing. A base64 payload cannot contain '-'.
    const begin = /-----BEGIN ([A-Za-z0-9 #._/-]{1,128}?)-----/y;
    const spaces = /\s*/y;
    let pos = 0;
    while (pos < text.length) {
      spaces.lastIndex = pos;
      spaces.exec(text);
      if (spaces.lastIndex === text.length) break;
      begin.lastIndex = spaces.lastIndex;
      const match = begin.exec(text);
      if (!match) throw new Error('INVALID_PEM');
      const marker = '-----END '+match[1]+'-----';
      const end = text.indexOf('-----',begin.lastIndex);
      if (end < 0 || !text.startsWith(marker,end)) throw new Error('INVALID_PEM');
      parts.push(base64(text.slice(begin.lastIndex,end)));
      pos = end + marker.length;
    }
    if (!parts.length) throw new Error('INVALID_PEM');
  } else parts.push(base64(text));
  return {blob:new Blob(parts),format};
}

export async function localFile(file: File): Promise<DocumentData> {
  const head = await file.slice(0,96).text();
  if (head.trimStart().startsWith('-----BEGIN ') && file.size <= 16*1024*1024) {
    // Keep the original PEM-only workflow. Mixed files can start with PEM
    // too, and must keep their binary tail and physical source offsets.
    const text = await file.text();
    try { return {name:file.name,...decodeText(text,'PEM')}; }
    catch (error) {
      if (!(error instanceof Error) || !['INVALID_PEM','INVALID_BASE64'].includes(error.message)) throw error;
    }
  }
  return {blob:file,name:file.name};
}

// The offline bundle and the in-app menu use the same byte generator.
export function example(id: string, fixtures = {cert:__CERT__,csr:__CSR__,schema:__RADAR_SCHEMA__}): {data:DocumentData; options:Preferences} {
  const options = defaults();
  const doc = (bytes: Uint8Array<ArrayBuffer>,name: string) => ({
    data:{blob:new Blob([bytes]),name,sample:id}, options,
  });
  if (id === 'pairs') {
    options.profile = false;
    options.sources.push(sampleSchema(fixtures.schema));
    return doc(hexBytes('aabb3006020101020103ff300302017f'),'two-sequences.bin');
  }
  if (id === 'ber') {
    options.mode = 'ber';
    options.roots = 'all';
    options.partials = true;
    return doc(hexBytes('aaaa308030800402000000000000ff24800401410401420000ff3006020101'),'indefinite.ber');
  }
  if (id === 'unknown') {
    const arr: number[] = [];
    for (let i=0; i<12; ++i) arr.push(48,6+i%2*3,2,1,i+1,4,1,65+i%2,...(i%2?[1,1,255]:[]),255,255);
    return doc(new Uint8Array(arr),'repeated-records.bin');
  }
  const cert = base64(fixtures.cert), csr = base64(fixtures.csr);
  if (id === 'encoded') {
    const hex = [...cert].map(b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
    const wrapped = btoa(String.fromCharCode(0x89,0x01,0xff,...cert.subarray(103,147)));
    const text = 'certificate=<'+hex+'>\nrequest="'+fixtures.csr+'"\npacket="'+wrapped+'"\n';
    return doc(new TextEncoder().encode(text),'encoded-fields.txt');
  }
  const input = new Uint8Array(1024);
  let state = 4759;
  for (let i=0; i<input.length; ++i) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    const b = state & 255;
    input[i] = b === 48 || b === 49 ? 255 : b;
  }
  input.set(cert,64);
  input.set(hexBytes('3006020101020103'),332);
  input.set(csr,400);
  input.set(cert.subarray(103,147),656);
  input.set(hexBytes('306f06092a864886f70d010701a0620460'),816);
  return doc(input,'pki-sample.bin');
}
