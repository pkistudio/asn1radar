import { tagName } from '../src/index.js';
import type { Finding, ScanLevel } from '../src/index.js';

export let japanese = navigator.language.toLowerCase().startsWith('ja');
export function toggleLanguage() { japanese = !japanese; }
export function t(ja: string, en: string) { return japanese ? ja : en; }
export function levels(): [ScanLevel,string,string][] {
  return [
    ['fast','Fast',t('バイナリのみを探索します。','Scan binary bytes only.')],
    ['standard','Standard',t('バイナリに加え、先頭のタグと長さが合う HEX・Base64 も探索します。',
      'Also scan HEX and Base64 fields that start with an ASN.1 header.')],
    ['deep','Deep',t('デコード後の途中から始まる構造も探します。時間や誤検出が増える場合があります。',
      'Also find structures inside decoded fields. This may be slower and produce more false positives.')],
  ];
}
export function origin(f: Finding) {
  return !f.decoded ? '' : f.decoded.encoding === 'hex' ? 'HEX' : 'Base64';
}
export function lengthOf(f: Finding) {
  const range = f.decoded ?? f;
  return range.end - range.start;
}
export function signedData(f: Finding) {
  return f.candidates.some(c=>c.name==='PKI.ContentInfo' &&
    c.evidence.some(e=>e.code==='CONTENT_TYPE' && e.detail.startsWith('signedData (')));
}
export const el = <T extends HTMLElement=HTMLElement>(id: string) => document.getElementById(id) as T;
export function esc(value: unknown): string {
  return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
    .replaceAll('"','&quot;').replaceAll("'",'&#39;');
}
export function pretty(n: bigint|number) { return n.toLocaleString('en-US'); }
export function size(n: number) {
  if (n<1024) return n+' B';
  if (n<1024**2) return +(n/1024).toFixed(2)+' KiB';
  if (n<1024**3) return +(n/1024**2).toFixed(2)+' MiB';
  return +(n/1024**3).toFixed(2)+' GiB';
}
export function offset(n: number|bigint, hex: boolean, digits=4) {
  return hex ? '0x'+n.toString(16).toUpperCase().padStart(digits,'0') : pretty(n);
}

const paths = {
  folder:'M3 18V6a2 2 0 0 1 2-2h4l2.2 2.6H19a2 2 0 0 1 2 2V10 M2.7 19.2 5.5 11H22l-2.9 8.2a1 1 0 0 1-1 .8H4a1.3 1.3 0 0 1-1.3-1.6',
  paste:'M8 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h8 M16 5h2a2 2 0 0 1 2 2v2 M9 3h6a1 1 0 0 1 1 1v2H8V4a1 1 0 0 1 1-1 M14 12h7v9h-7z M8 10h3 M8 14h3',
  sample:'M9 3h6 M10 3v6l-6 10a1.4 1.4 0 0 0 1.4 2h13.2a1.4 1.4 0 0 0 1.4-2L14 9V3M8 14h8',
  file:'M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z M13 2v7h7 M8 13h2v4H8z M14 13h1v4 M14 17h2',
  shield:'M12 2l8 3v6q0 7-8 11Q4 18 4 11V5z M8.5 11.5l2.4 2.4 4.8-5',
  lock:'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M2 12h20 M12 2a16 16 0 0 1 0 20 16 16 0 0 1 0-20',
  moon:'M20.7 14a9 9 0 0 1-10.6-11A9.3 9.3 0 1 0 20.7 14z',
  sun:'M16.5 12a4.5 4.5 0 1 1-9 0 4.5 4.5 0 0 1 9 0 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l1.5 1.5 M17.5 17.5l1.5 1.5 M5 19l1.5-1.5 M17.5 6.5 19 5',
  help:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M9.2 9a2.9 2.9 0 1 1 4.2 2.6Q12 12.4 12 14 M12 17h.01',
  down:'m6 9 6 6 6-6', right:'m9 6 6 6-6 6', left:'m15 6-6 6 6 6',
  up:'m6 15 6-6 6 6', close:'M6 6l12 12 M18 6 6 18',
  settings:'M3 6h4 M11 6h10 M3 18h10 M17 18h4 M3 12h11 M18 12h3 M11 6a2 2 0 1 1-4 0 2 2 0 0 1 4 0 M18 12a2 2 0 1 1-4 0 2 2 0 0 1 4 0 M17 18a2 2 0 1 1-4 0 2 2 0 0 1 4 0',
  download:'M12 3v12 M7 10l5 5 5-5 M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4',
  export:'M12 16V3 M7 8l5-5 5 5 M4 13v6a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-6',
  minus:'M5 12h14',plus:'M12 5v14M5 12h14',
  fit:'M3 9V4h5 M16 4h5v5 M3 15v5h5 M21 15v5h-5 M8 12h8',
  target:'M20 12a8 8 0 1 1-16 0 8 8 0 1 1 16 0 M12 2v5 M12 17v5 M2 12h5 M17 12h5 M12 12h.01',
  check:'M5 12l4.2 4.2L19 6.5',
  pass:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M7.5 12l3 3 6-6',
  warning:'M10.5 4a1.8 1.8 0 0 1 3 0l8 14a1.6 1.6 0 0 1-1.5 2H4a1.6 1.6 0 0 1-1.5-2z M12 9v4 M12 16.5h.01',
  info:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M12 11v5M12 7.5h.01',
  search:'M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0 M15 15l6 6',
  copy:'M9 9h12v12H9zM5 15H3V3h12v2',
  layers:'m12 3 10 5-10 5L2 8z M2 12l10 5 10-5 M2 16l10 5 10-5',
  tree:'M3 3h6v5H3z M6 8v10h8 M6 12h8 M14 10h7v4h-7z M14 16h7v5h-7z',
  hex:'M10 3 7 21M17 3l-3 18M4 9h17M3 15h17',
  evidence:'M4 5l2 2 3-3M4 12l2 2 3-3 M4 19l2 2 3-3 M13 6h7 M13 13h7 M13 20h7',
  certificate:'M13 21H5V3h10l4 4v4 M14 3v5h5 M9 8h2 M9 12h4 M21 15a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0 M15.5 18l-.5 4 2.5-1.6L20 22l-.5-4',
  request:'M11 21H5V3h10l4 4v4 M14 3v5h5 M8 12h5 M8 16h2 M13 21l.6-3 5.8-5.8 2.4 2.4-5.8 5.8z',
  key:'M21 8.2a5.2 5.2 0 0 1-6.7 5L11 16.5H8V19H5v2H2v-4l8.5-8.5A5.3 5.3 0 1 1 21 8.2 M17 7h.01',
  algorithm:'M9 2v3 M15 2v3 M9 19v3 M15 19v3 M2 9h3 M2 15h3 M19 9h3 M19 15h3 M5 5h14v14H5z M9 9h6v6H9z',
  content:'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10 M7.5 4.5l9 5',
  structure:'M8 4H5v16h3 M16 4h3v16h-3 M9 12h.01 M12 12h.01 M15 12h.01',
  schema:'M8 3H6q-2 0-2 2v4q0 3-2 3 2 0 2 3v4q0 2 2 2h2 M16 3h2q2 0 2 2v4q0 3 2 3-2 0-2 3v4q0 2-2 2h-2 M9 12h6',
  sort:'M12 4v16M6 14l6 6 6-6', sortUp:'M12 20V4M6 10l6-6 6 6',
  filter:'M3 5h18l-7 8v6l-4 2v-8z',
  play:'M6 4l13 8-13 8Z',
  reset:'M4 10a8.5 8.5 0 1 1 .5 6 M4 4v6h6',
  analyze:'M12 3 3 7l9 4 9-4z M3 12l6 3M3 17l7 3 M19 15.5a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0 M18 18l4 4',
} as const;
export type Icon = keyof typeof paths;
export function icon(name: Icon, size=18) {
  return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[name]+'"/></svg>';
}
export const logo = '<svg aria-hidden="true" viewBox="0 0 40 40" width="38" height="38"><rect x="1" y="1" width="38" height="38" rx="11" fill="#102842"/><circle cx="20" cy="20" r="13" fill="none" stroke="#4688AA" stroke-width="1.5"/><circle cx="20" cy="20" r="7.6" fill="none" stroke="#6BB2CA" stroke-width="1.4"/><path d="M20 20L30 9A15 15 0 0 1 35 21Z" fill="#18D6C2" opacity=".35"/><path stroke="#54F4DB" d="M20 20 30.5 8.5" stroke-width="2" stroke-linecap="round"/><circle cx="20" cy="20" r="2.5" fill="#54F4DB"/><circle cx="9" cy="27" r="2.25" fill="#54F4DB"/><circle cx="26" cy="25" r="1.8" fill="white"/></svg>';

export function action(id: string, shape: Icon, title: string, cls='icon', label='', more='') {
  return '<button type="button" class="'+cls+'" data-action="'+id+'" title="'+esc(title)+'" aria-label="'+esc(title)+'" '+more+'>'+icon(shape)+label+'</button>';
}
export function typeName(f: Finding) {
  return f.candidates[0]?.name.split('.').at(-1) ?? tagName(f.root);
}
export type Kind = 'certificate'|'key'|'request'|'algorithm'|'content'|'structure'|'schema';
export function kind(f: Finding): Kind {
  switch(f.candidates[0]?.name) {
    case 'PKI.Certificate':return 'certificate';
    case 'PKI.SubjectPublicKeyInfo':return 'key';
    case 'PKI.CertificationRequest':return 'request';
    case 'PKI.AlgorithmIdentifier':return 'algorithm';
    case 'PKI.ContentInfo':return 'content';
    default:return f.candidates.length ? 'schema':'structure';
  }
}
export function typeMark(f: Finding,big=false) {
  return '<span class="mark '+kind(f)+(big?' large':'')+'">'+icon(kind(f),big?24:17)+'</span>';
}
export function confidence(f: Finding, index=0) {
  const c = f.candidates[index]?.confidence;
  if (f.status==='partial') return '<span class="pill low">'+t('部分','Partial')+'</span>';
  if (!c) return '<span class="muted" aria-label="'+t('未識別','Unidentified')+'">—</span>';
  const text = c==='high' ? t('高','High') : c==='medium' ? t('中','Medium') : t('低','Low');
  return '<span class="pill '+c+'"><i></i>'+text+'</span>';
}
