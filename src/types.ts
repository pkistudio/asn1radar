export type Mode = 'der' | 'ber';
export type ScanLevel = 'fast' | 'standard' | 'deep';
export type TextEncoding = 'hex' | 'base64';
/** The outer range is in the input. These offsets are bytes within one decoded field. */
export interface DecodedRange {
  encoding: TextEncoding;
  fieldStart: bigint;
  fieldEnd: bigint;
  start: bigint;
  end: bigint;
  expectedEnd?: bigint;
}
export type Roots = 'sequence' | 'containers' | 'schema' | 'all';
export type TagClass = 'universal' | 'application' | 'context' | 'private';
export type Input = { kind: 'bytes'; bytes: Uint8Array } | { kind: 'gap'; missingBytes?: bigint };
export interface Range { segment: number; start: bigint; end: bigint }
export type Confidence = 'low' | 'medium' | 'high';
export interface Evidence {
  code: string;
  path: string;
  detail: string;
  result?: 'pass' | 'fail' | 'unknown' | 'notApplicable';
}
export interface TypeCandidate {
  name: string;
  score: number;
  confidence: Confidence;
  match: 'compatible' | 'validated';
  evidence: Evidence[];
  ambiguities: string[];
}
export interface Identifier {
  tagClass: TagClass;
  tagNumber: number;
  constructed: boolean;
}
export interface Finding extends Range {
  decoded?: DecodedRange;
  id: string;
  status: 'complete' | 'partial';
  expectedEnd?: bigint;
  mode: Mode;
  root: Identifier;
  der: 'structural' | 'validated' | 'nonDer' | 'unknown';
  candidates: TypeCandidate[];
  reasons: string[];
}
export interface Hit {
  kind: 'hit';
  finding: Finding;
  bytes?: Uint8Array;
}
export interface Relation {
  kind: 'relation';
  parentId: string;
  childId: string;
  path: string;
}
export interface Diagnostic {
  kind: 'diagnostic';
  code: string;
  at: Range;
  count: bigint;
}
export interface Summary {
  kind: 'summary';
  discovery?: {
    level: ScanLevel;
    fields: Record<TextEncoding, number>;
    decodedBytes: number;
    hits: bigint;
    partials: bigint;
    skipped: number;
  };
  bytesRead: bigint;
  hits: bigint;
  partials: bigint;
  unfinished: bigint;
  dropped: bigint;
  filteredHeaders: bigint;
  coverage: 'normal' | 'limited';
  metrics: {
    peakPending: number;
    peakBufferBytes: number;
    examined: bigint;
    resolutions: bigint;
    work: bigint;
  };
}
export type ScanEvent = Hit | Relation | Diagnostic | Summary;
export interface CompiledSchema {
  readonly modules: readonly string[];
  acceptsStart(firstOctet: number): boolean;
  acceptsIdentifier?(identifier: Identifier): boolean;
  resolve(tlv: Uint8Array, at: Range): TypeCandidate[];
}
export interface Limits {
  maxElementBytes: number;
  maxDepth: number;
  maxNodes: number;
  maxPending: number;
  maxTagOctets: number;
  maxLengthOctets: number;
  maxWorkPerKiB: number;
  maxTypes: number;
}
export interface ReadOptions {
  mode?: Mode;
  limits?: Partial<Limits>;
}
export interface ScanOptions extends ReadOptions {
  roots?: Roots;
  includeBytes?: boolean;
  partials?: boolean;
  schema?: CompiledSchema;
  resolver?: (tlv: Uint8Array, at: Range) => TypeCandidate[];
}
export interface DiscoveryOptions extends ScanOptions {
  level?: ScanLevel;
}
export interface Scanner {
  push(bytes: Uint8Array): IterableIterator<ScanEvent>;
  gap(missingBytes?: bigint): IterableIterator<ScanEvent>;
  finish(): IterableIterator<ScanEvent>;
}
export interface Source {
  name: string;
  text: string;
}

export const DEFAULT_LIMITS: Readonly<Limits> = Object.freeze({
  maxElementBytes: 1_048_576,
  maxDepth: 32,
  maxNodes: 8_192,
  maxPending: 4_096,
  maxTagOctets: 6,
  maxLengthOctets: 4,
  maxWorkPerKiB: 65_536,
  maxTypes: 256,
});

export class RadarError extends Error {
  constructor(readonly code: string, message: string) {
    super(code + ': ' + message);
    this.name = 'RadarError';
  }
}
export function configError(message: string): never {
  throw new RadarError('INVALID_OPTIONS', message);
}
export function settings(options: ReadOptions) {
  const mode = options.mode ?? 'der';
  if (mode !== 'der' && mode !== 'ber') configError('mode must be der or ber');
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  for (const [key, value] of Object.entries(limits)) {
    if (!Object.hasOwn(DEFAULT_LIMITS, key) || !Number.isSafeInteger(value) || value < 1) {
      configError('Invalid limit ' + key + ' (expected a positive safe integer)');
    }
  }
  if (limits.maxElementBytes > 0x40000000) configError('maxElementBytes must be at most 1 GiB');
  return { mode, limits };
}
export const CLASS_NAMES: readonly TagClass[] = ['universal', 'application', 'context', 'private'];
export const UNIVERSAL: Readonly<Record<number, string>> = Object.freeze({
  1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL',
  6: 'OBJECT IDENTIFIER', 7: 'ObjectDescriptor', 8: 'EXTERNAL', 9: 'REAL',
  10: 'ENUMERATED', 11: 'EMBEDDED PDV', 12: 'UTF8String', 13: 'RELATIVE-OID',
  14: 'TIME', 16: 'SEQUENCE', 17: 'SET', 18: 'NumericString', 19: 'PrintableString',
  20: 'TeletexString', 21: 'VideotexString', 22: 'IA5String', 23: 'UTCTime',
  24: 'GeneralizedTime', 25: 'GraphicString', 26: 'VisibleString', 27: 'GeneralString',
  28: 'UniversalString', 29: 'CHARACTER STRING', 30: 'BMPString',
});
export function tagName(tag: Identifier) {
  if (tag.tagClass === 'universal' && UNIVERSAL[tag.tagNumber]) return UNIVERSAL[tag.tagNumber];
  return '[' + (tag.tagClass === 'context' ? '' : tag.tagClass.toUpperCase() + ' ') + tag.tagNumber + ']';
}
export function jsonReplacer(_key: string, value: unknown) {
  return typeof value === 'bigint' ? value.toString(10) : value;
}
