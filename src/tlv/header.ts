import { CLASS_NAMES, settings } from '../types.js';
import type { Identifier, Limits, Mode, ReadOptions } from '../types.js';

export type Failure = { status: 'invalid' | 'limit'; code: string } | { status: 'needMore'; next: number };
export type Length = { kind: 'definite'; value: number } | { kind: 'indefinite' };
export interface Header extends Identifier {
  length: Length;
  start: number;
  contentStart: number;
  nonDerLength: boolean;
}

enum Stage { Tag, HighTag, Length, LongLength, Done }

/** One header across any number of chunk boundaries. Lengths never control allocations. */
export class HeaderReader {
  stage = Stage.Tag;
  tagClass: Identifier['tagClass'] = 'universal';
  constructed = false;
  tagNumber = 0;
  octets = 0;
  remaining = 0;
  length = 0;
  indefinite = false;
  nonDerLength = false;

  constructor(public start: number) {}

  get ready() { return this.stage === Stage.Done; }
  get hasTag() { return this.stage >= Stage.Length; }
  identifier(): Identifier {
    return { tagClass: this.tagClass, tagNumber: this.tagNumber, constructed: this.constructed };
  }

  read(b: number, mode: Mode, limits: Limits): string | undefined {
    switch (this.stage) {
      case Stage.Tag:
        this.octets = 1;
        this.tagClass = CLASS_NAMES[b >>> 6];
        this.constructed = (b & 32) !== 0;
        this.tagNumber = b & 31;
        if (this.tagNumber === 31) {
          this.tagNumber = 0;
          this.stage = Stage.HighTag;
          if (limits.maxTagOctets === 1) return 'LIMIT_TAG';
        } else this.stage = Stage.Length;
        break;
      case Stage.HighTag:
        if (++this.octets > limits.maxTagOctets) return 'LIMIT_TAG';
        if (this.octets === 2 && b === 128) return 'INVALID_HIGH_TAG';
        this.tagNumber = this.tagNumber * 128 + (b & 127);
        if (!Number.isSafeInteger(this.tagNumber)) return 'LIMIT_TAG';
        if (b < 128) {
          if (this.tagNumber < 31) return 'INVALID_HIGH_TAG';
          this.stage = Stage.Length;
        } else if (this.octets === limits.maxTagOctets) return 'LIMIT_TAG';
        break;
      case Stage.Length:
        if (b === 255) return 'RESERVED_LENGTH';
        if (b === 128) {
          if (mode === 'der' || !this.constructed) return 'INVALID_INDEFINITE';
          this.indefinite = true;
        } else if (b > 128) {
          this.remaining = b - 128;
          if (this.remaining > limits.maxLengthOctets) return 'LIMIT_LENGTH';
          this.stage = Stage.LongLength;
          break;
        } else this.length = b;
        this.stage = Stage.Done;
        break;
      case Stage.LongLength:
        if (this.length === 0 && b === 0) this.nonDerLength = true;
        this.length = this.length * 256 + b;
        if (!Number.isSafeInteger(this.length)) return 'LIMIT_SIZE';
        if (--this.remaining === 0) {
          if (this.length < 128) this.nonDerLength = true;
          this.stage = Stage.Done;
        }
        if (this.nonDerLength && mode === 'der') return 'NON_MINIMAL_LENGTH';
        break;
    }
  }

  asLength(): Length {
    return this.indefinite ? { kind: 'indefinite' } : { kind: 'definite', value: this.length };
  }

  startLength(constructed: boolean) {
    this.stage = Stage.Length;
    this.constructed = constructed;
  }
}

export function failure(code: string): Failure {
  return { status: code.startsWith('LIMIT_') ? 'limit' : 'invalid', code };
}

export function checkOffset(bytes: Uint8Array, start: number) {
  if (!(bytes instanceof Uint8Array) || !Number.isSafeInteger(start) || start < 0 || start > bytes.length)
    throw new RangeError('Invalid byte array or offset');
}

function parse(bytes: Uint8Array, start: number, options: ReadOptions, part: 'tag' | 'length' | 'header', constructed = false) {
  checkOffset(bytes, start);
  const { mode, limits } = settings(options);
  const h = new HeaderReader(start);
  if (part === 'length') h.startLength(constructed);
  let cursor = start;
  while (part === 'tag' ? !h.hasTag : !h.ready) {
    if (cursor === bytes.length) return { status: 'needMore', next: cursor + 1 } as const;
    const code = h.read(bytes[cursor++], mode, limits);
    if (code) return failure(code);
  }
  if (part === 'header' && h.length > limits.maxElementBytes - (cursor - start)) return failure('LIMIT_SIZE');
  return { status: 'complete', header: h, cursor } as const;
}

export function readIdentifier(bytes: Uint8Array, start = 0, options: ReadOptions = {}) {
  const res = parse(bytes, start, options, 'tag');
  if (res.status !== 'complete') return res;
  return { status: res.status, ...res.header.identifier(), end: res.cursor };
}
export function readLength(bytes: Uint8Array, start = 0, options: ReadOptions & { constructed?: boolean } = {}) {
  const res = parse(bytes, start, options, 'length', options.constructed);
  if (res.status !== 'complete') return res;
  return { status: res.status, length: res.header.asLength(), end: res.cursor, nonDer: res.header.nonDerLength };
}
export function readHeader(bytes: Uint8Array, start = 0, options: ReadOptions = {}): Failure | ({ status: 'complete' } & Header) {
  const res = parse(bytes, start, options, 'header');
  if (res.status !== 'complete') return res;
  return { status: res.status, ...res.header.identifier(), start, length: res.header.asLength(),
    contentStart: res.cursor, nonDerLength: res.header.nonDerLength };
}
