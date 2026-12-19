import type { Identifier, Mode } from '../types.js';

export interface Bytes {
  at(index: number): number;
}
export class ArrayBytes implements Bytes {
  constructor(readonly data: Uint8Array) {}
  at(i: number) { return this.data[i]; }
}

export function stringTag(tag: number): boolean {
  return tag === 3 || tag === 4 || tag === 7 || tag === 12 ||
    (tag >= 18 && tag <= 28) || tag === 30;
}

export function formError(id: Identifier, mode: Mode): string | undefined {
  if (id.tagClass !== 'universal') return;
  const tag = id.tagNumber;
  if (tag === 0 || tag === 15) return 'RESERVED_TAG';
  if (tag === 8 || tag === 11 || tag === 16 || tag === 17 || tag === 29)
    return id.constructed ? undefined : 'EXPECTED_CONSTRUCTED';
  if (id.constructed && tag <= 30 && !(mode === 'ber' && stringTag(tag))) return 'EXPECTED_PRIMITIVE';
}

export function primitiveSizeError(tag: number, length: number): string | undefined {
  if (tag === 1 && length !== 1) return 'BOOLEAN_LENGTH';
  if (tag === 5 && length !== 0) return 'NULL_LENGTH';
  if ((tag === 2 || tag === 3 || tag === 6 || tag === 10 || tag === 13) && !length) return 'EMPTY_VALUE';
  if ((tag === 30 && length % 2) || (tag === 28 && length % 4)) return 'CHARACTER_WIDTH';
}

/** State for the few universal types that require examining every content octet. */
export class ContentCheck {
  private remaining = 0;
  private low = 128;
  private high = 191;
  private continuation = false;

  static needed(tag: number) {
    return tag === 6 || tag === 13 || tag === 12 || tag === 18 || tag === 19 ||
      tag === 22 || tag === 26 || tag === 28 || tag === 30;
  }

  check(tag: number, data: Bytes, start: number, end: number, final: boolean): string | undefined {
    for (let i = start; i < end; i++) {
      const b = data.at(i);
      switch (tag) {
        case 6: case 13:
          if (!this.continuation && b === 128) return 'NON_MINIMAL_OID';
          this.continuation = b >= 128;
          break;
        case 12:
          if (this.remaining) {
            if (b < this.low || b > this.high) return 'INVALID_UTF8';
            this.remaining--;
            this.low = 128;
            this.high = 191;
          } else if (b >= 128) {
            if (b < 194 || b > 244) return 'INVALID_UTF8';
            this.remaining = b <= 223 ? 1 : b <= 239 ? 2 : 3;
            if (b === 224) this.low = 160;
            if (b === 237) this.high = 159;
            if (b === 240) this.low = 144;
            if (b === 244) this.high = 143;
          }
          break;
        case 18:
          if (b !== 32 && (b < 48 || b > 57)) return 'INVALID_NUMERIC_STRING';
          break;
        case 19:
          if (!/[A-Za-z0-9 '()+,\-./:=?]/.test(String.fromCharCode(b))) return 'INVALID_PRINTABLE_STRING';
          break;
        case 22:
          if (b > 127) return 'INVALID_IA5';
          break;
        case 26:
          if (b < 32 || b > 126) return 'INVALID_VISIBLE_STRING';
          break;
        case 28: {
          const code = b * 16777216 + data.at(++i) * 65536 + data.at(++i) * 256 + data.at(++i);
          if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return 'INVALID_UNIVERSAL_STRING';
          break;
        }
        case 30:
          if (b >= 0xd8 && b <= 0xdf) return 'INVALID_BMP_STRING';
          i++;
          break;
      }
    }
    if (final && this.remaining) return 'INVALID_UTF8';
    if (final && this.continuation) return 'UNTERMINATED_OID';
  }
}

/** DER_* codes below are permitted by BER. All other errors reject both encodings. */
export function checkValue(tag: number, data: Bytes, start: number, end: number): string | undefined {
  const length = end - start;
  const error = primitiveSizeError(tag, length);
  if (error || !length) return error;
  const b = data.at(start);
  switch (tag) {
    case 1:
      if (b !== 0 && b !== 255) return 'DER_BOOLEAN_TRUE';
      break;
    case 2: case 10:
      if (length > 1 && ((b === 0 && data.at(start + 1) < 128) || (b === 255 && data.at(start + 1) >= 128)))
        return 'REDUNDANT_SIGN';
      break;
    case 3:
      if (b > 7 || (length === 1 && b !== 0)) return 'BIT_UNUSED_COUNT';
      if ((data.at(end - 1) & ((1 << b) - 1)) !== 0) return 'DER_BIT_PADDING';
      break;
  }
}

/** Bound diagnostic materialization independently of valid, arbitrarily large OID arcs. */
export function decodeOid(value: Uint8Array): string | undefined {
  if (!value.length || value.length > 256) return;
  const arcs: bigint[] = [];
  let arc = 0n;
  let more = false;
  for (const b of value) {
    if (!more && b === 128) return;
    arc = arc * 128n + BigInt(b & 127);
    more = b >= 128;
    if (!more) {
      if (!arcs.length) {
        const first = arc < 40n ? 0n : arc < 80n ? 1n : 2n;
        arcs.push(first);
        arc -= first * 40n;
      }
      arcs.push(arc);
      arc = 0n;
    }
  }
  return more ? undefined : arcs.join('.');
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}
