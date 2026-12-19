import type { Finding, Range, TextEncoding } from '../types.js';
import { readHeader } from '../tlv/header.js';

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const sextet = new Int16Array(256).fill(-1);
const nibble = new Int16Array(256).fill(-1);
for (let i = 0; i < alphabet.length; ++i) sextet[alphabet.charCodeAt(i)] = i;
for (let i = 0; i < 16; ++i) {
  const c = i.toString(16);
  nibble[c.charCodeAt(0)] = nibble[c.toUpperCase().charCodeAt(0)] = i;
}
const whitespace = (b: number) => b === 32 || b === 9 || b === 10 || b === 13 || b === 12;
const maybeContainer = (a: number, b: number) =>
  (a === 51 && (b === 48 || b === 49)) || (a === 77 && sextet[b] >= 0 && sextet[b] < 32);

// Rule out ordinary words in Deep without allocating a string, offsets or
// decoded buffer. Check both interpretations, even when the text is ambiguous.
function mayContainContainer(bytes: Uint8Array, start: number, end: number) {
  let bits = 0, word = 0;
  for (let i = start; i < end; i++) {
    if (!((i-start) & 1) && i+1 < end && bytes[i] === 51 && (bytes[i+1] === 48 || bytes[i+1] === 49)) return true;
    word = (word << 6) | sextet[bytes[i]];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (((word >>> bits) & 254) === 48) return true;
    }
  }
  return false;
}

// Skip unrelated runs in one tight loop. Any run that can wrap, reach a
// chunk boundary or exceed the field limit goes through the full lexer.
function seek(bytes: Uint8Array, i: number, previous: number, mode: 'leading'|'inside'|'any', limit: number) {
  while (i < bytes.length) {
    if (sextet[bytes[i]] < 0) { i++; continue; }
    const start = i++;
    while (i < bytes.length && sextet[bytes[i]] >= 0) i++;
    const n = i - start, b = bytes[i];
    if (i === bytes.length) return start;
    const angle = (start ? bytes[start-1] : previous) === 60;
    if ((n === 2 || angle) && (whitespace(b) || b === 58) || n >= 16 && (b === 10 || b === 13)) return start;
    if (n >= 3) {
      if (mode === 'any' || maybeContainer(bytes[start],bytes[start+1]) ||
          bytes[start] === 48 && (bytes[start+1] === 120 || bytes[start+1] === 88)) return start;
      if (mode === 'inside' && (n > limit || mayContainContainer(bytes,start,i))) return start;
    }
    i++;
  }
  return i;
}

// A nested Base64 hit may start part-way through a sextet. Skip the preceding
// bits and stop at the requested end, without copying/decoding its parent.
function unpack(data: Uint8Array, encoding: TextEncoding, size: number, skipBits = 0) {
  const out = new Uint8Array(size);
  const hex = encoding === 'hex', table = hex ? nibble : sextet, width = hex ? 4 : 6;
  let bits = -skipBits, word = 0, written = 0;
  for (let i = 0; i < data.length && written < size; i++) {
    const b = data[i], digit = table[b];
    if (hex && b === 48 && (data[i + 1] === 120 || data[i + 1] === 88)) { i++; continue; }
    if (digit < 0) {
      if (whitespace(b) || (hex && (b === 58 || b === 44))) continue;
      throw new Error('Invalid encoded range');
    }
    word = (word << width) | digit;
    bits += width;
    if (bits >= 8) {
      bits -= 8;
      out[written++] = word >>> bits;
    }
  }
  if (written !== size) throw new Error('Truncated encoded range');
  return out;
}

/** Supply exactly the original bytes in [finding.start, finding.end). */
export function decodeFinding(source: Uint8Array, finding: Finding): Uint8Array {
  if (BigInt(source.length) !== finding.end - finding.start) throw new RangeError('Unexpected source length');
  const d = finding.decoded;
  if (!d) return source;
  const size = Number(d.end - d.start);
  if (!Number.isSafeInteger(size) || size < 0 || size > source.length) throw new RangeError('Invalid decoded length');
  return unpack(source, d.encoding, size, d.encoding === 'base64' ? Number(d.start % 3n) * 2 : 0);
}

export interface Field {
  start: bigint;
  end: bigint;
  encoding: TextEncoding;
  size: number;
  oversized: boolean;
  decode(size?: number): Uint8Array;
  project(start: bigint, end: bigint): Pick<Range,'start'|'end'>;
}

/** One pass over the source, retaining at most one bounded field. The consumer
 * must finish using a yielded field before advancing the iterator. */
export class TextFields {
  private data = new Uint8Array(256);
  private positions = new Uint32Array(0);
  private start = 0n;
  private cursor = 0n;
  private length = 0;
  private span = 0;
  private lastDigit = 0;
  private expected?: number;
  private piece = 0;
  private hex = true;
  private forceHex = false;
  private angle = false;
  private padded = 0;
  private separated = false;
  private folded = false;
  private oversized = false;
  private skip = false;
  private last = -1;

  constructor(private readonly maxBytes: number, private readonly mode: 'leading'|'inside'|'any') {}

  private clear() {
    this.length = this.piece = this.padded = 0;
    this.expected = undefined;
    this.separated = this.folded = this.forceHex = this.oversized = this.skip = false;
    this.hex = true;
  }

  private append(b: number, index: number) {
    if (!this.length) {
      this.start = this.cursor + BigInt(index);
      this.span = 0;
      this.angle = this.last === 60;
    }
    if (nibble[b] < 0) this.hex = false;
    this.lastDigit = this.span++;
    if (this.oversized) return;
    if (this.length >= 2 * this.maxBytes || this.span > 8 * this.maxBytes) {
      this.oversized = true;
      return;
    }
    if (this.length === this.data.length) {
      const larger = new Uint8Array(this.data.length * 2);
      larger.set(this.data);
      this.data = larger;
    }
    if (this.separated) {
      if (this.positions.length <= this.length) {
        const larger = new Uint32Array(this.positions.length * 2);
        larger.set(this.positions);
        this.positions = larger;
      }
      this.positions[this.length] = this.lastDigit;
    }
    this.data[this.length++] = b;
    this.piece++;
  }

  // Use a leading TLV's length to distinguish folded text from adjacent
  // complete fields. This hint only controls line joining, never validation.
  private canWrap(b: number) {
    if (this.folded || this.hex && this.angle) return true;
    if (this.hex && this.piece === 2) return true;
    if (b === 58 || b === 44) return false;
    const n = this.length;
    const size = this.hex ? Math.floor(n / 2) : Math.floor(n * 3 / 4);
    if (!this.skip && this.expected === undefined && size && maybeContainer(this.data[0],this.data[1])) {
      const prefix = unpack(this.data.subarray(0,n), this.hex ? 'hex' : 'base64', Math.min(12,size));
      if (prefix[0] === 48 || prefix[0] === 49) {
        const h = readHeader(prefix,0,{mode:'ber',limits:{maxElementBytes:this.maxBytes}});
        if (h.status === 'needMore') return true;
        if (h.status === 'complete') {
          this.expected = h.length.kind === 'indefinite' ? Infinity : h.contentStart + h.length.value;
        }
      }
      this.expected ??= 0;
    }
    if (this.expected) return size < this.expected;
    // Deep can also find a structure in an opaque MIME payload. Avoid
    // swallowing a heading or a short word on the preceding line.
    return (b === 10 || b === 13) && this.piece >= 16;
  }

  private field(): Field | undefined {
    const n = this.length;
    if (this.skip || n < 3 || (this.forceHex && !this.hex)) return;
    const isHex = this.hex && !this.padded && !(n % 2);
    if (this.forceHex && !isHex) return;
    const encoding = isHex ? 'hex' : 'base64';
    const size = isHex ? n / 2 : Math.floor(n * 3 / 4);
    const oversized = this.oversized || size > this.maxBytes;
    if (!isHex && !oversized) {
      // Unpadded Base64 is valid too. Reject non-zero unused bits and broken padding.
      const rest = n % 4;
      if (rest === 1 || this.padded && n % 4 + this.padded !== 4 ||
          rest === 2 && (sextet[this.data[n - 1]] & 15) ||
          rest === 3 && (sextet[this.data[n - 1]] & 3)) return;
    }
    const start = this.start;
    const at = (i: number) => start + BigInt(this.separated ? this.positions[i] : i);
    const end = start + BigInt(this.lastDigit + 1 + this.padded);
    return {
      start, end, encoding, size, oversized,
      decode: (count = size) => unpack(this.data.subarray(0, n), encoding, Math.min(size, count)),
      project: (s, e) => ({
        start: at(isHex ? 2 * Number(s) : Math.floor(4 * Number(s) / 3)),
        end: Number(e) === size ? end : at((isHex ? 2 * Number(e) : Math.ceil(4 * Number(e) / 3)) - 1) + 1n,
      }),
    };
  }

  private fold() {
    if (!this.separated && !this.oversized && !this.skip) {
      if (this.positions.length < this.length) this.positions = new Uint32Array(Math.max(256,this.length));
      for (let i = 0; i < this.length; i++) this.positions[i] = i;
      this.separated = true;
    }
    this.folded = false;
    this.piece = 0;
  }

  *push(bytes: Uint8Array): Generator<Field> {
    for (let i = 0; i < bytes.length; ++i) {
      if (!this.length && !this.skip && !this.forceHex) {
        // The hot path on binary inputs consists mostly of punctuation and
        // one- or two-character runs. Avoid setting up a field for each.
        i = seek(bytes,i,this.last,this.mode,this.maxBytes);
        if (i) this.last = bytes[i-1];
        if (i === bytes.length) break;
      }
      const b = bytes[i];
      const digit = sextet[b] >= 0;
      if (!this.skip && this.length && b === 61 && !this.folded) {
        this.padded++;
        this.last = b;
        continue;
      }
      if ((this.length || this.skip) && !this.padded && (whitespace(b) || b === 58 || b === 44 && this.forceHex)) {
        // Ordinary text words are separate. Join octets, PDF hex strings and
        // wrapped MIME lines, including CRLF and indentation across chunks.
        if (this.canWrap(b)) {
          if (b === 58 || this.piece === 2 && this.hex) this.forceHex = true;
          this.folded = true;
          this.span++;
          this.last = b;
          continue;
        }
      }
      if (this.folded && digit && (!this.hex || nibble[b] >= 0)) this.fold();
      if ((this.length || this.forceHex || this.skip) && (!digit || this.padded || this.folded)) {
        const field = this.field();
        if (field) yield field;
        this.clear();
      }
      if (digit) {
        if (this.skip) {
          // Remember wrapping even for rejected fields. A continuation line
          // beginning with 30 or M is not an independent Standard candidate.
          this.piece++;
          if (nibble[b] < 0) this.hex = false;
        } else if (this.piece === 1 && this.data[this.length - 1] === 48 && (b === 88 || b === 120) &&
            (this.length === 1 || this.forceHex)) {
          this.length--;
          this.piece = 0;
          this.span++;
          if (this.length) this.lastDigit = this.positions[this.length - 1];
          this.forceHex = true;
        } else if (this.mode === 'leading' && !this.length && b !== 51 && b !== 77 && b !== 48) {
          // 30/31 in hex or M… in Base64. Also allow a leading 0x.
          this.skip = true;
          this.piece = 1;
          this.angle = this.last === 60;
          this.hex = nibble[b] >= 0;
        } else if (this.mode === 'leading' && this.length === 1 && !maybeContainer(this.data[0],b)) {
          this.skip = true;
          this.piece++;
          if (nibble[b] < 0) this.hex = false;
        } else this.append(b, i);
      }
      this.last = b;
    }
    this.cursor += BigInt(bytes.length);
  }

  *finish(missing?: bigint): Generator<Field> {
    const field = this.field();
    if (field) yield field;
    this.clear();
    this.last = -1;
    this.cursor = missing === undefined ? 0n : this.cursor + missing;
  }
}
