import type { Bytes } from '../tlv/primitive.js';
import type { Reader } from '../tlv/reader.js';

/** Starts small, grows only with observed input, then wraps. */
export class Window implements Bytes {
  private buffer: Uint8Array;
  constructor(readonly capacity: number) {
    this.buffer = new Uint8Array(Math.min(4096, capacity));
  }
  get size() { return this.buffer.length; }
  write(i: number, byte: number) {
    if (i === this.buffer.length && i < this.capacity) {
      const larger = new Uint8Array(Math.min(this.capacity, i * 2));
      larger.set(this.buffer);
      this.buffer = larger;
    }
    this.buffer[i % this.buffer.length] = byte;
  }
  at(i: number) { return this.buffer[i % this.buffer.length]; }
  range(start: number, end: number): Uint8Array {
    const length = end - start;
    const offset = start % this.buffer.length;
    if (offset + length <= this.buffer.length) return this.buffer.subarray(offset, offset + length);
    const copy = new Uint8Array(length);
    const tail = this.buffer.subarray(offset);
    copy.set(tail);
    copy.set(this.buffer.subarray(0, length - tail.length), tail.length);
    return copy;
  }
  clear() { this.buffer = new Uint8Array(0); }
}

function before(a: Reader, b: Reader): boolean {
  return a.due === b.due ? a.start < b.start : a.due < b.due;
}

/** Ordered by the next input byte that could change the result. */
export class Pending {
  readonly items: Reader[] = [];
  get size() { return this.items.length; }
  get first() { return this.items[0]; }

  private up(index: number) {
    const items = this.items, value = items[index];
    while (index > 0) {
      const parent = Math.floor((index - 1) / 2);
      if (!before(value, items[parent])) break;
      items[index] = items[parent];
      index = parent;
    }
    items[index] = value;
  }
  add(reader: Reader) {
    this.items.push(reader);
    this.up(this.size - 1);
  }
  remove(index = 0) {
    const items = this.items, removed = items[index], last = items.pop()!;
    if (index < items.length) {
      items[index] = last;
      if (index && before(last, items[Math.floor((index - 1) / 2)])) {
        this.up(index);
      } else {
        for (let i = index; ;) {
          let j = i * 2 + 1;
          if (j >= items.length) break;
          if (j + 1 < items.length && before(items[j + 1], items[j])) j++;
          if (!before(items[j], last)) break;
          items[i] = items[j];
          items[j] = last;
          i = j;
        }
      }
    }
    return removed;
  }
  evictionIndex() {
    let victim = 0;
    for (let i = 1; i < this.items.length; ++i) {
      const a = this.items[i], b = this.items[victim];
      if (a.children < b.children || (a.children === b.children && a.start < b.start)) victim = i;
    }
    return victim;
  }
}
