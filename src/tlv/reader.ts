import { settings } from '../types.js';
import type { Identifier, Limits, Mode, ReadOptions } from '../types.js';
import { checkOffset, failure, HeaderReader } from './header.js';
import type { Failure } from './header.js';
import { ArrayBytes, checkValue, ContentCheck, formError, primitiveSizeError, stringTag } from './primitive.js';
import type { Bytes } from './primitive.js';

export interface TlvNode extends Identifier {
  start: number;
  contentStart: number;
  contentEnd: number;
  end: number;
  indefinite: boolean;
  children: TlvNode[];
}
export type ReadResult = Failure | {
  status: 'complete';
  node: TlvNode;
  end: number;
  der: 'structural' | 'nonDer';
  reasons: string[];
};

interface Frame {
  /** The closest enclosing definite end, including this value if definite. */
  boundary: number;
  indefinite: boolean;
  children: number;
  stringType: number;
  unused: number;
  node?: TlvNode;
}
interface Primitive {
  tag: number;
  start: number;
  end: number;
  checker?: ContentCheck;
}

export interface Budget { remaining: number }

/**
 * A candidate is a cursor and an explicit stack. All lengths and resume points are
 * relative to its start, so the scanner may move the buffer origin between pushes.
 * Only a completed candidate needs a materialized tree.
 */
export class Reader {
  next = 1;
  cursor = 0;
  root?: Identifier;
  expectedEnd?: number;
  node?: TlvNode;
  nodes = 0;
  children = 0;
  readonly differences = new Set<string>();
  private header?: HeaderReader;
  private primitive?: Primitive;
  private readonly stack: Frame[] = [];
  private done = false;

  constructor(public start: number, readonly mode: Mode, readonly limits: Limits, readonly build = false) {}

  get due() { return this.start + this.next; }
  /** Reject contradictions already visible in a not-yet-complete child. */
  isPartial(data: Bytes, available: number) {
    if (!this.root?.constructed || !this.children || this.done) return false;
    const p = this.primitive;
    if (!p) return true;
    const from = this.start + p.start;
    const received = available - from;
    if (p.checker && p.tag !== 28 && p.tag !== 30)
      return !p.checker.check(p.tag, data, this.start + this.cursor, available, false);
    if (p.tag===3 && received && data.at(from)>7) return false;
    if ((p.tag===2 || p.tag===10) && received>=2)
      return !checkValue(p.tag,data,from,available);
    return true;
  }

  private close(unused = 0) {
    const parent = this.stack.at(-1);
    if (!parent) {
      this.done = true;
      return;
    }
    parent.children++;
    if (this.stack.length === 1) this.children++;
    if (parent.stringType === 3) parent.unused = unused;
  }

  private closeFrame(eoc: number) {
    const frame = this.stack.pop()!;
    if (frame.node) {
      frame.node.end = this.start + this.cursor;
      frame.node.contentEnd = frame.node.end - eoc;
    }
    this.close(frame.unused);
  }

  /** Returns complete, needMore, or a stable invalid/limit code. */
  advance(data: Bytes, available: number, budget: Budget): string {
    const { limits, mode, start } = this;
    const count = Math.min(available - start, limits.maxElementBytes);
    while (!this.done) {
      const parent = this.stack.at(-1);
      const boundary = parent?.boundary ?? Infinity;

      if (this.primitive) {
        const p = this.primitive;
        const next = p.checker ? Math.min(this.cursor + 512, p.end) : p.end;
        if (count < next) {
          this.next = next;
          return 'needMore';
        }
        if (p.checker) {
          budget.remaining -= next - this.cursor;
          if (budget.remaining < 0) return 'LIMIT_WORK';
          const error = p.checker.check(p.tag, data, start + this.cursor, start + next, next === p.end);
          if (error) return error;
        }
        this.cursor = next;
        if (next < p.end) continue;
        if (--budget.remaining < 0) return 'LIMIT_WORK';
        const error = checkValue(p.tag, data, start + p.start, start + p.end);
        if (error) {
          if (mode === 'der' || !error.startsWith('DER_')) return error;
          this.differences.add(error);
        }
        this.primitive = undefined;
        this.close(p.tag === 3 ? data.at(start + p.start) : 0);
        continue;
      }

      if (!this.header && parent && !parent.indefinite && this.cursor === boundary) {
        this.closeFrame(0);
        continue;
      }
      if (this.cursor >= boundary || (!this.header && boundary - this.cursor === 1)) return 'PARENT_BOUNDARY';
      if (this.cursor >= limits.maxElementBytes) return 'LIMIT_SIZE';
      if (this.cursor >= count) {
        this.next = this.cursor + 1;
        return 'needMore';
      }
      if (--budget.remaining < 0) return 'LIMIT_WORK';
      const h = this.header ??= new HeaderReader(this.cursor);
      const b = data.at(start + this.cursor++);
      const error = h.read(b, mode, limits);
      if (error) return error;
      if (!h.ready) {
        if (h.hasTag && h.tagClass==='universal' && h.tagNumber===0) {
          if (!parent?.indefinite || h.constructed || this.cursor-h.start!==1) return 'UNEXPECTED_EOC';
        } else if (h.hasTag) {
          const invalid = formError(h,mode);
          if (invalid) return invalid;
        }
        continue;
      }
      this.header = undefined;
      if (h.tagClass === 'universal' && h.tagNumber === 0) {
        if (!parent?.indefinite || h.constructed || h.length || this.cursor - h.start !== 2) return 'UNEXPECTED_EOC';
        this.closeFrame(2);
        continue;
      }

      const end = this.cursor + h.length;
      if (end > boundary || (h.indefinite && this.cursor + 2 > boundary)) return 'PARENT_BOUNDARY';
      if (end > limits.maxElementBytes) return 'LIMIT_SIZE';
      if (this.stack.length >= limits.maxDepth) return 'LIMIT_DEPTH';
      if (++this.nodes > limits.maxNodes) return 'LIMIT_NODES';
      const form = formError(h, mode);
      if (form) return form;
      const tag = h.tagClass === 'universal' ? h.tagNumber : -1;
      if (parent?.stringType) {
        if (tag !== parent.stringType) return 'WRONG_STRING_COMPONENT';
        if (parent.unused) return 'NONFINAL_UNUSED_BITS';
      }
      if (h.nonDerLength) this.differences.add('DER_NON_MINIMAL_LENGTH');
      if (h.indefinite) this.differences.add('DER_INDEFINITE');
      if (!this.root) {
        this.root = h.identifier();
        this.expectedEnd = h.indefinite ? undefined : end;
      }
      let node: TlvNode | undefined;
      if (this.build) {
        node = { ...h.identifier(), start: start + h.start, contentStart: start + this.cursor,
          contentEnd: start + end, end: start + end, indefinite: h.indefinite, children: [] };
        if (parent?.node) parent.node.children.push(node);
        else this.node = node;
      }
      if (h.constructed) {
        const stringType = stringTag(tag) ? tag : 0;
        if (stringType) this.differences.add('DER_CONSTRUCTED_STRING');
        this.stack.push({
          boundary: h.indefinite ? boundary : end, indefinite: h.indefinite, children: 0,
          stringType, unused: 0, node,
        });
      } else {
        const sizeError = primitiveSizeError(tag, h.length);
        if (sizeError) return sizeError;
        this.primitive = { tag, start: this.cursor, end,
          checker: ContentCheck.needed(tag) ? new ContentCheck() : undefined };
      }
    }
    return 'complete';
  }
}

export function readElement(bytes: Uint8Array, options: ReadOptions = {}, start = 0): ReadResult {
  checkOffset(bytes, start);
  const { mode, limits } = settings(options);
  const reader = new Reader(start, mode, limits, true);
  const result = reader.advance(new ArrayBytes(bytes), bytes.length, { remaining: Infinity });
  if (result === 'needMore') return { status: 'needMore', next: reader.due };
  if (result !== 'complete') return failure(result);
  const node = reader.node!;
  return { status: 'complete', node, end: node.end,
    der: reader.differences.size ? 'nonDer' : 'structural', reasons: [...reader.differences] };
}

/** Return the logical contents of a string, preserving the original TLV coordinates. */
export function valueBytes(node: TlvNode, bytes: Uint8Array, baseTag = node.tagNumber): Uint8Array {
  if (!node.constructed || !stringTag(baseTag)) return bytes.subarray(node.contentStart, node.contentEnd);
  const skip = baseTag === 3 ? 1 : 0;
  const stack = [node], parts: Uint8Array[] = [];
  let total = skip, unused = 0;
  while (stack.length) {
    const child = stack.pop()!;
    if (child.constructed) {
      for (let i = child.children.length - 1; i >= 0; --i) stack.push(child.children[i]);
    } else {
      if (skip) unused = bytes[child.contentStart];
      const part = bytes.subarray(child.contentStart + skip, child.contentEnd);
      parts.push(part);
      total += part.length;
    }
  }
  const out = new Uint8Array(total);
  if (skip) out[0] = unused;
  let offset = skip;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
