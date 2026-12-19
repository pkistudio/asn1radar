import type { CompiledSchema, TypeCandidate, Mode, Limits } from '../types.js';
import type { TlvNode, Budget } from '../tlv/reader.js';

/** Internal fast path. External CompiledSchema implementations only need resolve(). */
export const resolveChecked = Symbol('resolveChecked');
export interface MatchContext {
  node: TlvNode;
  bytes: Uint8Array;
  mode: Mode;
  limits: Limits;
  budget: Budget;
}
export interface MatchResult {
  candidates: TypeCandidate[];
  limit?: string;
  nonDer?: string[];
}
export interface CheckedSchema extends CompiledSchema {
  [resolveChecked](context: MatchContext): MatchResult;
}
