import type { Finding, Summary, Diagnostic, Relation, Source, Mode, Roots, ScanLevel, InferenceResult } from '../src/index.js';
export interface Preferences {
  level: ScanLevel;
  mode: Mode;
  roots: Roots;
  profile: boolean;
  partials: boolean;
  sources: Source[];
  maxElementBytes: number;
}
export interface Job {
  action: 'scan' | 'infer';
  blob: Blob;
  options: Preferences;
}
export interface ScanReport {
  findings: Finding[];
  summary: Summary;
  relations: Relation[];
  diagnostics: Diagnostic[];
  samples: Uint8Array;
  omitted: number;
  elapsed: number;
}
export type Reply =
  | { kind:'progress'; processed:number }
  | { kind:'report'; report:ScanReport }
  | { kind:'proposal'; proposal:InferenceResult }
  | { kind:'error'; message:string };
