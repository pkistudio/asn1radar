import { createRequire } from 'node:module';
import { decodeOid } from '../tlv/primitive.js';
import { readElement } from '../tlv/reader.js';
import type { TlvNode } from '../tlv/reader.js';
import { configError, DEFAULT_LIMITS } from '../types.js';
import type { Confidence, Identifier } from '../types.js';

export interface ResolverNode extends Identifier {
  tagName: string;
  start: number;
  end: number;
  valueBytes: Uint8Array;
  encodedBytes: Uint8Array;
  value: unknown;
  oid?: string;
  children: ResolverNode[];
  encapsulated: boolean;
  indefinite: boolean;
}

export interface ResolverCandidate {
  typeName: string;
  moduleName: string;
  score: number;
  confidence: Confidence;
  evidence: string[];
  diagnostics: { severity: 'info' | 'warning' | 'error'; path: string; message: string }[];
  ambiguities: string[];
  matchedPaths: { nodePath: string; schemaPath: string }[];
}

// Resolver 0.1.3 ships CommonJS without declarations. Keep this boundary local
// to the optional Node entry point so the scanner and browser never load it.
interface Corpus { modules: { types: unknown[] }[] }
const resolver: {
  createPkiComponentCorpus(): Corpus;
  parseAsn1DefinitionCorpus(sources: string[]): Corpus;
  getNodeTagName(node: Identifier): string;
  findAsn1Candidates(node: ResolverNode, options: { schemaCorpus: Corpus; maxResults: number }): ResolverCandidate[];
} = createRequire(import.meta.url)('@pkistudio/asn1resolver/core');

export function toResolverNode(node: TlvNode, bytes: Uint8Array, base = node.start): ResolverNode {
  const { tagClass, tagNumber, constructed, start, end, children, indefinite } = node;
  const valueBytes = bytes.subarray(node.contentStart, node.contentEnd);
  return {
    tagClass, tagNumber, constructed, tagName: resolver.getNodeTagName(node),
    start: start - base, end: end - base, indefinite, encapsulated: false,
    valueBytes, encodedBytes: bytes.subarray(start, end), value: undefined,
    oid: tagClass === 'universal' && tagNumber === 6 ? decodeOid(valueBytes) : undefined,
    children: children.map(child => toResolverNode(child, bytes, base)),
  };
}

/** Structural comparison for trusted definitions. These rankings do not
 * replace Radar's encoding, constraint or PKI checks. */
export function createResolver(options: { sources?: string[]; profile?: 'pki' }) {
  // Resolver caches its built-in corpus. Never append user modules to that array.
  const modules = options.profile === 'pki' ? [...resolver.createPkiComponentCorpus().modules] : [];
  if (options.sources?.length) modules.push(...resolver.parseAsn1DefinitionCorpus(options.sources).modules);
  const count = modules.reduce((n, m) => n + m.types.length, 0);
  if (!count || count > DEFAULT_LIMITS.maxTypes) configError('Invalid Resolver type count');
  return (bytes: Uint8Array): ResolverCandidate[] => {
    const result = readElement(bytes);
    if (result.status !== 'complete' || result.end !== bytes.length) return [];
    return resolver.findAsn1Candidates(toResolverNode(result.node, bytes), { schemaCorpus: { modules }, maxResults: count });
  };
}
