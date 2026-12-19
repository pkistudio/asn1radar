import { createPkiComponentCorpus, findAsn1Candidates, parseAsn1DefinitionCorpus } from '@pkistudio/asn1defsifter/core';
import type { TlvNode as SifterNode } from '@pkistudio/asn1defsifter/core';
import { decodeOid } from '../tlv/primitive.js';
import { readElement } from '../tlv/reader.js';
import type { TlvNode } from '../tlv/reader.js';
import { configError, DEFAULT_LIMITS } from '../types.js';

export function toSifterNode(node: TlvNode, bytes: Uint8Array, base = node.start): SifterNode {
  const { tagClass, tagNumber, constructed, start, end, children } = node;
  const value = bytes.subarray(node.contentStart, node.contentEnd);
  return {
    tagClass, tagNumber, constructed, start: start - base, end: end - base,
    valueBytes: value, encodedBytes: bytes.subarray(start, end),
    oid: tagClass === 'universal' && tagNumber === 6 ? decodeOid(value) : undefined,
    children: children.map(child => toSifterNode(child, bytes, base)),
  };
}

/** Independent second opinion for trusted, Sifter-compatible corpora. Its scores
 * never bypass Radar's constraint, encoding, or PKI checks. */
export function createSifter(options: { sources?: string[]; profile?: 'pki' }) {
  const modules = options.profile === 'pki' ? createPkiComponentCorpus().modules : [];
  if (options.sources?.length) modules.push(...parseAsn1DefinitionCorpus(options.sources).modules);
  const count = modules.reduce((n, m) => n + m.types.length, 0);
  if (!count || count > DEFAULT_LIMITS.maxTypes) configError('Invalid Sifter type count');
  return (bytes: Uint8Array) => {
    const result = readElement(bytes);
    if (result.status !== 'complete' || result.end !== bytes.length) return [];
    return findAsn1Candidates(toSifterNode(result.node, bytes), { schemaCorpus: { modules }, maxResults: count });
  };
}
