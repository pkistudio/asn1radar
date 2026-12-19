import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readElement } from '../dist/index.js';
import { cert, spki } from './fixtures/mixed.mjs';
import { createPkiComponentCorpus, parseAsn1DefinitionCorpus, findAsn1Candidates } from '@pkistudio/asn1defsifter/core';

test('published Sifter 0.1.5 contract, neutral positions, custom and built-in corpus', async () => {
  const { toSifterNode, createSifter } = await import('../dist/adapters/sifter.js');
  const schemaCorpus = createPkiComponentCorpus();
  const n = toSifterNode(readElement(spki).node, spki);
  assert.equal(n.start,0);
  assert.equal(n.end,44);
  assert.equal(n.children[0].children[0].oid,'1.3.101.112');
  assert.equal(findAsn1Candidates(n,{ schemaCorpus })[0].typeName,'SubjectPublicKeyInfo');
  const pair = Buffer.from('3006020101020103','hex');
  const corpus = parseAsn1DefinitionCorpus('Pairs DEFINITIONS ::= BEGIN Pair ::= SEQUENCE { a INTEGER, b INTEGER } END');
  assert.equal(findAsn1Candidates(toSifterNode(readElement(pair).node, pair),{ schemaCorpus:corpus })[0].typeName,'Pair');
  assert.equal(createSifter({profile:'pki'})(cert)[0].typeName, 'Certificate');
  assert.equal(createSifter({sources:['Test DEFINITIONS ::= BEGIN Pair ::= SEQUENCE { r INTEGER, s INTEGER } END']})(pair)[0].typeName,'Pair');
});
