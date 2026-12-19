import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../dist/index.js';

test('two DER sequences at arbitrary byte offsets in the 16-byte sample', () => {
  const input = Buffer.from('aabb3006020101020103ff300302017f', 'hex');
  const events = Array.from(scan(input, { roots: 'sequence' }));
  const hits = events.filter(event => event.kind === 'hit').map(event => event.finding);
  assert.deepEqual(hits.map(({ start, end }) => [start, end]), [[2n, 10n], [11n, 16n]]);
  assert.equal(events.at(-1).hits, 2n);
});
