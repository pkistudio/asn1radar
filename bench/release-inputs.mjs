// Deterministic inputs for comparison with the original v0.2.0 browser measurements.
const MiB = 1 << 20;
const size = 4 * MiB;

function random(length) {
  const data = Buffer.alloc(length);
  let x = 0x23d7231;
  for (let i = 0; i < length; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    data[i] = x & 255;
  }
  return data;
}

export function benchmarkInputs(cms) {
  const hex = '<' + cms.toString('hex').toUpperCase() + '>';
  const base64 = cms.toString('base64');
  const wrapped = '"' + base64.match(/.{1,64}/g).join('\r\n') + '"';
  function insert(bytes) {
    // One field starts on a 64 KiB boundary and the other just before a boundary.
    bytes.write(hex, 65536 - 1);
    bytes.write(wrapped, 65536 * 11 - 2);
    return bytes;
  }
  function dense(encoding) {
    const raw = random(encoding === 'hex' ? MiB / 2 - 1 : (MiB / 4 - 1) * 3);
    cms.copy(raw, 875);
    raw[0] = 0x89;
    const data = Buffer.alloc(size);
    const encoded = raw.toString(encoding);
    for (let i = 0; i < size; i += MiB) data.write(encoded, i);
    return data;
  }
  const line = '2026-12-20T06:50:05.399Z INFO process 2618 state ok 200 GET /a/task '
    + 'record-id=6B4CF2E3 config=cust-55b5 client=172.16.0.1 time=33ms\n';
  const raw = random(size);
  return {
    'random-4MiB.bin': raw,
    'sparse-4MiB.bin': insert(Buffer.from(raw)),
    'log-4MiB.txt': insert(Buffer.alloc(size, line)),
    'hex-heavy-4MiB.bin': dense('hex'),
    'base64-heavy-4MiB.bin': dense('base64'),
    'many-cms-128.txt': Buffer.from(('field="' + base64 + '"\n').repeat(128)),
  };
}
