import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const { consumer: api } = await import(pathToFileURL(resolve(process.argv[2])));
const vectors = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const bytes = (hex) => Buffer.from(hex, 'hex');
const concat = (...parts) => Buffer.concat(parts);
const heightBytes = (height) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(height);
  return out;
};

function execute(v) {
  switch (v.op) {
    case 'HEIGHTS':
      return api.beefRequiredHeights(bytes(v.a));
    case 'SPV':
      return api.verifySpvAtHeights(bytes(v.a), {
        mode: v.mode ? 'atomic' : 'beef',
        headers: v.headers.map(({ height, id, header }) => ({
          height: BigInt(height), id: bytes(id), header: bytes(header),
        })),
        flags: 25, scriptWork: v.work, minimumFee: BigInt(v.fee),
      });
    case 'MERGE':
      return api.mergeBeef(bytes(v.a), bytes(v.b));
    case 'DECODE':
      return api.decodeAtomicBeef(bytes(v.a));
    case 'ENCODE':
      return api.encodeAtomicBeef(bytes(v.a), bytes(v.b));
    default:
      throw new Error('unknown fixture operation');
  }
}

for (const v of vectors) {
  const result = execute(v);
  assert.equal(result.status, v.status === 0 ? 'ok' : 'invalid-receipt', v.id);
  if (v.status === 0) {
    const actual = {
      HEIGHTS: () => concat(...result.heights.map(heightBytes)),
      SPV: () => concat(result.txid, result.totalFeeLE),
      MERGE: () => bytes(result.beef),
      DECODE: () => concat(result.subjectTxid, result.beef),
      ENCODE: () => bytes(result.atomicBeef),
    }[v.op]();
    assert.equal(actual.toString('hex'), v.expected, v.id);
  }
  console.log(v.id);
}
