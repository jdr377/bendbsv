import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const { consumer } = await import(pathToFileURL(process.argv[2]).href);
const { cases } = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
for (const row of cases) {
  let state = fromHex(row.prior);
  for (const [index, call] of row.calls.entries()) {
    const id = `${row.id}/${index + 1}`;
    const result = consumer.headerChainVerifyMainnetBatch(state, call.headers.map(fromHex));
    assert.equal(result.status, call.status, id);
    if (result.status === 'ok') {
      const expected = fromHex(call.tip);
      assert.equal(createHash('sha256').update(result.state).digest('hex'), call.stateSha256, id);
      assert.equal(result.tip.height, new DataView(expected.buffer).getBigUint64(0, true), id);
      assert.deepEqual(result.tip.headerId, expected.slice(8, 40), id);
      assert.deepEqual(result.tip.cumulativeWork, expected.slice(40, 72), id);
      state = result.state;
    }
    console.log(id);
  }
}
