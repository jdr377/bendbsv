import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [, , index, fixturePath] = process.argv;
const { consumer } = await import(pathToFileURL(index));
assert.equal(consumer.ABI_VERSION, 1);

const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'));
const statuses = [
  'ok', 'bad-argument', 'bad-byte', 'truncated', 'trailing', 'non-minimal', 'too-long',
  'unsupported', 'no-output', 'invalid-receipt', 'untrusted-anchor', 'missing-finality-context',
  'missing-spend-evidence', 'subject-fee-not-positive', 'payment-terms-mismatch',
  'script-invalid', 'missing-dependency', 'resource-limit', 'fee-below-policy',
];

for (const entry of fixtures) {
  const bytes = entry.oversize ? new Uint8Array(entry.oversize) : fromHex(entry.bytes);
  let result;
  if (!entry.mode) {
    result = consumer.inspectRawTx(bytes);
  } else {
    const { view, policy, payment_terms: terms } = entry;
    result = consumer.verifyReceipt(bytes, {
      mode: entry.mode,
      baseHeight: BigInt(view.base_height),
      anchor: view.anchor && { height: BigInt(view.anchor.height), id: fromHex(view.anchor.id) },
      headers: view.headers_hex.map(fromHex),
      flags: 25 | (policy.chronicle ? 2 : 0),
      scriptWork: policy.budget,
      minimumFee: BigInt(policy.minimum_tx_fee),
      finality: policy.finality && {
        height: BigInt(policy.finality.height), medianTimePast: BigInt(policy.finality.median_time_past),
      },
      terms,
    });
  }
  const code = statuses.indexOf(result.status);
  assert.ok(code >= 0, entry.id + ' ' + result.status);
  if (code === 0) {
    const amount = result.subjectFeeLE ?? result.amountLE;
    assert.notEqual(result.txid.buffer, bytes.buffer);
    assert.notEqual(amount.buffer, bytes.buffer);
    assert.notEqual(amount.buffer, result.txid.buffer);
    console.log(entry.id, code, toHex(result.txid), toHex(amount));
  } else {
    assert.deepEqual(Object.keys(result), ['status']);
    console.log(entry.id, code);
  }
}
