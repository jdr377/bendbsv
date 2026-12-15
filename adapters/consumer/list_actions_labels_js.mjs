// W5-05 BRC-153 consumer-bridge JS driver (see test_list_actions_labels.py).
// Usage: node list_actions_labels_js.mjs <path-to-staged-wallet.mjs>
// Prints one canonical line per case; the Python runner compares the shared
// lines byte-for-byte with the C driver (list_actions_labels_c.c).
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const wallet = await import(pathToFileURL(process.argv[2]).href);
const { listActions } = wallet;

const txid = (i) => Uint8Array.from({ length: 32 }, (_, j) => (j === 0 ? i : 0));
const hex = (b) => Buffer.from(b).toString('hex');
const ref = (bytes) => Uint8Array.from(bytes);

function canonical(id, result, withLabels) {
  if (result.status !== 'ok') {
    console.log(`case ${id} status=${result.status} total=- rows=-`);
    return;
  }
  const rows = result.rows.map((row) => (withLabels
    ? `${hex(row.txid)}:${(row.labels ?? []).join(',')}`
    : hex(row.txid))).join(';');
  console.log(`case ${id} status=ok total=${result.total} rows=${rows || '-'}`);
}

// 1. labels-ok: forged `reference ...` labels replaced by exactly one
//    wallet-authored label from the supplied reference bytes (BRC-153).
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01, 0x02, 0xff]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay', 'reference deadbeef', 'x'], reference: ref([0x41, 0x42, 0x43]) },
    { txid: txid(2), satoshis: 3n, labels: ['reference 0000', 'reference ffff', 'y'], reference: ref([0x00]) },
  ];
  const r = listActions({ permission: 'authorized', rows, includeLabels: true });
  assert.equal(r.status, 'ok', JSON.stringify(r));
  assert.equal(r.total, 3);
  assert.deepEqual(r.rows.map((row) => row.labels), [
    ['pay', 'reference 0102ff'],
    ['pay', 'x', 'reference 414243'],
    ['y', 'reference 00'],
  ]);
  canonical('labels-ok', r, true);
}

// 2. missing-selected: a selected row without a supplied reference fails the
//    whole result (no partial rows).
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay'] },
    { txid: txid(2), satoshis: 3n, labels: ['pay'], reference: ref([0x03]) },
  ];
  const r = listActions({ permission: 'authorized', rows, includeLabels: true });
  assert.equal(r.status, 'missing-reference', JSON.stringify(r));
  assert.equal(r.rows, undefined);
  canonical('missing-selected', r, true);
}

// 3. missing-unselected: the incomplete row is outside the page.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay'], reference: ref([0x02]) },
    { txid: txid(2), satoshis: 3n, labels: ['pay'] },
  ];
  const r = listActions({ permission: 'authorized', rows, includeLabels: true, limit: 2 });
  assert.equal(r.status, 'ok', JSON.stringify(r));
  assert.equal(r.total, 3);
  assert.deepEqual(r.rows.map((row) => row.labels), [
    ['pay', 'reference 01'],
    ['pay', 'reference 02'],
  ]);
  canonical('missing-unselected', r, true);
}

// 4. Mixed page by label filter: selecting the incomplete row fails;
//    selecting only the complete row succeeds.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['hit'], reference: ref([0xaa]) },
    { txid: txid(1), satoshis: 2n, labels: ['hit'] },
    { txid: txid(2), satoshis: 3n, labels: ['miss'], reference: ref([0xbb]) },
  ];
  const bad = listActions({ permission: 'authorized', rows, labels: ['hit'], includeLabels: true });
  assert.equal(bad.status, 'missing-reference', JSON.stringify(bad));
  canonical('mixed-filter-missing', bad, true);
  const good = listActions({ permission: 'authorized', rows, labels: ['miss'], includeLabels: true });
  assert.equal(good.status, 'ok', JSON.stringify(good));
  assert.equal(good.total, 1);
  assert.deepEqual(good.rows[0].labels, ['miss', 'reference bb']);
  canonical('mixed-filter-ok', good, true);
}

// 5. labels-disabled: legacy selection-only reply is unchanged, incomplete
//    rows are fine and no labels are exposed.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay'] },
    { txid: txid(2), satoshis: 3n, labels: ['pay'], reference: ref([0x03]) },
  ];
  const r = listActions({ permission: 'authorized', rows });
  assert.equal(r.status, 'ok', JSON.stringify(r));
  assert.equal(r.total, 3);
  assert.deepEqual(r.rows.map((row) => Object.keys(row)), [['txid'], ['txid'], ['txid']]);
  canonical('labels-disabled', r, false);
}

// 6. empty-reference: zero-length supplied bytes count as missing.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay'], reference: new Uint8Array(0) },
  ];
  const r = listActions({ permission: 'authorized', rows, includeLabels: true });
  assert.equal(r.status, 'missing-reference', JSON.stringify(r));
  canonical('empty-reference', r, true);
}

// 7. Stable totals across pages.
{
  const rows = Array.from({ length: 5 }, (_, i) => ({
    txid: txid(i), satoshis: BigInt(i + 1), labels: [`l${i}`], reference: ref([0x10 + i]),
  }));
  for (const [page, offset] of [[0, 0], [1, 2], [2, 4]]) {
    const r = listActions({ permission: 'authorized', rows, includeLabels: true, limit: 2, offset });
    assert.equal(r.status, 'ok', JSON.stringify(r));
    assert.equal(r.total, 5);
    canonical(`stable-page-${page}`, r, true);
  }
}

// 8. Labels with the createdAtMs column (mode bits 1+2): the reference blob
//    follows the optional time field.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], createdAtMs: 1000n, reference: ref([0x01]) },
    { txid: txid(1), satoshis: 2n, labels: ['pay'], createdAtMs: 2000n, reference: ref([0x02]) },
  ];
  const r = listActions({ permission: 'authorized', rows, includeLabels: true });
  assert.equal(r.status, 'ok', JSON.stringify(r));
  assert.deepEqual(r.rows.map((row) => row.labels), [
    ['pay', 'reference 01'],
    ['pay', 'reference 02'],
  ]);
  canonical('labels-with-time', r, true);
}

// 9. Permission denied in labels mode stays permission-denied.
{
  const rows = [
    { txid: txid(0), satoshis: 1n, labels: ['pay'], reference: ref([0x01]) },
  ];
  const r = listActions({ permission: 'denied', rows, includeLabels: true });
  assert.equal(r.status, 'permission-denied', JSON.stringify(r));
  canonical('denied-labels', r, true);
}

// JS-wrapper controls (no C counterpart): reference must be bytes when present.
{
  const bad = listActions({
    permission: 'authorized', includeLabels: true,
    rows: [{ txid: txid(0), satoshis: 1n, labels: ['pay'], reference: 'not-bytes' }],
  });
  assert.equal(bad.status, 'bad-argument', JSON.stringify(bad));
  canonical('js-invalid-reference-type', bad, true);

  const big = listActions({
    permission: 'authorized', includeLabels: true,
    rows: [{ txid: txid(0), satoshis: 1n, labels: ['pay'], reference: new Uint8Array(70000) }],
  });
  assert.equal(big.status, 'resource-limit', JSON.stringify(big));
  canonical('js-oversize-reference', big, true);
}

console.log('LIST_ACTIONS_LABELS_JS_OK');
