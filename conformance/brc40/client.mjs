import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('usage: client.mjs <pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'esm/consumer.mjs')).href);

const SPEC_ORDER = [
  'provenTx', 'outputBasket', 'outputTag', 'txLabel',
  'transaction', 'output', 'txLabelMap', 'outputTagMap',
  'certificate', 'certificateField', 'commission', 'provenTxReq',
];
const ZEROS = Array(12).fill(0);
const ALL_EMPTY = Array(12).fill(true);

let cases = 0;

// 1. Offset list validation (§Request Rules)
assert.equal(core.brc40ValidateOffsets(SPEC_ORDER).status, 'ok');
assert.equal(core.brc40ValidateOffsets([...SPEC_ORDER].reverse()).status, 'invalid-format');
assert.equal(core.brc40ValidateOffsets(SPEC_ORDER.slice(0, 11)).status, 'invalid-format');
const dup = [...SPEC_ORDER]; dup[11] = dup[0];
assert.equal(core.brc40ValidateOffsets(dup).status, 'invalid-format');
const unk = [...SPEC_ORDER]; unk[5] = 'monitorEvent';
assert.equal(core.brc40ValidateOffsets(unk).status, 'invalid-format');
cases += 5;

// 2. Cursor & completion transitions (§Sync State, §Completion Condition, §Advancing Sync State)
const countsMid = [2, 1, 0, 0, 5, 10, 0, 0, 0, 0, 0, 0];
const statesInc = [true, true, true, true, false, true, true, true, true, true, true, true];

// Initial full sync (since=null), incomplete chunk
const r1 = core.brc40AdvanceCycle({
  since: null,
  counts: countsMid,
  entityEmptyStates: statesInc,
  cycleMaxUpdated: '2026-01-05T10:00:00.000Z',
});
assert.equal(r1.status, 'ok');
assert.equal(r1.complete, false);
assert.equal(r1.since, null);
assert.deepEqual(r1.counts, countsMid);

// Completed cycle with new max updated_at
const r2 = core.brc40AdvanceCycle({
  since: '2026-01-01T00:00:00.000Z',
  counts: countsMid,
  entityEmptyStates: ALL_EMPTY,
  cycleMaxUpdated: '2026-01-05T10:00:00.000Z',
});
assert.equal(r2.status, 'ok');
assert.equal(r2.complete, true);
assert.equal(r2.since, '2026-01-05T10:00:00.000Z');
assert.deepEqual(r2.counts, ZEROS);

// Completed empty cycle (cycleMaxUpdated=null) preserves prior since and resets counts
const r3 = core.brc40AdvanceCycle({
  since: '2026-01-05T10:00:00.000Z',
  counts: countsMid,
  entityEmptyStates: ALL_EMPTY,
  cycleMaxUpdated: null,
});
assert.equal(r3.status, 'ok');
assert.equal(r3.complete, true);
assert.equal(r3.since, '2026-01-05T10:00:00.000Z');
assert.deepEqual(r3.counts, ZEROS);

// Calendar-invalid timestamps rejected (Feb 31, non-leap Feb 29)
assert.equal(core.brc40AdvanceCycle({
  since: '2026-02-31T00:00:00.000Z',
  counts: ZEROS,
  entityEmptyStates: ALL_EMPTY,
}).status, 'invalid-format');
assert.equal(core.brc40AdvanceCycle({
  since: '2026-01-01T00:00:00.000Z',
  counts: ZEROS,
  entityEmptyStates: ALL_EMPTY,
  cycleMaxUpdated: '2025-02-29T00:00:00.000Z',
}).status, 'invalid-format');
// Leap Feb 29 accepted
const rLeap = core.brc40AdvanceCycle({
  since: '2024-02-29T23:59:59.000Z',
  counts: ZEROS,
  entityEmptyStates: ALL_EMPTY,
});
assert.equal(rLeap.status, 'ok');
assert.equal(rLeap.since, '2024-02-29T23:59:59.000Z');
cases += 6;

// 3. idMap consistency (§Consumer Merge Behavior)
const m1 = core.brc40IdMapAdvance({ producerId: 7n, localId: 70n });
assert.equal(m1.status, 'ok');
assert.equal(m1.producerId, 7n);
assert.equal(m1.localId, 70n);

const m2 = core.brc40IdMapAdvance({ existingLocalId: 70n, producerId: 7n, localId: 70n });
assert.equal(m2.status, 'ok');

const m3 = core.brc40IdMapAdvance({ existingLocalId: 70n, producerId: 7n, localId: 71n });
assert.equal(m3.status, 'invalid-transition');
cases += 3;

console.log(`JS_BRC40_OK cases=${cases}`);
