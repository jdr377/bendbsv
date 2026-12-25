import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('usage: client.mjs <pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'esm/consumer.mjs')).href);

// Independent RFC 8785 (UTF-16 code unit key order) canonical JSON oracle
function jcsOracle(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcsOracle).join(',') + ']';
  const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcsOracle(v[k])).join(',') + '}';
}

const TS = '2026-01-02T03:04:05.006Z';
const ID_STORAGE = '02' + '11'.repeat(32);
const ID_USER = '03' + '22'.repeat(32);

function makeVec1() {
  return {
    brc: 38,
    title: 'User Wallet Data Format',
    formatVersion: 1,
    exportedAt: TS,
    sourceStorage: {
      storageIdentityKey: ID_STORAGE,
      storageName: 'synthetic',
      chain: 'test',
      dbtype: 'SQLite',
      maxOutputScript: 1024,
      created_at: TS,
      updated_at: TS,
    },
    user: {
      userId: 1,
      identityKey: ID_USER,
      activeStorage: ID_STORAGE,
      created_at: TS,
      updated_at: TS,
    },
    tables: {
      outputBaskets: [],
      provenTxs: [],
      provenTxReqs: [],
      transactions: [],
      commissions: [],
      outputs: [],
      outputTags: [],
      outputTagMaps: [],
      txLabels: [],
      txLabelMaps: [],
      certificates: [],
      certificateFields: [],
      syncStates: [],
    },
  };
}

let cases = 0;

// 1. Canonical Vector 1 matches BRC-39 §14.1 pinned SHA-256 exactly
const v1 = makeVec1();
const oracleV1 = jcsOracle(v1);
assert.equal(oracleV1.length, 874);
const shaV1 = createHash('sha256').update(oracleV1, 'utf8').digest('hex');
assert.equal(shaV1, 'e76c1eb7a57cdf87e8d8a9c50b783e50decffb54c586bb86fa63186d7a31e48c');

const rVal = core.brc38Validate(oracleV1);
assert.equal(rVal.status, 'ok');
const rCan = core.brc38ValidatedCanonical(JSON.stringify(v1));
assert.equal(rCan.status, 'ok');
assert.equal(rCan.canonical, oracleV1);
cases += 2;

// 2. Populated document with unsorted rows -> canonical sorts by PK & validates
const rich = makeVec1();
rich.tables.outputBaskets = [
  { basketId: 2, userId: 1, name: 'tokens', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
  { basketId: 1, userId: 1, name: 'default', numberOfDesiredUTXOs: 10, minimumDesiredUTXOValue: 1000, isDeleted: false, created_at: TS, updated_at: TS },
];
rich.tables.transactions = [
  { transactionId: 10, userId: 1, status: 'completed', reference: 'cmVmMTA=', isOutgoing: false, satoshis: 5000, description: 'incoming', created_at: TS, updated_at: TS },
];
rich.tables.outputs = [
  { outputId: 100, userId: 1, transactionId: 10, basketId: 1, spendable: true, change: false, vout: 0, satoshis: 5000, providedBy: 'you', purpose: 'payment', type: 'P2PKH', created_at: TS, updated_at: TS },
];
// Unsorted fails strict validate_document, passes canonical_document which sorts by PK, and sorted result passes validate_document!
assert.equal(core.brc38Validate(JSON.stringify(rich)).status, 'invalid-format');
const richCan = core.brc38Canonical(JSON.stringify(rich));
assert.equal(richCan.status, 'ok');
assert.equal(core.brc38Validate(richCan.canonical).status, 'ok');
const parsedRich = JSON.parse(richCan.canonical);
assert.deepEqual(parsedRich.tables.outputBaskets.map((r) => r.basketId), [1, 2]);
cases += 3;

// 3. Export selection (§6): isolates userId=1 across ALL user-owned tables and excludes userId=2 and monitorEvents
const snapshot = {
  settings: rich.sourceStorage,
  users: [
    rich.user,
    { userId: 2, identityKey: '02' + '33'.repeat(32), activeStorage: ID_STORAGE, created_at: TS, updated_at: TS },
  ],
  monitorEvents: [{ id: 1, event: 'internal-only', created_at: TS }],
  ...rich.tables,
  outputBaskets: [
    ...rich.tables.outputBaskets,
    { basketId: 9, userId: 2, name: 'other-user', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
  ],
  transactions: [
    ...rich.tables.transactions,
    { transactionId: 99, userId: 2, status: 'completed', reference: 'cmVmOTk=', isOutgoing: false, satoshis: 9999, description: 'other-user-tx', created_at: TS, updated_at: TS },
  ],
};
const sel = core.brc38SelectExport(JSON.stringify(snapshot), 1);
assert.equal(sel.status, 'ok');
const selDoc = JSON.parse(sel.canonical);
assert.equal(selDoc.user.userId, 1);
assert.equal(selDoc.tables.outputBaskets.length, 2);
assert.equal(selDoc.tables.transactions.length, 1);
assert.equal(selDoc.tables.transactions[0].transactionId, 10);
assert.equal('monitorEvents' in selDoc, false);
assert.equal('monitorEvents' in selDoc.tables, false);
cases++;

// 4. Negative controls (header, calendar dates, tables, FK, duplicate PK, secret key)
const negatives = [
  ['bad-brc', (d) => { d.brc = 39; }],
  ['bad-format-version', (d) => { d.formatVersion = 2; }],
  ['bad-title', (d) => { d.title = 'Other Format'; }],
  ['bad-ts-feb30', (d) => { d.exportedAt = '2026-02-30T03:04:05.006Z'; }],
  ['bad-ts-nonleap-feb29', (d) => { d.exportedAt = '2025-02-29T03:04:05.006Z'; }],
  ['bad-ts-year0000', (d) => { d.exportedAt = '0000-01-01T00:00:00.000Z'; }],
  ['missing-table', (d) => { delete d.tables.syncStates; }],
  ['unknown-table', (d) => { d.tables.monitorEvents = []; }],
  ['secret-rootKey', (d) => { d.user.rootKey = 'deadbeef'; }],
  ['secret-mnemonic', (d) => { d.sourceStorage.mnemonic = 'abandon'; }],
  ['dangling-fk-tx', (d) => {
    d.tables.outputs = [{ outputId: 1, userId: 1, transactionId: 999, spendable: true, change: false, vout: 0, satoshis: 10, providedBy: 'you', purpose: 'p', type: 'P2PKH', created_at: TS, updated_at: TS }];
  }],
  ['dup-pk-basket', (d) => {
    d.tables.outputBaskets = [
      { basketId: 1, userId: 1, name: 'a', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
      { basketId: 1, userId: 1, name: 'b', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
    ];
  }],
];
for (const [id, mutate] of negatives) {
  const doc = makeVec1();
  mutate(doc);
  const res = core.brc38Validate(jcsOracle(doc));
  assert.equal(res.status, 'invalid-format', `${id}: expected invalid-format, got ${res.status}`);
  cases++;
}

// Leap-year Feb 29 accepted
const leapDoc = makeVec1();
leapDoc.exportedAt = '2024-02-29T23:59:59.999Z';
assert.equal(core.brc38Validate(jcsOracle(leapDoc)).status, 'ok');
cases++;

console.log(`JS_BRC38_OK cases=${cases}`);
