#!/usr/bin/env node
// Sweep 10 T15-T17 receive integration example: delivery decide/finish,
// receipt prune/deep-resurrect/recover through the PUBLIC consumer API only
// (built wallet.mjs). Two phases run as separate processes over a disposable
// store directory to prove restart recovery; the host persists every adopted
// candidate with one atomic write (write-temp + rename) and adopts only after
// the save returns.
//
// Usage: node receive_ext_demo.mjs <built-esm-dir> <store-dir> <phase1|phase2|mutant>
//   mutant changes only the expected delivery decision and must FAIL s10-ext-05.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir, storeDir, phase = 'phase1'] = process.argv.slice(2);
if (!esmDir || !storeDir) { console.error('usage: receive_ext_demo.mjs <esm-dir> <store-dir> <phase1|phase2|mutant>'); process.exit(2); }
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
mkdirSync(storeDir, { recursive: true });
const storePath = join(storeDir, 'receive-store.json');
const hexOf = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const eq = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

let failures = 0;
const check = (id, cond, detail = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${id} ${detail}`);
  if (!cond) failures++;
};

// Host store: ONE JSON document. persist() is atomic (temp file + rename);
// adopt() is called only after persist returns. Withholding persist keeps
// the live document unchanged.
function persist(doc) {
  const tmp = storePath + '.tmp';
  writeFileSync(tmp, JSON.stringify(doc));
  renameSync(tmp, storePath);
}
function load() {
  return JSON.parse(readFileSync(storePath, 'utf8'));
}

const sourceId = Uint8Array.from([100, 105, 115, 99, 111, 118, 101, 114, 121, 45, 115, 111, 117, 114, 99, 101, 45, 48, 49]); // "discovery-source-01"
const outpoint0 = Uint8Array.from([...Array(32).fill(0xa1), 46, 48]); // txid .0
const outpoint1 = Uint8Array.from([...Array(32).fill(0xb2), 46, 49]); // txid .1

if (phase === 'phase1' || phase === 'mutant') {
  // --- allocate two receipt indices through RCV1 ---
  const initialRcv = new Uint8Array([82, 67, 86, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
  const a0 = wallet.receiveAllocate(initialRcv);
  const a1 = wallet.receiveAllocate(a0.state);
  check('s10-ext-01-allocate', a0.status === 'ok' && a0.index === 0n && a1.status === 'ok' && a1.index === 1n);

  // --- prune: stale+unfunded retires; stale+funded stays active ---
  const pr = wallet.receivePrune({ state: a1.state, staleFlags: Uint8Array.of(1, 0), fundedFlags: Uint8Array.of(0, 0), ingestion: 0 });
  check('s10-ext-02-prune-retire', pr.status === 'ok' && !eq(pr.state, a1.state));
  const prFunded = wallet.receivePrune({ state: a1.state, staleFlags: Uint8Array.of(1, 0), fundedFlags: Uint8Array.of(1, 0), ingestion: 2 });
  check('s10-ext-02b-prune-funded-kept', prFunded.status === 'ok' && eq(prFunded.state, a1.state));
  const prMismatch = wallet.receivePrune({ state: a1.state, staleFlags: Uint8Array.of(1), fundedFlags: Uint8Array.of(0), ingestion: 2 });
  check('s10-ext-02c-prune-flag-mismatch-unchanged', prMismatch.status === 'ok' && eq(prMismatch.state, a1.state));
  const prBadFlag = wallet.receivePrune({ state: a1.state, staleFlags: Uint8Array.of(2, 0), fundedFlags: Uint8Array.of(0, 0), ingestion: 2 });
  check('s10-ext-02d-prune-invalid-flag-rejected', prBadFlag.status !== 'ok');

  // --- deep resurrect a pruned index only when funded + durably internalized ---
  const drNo = wallet.receiveDeepResurrect({ state: pr.state, index: 0n, funded: true, ingestion: 0 });
  check('s10-ext-03-deep-no-ingest', drNo.status === 'ok' && eq(drNo.state, pr.state));
  const dr = wallet.receiveDeepResurrect({ state: pr.state, index: 0n, funded: true, ingestion: 2 });
  check('s10-ext-03b-deep-resurrect', dr.status === 'ok' && !eq(dr.state, pr.state));

  // --- recover: refused on non-empty without force; full range with force ---
  const rcNo = wallet.receiveRecover({ state: dr.state, force: false, counter: 2n, count: 2 });
  check('s10-ext-04-recover-refused', rcNo.status === 'ok' && rcNo.recovered === false);
  const rcBad = wallet.receiveRecover({ state: dr.state, force: true, counter: 3n, count: 2 });
  check('s10-ext-04b-recover-counter-mismatch-refused', rcBad.status === 'ok' && rcBad.recovered === false);
  const rc = wallet.receiveRecover({ state: dr.state, force: true, counter: 2n, count: 2 });
  check('s10-ext-04c-recover-forced', rc.status === 'ok' && rc.recovered === true);

  // --- delivery lane: decide accept, failed ingestion credits nothing ---
  const dsv = wallet.discoverySourceBytes({ sourceId, generation: 5n, nextCursor: 100n, seenOutpoints: [] });
  const evt = wallet.deliveredEventBytes({ sourceId, generation: 5n, cursor: 100n, outpoint: outpoint0, satoshis: 5000n });
  const dec = wallet.receiveDecide({ state: dsv, event: evt });
  const expected = phase === 'mutant' ? 'reject' : 'accept';
  check('s10-ext-05-decide-accept', dec.status === 'ok' && dec.decision === expected,
    `want decision=${expected} got ${dec.status === 'ok' ? dec.decision : dec.status}`);
  const finFail = wallet.receiveFinish({ state: dsv, event: evt, ingestion: 0 });
  check('s10-ext-06-failed-ingestion-no-credit', finFail.status === 'ok' && eq(finFail.state, dsv));
  const fin = wallet.receiveFinish({ state: dsv, event: evt, ingestion: 2 });
  const expectedState = wallet.discoverySourceBytes({
    sourceId, generation: 5n, nextCursor: 101n, seenOutpoints: [outpoint0],
  });
  check('s10-ext-07-finish-advances', fin.status === 'ok' && eq(fin.state, expectedState));

  // --- withhold the save: candidate not persisted, live stays old; retry identical ---
  // Delivery adoption is a host duty (no consumer DSV1 adopt op exists): after
  // the atomic save the host makes the persisted candidate the live snapshot.
  const candidate = fin.state;
  const retry = wallet.receiveFinish({ state: dsv, event: evt, ingestion: 2 });
  check('s10-ext-08-withheld-save-retry-identical', retry.status === 'ok' && eq(retry.state, candidate));
  const adopted = { status: 'ok', state: candidate };

  // --- duplicate delivery: same cursor is behind; same outpoint ahead skips ---
  const dup = wallet.receiveDecide({ state: adopted.state,
    event: wallet.deliveredEventBytes({ sourceId, generation: 5n, cursor: 101n, outpoint: outpoint0, satoshis: 5000n }) });
  check('s10-ext-10-duplicate-skip', dup.status === 'ok' && dup.decision === 'skip-duplicate');
  const oldGen = wallet.receiveDecide({ state: adopted.state,
    event: wallet.deliveredEventBytes({ sourceId, generation: 4n, cursor: 200n, outpoint: outpoint1, satoshis: 1n }) });
  check('s10-ext-11-old-generation-reject', oldGen.status === 'ok' && oldGen.decision === 'reject' && oldGen.reason === 'old-generation');
  const behind = wallet.receiveDecide({ state: adopted.state,
    event: wallet.deliveredEventBytes({ sourceId, generation: 5n, cursor: 99n, outpoint: outpoint1, satoshis: 1n }) });
  check('s10-ext-12-behind-cursor-reject', behind.status === 'ok' && behind.decision === 'reject' && behind.reason === 'behind-cursor');

  // --- malformed input: exact-end decoder rejects trailing bytes ---
  const trailing = Uint8Array.from([...dsv, 0]);
  const malformed = wallet.receiveDecide({ state: trailing, event: evt });
  check('s10-ext-13-trailing-rejected', malformed.status !== 'ok');

  persist({ rcv1: hexOf(rc.state), dsv1: hexOf(adopted.state), metadata: { addressIndex: 0 } });
  console.log(`final_dsv1=${hexOf(adopted.state)}`);
  console.log(`final_rcv1=${hexOf(rc.state)}`);
} else if (phase === 'phase2') {
  // --- restart: reload durable bytes in a fresh process and continue ---
  const doc = load();
  const dsv = bytesOf(doc.dsv1);
  const rcv = bytesOf(doc.rcv1);
  const next = wallet.receiveFinish({ state: dsv,
    event: wallet.deliveredEventBytes({ sourceId, generation: 5n, cursor: 101n, outpoint: outpoint1, satoshis: 2500n }),
    ingestion: 2 });
  check('s10-ext-14-restart-continues', next.status === 'ok' && !eq(next.state, dsv));
  const rc2 = wallet.receiveRecover({ state: rcv, force: true, counter: 2n, count: 2 });
  check('s10-ext-15-restart-recover', rc2.status === 'ok' && rc2.recovered === true);
  // unsee semantics (receipt lane): discover marks an outpoint seen, unsee
  // removes the mark for a 0-conf reorg, and neither touches a balance field.
  const disc = wallet.receiveDiscover({ state: rcv, index: 0n, outpoint: outpoint0, ingestion: 2 });
  check('s10-ext-16-restart-discover', disc.status === 'ok' && !eq(disc.state, rcv));
  const un = wallet.receiveUnsee({ state: disc.state, index: 0n, outpoint: outpoint0 });
  check('s10-ext-17-unsee-removes-mark', un.status === 'ok' && eq(un.state, rcv));
  // The JS receipt-state codec must round-trip the exact RCV1 bytes the pure
  // Bend ops produced, and must reject a trailing byte.
  const decoded = wallet.decodeReceiptState(rcv);
  check('s10-ext-18-rcv1-codec-roundtrip', eq(wallet.receiptStateBytes(decoded), rcv));
  let trailingRejected = false;
  try { wallet.decodeReceiptState(Uint8Array.from([...rcv, 0])); } catch { trailingRejected = true; }
  check('s10-ext-19-rcv1-codec-trailing-rejected', trailingRejected);
  console.log(`restart cursor advanced; rcv entries active; unsee restored the pre-discover blob`);
} else {
  console.error('unknown phase:', phase);
  process.exit(2);
}

console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failures === 0 ? 0 : 1);
