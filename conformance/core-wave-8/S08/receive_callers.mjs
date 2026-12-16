#!/usr/bin/env node
// Sweep 8 S08 independent JS caller: BRC-155 receive trace against the
// BUILT consumer wallet.mjs, with a disposable on-disk store (JSON file
// holding the durable RCV1 blob hex). Restart = re-read the store file.
// Credit is pinned through the real OP40/OP46 lane (G06 vectors).
//
// Usage: node receive_callers.mjs <built-esm-dir> <store-dir> [normal|mutant-premature|mutant-balance]
//   normal           all expectations correct -> RESULT ok, exit 0
//   mutant-premature step s08-04 expects the WRONG adopted state -> FAIL s08-04, exit 1
//   mutant-balance   step s08-08 expects pending 8000 -> FAIL s08-08-credit, exit 1
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir, storeDir, mode = 'normal'] = process.argv.slice(2);
if (!esmDir || !storeDir) { console.error('usage: node receive_callers.mjs <built-esm-dir> <store-dir> [mode]'); process.exit(2); }
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
mkdirSync(storeDir, { recursive: true });
const storePath = join(storeDir, 'rcv-store.json');
const hexOf = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const eq = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

let failures = 0;
function check(id, cond, detail = '') {
  if (cond) console.log(`PASS ${id}`);
  else { console.log(`FAIL ${id} ${detail}`); failures++; }
}
function persist(state) { writeFileSync(storePath, JSON.stringify({ rcv: hexOf(state) })); }
function reload() { return bytesOf(JSON.parse(readFileSync(storePath, 'utf8')).rcv); }

// Initial RCV1 blob: magic "RCV1" | u64le next=0 | u16le nEntries=0
const initial = new Uint8Array([82, 67, 86, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
const outpoint = Uint8Array.from([...Buffer.from('a0f1c2d3'.repeat(8), 'hex'), 46, 48]); // opaque txid.vout blob

// s08-01 allocate from initial
const alloc = wallet.receiveAllocate(initial);
check('s08-01-allocate', alloc.status === 'ok' && alloc.exhausted === false && alloc.index === 0n, JSON.stringify(alloc.status));
const state1 = alloc.state;
persist(state1);

// s08-02 failed ingestion leaves state untouched
const discFail = wallet.receiveDiscover({ state: state1, index: 0n, outpoint, ingestion: 0 });
check('s08-02-discover-verification-failed', discFail.status === 'ok' && eq(discFail.state, state1));

// s08-03 successful discover computes a candidate (not yet persisted)
const discOk = wallet.receiveDiscover({ state: state1, index: 0n, outpoint, ingestion: 2 });
check('s08-03-discover-success-candidate', discOk.status === 'ok' && !eq(discOk.state, state1));
const candidate2 = discOk.state;

// s08-04 failed save: adopt(saved=false) must keep the live state
const adoptFail = wallet.receiveAdopt({ candidate: candidate2, live: state1, saved: false });
const want04 = mode === 'mutant-premature' ? candidate2 : state1;
check('s08-04-adopt-failed-save-keeps-live', adoptFail.status === 'ok' && eq(adoptFail.state, want04),
  `want=${hexOf(want04)} got=${adoptFail.state ? hexOf(adoptFail.state) : adoptFail.status}`);

// s08-05 retry from live recomputes the same candidate
const retry = wallet.receiveDiscover({ state: state1, index: 0n, outpoint, ingestion: 2 });
check('s08-05-retry-after-failed-save', retry.status === 'ok' && eq(retry.state, candidate2));

// s08-06 persist candidate, adopt(saved=true), restart from durable bytes
persist(candidate2);
const adoptOk = wallet.receiveAdopt({ candidate: candidate2, live: state1, saved: true });
const live2 = reload();
check('s08-06-persist-adopt-restart', adoptOk.status === 'ok' && eq(adoptOk.state, candidate2) && eq(live2, candidate2));

// s08-07 duplicate delivery after restart is a no-op
const dup = wallet.receiveDiscover({ state: live2, index: 0n, outpoint, ingestion: 2 });
check('s08-07-duplicate-after-restart', dup.status === 'ok' && eq(dup.state, live2));

// s08-08 credit lane: real internalize of the G06 two-output payment, pending == 7000
const raw = JSON.parse(readFileSync(new URL('../../core-wave-6/G/consumer_vectors.json', import.meta.url), 'utf8'));
const hex = (name) => bytesOf(raw[name]);
const flags = consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail
  | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy;
const baseSpv = {
  mode: 'atomic', baseHeight: 1000n,
  anchor: { height: 1000n, id: hex('id_1000') },
  headers: [hex('header_1000')], flags, scriptWork: 200, minimumFee: 1n,
};
let wst = wallet.encodeWalletState(wallet.emptyWalletState());
const specs = [
  { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix0, senderIdentityKey: hex('sender_pub') },
  { outputIndex: 1, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix1, senderIdentityKey: hex('sender_pub') },
];
const internalized = wallet.internalizeAction({
  state: wst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: hex('receiver_priv'),
  outputs: specs, spv: baseSpv,
});
check('s08-08-internalize', internalized.status === 'ok', internalized.status);
if (internalized.status === 'ok') {
  wst = internalized.nextStateBytes;
  const bal = wallet.balanceBreakdown(wst, 'default');
  const wantPending = mode === 'mutant-balance' ? 8000n : 7000n;
  check('s08-08-credit', bal.status === 'ok' && bal.pending === wantPending,
    `want=${wantPending} got=${bal.status === 'ok' ? bal.pending : bal.status}`);
} else {
  check('s08-08-credit', false, 'internalize failed');
}

// s08-09 reorg rollback: unsee removes the mark (state returns to state1 shape), persist+adopt
const unsee = wallet.receiveUnsee({ state: live2, index: 0n, outpoint });
check('s08-09-unsee-reorg', unsee.status === 'ok' && eq(unsee.state, state1),
  unsee.state ? `got=${hexOf(unsee.state)}` : unsee.status);
if (unsee.status === 'ok') {
  persist(unsee.state);
  const adoptUnsee = wallet.receiveAdopt({ candidate: unsee.state, live: live2, saved: true });
  const live3 = reload();
  check('s08-09b-adopt-unsee-restart', adoptUnsee.status === 'ok' && eq(live3, state1));
  // s08-10 rediscover after reorg marks seen exactly once more
  const redisc = wallet.receiveDiscover({ state: live3, index: 0n, outpoint, ingestion: 2 });
  check('s08-10-rediscover-after-reorg', redisc.status === 'ok' && eq(redisc.state, candidate2));
  console.log(`final=${hexOf(candidate2)}`);
}

console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failures === 0 ? 0 : 1);
