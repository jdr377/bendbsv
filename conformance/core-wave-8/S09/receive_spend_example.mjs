#!/usr/bin/env node
// Sweep 8 S09 runnable usage example: G receive -> spend using ONLY public
// consumer outputs (built wallet.mjs / consumer.mjs). No Bend internals,
// no test-only lanes. The receipt/discovery lane (OP_WALLET_RECEIVE_*)
// is interleaved with the credit lane (OP40 internalize / OP46 balance):
//
//   allocate index 0 (RCV1) -> internalizeAction (credit 3000+4000)
//   -> receiveDiscover(ingestion=2) per output -> PERSIST {WST1, RCV1,
//      index metadata} in ONE store write -> receiveAdopt(saved=true)
//   -> duplicate discover + replay internalize: no double credit
//   -> spend output 0 via createAction/signAction/actionBeef (public)
//   -> verifyPayment; final pending == 4000.
//
// Usage: node receive_spend_example.mjs <built-esm-dir> <store-dir> [normal|mutant-balance]
//   mutant-balance expects pending 8000 after receive -> FAIL s09-03-credit, exit 1.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir, storeDir, mode = 'normal'] = process.argv.slice(2);
if (!esmDir || !storeDir) { console.error('usage: node receive_spend_example.mjs <built-esm-dir> <store-dir> [mode]'); process.exit(2); }
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
mkdirSync(storeDir, { recursive: true });
const storePath = join(storeDir, 'wallet-store.json');
const hexOf = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const eq = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

let failures = 0;
const check = (id, cond, detail = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${id} ${detail}`);
  if (!cond) failures++;
};

// --- host store: ONE JSON document, written atomically per transition ---
// { wst1, rcv1, metadata: { "0": {addressIndex:0} } }  (see NOTES.md)
function persistAll(wst1, rcv1) {
  writeFileSync(storePath, JSON.stringify({ wst1: hexOf(wst1), rcv1: hexOf(rcv1), metadata: { '0': { addressIndex: 0 } } }));
}
function reloadAll() {
  const d = JSON.parse(readFileSync(storePath, 'utf8'));
  return { wst1: bytesOf(d.wst1), rcv1: bytesOf(d.rcv1) };
}

// --- receive setup: allocate the hand-out index through RCV1 ---
const initialRcv = new Uint8Array([82, 67, 86, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
const alloc = wallet.receiveAllocate(initialRcv);
check('s09-01-allocate', alloc.status === 'ok' && alloc.exhausted === false && alloc.index === 0n);
let rcvLive = alloc.state;
let wstLive = wallet.encodeWalletState(wallet.emptyWalletState());
persistAll(wstLive, rcvLive);

// --- credit lane: internalize the two-output G06 payment (OP40) ---
const raw = JSON.parse(readFileSync(new URL('../../core-wave-6/G/consumer_vectors.json', import.meta.url), 'utf8'));
const hex = (name) => bytesOf(raw[name]);
const flags = consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail
  | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy;
const baseSpv = {
  mode: 'atomic', baseHeight: 1000n,
  anchor: { height: 1000n, id: hex('id_1000') },
  headers: [hex('header_1000')], flags, scriptWork: 200, minimumFee: 1n,
};
const specs = [
  { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix0, senderIdentityKey: hex('sender_pub') },
  { outputIndex: 1, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix1, senderIdentityKey: hex('sender_pub') },
];
const internalized = wallet.internalizeAction({
  state: wstLive, atomicBeef: hex('payment_atomic_unconf'), walletPriv: hex('receiver_priv'),
  outputs: specs, spv: baseSpv,
});
check('s09-02-internalize', internalized.status === 'ok', internalized.status);
if (internalized.status !== 'ok') { console.log('RESULT fail'); process.exit(1); }
const wstCandidate = internalized.nextStateBytes;
const txid = internalized.txid;
check('s09-02b-txid', eq(txid, hex('payment_txid')));

// --- discovery lane: mark both outputs seen (ingestion=2 after OP40 ok) ---
const outpointOf = (vout) => Uint8Array.from([...txid, 46, 48 + vout]);
let rcvCandidate = rcvLive;
for (const vout of [0, 1]) {
  const d = wallet.receiveDiscover({ state: rcvCandidate, index: 0n, outpoint: outpointOf(vout), ingestion: 2 });
  check(`s09-02c-discover-vout${vout}`, d.status === 'ok', d.status);
  if (d.status === 'ok') rcvCandidate = d.state;
}

// --- atomic persist of {WST1 candidate, RCV1 candidate, metadata}, then adopt ---
persistAll(wstCandidate, rcvCandidate);
const adopted = wallet.receiveAdopt({ candidate: rcvCandidate, live: rcvLive, saved: true });
check('s09-03-adopt', adopted.status === 'ok' && eq(adopted.state, rcvCandidate));
({ wst1: wstLive, rcv1: rcvLive } = reloadAll()); // restart from durable bytes
const bal = wallet.balanceBreakdown(wstLive, 'default');
const wantPending = mode === 'mutant-balance' ? 8000n : 7000n;
check('s09-03-credit', bal.status === 'ok' && bal.confirmed === 0n && bal.pending === wantPending,
  `want pending=${wantPending} got=${bal.status === 'ok' ? bal.pending : bal.status}`);

// --- no double credit: duplicate discover + replay internalize ---
const dup = wallet.receiveDiscover({ state: rcvLive, index: 0n, outpoint: outpointOf(0), ingestion: 2 });
check('s09-04-duplicate-discover-noop', dup.status === 'ok' && eq(dup.state, rcvLive));
const replay = wallet.internalizeAction({
  state: wstLive, atomicBeef: hex('payment_atomic_unconf'), walletPriv: hex('receiver_priv'),
  outputs: specs, spv: baseSpv,
});
const balReplay = wallet.balanceBreakdown(wstLive, 'default');
check('s09-04-no-double-credit', replay.status === 'bad-argument' && balReplay.status === 'ok' && balReplay.pending === 7000n,
  `replay=${replay.status} pending=${balReplay.pending}`);

// --- spend output 0 (3000 -> 2500, fee 500) using only public outputs ---
const drv = consumer.brc42DerivePrivate(hex('receiver_priv'), hex('sender_pub'),
  `2-3241645161d8-${raw.prefix} ${raw.suffix0}`);
check('s09-05-derive-spend-key', drv.status === 'ok' && eq(drv.privateKey, hex('child0_priv')));
const pub = consumer.publicKeyFromPrivate(drv.privateKey);
const dec = consumer.decodeAtomicBeef(hex('payment_atomic_unconf'));
const sparse = {
  mode: 'beef',
  canonicalHeaders: [{ height: 1000n, id: hex('id_1000'), header: hex('header_1000') }],
  flags, scriptWork: 200, minimumFee: 1n,
};
const crt = wallet.createAction({
  state: wstLive, reference: 's09-spend-out0', draftTx: hex('spend_draft'),
  reserved: [], inputBeef: dec.beef, spv: sparse,
});
check('s09-05-create-spend', crt.status === 'ok', crt.status);
wstLive = crt.nextStateBytes;
const dig = consumer.sighashDigest(hex('spend_draft'), {
  inputIndex: 0, sourceSatoshis: 3000n, subscript: hex('lock0'), sighashScope: 0x41,
});
const sig = consumer.ecdsaSign(dig.digest, drv.privateKey, { lowS: true });
const unl = consumer.p2pkhUnlockScript(sig.signature, 0x41, pub.publicKey);
const sgn = wallet.signAction({
  state: wstLive, reference: 's09-spend-out0',
  spends: [{ inputIndex: 0, unlockingScript: unl.script }],
  spv: { ...baseSpv, mode: 'beef', headers: [hex('header_1000')] },
});
check('s09-06-sign-spend', sgn.status === 'ok' && sgn.fee === 500n, `${sgn.status} fee=${sgn.fee}`);
wstLive = sgn.nextStateBytes;
const pkg = wallet.actionBeef({ rawTx: sgn.signedTx, inputBeef: dec.beef, spv: sparse });
const ver = consumer.verifyPayment(pkg.tx, {
  ...baseSpv, expectedOutputs: [{ satoshis: 2500n, lockingScript: hex('next_lock') }],
});
check('s09-06-verify-spend', ver.status === 'ok' && eq(ver.txid, sgn.txid));
const balFinal = wallet.balanceBreakdown(wstLive, 'default');
check('s09-07-final-balance', balFinal.status === 'ok' && balFinal.pending === 4000n,
  `pending=${balFinal.pending}`);

console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail');
process.exit(failures === 0 ? 0 : 1);
