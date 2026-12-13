import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir] = process.argv.slice(2);
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
const raw = JSON.parse(readFileSync(0, 'utf8'));
const hex = (name) => Uint8Array.from(Buffer.from(raw[name], 'hex'));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const flags = consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail
  | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy;
const baseSpv = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: hex('id_1000') },
  headers: [hex('header_1000')],
  flags,
  scriptWork: 200,
  minimumFee: 1n,
};

let persistedWst = wallet.encodeWalletState(wallet.emptyWalletState());
const receiverPriv = hex('receiver_priv');
const brc29Spec = [{
  outputIndex: 0,
  protocol: 'wallet-payment',
  derivationPrefix: 'inv-brc29-restart',
  derivationSuffix: 'out-0',
  senderIdentityKey: hex('sender_pub'),
}];

// 1-3. Failed imports leave persisted state untouched and retryable.
const failUntrusted = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: brc29Spec, spv: { ...baseSpv, anchor: null },
});
assert.equal(failUntrusted.status, 'untrusted-anchor');
assert.equal(failUntrusted.nextStateBytes, undefined);

const failWrongSuffix = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: [{ ...brc29Spec[0], derivationSuffix: 'out-WRONG' }], spv: baseSpv,
});
assert.equal(failWrongSuffix.status, 'brc29-mismatch');
assert.equal(failWrongSuffix.nextStateBytes, undefined);

const failWrongSender = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: [{ ...brc29Spec[0], senderIdentityKey: hex('anyone_pub') }], spv: baseSpv,
});
assert.equal(failWrongSender.status, 'brc29-mismatch');
assert.equal(failWrongSender.nextStateBytes, undefined);

// 4. Crash / persistence drop before durable commit: discard in-memory state, retry on persisted empty WST.
const dropped = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: brc29Spec, spv: baseSpv,
});
assert.equal(dropped.status, 'ok');
// Simulate CAS save failure: do NOT update persistedWst; reload persistedWst and retry.
const retried = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: brc29Spec, spv: baseSpv,
});
assert.equal(retried.status, 'ok');
assert(eq(retried.txid, hex('payment_txid')));
assert.equal(retried.events.length, 1);
assert.equal(retried.events[0].kind, 'store-internalized');
persistedWst = retried.nextStateBytes;
const balAfterBrc29 = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balAfterBrc29.status, 'ok');
assert.equal(balAfterBrc29.confirmed, 0n);
assert.equal(balAfterBrc29.pending, 5000n);

// 5. Replay against committed state rejects with bad-argument (DuplicateReservedInput), zero double credit.
const replayBrc29 = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: brc29Spec, spv: baseSpv,
});
assert.equal(replayBrc29.status, 'bad-argument');
const balAfterReplay = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balAfterReplay.confirmed, 0n);
assert.equal(balAfterReplay.pending, 5000n);

// 6-7. BRC-155 deterministic receive deposit (counterparty = anyone) + replay protection.
const brc155Spec = [{
  outputIndex: 0,
  protocol: 'wallet-payment',
  derivationPrefix: 'receive',
  derivationSuffix: '0',
  senderIdentityKey: hex('anyone_pub'),
}];
const int155 = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('discovery_atomic'), walletPriv: receiverPriv,
  outputs: brc155Spec, spv: baseSpv,
});
assert.equal(int155.status, 'ok');
assert(eq(int155.txid, hex('discovery_txid')));
persistedWst = int155.nextStateBytes;
const balAfter155 = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balAfter155.confirmed, 0n);
assert.equal(balAfter155.pending, 8000n);

const replay155 = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('discovery_atomic'), walletPriv: receiverPriv,
  outputs: brc155Spec, spv: baseSpv,
});
assert.equal(replay155.status, 'bad-argument');

// 8. Observe mined at block 1001A -> confirmed=5000, pending=3000.
const obsA = wallet.observeMined({
  state: persistedWst,
  atomicBeef: hex('payment_atomic_mined_a'),
  spv: {
    mode: 'atomic',
    canonicalHeaders: [{ height: 1001n, id: hex('id_1001_a'), header: hex('header_1001_a') }],
    flags, scriptWork: 200, minimumFee: 1n,
  },
});
assert.equal(obsA.status, 'ok');
persistedWst = obsA.nextStateBytes;
const bal1001A = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(bal1001A.confirmed, 5000n);
assert.equal(bal1001A.pending, 3000n);

// 9. Reorg at height 1001 (1001A -> 1001B): reconcileChain detaches confirmation -> confirmed=0, pending=8000.
const recReorg = wallet.reconcileChain({
  state: persistedWst,
  tipHeight: 1001n,
  canonicalHeaders: [{ height: 1001n, id: hex('id_1001_b'), header: hex('header_1001_b') }],
});
assert.equal(recReorg.status, 'ok');
persistedWst = recReorg.nextStateBytes;
const balReorg = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balReorg.confirmed, 0n);
assert.equal(balReorg.pending, 8000n);

// 10. Re-observe mined in replacement block 1001B -> confirmed=5000, pending=3000.
const obsB = wallet.observeMined({
  state: persistedWst,
  atomicBeef: hex('payment_atomic_mined_b'),
  spv: {
    mode: 'atomic',
    canonicalHeaders: [{ height: 1001n, id: hex('id_1001_b'), header: hex('header_1001_b') }],
    flags, scriptWork: 200, minimumFee: 1n,
  },
});
assert.equal(obsB.status, 'ok');
persistedWst = obsB.nextStateBytes;
const bal1001B = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(bal1001B.confirmed, 5000n);
assert.equal(bal1001B.pending, 3000n);

// 11. Simulate full client restart: keep ONLY the minimal persisted bundle.
const diskSnapshot = JSON.stringify({
  wstHex: Buffer.from(persistedWst).toString('hex'),
  derivations: {
    brc29: { prefix: 'inv-brc29-restart', suffix: 'out-0', senderHex: raw.sender_pub },
    brc155: { prefix: 'receive', suffix: '0', senderHex: raw.anyone_pub },
  },
  fundingAtomics: {
    brc29Hex: raw.payment_atomic_mined_b,
    brc155Hex: raw.discovery_atomic,
  },
  headers: {
    h1000: { id: raw.id_1000, hdr: raw.header_1000 },
    h1001: { id: raw.id_1001_b, hdr: raw.header_1001_b },
  },
});
const fresh = JSON.parse(diskSnapshot);
let freshWst = Uint8Array.from(Buffer.from(fresh.wstHex, 'hex'));
const freshSpvSparse = {
  mode: 'beef',
  canonicalHeaders: [
    { height: 1000n, id: Uint8Array.from(Buffer.from(fresh.headers.h1000.id, 'hex')), header: Uint8Array.from(Buffer.from(fresh.headers.h1000.hdr, 'hex')) },
    { height: 1001n, id: Uint8Array.from(Buffer.from(fresh.headers.h1001.id, 'hex')), header: Uint8Array.from(Buffer.from(fresh.headers.h1001.hdr, 'hex')) },
  ],
  flags, scriptWork: 200, minimumFee: 1n,
};
const freshSpvContig = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: Uint8Array.from(Buffer.from(fresh.headers.h1000.id, 'hex')) },
  headers: [
    Uint8Array.from(Buffer.from(fresh.headers.h1000.hdr, 'hex')),
    Uint8Array.from(Buffer.from(fresh.headers.h1001.hdr, 'hex')),
  ],
  flags, scriptWork: 200, minimumFee: 1n,
};

// 12-15. Fresh client confirms BRC-44 blocks structured BRC-43 private derivation on BRC-29
// namespace, then uses wallet-internal BRC-42 derivation to spend BRC-29 output and verify via BRC-9.
const brc44Blocked = wallet.brc43Derive({
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: `${fresh.derivations.brc29.prefix} ${fresh.derivations.brc29.suffix}`,
  counterparty: Uint8Array.from(Buffer.from(fresh.derivations.brc29.senderHex, 'hex')),
  forSelf: true,
  wantPrivate: true,
  privateKey: receiverPriv,
});
assert.equal(brc44Blocked.status, 'permission-denied');

const drv29 = consumer.brc42DerivePrivate(
  receiverPriv,
  Uint8Array.from(Buffer.from(fresh.derivations.brc29.senderHex, 'hex')),
  `2-3241645161d8-${fresh.derivations.brc29.prefix} ${fresh.derivations.brc29.suffix}`,
);
assert.equal(drv29.status, 'ok');
assert(eq(drv29.privateKey, hex('brc29_child_priv')));
const pub29 = consumer.publicKeyFromPrivate(drv29.privateKey);
assert.equal(pub29.status, 'ok');
assert(eq(pub29.publicKey, hex('brc29_child_pub')));

const dec29 = consumer.decodeAtomicBeef(Uint8Array.from(Buffer.from(fresh.fundingAtomics.brc29Hex, 'hex')));
assert.equal(dec29.status, 'ok');
const crt29 = wallet.createAction({
  state: freshWst,
  reference: 'restart-spend-brc29',
  draftTx: hex('spend_brc29_draft'),
  reserved: [],
  inputBeef: dec29.beef,
  spv: freshSpvSparse,
});
assert.equal(crt29.status, 'ok');
freshWst = crt29.nextStateBytes;

const dig29 = consumer.sighashDigest(hex('spend_brc29_draft'), {
  inputIndex: 0, sourceSatoshis: 5000n, subscript: hex('brc29_lock'), sighashScope: 0x41,
});
assert.equal(dig29.status, 'ok');
const sig29 = consumer.ecdsaSign(dig29.digest, drv29.privateKey, { lowS: true });
assert.equal(sig29.status, 'ok');
const unl29 = consumer.p2pkhUnlockScript(sig29.signature, 0x41, pub29.publicKey);
assert.equal(unl29.status, 'ok');

const sgn29 = wallet.signAction({
  state: freshWst,
  reference: 'restart-spend-brc29',
  spends: [{ inputIndex: 0, unlockingScript: unl29.script }],
  spv: { ...freshSpvContig, mode: 'beef' },
});
assert.equal(sgn29.status, 'ok');
assert.equal(sgn29.fee, 500n);
freshWst = sgn29.nextStateBytes;

const pkg29 = wallet.actionBeef({ rawTx: sgn29.signedTx, inputBeef: dec29.beef, spv: freshSpvSparse });
assert.equal(pkg29.status, 'ok');
const ver29 = consumer.verifyPayment(pkg29.tx, {
  ...freshSpvContig,
  expectedOutputs: [{ satoshis: 4500n, lockingScript: hex('next_lock') }],
});
assert.equal(ver29.status, 'ok');
assert(eq(ver29.txid, sgn29.txid));
assert(eq(ver29.subjectFeeLE, hex('expected_fee_500')));

// 16. Fresh client also spends BRC-155 output (3000 -> 2500 + 500 fee) and verifies via BRC-9.
const drv155 = consumer.brc42DerivePrivate(
  receiverPriv,
  Uint8Array.from(Buffer.from(fresh.derivations.brc155.senderHex, 'hex')),
  `2-3241645161d8-${fresh.derivations.brc155.prefix} ${fresh.derivations.brc155.suffix}`,
);
assert.equal(drv155.status, 'ok');
assert(eq(drv155.privateKey, hex('brc155_child_priv')));
const pub155 = consumer.publicKeyFromPrivate(drv155.privateKey);
assert.equal(pub155.status, 'ok');
assert(eq(pub155.publicKey, hex('brc155_child_pub')));

const dec155 = consumer.decodeAtomicBeef(Uint8Array.from(Buffer.from(fresh.fundingAtomics.brc155Hex, 'hex')));
assert.equal(dec155.status, 'ok');
const crt155 = wallet.createAction({
  state: freshWst,
  reference: 'restart-spend-brc155',
  draftTx: hex('spend_brc155_draft'),
  reserved: [],
  inputBeef: dec155.beef,
  spv: freshSpvSparse,
});
assert.equal(crt155.status, 'ok');
freshWst = crt155.nextStateBytes;

const dig155 = consumer.sighashDigest(hex('spend_brc155_draft'), {
  inputIndex: 0, sourceSatoshis: 3000n, subscript: hex('brc155_lock'), sighashScope: 0x41,
});
assert.equal(dig155.status, 'ok');
const sig155 = consumer.ecdsaSign(dig155.digest, drv155.privateKey, { lowS: true });
assert.equal(sig155.status, 'ok');
const unl155 = consumer.p2pkhUnlockScript(sig155.signature, 0x41, pub155.publicKey);
assert.equal(unl155.status, 'ok');

const sgn155 = wallet.signAction({
  state: freshWst,
  reference: 'restart-spend-brc155',
  spends: [{ inputIndex: 0, unlockingScript: unl155.script }],
  spv: { ...freshSpvContig, mode: 'beef' },
});
assert.equal(sgn155.status, 'ok');
assert.equal(sgn155.fee, 500n);
freshWst = sgn155.nextStateBytes;

const pkg155 = wallet.actionBeef({ rawTx: sgn155.signedTx, inputBeef: dec155.beef, spv: freshSpvSparse });
assert.equal(pkg155.status, 'ok');
const ver155 = consumer.verifyPayment(pkg155.tx, {
  ...freshSpvContig,
  expectedOutputs: [{ satoshis: 2500n, lockingScript: hex('next_lock') }],
});
assert.equal(ver155.status, 'ok');
assert(eq(ver155.txid, sgn155.txid));
assert(eq(ver155.subjectFeeLE, hex('expected_fee_500')));

const balFinal = wallet.balanceBreakdown(freshWst, 'default');
assert.equal(balFinal.status, 'ok');
assert.equal(balFinal.confirmed, 0n);
assert.equal(balFinal.pending, 0n);

console.log([
  `fail_untrusted_anchor=${failUntrusted.status}`,
  `fail_wrong_suffix=${failWrongSuffix.status}`,
  `fail_wrong_sender=${failWrongSender.status}`,
  `retry_after_persistence_drop=${retried.status}:${balAfterBrc29.confirmed}/${balAfterBrc29.pending}`,
  `replay_brc29=${replayBrc29.status}:${balAfterReplay.confirmed}/${balAfterReplay.pending}`,
  `brc155_internalize=${int155.status}:${balAfter155.confirmed}/${balAfter155.pending}`,
  `replay_brc155=${replay155.status}`,
  `observe_mined_1001a=${obsA.status}:${bal1001A.confirmed}/${bal1001A.pending}`,
  `reorg_reconcile_1001b=${recReorg.status}:${balReorg.confirmed}/${balReorg.pending}`,
  `observe_mined_1001b=${obsB.status}:${bal1001B.confirmed}/${bal1001B.pending}`,
  `brc44_blocks_brc29_priv=${brc44Blocked.status}`,
  `restart_derive_brc29=${drv29.status}`,
  `restart_spend_brc29=${sgn29.status}:fee=${sgn29.fee}`,
  `restart_verify_brc29_spend=${ver29.status}`,
  `restart_derive_brc155=${drv155.status}`,
  `restart_spend_brc155=${sgn155.status}:fee=${sgn155.fee}`,
  `restart_verify_brc155_spend=${ver155.status}:final=${balFinal.confirmed}/${balFinal.pending}`,
].join('\n'));
