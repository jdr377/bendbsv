import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

// Track-G G06 JS trace: one BRC-29 payment with two recipient outputs
// (unicode, non-base64 derivation text), unverified hints credit nothing,
// successful internalize credits both outputs exactly once, replay
// rejects, then output 0 is spent and the spend verified (BRC-9).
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
const specGood = [
  { outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix0, senderIdentityKey: hex('sender_pub') },
  { outputIndex: 1, protocol: 'wallet-payment', derivationPrefix: raw.prefix, derivationSuffix: raw.suffix1, senderIdentityKey: hex('sender_pub') },
];
const specWrongSuffix = [specGood[0], { ...specGood[1], derivationSuffix: 'out-WRONG' }];
const specWrongSender = specGood.map((s) => ({ ...s, senderIdentityKey: hex('anyone_pub') }));

const failUntrusted = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specGood, spv: { ...baseSpv, anchor: null },
});
assert.equal(failUntrusted.status, 'untrusted-anchor');
assert.equal(failUntrusted.nextStateBytes, undefined);

const failWrongSuffix = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specWrongSuffix, spv: baseSpv,
});
assert.equal(failWrongSuffix.status, 'brc29-mismatch');
assert.equal(failWrongSuffix.nextStateBytes, undefined);

const failWrongSender = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specWrongSender, spv: baseSpv,
});
assert.equal(failWrongSender.status, 'brc29-mismatch');
assert.equal(failWrongSender.nextStateBytes, undefined);

// Persistence drop before adoption: discard first reply, retry on the
// persisted empty state; exactly one credit (7000 = 3000 + 4000).
const dropped = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specGood, spv: baseSpv,
});
assert.equal(dropped.status, 'ok');
const retried = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specGood, spv: baseSpv,
});
assert.equal(retried.status, 'ok');
assert(eq(retried.txid, hex('payment_txid')));
persistedWst = retried.nextStateBytes;
const bal = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(bal.status, 'ok');
assert.equal(bal.confirmed, 0n);
assert.equal(bal.pending, 7000n);

const replay = wallet.internalizeAction({
  state: persistedWst, atomicBeef: hex('payment_atomic_unconf'), walletPriv: receiverPriv,
  outputs: specGood, spv: baseSpv,
});
assert.equal(replay.status, 'bad-argument');
const balReplay = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balReplay.pending, 7000n);

// Spend output 0 (3000 -> 2500 to next_lock, fee 500) and verify.
const drv = consumer.brc42DerivePrivate(
  receiverPriv, hex('sender_pub'),
  `2-3241645161d8-${raw.prefix} ${raw.suffix0}`,
);
assert.equal(drv.status, 'ok');
assert(eq(drv.privateKey, hex('child0_priv')));
const pub = consumer.publicKeyFromPrivate(drv.privateKey);
assert.equal(pub.status, 'ok');
assert(eq(pub.publicKey, hex('child0_pub')));

const dec = consumer.decodeAtomicBeef(hex('payment_atomic_unconf'));
assert.equal(dec.status, 'ok');
const sparse = {
  mode: 'beef',
  canonicalHeaders: [{ height: 1000n, id: hex('id_1000'), header: hex('header_1000') }],
  flags, scriptWork: 200, minimumFee: 1n,
};
const crt = wallet.createAction({
  state: persistedWst,
  reference: 'w6g-spend-out0',
  draftTx: hex('spend_draft'),
  reserved: [],
  inputBeef: dec.beef,
  spv: sparse,
});
assert.equal(crt.status, 'ok');
persistedWst = crt.nextStateBytes;

const dig = consumer.sighashDigest(hex('spend_draft'), {
  inputIndex: 0, sourceSatoshis: 3000n, subscript: hex('lock0'), sighashScope: 0x41,
});
assert.equal(dig.status, 'ok');
const sig = consumer.ecdsaSign(dig.digest, drv.privateKey, { lowS: true });
assert.equal(sig.status, 'ok');
const unl = consumer.p2pkhUnlockScript(sig.signature, 0x41, pub.publicKey);
assert.equal(unl.status, 'ok');

const contigBeef = { ...baseSpv, mode: 'beef', headers: [hex('header_1000')] };
const sgn = wallet.signAction({
  state: persistedWst,
  reference: 'w6g-spend-out0',
  spends: [{ inputIndex: 0, unlockingScript: unl.script }],
  spv: contigBeef,
});
assert.equal(sgn.status, 'ok');
assert.equal(sgn.fee, 500n);
persistedWst = sgn.nextStateBytes;

const pkg = wallet.actionBeef({ rawTx: sgn.signedTx, inputBeef: dec.beef, spv: sparse });
assert.equal(pkg.status, 'ok');
const ver = consumer.verifyPayment(pkg.tx, {
  ...baseSpv,
  expectedOutputs: [{ satoshis: 2500n, lockingScript: hex('next_lock') }],
});
assert.equal(ver.status, 'ok');
assert(eq(ver.txid, sgn.txid));
assert(eq(ver.subjectFeeLE, hex('expected_fee_500')));

const balFinal = wallet.balanceBreakdown(persistedWst, 'default');
assert.equal(balFinal.status, 'ok');
assert.equal(balFinal.confirmed, 0n);
assert.equal(balFinal.pending, 4000n);

console.log([
  `fail_untrusted_anchor=${failUntrusted.status}`,
  `fail_wrong_suffix=${failWrongSuffix.status}`,
  `fail_wrong_sender=${failWrongSender.status}`,
  `internalize=${retried.status}:${bal.confirmed}/${bal.pending}`,
  `replay=${replay.status}:${balReplay.pending}`,
  `spend=${sgn.status}:fee=${sgn.fee}`,
  `verify_spend=${ver.status}`,
  `final_balance=${balFinal.confirmed}/${balFinal.pending}`,
].join('\n'));
