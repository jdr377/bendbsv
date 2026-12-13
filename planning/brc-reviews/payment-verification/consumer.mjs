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
const headers = [hex('header_1000'), hex('header_1001')];
const anchor = { height: 1000n, id: hex('id_1000') };
const baseOpts = {
  mode: 'atomic', baseHeight: 1000n, anchor, headers, flags, scriptWork: 200, minimumFee: 1n,
};
const expectedOutputs = [{ satoshis: 5000n, lockingScript: hex('recip_lock') }];

const payOk = consumer.verifyPayment(hex('atomic_ok'), { ...baseOpts, expectedOutputs });
assert.equal(payOk.status, 'ok');
assert(eq(payOk.txid, hex('txid_ok')));
assert(eq(payOk.subjectFeeLE, hex('expected_fee')));

const payShort = consumer.verifyPayment(hex('atomic_short'), { ...baseOpts, expectedOutputs });
assert.equal(payShort.status, 'payment-amount-short');

const payWrongScript = consumer.verifyPayment(hex('atomic_wrong_script'), { ...baseOpts, expectedOutputs });
assert.equal(payWrongScript.status, 'payment-script-mismatch');

const payBadRoot = consumer.verifyPayment(hex('atomic_bad_root'), { ...baseOpts, expectedOutputs });
assert.equal(payBadRoot.status, 'invalid-receipt');

const payWrongHeightAbsent = consumer.verifyPayment(hex('atomic_wrong_height_absent'), { ...baseOpts, expectedOutputs });
assert.equal(payWrongHeightAbsent.status, 'invalid-receipt');

const payWrongHeightInView = consumer.verifyPayment(hex('atomic_wrong_height_in_view'), { ...baseOpts, expectedOutputs });
assert.equal(payWrongHeightInView.status, 'invalid-receipt');

const payUntrusted = consumer.verifyPayment(hex('atomic_ok'), { ...baseOpts, anchor: null, expectedOutputs });
assert.equal(payUntrusted.status, 'untrusted-anchor');

const payWrongAnchor = consumer.verifyPayment(hex('atomic_ok'), {
  ...baseOpts, anchor: { height: 1000n, id: hex('wrong_anchor_id') }, expectedOutputs,
});
assert.equal(payWrongAnchor.status, 'invalid-receipt');

// BRC-67 receipt alone accepts both short payment and substituted script (proving separation).
assert.equal(consumer.verifyReceipt(hex('atomic_short'), baseOpts).status, 'ok');
assert.equal(consumer.verifyReceipt(hex('atomic_wrong_script'), baseOpts).status, 'ok');

// BRC-100 internalizeAction checks SPV + BRC-29 script, leaves state unchanged on reject,
// and does not enforce invoice amount on its own.
const emptyState = wallet.encodeWalletState(wallet.emptyWalletState());
const brc29Spec = [{
  outputIndex: 0, protocol: 'wallet-payment',
  derivationPrefix: 'pay11', derivationSuffix: '0001', senderIdentityKey: hex('sender_pub'),
}];
const intReq = (atomicBeef, spvOverride = {}) => wallet.internalizeAction({
  state: emptyState, atomicBeef, walletPriv: hex('recipient_priv'), outputs: brc29Spec,
  spv: { ...baseOpts, ...spvOverride },
});

const intOk = intReq(hex('atomic_ok'));
assert.equal(intOk.status, 'ok');
assert.equal(intOk.nextState.outputs.length, 1);
assert.equal(intOk.nextState.outputs[0].satoshis, 5000n);

const intShort = intReq(hex('atomic_short'));
assert.equal(intShort.status, 'ok');
assert.equal(intShort.nextState.outputs[0].satoshis, 4999n);

const intWrongScript = intReq(hex('atomic_wrong_script'));
assert.equal(intWrongScript.status, 'brc29-mismatch');
assert.equal(intWrongScript.nextState, undefined);

const intBadRoot = intReq(hex('atomic_bad_root'));
assert.equal(intBadRoot.status, 'invalid-receipt');
assert.equal(intBadRoot.nextState, undefined);

const intUntrusted = intReq(hex('atomic_ok'), { anchor: null });
assert.equal(intUntrusted.status, 'untrusted-anchor');
assert.equal(intUntrusted.nextState, undefined);

// Header-chain fork choice (BRC-9 step 3): equal work keeps current; strictly greater work reorgs.
const work1 = new Uint8Array(32);
work1[31] = 2;
const ancTip = { height: 1000n, headerId: hex('id_1000'), cumulativeWork: work1 };
const forkEq = consumer.headerChainCompareFork(ancTip, [hex('header_1001')], [hex('fork_cand_1')]);
assert.equal(forkEq.status, 'ok');
assert.equal(forkEq.decision, 'keep-current');
const forkGt = consumer.headerChainCompareFork(ancTip, [hex('header_1001')], [hex('fork_cand_1'), hex('fork_cand_2')]);
assert.equal(forkGt.status, 'ok');
assert.equal(forkGt.decision, 'reorg');
assert.equal(forkGt.detachedCount, 1n);

console.log([
  `payment_ok=${payOk.status}`,
  `payment_short=${payShort.status}`,
  `payment_wrong_script=${payWrongScript.status}`,
  `payment_bad_root=${payBadRoot.status}`,
  `payment_wrong_height_absent=${payWrongHeightAbsent.status}`,
  `payment_wrong_height_in_view=${payWrongHeightInView.status}`,
  `payment_untrusted=${payUntrusted.status}`,
  `payment_wrong_anchor=${payWrongAnchor.status}`,
  `internalize_ok=${intOk.status}`,
  `internalize_short=${intShort.status}`,
  `internalize_wrong_script=${intWrongScript.status}`,
  `internalize_bad_root=${intBadRoot.status}`,
  `internalize_untrusted=${intUntrusted.status}`,
  `fork_eq=${forkEq.decision}`,
  `fork_gt=${forkGt.decision}`,
].join('\n'));
