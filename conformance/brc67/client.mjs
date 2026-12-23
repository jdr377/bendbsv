// Independent JS & wallet-kit consumer check for BRC-67 SPV end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider } from '@bendbsv/wallet-kit';
import {
  buildAtomicBeef,
  mergeRawTxIntoBeef,
} from './src/runtime/atomic_beef.mjs';

const bytes = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha(sha(b));
const readU64LE = (b) => new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true);

const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  9: 'invalid-receipt',
  10: 'untrusted-anchor',
  11: 'missing-finality-context',
  12: 'missing-spend-evidence',
  13: 'subject-fee-not-positive',
  14: 'payment-terms-mismatch',
  15: 'script-invalid',
  16: 'missing-dependency',
  17: 'resource-limit',
  18: 'fee-below-policy',
  40: 'payment-script-mismatch',
  41: 'payment-amount-short',
};

const FLAGS = core.scriptFlags.forkId | core.scriptFlags.nullfail | core.scriptFlags.lowS | core.scriptFlags.nullDummy;

const { cases, walletFixture } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const wantStatus = STATUS_NAMES[c.status];
  const opts = {
    mode: c.mode,
    baseHeight: BigInt(c.base_h),
    anchor: c.has_anchor ? { height: BigInt(c.anchor_h), id: bytes(c.anchor_id_hex) } : null,
    headers: c.headers_hex.map(bytes),
    flags: FLAGS,
    scriptWork: c.script_work,
    minimumFee: BigInt(c.min_fee),
    finality: c.has_fin ? { height: BigInt(c.fin_h), medianTimePast: BigInt(c.fin_mtp) } : null,
    terms: (c.locktime !== 0 || c.sequences !== null)
      ? { locktime: c.locktime, sequences: c.sequences }
      : null,
  };
  let r;
  if (c.kind === 'receipt') {
    r = core.verifyReceipt(bytes(c.pkg_hex), opts);
  } else if (c.kind === 'payment') {
    r = core.verifyPayment(bytes(c.pkg_hex), {
      ...opts,
      expectedOutputs: c.expected_outputs.map((o) => ({
        satoshis: BigInt(o.satoshis),
        lockingScript: bytes(o.script_hex),
      })),
    });
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  assert.equal(r.status, wantStatus, `${c.id}: status`);
  if (c.status === 0) {
    assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
    assert.equal(readU64LE(r.subjectFeeLE), BigInt(c.want_fee), `${c.id}: subjectFee`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// JS resource-limit boundaries (> 131072 bytes)
const big = new Uint8Array(131073);
const limOpts = {
  mode: 'atomic', baseHeight: 0n, anchor: null, headers: [],
  flags: FLAGS, scriptWork: 200, minimumFee: 0n,
};
assert.equal(core.verifyReceipt(big, limOpts).status, 'resource-limit', 'js-receipt-limit');
assert.equal(core.verifyPayment(big, {
  ...limOpts, expectedOutputs: [{ satoshis: 1n, lockingScript: new Uint8Array([0x51]) }],
}).status, 'resource-limit', 'js-payment-limit');
console.log('PASS js-resource-limits');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// 1. Build a real 2-tx Atomic BEEF payment via buildAtomicBeef; verify BRC-67 receipt & BRC-9 payment.
// 2. Extend offline to a 3-tx payment chain via mergeRawTxIntoBeef + encodeAtomicBeef (positive subject fee),
//    verifying receipt + payment fulfillment.
// 3. Negative wallet controls: zero-fee 3rd hop (subject-fee-not-positive), wrong locktime
//    (payment-terms-mismatch), short output amount (payment-amount-short), wrong recipient (payment-script-mismatch).
const walletPriv = Buffer.alloc(32); walletPriv[31] = 0x33;
const provider = createLocalKeyProvider({ identityPriv: walletPriv });
assert.equal(provider.identityPub.length, 33, 'wallet-kit local provider ready');

const parentRaw = bytes(walletFixture.parent_raw_hex);
const bumpA = bytes(walletFixture.bump_a_hex);
const childRaw = bytes(walletFixture.child_raw_hex);
const txidC = bytes(walletFixture.txid_c_hex);
const lockA = bytes(walletFixture.lock_a_hex);
const lockB = bytes(walletFixture.lock_b_hex);
const hdr1000 = bytes(walletFixture.header_1000_hex);
const id1000 = hash256(hdr1000);

const baseSpvOpts = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000],
  flags: FLAGS,
  scriptWork: 600,
  minimumFee: 1n,
};

const atomic2 = buildAtomicBeef({ subjectTxid: txidC, signedTx: childRaw, parentRawTx: parentRaw, bumpBytes: bumpA });
const rcpt2 = core.verifyReceipt(atomic2, baseSpvOpts);
assert.equal(rcpt2.status, 'ok', 'wallet verifyReceipt 2-tx');
assert.equal(hex(rcpt2.txid), hex(txidC), 'wallet verifyReceipt 2-tx txid');
assert.equal(readU64LE(rcpt2.subjectFeeLE), 500n, 'wallet verifyReceipt 2-tx fee');

const pay2 = core.verifyPayment(atomic2, {
  ...baseSpvOpts,
  expectedOutputs: [{ satoshis: 9500n, lockingScript: lockB }],
});
assert.equal(pay2.status, 'ok', 'wallet verifyPayment 2-tx');

// Payment boundary controls on atomic2
assert.equal(core.verifyPayment(atomic2, {
  ...baseSpvOpts,
  expectedOutputs: [{ satoshis: 9501n, lockingScript: lockB }],
}).status, 'payment-amount-short', 'wallet verifyPayment rejects 1-sat short');
assert.equal(core.verifyPayment(atomic2, {
  ...baseSpvOpts,
  expectedOutputs: [{ satoshis: 9500n, lockingScript: lockA }],
}).status, 'payment-script-mismatch', 'wallet verifyPayment rejects wrong recipient');

// Sign 3rd-hop offline spend (positive fee = 200 vs zero fee = 0)
function buildSignedHop(prevTxid, vout, srcSats, srcLock, outSats, outLock, locktime = 0) {
  function raw(unlock) {
    const parts = [
      Buffer.from([2, 0, 0, 0]),
      Buffer.from([1]),
      Buffer.from(prevTxid),
      Buffer.alloc(4),
      Buffer.from([unlock.length]),
      Buffer.from(unlock),
      Buffer.from([0xff, 0xff, 0xff, 0xff]),
      Buffer.from([1]),
      Buffer.alloc(8),
      Buffer.from([outLock.length]),
      Buffer.from(outLock),
      Buffer.alloc(4),
    ];
    parts[3].writeUInt32LE(vout, 0);
    parts[8].writeBigUInt64LE(outSats, 0);
    parts[11].writeUInt32LE(locktime, 0);
    return Buffer.concat(parts);
  }
  const dig = core.sighashDigest(raw(Buffer.alloc(0)), {
    inputIndex: 0, sourceSatoshis: srcSats, subscript: srcLock, sighashScope: 0x41,
  });
  assert.equal(dig.status, 'ok', 'sighashDigest hop');
  const sig = core.ecdsaSign(dig.digest, walletPriv, { lowS: true });
  assert.equal(sig.status, 'ok', 'ecdsaSign hop');
  const unl = core.p2pkhUnlockScript(sig.signature, 0x41, provider.identityPub);
  assert.equal(unl.status, 'ok', 'p2pkhUnlockScript hop');
  return raw(unl.script);
}

const dec2 = core.decodeAtomicBeef(atomic2);
assert.equal(dec2.status, 'ok', 'decodeAtomicBeef');

const hopPos = buildSignedHop(txidC, 0, 9500n, lockB, 9300n, lockA, 0);
const hopPosId = hash256(hopPos);
const mergedPos = mergeRawTxIntoBeef(dec2.beef, hopPos);
assert.equal(mergedPos.status, 'ok', 'mergeRawTxIntoBeef hopPos');
const atomicPos = core.encodeAtomicBeef(hopPosId, mergedPos.beef);
assert.equal(atomicPos.status, 'ok', 'encodeAtomicBeef hopPos');
const pay3 = core.verifyPayment(atomicPos.atomicBeef, {
  ...baseSpvOpts,
  expectedOutputs: [{ satoshis: 9300n, lockingScript: lockA }],
});
assert.equal(pay3.status, 'ok', 'wallet verifyPayment 3-tx offline chain');
assert.equal(readU64LE(pay3.subjectFeeLE), 200n, 'wallet 3-tx subject fee');

// Zero-fee 3rd hop rejected even though ancestor paid 500 sats and minimumFee == 0n!
const hopZero = buildSignedHop(txidC, 0, 9500n, lockB, 9500n, lockA, 0);
const atomicZero = core.encodeAtomicBeef(hash256(hopZero), mergeRawTxIntoBeef(dec2.beef, hopZero).beef);
assert.equal(core.verifyReceipt(atomicZero.atomicBeef, { ...baseSpvOpts, minimumFee: 0n }).status,
  'subject-fee-not-positive', 'wallet verifyReceipt rejects zero-fee subject despite ancestor fee');

// Non-default locktime rejected by default receipt terms
const hopLt = buildSignedHop(txidC, 0, 9500n, lockB, 9300n, lockA, 500);
const atomicLt = core.encodeAtomicBeef(hash256(hopLt), mergeRawTxIntoBeef(dec2.beef, hopLt).beef);
assert.equal(core.verifyReceipt(atomicLt.atomicBeef, baseSpvOpts).status,
  'payment-terms-mismatch', 'wallet verifyReceipt rejects unexpected locktime');
console.log('PASS wallet-brc67-receipt-payment');

console.log(`WALLET_BRC67_OK js_cases=${jsCases} wallet=buildAtomicBeef,mergeRawTxIntoBeef,verifyReceipt,verifyPayment`);
