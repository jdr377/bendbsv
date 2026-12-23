// Independent JS & wallet-kit consumer check for BRC-95 Atomic BEEF end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider } from '@bendbsv/wallet-kit';
import {
  buildAtomicBeef,
  buildMinedAtomicBeef,
  mergeRawTxIntoBeef,
  readFirstBumpHeightFromBeef,
} from './src/runtime/atomic_beef.mjs';

const bytes = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha(sha(b));
const readU64LE = (b) => new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true);

const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  3: 'truncated',
  4: 'trailing',
  5: 'non-minimal',
  7: 'unsupported',
  9: 'invalid-receipt',
  10: 'untrusted-anchor',
  11: 'missing-finality-context',
  15: 'script-invalid',
  16: 'missing-dependency',
  17: 'resource-limit',
  18: 'fee-below-policy',
  29: 'invalid-format',
};

const FLAGS = core.scriptFlags.forkId | core.scriptFlags.nullfail | core.scriptFlags.lowS | core.scriptFlags.nullDummy;

const { cases, walletFixture } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const wantStatus = STATUS_NAMES[c.status];
  if (c.kind === 'spv') {
    const r = core.verifySpv(bytes(c.atomic_hex), {
      mode: 'atomic',
      baseHeight: BigInt(c.base_h),
      anchor: c.has_anchor ? { height: BigInt(c.anchor_h), id: bytes(c.anchor_id_hex) } : null,
      headers: c.headers_hex.map(bytes),
      flags: FLAGS,
      scriptWork: 600,
      minimumFee: BigInt(c.min_fee),
    });
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
      assert.equal(readU64LE(r.totalFeeLE), BigInt(c.want_fee), `${c.id}: totalFee`);
    }
  } else if (c.kind === 'sparse') {
    const r = core.verifySpvAtHeights(bytes(c.atomic_hex), {
      mode: 'atomic',
      headers: c.entries.map((e) => ({
        height: BigInt(e.height),
        id: bytes(e.id_hex),
        header: bytes(e.header_hex),
      })),
      flags: FLAGS,
      scriptWork: 600,
      minimumFee: BigInt(c.min_fee),
    });
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
      assert.equal(readU64LE(r.totalFeeLE), BigInt(c.want_fee), `${c.id}: totalFee`);
    }
  } else if (c.kind === 'decode') {
    const r = core.decodeAtomicBeef(bytes(c.atomic_hex));
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.subjectTxid), c.want_subject_hex, `${c.id}: subjectTxid`);
      assert.equal(hex(r.beef), c.want_beef_hex, `${c.id}: beef`);
    }
  } else if (c.kind === 'encode') {
    const r = core.encodeAtomicBeef(bytes(c.subject_hex), bytes(c.beef_hex));
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.atomicBeef), c.want_atomic_hex, `${c.id}: atomicBeef`);
    }
  } else if (c.kind === 'heights') {
    const r = core.beefRequiredHeights(bytes(c.atomic_hex));
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.deepEqual(r.heights, c.want_heights.map((h) => BigInt(h)), `${c.id}: heights`);
    }
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// JS resource-limit boundaries (> 131072 bytes)
const big = new Uint8Array(131073);
assert.equal(core.verifySpv(big, {
  mode: 'atomic', baseHeight: 0n, anchor: null, headers: [], flags: FLAGS, scriptWork: 200, minimumFee: 0n,
}).status, 'resource-limit', 'js-atomic-spv-limit');
assert.equal(core.decodeAtomicBeef(big).status, 'resource-limit', 'js-atomic-decode-limit');
assert.equal(core.encodeAtomicBeef(new Uint8Array(32), big).status, 'resource-limit', 'js-atomic-encode-limit');
assert.equal(core.beefRequiredHeights(big).status, 'resource-limit', 'js-atomic-heights-limit');
console.log('PASS js-resource-limits');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// 1. Build mined Atomic BEEF via buildMinedAtomicBeef and 2-tx Atomic BEEF via buildAtomicBeef.
// 2. Check readFirstBumpHeightFromBeef, decodeAtomicBeef, beefRequiredHeights, verifySpv & verifySpvAtHeights.
// 3. Extract child C output via beefSourceOutputs, sign 3rd-hop tx D, merge into BEEF via mergeRawTxIntoBeef,
//    re-wrap via encodeAtomicBeef(txidD, mergedBeef), and verify the 3-tx Atomic BEEF end-to-end.
// 4. Negative controls: wrong subject txid (invalid-receipt) & tampered signature (script-invalid).
const walletPriv = Buffer.alloc(32); walletPriv[31] = 0x33;
const provider = createLocalKeyProvider({ identityPriv: walletPriv });
assert.equal(provider.identityPub.length, 33, 'wallet-kit local provider ready');

const parentRaw = bytes(walletFixture.parent_raw_hex);
const txidA = bytes(walletFixture.txid_a_hex);
const bumpA = bytes(walletFixture.bump_a_hex);
const childRaw = bytes(walletFixture.child_raw_hex);
const txidC = bytes(walletFixture.txid_c_hex);
const hdr1000 = bytes(walletFixture.header_1000_hex);
const hdr1001 = bytes(walletFixture.header_1001_hex);
const id1000 = hash256(hdr1000);

const minedAtomic = buildMinedAtomicBeef({ txid: txidA, rawTx: parentRaw, bumpBytes: bumpA });
assert.equal(readFirstBumpHeightFromBeef(minedAtomic), 1000n, 'wallet minedAtomic height hint');
const spvMined = core.verifySpv(minedAtomic, {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000],
  flags: FLAGS,
  scriptWork: 400,
  minimumFee: 0n,
});
assert.equal(spvMined.status, 'ok', 'wallet verifySpv buildMinedAtomicBeef');
assert.equal(hex(spvMined.txid), hex(txidA), 'wallet minedAtomic txid');

const atomic2 = buildAtomicBeef({ subjectTxid: txidC, signedTx: childRaw, parentRawTx: parentRaw, bumpBytes: bumpA });
assert.equal(readFirstBumpHeightFromBeef(atomic2), 1000n, 'wallet atomic2 height hint');
const reqH = core.beefRequiredHeights(atomic2);
assert.equal(reqH.status, 'ok', 'wallet atomic2 required heights');
assert.deepEqual(reqH.heights, [1000n], 'wallet atomic2 heights=[1000n]');

const spv2 = core.verifySpv(atomic2, {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000, hdr1001],
  flags: FLAGS,
  scriptWork: 400,
  minimumFee: 1n,
});
assert.equal(spv2.status, 'ok', 'wallet verifySpv buildAtomicBeef');
assert.equal(hex(spv2.txid), hex(txidC), 'wallet atomic2 txid');
assert.equal(readU64LE(spv2.totalFeeLE), 500n, 'wallet atomic2 fee');

// Decode atomic2 -> extract child C output -> sign 3rd-hop tx D -> merge -> encodeAtomicBeef -> verifySpv
const dec2 = core.decodeAtomicBeef(atomic2);
assert.equal(dec2.status, 'ok', 'wallet decodeAtomicBeef');
const srcOut = core.beefSourceOutputs(dec2.beef, [{ txid: txidC, vout: 0 }]);
assert.equal(srcOut.status, 'ok', 'wallet beefSourceOutputs child C');
assert.equal(srcOut.outputs[0].satoshis, 9500n, 'wallet child C sats');

function buildTx(prevTxid, vout, unlockScript, outSats, outScript) {
  const parts = [
    Buffer.from([2, 0, 0, 0]),
    Buffer.from([1]),
    Buffer.from(prevTxid),
    Buffer.alloc(4),
    Buffer.from([unlockScript.length]),
    Buffer.from(unlockScript),
    Buffer.from([0xff, 0xff, 0xff, 0xff]),
    Buffer.from([1]),
    Buffer.alloc(8),
    Buffer.from([outScript.length]),
    Buffer.from(outScript),
    Buffer.from([0, 0, 0, 0]),
  ];
  parts[3].writeUInt32LE(vout, 0);
  parts[8].writeBigUInt64LE(outSats, 0);
  return Buffer.concat(parts);
}

const lockA = bytes(walletFixture.lock_a_hex);
const unsignedD = buildTx(txidC, 0, Buffer.alloc(0), 9000n, lockA);
const digestD = core.sighashDigest(unsignedD, {
  inputIndex: 0,
  sourceSatoshis: srcOut.outputs[0].satoshis,
  subscript: srcOut.outputs[0].lockingScript,
  sighashScope: 0x41,
});
assert.equal(digestD.status, 'ok', 'wallet sighashDigest D');
const sigD = core.ecdsaSign(digestD.digest, walletPriv, { lowS: true });
assert.equal(sigD.status, 'ok', 'wallet ecdsaSign D');
const unlockD = core.p2pkhUnlockScript(sigD.signature, 0x41, provider.identityPub);
assert.equal(unlockD.status, 'ok', 'wallet p2pkhUnlockScript D');

const signedD = buildTx(txidC, 0, unlockD.script, 9000n, lockA);
const txidD = hash256(signedD);
const merged3 = mergeRawTxIntoBeef(dec2.beef, signedD);
assert.equal(merged3.status, 'ok', 'wallet mergeRawTxIntoBeef D');
const atomic3 = core.encodeAtomicBeef(txidD, merged3.beef);
assert.equal(atomic3.status, 'ok', 'wallet encodeAtomicBeef 3-tx');

const spv3 = core.verifySpvAtHeights(atomic3.atomicBeef, {
  mode: 'atomic',
  headers: [{ height: 1000n, id: id1000, header: hdr1000 }],
  flags: FLAGS,
  scriptWork: 600,
  minimumFee: 1n,
});
assert.equal(spv3.status, 'ok', 'wallet verifySpvAtHeights 3-tx atomic');
assert.equal(hex(spv3.txid), hex(txidD), 'wallet 3-tx atomic txid');
assert.equal(readU64LE(spv3.totalFeeLE), 1000n, 'wallet 3-tx atomic totalFee');

// Negative wallet controls: wrong subject header & tampered signature
const wrongSubjectAtomic = core.encodeAtomicBeef(txidC, merged3.beef);
assert.equal(wrongSubjectAtomic.status, 'ok', 'encodeAtomicBeef is syntax-only');
assert.equal(core.verifySpv(wrongSubjectAtomic.atomicBeef, {
  mode: 'atomic', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 600, minimumFee: 1n,
}).status, 'invalid-receipt', 'wallet verifySpv rejects wrong subject with unrelated child D');

const badUnlock = Buffer.from(unlockD.script);
badUnlock[10] ^= 0x01;
const badSignedD = buildTx(txidC, 0, badUnlock, 9000n, lockA);
const badTxidD = hash256(badSignedD);
const badMerged3 = mergeRawTxIntoBeef(dec2.beef, badSignedD);
assert.equal(badMerged3.status, 'ok', 'merge bad D');
const badAtomic3 = core.encodeAtomicBeef(badTxidD, badMerged3.beef);
assert.equal(badAtomic3.status, 'ok', 'encode bad D');
assert.equal(core.verifySpv(badAtomic3.atomicBeef, {
  mode: 'atomic', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 600, minimumFee: 1n,
}).status, 'script-invalid', 'wallet verifySpv rejects tampered 3-tx atomic signature');
console.log('PASS wallet-atomic-3tx-spend');

console.log(`WALLET_BRC95_OK js_cases=${jsCases} wallet=buildMinedAtomicBeef,buildAtomicBeef,decodeAtomicBeef,encodeAtomicBeef,verifySpv`);
