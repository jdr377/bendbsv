// Independent JS & wallet-kit consumer check for BRC-62 end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider } from '@bendbsv/wallet-kit';
import {
  buildMinedBeef,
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

function packSourceOutputs(outputs) {
  const parts = [];
  for (const o of outputs) {
    const hdr = Buffer.alloc(12);
    hdr.writeBigUInt64LE(o.satoshis, 0);
    hdr.writeUInt32LE(o.lockingScript.length, 8);
    parts.push(hdr, Buffer.from(o.lockingScript));
  }
  return Buffer.concat(parts);
}

const { cases, walletFixture } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const wantStatus = STATUS_NAMES[c.status];
  if (c.kind === 'spv') {
    const r = core.verifySpv(bytes(c.beef_hex), {
      mode: 'beef',
      baseHeight: BigInt(c.base_h),
      anchor: c.has_anchor ? { height: BigInt(c.anchor_h), id: bytes(c.anchor_id_hex) } : null,
      headers: c.headers_hex.map(bytes),
      flags: FLAGS,
      scriptWork: 400,
      minimumFee: BigInt(c.min_fee),
    });
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
      assert.equal(readU64LE(r.totalFeeLE), BigInt(c.want_fee), `${c.id}: totalFee`);
    }
  } else if (c.kind === 'sparse') {
    const r = core.verifySpvAtHeights(bytes(c.beef_hex), {
      mode: 'beef',
      headers: c.entries.map((e) => ({
        height: BigInt(e.height),
        id: bytes(e.id_hex),
        header: bytes(e.header_hex),
      })),
      flags: FLAGS,
      scriptWork: 400,
      minimumFee: BigInt(c.min_fee),
    });
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
      assert.equal(readU64LE(r.totalFeeLE), BigInt(c.want_fee), `${c.id}: totalFee`);
    }
  } else if (c.kind === 'heights') {
    const r = core.beefRequiredHeights(bytes(c.beef_hex));
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.deepEqual(r.heights, c.want_heights.map((h) => BigInt(h)), `${c.id}: heights`);
    }
  } else if (c.kind === 'merge') {
    const r = core.mergeBeef(bytes(c.left_hex), bytes(c.right_hex));
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      const spv = core.verifySpv(r.beef, {
        mode: 'beef',
        baseHeight: BigInt(c.base_h),
        anchor: { height: BigInt(c.base_h), id: bytes(c.anchor_id_hex) },
        headers: c.headers_hex.map(bytes),
        flags: FLAGS,
        scriptWork: 400,
        minimumFee: BigInt(c.min_fee),
      });
      assert.equal(spv.status, 'ok', `${c.id}: merged SPV status`);
      assert.equal(hex(spv.txid), c.want_txid_hex, `${c.id}: merged txid`);
      assert.equal(readU64LE(spv.totalFeeLE), BigInt(c.want_fee), `${c.id}: merged totalFee`);
    }
  } else if (c.kind === 'sources') {
    const pts = c.points.map((p) => ({ txid: bytes(p.txid_hex), vout: p.vout }));
    const r = core.beefSourceOutputs(bytes(c.beef_hex), pts);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(packSourceOutputs(r.outputs)), c.want_packed_hex, `${c.id}: source outputs`);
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
  mode: 'beef', baseHeight: 0n, anchor: null, headers: [], flags: FLAGS, scriptWork: 200, minimumFee: 0n,
}).status, 'resource-limit', 'js-spv-limit');
assert.equal(core.beefRequiredHeights(big).status, 'resource-limit', 'js-heights-limit');
assert.equal(core.mergeBeef(big, new Uint8Array(8)).status, 'resource-limit', 'js-merge-limit');
assert.equal(core.beefSourceOutputs(big, [{ txid: new Uint8Array(32), vout: 0 }]).status, 'resource-limit', 'js-sources-limit');
console.log('PASS js-resource-limits');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// 1. Wrap mined parent A + BUMP into BEEF (buildMinedBeef) and merge signed child C (mergeRawTxIntoBeef).
// 2. Inspect required heights, verify SPV (contiguous & sparse), and extract child C's output via beefSourceOutputs.
// 3. Sign a real 3rd-hop payment tx D spending child C using @bendbsv/core sighash + ECDSA + P2PKH unlock,
//    merge D into the BEEF via unmodified bendbsv-wallet's mergeRawTxIntoBeef, and verify the 3-tx chain end-to-end.
// 4. Negative control: corrupt 1 byte of tx D's signature and confirm verifySpv rejects as script-invalid.
const walletPriv = Buffer.alloc(32); walletPriv[31] = 0x33;
const provider = createLocalKeyProvider({ identityPriv: walletPriv });
assert.equal(provider.identityPub.length, 33, 'wallet-kit local provider ready');

const parentRaw = bytes(walletFixture.parent_raw_hex);
const bumpA = bytes(walletFixture.bump_a_hex);
const childRaw = bytes(walletFixture.child_raw_hex);
const hdr1000 = bytes(walletFixture.header_1000_hex);
const hdr1001 = bytes(walletFixture.header_1001_hex);
const id1000 = hash256(hdr1000);

const minedBeef = buildMinedBeef({ rawTx: parentRaw, bumpBytes: bumpA });
assert.equal(readFirstBumpHeightFromBeef(minedBeef), 1000n, 'wallet readFirstBumpHeightFromBeef');

const merged2 = mergeRawTxIntoBeef(minedBeef, childRaw);
assert.equal(merged2.status, 'ok', 'wallet mergeRawTxIntoBeef child C');

const spv2 = core.verifySpv(merged2.beef, {
  mode: 'beef',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000, hdr1001],
  flags: FLAGS,
  scriptWork: 400,
  minimumFee: 1n,
});
assert.equal(spv2.status, 'ok', 'wallet verifySpv 2-tx');
assert.equal(hex(spv2.txid), walletFixture.txid_c_hex, 'wallet verifySpv 2-tx txid');
assert.equal(readU64LE(spv2.totalFeeLE), 500n, 'wallet verifySpv 2-tx fee');

// Extract child C output 0 via beefSourceOutputs (the real wallet UTXO spend lookup)
const srcRes = core.beefSourceOutputs(merged2.beef, [{ txid: spv2.txid, vout: 0 }]);
assert.equal(srcRes.status, 'ok', 'wallet beefSourceOutputs child C');
assert.equal(srcRes.outputs[0].satoshis, 9500n, 'wallet child C satoshis');
assert.equal(hex(srcRes.outputs[0].lockingScript), walletFixture.lock_b_hex, 'wallet child C lockingScript');

// Build & sign a 3rd-hop P2PKH spend (child C out 0 -> lock_a, 9000 sats, fee 500 sats)
function buildUnsignedTx(prevTxid, vout, outSats, outScript) {
  const parts = [
    Buffer.from([2, 0, 0, 0]),
    Buffer.from([1]),
    Buffer.from(prevTxid),
    Buffer.alloc(4),
    Buffer.from([0]),
    Buffer.from([0xff, 0xff, 0xff, 0xff]),
    Buffer.from([1]),
    Buffer.alloc(8),
    Buffer.from([outScript.length]),
    Buffer.from(outScript),
    Buffer.from([0, 0, 0, 0]),
  ];
  parts[3].writeUInt32LE(vout, 0);
  parts[7].writeBigUInt64LE(outSats, 0);
  return Buffer.concat(parts);
}

const lockA = bytes(walletFixture.lock_a_hex);
const unsignedD = buildUnsignedTx(spv2.txid, 0, 9000n, lockA);
const digestD = core.sighashDigest(unsignedD, {
  inputIndex: 0,
  sourceSatoshis: srcRes.outputs[0].satoshis,
  subscript: srcRes.outputs[0].lockingScript,
  sighashScope: 0x41,
});
assert.equal(digestD.status, 'ok', 'wallet sighashDigest D');
const sigD = core.ecdsaSign(digestD.digest, walletPriv, { lowS: true });
assert.equal(sigD.status, 'ok', 'wallet ecdsaSign D');
const unlockD = core.p2pkhUnlockScript(sigD.signature, 0x41, provider.identityPub);
assert.equal(unlockD.status, 'ok', 'wallet p2pkhUnlockScript D');

function assembleSignedTx(prevTxid, vout, unlockScript, outSats, outScript) {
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

const signedD = assembleSignedTx(spv2.txid, 0, unlockD.script, 9000n, lockA);
const txidD = hash256(signedD);
const merged3 = mergeRawTxIntoBeef(merged2.beef, signedD);
assert.equal(merged3.status, 'ok', 'wallet mergeRawTxIntoBeef tx D');

const spv3 = core.verifySpv(merged3.beef, {
  mode: 'beef',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000, hdr1001],
  flags: FLAGS,
  scriptWork: 600,
  minimumFee: 1n,
});
assert.equal(spv3.status, 'ok', 'wallet verifySpv 3-tx chain');
assert.equal(hex(spv3.txid), hex(txidD), 'wallet verifySpv 3-tx txid');
assert.equal(readU64LE(spv3.totalFeeLE), 1000n, 'wallet verifySpv 3-tx total fee (500+500)');

const spv3Sparse = core.verifySpvAtHeights(merged3.beef, {
  mode: 'beef',
  headers: [{ height: 1000n, id: id1000, header: hdr1000 }],
  flags: FLAGS,
  scriptWork: 600,
  minimumFee: 1n,
});
assert.equal(spv3Sparse.status, 'ok', 'wallet verifySpvAtHeights 3-tx chain');
assert.equal(hex(spv3Sparse.txid), hex(txidD), 'wallet verifySpvAtHeights 3-tx txid');

// Negative wallet control: tamper signature byte in tx D -> verifySpv rejects script-invalid
const badUnlock = Buffer.from(unlockD.script);
badUnlock[10] ^= 0x01;
const badSignedD = assembleSignedTx(spv2.txid, 0, badUnlock, 9000n, lockA);
const badMerged3 = mergeRawTxIntoBeef(merged2.beef, badSignedD);
assert.equal(badMerged3.status, 'ok', 'wallet mergeRawTxIntoBeef bad tx D');
const badSpv3 = core.verifySpv(badMerged3.beef, {
  mode: 'beef',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000, hdr1001],
  flags: FLAGS,
  scriptWork: 600,
  minimumFee: 1n,
});
assert.equal(badSpv3.status, 'script-invalid', 'wallet verifySpv rejects tampered 3rd-hop signature');
console.log('PASS wallet-beef-3tx-spend');

console.log(`WALLET_BRC62_OK js_cases=${jsCases} wallet=buildMinedBeef,mergeRawTxIntoBeef,beefSourceOutputs,verifySpv`);
