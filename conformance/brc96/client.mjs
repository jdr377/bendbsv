// Independent JS & wallet-kit consumer check for BRC-96 end-to-end acceptance.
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
const { cases, walletFixture } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const wantStatus = STATUS_NAMES[c.status];
  if (c.kind === 'spv') {
    const r = core.verifySpv(bytes(c.beef_hex), {
      mode: c.mode === 1 ? 'atomic' : 'beef',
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
  } else if (c.kind === 'known') {
    const knownTransactions = (c.known_raw_hex || []).map(bytes);
    const knownSources = (c.known_sources || []).map((s) => ({
      txid: bytes(s.txid_hex),
      outputs: s.outputs.map((o) => ({ satoshis: BigInt(o.satoshis), lockingScript: bytes(o.script_hex) })),
    }));
    const r = core.verifySpvWithKnown(bytes(c.beef_hex), {
      mode: c.mode === 1 ? 'atomic' : 'beef',
      baseHeight: BigInt(c.base_h),
      anchor: c.has_anchor ? { height: BigInt(c.anchor_h), id: bytes(c.anchor_id_hex) } : null,
      headers: c.headers_hex.map(bytes),
      flags: FLAGS,
      scriptWork: 400,
      minimumFee: BigInt(c.min_fee),
      knownTransactions,
      knownSources,
    });
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(r.trustTier, c.want_tier === 0 ? 'full-spv' : 'known-assumed', `${c.id}: trustTier`);
      assert.equal(hex(r.txid), c.want_txid_hex, `${c.id}: txid`);
      assert.equal(readU64LE(r.totalFeeLE), BigInt(c.want_fee), `${c.id}: totalFee`);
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
      assert.equal(spv.status, 'ok', `${c.id}: merged SPV`);
      assert.equal(hex(spv.txid), c.want_txid_hex, `${c.id}: merged txid`);
      assert.equal(readU64LE(spv.totalFeeLE), BigInt(c.want_fee), `${c.id}: merged totalFee`);
    }
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// JS resource-limit & argument boundaries
const big = new Uint8Array(131073);
assert.equal(core.verifySpvWithKnown(big, {
  mode: 'beef', baseHeight: 0n, anchor: null, headers: [], flags: FLAGS, scriptWork: 200, minimumFee: 0n,
}).status, 'resource-limit', 'js-known-limit');
assert.equal(core.verifySpvWithKnown(new Uint8Array([2, 0, 0xbe, 0xef]), {
  mode: 'beef', baseHeight: 0n, anchor: null, headers: [], flags: FLAGS, scriptWork: 200, minimumFee: 0n,
  knownSources: [{ txid: new Uint8Array(31), outputs: [] }],
}).status, 'bad-argument', 'js-known-bad-txid-len');
console.log('PASS js-boundaries');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// 1. Wrap mined parent A + BUMP into V2 BEEF via buildMinedBeef.
// 2. Construct a BRC-96 txid-only V2 BEEF [02 || txidA, 00 || childC] where parentA was already agreed.
// 3. Confirm strict verifySpv rejects txid-only (missing-dependency), while verifySpvWithKnown accepts it
//    as trustTier='known-assumed' using BOTH knownTransactions (raw) AND compact knownSources (outputs only),
//    actually verifying childC's ECDSA signature and fee=500.
// 4. Upgrade txid-only BEEF via mergeBeef(txidOnlyBeef, minedBeef) and verify strict verifySpv returns ok
//    and verifySpvWithKnown upgrades trustTier to 'full-spv'.
// 5. Also verify mergeRawTxIntoBeef on unmodified wallet-kit produces a valid V2 BEEF.
const walletPriv = Buffer.alloc(32); walletPriv[31] = 0x33;
const provider = createLocalKeyProvider({ identityPriv: walletPriv });
assert.equal(provider.identityPub.length, 33, 'wallet-kit local provider ready');

const parentRaw = bytes(walletFixture.parent_raw_hex);
const parentTxid = hash256(parentRaw);
const bumpA = bytes(walletFixture.bump_a_hex);
const childRaw = bytes(walletFixture.child_raw_hex);
const childTxid = hash256(childRaw);
const hdr1000 = bytes(walletFixture.header_1000_hex);
const id1000 = hash256(hdr1000);

const minedBeef = buildMinedBeef({ rawTx: parentRaw, bumpBytes: bumpA });
assert.equal(readFirstBumpHeightFromBeef(minedBeef), 1000n, 'wallet readFirstBumpHeightFromBeef');

const txidOnlyBeef = Buffer.concat([
  Buffer.from('0200beef000202', 'hex'),
  parentTxid,
  Buffer.from([0x00]),
  childRaw,
]);

const strictReject = core.verifySpv(txidOnlyBeef, {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 400, minimumFee: 0n,
});
assert.equal(strictReject.status, 'missing-dependency', 'strict verifySpv rejects txid-only');

const knownByRaw = core.verifySpvWithKnown(txidOnlyBeef, {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 400, minimumFee: 0n,
  knownTransactions: [parentRaw],
});
assert.equal(knownByRaw.status, 'ok', 'known-raw accepts agreed parent');
assert.equal(knownByRaw.trustTier, 'known-assumed', 'known-raw trustTier');
assert.equal(hex(knownByRaw.txid), hex(childTxid), 'known-raw child txid');
assert.equal(readU64LE(knownByRaw.totalFeeLE), 500n, 'known-raw child fee');

const parentSrc = core.beefSourceOutputs(minedBeef, [{ txid: parentTxid, vout: 0 }]);
assert.equal(parentSrc.status, 'ok', 'extract parent outputs');
const knownBySrc = core.verifySpvWithKnown(txidOnlyBeef, {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 400, minimumFee: 0n,
  knownSources: [{ txid: parentTxid, outputs: parentSrc.outputs }],
});
assert.equal(knownBySrc.status, 'ok', 'known-sources accepts compact UTXO cache');
assert.equal(knownBySrc.trustTier, 'known-assumed', 'known-sources trustTier');
assert.equal(hex(knownBySrc.txid), hex(childTxid), 'known-sources child txid');
assert.equal(readU64LE(knownBySrc.totalFeeLE), 500n, 'known-sources child fee');

const upgraded = core.mergeBeef(txidOnlyBeef, minedBeef);
assert.equal(upgraded.status, 'ok', 'mergeBeef upgrades txid-only to full V2');
const fullAfterMerge = core.verifySpvWithKnown(upgraded.beef, {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 400, minimumFee: 0n,
});
assert.equal(fullAfterMerge.status, 'ok', 'merged beef passes verifySpvWithKnown');
assert.equal(fullAfterMerge.trustTier, 'full-spv', 'merged beef upgrades to full-spv');

const walletMerged = mergeRawTxIntoBeef(minedBeef, childRaw);
assert.equal(walletMerged.status, 'ok', 'wallet mergeRawTxIntoBeef');
const walletFull = core.verifySpv(walletMerged.beef, {
  mode: 'beef', baseHeight: 1000n, anchor: { height: 1000n, id: id1000 },
  headers: [hdr1000], flags: FLAGS, scriptWork: 400, minimumFee: 0n,
});
assert.equal(walletFull.status, 'ok', 'wallet merged V2 beef passes strict verifySpv');

console.log(`WALLET_BRC96_OK js_cases=${jsCases} wallet=buildMinedBeef,mergeRawTxIntoBeef,verifySpvWithKnown,mergeBeef`);
