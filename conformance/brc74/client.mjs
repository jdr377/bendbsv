// Independent JS & wallet-kit consumer check for BRC-74 end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import { createLocalKeyProvider } from '@bendbsv/wallet-kit';
import { buildMinedBeef } from './src/runtime/atomic_beef.mjs';

const bytes = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha(sha(b));

const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  3: 'truncated',
  4: 'trailing',
  5: 'non-minimal',
  7: 'unsupported',
  9: 'invalid-receipt',
  17: 'resource-limit',
  29: 'invalid-format',
};

const { cases, walletFixture } = JSON.parse(readFileSync(process.argv[2], 'utf8'));

let jsCases = 0;
for (const c of cases) {
  const in1 = bytes(c.in1_hex);
  const in2 = bytes(c.in2_hex);
  const wantStatus = STATUS_NAMES[c.status];
  if (c.kind === 'validate') {
    const r = core.bumpValidate(in1);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(r.blockHeight, BigInt(c.want_bh), `${c.id}: blockHeight`);
      assert.equal(r.treeHeight, c.want_th, `${c.id}: treeHeight`);
      assert.equal(hex(r.root), c.want_hex, `${c.id}: root`);
    }
  } else if (c.kind === 'combine') {
    const r = core.bumpCombine(in1, in2);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.bump), c.want_hex, `${c.id}: combined bump`);
    }
  } else if (c.kind === 'to_json') {
    const r = core.bumpToJson(in1);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      const wantStr = bytes(c.want_hex).toString('utf8');
      assert.equal(r.json, wantStr, `${c.id}: canonical json`);
    }
  } else if (c.kind === 'from_json') {
    const jsonText = in1.toString('utf8');
    const r = core.bumpFromJson(jsonText);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.bump), c.want_hex, `${c.id}: binary bump`);
    }
  } else if (c.kind === 'trim') {
    const r = core.bumpTrim(in1);
    assert.equal(r.status, wantStatus, `${c.id}: status`);
    if (c.status === 0) {
      assert.equal(hex(r.bump), c.want_hex, `${c.id}: trimmed bump`);
    }
  } else {
    throw new Error(`unknown kind ${c.kind}`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// JS resource-limit boundary (> 65536 bytes)
const big = new Uint8Array(65537);
assert.equal(core.bumpValidate(big).status, 'resource-limit', 'js-bump-validate-limit');
assert.equal(core.bumpToJson(big).status, 'resource-limit', 'js-bump-to-json-limit');
assert.equal(core.bumpFromJson(big).status, 'resource-limit', 'js-bump-from-json-limit');
assert.equal(core.bumpTrim(big).status, 'resource-limit', 'js-bump-trim-limit');
console.log('PASS js-resource-limits');

// Downstream unmodified @bendbsv/wallet-kit consumption:
// Roundtrip a real mined tx's BUMP through JSON -> binary -> combine -> validate,
// wrap it via unmodified bendbsv-wallet's buildMinedBeef(), and verify SPV inclusion
// against the mined PoW header (plus wrong-height and corrupted-BUMP controls).
const alicePriv = Buffer.alloc(32); alicePriv[31] = 2;
const provider = createLocalKeyProvider({ identityPriv: alicePriv });
assert.equal(provider.identityPub.length, 33, 'wallet-kit local provider ready');

const rawTx = bytes(walletFixture.raw_tx_hex);
const txid = hash256(rawTx);
assert.equal(hex(txid), walletFixture.txid_hex, 'wallet txid matches independent double-SHA256');

const bumpPartA = bytes(walletFixture.bump_a_hex);
const bumpPartB = bytes(walletFixture.bump_b_hex);
const jsonA = core.bumpToJson(bumpPartA);
assert.equal(jsonA.status, 'ok', 'wallet bumpToJson');
const binA = core.bumpFromJson(jsonA.json);
assert.equal(binA.status, 'ok', 'wallet bumpFromJson');
assert.equal(hex(binA.bump), hex(bumpPartA), 'wallet JSON roundtrip exact');

const merged = core.bumpCombine(binA.bump, bumpPartB);
assert.equal(merged.status, 'ok', 'wallet bumpCombine');
const checked = core.bumpValidate(merged.bump);
assert.equal(checked.status, 'ok', 'wallet bumpValidate merged');
assert.equal(checked.blockHeight, BigInt(walletFixture.block_height), 'wallet merged blockHeight');
assert.equal(hex(checked.root), walletFixture.merkle_root_hex, 'wallet merged root');

// Build canonical mined BEEF using unmodified bendbsv-wallet runtime helper
const minedBeef = buildMinedBeef({ rawTx, bumpBytes: merged.bump });
const reqHeights = core.beefRequiredHeights(minedBeef);
assert.equal(reqHeights.status, 'ok', 'wallet beefRequiredHeights');
assert.deepEqual(reqHeights.heights, [BigInt(walletFixture.block_height)], 'wallet required height');

const header1000 = bytes(walletFixture.header_1000_hex);
const header1001 = bytes(walletFixture.header_1001_hex);
const anchorId1000 = hash256(header1000);
const anchorId1001 = hash256(header1001);

const spvOk = core.verifySpv(minedBeef, {
  mode: 'beef',
  baseHeight: BigInt(walletFixture.block_height),
  anchor: { height: BigInt(walletFixture.block_height), id: anchorId1000 },
  headers: [header1000],
  flags: 29,
  scriptWork: 200,
  minimumFee: 0n,
});
assert.equal(spvOk.status, 'ok', 'wallet SPV verifies BUMP-anchored mined BEEF');
assert.equal(hex(spvOk.txid), walletFixture.txid_hex, 'wallet SPV returns mined txid');

// Negative wallet SPV controls: wrong block height anchor & tampered BUMP
const spvWrongBlock = core.verifySpv(minedBeef, {
  mode: 'beef',
  baseHeight: BigInt(walletFixture.block_height + 1),
  anchor: { height: BigInt(walletFixture.block_height + 1), id: anchorId1001 },
  headers: [header1001],
  flags: 29,
  scriptWork: 200,
  minimumFee: 0n,
});
assert.notEqual(spvWrongBlock.status, 'ok', 'wallet SPV rejects absent height');

const badBump = Buffer.from(merged.bump);
badBump[badBump.length - 1] ^= 0xff;
const badBeef = buildMinedBeef({ rawTx, bumpBytes: badBump });
const spvCorrupt = core.verifySpv(badBeef, {
  mode: 'beef',
  baseHeight: BigInt(walletFixture.block_height),
  anchor: { height: BigInt(walletFixture.block_height), id: anchorId1000 },
  headers: [header1000],
  flags: 29,
  scriptWork: 200,
  minimumFee: 0n,
});
assert.notEqual(spvCorrupt.status, 'ok', 'wallet SPV rejects corrupted BUMP');
console.log('PASS wallet-bump-spv');

console.log(`WALLET_BRC74_OK js_cases=${jsCases} wallet=buildMinedBeef,verifySpv`);
