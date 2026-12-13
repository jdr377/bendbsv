import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir] = process.argv.slice(2);
const consumer = await import(pathToFileURL(join(esmDir, 'consumer.mjs')).href);
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);
const raw = JSON.parse(readFileSync(0, 'utf8'));
const hex = (name) => Uint8Array.from(Buffer.from(raw[name], 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58CheckDecode(str) {
  let n = 0n;
  for (const ch of str) {
    const d = B58.indexOf(ch);
    assert(d >= 0, 'base58 digit');
    n = n * 58n + BigInt(d);
  }
  const bytes = [];
  while (n > 0n) { bytes.push(Number(n & 0xffn)); n >>= 8n; }
  bytes.reverse();
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros += 1;
  const full = new Uint8Array(zeros + bytes.length);
  full.set(bytes, zeros);
  assert.equal(full.length, 82);
  const payload = full.slice(0, 78);
  const chk = consumer.hash256(payload);
  assert.equal(chk.status, 'ok');
  assert(eq(chk.digest.slice(0, 4), full.slice(78)));
  return payload;
}

function xprvPrivateKey(xprv) {
  const payload = base58CheckDecode(xprv);
  assert.equal(payload[45], 0);
  return payload.slice(46, 78);
}

// 1. BRC-75 pinned vector + negative controls
const b75 = consumer.brc75KeyFromMnemonic(raw.brc75_words, '');
assert.equal(b75.status, 'ok');
assert(eq(b75.privateKey, hex('brc75_priv')));
const b75Pub = consumer.publicKeyFromPrivate(b75.privateKey);
assert.equal(b75Pub.status, 'ok');
assert(eq(b75Pub.publicKey, hex('brc75_pub')));
const b75BadCs = consumer.brc75KeyFromMnemonic(raw.brc75_words.replace('palace', 'abandon'), '');
const b75Unknown = consumer.brc75KeyFromMnemonic(raw.brc75_words.replace('dial', 'notaword'), '');
const b75Short = consumer.brc75KeyFromMnemonic(raw.brc75_words.split(' ').slice(0, 11).join(' '), '');
const b75Pass = consumer.brc75KeyFromMnemonic(raw.brc75_words, 'extra-secret');
assert.equal(b75Pass.status, 'ok');
assert(!eq(b75Pass.privateKey, b75.privateKey));
console.log(`1_brc75_vector=ok:${toHex(b75.privateKey).slice(0, 16)}:${toHex(b75Pub.publicKey).slice(0, 16)}`);
console.log(`2_brc75_rejects=${b75BadCs.status}:${b75Unknown.status}:${b75Short.status}:pass_distinct=1`);

// 2. BRC-157 worked example + profile isolation + strict zero / >=n rejection
const wordsFromEnt = consumer.mnemonicFromEntropy(hex('brc157_entropy'));
assert.equal(wordsFromEnt.status, 'ok');
assert.equal(wordsFromEnt.mnemonic, raw.brc157_words);

const seed157 = consumer.brc157SeedFromMnemonic(raw.brc157_words, '');
assert.equal(seed157.status, 'ok');
const master157 = consumer.hdMaster(seed157.seed);
assert.equal(master157.status, 'ok');
const m0h = consumer.hdDeriveChild(master157.xprv, 0x80000000);
assert.equal(m0h.status, 'ok');
const m0h0h = consumer.hdDeriveChild(m0h.key, 0x80000000);
assert.equal(m0h0h.status, 'ok');
const m0h1h = consumer.hdDeriveChild(m0h.key, 0x80000001);
assert.equal(m0h1h.status, 'ok');
const rootKey = xprvPrivateKey(m0h0h.key);
const profile1Key = xprvPrivateKey(m0h1h.key);
assert(eq(rootKey, hex('brc157_root_key')));
assert(!eq(rootKey, profile1Key));
console.log(`3_brc157_root=ok:${toHex(rootKey).slice(0, 16)}:profile1_distinct=1`);

const zeroBip39 = consumer.seedFromMnemonic(raw.zero_mnemonic, '');
const zeroBrc157 = consumer.brc157SeedFromMnemonic(raw.zero_mnemonic, '');
const geNBrc157 = consumer.brc157SeedFromMnemonic(raw.ge_n_mnemonic, '');
assert.equal(zeroBip39.status, 'ok');
assert.equal(zeroBrc157.status, 'invalid-format');
assert.equal(geNBrc157.status, 'invalid-format');
console.log(`4_brc157_entropy_gates=bip39_zero:${zeroBip39.status}:brc157_zero:${zeroBrc157.status}:brc157_ge_n:${geNBrc157.status}`);

// 3. BRC-32 HD neuter, CKDpub parity, hardened-from-xpub refusal, bad checksum, short seed
const m0hPub = consumer.hdNeuter(m0h.key);
assert.equal(m0hPub.status, 'ok');
const ckdPub1 = consumer.hdDeriveChild(m0hPub.xpub, 1);
const ckdPriv1 = consumer.hdDeriveChild(m0h.key, 1);
assert.equal(ckdPub1.status, 'ok');
assert.equal(ckdPriv1.status, 'ok');
const ckdPriv1Pub = consumer.hdNeuter(ckdPriv1.key);
assert.equal(ckdPriv1Pub.status, 'ok');
assert.equal(ckdPub1.key, ckdPriv1Pub.xpub);

const hardenedXpub = consumer.hdDeriveChild(m0hPub.xpub, 0x80000000);
const tamperedXpub = m0hPub.xpub.slice(0, -1) + (m0hPub.xpub.endsWith('1') ? '2' : '1');
const badXpub = consumer.hdDeriveChild(tamperedXpub, 0);
const shortSeed = consumer.hdMaster(new Uint8Array(15));
assert.equal(hardenedXpub.status, 'invalid-format');
assert.equal(badXpub.status, 'invalid-format');
assert.equal(shortSeed.status, 'invalid-format');
console.log(`5_brc32_ckd=ckdpub_parity=1:hardened_xpub=${hardenedXpub.status}:bad_chk=${badXpub.status}:short_seed=${shortSeed.status}`);

// 4. Clean wallet restore from synthetic BRC-157 artifacts + negative credential/tamper controls
const flags = consumer.scriptFlags.forkId | consumer.scriptFlags.nullfail
  | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy;
const spv = {
  mode: 'atomic',
  baseHeight: 1000n,
  anchor: { height: 1000n, id: hex('id_1000') },
  headers: [hex('header_1000')],
  flags,
  scriptWork: 200,
  minimumFee: 1n,
};
let wst = wallet.encodeWalletState(wallet.emptyWalletState());
const spec29 = [{
  outputIndex: 0,
  protocol: 'wallet-payment',
  derivationPrefix: 'inv-rec',
  derivationSuffix: '0',
  senderIdentityKey: hex('sender_pub'),
}];
const spec155 = [{
  outputIndex: 0,
  protocol: 'wallet-payment',
  derivationPrefix: 'recv',
  derivationSuffix: '0',
  senderIdentityKey: hex('anyone_pub'),
}];

// 4a. Wrong passphrase derives wrong root key -> internalize rejects without partial commit
const wrongSeed = consumer.brc157SeedFromMnemonic(raw.brc157_words, 'wrong-passphrase');
assert.equal(wrongSeed.status, 'ok');
const wrongRoot = xprvPrivateKey(
  consumer.hdDeriveChild(
    consumer.hdDeriveChild(consumer.hdMaster(wrongSeed.seed).xprv, 0x80000000).key,
    0x80000000,
  ).key,
);
const failWrongPass = wallet.internalizeAction({
  state: wst, atomicBeef: hex('p29_atomic'), walletPriv: wrongRoot, outputs: spec29, spv,
});
assert.equal(failWrongPass.status, 'brc29-mismatch');
assert.equal(failWrongPass.nextStateBytes, undefined);

// 4b. Tampered derivation metadata -> rejects without partial commit
const failTamperedMeta = wallet.internalizeAction({
  state: wst, atomicBeef: hex('p29_atomic'), walletPriv: rootKey,
  outputs: [{ ...spec29[0], derivationSuffix: '999' }], spv,
});
assert.equal(failTamperedMeta.status, 'brc29-mismatch');

// 4c. Tampered Atomic BEEF -> rejects without partial commit
const failTamperedBeef = wallet.internalizeAction({
  state: wst, atomicBeef: hex('tampered_atomic'), walletPriv: rootKey, outputs: spec29, spv,
});
assert.equal(failTamperedBeef.status, 'invalid-receipt');

const balStillEmpty = wallet.balanceBreakdown(wst, 'default');
assert.equal(balStillEmpty.status, 'ok');
assert.equal(balStillEmpty.confirmed, 0n);
assert.equal(balStillEmpty.pending, 0n);
console.log(`6_restore_rejects=${failWrongPass.status}:${failTamperedMeta.status}:${failTamperedBeef.status}:empty_bal=0/0`);

// 5. Valid clean-wallet recovery of BRC-29 (5000) + BRC-155 (3000) = 8000 sats
const rec29 = wallet.internalizeAction({
  state: wst, atomicBeef: hex('p29_atomic'), walletPriv: rootKey, outputs: spec29, spv,
});
assert.equal(rec29.status, 'ok');
assert(eq(rec29.txid, hex('p29_txid')));
wst = rec29.nextStateBytes;

const rec155 = wallet.internalizeAction({
  state: wst, atomicBeef: hex('p155_atomic'), walletPriv: rootKey, outputs: spec155, spv,
});
assert.equal(rec155.status, 'ok');
assert(eq(rec155.txid, hex('p155_txid')));
wst = rec155.nextStateBytes;

const balRec = wallet.balanceBreakdown(wst, 'default');
assert.equal(balRec.status, 'ok');
assert.equal(balRec.confirmed, 0n);
assert.equal(balRec.pending, 8000n);
console.log(`7_restored_balance=${balRec.confirmed}/${balRec.pending}`);

// 6. Spend recovered BRC-29 UTXO (5000 -> 4400 merchant, 600 fee) and verify via BRC-9
const childPriv = consumer.brc42DerivePrivate(rootKey, hex('sender_pub'), '2-3241645161d8-inv-rec 0');
assert.equal(childPriv.status, 'ok');
const childPub = consumer.publicKeyFromPrivate(childPriv.privateKey);
assert.equal(childPub.status, 'ok');

const ca = wallet.createAction({
  state: wst,
  reference: 'rec-spend-1',
  draftTx: hex('spend_draft'),
  inputBeef: hex('p29_beef'),
  spv: {
    mode: 'beef',
    canonicalHeaders: [{ height: 1000n, id: hex('id_1000'), header: hex('header_1000') }],
    flags, scriptWork: 200, minimumFee: 1n,
  },
  sources: [],
  reserved: [],
  newOutputs: [],
  noSend: false,
});
assert.equal(ca.status, 'ok');
wst = ca.nextStateBytes;

const digest = consumer.sighashDigest(hex('spend_draft'), {
  inputIndex: 0, sourceSatoshis: 5000n, subscript: hex('brc29_lock'), sighashScope: 0x41,
});
assert.equal(digest.status, 'ok');
const sig = consumer.ecdsaSign(digest.digest, childPriv.privateKey, { lowS: true });
assert.equal(sig.status, 'ok');
const unlock = consumer.p2pkhUnlockScript(sig.signature, 0x41, childPub.publicKey);
assert.equal(unlock.status, 'ok');

const sa = wallet.signAction({
  state: wst,
  reference: 'rec-spend-1',
  spends: [{ inputIndex: 0, unlockingScript: unlock.script }],
  spv: { ...spv, mode: 'beef' },
  noSend: false,
});
assert.equal(sa.status, 'ok');
assert.equal(sa.fee, 600n);
wst = sa.nextStateBytes;

const ab = wallet.actionBeef({
  rawTx: sa.signedTx,
  inputBeef: hex('p29_beef'),
  spv: {
    mode: 'beef',
    canonicalHeaders: [{ height: 1000n, id: hex('id_1000'), header: hex('header_1000') }],
    flags, scriptWork: 200, minimumFee: 1n,
  },
});
assert.equal(ab.status, 'ok');

const vp = consumer.verifyPayment(ab.tx, {
  ...spv,
  expectedOutputs: [{ satoshis: 4400n, lockingScript: hex('merchant_lock') }],
});
assert.equal(vp.status, 'ok');
assert(eq(vp.txid, sa.txid));

const balAfterSpend = wallet.balanceBreakdown(wst, 'default');
assert.equal(balAfterSpend.status, 'ok');
assert.equal(balAfterSpend.confirmed, 0n);
assert.equal(balAfterSpend.pending, 3000n);
console.log(`8_spend_verified=ok:fee=${sa.fee}:txid=${toHex(sa.txid).slice(0, 16)}:rem=${balAfterSpend.confirmed}/${balAfterSpend.pending}`);
