import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const [, , index] = process.argv;
const { consumer } = await import(pathToFileURL(index));

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const utf8 = (s) => new TextEncoder().encode(s);

/* 1. Hashes on "abc" */
const abc = utf8('abc');
const sha = consumer.sha256(abc);
assert.equal(sha.status, 'ok');
assert.equal(toHex(sha.digest), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
console.log('sha256', toHex(sha.digest));

const h256 = consumer.hash256(abc);
assert.equal(h256.status, 'ok');
console.log('hash256', toHex(h256.digest));

const h160 = consumer.hash160(abc);
assert.equal(h160.status, 'ok');
console.log('hash160', toHex(h160.digest));

const r160 = consumer.ripemd160(abc);
assert.equal(r160.status, 'ok');
console.log('ripemd160', toHex(r160.digest));

assert.equal(consumer.hash(99, abc).status, 'bad-argument');

/* 2. Public keys from private keys */
const priv1 = new Uint8Array(32); priv1[31] = 1;
const priv2 = new Uint8Array(32); priv2[31] = 2;
const zero32 = new Uint8Array(32);
const pub1 = consumer.publicKeyFromPrivate(priv1);
const pub2 = consumer.publicKeyFromPrivate(priv2);
assert.equal(pub1.status, 'ok');
assert.equal(pub2.status, 'ok');
assert.equal(toHex(pub1.publicKey), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
assert.equal(consumer.publicKeyFromPrivate(zero32).status, 'crypto-invalid');
console.log('pub1', toHex(pub1.publicKey));
console.log('pub2', toHex(pub2.publicKey));

/* 3. RFC 6979 low-S ECDSA sign & verify + negative controls */
const msgDigest = consumer.sha256(utf8('hello bendbsv'));
assert.equal(msgDigest.status, 'ok');
const sig = consumer.ecdsaSign(msgDigest.digest, priv1, { lowS: true });
assert.equal(sig.status, 'ok');
console.log('ecdsa_der', toHex(sig.signature));
assert.equal(consumer.ecdsaVerify(msgDigest.digest, sig.signature, pub1.publicKey, { lowS: true }).status, 'ok');
assert.equal(consumer.ecdsaVerify(msgDigest.digest, sig.signature, pub2.publicKey, { lowS: true }).status, 'crypto-invalid');
const badDigest = msgDigest.digest.slice();
badDigest[0] ^= 0x01;
assert.equal(consumer.ecdsaVerify(badDigest, sig.signature, pub1.publicKey, { lowS: true }).status, 'crypto-invalid');

/* 4. BRC-42 symmetric derivation check */
const childPriv = consumer.brc42DerivePrivate(priv2, pub1.publicKey, '2-test-1');
const childPubAlice = consumer.brc42DerivePublic(priv1, pub2.publicKey, '2-test-1');
assert.equal(childPriv.status, 'ok');
assert.equal(childPubAlice.status, 'ok');
const childPubBob = consumer.publicKeyFromPrivate(childPriv.privateKey);
assert.equal(childPubBob.status, 'ok');
assert.equal(toHex(childPubAlice.publicKey), toHex(childPubBob.publicKey));
// Independent affine oracle in generate_engine_fixtures.py, scalars 1 and 2.
const bilateral = consumer.brc42DerivePublic(priv1, pub2.publicKey, 'é\0a');
const local = consumer.brc42DerivePrivate(priv2, pub1.publicKey, Uint8Array.of(195, 169, 0, 97));
assert.equal(toHex(bilateral.publicKey), '03905700940f78447d53c1494c33d4033d85ec173fbd1ed280f3c18e461ac6c83d');
assert.equal(toHex(consumer.publicKeyFromPrivate(local.privateKey).publicKey), toHex(bilateral.publicKey));
for (const bad of [Uint8Array.of(192, 128), '\ud800']) {
  assert.equal(consumer.brc42DerivePublic(priv1, pub2.publicKey, bad).status, 'bad-argument');
  assert.equal(consumer.brc42DerivePrivate(priv2, pub1.publicKey, bad).status, 'bad-argument');
}
console.log('brc42_utf8_pub', toHex(bilateral.publicKey));
console.log('brc42_pub', toHex(childPubAlice.publicKey));
assert.equal(consumer.brc42DerivePublic(priv1, new Uint8Array(33), '2-test-1').status, 'crypto-invalid');

/* 5. HMAC-SHA256 RFC 4231 Case 1 */
const hmacKey = new Uint8Array(20).fill(0x0b);
const mac = consumer.hmacSha256(hmacKey, utf8('Hi There'));
assert.equal(mac.status, 'ok');
assert.equal(toHex(mac.mac), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
console.log('hmac_sha256', toHex(mac.mac));

/* 6. AES-256-GCM encrypt/decrypt + tampered tag negative control */
const gcmKey = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const gcmIv = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);
const aad = utf8('brc2-hdr');
const pt = utf8('bendbsv wallet payload');
const enc = consumer.aesGcmEncrypt(gcmKey, gcmIv, aad, pt);
assert.equal(enc.status, 'ok');
console.log('gcm_tag', toHex(enc.tag));
console.log('gcm_ct', toHex(enc.ciphertext));
const dec = consumer.aesGcmDecrypt(gcmKey, gcmIv, aad, enc.tag, enc.ciphertext);
assert.equal(dec.status, 'ok');
assert.equal(toHex(dec.plaintext), toHex(pt));
const badTag = enc.tag.slice();
badTag[15] ^= 0x80;
assert.equal(consumer.aesGcmDecrypt(gcmKey, gcmIv, aad, badTag, enc.ciphertext).status, 'auth-failed');

/* 7. BIP-39 / BRC-75 Mnemonics & BIP-32 / BRC-32 HD Keys */
const mn = consumer.mnemonicFromEntropy(new Uint8Array(16));
assert.equal(mn.status, 'ok');
assert.equal(mn.mnemonic, 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about');
console.log('mnemonic', mn.mnemonic);

const seed = consumer.seedFromMnemonic(mn.mnemonic, 'TREZOR');
assert.equal(seed.status, 'ok');
assert.equal(toHex(seed.seed), 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04');
console.log('bip39_seed', toHex(seed.seed));

// BRC-157 rejects the checksum-valid BIP-39 zero vector above.
assert.equal(consumer.brc157SeedFromMnemonic(mn.mnemonic).status, 'invalid-format');
const imported = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const recovered = consumer.brc157SeedFromMnemonic(imported);
assert.equal(recovered.status, 'ok');
assert.deepEqual(recovered.seed, consumer.seedFromMnemonic(imported).seed);
console.log('brc157_seed', toHex(recovered.seed));

const brc75 = consumer.brc75KeyFromMnemonic(mn.mnemonic, '');
assert.equal(brc75.status, 'ok');
console.log('brc75_key', toHex(brc75.privateKey));

const master = consumer.hdMaster(seed.seed);
assert.equal(master.status, 'ok');
console.log('hd_master', master.xprv);

const childH0 = consumer.hdDeriveChild(master.xprv, 0x80000000);
assert.equal(childH0.status, 'ok');
console.log('hd_child_h0', childH0.key);

const neutered = consumer.hdNeuter(childH0.key);
assert.equal(neutered.status, 'ok');
console.log('hd_neuter', neutered.xpub);

const pubChild0 = consumer.hdDeriveChild(neutered.xpub, 0);
assert.equal(pubChild0.status, 'ok');
console.log('hd_pub_child0', pubChild0.key);
assert.equal(consumer.hdDeriveChild(neutered.xpub, 0x80000000).status, 'invalid-format');

/* 8. Scripts: P2PKH lock/unlock & BRC-106 ASM roundtrip */
const pkh1 = consumer.hash160(pub1.publicKey);
assert.equal(pkh1.status, 'ok');
const lock1 = consumer.p2pkhLockScript(pkh1.digest);
assert.equal(lock1.status, 'ok');
console.log('p2pkh_lock', toHex(lock1.script));
const asm = consumer.asmEncode(lock1.script);
assert.equal(asm.status, 'ok');
console.log('p2pkh_asm', asm.asm);
const decScript = consumer.asmDecode(asm.asm);
assert.equal(decScript.status, 'ok');
assert.equal(toHex(decScript.script), toHex(lock1.script));
assert.equal(consumer.asmDecode('OP_BOGUS_OPCODE').status, 'invalid-format');
const unlock1 = consumer.p2pkhUnlockScript(sig.signature, 0x41, pub1.publicKey);
assert.equal(unlock1.status, 'ok');
console.log('p2pkh_unlock', toHex(unlock1.script));

/* 9. BRC-221 Build Tx + BIP-143 Sighash + Inspect + Insufficient-funds negative */
const fundingTxid = new Uint8Array(32).fill(0x11);
const secret = new Uint8Array(32).fill(0x42);
const built = consumer.buildTx({
  version: 1,
  locktime: 0,
  satPerKb: 1000,
  dustFloor: 546n,
  maxAttempts: 8,
  changeScript: lock1.script,
  secret,
  sources: [{
    txid: fundingTxid,
    vout: 0,
    satoshis: 10000n,
    unlockingSize: 107,
    sequence: 0xffffffff,
    lockingScript: lock1.script,
    groupKey: new Uint8Array([1]),
  }],
  recipients: [{ satoshis: 4000n, lockingScript: lock1.script }],
});
assert.equal(built.status, 'ok');
assert.ok(built.fee > 0n && built.change > 0n && built.inputTotal === built.outputTotal + built.fee);
console.log('build_tx', built.fee.toString(), built.change.toString(), built.inputTotal.toString(), built.outputTotal.toString(), built.signedSize);
console.log('build_tx_raw', toHex(built.rawTx));

const sh = consumer.sighashDigest(built.rawTx, {
  inputIndex: 0,
  sourceSatoshis: 10000n,
  subscript: lock1.script,
  sighashScope: consumer.sighashFlags.all | consumer.sighashFlags.forkId,
});
assert.equal(sh.status, 'ok');
console.log('sighash', toHex(sh.digest));
const insp = consumer.inspectRawTx(built.rawTx);
assert.equal(insp.status, 'ok');
console.log('draft_txid', toHex(insp.txid));

const insuff = consumer.buildTx({
  version: 1,
  locktime: 0,
  satPerKb: 1000,
  dustFloor: 546n,
  maxAttempts: 8,
  changeScript: lock1.script,
  secret,
  sources: [{
    txid: fundingTxid,
    vout: 0,
    satoshis: 10000n,
    unlockingSize: 107,
    sequence: 0xffffffff,
    lockingScript: lock1.script,
    groupKey: new Uint8Array([1]),
  }],
  recipients: [{ satoshis: 50000n, lockingScript: lock1.script }],
});
assert.equal(insuff.status, 'insufficient-funds');

/* 10. Negative SPV check */
const badSpv = consumer.verifySpv(new Uint8Array([0]), {
  mode: 'beef',
  baseHeight: 0n,
  anchor: null,
  headers: [],
  flags: consumer.scriptFlags.forkId | consumer.scriptFlags.lowS | consumer.scriptFlags.nullDummy,
  scriptWork: 1024,
  minimumFee: 0n,
  finality: null,
});
assert.equal(badSpv.status, 'invalid-receipt');
console.log('spv_invalid', 9);

/* 11. BRC-9 Pure PoW Header-Chain Batch Verify & Competing-Fork Reorg */
const genesis = {
  height: 0n,
  headerId: fromHex('6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000'),
  cumulativeWork: fromHex('0000000000000000000000000000000000000000000000000000000100010001'),
};
const mainnet13 = [
  fromHex('010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299'),
  fromHex('010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61'),
  fromHex('01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a0000000044f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e995dbe6649ffff001d05e0ed6d'),
];
const hres = consumer.headerChainVerifyBatch(genesis, mainnet13);
assert.equal(hres.status, 'ok');
assert.equal(hres.tip.height, 3n);
assert.equal(hres.addedCount, 3n);
console.log('hc_batch_h', hres.tip.height.toString(), hres.addedCount.toString());
console.log('hc_batch_id', toHex(hres.tip.headerId));
console.log('hc_batch_work', toHex(hres.tip.cumulativeWork));
console.log('hc_batch_delta', toHex(hres.batchWork));

assert.equal(consumer.headerChainVerifyBatch(genesis, []).status, 'bad-argument');
assert.equal(
  consumer.headerChainVerifyBatch(genesis, Array.from({ length: consumer.limits.headers + 1 }, () => mainnet13[0])).status,
  'resource-limit',
);
assert.equal(consumer.headerChainVerifyBatch(genesis, [mainnet13[0], mainnet13[2]]).status, 'invalid-receipt');
const badPowHdr = mainnet13[0].slice();
badPowHdr[76] ^= 0x03;
assert.equal(consumer.headerChainVerifyBatch(genesis, [badPowHdr]).status, 'crypto-invalid');

const forkAnc = {
  height: 1000n,
  headerId: fromHex('870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142'),
  cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
};
const forkCur = [
  fromHex('01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df4214288c496e08947f81e90c57f2156bbc84c6ead360f74e80b672e129c62e55d3aa8fc3e1569ffff7f2001000000'),
  fromHex('0100000032b187f63374d3c54cdd267d0c800c91712d44bc399e29ece1b999ae56a84e7086176d85607210948268314f93d4ec49563fad714c2b918fe3db2a261b433997383f1569ffff7f2000000000'),
];
const forkCandHard = [
  fromHex('01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df421427c25c354488dbf29c5c69e6d5981c9a845a0dae9a22888826cc2cff8a456cdf6fe3e1569ffff1f2004000000'),
];
const forkCandTie = [
  fromHex('01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142ab9ea35360e9c9d7de69416a6ac54d8cd46f7d336dfce4a8fbd729cb3018b739fd3e1569ffff7f2000000000'),
];

const fReorg = consumer.headerChainCompareFork(forkAnc, forkCur, forkCandHard);
assert.equal(fReorg.status, 'ok');
assert.equal(fReorg.decision, 'reorg');
assert.equal(fReorg.commonAncestorHeight, 1000n);
assert.equal(fReorg.detachedCount, 2n);
assert.equal(fReorg.newTip.height, 1001n);
console.log('hc_fork_reorg', fReorg.commonAncestorHeight.toString(), fReorg.detachedCount.toString(), fReorg.newTip.height.toString());
console.log('hc_fork_reorg_id', toHex(fReorg.newTip.headerId));
console.log('hc_fork_reorg_work', toHex(fReorg.newTip.cumulativeWork));

const fKeep = consumer.headerChainCompareFork(forkAnc, [forkCur[0]], forkCandTie);
assert.equal(fKeep.status, 'ok');
assert.equal(fKeep.decision, 'keep-current');
console.log('hc_fork_keep_cur', toHex(fKeep.currentTip.headerId));
console.log('hc_fork_keep_cand', toHex(fKeep.candidateTip.headerId));

const forkBadPow = [
  fromHex('01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df421426d749f0f11c58cd07eb02189156b190f79a2925af60fb808e34787f099c54e50233f1569ffff001d01000000'),
];
assert.equal(consumer.headerChainCompareFork(forkAnc, [forkCur[0]], forkBadPow).status, 'crypto-invalid');
const forkBroken = [
  fromHex('01000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf7442fb4e66b15f15e2cfeb43e656bbb1ed4deef9f79997a83af7b3b43930f6d243f1569ffff7f2000000000'),
];
assert.equal(consumer.headerChainCompareFork(forkAnc, [forkCur[0]], forkBroken).status, 'invalid-receipt');

/* 12. Mainnet-sized payload (>8 KiB succeeds) & strict data cap rejection */
const big16k = new Uint8Array(16384);
for (let i = 0; i < big16k.length; ++i) big16k[i] = (i * 37 + 11) & 0xff;
const sha16k = consumer.sha256(big16k);
assert.equal(sha16k.status, 'ok');
console.log('sha256_16k', toHex(sha16k.digest));
assert.equal(consumer.sha256(new Uint8Array(consumer.limits.dataBytes + 1)).status, 'resource-limit');
