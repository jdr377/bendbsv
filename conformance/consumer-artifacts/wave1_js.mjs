import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const [, , index] = process.argv;
const { consumer } = await import(pathToFileURL(index));

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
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
console.log('brc42_priv', toHex(childPriv.privateKey));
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
