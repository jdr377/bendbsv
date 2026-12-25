#!/usr/bin/env node
/**
 * Independent JS consumer + independent node:crypto oracle for BRC-72
 * (Protecting BRC-69 Key Linkage Information in Transit).
 * Uses ONLY the public @bendbsv/core package.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [pkgDir] = process.argv.slice(2);
if (!pkgDir) {
  console.error('Usage: client.mjs <pkg_dir>');
  process.exit(2);
}

const core = await import(pathToFileURL(path.join(pkgDir, 'index.mjs')).href);
const { consumer, wallet } = core;

// Independent secp256k1 + normative BRC-42 + BRC-2 AES-256-GCM oracle
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const ANYONE_PUB = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const mod = (a, m = P) => ((a % m) + m) % m;
function powmod(base, exp, m = P) { let r = 1n, b = mod(base, m), e = exp; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
function inv(a, m = P) { return powmod(a, m - 2n, m); }
function add(p1, p2) {
  if (!p1) return p2; if (!p2) return p1;
  const [x1, y1] = p1, [x2, y2] = p2;
  if (x1 === x2) { if (y1 !== y2) return null; const s = mod(3n * x1 * x1 * inv(2n * y1)); const x3 = mod(s * s - 2n * x1); return [x3, mod(s * (x1 - x3) - y1)]; }
  const s = mod((y2 - y1) * inv(x2 - x1)); const x3 = mod(s * s - x1 - x2); return [x3, mod(s * (x1 - x3) - y1)];
}
function mul(k, pt) { let r = null, a = pt, e = mod(k, N); while (e > 0n) { if (e & 1n) r = add(r, a); a = add(a, a); e >>= 1n; } return r; }
function compress([x, y]) { return Buffer.concat([Buffer.from([y & 1n ? 3 : 2]), Buffer.from(x.toString(16).padStart(64, '0'), 'hex')]); }
function decompress(hex) { const b = Buffer.from(hex, 'hex'); const x = BigInt('0x' + b.subarray(1).toString('hex')); let y = powmod(mod(x*x*x+7n), (P+1n)/4n); if ((y&1n) !== BigInt(b[0]&1)) y = P-y; return [x,y]; }

function brc2SymKey(myPrivHex, theirPubHex, invoiceStr, legacySwappedHmac = false) {
  const d = BigInt('0x' + myPrivHex);
  const Q = decompress(theirPubHex);
  const S = compress(mul(d, Q));
  const hmac = legacySwappedHmac
    ? crypto.createHmac('sha256', invoiceStr).update(S).digest()
    : crypto.createHmac('sha256', S).update(invoiceStr).digest();
  const off = BigInt('0x' + hmac.toString('hex')) % N;
  const childPriv = mod(d + off, N);
  const childPub = add(Q, mul(off, [Gx, Gy]));
  return compress(mul(childPriv, childPub)).subarray(1, 33);
}

function brc2EncryptOracle(myPrivHex, theirPubHex, invoiceStr, ivBuf, plainBuf) {
  const key = brc2SymKey(myPrivHex, theirPubHex, invoiceStr, false);
  const c = crypto.createCipheriv('aes-256-gcm', key, ivBuf);
  const ct = Buffer.concat([c.update(plainBuf), c.final()]);
  return Buffer.concat([ivBuf, ct, c.getAuthTag()]);
}

function brc2DecryptOracle(myPrivHex, theirPubHex, invoiceStr, rawBuf, legacySwappedHmac = false) {
  const key = brc2SymKey(myPrivHex, theirPubHex, invoiceStr, legacySwappedHmac);
  const d = crypto.createDecipheriv('aes-256-gcm', key, rawBuf.subarray(0, 32));
  d.setAuthTag(rawBuf.subarray(rawBuf.length - 16));
  return Buffer.concat([d.update(rawBuf.subarray(32, rawBuf.length - 16)), d.final()]);
}

const privA = '0000000000000000000000000000000000000000000000000000000000000011';
const privB = '000000000000000000000000000000000000000000000000000000000000001d';
const privV = '000000000000000000000000000000000000000000000000000000000000002b';
const privWrong = '000000000000000000000000000000000000000000000000000000000000003b';

const pubA = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privA, 'hex')).publicKey).toString('hex');
const pubB = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privB, 'hex')).publicKey).toString('hex');
const pubV = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privV, 'hex')).publicKey).toString('hex');

const expectedS = compress(mul(BigInt('0x' + privA), decompress(pubB)));
const iv = Buffer.alloc(32, 0x42);
const rtime = '2023-09-06T20:49:45.611Z';

let passed = 0;

// 1. Pure BRC-72 counterparty-revelation encryption matches independent node:crypto oracle BYTE-FOR-BYTE
const cpEnc = wallet.linkage.encryptCounterpartyPayload72({
  proverPriv: privA, counterparty: pubB, verifier: pubV, revelationTime: rtime, ivLinkage: iv,
});
assert.equal(cpEnc.status, 'ok');
assert.equal(cpEnc.type, 'counterparty-revelation');
assert.equal(cpEnc.prover, pubA);
assert.equal(cpEnc.verifier, pubV);
assert.equal(cpEnc.counterparty, pubB);
assert.equal(cpEnc.revelationTime, rtime);
const oracleCpCipher = brc2EncryptOracle(privA, pubV, `2-counterparty linkage revelation-${rtime}`, iv, expectedS);
assert.deepEqual(Buffer.from(cpEnc.encryptedLinkage), oracleCpCipher);
passed += 1;

// 2. Pure BRC-72 counterparty-revelation decryption accepts oracle-encrypted ciphertext & sets verifiedProof=false
const cpDec = wallet.linkage.decryptCounterpartyPayload72({
  verifierPriv: privV, prover: pubA, counterparty: pubB, verifier: pubV,
  revelationTime: rtime, encryptedLinkage: oracleCpCipher,
});
assert.equal(cpDec.status, 'ok');
assert.equal(cpDec.sharedSecret, expectedS.toString('hex'));
assert.equal(cpDec.verifiedProof, false);
passed += 1;

// 3. Pure BRC-72 specific-revelation encryption matches independent node:crypto oracle BYTE-FOR-BYTE
const spEnc = wallet.linkage.encryptSpecificPayload72({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: 'Social', keyId: '4', ivLinkage: iv,
});
assert.equal(spEnc.status, 'ok');
assert.equal(spEnc.type, 'specific-revelation');
assert.deepEqual(spEnc.protocolID, [2, 'social']);
assert.equal(spEnc.keyID, '4');
const expectedOff = crypto.createHmac('sha256', expectedS).update('2-social-4').digest();
const oracleSpCipher = brc2EncryptOracle(privA, pubV, '2-specific linkage revelation 2 social-4', iv, expectedOff);
assert.deepEqual(Buffer.from(spEnc.encryptedLinkage), oracleSpCipher);
passed += 1;

// 4. Pure BRC-72 specific-revelation decryption accepts oracle-encrypted ciphertext & sets verifiedProof=false
const spDec = wallet.linkage.decryptSpecificPayload72({
  verifierPriv: privV, prover: pubA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: 'social', keyId: '4', encryptedLinkage: oracleSpCipher,
});
assert.equal(spDec.status, 'ok');
assert.equal(Buffer.from(spDec.offset).toString('hex'), expectedOff.toString('hex'));
assert.equal(spDec.invoice, '2-social-4');
assert.equal(spDec.verifiedProof, false);
passed += 1;

// 5. Historical 2023 spec example quirk check (0072.md lines 68-94):
//    Verify those 2023 examples used legacy babbage-bsv swapped-HMAC(key=invoice, msg=S)
//    so normative HMAC(key=S, msg=invoice) MUST reject them as crypto-invalid (not silently accept!).
const specEx1 = Buffer.from('VlZKv4URE3gfjTHXttvOKpH7LRXRCjJn/F0WKVfFSdxnbxZXFaaDmRDb3Rn/HrPvFAlvQL7j8N+IF0pVi4bIPSgL0XgXgzagio/9Jj2UO+kS', 'base64');
const specEx2 = Buffer.from('zRd37/OOijnwE/cIbqVaskN0XJTW31/K3ngincbi2AXfkIsLD/VoxzQjfHO6GSpOd1shKK9nIeg4+vvQtUqZLp11YTO/941bnUr/uq6J/Ik=', 'base64');
const specProver = '03a0ce1bba254b3a844ea93ba080efe45e7224cd4aca041310fe0df7386947a0e1';
const specVerifier = '021fd9ef7157080d3aee10aa0e342e45dae60cf1f35d31fb017d7f68033ae88822';
const specCp = '029da2905137abddf91e374f8bcadc4a4b559288b5e66f22ef37a6efd492f6f03e';
const specVPriv = 'c1a97bde329903b2035a870955b570f9f795e372af8a3e0fee78534157a7af18';
const legacyS = brc2DecryptOracle(specVPriv, specProver, `2-counterparty linkage revelation-${rtime}`, specEx1, true);
const legacyOff = brc2DecryptOracle(specVPriv, specProver, '2-specific linkage revelation 2 social-4', specEx2, true);
assert.equal(legacyS.length, 33);
assert.deepEqual(crypto.createHmac('sha256', '2-social-4').update(legacyS).digest(), legacyOff);
// Under normative BRC-42 HMAC(key=S, msg=invoice), Bend rejects legacy swapped-HMAC ciphertexts:
assert.equal(wallet.linkage.decryptCounterpartyPayload72({
  verifierPriv: specVPriv, prover: specProver, counterparty: specCp, verifier: specVerifier,
  revelationTime: rtime, encryptedLinkage: specEx1,
}).status, 'crypto-invalid');
assert.equal(wallet.linkage.decryptSpecificPayload72({
  verifierPriv: specVPriv, prover: specProver, counterparty: specCp, verifier: specVerifier,
  securityLevel: 2, protocolName: 'social', keyId: '4', encryptedLinkage: specEx2,
}).status, 'crypto-invalid');
passed += 1;

// 6. Negative controls: verifier == anyone (G), bad ISO time, wrong verifier, tampered tag, self, BRC-44 payment
assert.notEqual(wallet.linkage.encryptCounterpartyPayload72({
  proverPriv: privA, counterparty: pubB, verifier: ANYONE_PUB, revelationTime: rtime, ivLinkage: iv,
}).status, 'ok');
assert.notEqual(wallet.linkage.encryptSpecificPayload72({
  proverPriv: privA, counterparty: pubB, verifier: ANYONE_PUB,
  securityLevel: 2, protocolName: 'social', keyId: '4', ivLinkage: iv,
}).status, 'ok');
assert.equal(wallet.linkage.encryptCounterpartyPayload72({
  proverPriv: privA, counterparty: pubB, verifier: pubV, revelationTime: 'not-iso', ivLinkage: iv,
}).status, 'permission-denied');
assert.equal(wallet.linkage.decryptCounterpartyPayload72({
  verifierPriv: privWrong, prover: pubA, counterparty: pubB, verifier: pubV,
  revelationTime: rtime, encryptedLinkage: oracleCpCipher,
}).status, 'permission-denied');
const badCt = Buffer.from(oracleCpCipher);
badCt[badCt.length - 1] ^= 1;
assert.equal(wallet.linkage.decryptCounterpartyPayload72({
  verifierPriv: privV, prover: pubA, counterparty: pubB, verifier: pubV,
  revelationTime: rtime, encryptedLinkage: badCt,
}).status, 'crypto-invalid');
assert.equal(wallet.linkage.encryptCounterpartyPayload72({
  proverPriv: privA, counterparty: pubA, verifier: pubV, revelationTime: rtime, ivLinkage: iv,
}).status, 'permission-denied');
assert.equal(wallet.linkage.encryptSpecificPayload72({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: '3241645161d8', keyId: '1', ivLinkage: iv,
}).status, 'permission-denied');
passed += 7;

console.log(`JS_BRC72_OK cases=${passed}`);
