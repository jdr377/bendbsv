#!/usr/bin/env node
/**
 * Independent JS consumer + independent node:crypto oracle for BRC-69 (Revealing Key Linkages).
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

// Independent secp256k1 + HMAC-SHA256 + AES-256-GCM oracle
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

const privA = '0000000000000000000000000000000000000000000000000000000000000011';
const privB = '000000000000000000000000000000000000000000000000000000000000001d';
const privV = '000000000000000000000000000000000000000000000000000000000000002b';

const pubA = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privA, 'hex')).publicKey).toString('hex');
const pubB = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privB, 'hex')).publicKey).toString('hex');
const pubV = Buffer.from(consumer.publicKeyFromPrivate(Buffer.from(privV, 'hex')).publicKey).toString('hex');

const expectedS = compress(mul(BigInt('0x' + privA), decompress(pubB))).toString('hex');
const iv1 = '11'.repeat(32);
const iv2 = '22'.repeat(32);
const nonce = '33'.repeat(32);

let passed = 0;

// 1. Method 1 (counterparty root shared secret) matches independent ECDH oracle
const cpRev = wallet.linkage.revealCounterparty({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  revelationTime: '2026-12-25T12:00:00.000Z', nonceR: nonce, ivLinkage: iv1, ivProof: iv2,
});
assert.equal(cpRev.status, 'ok');
const cpDec = wallet.linkage.decryptCounterparty({
  verifierPriv: privV, prover: pubA, counterparty: pubB, verifier: pubV,
  revelationTime: '2026-12-25T12:00:00.000Z',
  encryptedLinkage: cpRev.encryptedLinkage, encryptedLinkageProof: cpRev.encryptedLinkageProof,
});
assert.equal(cpDec.status, 'ok');
assert.equal(cpDec.sharedSecret, expectedS);
passed += 1;

// 2. Method 1 offset derivation matches independent HMAC-SHA256(S, invoice) oracle
const inv1 = '2-social-k42';
const expectedOff = crypto.createHmac('sha256', Buffer.from(expectedS, 'hex')).update(inv1).digest();
const offRes = wallet.linkage.deriveOffsetFromSharedSecret({ sharedSecret: cpDec.sharedSecret, invoice: inv1 });
assert.equal(offRes.status, 'ok');
assert.equal(offRes.offsetHex, expectedOff.toString('hex'));
passed += 1;

// 3. Method 2 (specific key association) yields identical offset without disclosing S
const spRev = wallet.linkage.revealSpecific({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: 'Social', keyId: 'k42', ivLinkage: iv1, ivProof: iv2,
});
assert.equal(spRev.status, 'ok');
assert.deepEqual(spRev.protocolID, [2, 'social']);
assert.equal(spRev.proofType, 0);
const spDec = wallet.linkage.decryptSpecific({
  verifierPriv: privV, prover: pubA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: 'social', keyId: 'k42',
  encryptedLinkage: spRev.encryptedLinkage, encryptedLinkageProof: spRev.encryptedLinkageProof,
});
assert.equal(spDec.status, 'ok');
assert.equal(spDec.proofType, 0);
assert.equal(Buffer.from(spDec.offset).toString('hex'), expectedOff.toString('hex'));
passed += 1;

// 4. Child public key from offset matches independent secp256k1 + BRC-43 derivation
const childRes = wallet.linkage.deriveChildPublicFromOffset({ offset: spDec.offset, targetPub: pubA });
assert.equal(childRes.status, 'ok');
const expectedChild = compress(add(decompress(pubA), mul(BigInt('0x' + expectedOff.toString('hex')) % N, [Gx, Gy]))).toString('hex');
assert.equal(childRes.publicKey, expectedChild);
passed += 1;

// 5. BRC-69 R002 pair-wide BRC-2 consequence:
//    Alice encrypts a message to Bob under a COMPLETELY UNRELATED second protocol [2, 'private notes'] keyId 'doc7'.
//    Verifier (without Alice's or Bob's private key!) uses ONLY the Method 1 root S + public keys + invoice
//    via deriveBrc2KeyFromRootSecret to decrypt Alice->Bob's BRC-2 ciphertext!
const secretMsg = Buffer.from('Pair-wide BRC-2 confidentiality loss under Method 1');
const encBrc2 = wallet.brc2Encrypt({
  securityLevel: 2,
  protocolName: 'private notes',
  keyId: 'doc7',
  counterparty: Buffer.from(pubB, 'hex'),
  plaintext: secretMsg,
  privateKey: Buffer.from(privA, 'hex'),
  iv: Buffer.alloc(32, 0x55),
});
assert.equal(encBrc2.status, 'ok');
const rootKeyRes = wallet.linkage.deriveBrc2KeyFromRootSecret({
  sharedSecret: cpDec.sharedSecret,
  prover: pubA,
  counterparty: pubB,
  invoice: '2-private notes-doc7',
});
assert.equal(rootKeyRes.status, 'ok');
const rawCt = Buffer.from(encBrc2.ciphertext);
const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(rootKeyRes.symmetricKeyBytes), rawCt.subarray(0, 32));
decipher.setAuthTag(rawCt.subarray(rawCt.length - 16));
const recovered = Buffer.concat([decipher.update(rawCt.subarray(32, rawCt.length - 16)), decipher.final()]);
assert.deepEqual(recovered, secretMsg);
passed += 1;

// 6. Negative controls: SelfLinkage MUST_NOT on Method 1, Method 2, and deriveBrc2KeyFromRootSecret
assert.equal(wallet.linkage.revealCounterparty({
  proverPriv: privA, counterparty: pubA, verifier: pubV,
  revelationTime: '2026-12-25T12:00:00.000Z', nonceR: nonce, ivLinkage: iv1, ivProof: iv2,
}).status, 'permission-denied');
assert.equal(wallet.linkage.revealSpecific({
  proverPriv: privA, counterparty: pubA, verifier: pubV,
  securityLevel: 2, protocolName: 'social', keyId: 'k42', ivLinkage: iv1, ivProof: iv2,
}).status, 'permission-denied');
assert.equal(wallet.linkage.deriveBrc2KeyFromRootSecret({
  sharedSecret: cpDec.sharedSecret, prover: pubA, counterparty: pubA, invoice: '2-social-k42',
}).status, 'permission-denied');
passed += 3;

// 7. Negative controls: BRC-44 payment & admin namespaces refused on Method 2
assert.equal(wallet.linkage.revealSpecific({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: '3241645161d8', keyId: '1', ivLinkage: iv1, ivProof: iv2,
}).status, 'permission-denied');
assert.equal(wallet.linkage.revealSpecific({
  proverPriv: privA, counterparty: pubB, verifier: pubV,
  securityLevel: 2, protocolName: 'admin audit', keyId: '1', ivLinkage: iv1, ivProof: iv2,
}).status, 'permission-denied');
passed += 2;

// 8. Negative control: verifier == anyone (G) rejected
assert.notEqual(wallet.linkage.revealCounterparty({
  proverPriv: privA, counterparty: pubB, verifier: ANYONE_PUB,
  revelationTime: '2026-12-25T12:00:00.000Z', nonceR: nonce, ivLinkage: iv1, ivProof: iv2,
}).status, 'ok');
assert.notEqual(wallet.linkage.revealSpecific({
  proverPriv: privA, counterparty: pubB, verifier: ANYONE_PUB,
  securityLevel: 2, protocolName: 'social', keyId: 'k42', ivLinkage: iv1, ivProof: iv2,
}).status, 'ok');
passed += 2;

console.log(`JS_BRC69_OK cases=${passed}`);
